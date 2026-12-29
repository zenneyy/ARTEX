#!/usr/bin/env python3
"""
smt_solver.py - Autonomous SMT Constraint Solving & Concolic Branch Inversion Engine
Powered by Z3 Theorem Prover (Microsoft Research).
Solves bit-vector path constraints, bad-character ROP alignments, and input predicates.
"""

import sys
import os
import ast
import operator
import json
import argparse

HAS_Z3 = None
_Z3_IMPORT_ERR = None


def _load_z3():
    """Lazily import z3 so CLI help and non-solving paths incur zero startup latency."""
    global HAS_Z3, _Z3_IMPORT_ERR
    if HAS_Z3 is False:
        return None, {}, _Z3_IMPORT_ERR or "z3 unavailable"
    try:
        import z3
    except ImportError as exc:
        HAS_Z3 = False
        _Z3_IMPORT_ERR = str(exc)
        return None, {}, _Z3_IMPORT_ERR
    HAS_Z3 = True

    allowed_funcs = {
        "UGT": z3.UGT,
        "ULT": z3.ULT,
        "UGE": z3.UGE,
        "ULE": z3.ULE,
        "UDiv": z3.UDiv,
        "URem": z3.URem,
        "LShR": z3.LShR,
        "RotateLeft": z3.RotateLeft,
        "RotateRight": z3.RotateRight,
        "And": z3.And,
        "Or": z3.Or,
        "Not": z3.Not,
        "Xor": z3.Xor,
        "Concat": z3.Concat,
        "Extract": z3.Extract,
        "ZeroExt": z3.ZeroExt,
        "SignExt": z3.SignExt,
        "BitVecVal": z3.BitVecVal,
        "If": z3.If,
        "Distinct": z3.Distinct,
        "Implies": z3.Implies,
    }
    return z3, allowed_funcs, None


def _resolve_timeout_ms(default_ms: int = 10000) -> int:
    raw_ms = (os.environ.get("ARTEX_SMT_TIMEOUT_MS") or "").strip()
    base = default_ms
    if raw_ms:
        try:
            base = max(0, int(raw_ms))
        except Exception:
            base = default_ms
    if base == 0:
        return 0
    raw_scale = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = max(0.1, float(raw_scale)) if raw_scale else 1.0
    except Exception:
        scale = 1.0
    return max(100, int(base * scale))


def _resolve_max_buffer_len(default_cap: int = 65536) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return default_cap
    try:
        return max(0, int(raw))
    except Exception:
        return default_cap

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
}

_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}

_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}


def _safe_eval_z3_ast(expr_str, vars_map, z3_mod, allowed_funcs):
    """Strictly evaluates a Z3 constraint string via Python AST whitelist (no eval/attributes)."""
    tree = ast.parse(expr_str, mode="eval")

    def _visit(node):
        if isinstance(node, ast.Expression):
            return _visit(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, bool)):
                return node.value
            raise ValueError(f"unsupported constant type: {type(node.value).__name__}")
        if isinstance(node, ast.Name):
            if node.id in vars_map:
                return vars_map[node.id]
            raise ValueError(f"unknown identifier: {node.id}")
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.Not):
                return z3_mod.Not(_visit(node.operand))
            fn = _UNARY_OPS.get(type(node.op))
            if fn is None:
                raise ValueError(f"unsupported unary operator: {type(node.op).__name__}")
            return fn(_visit(node.operand))
        if isinstance(node, ast.BinOp):
            fn = _BIN_OPS.get(type(node.op))
            if fn is None:
                raise ValueError(f"unsupported binary operator: {type(node.op).__name__}")
            return fn(_visit(node.left), _visit(node.right))
        if isinstance(node, ast.BoolOp):
            vals = [_visit(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return z3_mod.And(*vals)
            if isinstance(node.op, ast.Or):
                return z3_mod.Or(*vals)
            raise ValueError(f"unsupported bool operator: {type(node.op).__name__}")
        if isinstance(node, ast.Compare):
            left = _visit(node.left)
            clauses = []
            for op, comp in zip(node.ops, node.comparators):
                right = _visit(comp)
                fn = _CMP_OPS.get(type(op))
                if fn is None:
                    raise ValueError(f"unsupported comparison: {type(op).__name__}")
                clauses.append(fn(left, right))
                left = right
            return clauses[0] if len(clauses) == 1 else z3_mod.And(*clauses)
        if isinstance(node, ast.IfExp):
            return z3_mod.If(_visit(node.test), _visit(node.body), _visit(node.orelse))
        if isinstance(node, ast.Call):
            if node.keywords:
                raise ValueError("keyword arguments are not permitted in Z3 expressions")
            fn = None
            if isinstance(node.func, ast.Name):
                fn = allowed_funcs.get(node.func.id)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "z3"
            ):
                fn = allowed_funcs.get(node.func.attr)
            if fn is None:
                raise ValueError("call to non-whitelisted function")
            args = [_visit(a) for a in node.args]
            return fn(*args)
        raise ValueError(f"disallowed syntax node: {type(node).__name__}")

    return _visit(tree)


def solve_bitvector_constraints(variables, constraints, timeout_ms=None):
    """
    Solves arbitrary bit-vector arithmetic and bitwise logic formulas.
    variables: list of {"name": str, "bits": int}
    constraints: list of strings, e.g. ["(x ^ 0x5a) == 0x22", "y + x == 0xfe"]
    """
    z3_mod, allowed_funcs, import_err = _load_z3()
    if z3_mod is None:
        return {
            "status": "unavailable",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "z3",
            "satisfiable": False,
            "error": f"ModuleNotFoundError: No module named 'z3' ({import_err})",
        }
    if not isinstance(variables, list) or not isinstance(constraints, list):
        return {"status": "error", "satisfiable": False, "error": "variables and constraints must be lists"}
    if len(variables) > 4096 or len(constraints) > 16384:
        return {"status": "error", "satisfiable": False, "error": "constraint system exceeds safe variable/clause cap"}

    solver = z3_mod.Solver()
    eff_timeout = _resolve_timeout_ms() if timeout_ms is None else max(0, int(timeout_ms))
    if eff_timeout > 0:
        solver.set("timeout", eff_timeout)

    vars_map = {}
    for v in variables:
        if not isinstance(v, dict) or not v.get("name"):
            return {"status": "error", "satisfiable": False, "error": "each variable must be an object with 'name'"}
        name = str(v["name"])
        try:
            bits = int(v.get("bits", 32))
        except Exception:
            return {"status": "error", "satisfiable": False, "error": f"invalid bit-width for '{name}'"}
        if bits <= 0 or bits > 4096:
            return {"status": "error", "satisfiable": False, "error": f"bit-width for '{name}' must be in 1..4096"}
        vars_map[name] = z3_mod.BitVec(name, bits)

    for c in constraints:
        if not isinstance(c, str):
            return {"status": "error", "satisfiable": False, "error": "each constraint must be a string"}
        try:
            expr = _safe_eval_z3_ast(c, vars_map, z3_mod, allowed_funcs)
            solver.add(expr)
        except Exception as e:
            return {
                "status": "error",
                "satisfiable": False,
                "error": f"Failed to parse constraint expression '{c}': {e}",
                "message": f"Failed to parse constraint expression '{c}': {e}",
            }

    check_res = solver.check()
    if check_res == z3_mod.sat:
        model = solver.model()
        solution = {}
        hex_solution = {}
        for name, var_obj in vars_map.items():
            val = model.eval(var_obj, model_completion=True)
            if hasattr(val, "as_long"):
                int_val = val.as_long()
                solution[name] = int_val
                hex_solution[name] = hex(int_val)
            else:
                solution[name] = str(val)

        return {
            "status": "sat",
            "satisfiable": True,
            "solution": solution,
            "hex_solution": hex_solution
        }
    elif check_res == z3_mod.unsat:
        return {
            "status": "unsat",
            "satisfiable": False,
            "message": "Constraints are mathematically unsatisfiable (Unreachable branch / impossible condition)"
        }
    else:
        return {
            "status": "unknown",
            "satisfiable": False,
            "message": "Solver timed out or returned unknown"
        }


def solve_bad_characters(buffer_len, bad_chars_hex, base_offset=0, timeout_ms=None):
    """
    Finds padding and memory alignment values that avoid all prohibited bad characters.
    bad_chars_hex: e.g. ["0x00", "0x0a", "0x0d", "0x20"]
    """
    try:
        buf_len = int(buffer_len)
    except Exception:
        return {"status": "error", "satisfiable": False, "error": "length must be an integer"}
    if buf_len <= 0:
        return {"status": "error", "satisfiable": False, "error": "length must be positive"}
    max_len = _resolve_max_buffer_len(65536)
    if max_len > 0 and buf_len > max_len:
        return {"status": "error", "satisfiable": False, "error": f"length {buf_len} exceeds ARTEX_TRUNCATE_LIMIT={max_len}"}

    z3_mod, _, import_err = _load_z3()
    if z3_mod is None:
        return {
            "status": "unavailable",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "z3",
            "satisfiable": False,
            "error": f"ModuleNotFoundError: No module named 'z3' ({import_err})",
        }

    try:
        bad_bytes = []
        for b in bad_chars_hex:
            val = int(b, 16) if isinstance(b, str) and b.lower().startswith("0x") else int(b)
            if not (0 <= val <= 255):
                return {"status": "error", "satisfiable": False, "error": f"bad char out of 0..255 range: {b}"}
            bad_bytes.append(val)
    except Exception as exc:
        return {"status": "error", "satisfiable": False, "error": f"invalid bad char: {exc}"}

    solver = z3_mod.Solver()
    eff_timeout = _resolve_timeout_ms() if timeout_ms is None else max(0, int(timeout_ms))
    if eff_timeout > 0:
        solver.set("timeout", eff_timeout)

    sample_count = min(buf_len, 256)
    bytes_vars = [z3_mod.BitVec(f"byte_{i}", 8) for i in range(sample_count)]
    for b_var in bytes_vars:
        for bad in set(bad_bytes):
            solver.add(b_var != bad)

    if solver.check() == z3_mod.sat:
        model = solver.model()
        sample_bytes = bytes(model.eval(bv, model_completion=True).as_long() for bv in bytes_vars)
        repeats = (buf_len + sample_count - 1) // sample_count
        solution_bytes = (sample_bytes * repeats)[:buf_len]
        return {
            "status": "sat",
            "satisfiable": True,
            "length": len(solution_bytes),
            "clean_hex": solution_bytes.hex(),
            "clean_bytes_repr": repr(solution_bytes)
        }
    return {
        "status": "unsat",
        "satisfiable": False,
        "message": "No byte sequence found avoiding all specified bad characters"
    }


def main():
    if hasattr(sys.stdin, "reconfigure"):
        try:
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="Z3 SMT Constraint Solver & Concolic Branch Inverter")
    parser.add_argument("--json-input", help="JSON string defining variables and constraints")
    parser.add_argument("--solve-bad-chars", action="store_true", help="Solve bad character elimination")
    parser.add_argument("--length", type=int, default=16, help="Buffer length for bad character solver")
    parser.add_argument("--bad-chars", nargs="+", default=["0x00", "0x0a", "0x0d"], help="Bad characters in hex")
    parser.add_argument("--timeout-ms", type=int, default=-1, help="Z3 timeout in ms (0 = unlimited)")

    args = parser.parse_args()
    timeout_override = None if args.timeout_ms < 0 else args.timeout_ms

    if args.solve_bad_chars:
        res = solve_bad_characters(args.length, args.bad_chars, timeout_ms=timeout_override)
        print(json.dumps(res, indent=2))
        if res.get("error_class") == "sandbox_missing_dep":
            sys.exit(3)
        if res.get("status") == "error":
            sys.exit(1)
        return

    raw_payload = args.json_input or (sys.stdin.read().strip() if not sys.stdin.isatty() else "")
    if not raw_payload:
        parser.print_help()
        return

    try:
        data = json.loads(raw_payload)
    except json.JSONDecodeError as exc:
        print(json.dumps({"status": "error", "error": f"Invalid JSON input: {exc}"}, indent=2))
        sys.exit(1)

    if not isinstance(data, dict):
        print(json.dumps({"status": "error", "error": "Input payload must be a JSON object"}, indent=2))
        sys.exit(1)

    res = solve_bitvector_constraints(data.get("variables", []), data.get("constraints", []), timeout_ms=timeout_override)
    print(json.dumps(res, indent=2))
    if res.get("error_class") == "sandbox_missing_dep":
        sys.exit(3)
    if res.get("status") == "error":
        sys.exit(1)

if __name__ == "__main__":
    main()

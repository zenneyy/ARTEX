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

_Z3_IMPORT_ERR = None
try:
    import z3
    HAS_Z3 = True
except ImportError as _z3_exc:
    z3 = None
    HAS_Z3 = False
    _Z3_IMPORT_ERR = str(_z3_exc)

if HAS_Z3:
    _ALLOWED_Z3_FUNCS = {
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
else:
    _ALLOWED_Z3_FUNCS = {}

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


def _safe_eval_z3_ast(expr_str, vars_map):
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
                return z3.Not(_visit(node.operand))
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
                return z3.And(*vals)
            if isinstance(node.op, ast.Or):
                return z3.Or(*vals)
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
            return clauses[0] if len(clauses) == 1 else z3.And(*clauses)
        if isinstance(node, ast.IfExp):
            return z3.If(_visit(node.test), _visit(node.body), _visit(node.orelse))
        if isinstance(node, ast.Call):
            if node.keywords:
                raise ValueError("keyword arguments are not permitted in Z3 expressions")
            fn = None
            if isinstance(node.func, ast.Name):
                fn = _ALLOWED_Z3_FUNCS.get(node.func.id)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "z3"
            ):
                fn = _ALLOWED_Z3_FUNCS.get(node.func.attr)
            if fn is None:
                raise ValueError("call to non-whitelisted function")
            args = [_visit(a) for a in node.args]
            return fn(*args)
        raise ValueError(f"disallowed syntax node: {type(node).__name__}")

    return _visit(tree)


def solve_bitvector_constraints(variables, constraints):
    """
    Solves arbitrary bit-vector arithmetic and bitwise logic formulas.
    variables: list of {"name": str, "bits": int}
    constraints: list of strings, e.g. ["(x ^ 0x5a) == 0x22", "y + x == 0xfe"]
    """
    if not HAS_Z3:
        return {
            "status": "unavailable",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "z3",
            "satisfiable": False,
            "error": f"ModuleNotFoundError: No module named 'z3' ({_Z3_IMPORT_ERR})",
        }
    solver = z3.Solver()
    vars_map = {}

    for v in variables:
        name = v["name"]
        bits = v.get("bits", 32)
        vars_map[name] = z3.BitVec(name, bits)

    for c in constraints:
        try:
            expr = _safe_eval_z3_ast(c, vars_map)
            solver.add(expr)
        except Exception as e:
            return {
                "status": "error",
                "message": f"Failed to parse constraint expression '{c}': {e}"
            }

    check_res = solver.check()
    if check_res == z3.sat:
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
    elif check_res == z3.unsat:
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

def solve_bad_characters(buffer_len, bad_chars_hex, base_offset=0):
    """
    Finds padding and memory alignment values that avoid all prohibited bad characters.
    bad_chars_hex: e.g. ["0x00", "0x0a", "0x0d", "0x20"]
    """
    if not HAS_Z3:
        return {
            "status": "unavailable",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "z3",
            "satisfiable": False,
            "error": f"ModuleNotFoundError: No module named 'z3' ({_Z3_IMPORT_ERR})",
        }
    solver = z3.Solver()
    bad_bytes = [int(b, 16) if isinstance(b, str) and b.startswith("0x") else int(b) for b in bad_chars_hex]

    bytes_vars = [z3.BitVec(f"byte_{i}", 8) for i in range(buffer_len)]

    for b_var in bytes_vars:
        for bad in bad_bytes:
            solver.add(b_var != bad)

    if solver.check() == z3.sat:
        model = solver.model()
        solution_bytes = bytearray()
        for b_var in bytes_vars:
            val = model.eval(b_var).as_long()
            solution_bytes.append(val)
        return {
            "status": "sat",
            "satisfiable": True,
            "clean_hex": solution_bytes.hex(),
            "clean_bytes_repr": repr(bytes(solution_bytes))
        }
    else:
        return {
            "status": "unsat",
            "satisfiable": False,
            "message": "No byte sequence found avoiding all specified bad characters"
        }

def main():
    parser = argparse.ArgumentParser(description="Z3 SMT Constraint Solver & Concolic Branch Inverter")
    parser.add_argument("--json-input", help="JSON string defining variables and constraints")
    parser.add_argument("--solve-bad-chars", action="store_true", help="Solve bad character elimination")
    parser.add_argument("--length", type=int, default=16, help="Buffer length for bad character solver")
    parser.add_argument("--bad-chars", nargs="+", default=["0x00", "0x0a", "0x0d"], help="Bad characters in hex")

    args = parser.parse_args()

    if args.solve_bad_chars:
        res = solve_bad_characters(args.length, args.bad_chars)
        print(json.dumps(res, indent=2))
        if res.get("error_class") == "sandbox_missing_dep":
            sys.exit(3)
        return

    if args.json_input:
        try:
            data = json.loads(args.json_input)
            vars_list = data.get("variables", [])
            constraints_list = data.get("constraints", [])
            res = solve_bitvector_constraints(vars_list, constraints_list)
            print(json.dumps(res, indent=2))
            if res.get("error_class") == "sandbox_missing_dep":
                sys.exit(3)
        except Exception as e:
            print(json.dumps({"status": "error", "message": str(e)}, indent=2))
            sys.exit(1)
    else:
        # Simple stdin test
        input_raw = sys.stdin.read().strip()
        if input_raw:
            data = json.loads(input_raw)
            res = solve_bitvector_constraints(data.get("variables", []), data.get("constraints", []))
            print(json.dumps(res, indent=2))
            if res.get("error_class") == "sandbox_missing_dep":
                sys.exit(3)
        else:
            parser.print_help()

if __name__ == "__main__":
    main()

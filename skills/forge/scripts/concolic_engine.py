#!/usr/bin/env python3
"""
concolic_engine.py - Autonomous Binary Concolic Execution & Path Constraint Solver
Powered by angr. Inverts branch conditions, explores VEX IR basic blocks,
and synthesizes concrete input bytes that reach guarded target addresses.
"""

import os
import sys
import json
import argparse
import time

def _make_channel_state(proj, angr, sym_input, channel: str, func_name: str = ""):
    """Create an angr entry_state (or call_state for ET_DYN shared libraries / JNI exports)."""
    opts = {
        angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
        angr.options.SIMPLIFY_EXPRS,
    }
    ch = (channel or "stdin").strip().lower()
    if ch == "jni" or func_name:
        target_addr = None
        sym = None
        if func_name:
            sym = proj.loader.main_object.get_symbol(func_name)
        if sym is None:
            for s in getattr(proj.loader.main_object, "symbols", []):
                sname = getattr(s, "name", "") or ""
                if sname.startswith("Java_") and getattr(s, "is_export", False):
                    sym = s
                    break
        if sym is not None:
            target_addr = sym.rebased_addr
        elif proj.loader.main_object.entry:
            target_addr = proj.loader.main_object.entry
        if target_addr is not None:
            buf_addr = 0x500000
            st = proj.factory.call_state(target_addr, 0x1, 0x2, buf_addr, len(sym_input) // 8, add_options=opts)
            st.memory.store(buf_addr, sym_input)
            return st
    if ch == "argv":
        return proj.factory.entry_state(args=[proj.filename, sym_input], add_options=opts)
    if ch == "file":
        sym_path = "/tmp/artex_sym_input"
        simfile = angr.SimFile(sym_path, content=sym_input)
        return proj.factory.entry_state(
            args=[proj.filename, sym_path],
            fs={sym_path: simfile},
            add_options=opts,
        )
    if ch == "env":
        return proj.factory.entry_state(
            args=[proj.filename],
            env={"FUZZ_INPUT": sym_input, "ARTEX_INPUT": sym_input, "QUERY_STRING": sym_input},
            add_options=opts,
        )
    return proj.factory.entry_state(stdin=sym_input, add_options=opts)


def _install_driller_simprocs(proj, angr):
    """Install lightweight symbolic SimProcedures on common I/O/comparison library routines."""
    try:
        libc_procs = getattr(angr, "SIM_PROCEDURES", {}).get("libc", {})
        for sym_name in ("strcmp", "strncmp", "memcmp", "strlen", "strtol", "atoi", "getenv", "fread", "recv"):
            if sym_name in libc_procs:
                try:
                    proj.hook_symbol(sym_name, libc_procs[sym_name]())
                except Exception:
                    pass
    except Exception:
        pass


def solve_concolic_path(
    binary_path: str,
    find_addr: int,
    avoid_addrs: list,
    input_size: int,
    timeout: int,
    out_file: str = None,
    channel: str = "stdin",
    func_name: str = "",
) -> dict:
    """Uses angr to find concrete input bytes reaching find_addr."""
    try:
        import angr
        claripy = getattr(angr, "claripy", None)
        if claripy is None:
            import claripy
    except ImportError as exc:
        return {
            "status": "error",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "angr",
            "message": f"ModuleNotFoundError: No module named 'angr' ({exc})",
        }

    if not os.path.exists(binary_path):
        return {
            "status": "error",
            "message": f"Target binary not found: {binary_path}"
        }

    start_time = time.time()
    try:
        # Load binary without extraneous dynamic shared libraries for speed
        proj = angr.Project(binary_path, auto_load_libs=False)
        _install_driller_simprocs(proj, angr)

        # Create symbolic bitvector for input bytes
        sym_input = claripy.BVS("sym_input", input_size * 8)

        # Initialize entry/call state wired to the configured input channel
        state = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)

        simgr = proj.factory.simulation_manager(state)

        # Explore towards target basic block with hard timeout guard
        timed_out = False
        def _stop_on_timeout(sm):
            nonlocal timed_out
            if timeout and timeout > 0 and (time.time() - start_time) >= timeout:
                timed_out = True
                return True
            return bool(sm.found)

        simgr.explore(find=find_addr, avoid=avoid_addrs, until=_stop_on_timeout)

        duration = round(time.time() - start_time, 2)

        if simgr.found:
            found_state = simgr.found[0]
            concrete_bytes = found_state.solver.eval(sym_input, cast_to=bytes)

            payload_hex = concrete_bytes.hex()
            payload_repr = repr(concrete_bytes)

            if out_file:
                out_p = os.path.abspath(out_file)
                os.makedirs(os.path.dirname(out_p), exist_ok=True)
                with open(out_p, "wb") as f:
                    f.write(concrete_bytes)

            return {
                "status": "success",
                "binary": os.path.abspath(binary_path),
                "find_address": hex(find_addr),
                "avoid_addresses": [hex(a) for a in avoid_addrs],
                "duration_seconds": duration,
                "payload_length": len(concrete_bytes),
                "payload_hex": payload_hex,
                "payload_repr": payload_repr,
                "out_file": os.path.abspath(out_file) if out_file else None
            }
        else:
            return {
                "status": "unreachable",
                "binary": os.path.abspath(binary_path),
                "find_address": hex(find_addr),
                "duration_seconds": duration,
                "errored_states": len(simgr.errored),
                "message": "Target address was not reached within path constraints or timeout."
            }

    except Exception as e:
        return {
            "status": "error",
            "message": f"Concolic exploration exception: {str(e)}"
        }

def solve_driller_frontier(
    binary_path: str,
    corpus_dir: str,
    out_dir: str,
    input_size: int = 64,
    timeout: int = 60,
    max_seeds: int = 8,
    channel: str = "stdin",
    func_name: str = "",
    coverage_bitmap_path: str = "",
) -> dict:
    """Driller-style concolic frontier exploration: traces concrete seeds and inverts uncovered branch siblings."""
    try:
        import angr
        claripy = getattr(angr, "claripy", None)
        if claripy is None:
            import claripy
    except ImportError as exc:
        return {
            "status": "error",
            "error_class": "sandbox_missing_dep",
            "missing_dependency": "angr",
            "message": f"ModuleNotFoundError: No module named 'angr' ({exc})",
        }

    if not os.path.exists(binary_path):
        return {"status": "error", "message": f"Target binary not found: {binary_path}"}
    if not os.path.isdir(corpus_dir):
        return {"status": "error", "message": f"Corpus directory not found: {corpus_dir}"}

    abs_corpus = os.path.abspath(corpus_dir)
    abs_out = os.path.abspath(out_dir)
    if abs_corpus == abs_out:
        abs_out = os.path.join(abs_corpus, "_driller_frontier_out")
    os.makedirs(abs_out, exist_ok=True)

    start_time = time.time()
    try:
        proj = angr.Project(binary_path, auto_load_libs=False)
        _install_driller_simprocs(proj, angr)
        main_bin = proj.loader.main_object
        exec_regions = [
            (seg.min_addr, seg.max_addr)
            for seg in getattr(main_bin, "segments", [])
            if getattr(seg, "is_executable", False) and seg.max_addr > seg.min_addr
        ]
        try:
            if exec_regions:
                cfg = proj.analyses.CFGFast(regions=exec_regions, normalize=True)
            else:
                cfg = proj.analyses.CFGFast(normalize=True)
        except TypeError:
            cfg = proj.analyses.CFGFast()

        branch_siblings = {}
        conditional_targets = set()
        for node in cfg.graph.nodes():
            succs = [s.addr for s in cfg.graph.successors(node)]
            if len(succs) >= 2:
                branch_siblings[node.addr] = succs
                conditional_targets.update(succs)

        seed_files = sorted(
            f for f in os.listdir(abs_corpus)
            if os.path.isfile(os.path.join(abs_corpus, f))
        )[:max(1, max_seeds)]

        observed_blocks = set()
        external_frontier_blocks = []
        if coverage_bitmap_path and os.path.isfile(coverage_bitmap_path):
            try:
                with open(coverage_bitmap_path, "r", encoding="utf-8") as bf:
                    bm_doc = json.load(bf)
                for pc_s in bm_doc.get("covered_pcs", []) or []:
                    try:
                        observed_blocks.add(int(str(pc_s), 16) if str(pc_s).startswith("0x") else int(pc_s))
                    except Exception:
                        pass
                for fb_s in bm_doc.get("frontier_blocks", []) or bm_doc.get("uncovered_frontier_blocks", []) or []:
                    try:
                        addr_i = int(str(fb_s), 16) if str(fb_s).startswith("0x") else int(fb_s)
                        if addr_i not in observed_blocks and addr_i not in external_frontier_blocks:
                            external_frontier_blocks.append(addr_i)
                    except Exception:
                        pass
            except Exception:
                pass

        generated = []
        seen_hashes = set()
        per_seed_timeout = max(3, min(15, max(1, timeout) // max(1, len(seed_files))))

        import hashlib
        for idx, name in enumerate(seed_files):
            if time.time() - start_time >= timeout:
                break
            fpath = os.path.join(abs_corpus, name)
            with open(fpath, "rb") as sf:
                raw = sf.read(max(input_size, 512))
            if not raw:
                continue
            seen_hashes.add(hashlib.sha256(raw).hexdigest())

            # 1) Concrete prefix trace to collect observed basic blocks and branch siblings.
            conc_bv = claripy.BVV(raw, len(raw) * 8)
            conc_state = _make_channel_state(proj, angr, conc_bv, channel, func_name=func_name)
            conc_simgr = proj.factory.simulation_manager(conc_state)
            trace_deadline = time.time() + max(1.5, per_seed_timeout / 3.0)
            while conc_simgr.active and time.time() < trace_deadline:
                conc_simgr.step()
                if len(conc_simgr.active) > 8:
                    conc_simgr.active = conc_simgr.active[:8]
            seed_trace_blocks = set()
            for st in conc_simgr.active + conc_simgr.deadended:
                for baddr in st.history.bbl_addrs:
                    seed_trace_blocks.add(baddr)
                    observed_blocks.add(baddr)

            frontier_siblings = []
            for fb_addr in external_frontier_blocks:
                if fb_addr not in observed_blocks and fb_addr not in frontier_siblings:
                    frontier_siblings.append(fb_addr)
            for blk in seed_trace_blocks:
                for sib in branch_siblings.get(blk, []):
                    if sib not in observed_blocks and sib not in frontier_siblings:
                        frontier_siblings.append(sib)
            if not frontier_siblings:
                frontier_siblings = [addr for addr in conditional_targets if addr not in observed_blocks]
            if not frontier_siblings:
                continue

            # 2) Preconstrained symbolic execution anchored to the concrete seed bytes (up to 4KB).
            sym_len = max(len(raw), min(max(input_size, 64), 4096))
            padded_raw = raw.ljust(sym_len, b"\x00")[:sym_len]
            sym_input = claripy.BVS(f"driller_{idx}", sym_len * 8)
            state = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
            used_preconstrain = False
            try:
                if hasattr(state, "preconstrainer") and state.preconstrainer is not None:
                    state.preconstrainer.preconstrain(padded_raw, sym_input)
                    used_preconstrain = True
            except Exception:
                used_preconstrain = False

            simgr = proj.factory.simulation_manager(state)
            target_batch = set(frontier_siblings[:24])
            found_states = []
            saved_unsat = []
            seed_start = time.time()

            if used_preconstrain:
                # Follow the concrete prefix, cloning diverging unsat states before selective preconstraint removal.
                while simgr.active and len(found_states) < 4 and (time.time() - seed_start) < per_seed_timeout:
                    simgr.step()
                    remaining_active = []
                    for st in simgr.active:
                        if st.addr in target_batch:
                            found_states.append(st)
                            continue
                        if getattr(st.solver, "satisfiable", lambda: True)():
                            remaining_active.append(st)
                    unsat_list = simgr.stashes.get("unsat", [])
                    for ust in unsat_list:
                        if ust.addr in target_batch or not remaining_active:
                            try:
                                fork_ust = ust.copy()
                                if hasattr(fork_ust, "preconstrainer") and fork_ust.preconstrainer is not None:
                                    fork_ust.preconstrainer.remove_preconstraints()
                                if fork_ust.solver.satisfiable():
                                    if fork_ust.addr in target_batch:
                                        found_states.append(fork_ust)
                                    elif not remaining_active:
                                        remaining_active.append(fork_ust)
                            except Exception:
                                pass
                        elif len(saved_unsat) < 32:
                            saved_unsat.append(ust)
                    simgr.stashes["unsat"] = []
                    simgr.active = remaining_active[:12]

            if not found_states:
                sym_only = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
                simgr = proj.factory.simulation_manager(sym_only)
                simgr.explore(
                    find=list(target_batch),
                    until=lambda sm, ss=seed_start: bool(sm.stashes.get("found")) or (time.time() - ss >= per_seed_timeout),
                )
                found_states = list(simgr.stashes.get("found", []))

            for st in found_states[:6]:
                try:
                    if hasattr(st, "preconstrainer") and st.preconstrainer is not None:
                        st.preconstrainer.remove_preconstraints()
                    concrete = st.solver.eval(sym_input, cast_to=bytes)
                except Exception:
                    continue
                digest = hashlib.sha256(concrete).hexdigest()
                if digest in seen_hashes:
                    continue
                seen_hashes.add(digest)
                for baddr in st.history.bbl_addrs:
                    observed_blocks.add(baddr)
                out_name = f"driller_seed_{idx}_{len(generated):03d}.bin"
                out_path = os.path.join(abs_out, out_name)
                with open(out_path, "wb") as out_f:
                    out_f.write(concrete)
                generated.append({
                    "file": out_path,
                    "length": len(concrete),
                    "from_seed": name,
                    "reached_addr": hex(st.addr),
                })

        return {
            "status": "success" if generated else "no_new_frontier",
            "mode": "driller_frontier",
            "channel": channel,
            "binary": os.path.abspath(binary_path),
            "corpus_dir": abs_corpus,
            "out_dir": abs_out,
            "seeds_scanned": len(seed_files),
            "observed_blocks": len(observed_blocks),
            "generated_count": len(generated),
            "generated_files": generated,
            "duration_seconds": round(time.time() - start_time, 2),
        }
    except Exception as e:
        return {"status": "error", "mode": "driller_frontier", "message": f"Driller frontier exception: {str(e)}"}


def main():
    parser = argparse.ArgumentParser(description="Autonomous Binary Concolic Path Solver")
    parser.add_argument("--binary", required=True, help="Path to executable binary (ELF or PE)")
    parser.add_argument("--find-addr", required=False, default="", help="Target basic block address in hex (e.g. 0x401234)")
    parser.add_argument("--avoid-addrs", nargs="*", default=[], help="Addresses to avoid in hex")
    parser.add_argument("--corpus-dir", default="", help="Corpus directory for automatic Driller branch frontier solving")
    parser.add_argument("--out-dir", default="", help="Separate output directory for Driller-synthesized frontier inputs")
    parser.add_argument("--max-seeds", type=int, default=8, help="Maximum corpus seeds to trace in driller_frontier mode")
    parser.add_argument("--input-size", type=int, default=32, help="Symbolic buffer size in bytes")
    parser.add_argument("--channel", default="stdin", choices=["stdin", "argv", "file", "env", "jni"], help="Input delivery channel")
    parser.add_argument("--func-name", default="", help="Optional exported symbol name (e.g. Java_com_example_foo) for shared library call_state")
    parser.add_argument("--coverage-bitmap", default="", help="Optional coverage_bitmap_engine JSON providing covered_pcs and frontier_blocks")
    parser.add_argument("--timeout", type=int, default=60, help="Exploration timeout in seconds")
    parser.add_argument("--out-file", help="Path to save concrete payload output")

    args = parser.parse_args()

    if not args.find_addr and args.corpus_dir:
        out_dir = args.out_dir or os.path.join(os.path.dirname(os.path.abspath(args.corpus_dir)), "driller_frontier")
        res = solve_driller_frontier(
            args.binary,
            args.corpus_dir,
            out_dir,
            input_size=args.input_size,
            timeout=args.timeout,
            max_seeds=args.max_seeds,
            channel=args.channel,
            func_name=args.func_name,
            coverage_bitmap_path=args.coverage_bitmap,
        )
        print(json.dumps(res, indent=2))
        if res.get("error_class") == "sandbox_missing_dep":
            sys.exit(3)
        return

    if not args.find_addr:
        print(json.dumps({"status": "error", "message": "Either --find-addr or --corpus-dir must be provided."}, indent=2))
        sys.exit(2)

    find_addr = int(args.find_addr, 16) if args.find_addr.startswith("0x") else int(args.find_addr)
    avoid_addrs = [int(a, 16) if a.startswith("0x") else int(a) for a in args.avoid_addrs]

    res = solve_concolic_path(
        args.binary,
        find_addr,
        avoid_addrs,
        args.input_size,
        args.timeout,
        args.out_file,
        channel=args.channel,
        func_name=args.func_name,
    )
    print(json.dumps(res, indent=2))
    if res.get("error_class") == "sandbox_missing_dep":
        sys.exit(3)

if __name__ == "__main__":
    main()

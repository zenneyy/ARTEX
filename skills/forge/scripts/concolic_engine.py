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

def solve_concolic_path(
    binary_path: str,
    find_addr: int,
    avoid_addrs: list,
    input_size: int,
    timeout: int,
    out_file: str = None
) -> dict:
    """Uses angr to find concrete input bytes reaching find_addr."""
    try:
        import angr
        claripy = getattr(angr, "claripy", None)
        if claripy is None:
            import claripy
    except ImportError:
        return {
            "status": "error",
            "message": "angr is not installed in the active Python environment."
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

        # Create symbolic bitvector for input bytes
        sym_input = claripy.BVS("sym_input", input_size * 8)
        
        # Initialize entry state with symbolic standard input
        state = proj.factory.entry_state(
            stdin=sym_input,
            add_options={
                angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
                angr.options.SIMPLIFY_EXPRS
            }
        )

        simgr = proj.factory.simulation_manager(state)

        # Explore towards target basic block
        simgr.explore(find=find_addr, avoid=avoid_addrs)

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

def main():
    parser = argparse.ArgumentParser(description="Autonomous Binary Concolic Path Solver")
    parser.add_argument("--binary", required=True, help="Path to executable binary (ELF or PE)")
    parser.add_argument("--find-addr", required=True, help="Target basic block address in hex (e.g. 0x401234)")
    parser.add_argument("--avoid-addrs", nargs="*", default=[], help="Addresses to avoid in hex")
    parser.add_argument("--input-size", type=int, default=32, help="Symbolic buffer size in bytes")
    parser.add_argument("--timeout", type=int, default=60, help="Exploration timeout in seconds")
    parser.add_argument("--out-file", help="Path to save concrete payload output")

    args = parser.parse_args()

    find_addr = int(args.find_addr, 16) if args.find_addr.startswith("0x") else int(args.find_addr)
    avoid_addrs = [int(a, 16) if a.startswith("0x") else int(a) for a in args.avoid_addrs]

    res = solve_concolic_path(
        args.binary,
        find_addr,
        avoid_addrs,
        args.input_size,
        args.timeout,
        args.out_file
    )
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()

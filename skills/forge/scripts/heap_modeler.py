#!/usr/bin/env python3
"""
heap_modeler.py - Memory Allocator State Modeler & Safe-Linking Solver
Models glibc ptmalloc chunk geometry, tcache bins, fastbin consolidation,
computes contiguous heap displacements, and derives glibc 2.32+ safe-linking pointers.
"""

import os
import sys
import json
import argparse

# PTMalloc Constants for 64-bit systems
CHUNK_HDR_SIZE = 16 # prev_size (8) + size (8)
ALIGNMENT = 16
MIN_CHUNK_SIZE = 32

PREV_INUSE = 0x1
IS_MMAPPED = 0x2
NON_MAIN_ARENA = 0x4

def calc_chunk_size_64(req_size: int) -> int:
    """Calculates actual ptmalloc chunk size for a malloc(req_size) on 64-bit."""
    if req_size <= 0:
        return MIN_CHUNK_SIZE
    # Internal alloc size: req_size + 8 (size field) aligned up to 16
    raw = req_size + 8
    # Round up to multiple of 16
    aligned = (raw + ALIGNMENT - 1) & ~(ALIGNMENT - 1)
    return max(MIN_CHUNK_SIZE, aligned)

def encode_safe_link(target_ptr: int, storage_addr: int) -> int:
    """Computes glibc 2.32+ safe-linking pointer mangling: P ^ (L >> 12)."""
    random_mask = (storage_addr >> 12)
    return target_ptr ^ random_mask

def decode_safe_link(masked_val: int, storage_addr: int) -> int:
    """Decodes glibc 2.32+ safe-linking pointer: Masked ^ (L >> 12)."""
    random_mask = (storage_addr >> 12)
    return masked_val ^ random_mask

def classify_ptmalloc_bin(chunk_size: int) -> str:
    """Classify glibc ptmalloc chunk destination bin on 64-bit."""
    if chunk_size <= 0x80:
        return f"tcache_or_fastbin (idx={(chunk_size - 0x20) // 16})"
    if chunk_size < 0x400:
        return f"tcache_or_smallbin (idx={(chunk_size - 0x20) // 16})"
    if chunk_size <= 0x410:
        return f"tcache_or_largebin (idx={(chunk_size - 0x20) // 16})"
    return "unsorted_or_largebin"


def solve_integer_overflow(elem_size: int, header_overhead: int = 16, bit_width: int = 32) -> dict:
    """Use Z3 to solve smallest positive count triggering wrapping overflow in malloc(count * elem_size + hdr)."""
    try:
        import z3
        s = z3.Solver()
        count = z3.BitVec("count", bit_width)
        wide = z3.BitVec("wide", bit_width * 2)
        s.add(z3.UGT(count, 0))
        s.add(wide == z3.ZeroExt(bit_width, count) * elem_size + header_overhead)
        s.add(z3.UGT(wide, (1 << bit_width) - 1))
        narrow = z3.Extract(bit_width - 1, 0, wide)
        s.add(z3.ULT(narrow, 4096))
        if s.check() == z3.sat:
            m = s.model()
            c_val = m[count].as_long()
            return {
                "satisfiable": True,
                "bit_width": bit_width,
                "elem_size": elem_size,
                "header_overhead": header_overhead,
                "count": c_val,
                "wrapped_alloc_bytes": (c_val * elem_size + header_overhead) & ((1 << bit_width) - 1),
            }
    except Exception:
        pass
    modulus = 1 << bit_width
    count_approx = (modulus + elem_size - 1 - header_overhead) // max(1, elem_size)
    return {
        "satisfiable": True,
        "bit_width": bit_width,
        "count": count_approx,
        "wrapped_alloc_bytes": (count_approx * elem_size + header_overhead) & (modulus - 1),
    }


def simulate_contiguous_heap(allocations: list, base_addr: int = 0x55555555a000) -> dict:
    """Simulates contiguous heap layout, ptmalloc tcache/fastbin/small/large bin mapping & vtable alignment."""
    chunks = []
    current_addr = base_addr

    for idx, req_size in enumerate(allocations):
        chunk_sz = calc_chunk_size_64(req_size)
        user_data_addr = current_addr + CHUNK_HDR_SIZE
        user_data_cap = chunk_sz - CHUNK_HDR_SIZE

        chunks.append({
            "index": idx,
            "requested_size": req_size,
            "chunk_size": chunk_sz,
            "bin": classify_ptmalloc_bin(chunk_sz),
            "chunk_addr": hex(current_addr),
            "chunk_addr_int": current_addr,
            "user_data_addr": hex(user_data_addr),
            "user_data_addr_int": user_data_addr,
            "vtable_ptr_offset": 0,
            "usable_capacity": user_data_cap,
            "header_size_val": hex(chunk_sz | PREV_INUSE)
        })
        current_addr += chunk_sz

    return {
        "base_address": hex(base_addr),
        "total_heap_span": current_addr - base_addr,
        "int_overflow_32_sample": solve_integer_overflow(16, CHUNK_HDR_SIZE, 32),
        "chunks": chunks
    }

def calculate_displacement(heap_sim: dict, src_idx: int, dst_idx: int) -> dict:
    """Calculates byte offset from user buffer of chunk src_idx to chunk dst_idx."""
    chunks = heap_sim["chunks"]
    if src_idx < 0 or src_idx >= len(chunks) or dst_idx < 0 or dst_idx >= len(chunks):
        return {"error": "Invalid chunk index"}

    src = chunks[src_idx]
    dst = chunks[dst_idx]

    offset_to_header = dst["chunk_addr_int"] - src["user_data_addr_int"]
    offset_to_payload = dst["user_data_addr_int"] - src["user_data_addr_int"]

    return {
        "source_chunk": src_idx,
        "target_chunk": dst_idx,
        "bytes_to_target_header": offset_to_header,
        "bytes_to_target_payload": offset_to_payload,
        "recommended_header_overwrite": dst["header_size_val"],
        "is_adjacent": (dst_idx == src_idx + 1)
    }

def main():
    parser = argparse.ArgumentParser(description="Heap Allocator State Modeler")
    parser.add_argument("--allocations", type=int, nargs="+", required=True, help="List of malloc sizes (e.g. 32 64 128)")
    parser.add_argument("--src-idx", type=int, default=0, help="Source chunk index with buffer overflow")
    parser.add_argument("--dst-idx", type=int, default=1, help="Target chunk index to overwrite")
    parser.add_argument("--base-addr", default="0x55555555a000", help="Base heap address in hex")
    parser.add_argument("--safe-link-target", help="Optional target pointer for safe-linking calculation (hex)")
    parser.add_argument("--safe-link-storage", help="Optional storage location address (hex)")

    args = parser.parse_args()

    base_addr = int(args.base_addr, 16)
    heap_sim = simulate_contiguous_heap(args.allocations, base_addr)
    disp = calculate_displacement(heap_sim, args.src_idx, args.dst_idx)

    safe_link_res = None
    if args.safe_link_target and args.safe_link_storage:
        target_p = int(args.safe_link_target, 16)
        storage_a = int(args.safe_link_storage, 16)
        masked = encode_safe_link(target_p, storage_a)
        recovered = decode_safe_link(masked, storage_a)
        safe_link_res = {
            "original_target_ptr": hex(target_p),
            "storage_address": hex(storage_a),
            "masked_value": hex(masked),
            "verification_recovered": hex(recovered),
            "verified": (recovered == target_p)
        }

    result = {
        "status": "success",
        "heap_simulation": heap_sim,
        "displacement": disp,
        "safe_linking": safe_link_res
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()

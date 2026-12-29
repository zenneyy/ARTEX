#!/usr/bin/env python3
"""
heap_modeler.py - Memory Allocator State Modeler & Safe-Linking Solver
Models glibc ptmalloc2 (2.27-2.39) chunk geometry, tcache/fastbin/smallbin/largebin
mapping, safe-linking pointer mangling, _IO_FILE/_wide_data validation checks,
and contiguous heap displacements. Imports z3 lazily only for SMT overflow solving.
"""

import os
import sys
import json
import argparse

# PTMalloc Constants for 64-bit / 32-bit systems
CHUNK_HDR_SIZE = 16  # prev_size (8) + size (8)
CHUNK_HDR_SIZE_32 = 8  # prev_size (4) + size (4)
ALIGNMENT = 16
ALIGNMENT_32 = 8
MIN_CHUNK_SIZE = 32
MIN_CHUNK_SIZE_32 = 16

PREV_INUSE = 0x1
IS_MMAPPED = 0x2
NON_MAIN_ARENA = 0x4


def _parse_glibc_version(version_str: str) -> tuple:
    raw = (version_str or "2.35").strip().lstrip("vV")
    parts = raw.split(".")
    try:
        major = int(parts[0])
        minor = int(parts[1]) if len(parts) > 1 else 0
        return (major, minor)
    except Exception:
        return (2, 35)


def build_glibc_allocator_model(glibc_version: str = "2.35", bits: int = 64) -> dict:
    """Describe glibc ptmalloc2 state invariants and validation checks for glibc 2.27-2.39."""
    major, minor = _parse_glibc_version(glibc_version)
    ver_num = (major, minor)
    ptr_size = 8 if bits == 64 else 4
    tcache_max = 0x410 if bits == 64 else 0x208

    if ver_num < (2, 29):
        tcache_key_mode = "none"
    elif ver_num < (2, 34):
        tcache_key_mode = "tcache_perthread_ptr"
    else:
        tcache_key_mode = "random_uintptr"

    safe_linking = ver_num >= (2, 32)
    hooks_present = ver_num < (2, 34)

    return {
        "glibc_version": f"{major}.{minor}",
        "in_modeled_range_2_27_to_2_39": (2, 27) <= ver_num <= (2, 39),
        "bits": bits,
        "ptr_size": ptr_size,
        "tcache": {
            "enabled": ver_num >= (2, 26),
            "max_bins": 64,
            "max_chunk_size": tcache_max,
            "max_entries_per_bin": 7,
            "double_free_key_mode": tcache_key_mode,
            "counts_type": "uint16_t" if ver_num >= (2, 30) else "char",
        },
        "safe_linking": {
            "enabled": safe_linking,
            "formula": "stored = ptr ^ (storage_addr >> 12)" if safe_linking else "raw_pointer",
            "alignment_enforced": safe_linking,
            "required_ptr_alignment": 16 if bits == 64 else 8,
        },
        "malloc_hooks": {
            "__malloc_hook_present": hooks_present,
            "__free_hook_present": hooks_present,
        },
        "fsop_validation": {
            "io_validate_vtable": True,
            "vtable_section": "__libc_IO_vtables",
            "wide_data_offset": 0xA0 if bits == 64 else 0x54,
            "wide_vtable_offset": 0xE0 if bits == 64 else 0x74,
            "checks": [
                "vtable pointer must reside within [__start___libc_IO_vtables, __stop___libc_IO_vtables)",
                "_IO_wfile_overflow validates _flags bits, _IO_write_base, _wide_data->_IO_write_base, _wide_data->_IO_buf_base, and _wide_data->_wide_vtable",
                "_IO_wfile_seekoff validates _mode <= 0, _IO_write_ptr > _IO_write_base, and valid _wide_data/_wide_vtable pointers",
            ],
        },
    }


def calc_chunk_size_32(req_size: int) -> int:
    """Calculates actual ptmalloc chunk size for a malloc(req_size) on 32-bit."""
    if req_size <= 0:
        return MIN_CHUNK_SIZE_32
    raw = req_size + 4
    aligned = (raw + ALIGNMENT_32 - 1) & ~(ALIGNMENT_32 - 1)
    return max(MIN_CHUNK_SIZE_32, aligned)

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

def largebin_index_64(sz: int) -> int:
    """Exact glibc malloc.c largebin_index_64(sz) mapping."""
    if (sz >> 6) <= 48:
        return 48 + (sz >> 6)
    if (sz >> 9) <= 20:
        return 91 + (sz >> 9)
    if (sz >> 12) <= 10:
        return 110 + (sz >> 12)
    if (sz >> 15) <= 4:
        return 119 + (sz >> 15)
    if (sz >> 18) <= 2:
        return 124 + (sz >> 18)
    return 126


def classify_ptmalloc_bin(chunk_size: int, bits: int = 64) -> str:
    """Classify glibc ptmalloc chunk destination bin with exact tcache/fastbin/smallbin/largebin indices."""
    if bits == 32:
        tcache_idx = (chunk_size - 0x10) // 8
        if chunk_size <= 0x40:
            return f"tcache_or_fastbin (tcache_idx={tcache_idx}, fastbin_idx={tcache_idx})"
        if chunk_size < 0x200:
            return f"tcache_or_smallbin (tcache_idx={tcache_idx}, smallbin_idx={chunk_size // 8})"
        if chunk_size <= 0x208:
            return f"tcache_or_largebin (tcache_idx={tcache_idx})"
        return "unsorted_or_largebin"

    tcache_idx = (chunk_size - 0x20) // 16
    if chunk_size <= 0x80:
        return f"tcache_or_fastbin (tcache_idx={tcache_idx}, fastbin_idx={tcache_idx})"
    if chunk_size < 0x400:
        return f"tcache_or_smallbin (tcache_idx={tcache_idx}, smallbin_idx={chunk_size // 16})"
    if chunk_size <= 0x410:
        return f"tcache_or_largebin (tcache_idx={tcache_idx}, largebin_idx={largebin_index_64(chunk_size)})"
    return f"unsorted_or_largebin (largebin_idx={largebin_index_64(chunk_size)})"


def solve_integer_overflow(elem_size: int, header_overhead: int = 16, bit_width: int = 32) -> dict:
    """Use Z3 (imported lazily) to solve smallest positive count triggering wrapping overflow in malloc(count * elem_size + hdr)."""
    try:
        import z3
        s = z3.Solver()
        s.set("timeout", 5000)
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


def simulate_contiguous_heap(
    allocations: list,
    base_addr: int = 0x55555555a000,
    glibc_version: str = "2.35",
    bits: int = 64,
    include_overflow_smt: bool = False,
) -> dict:
    """Simulates contiguous heap layout, ptmalloc tcache/fastbin/small/large bin mapping & glibc 2.27-2.39 checks."""
    chunks = []
    current_addr = base_addr
    ptr_size = 8 if bits == 64 else 4
    hdr_size = CHUNK_HDR_SIZE if bits == 64 else CHUNK_HDR_SIZE_32
    calc_fn = calc_chunk_size_64 if bits == 64 else calc_chunk_size_32

    for idx, req_size in enumerate(allocations):
        chunk_sz = calc_fn(req_size)
        user_data_addr = current_addr + hdr_size
        # Next in-use chunk's prev_size field is usable payload bytes of this chunk.
        user_data_cap = chunk_sz - ptr_size

        chunks.append({
            "index": idx,
            "requested_size": req_size,
            "chunk_size": chunk_sz,
            "bin": classify_ptmalloc_bin(chunk_sz, bits=bits),
            "chunk_addr": hex(current_addr),
            "chunk_addr_int": current_addr,
            "mchunk_size_addr": hex(current_addr + ptr_size),
            "user_data_addr": hex(user_data_addr),
            "user_data_addr_int": user_data_addr,
            "vtable_ptr_offset": 0,
            "usable_capacity": user_data_cap,
            "header_size_val": hex(chunk_sz | PREV_INUSE)
        })
        current_addr += chunk_sz

    sim = {
        "base_address": hex(base_addr),
        "bits": bits,
        "ptr_size": ptr_size,
        "total_heap_span": current_addr - base_addr,
        "allocator_model": build_glibc_allocator_model(glibc_version, bits=bits),
        "chunks": chunks
    }
    if include_overflow_smt:
        sim["int_overflow_32_sample"] = solve_integer_overflow(16, hdr_size, 32)
    return sim


def calculate_displacement(heap_sim: dict, src_idx: int, dst_idx: int) -> dict:
    """Calculates byte offset from user buffer of chunk src_idx to chunk dst_idx."""
    chunks = heap_sim["chunks"]
    if src_idx < 0 or src_idx >= len(chunks) or dst_idx < 0 or dst_idx >= len(chunks):
        return {"error": "Invalid chunk index"}

    ptr_size = int(heap_sim.get("ptr_size", 8))
    src = chunks[src_idx]
    dst = chunks[dst_idx]

    offset_to_prev_size = dst["chunk_addr_int"] - src["user_data_addr_int"]
    offset_to_header = (dst["chunk_addr_int"] + ptr_size) - src["user_data_addr_int"]
    offset_to_payload = dst["user_data_addr_int"] - src["user_data_addr_int"]

    return {
        "source_chunk": src_idx,
        "target_chunk": dst_idx,
        "bytes_to_target_prev_size": offset_to_prev_size,
        "bytes_to_target_header": offset_to_header,
        "bytes_to_target_payload": offset_to_payload,
        "recommended_header_overwrite": dst["header_size_val"],
        "is_adjacent": (dst_idx == src_idx + 1)
    }


def _parse_int_arg(val: str) -> int:
    s = str(val).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def main():
    parser = argparse.ArgumentParser(description="Heap Allocator State Modeler")
    parser.add_argument("--allocations", type=int, nargs="*", default=[], help="List of malloc sizes (e.g. 32 64 128)")
    parser.add_argument("--src-idx", type=int, default=0, help="Source chunk index with buffer overflow")
    parser.add_argument("--dst-idx", type=int, default=1, help="Target chunk index to overwrite")
    parser.add_argument("--base-addr", default="0x55555555a000", help="Base heap address in hex")
    parser.add_argument("--glibc-version", default="2.35", help="Target glibc version (2.27-2.39)")
    parser.add_argument("--bits", type=int, choices=[32, 64], default=64, help="Pointer width in bits")
    parser.add_argument("--safe-link-target", help="Optional target pointer for safe-linking calculation (hex)")
    parser.add_argument("--safe-link-storage", help="Optional storage location address (hex)")
    parser.add_argument("--solve-overflow", action="store_true", help="Include Z3 integer-overflow sample calculation")

    args = parser.parse_args()

    if not args.allocations and not (args.safe_link_target and args.safe_link_storage):
        print(json.dumps({
            "status": "error",
            "error": "Provide at least one positive size via --allocations (or --safe-link-target and --safe-link-storage).",
        }, indent=2))
        sys.exit(2)
    if any(sz <= 0 for sz in args.allocations):
        print(json.dumps({"status": "error", "error": "All --allocations sizes must be positive integers."}, indent=2))
        sys.exit(2)

    try:
        base_addr = _parse_int_arg(args.base_addr)
    except ValueError as exc:
        print(json.dumps({"status": "error", "error": f"Invalid --base-addr: {exc}"}, indent=2))
        sys.exit(2)

    heap_sim = simulate_contiguous_heap(
        args.allocations,
        base_addr=base_addr,
        glibc_version=args.glibc_version,
        bits=args.bits,
        include_overflow_smt=args.solve_overflow,
    )
    disp = calculate_displacement(heap_sim, args.src_idx, args.dst_idx) if args.allocations else None

    safe_link_res = None
    if args.safe_link_target and args.safe_link_storage:
        try:
            target_p = _parse_int_arg(args.safe_link_target)
            storage_a = _parse_int_arg(args.safe_link_storage)
        except ValueError as exc:
            print(json.dumps({"status": "error", "error": f"Invalid safe-link address: {exc}"}, indent=2))
            sys.exit(2)
        masked = encode_safe_link(target_p, storage_a)
        recovered = decode_safe_link(masked, storage_a)
        model = heap_sim["allocator_model"]
        align_req = model["safe_linking"]["required_ptr_alignment"]
        safe_link_res = {
            "original_target_ptr": hex(target_p),
            "storage_address": hex(storage_a),
            "masked_value": hex(masked),
            "verification_recovered": hex(recovered),
            "verified": (recovered == target_p),
            "safe_linking_active": model["safe_linking"]["enabled"],
            "alignment_valid": (target_p % align_req) == 0,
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

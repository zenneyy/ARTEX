#!/usr/bin/env python3
"""
concolic_engine.py - Autonomous Binary Concolic Execution & Path Constraint Solver
Powered by angr. Inverts branch conditions, explores VEX IR basic blocks,
and synthesizes concrete input bytes that reach guarded target addresses.
"""

import os
import sys
import json
import hashlib
import tempfile
import argparse
import time
from collections import deque

# Process-local SHA256-keyed CFGFast summary cache
_CFG_MEM_CACHE = {}


def _resolve_int_env(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return max(0, int(default))
    try:
        return max(0, int(raw))
    except Exception:
        return max(0, int(default))


def _scale_timeout(base_timeout: int) -> float:
    if base_timeout <= 0:
        return 0.0
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = max(0.1, float(raw)) if raw else 1.0
    except Exception:
        scale = 1.0
    return max(0.5, float(base_timeout) * scale)


def _compute_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1048576)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _cfg_cache_path(binary_sha256: str) -> str:
    cache_dir = (os.environ.get("ARTEX_CFG_CACHE_DIR") or "").strip()
    if not cache_dir:
        cache_dir = os.path.join(tempfile.gettempdir(), "artex_cfg_cache")
    os.makedirs(cache_dir, exist_ok=True)
    return os.path.join(cache_dir, f"{binary_sha256}.cfg.json")


def _resolve_containing_block(addr: int, block_ranges: list | None) -> int:
    """Map an instruction address to its containing CFG basic block start address."""
    if not block_ranges:
        return addr
    for start_a, size_a in block_ranges:
        if start_a <= addr < start_a + max(1, size_a):
            return start_a
    return addr


def compute_cfg_distance_map(cfg_edges: dict, target_addrs: list, block_ranges: list | None = None) -> dict:
    """Compute shortest CFG hop distances from reachable blocks to any target address via reverse BFS."""
    if not cfg_edges or not target_addrs:
        return {}
    rev_adj = {}
    for src, succs in cfg_edges.items():
        src_i = int(src)
        for dst in succs or ():
            dst_i = int(dst)
            rev_adj.setdefault(dst_i, []).append(src_i)

    distances = {}
    queue = deque()
    for t in target_addrs:
        if t is None:
            continue
        t_i = int(t)
        for seed in {t_i, _resolve_containing_block(t_i, block_ranges)}:
            if seed not in distances:
                distances[seed] = 0
                queue.append(seed)

    while queue:
        cur = queue.popleft()
        cur_d = distances[cur]
        for pred in rev_adj.get(cur, ()):
            if pred not in distances:
                distances[pred] = cur_d + 1
                queue.append(pred)
    return distances


def score_state_priority(
    state_addr: int,
    cfg_distances: dict,
    target_addrs: set,
    observed_blocks: set,
    history_len: int = 0,
    loop_hits: int = 0,
    block_start: int | None = None,
) -> tuple:
    """Lower tuple score = higher exploration priority toward target sinks and uncovered frontier blocks."""
    addr_i = int(state_addr)
    blk_i = int(block_start) if block_start is not None else addr_i
    if addr_i in target_addrs or blk_i in target_addrs:
        tier = 0
        dist = 0
    elif addr_i in cfg_distances:
        tier = 1
        dist = int(cfg_distances[addr_i])
    elif blk_i in cfg_distances:
        tier = 1
        dist = int(cfg_distances[blk_i])
    elif addr_i not in observed_blocks:
        tier = 2
        dist = 100000
    else:
        tier = 3
        dist = 200000

    novelty = 0 if addr_i not in observed_blocks else 1
    depth_penalty = min(max(0, int(loop_hits)) * 50 + max(0, int(history_len)), 100000)
    return (tier, dist, novelty, depth_penalty, addr_i)


def prioritize_states(
    states: list,
    cfg_distances: dict,
    target_addrs: set,
    observed_blocks: set,
    max_active: int = 16,
    block_ranges: list | None = None,
) -> tuple:
    """Sort states by CFG distance + frontier novelty, returning (active, deferred)."""
    if not states:
        return [], []
    scored = []
    for st in states:
        addr = int(getattr(st, "addr", 0))
        hist_addrs = ()
        hist = getattr(st, "history", None)
        if hist is not None:
            try:
                hist_addrs = tuple(hist.bbl_addrs)
            except Exception:
                hist_addrs = ()
        loop_hits = hist_addrs.count(addr) if hist_addrs else 0
        blk_start = _resolve_containing_block(addr, block_ranges) if block_ranges else addr
        prio = score_state_priority(
            addr,
            cfg_distances=cfg_distances,
            target_addrs=target_addrs,
            observed_blocks=observed_blocks,
            history_len=len(hist_addrs),
            loop_hits=loop_hits,
            block_start=blk_start,
        )
        scored.append((prio, st))
    scored.sort(key=lambda item: item[0])
    ordered = [item[1] for item in scored]
    if max_active > 0 and len(ordered) > max_active:
        return ordered[:max_active], ordered[max_active:]
    return ordered, []


def _load_or_build_cfg_data(proj, binary_path: str, binary_sha256: str) -> tuple:
    """Return (branch_siblings, conditional_targets, cfg_edges, block_ranges, cache_hit) using SHA256-keyed cache."""
    main_bin = proj.loader.main_object
    cur_base = int(getattr(main_bin, "mapped_base", 0) or 0)

    def _materialize(summary: dict) -> tuple:
        branch_siblings = {}
        conditional_targets = set()
        cfg_edges = {}
        block_ranges = []
        for src_rva_s, succ_rvas in (summary.get("branch_siblings_rva") or {}).items():
            src_addr = cur_base + int(src_rva_s)
            succ_addrs = [cur_base + int(r) for r in succ_rvas]
            branch_siblings[src_addr] = succ_addrs
            conditional_targets.update(succ_addrs)
        for src_rva_s, succ_rvas in (summary.get("cfg_edges_rva") or {}).items():
            src_addr = cur_base + int(src_rva_s)
            cfg_edges[src_addr] = [cur_base + int(r) for r in succ_rvas]
        for r in summary.get("conditional_targets_rva") or []:
            conditional_targets.add(cur_base + int(r))
        for item in summary.get("block_ranges_rva") or []:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                block_ranges.append((cur_base + int(item[0]), int(item[1])))
        return branch_siblings, conditional_targets, cfg_edges, block_ranges

    cached = _CFG_MEM_CACHE.get(binary_sha256)
    if isinstance(cached, dict) and "cfg_edges_rva" in cached:
        bs, ct, ce, br = _materialize(cached)
        return bs, ct, ce, br, True

    cache_file = _cfg_cache_path(binary_sha256)
    if os.path.isfile(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as cf:
                disk_doc = json.load(cf)
            if isinstance(disk_doc, dict) and disk_doc.get("sha256") == binary_sha256 and "cfg_edges_rva" in disk_doc:
                _CFG_MEM_CACHE[binary_sha256] = disk_doc
                bs, ct, ce, br = _materialize(disk_doc)
                return bs, ct, ce, br, True
        except Exception:
            pass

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

    branch_siblings_rva = {}
    conditional_targets_rva = set()
    cfg_edges_rva = {}
    block_ranges_rva = []
    for node in cfg.graph.nodes():
        src_rva = int(node.addr) - cur_base
        node_size = int(getattr(node, "size", 0) or 0)
        if node_size > 0:
            block_ranges_rva.append([src_rva, node_size])
        succs = [s.addr for s in cfg.graph.successors(node)]
        succ_rvas = [int(sa) - cur_base for sa in succs]
        if succ_rvas:
            cfg_edges_rva[str(src_rva)] = succ_rvas
        if len(succs) >= 2:
            branch_siblings_rva[str(src_rva)] = succ_rvas
            conditional_targets_rva.update(succ_rvas)

    summary = {
        "cfg_version": 2,
        "sha256": binary_sha256,
        "binary": os.path.basename(binary_path),
        "branch_siblings_rva": branch_siblings_rva,
        "cfg_edges_rva": cfg_edges_rva,
        "block_ranges_rva": block_ranges_rva,
        "conditional_targets_rva": sorted(conditional_targets_rva),
    }
    _CFG_MEM_CACHE[binary_sha256] = summary
    try:
        tmp_path = f"{cache_file}.{os.getpid()}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as tf:
            json.dump(summary, tf)
        os.replace(tmp_path, cache_file)
    except Exception:
        pass

    bs, ct, ce, br = _materialize(summary)
    return bs, ct, ce, br, False


def _load_or_build_cfg_summary(proj, binary_path: str, binary_sha256: str) -> tuple:
    """Backward-compatible wrapper returning (branch_siblings, conditional_targets, cache_hit)."""
    bs, ct, _, _, hit = _load_or_build_cfg_data(proj, binary_path, binary_sha256)
    return bs, ct, hit


def _parse_addr_value(raw_val):
    if raw_val is None or raw_val == "" or isinstance(raw_val, bool):
        return None
    if isinstance(raw_val, int):
        return raw_val
    s = str(raw_val).strip()
    if not s:
        return None
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        return None


def _rebase_target_addr(proj, raw_val) -> int | None:
    """Resolve an ELF/PE RVA or VA into angr's loaded address space (PIE-aware)."""
    val = _parse_addr_value(raw_val)
    if val is None or val < 0:
        return None
    main_bin = proj.loader.main_object
    mapped_base = int(getattr(main_bin, "mapped_base", 0) or 0)
    min_addr = int(getattr(main_bin, "min_addr", 0) or 0)
    max_addr = int(getattr(main_bin, "max_addr", 0) or 0)
    is_pie = bool(getattr(main_bin, "pic", False))
    span = max(0x10000, max_addr - min_addr)

    if is_pie:
        if val < mapped_base and val < span:
            return mapped_base + val
        if min_addr <= val < max_addr:
            return val
        for rt_base in (0x555555554000, 0x7ff600000000):
            if val >= rt_base and (val - rt_base) < span:
                return mapped_base + (val - rt_base)
        return mapped_base + val if val < 0x10000000 else val

    if min_addr <= val < max_addr:
        return val
    if val < min_addr and (mapped_base + val) < max_addr:
        return mapped_base + val
    return val


def _load_target_sinks(proj, target_sinks_arg: str) -> tuple:
    """Parse interprocedural_taint.py --target-sinks-json schema and resolve PIE-adjusted target addresses."""
    if not target_sinks_arg:
        return [], []
    raw_txt = target_sinks_arg.strip()
    if raw_txt.startswith("{"):
        doc = json.loads(raw_txt)
    else:
        with open(raw_txt, "r", encoding="utf-8") as tf:
            doc = json.load(tf)
    if not isinstance(doc, dict):
        return [], []

    resolved_sinks = []
    seen_addrs = set()
    entries = list(doc.get("target_sinks") or doc.get("candidates") or [])
    entries.sort(key=lambda e: float(e.get("exploitability_score", 0) or 0), reverse=True)

    main_bin = proj.loader.main_object
    for ent in entries:
        if not isinstance(ent, dict):
            continue
        addr = None
        for key in ("rva_hex", "rva", "address"):
            if ent.get(key) not in (None, "", 0):
                addr = _rebase_target_addr(proj, ent.get(key))
                if addr is not None:
                    break
        if addr is None and ent.get("symbol_offset") not in (None, "", 0):
            sym_off = ent.get("symbol_offset")
            addr = _rebase_target_addr(proj, sym_off)
            if addr is None and isinstance(sym_off, str) and "+" in sym_off:
                sym_part, off_part = sym_off.split("+", 1)
                sym_obj = main_bin.get_symbol(sym_part.strip())
                off_val = _parse_addr_value(off_part)
                if sym_obj is not None and off_val is not None:
                    addr = int(sym_obj.rebased_addr) + off_val
        if addr is None:
            candidates_fn = []
            chain = ent.get("call_chain") or []
            if len(chain) >= 2:
                candidates_fn.append(str(chain[-2]))
            candidates_fn.extend([str(ent.get("sink_function") or ""), str(ent.get("source_function") or "")])
            for fn_raw in candidates_fn:
                fn_short = fn_raw.strip().split("::")[-1].split(".")[-1]
                if fn_short:
                    sym = main_bin.get_symbol(fn_short)
                    if sym is not None:
                        addr = int(sym.rebased_addr)
                        break
        if addr is not None:
            resolved_sinks.append({
                "candidate_id": ent.get("candidate_id", ""),
                "vuln_class": ent.get("vuln_class", ""),
                "sink_function": ent.get("sink_function", ""),
                "exploitability_score": ent.get("exploitability_score", 0),
                "resolved_addr": hex(addr),
                "resolved_addr_int": addr,
            })
            seen_addrs.add(addr)

    prioritized_addrs = [s["resolved_addr_int"] for s in resolved_sinks]
    for extra_key in ("sink_rvas", "frontier_blocks", "uncovered_frontier_blocks"):
        for item in doc.get(extra_key) or []:
            addr = _rebase_target_addr(proj, item)
            if addr is not None and addr not in seen_addrs:
                seen_addrs.add(addr)
                prioritized_addrs.append(addr)

    return resolved_sinks, prioritized_addrs


def _install_jni_env_stubs(proj, angr, buf_addr: int, buf_len: int) -> tuple:
    """Allocate realistic JNIEnv + vtable stubs in angr memory so JNI calls do not fault on 0x1."""
    ptr_bytes = proj.arch.bytes
    endness = "big" if getattr(proj.arch, "memory_endness", "") == "Iend_BE" else "little"
    jni_env_ptr = 0x600000
    jni_vtable_ptr = 0x601000
    jobject_ptr = 0x602000
    jbytearray_ptr = 0x603000
    stub_base = 0x604000

    class _JniRetBuf(angr.SimProcedure):
        def run(self):
            return buf_addr

    class _JniRetLen(angr.SimProcedure):
        def run(self):
            return buf_len

    class _JniRetZero(angr.SimProcedure):
        def run(self):
            return 0

    ret_buf_slots = {169, 184}  # GetStringUTFChars, GetByteArrayElements
    ret_len_slots = {168, 171}  # GetStringUTFLength, GetArrayLength
    vtable_slots = 240
    slot_blobs = bytearray()
    for idx in range(vtable_slots):
        stub_addr = stub_base + idx * 8
        slot_blobs.extend(stub_addr.to_bytes(ptr_bytes, endness))
        if idx in ret_buf_slots:
            proj.hook(stub_addr, _JniRetBuf())
        elif idx in ret_len_slots:
            proj.hook(stub_addr, _JniRetLen())
        else:
            proj.hook(stub_addr, _JniRetZero())

    return (jni_env_ptr, jni_vtable_ptr, jobject_ptr, jbytearray_ptr, bytes(slot_blobs), ptr_bytes, endness)


def _configure_libc_limits(st, input_bytes: int):
    try:
        st.libc.max_symbolic_strstr = max(32, int(input_bytes or 0))
        st.libc.buf_symbolic_bytes = max(64, int(input_bytes or 0))
    except Exception:
        pass
    return st


def _make_channel_state(proj, angr, sym_input, channel: str, func_name: str = ""):
    """Create an angr entry_state (or call_state for ET_DYN shared libraries / JNI exports)."""
    opts = {
        angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
        angr.options.SIMPLIFY_EXPRS,
    }
    buf_len = len(sym_input) // 8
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
            if ch == "jni":
                env_p, vt_p, obj_p, arr_p, vt_blob, ptr_b, endn = _install_jni_env_stubs(proj, angr, buf_addr, buf_len)
                st = proj.factory.call_state(target_addr, env_p, obj_p, arr_p, buf_len, add_options=opts)
                st.memory.store(env_p, vt_p.to_bytes(ptr_b, endn))
                st.memory.store(vt_p, vt_blob)
                st.memory.store(buf_addr, sym_input)
                return _configure_libc_limits(st, buf_len)
            st = proj.factory.call_state(target_addr, buf_addr, buf_len, add_options=opts)
            st.memory.store(buf_addr, sym_input)
            return _configure_libc_limits(st, buf_len)
    if ch == "argv":
        return _configure_libc_limits(proj.factory.entry_state(args=[proj.filename, sym_input], add_options=opts), buf_len)
    if ch == "file":
        sym_path = "/tmp/artex_sym_input"
        simfile = angr.SimFile(sym_path, content=sym_input)
        return _configure_libc_limits(proj.factory.entry_state(
            args=[proj.filename, sym_path],
            fs={sym_path: simfile},
            add_options=opts,
        ), buf_len)
    if ch == "env":
        return _configure_libc_limits(proj.factory.entry_state(
            args=[proj.filename],
            env={"FUZZ_INPUT": sym_input, "ARTEX_INPUT": sym_input, "QUERY_STRING": sym_input},
            add_options=opts,
        ), buf_len)
    return _configure_libc_limits(proj.factory.entry_state(stdin=sym_input, add_options=opts), buf_len)


def _build_custom_libc_simprocs(angr, libc_procs: dict) -> dict:
    """Build custom SimProcedures for sscanf (preserving literal prefixes) and strtoul."""
    claripy = getattr(angr, "claripy", None)
    if claripy is None:
        import claripy
    scanf_parser = libc_procs.get("ScanfFormatParser") or angr.SimProcedure
    strtol_cls = libc_procs.get("strtol")

    class _StrtoulSimProc(angr.SimProcedure):
        def run(self, nptr, endptr, base):
            if strtol_cls is None:
                return 0
            if self.state.solver.symbolic(base):
                base_val = self.state.solver.eval(base)
                self.state.add_constraints(base == base_val)
            else:
                base_val = self.state.solver.eval(base)
            if base_val == 0:
                expr, value, num_bytes = strtol_cls.strtol_inner_auto(nptr, self.state, self.state.memory, False)
            else:
                expr, value, num_bytes = strtol_cls.strtol_inner(nptr, self.state, self.state.memory, base_val, False)
            self.state.memory.store(
                endptr, nptr + num_bytes, condition=(endptr != 0), endness=self.state.arch.memory_endness
            )
            return claripy.If(expr, value, 0)

    class _SscanfSimProc(scanf_parser):
        def run(self, data, fmt):
            if strtol_cls is None or not hasattr(self, "_parse"):
                orig = libc_procs.get("sscanf")
                return self.inline_call(orig, data, fmt).ret_expr if orig is not None else 0

            fmt_str = self._parse(fmt)
            region = self.state.memory
            position = data
            bits = self.state.arch.bits
            matched = claripy.BVV(0, 32)
            active_ok = claripy.true()

            for component in fmt_str.components:
                if isinstance(component, bytes):
                    lit = component
                    if not lit:
                        continue
                    if lit.isspace():
                        # Advance past a concrete whitespace byte if present
                        ch0 = region.load(position, 1)
                        is_ws = claripy.Or(ch0 == ord(" "), ch0 == ord("\t"), ch0 == ord("\n"), ch0 == ord("\r"))
                        position = claripy.If(is_ws, position + 1, position)
                        continue
                    lit_bytes = region.load(position, len(lit))
                    active_ok = claripy.And(active_ok, lit_bytes == claripy.BVV(lit))
                    position = position + len(lit)
                    continue

                fmt_spec = component
                try:
                    dest = self.va_arg("void*")
                except Exception:
                    dest = None

                if fmt_spec.spec_type == b"s":
                    max_str_len = getattr(self.state.libc, "max_str_len", 128)
                    max_sym_bytes = getattr(self.state.libc, "buf_symbolic_bytes", 64)
                    if fmt_spec.length_spec is not None:
                        max_str_len = fmt_spec.length_spec
                        max_sym_bytes = fmt_spec.length_spec
                    result, _, _ = region.find(
                        position,
                        claripy.BVV(b"\x00"),
                        max_str_len,
                        max_symbolic_bytes=max_sym_bytes,
                        default=claripy.BVV(position + max_str_len, bits),
                    )
                    length = self.state.solver.max_int(result - position)
                    src_str = region.load(position, length)
                    if dest is not None:
                        region.store(dest, src_str)
                        region.store(dest + length, claripy.BVV(0, 8))
                    position = position + length
                    matched = claripy.If(active_ok, matched + 1, matched)
                elif fmt_spec.spec_type in (b"d", b"i", b"u", b"o", b"x", b"X", b"p"):
                    if fmt_spec.spec_type in (b"x", b"X", b"p"):
                        base = 16
                    elif fmt_spec.spec_type == b"o":
                        base = 8
                    else:
                        base = 10
                    signed = fmt_spec.spec_type in (b"d", b"i")
                    if fmt_spec.spec_type == b"i":
                        status, val, num_bytes = strtol_cls.strtol_inner_auto(
                            position, self.state, region, signed, read_length=fmt_spec.length_spec
                        )
                    else:
                        status, val, num_bytes = strtol_cls.strtol_inner(
                            position, self.state, region, base, signed, read_length=fmt_spec.length_spec
                        )
                    active_ok = claripy.And(active_ok, status)
                    if dest is not None:
                        extracted = claripy.Extract(fmt_spec.size * 8 - 1, 0, val)
                        old_val = region.load(dest, fmt_spec.size, endness=self.state.arch.memory_endness)
                        region.store(
                            dest,
                            claripy.If(active_ok, extracted, old_val),
                            size=fmt_spec.size,
                            endness=self.state.arch.memory_endness,
                        )
                    position = position + num_bytes
                    matched = claripy.If(active_ok, matched + 1, matched)
                elif fmt_spec.spec_type == b"c":
                    ch = region.load(position, 1)
                    if dest is not None:
                        old_c = region.load(dest, 1)
                        region.store(dest, claripy.If(active_ok, ch, old_c))
                    position = position + 1
                    matched = claripy.If(active_ok, matched + 1, matched)

            return matched

    return {"sscanf": _SscanfSimProc, "strtoul": _StrtoulSimProc}


def _build_std_string_simprocs(angr, libc_procs: dict) -> dict:
    """Build symbolic angr.SimProcedure handlers for common C++ std::string methods."""
    claripy = getattr(angr, "claripy", None)
    if claripy is None:
        import claripy
    strlen_proc = libc_procs.get("strlen")
    strcmp_proc = libc_procs.get("strcmp")
    strstr_proc = libc_procs.get("strstr")
    memcpy_proc = libc_procs.get("memcpy")

    class _FgetsChk(angr.SimProcedure):
        def run(self, s, size, buflen, stream):
            fgets_proc = libc_procs.get("fgets")
            if fgets_proc is None:
                return 0
            return self.inline_call(fgets_proc, s, size, stream).ret_expr

    class _StdStringCtorCStr(angr.SimProcedure):
        def run(self, this_ptr, cstr_ptr, _alloc=None):
            ptr_bytes = self.state.arch.bytes
            if strlen_proc is not None:
                slen = self.inline_call(strlen_proc, cstr_ptr).ret_expr
            else:
                slen = claripy.BVV(0, self.state.arch.bits)
            try:
                max_len = min(int(self.state.solver.max_int(slen)), 255)
            except Exception:
                max_len = 64
            copy_len = max(1, max_len + 1)
            if copy_len <= 16:
                buf_ptr = this_ptr + 2 * ptr_bytes
            else:
                buf_ptr = self.state.heap._malloc(copy_len)
            if memcpy_proc is not None:
                self.inline_call(memcpy_proc, buf_ptr, cstr_ptr, copy_len)
            self.state.memory.store(this_ptr, buf_ptr, endness=self.state.arch.memory_endness)
            self.state.memory.store(this_ptr + ptr_bytes, slen, endness=self.state.arch.memory_endness)
            return this_ptr

    class _StdStringAssignCStr(angr.SimProcedure):
        def run(self, this_ptr, cstr_ptr):
            return self.inline_call(_StdStringCtorCStr, this_ptr, cstr_ptr).ret_expr

    class _StdStringCStr(angr.SimProcedure):
        def run(self, this_ptr):
            return self.state.mem[this_ptr].uintptr_t.resolved

    class _StdStringSize(angr.SimProcedure):
        def run(self, this_ptr):
            ptr_bytes = self.state.arch.bytes
            return self.state.mem[this_ptr + ptr_bytes].size_t.resolved

    class _StdStringEmpty(angr.SimProcedure):
        def run(self, this_ptr):
            ptr_bytes = self.state.arch.bytes
            slen = self.state.mem[this_ptr + ptr_bytes].size_t.resolved
            return claripy.If(slen == 0, claripy.BVV(1, self.state.arch.bits), claripy.BVV(0, self.state.arch.bits))

    class _StdStringCompareCStr(angr.SimProcedure):
        def run(self, this_ptr, rhs_ptr):
            m_p = self.state.mem[this_ptr].uintptr_t.resolved
            if strcmp_proc is None:
                return 0
            return self.inline_call(strcmp_proc, m_p, rhs_ptr).ret_expr

    class _StdStringCompareObj(angr.SimProcedure):
        def run(self, this_ptr, other_ptr):
            lhs_p = self.state.mem[this_ptr].uintptr_t.resolved
            rhs_p = self.state.mem[other_ptr].uintptr_t.resolved
            if strcmp_proc is None:
                return 0
            return self.inline_call(strcmp_proc, lhs_p, rhs_p).ret_expr

    class _StdStringEqCStr(angr.SimProcedure):
        def run(self, lhs_ptr, rhs_ptr):
            m_p = self.state.mem[lhs_ptr].uintptr_t.resolved
            if strcmp_proc is None:
                return 0
            cmp_res = self.inline_call(strcmp_proc, m_p, rhs_ptr).ret_expr
            return claripy.If(cmp_res == 0, claripy.BVV(1, self.state.arch.bits), claripy.BVV(0, self.state.arch.bits))

    class _StdStringNeCStr(angr.SimProcedure):
        def run(self, lhs_ptr, rhs_ptr):
            m_p = self.state.mem[lhs_ptr].uintptr_t.resolved
            if strcmp_proc is None:
                return 1
            cmp_res = self.inline_call(strcmp_proc, m_p, rhs_ptr).ret_expr
            return claripy.If(cmp_res != 0, claripy.BVV(1, self.state.arch.bits), claripy.BVV(0, self.state.arch.bits))

    class _StdStringFindCStr(angr.SimProcedure):
        def run(self, this_ptr, needle_ptr, pos=0):
            m_p = self.state.mem[this_ptr].uintptr_t.resolved
            if strstr_proc is None:
                return (1 << self.state.arch.bits) - 1
            pos_bv = pos if hasattr(pos, "size") else claripy.BVV(int(pos or 0), self.state.arch.bits)
            found_ptr = self.inline_call(strstr_proc, m_p + pos_bv, needle_ptr).ret_expr
            npos = claripy.BVV((1 << self.state.arch.bits) - 1, self.state.arch.bits)
            return claripy.If(found_ptr == 0, npos, found_ptr - m_p)

    class _StdStringFindCStrN(angr.SimProcedure):
        def run(self, this_ptr, needle_ptr, pos, count):
            m_p = self.state.mem[this_ptr].uintptr_t.resolved
            npos = claripy.BVV((1 << self.state.arch.bits) - 1, self.state.arch.bits)
            if strstr_proc is None:
                return npos
            pos_bv = pos if hasattr(pos, "size") else claripy.BVV(int(pos or 0), self.state.arch.bits)
            try:
                cnt = int(self.state.solver.eval(count))
            except Exception:
                cnt = 0
            if cnt > 0 and cnt <= 64 and not self.state.solver.symbolic(count):
                needle_bytes = self.state.memory.load(needle_ptr, cnt)
                slen = self.state.mem[this_ptr + self.state.arch.bytes].size_t.resolved
                try:
                    max_hay = min(max(1, int(self.state.solver.max_int(slen))), 128)
                except Exception:
                    max_hay = 64
                r, c, _ = self.state.memory.find(
                    m_p + pos_bv,
                    needle_bytes,
                    max_hay,
                    max_symbolic_bytes=max(32, max_hay),
                    default=0,
                )
                self.state.add_constraints(*c)
                return claripy.If(r == 0, npos, r - m_p)
            found_ptr = self.inline_call(strstr_proc, m_p + pos_bv, needle_ptr).ret_expr
            return claripy.If(found_ptr == 0, npos, found_ptr - m_p)

    class _StdStringDtor(angr.SimProcedure):
        def run(self, this_ptr):
            return 0

    return {
        "__fgets_chk": _FgetsChk,
        "ctor_cstr": _StdStringCtorCStr,
        "assign_cstr": _StdStringAssignCStr,
        "c_str": _StdStringCStr,
        "size": _StdStringSize,
        "empty": _StdStringEmpty,
        "compare_cstr": _StdStringCompareCStr,
        "compare_obj": _StdStringCompareObj,
        "eq_cstr": _StdStringEqCStr,
        "ne_cstr": _StdStringNeCStr,
        "find_cstr": _StdStringFindCStr,
        "find_cstr_n": _StdStringFindCStrN,
        "dtor": _StdStringDtor,
    }


def _hook_symbol_if_present(proj, sym_name: str, proc_obj, installed: list) -> bool:
    try:
        if proj.loader.find_symbol(sym_name) is not None:
            proj.hook_symbol(sym_name, proc_obj)
            installed.append(sym_name)
            return True
    except Exception:
        pass
    return False


def _install_driller_simprocs(proj, angr) -> list:
    """Install symbolic SimProcedures on libc, POSIX I/O, and C++ std::string routines."""
    installed = []
    try:
        all_procs = getattr(angr, "SIM_PROCEDURES", {}) or {}
        libc_procs = all_procs.get("libc", {}) or {}
        posix_procs = all_procs.get("posix", {}) or {}

        custom_libc = _build_custom_libc_simprocs(angr, libc_procs)

        libc_syms = (
            "strcmp", "strncmp", "memcmp", "strlen", "strnlen", "strchr", "strchrnul",
            "strtol", "atoi", "atol", "strstr", "memchr", "memrchr",
            "fgets", "fread", "strcpy", "strncpy", "memcpy", "memmove", "memset",
            "malloc", "calloc", "realloc", "free",
        )
        for sym_name in libc_syms:
            if sym_name in libc_procs:
                _hook_symbol_if_present(proj, sym_name, libc_procs[sym_name](), installed)

        _hook_symbol_if_present(proj, "sscanf", custom_libc["sscanf"](), installed)
        _hook_symbol_if_present(proj, "strtoul", custom_libc["strtoul"](), installed)

        posix_syms = ("read", "getenv", "recv", "recvfrom", "strcasecmp", "strncasecmp", "strdup", "strndup")
        for sym_name in posix_syms:
            if sym_name in posix_procs:
                _hook_symbol_if_present(proj, sym_name, posix_procs[sym_name](), installed)

        aliases = {
            "__isoc99_sscanf": custom_libc["sscanf"],
            "__isoc23_sscanf": custom_libc["sscanf"],
            "__isoc23_strtoul": custom_libc["strtoul"],
            "__isoc99_strtoul": custom_libc["strtoul"],
            "__isoc23_strtol": libc_procs.get("strtol"),
            "__memcpy_chk": libc_procs.get("__memcpy_chk") or libc_procs.get("memcpy"),
            "__strcpy_chk": libc_procs.get("__strcpy_chk") or libc_procs.get("strcpy"),
            "__strncpy_chk": libc_procs.get("__strncpy_chk") or libc_procs.get("strncpy"),
            "_Znwm": libc_procs.get("malloc"),
            "_Znwj": libc_procs.get("malloc"),
            "_Znam": libc_procs.get("malloc"),
            "_Znaj": libc_procs.get("malloc"),
            "_ZdlPv": libc_procs.get("free"),
            "_ZdlPvm": libc_procs.get("free"),
            "_ZdlPvj": libc_procs.get("free"),
            "_ZdaPv": libc_procs.get("free"),
            "_ZdaPvm": libc_procs.get("free"),
        }
        for sym_name, proc_cls in aliases.items():
            if proc_cls is not None:
                _hook_symbol_if_present(proj, sym_name, proc_cls(), installed)

        std_procs = _build_std_string_simprocs(angr, libc_procs)
        _hook_symbol_if_present(proj, "__fgets_chk", std_procs["__fgets_chk"](), installed)

        std_exact = {
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1EPKcRKS3_": "ctor_cstr",
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2EPKcRKS3_": "ctor_cstr",
            "_ZNSsC1EPKcRKSaIcE": "ctor_cstr",
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEaSEPKc": "assign_cstr",
            "_ZNSsaSEPKc": "assign_cstr",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE5c_strEv": "c_str",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4dataEv": "c_str",
            "_ZNKSs5c_strEv": "c_str",
            "_ZNKSs4dataEv": "c_str",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv": "size",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6lengthEv": "size",
            "_ZNKSs4sizeEv": "size",
            "_ZNKSs6lengthEv": "size",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE5emptyEv": "empty",
            "_ZNKSs5emptyEv": "empty",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7compareEPKc": "compare_cstr",
            "_ZNKSs7compareEPKc": "compare_cstr",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7compareERKS4_": "compare_obj",
            "_ZSteqIcSt11char_traitsIcESaIcEEbRKNSt7__cxx1112basic_stringIT_T0_T1_EEPKS5_": "eq_cstr",
            "_ZStneIcSt11char_traitsIcESaIcEEbRKNSt7__cxx1112basic_stringIT_T0_T1_EEPKS5_": "ne_cstr",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEPKcm": "find_cstr",
            "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEPKcj": "find_cstr",
            "_ZNKSs4findEPKcm": "find_cstr",
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev": "dtor",
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev": "dtor",
            "_ZNSsD1Ev": "dtor",
        }
        for sym_name, proc_key in std_exact.items():
            _hook_symbol_if_present(proj, sym_name, std_procs[proc_key](), installed)

        # Match any additional mangled std::string / basic_string symbols in loaded objects
        hooked_set = set(installed)
        for sym in getattr(proj.loader.main_object, "symbols", ()) or ():
            sname = getattr(sym, "name", "") or ""
            if not sname or sname in hooked_set or "basic_string" not in sname:
                continue
            proc_key = None
            if "7compareEPKc" in sname:
                proc_key = "compare_cstr"
            elif "4findEPKcmm" in sname or "4findEPKcmj" in sname or "4findEPKcjj" in sname:
                proc_key = "find_cstr_n"
            elif "4findEPKc" in sname:
                proc_key = "find_cstr"
            elif "5c_strEv" in sname or "4dataEv" in sname:
                proc_key = "c_str"
            elif "4sizeEv" in sname or "6lengthEv" in sname:
                proc_key = "size"
            elif "5emptyEv" in sname:
                proc_key = "empty"
            elif sname.startswith("_ZSteq") and "PKc" in sname:
                proc_key = "eq_cstr"
            elif sname.startswith("_ZStne") and "PKc" in sname:
                proc_key = "ne_cstr"
            if proc_key and _hook_symbol_if_present(proj, sname, std_procs[proc_key](), installed):
                hooked_set.add(sname)
    except Exception:
        pass
    return installed


def _load_coverage_bitmap(proj, coverage_bitmap_path: str) -> tuple:
    """Parse coverage_bitmap_engine JSON into (covered_addrs_set, frontier_addrs_list)."""
    covered = set()
    frontier = []
    if not coverage_bitmap_path or not os.path.isfile(coverage_bitmap_path):
        return covered, frontier
    try:
        with open(coverage_bitmap_path, "r", encoding="utf-8") as bf:
            bm_doc = json.load(bf)
        if not isinstance(bm_doc, dict):
            return covered, frontier
        for pc_s in bm_doc.get("covered_pcs", []) or []:
            addr_i = _rebase_target_addr(proj, pc_s)
            if addr_i is not None:
                covered.add(addr_i)
        for fb_s in bm_doc.get("frontier_blocks", []) or bm_doc.get("uncovered_frontier_blocks", []) or []:
            addr_i = _rebase_target_addr(proj, fb_s)
            if addr_i is not None and addr_i not in covered and addr_i not in frontier:
                frontier.append(addr_i)
    except Exception:
        pass
    return covered, frontier


def _block_contains_target(st, target_set: set) -> int | None:
    try:
        insn_addrs = st.block().instruction_addrs
        for a in insn_addrs:
            if int(a) in target_set:
                return int(a)
    except Exception:
        pass
    return None


def _explore_cfg_guided(
    proj,
    initial_state,
    target_addrs: list,
    avoid_addrs: list,
    cfg_distances: dict,
    block_ranges: list,
    observed_blocks: set,
    deadline: float | None,
    max_active: int = 16,
    max_found: int = 1,
) -> tuple:
    """CFG-distance-guided symbolic exploration avoiding blind DFS state explosion."""
    simgr = proj.factory.simulation_manager(initial_state)
    target_set = {int(a) for a in (target_addrs or ()) if a is not None}
    avoid_set = {int(a) for a in (avoid_addrs or ()) if a is not None}
    target_blocks = {_resolve_containing_block(a, block_ranges) for a in target_set}
    found = []
    deferred = []
    timed_out = False

    while len(found) < max_found:
        if deadline is not None and time.time() >= deadline:
            timed_out = True
            break

        if not simgr.active and deferred:
            refill_n = max(1, (max_active // 2) if max_active > 0 else len(deferred))
            simgr.stashes["active"] = deferred[:refill_n]
            deferred = deferred[refill_n:]

        if not simgr.active:
            break

        candidates = []
        for st in simgr.active:
            addr_i = int(st.addr)
            if addr_i in avoid_set:
                continue
            observed_blocks.add(addr_i)
            hit_addr = addr_i if addr_i in target_set else (
                _block_contains_target(st, target_set) if addr_i in target_blocks else None
            )
            if hit_addr is not None:
                try:
                    if st.solver.satisfiable():
                        found.append((st, hit_addr))
                        if len(found) >= max_found:
                            break
                        continue
                except Exception:
                    continue
            candidates.append(st)

        if len(found) >= max_found:
            break

        if not candidates:
            simgr.stashes["active"] = []
            continue

        active, extra = prioritize_states(
            candidates,
            cfg_distances=cfg_distances,
            target_addrs=target_set,
            observed_blocks=observed_blocks,
            max_active=max_active,
            block_ranges=block_ranges,
        )
        if extra:
            deferred.extend(extra)
            if len(deferred) > 256:
                deferred, _ = prioritize_states(
                    deferred,
                    cfg_distances=cfg_distances,
                    target_addrs=target_set,
                    observed_blocks=observed_blocks,
                    max_active=256,
                    block_ranges=block_ranges,
                )

        simgr.stashes["active"] = active
        simgr.step()
        simgr.stashes["unsat"] = []

    return found, timed_out, simgr


def _emit_corpus_candidate(concrete_bytes: bytes, out_dir: str, reached_addr: int, vuln_class: str = "") -> dict:
    digest = hashlib.sha256(concrete_bytes).hexdigest()
    cand = {
        "sha256": digest,
        "length": len(concrete_bytes),
        "payload_hex": concrete_bytes.hex(),
        "reached_addr": hex(reached_addr),
        "vuln_class": vuln_class,
    }
    if out_dir:
        abs_out = os.path.abspath(out_dir)
        os.makedirs(abs_out, exist_ok=True)
        out_path = os.path.join(abs_out, f"concolic_{digest[:16]}.bin")
        with open(out_path, "wb") as f:
            f.write(concrete_bytes)
        cand["file"] = out_path
    return cand


def solve_concolic_path(
    binary_path: str,
    find_addr: int,
    avoid_addrs: list,
    input_size: int,
    timeout: int,
    out_file: str = None,
    channel: str = "stdin",
    func_name: str = "",
    out_dir: str = "",
    vuln_class: str = "",
    coverage_bitmap_path: str = "",
) -> dict:
    """Uses angr with CFG-distance-guided prioritization to reach find_addr."""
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
    eff_timeout = _scale_timeout(timeout)
    max_active_states = _resolve_int_env("ARTEX_CONCOLIC_MAX_ACTIVE", 16)
    try:
        binary_sha256 = _compute_file_sha256(binary_path)
        proj = angr.Project(binary_path, auto_load_libs=False)
        simprocs_installed = _install_driller_simprocs(proj, angr)
        _, _, cfg_edges, block_ranges, cfg_cache_hit = _load_or_build_cfg_data(proj, binary_path, binary_sha256)
        observed_blocks, frontier_blocks = _load_coverage_bitmap(proj, coverage_bitmap_path)
        cfg_targets = [find_addr] + [fb for fb in frontier_blocks if fb != find_addr]
        cfg_distances = compute_cfg_distance_map(cfg_edges, cfg_targets, block_ranges=block_ranges)

        sym_input = claripy.BVS("sym_input", input_size * 8)
        state = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
        deadline = (start_time + eff_timeout) if eff_timeout > 0 else None

        found_pairs, timed_out, simgr = _explore_cfg_guided(
            proj,
            state,
            target_addrs=[find_addr],
            avoid_addrs=avoid_addrs,
            cfg_distances=cfg_distances,
            block_ranges=block_ranges,
            observed_blocks=observed_blocks,
            deadline=deadline,
            max_active=max_active_states,
            max_found=1,
        )
        duration = round(time.time() - start_time, 2)

        if found_pairs:
            found_state, reached_addr = found_pairs[0]
            concrete_bytes = found_state.solver.eval(sym_input, cast_to=bytes)
            payload_hex = concrete_bytes.hex()
            payload_repr = repr(concrete_bytes)

            if out_file:
                out_p = os.path.abspath(out_file)
                os.makedirs(os.path.dirname(out_p), exist_ok=True)
                with open(out_p, "wb") as f:
                    f.write(concrete_bytes)

            cand = _emit_corpus_candidate(concrete_bytes, out_dir, reached_addr, vuln_class=vuln_class)
            return {
                "status": "success",
                "binary": os.path.abspath(binary_path),
                "find_address": hex(find_addr),
                "avoid_addresses": [hex(a) for a in avoid_addrs],
                "duration_seconds": duration,
                "timed_out": False,
                "cfg_guided": True,
                "cfg_cache_hit": cfg_cache_hit,
                "simprocs_installed": simprocs_installed,
                "payload_length": len(concrete_bytes),
                "payload_hex": payload_hex,
                "payload_repr": payload_repr,
                "out_file": os.path.abspath(out_file) if out_file else None,
                "corpus_candidates": [cand],
            }

        return {
            "status": "timeout" if timed_out else "unreachable",
            "timed_out": timed_out,
            "binary": os.path.abspath(binary_path),
            "find_address": hex(find_addr),
            "duration_seconds": duration,
            "cfg_guided": True,
            "cfg_cache_hit": cfg_cache_hit,
            "simprocs_installed": simprocs_installed,
            "errored_states": len(simgr.errored),
            "message": (
                "Concolic exploration timed out before reaching target address."
                if timed_out
                else "Target address was not reached within path constraints."
            ),
        }

    except Exception as e:
        return {
            "status": "error",
            "message": f"Concolic exploration exception: {str(e)}"
        }


def solve_target_sinks(
    binary_path: str,
    target_sinks_path: str,
    avoid_addrs: list,
    input_size: int,
    timeout: int,
    out_file: str = None,
    out_dir: str = "",
    channel: str = "stdin",
    func_name: str = "",
    coverage_bitmap_path: str = "",
) -> dict:
    """Solve concrete inputs reaching taint-identified target sinks using CFG-distance prioritization."""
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

    start_time = time.time()
    eff_timeout = _scale_timeout(timeout)
    max_active_states = _resolve_int_env("ARTEX_CONCOLIC_MAX_ACTIVE", 16)
    try:
        binary_sha256 = _compute_file_sha256(binary_path)
        proj = angr.Project(binary_path, auto_load_libs=False)
        simprocs_installed = _install_driller_simprocs(proj, angr)
        resolved_sinks, sink_addrs = _load_target_sinks(proj, target_sinks_arg=target_sinks_path)
        _, _, cfg_edges, block_ranges, cfg_cache_hit = _load_or_build_cfg_data(proj, binary_path, binary_sha256)
        observed_blocks, frontier_blocks = _load_coverage_bitmap(proj, coverage_bitmap_path)
    except Exception as exc:
        return {"status": "error", "message": f"Failed loading target sinks: {exc}"}

    all_targets = list(sink_addrs)
    for fb in frontier_blocks:
        if fb not in all_targets:
            all_targets.append(fb)

    if not all_targets:
        return {
            "status": "unreachable",
            "binary": os.path.abspath(binary_path),
            "target_sinks_resolved": resolved_sinks,
            "message": "No target sink addresses could be resolved in binary.",
        }

    sink_meta_by_addr = {s["resolved_addr_int"]: s for s in resolved_sinks}
    corpus_candidates = []
    seen_hashes = set()
    first_payload_hex = ""
    first_payload_repr = ""
    any_timed_out = False

    per_sink_budget = max(3.0, (eff_timeout if eff_timeout > 0 else 60.0) / max(1, min(len(all_targets), 6)))
    for addr in all_targets:
        if eff_timeout > 0 and (time.time() - start_time) >= eff_timeout:
            any_timed_out = True
            break
        cfg_distances = compute_cfg_distance_map(cfg_edges, [addr], block_ranges=block_ranges)
        sym_input = claripy.BVS("sym_input", input_size * 8)
        state = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
        sink_deadline = time.time() + per_sink_budget
        if eff_timeout > 0:
            sink_deadline = min(sink_deadline, start_time + eff_timeout)

        found_pairs, timed_out_here, _ = _explore_cfg_guided(
            proj,
            state,
            target_addrs=[addr],
            avoid_addrs=avoid_addrs,
            cfg_distances=cfg_distances,
            block_ranges=block_ranges,
            observed_blocks=observed_blocks,
            deadline=sink_deadline,
            max_active=max_active_states,
            max_found=1,
        )
        if timed_out_here and not found_pairs:
            any_timed_out = True
        if found_pairs:
            found_state, reached_addr = found_pairs[0]
            concrete_bytes = found_state.solver.eval(sym_input, cast_to=bytes)
            digest = hashlib.sha256(concrete_bytes).hexdigest()
            if digest not in seen_hashes:
                seen_hashes.add(digest)
                if not first_payload_hex:
                    first_payload_hex = concrete_bytes.hex()
                    first_payload_repr = repr(concrete_bytes)
                    if out_file:
                        out_p = os.path.abspath(out_file)
                        os.makedirs(os.path.dirname(out_p), exist_ok=True)
                        with open(out_p, "wb") as f:
                            f.write(concrete_bytes)
                vclass = (sink_meta_by_addr.get(addr) or {}).get("vuln_class", "")
                corpus_candidates.append(_emit_corpus_candidate(concrete_bytes, out_dir, reached_addr, vuln_class=vclass))

    return {
        "status": "success" if corpus_candidates else ("timeout" if any_timed_out else "unreachable"),
        "mode": "target_sinks",
        "timed_out": any_timed_out and not corpus_candidates,
        "binary": os.path.abspath(binary_path),
        "cfg_guided": True,
        "cfg_cache_hit": cfg_cache_hit,
        "simprocs_installed": simprocs_installed,
        "target_sinks_resolved": resolved_sinks,
        "frontier_blocks_count": len(frontier_blocks),
        "payload_hex": first_payload_hex,
        "payload_repr": first_payload_repr,
        "out_file": os.path.abspath(out_file) if (out_file and first_payload_hex) else None,
        "corpus_candidates": corpus_candidates,
        "duration_seconds": round(time.time() - start_time, 2),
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
    target_sinks_path: str = "",
) -> dict:
    """Driller-style concolic frontier exploration with SHA256 CFG caching and CFG-distance prioritization."""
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
    eff_timeout = _scale_timeout(timeout)
    seed_read_limit = _resolve_int_env("ARTEX_TRUNCATE_LIMIT", 65536)
    max_active_states = _resolve_int_env("ARTEX_CONCOLIC_MAX_ACTIVE", 16)

    try:
        binary_sha256 = _compute_file_sha256(binary_path)
        proj = angr.Project(binary_path, auto_load_libs=False)
        simprocs_installed = _install_driller_simprocs(proj, angr)
        branch_siblings, conditional_targets, cfg_edges, block_ranges, cfg_cache_hit = _load_or_build_cfg_data(
            proj, binary_path, binary_sha256
        )

        seed_files = sorted(
            f for f in os.listdir(abs_corpus)
            if os.path.isfile(os.path.join(abs_corpus, f))
        )
        if max_seeds > 0:
            seed_files = seed_files[:max_seeds]

        observed_blocks, bitmap_frontier = _load_coverage_bitmap(proj, coverage_bitmap_path)
        external_frontier_blocks = []
        resolved_sinks = []
        if target_sinks_path:
            resolved_sinks, sink_addrs = _load_target_sinks(proj, target_sinks_path)
            for sa in sink_addrs:
                if sa not in external_frontier_blocks:
                    external_frontier_blocks.append(sa)
        for fb_addr in bitmap_frontier:
            if fb_addr not in observed_blocks and fb_addr not in external_frontier_blocks:
                external_frontier_blocks.append(fb_addr)

        generated = []
        seen_hashes = set()
        per_seed_timeout = max(3.0, min(15.0, max(1.0, eff_timeout or 60.0) / max(1, len(seed_files))))

        for idx, name in enumerate(seed_files):
            if eff_timeout > 0 and (time.time() - start_time) >= eff_timeout:
                break
            fpath = os.path.join(abs_corpus, name)
            with open(fpath, "rb") as sf:
                raw = sf.read() if seed_read_limit == 0 else sf.read(seed_read_limit)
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
                if max_active_states > 0 and len(conc_simgr.active) > max_active_states:
                    conc_simgr.active = conc_simgr.active[:max_active_states]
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

            # 2) Preconstrained symbolic execution anchored to the concrete seed bytes + CFG distance guidance.
            sym_len = max(len(raw), max(input_size, 64))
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
            target_list = frontier_siblings if max_active_states == 0 else frontier_siblings[:max(24, max_active_states * 2)]
            target_batch = set(target_list)
            cfg_distances = compute_cfg_distance_map(cfg_edges, target_list, block_ranges=block_ranges)
            found_states = []
            saved_unsat = []
            seed_start = time.time()

            if used_preconstrain:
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
                    ordered_active, _ = prioritize_states(
                        remaining_active,
                        cfg_distances=cfg_distances,
                        target_addrs=target_batch,
                        observed_blocks=observed_blocks,
                        max_active=max_active_states,
                        block_ranges=block_ranges,
                    )
                    simgr.active = ordered_active

            if not found_states:
                sym_only = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
                found_pairs, _, _ = _explore_cfg_guided(
                    proj,
                    sym_only,
                    target_addrs=target_list,
                    avoid_addrs=[],
                    cfg_distances=cfg_distances,
                    block_ranges=block_ranges,
                    observed_blocks=observed_blocks,
                    deadline=seed_start + per_seed_timeout,
                    max_active=max_active_states,
                    max_found=4,
                )
                found_states = [st for st, _ in found_pairs]

            for st in found_states:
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
                    "sha256": digest,
                    "length": len(concrete),
                    "from_seed": name,
                    "reached_addr": hex(st.addr),
                })

        return {
            "status": "success" if generated else "no_new_frontier",
            "mode": "driller_frontier",
            "channel": channel,
            "binary": os.path.abspath(binary_path),
            "binary_sha256": binary_sha256,
            "cfg_guided": True,
            "cfg_cache_hit": cfg_cache_hit,
            "simprocs_installed": simprocs_installed,
            "corpus_dir": abs_corpus,
            "out_dir": abs_out,
            "seeds_scanned": len(seed_files),
            "observed_blocks": len(observed_blocks),
            "target_sinks_resolved": resolved_sinks,
            "generated_count": len(generated),
            "generated_files": generated,
            "corpus_candidates": generated,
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
    parser.add_argument("--out-dir", default="", help="Separate output directory for synthesized corpus inputs")
    parser.add_argument("--max-seeds", type=int, default=8, help="Maximum corpus seeds to trace in driller_frontier mode (0 = unlimited)")
    parser.add_argument("--input-size", type=int, default=32, help="Symbolic buffer size in bytes")
    parser.add_argument("--channel", default="stdin", choices=["stdin", "argv", "file", "env", "jni"], help="Input delivery channel")
    parser.add_argument("--func-name", default="", help="Optional exported symbol name (e.g. Java_com_example_foo) for shared library call_state")
    parser.add_argument("--coverage-bitmap", default="", help="Optional coverage_bitmap_engine JSON providing covered_pcs and frontier_blocks")
    parser.add_argument("--target-sinks", default="", help="Optional interprocedural_taint.py --target-sinks-json file or JSON")
    parser.add_argument("--timeout", type=int, default=60, help="Exploration timeout in seconds")
    parser.add_argument("--out-file", help="Path to save concrete payload output")

    args = parser.parse_args()

    try:
        avoid_addrs = [int(a, 16) if a.lower().startswith("0x") else int(a) for a in args.avoid_addrs]
    except ValueError as exc:
        print(json.dumps({"status": "error", "message": f"Invalid --avoid-addrs value: {exc}"}, indent=2))
        sys.exit(2)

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
            target_sinks_path=args.target_sinks,
        )
        print(json.dumps(res, indent=2))
        if res.get("error_class") == "sandbox_missing_dep":
            sys.exit(3)
        return

    if not args.find_addr and args.target_sinks:
        res = solve_target_sinks(
            args.binary,
            args.target_sinks,
            avoid_addrs,
            args.input_size,
            args.timeout,
            out_file=args.out_file,
            out_dir=args.out_dir,
            channel=args.channel,
            func_name=args.func_name,
            coverage_bitmap_path=args.coverage_bitmap,
        )
        print(json.dumps(res, indent=2))
        if res.get("error_class") == "sandbox_missing_dep":
            sys.exit(3)
        return

    if not args.find_addr:
        print(json.dumps({"status": "error", "message": "Provide --find-addr, --corpus-dir, or --target-sinks."}, indent=2))
        sys.exit(2)

    try:
        find_addr = int(args.find_addr, 16) if args.find_addr.lower().startswith("0x") else int(args.find_addr)
    except ValueError as exc:
        print(json.dumps({"status": "error", "message": f"Invalid --find-addr value: {exc}"}, indent=2))
        sys.exit(2)

    res = solve_concolic_path(
        args.binary,
        find_addr,
        avoid_addrs,
        args.input_size,
        args.timeout,
        args.out_file,
        channel=args.channel,
        func_name=args.func_name,
        out_dir=args.out_dir,
        coverage_bitmap_path=args.coverage_bitmap,
    )
    print(json.dumps(res, indent=2))
    if res.get("error_class") == "sandbox_missing_dep":
        sys.exit(3)

if __name__ == "__main__":
    main()

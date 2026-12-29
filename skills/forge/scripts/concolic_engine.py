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


def _load_or_build_cfg_summary(proj, binary_path: str, binary_sha256: str) -> tuple:
    """Return (branch_siblings, conditional_targets, cache_hit) using SHA256-keyed mem+disk cache."""
    main_bin = proj.loader.main_object
    cur_base = int(getattr(main_bin, "mapped_base", 0) or 0)

    def _materialize(summary: dict) -> tuple:
        branch_siblings = {}
        conditional_targets = set()
        for src_rva_s, succ_rvas in (summary.get("branch_siblings_rva") or {}).items():
            src_addr = cur_base + int(src_rva_s)
            succ_addrs = [cur_base + int(r) for r in succ_rvas]
            branch_siblings[src_addr] = succ_addrs
            conditional_targets.update(succ_addrs)
        for r in summary.get("conditional_targets_rva") or []:
            conditional_targets.add(cur_base + int(r))
        return branch_siblings, conditional_targets

    cached = _CFG_MEM_CACHE.get(binary_sha256)
    if isinstance(cached, dict):
        bs, ct = _materialize(cached)
        return bs, ct, True

    cache_file = _cfg_cache_path(binary_sha256)
    if os.path.isfile(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as cf:
                disk_doc = json.load(cf)
            if isinstance(disk_doc, dict) and disk_doc.get("sha256") == binary_sha256:
                _CFG_MEM_CACHE[binary_sha256] = disk_doc
                bs, ct = _materialize(disk_doc)
                return bs, ct, True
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
    for node in cfg.graph.nodes():
        succs = [s.addr for s in cfg.graph.successors(node)]
        if len(succs) >= 2:
            src_rva = int(node.addr) - cur_base
            succ_rvas = [int(sa) - cur_base for sa in succs]
            branch_siblings_rva[str(src_rva)] = succ_rvas
            conditional_targets_rva.update(succ_rvas)

    summary = {
        "sha256": binary_sha256,
        "binary": os.path.basename(binary_path),
        "branch_siblings_rva": branch_siblings_rva,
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

    bs, ct = _materialize(summary)
    return bs, ct, False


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
            buf_len = len(sym_input) // 8
            if ch == "jni":
                env_p, vt_p, obj_p, arr_p, vt_blob, ptr_b, endn = _install_jni_env_stubs(proj, angr, buf_addr, buf_len)
                st = proj.factory.call_state(target_addr, env_p, obj_p, arr_p, buf_len, add_options=opts)
                st.memory.store(env_p, vt_p.to_bytes(ptr_b, endn))
                st.memory.store(vt_p, vt_blob)
                st.memory.store(buf_addr, sym_input)
                return st
            st = proj.factory.call_state(target_addr, buf_addr, buf_len, add_options=opts)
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
    eff_timeout = _scale_timeout(timeout)
    try:
        proj = angr.Project(binary_path, auto_load_libs=False)
        _install_driller_simprocs(proj, angr)

        sym_input = claripy.BVS("sym_input", input_size * 8)
        state = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
        simgr = proj.factory.simulation_manager(state)

        timed_out = False

        def _stop_on_timeout(sm):
            nonlocal timed_out
            if eff_timeout > 0 and (time.time() - start_time) >= eff_timeout:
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

            cand = _emit_corpus_candidate(concrete_bytes, out_dir, found_state.addr, vuln_class=vuln_class)
            return {
                "status": "success",
                "binary": os.path.abspath(binary_path),
                "find_address": hex(find_addr),
                "avoid_addresses": [hex(a) for a in avoid_addrs],
                "duration_seconds": duration,
                "timed_out": False,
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
) -> dict:
    """Solve concrete inputs reaching taint-identified target sinks (with PIE rebasing)."""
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
    try:
        proj = angr.Project(binary_path, auto_load_libs=False)
        _install_driller_simprocs(proj, angr)
        resolved_sinks, sink_addrs = _load_target_sinks(proj, target_sinks_arg=target_sinks_path)
    except Exception as exc:
        return {"status": "error", "message": f"Failed loading target sinks: {exc}"}

    if not sink_addrs:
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

    per_sink_budget = max(3.0, (eff_timeout if eff_timeout > 0 else 60.0) / max(1, min(len(sink_addrs), 6)))
    for addr in sink_addrs:
        if eff_timeout > 0 and (time.time() - start_time) >= eff_timeout:
            any_timed_out = True
            break
        sym_input = claripy.BVS("sym_input", input_size * 8)
        state = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
        simgr = proj.factory.simulation_manager(state)
        sink_start = time.time()
        timed_out_here = False

        def _stop(sm, ss=sink_start):
            nonlocal timed_out_here
            if (time.time() - ss) >= per_sink_budget or (eff_timeout > 0 and (time.time() - start_time) >= eff_timeout):
                timed_out_here = True
                return True
            return bool(sm.found)

        simgr.explore(find=addr, avoid=avoid_addrs, until=_stop)
        if timed_out_here and not simgr.found:
            any_timed_out = True
        if simgr.found:
            found_state = simgr.found[0]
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
                corpus_candidates.append(_emit_corpus_candidate(concrete_bytes, out_dir, addr, vuln_class=vclass))

    return {
        "status": "success" if corpus_candidates else ("timeout" if any_timed_out else "unreachable"),
        "mode": "target_sinks",
        "timed_out": any_timed_out and not corpus_candidates,
        "binary": os.path.abspath(binary_path),
        "target_sinks_resolved": resolved_sinks,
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
    """Driller-style concolic frontier exploration with SHA256 CFG caching and taint-sink prioritization."""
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
        _install_driller_simprocs(proj, angr)
        branch_siblings, conditional_targets, cfg_cache_hit = _load_or_build_cfg_summary(proj, binary_path, binary_sha256)

        seed_files = sorted(
            f for f in os.listdir(abs_corpus)
            if os.path.isfile(os.path.join(abs_corpus, f))
        )
        if max_seeds > 0:
            seed_files = seed_files[:max_seeds]

        observed_blocks = set()
        external_frontier_blocks = []
        resolved_sinks = []
        if target_sinks_path:
            resolved_sinks, sink_addrs = _load_target_sinks(proj, target_sinks_path)
            for sa in sink_addrs:
                if sa not in external_frontier_blocks:
                    external_frontier_blocks.append(sa)

        if coverage_bitmap_path and os.path.isfile(coverage_bitmap_path):
            try:
                with open(coverage_bitmap_path, "r", encoding="utf-8") as bf:
                    bm_doc = json.load(bf)
                for pc_s in bm_doc.get("covered_pcs", []) or []:
                    try:
                        addr_i = _rebase_target_addr(proj, pc_s)
                        if addr_i is not None:
                            observed_blocks.add(addr_i)
                    except Exception:
                        pass
                for fb_s in bm_doc.get("frontier_blocks", []) or bm_doc.get("uncovered_frontier_blocks", []) or []:
                    try:
                        addr_i = _rebase_target_addr(proj, fb_s)
                        if addr_i is not None and addr_i not in observed_blocks and addr_i not in external_frontier_blocks:
                            external_frontier_blocks.append(addr_i)
                    except Exception:
                        pass
            except Exception:
                pass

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

            # 2) Preconstrained symbolic execution anchored to the concrete seed bytes.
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
            target_batch = set(frontier_siblings) if max_active_states == 0 else set(frontier_siblings[:max(24, max_active_states * 2)])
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
                    simgr.active = remaining_active if max_active_states == 0 else remaining_active[:max_active_states]

            if not found_states:
                sym_only = _make_channel_state(proj, angr, sym_input, channel, func_name=func_name)
                simgr = proj.factory.simulation_manager(sym_only)
                simgr.explore(
                    find=list(target_batch),
                    until=lambda sm, ss=seed_start: bool(sm.stashes.get("found")) or (time.time() - ss >= per_seed_timeout),
                )
                found_states = list(simgr.stashes.get("found", []))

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
            "cfg_cache_hit": cfg_cache_hit,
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
    )
    print(json.dumps(res, indent=2))
    if res.get("error_class") == "sandbox_missing_dep":
        sys.exit(3)

if __name__ == "__main__":
    main()

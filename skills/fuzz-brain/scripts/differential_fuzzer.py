#!/usr/bin/env python3
"""
differential_fuzzer.py - Cross-Binary Differential Patch Fuzzer
===============================================================
Part of the ARTEX Cyber Reasoning System (Trail of Bits Buttercup Benchmark).

Features:
  1. Simultaneously executes unpatched and patched binaries against a shared mutation corpus.
  2. Detects Regression Crashes: patched binary crashes on inputs where unpatched succeeded.
  3. Detects Incomplete Fixes: mutated seeds re-trigger original vulnerability on patched binary.
  4. Detects Behavioral Divergence: exit codes or outputs diverge unexpectedly on benign inputs.
  5. Emits structured JSON DifferentialReport for automated CRS remediation gating.
"""

import sys
import os
import re
import hashlib
import subprocess
import json
import random
import argparse
import time
import shlex
import shutil
import tempfile
import urllib.request
import urllib.error
import urllib.parse
from typing import List, Dict, Any, Tuple, Optional, Set


def _load_artex_guard():
    cands = []
    sd = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if sd:
        cands.append(os.path.join(sd, "_common"))
    cur = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        cands.append(os.path.join(cur, "_common"))
        cands.append(os.path.join(cur, "skills", "_common"))
        cur = os.path.dirname(cur)
    for p in cands:
        if os.path.isfile(os.path.join(p, "artex_guard.py")):
            if p not in sys.path:
                sys.path.insert(0, p)
            import artex_guard
            if hasattr(artex_guard, "install_urllib_guard"):
                artex_guard.install_urllib_guard()
            return artex_guard
    raise ImportError("artex_guard module not found; refusing fail-open HTTP execution")


_GUARD = None


def _scale_timeout(base_sec: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    if not raw:
        return base_sec
    try:
        return max(0.2, float(base_sec) * max(0.1, float(raw)))
    except ValueError:
        return base_sec


def _resolve_cap(default: int) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


_LIBFUZZER_CACHE: Dict[str, bool] = {}

_DIFF_FUNC_HEADER_RE = re.compile(r"^@@[^@]*@@\s*(.+)$")
_C_FUNC_SIG_RE = re.compile(
    r"(?:^|\s)(?:static|inline|extern|virtual|const|unsigned|signed|struct|enum|[A-Za-z_][A-Za-z0-9_:*&<>]*\s+)+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:\{|const\s*\{)?\s*$"
)
_FUNC_CONTROL_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "sizeof", "else"}


def extract_focus_functions_from_diff(diff_text: str) -> List[str]:
    """Extracts changed C/C++/Go/Python function symbol names from unified diff headers and hunks."""
    if not diff_text:
        return []
    found: List[str] = []
    seen: Set[str] = set()

    def _add(sym: str):
        s = (sym or "").strip()
        if not s or s in _FUNC_CONTROL_KEYWORDS or s in seen:
            return
        if re.match(r"^[A-Za-z_][A-Za-z0-9_:~]*$", s):
            seen.add(s)
            found.append(s)

    for raw in diff_text.splitlines():
        hm = _DIFF_FUNC_HEADER_RE.match(raw)
        if hm:
            hdr = hm.group(1).strip()
            cm = re.search(r"([A-Za-z_][A-Za-z0-9_:~]*)\s*\(", hdr)
            if cm:
                _add(cm.group(1).split("::")[-1])
            continue
        if raw.startswith(("+", "-", " ")) and not raw.startswith(("+++", "---")):
            line = raw[1:].strip()
            if not line or line.startswith(("//", "/*", "*", "#")):
                continue
            sm = _C_FUNC_SIG_RE.match(line)
            if sm:
                _add(sm.group(1))
    return found


def extract_patch_tokens_from_diff(diff_text: str, focus_functions: Optional[List[str]] = None) -> List[bytes]:
    """Extracts string literals, magic constants, and symbols near the patch site to bias mutations."""
    tokens: List[bytes] = []
    seen: Set[bytes] = set()

    def _add_tok(b: bytes):
        if not b or len(b) > 128 or b in seen:
            return
        seen.add(b)
        tokens.append(b)

    for fn in (focus_functions or []):
        _add_tok(fn.encode("utf-8", errors="ignore"))

    if diff_text:
        for raw in diff_text.splitlines():
            if not raw.startswith(("+", "-", " ")) or raw.startswith(("+++", "---")):
                continue
            line = raw[1:]
            for m in re.finditer(r'"([^"\\]{2,48})"', line):
                _add_tok(m.group(1).encode("utf-8", errors="ignore"))
            for m in re.finditer(r"\b0x[0-9a-fA-F]{2,16}\b|\b\d{2,10}\b", line):
                _add_tok(m.group(0).encode("utf-8", errors="ignore"))
    return tokens[:64]


def is_libfuzzer_binary(binary_path: str) -> bool:
    """Detects whether binary_path is compiled with libFuzzer (-fsanitize=fuzzer)."""
    if not binary_path or not os.path.isfile(binary_path):
        return False
    if binary_path in _LIBFUZZER_CACHE:
        return _LIBFUZZER_CACHE[binary_path]
    detected = False
    try:
        with open(binary_path, "rb") as f:
            data = f.read(8 * 1024 * 1024)
        if b"LLVMFuzzerTestOneInput" in data or b"-focus_function=" in data or b"libFuzzer" in data:
            detected = True
    except Exception:
        detected = False
    _LIBFUZZER_CACHE[binary_path] = detected
    return detected


def build_libfuzzer_focus_args(
    focus_functions: Optional[List[str]],
    corpus_sync_dir: str,
    max_runs: int = 200,
    timeout_sec: float = 2.0,
    artifact_dir: str = "",
) -> List[str]:
    """Constructs libFuzzer flags targeting changed functions at the patch site."""
    args: List[str] = []
    if focus_functions:
        cleaned = [fn.strip() for fn in focus_functions if fn and fn.strip()]
        if cleaned:
            args.append(f"-focus_function={','.join(cleaned[:4])}")
    eff_runs = max(1, int(max_runs))
    args.append(f"-runs={eff_runs}")
    eff_time = max(2, min(30, int(max(1.0, timeout_sec) * 5)))
    args.append(f"-max_total_time={eff_time}")
    args.append(f"-timeout={max(1, int(timeout_sec))}")
    if artifact_dir:
        os.makedirs(artifact_dir, exist_ok=True)
        args.append(f"-artifact_prefix={artifact_dir.rstrip(os.sep)}{os.sep}")
    if corpus_sync_dir:
        os.makedirs(corpus_sync_dir, exist_ok=True)
        args.append(corpus_sync_dir)
    return args


def sync_corpus_dirs(src_dirs: List[str], dest_dir: str, max_files: int = 250) -> int:
    """Deduplicates and syncs seeds across corpus directories using SHA-256 content hashes."""
    if not dest_dir:
        return 0
    os.makedirs(dest_dir, exist_ok=True)
    known_hashes: Set[str] = set()
    for fn in os.listdir(dest_dir):
        fp = os.path.join(dest_dir, fn)
        if os.path.isfile(fp):
            try:
                with open(fp, "rb") as f:
                    known_hashes.add(hashlib.sha256(f.read()).hexdigest())
            except Exception:
                pass
    synced = 0
    for sdir in src_dirs:
        if not sdir or not os.path.isdir(sdir):
            continue
        for fn in sorted(os.listdir(sdir)):
            if synced >= max_files:
                return synced
            fp = os.path.join(sdir, fn)
            if not os.path.isfile(fp) or fn.endswith(".txt") or fn.startswith("."):
                continue
            try:
                with open(fp, "rb") as f:
                    raw = f.read(1 << 20)
                digest = hashlib.sha256(raw).hexdigest()
                if digest in known_hashes:
                    continue
                known_hashes.add(digest)
                out_name = os.path.join(dest_dir, f"dfuzz_{digest[:12]}.bin")
                with open(out_name, "wb") as out_f:
                    out_f.write(raw)
                synced += 1
            except Exception:
                pass
    return synced


def _collect_corpus_seeds_from_dir(corpus_dir: str, max_files: int = 250) -> List[bytes]:
    seeds: List[bytes] = []
    if not corpus_dir or not os.path.isdir(corpus_dir):
        return seeds
    for fn in sorted(os.listdir(corpus_dir)):
        if len(seeds) >= max_files:
            break
        fp = os.path.join(corpus_dir, fn)
        if os.path.isfile(fp) and not fn.endswith(".txt") and not fn.startswith("."):
            try:
                with open(fp, "rb") as f:
                    seeds.append(f.read(1 << 20))
            except Exception:
                pass
    return seeds


def mutate_input(data: bytes, patch_tokens: Optional[List[bytes]] = None) -> bytes:
    """Applies smart mutation operators (boundary values, bitflips, patch-site tokens, byte additions)."""
    if not data:
        data = b"A" * 16

    mutated = bytearray(data)
    max_op = 6 if patch_tokens else 5
    op = random.randint(0, max_op)

    if op == 6 and patch_tokens:
        tok = random.choice(patch_tokens)
        pos = random.randint(0, len(mutated))
        if len(mutated) > len(tok) and random.random() < 0.5:
            start = random.randint(0, len(mutated) - len(tok))
            mutated[start:start + len(tok)] = tok
        else:
            mutated[pos:pos] = tok
    elif op == 0 and len(mutated) > 0:
        # Bitflip
        pos = random.randint(0, len(mutated) - 1)
        bit = 1 << random.randint(0, 7)
        mutated[pos] ^= bit
    elif op == 1 and len(mutated) > 0:
        # Boundary byte injection
        pos = random.randint(0, len(mutated) - 1)
        mutated[pos] = random.choice([0x00, 0xFF, 0x7F, 0x80, 0x0A, 0x00])
    elif op == 2:
        # Numeric edge cases injection
        edge_bytes = random.choice([
            b"\x00\x00\x00\x00",
            b"\xff\xff\xff\xff",
            b"\x7f\xff\xff\xff",
            b"\x80\x00\x00\x00",
            b"%s%s%s%s%n",
            b"-1",
            b"2147483647",
            b"4294967295",
        ])
        pos = random.randint(0, len(mutated))
        mutated[pos:pos] = edge_bytes
    elif op == 3 and len(mutated) > 4:
        # Truncate
        cut = random.randint(1, len(mutated) - 1)
        mutated = mutated[:cut]
    elif op == 4:
        # Duplicate block
        block = mutated[:min(len(mutated), 32)]
        mutated.extend(block * 2)
    else:
        # Byte overwrite
        if len(mutated) > 0:
            pos = random.randint(0, len(mutated) - 1)
            mutated[pos] = random.randint(0, 255)

    return bytes(mutated)


_CRASH_MARKERS = (
    b"AddressSanitizer",
    b"MemorySanitizer",
    b"ThreadSanitizer",
    b"UndefinedBehaviorSanitizer",
    b"runtime error:",
    b"DEADLYSIGNAL",
    b"Segmentation fault",
    b"Assertion",
    b"Aborted",
    b"panic:",
    b"Fatal error",
)


def _is_crash_status(code: int, stdout_b: bytes, stderr_b: bytes) -> bool:
    combined = (stderr_b or b"") + b"\n" + (stdout_b or b"")
    if any(m in combined for m in _CRASH_MARKERS):
        return True
    if code < 0 or code >= 128:
        return True
    if sys.platform == "win32" and (code & 0xC0000000) == 0xC0000000:
        return True
    return False


def run_target(binary_path: str, input_bytes: bytes, timeout_sec: float, mode: str = "stdin", cli_args_template: str = "") -> Tuple[int, bytes, bytes, bool]:
    """Runs a target binary in stdin, cli_arg, or file mode. Returns (exit_code, stdout, stderr, is_crash)."""
    tmp_path = ""
    posix_split = os.name != "nt"
    eff_timeout = _scale_timeout(timeout_sec)
    try:
        prog_cmd = [sys.executable, binary_path] if binary_path.lower().endswith(".py") else [binary_path]
        if mode == "cli_arg":
            arg_str = input_bytes.decode("utf-8", errors="replace").replace("\x00", "")[:2048]
            if cli_args_template:
                parts = [p.strip('"') if not posix_split else p for p in shlex.split(cli_args_template, posix=posix_split)]
                parts = [p.replace("{input}", arg_str) for p in parts]
            else:
                parts = [arg_str]
            proc = subprocess.run(prog_cmd + parts, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=eff_timeout)
        elif mode == "file":
            fd, tmp_path = tempfile.mkstemp(prefix="artex_dfuzz_")
            os.write(fd, input_bytes)
            os.close(fd)
            if cli_args_template:
                parts = [p.strip('"') if not posix_split else p for p in shlex.split(cli_args_template, posix=posix_split)]
                parts = [p.replace("{file}", tmp_path) for p in parts]
            else:
                parts = [tmp_path]
            proc = subprocess.run(prog_cmd + parts, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=eff_timeout)
        else:
            proc = subprocess.run(
                prog_cmd,
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=eff_timeout
            )
        is_crash = _is_crash_status(proc.returncode, proc.stdout, proc.stderr)
        return proc.returncode, proc.stdout, proc.stderr, is_crash
    except subprocess.TimeoutExpired:
        return -999, b"", b"TIMEOUT", False
    except Exception as e:
        return -998, b"", str(e).encode("utf-8", errors="replace"), False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass


def _resolve_json_schema_sample(schema: Any, components: Dict[str, Any], depth: int = 0) -> Any:
    if depth > 5 or not isinstance(schema, dict):
        return "test"
    if "$ref" in schema:
        ref = str(schema["$ref"])
        ref_name = ref.split("/")[-1]
        target = components.get(ref_name)
        if isinstance(target, dict):
            return _resolve_json_schema_sample(target, components, depth + 1)
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    stype = str(schema.get("type") or "").lower()
    if stype == "object" or "properties" in schema:
        out: Dict[str, Any] = {}
        props = schema.get("properties")
        if isinstance(props, dict):
            for k, v in props.items():
                out[str(k)] = _resolve_json_schema_sample(v, components, depth + 1)
        return out
    if stype == "array":
        items = schema.get("items") or {}
        return [_resolve_json_schema_sample(items, components, depth + 1)]
    if stype == "integer":
        return 1
    if stype == "number":
        return 1.5
    if stype == "boolean":
        return False
    fmt = str(schema.get("format") or "").lower()
    if fmt == "email":
        return "user@example.com"
    if fmt == "uuid":
        return "00000000-0000-0000-0000-000000000001"
    return "test"


def load_openapi_probe_specs(openapi_path: str) -> List[Dict[str, Any]]:
    """Parses OpenAPI 2.0/3.x JSON specification into structured HTTP probe templates."""
    if not openapi_path or not os.path.isfile(openapi_path):
        return []
    try:
        with open(openapi_path, "r", encoding="utf-8", errors="replace") as f:
            doc = json.load(f)
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    components = {}
    if isinstance(doc.get("components"), dict) and isinstance(doc["components"].get("schemas"), dict):
        components.update(doc["components"]["schemas"])
    if isinstance(doc.get("definitions"), dict):
        components.update(doc["definitions"])

    specs: List[Dict[str, Any]] = []
    paths = doc.get("paths") or {}
    if not isinstance(paths, dict):
        return specs
    for path_key, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            query_params: Dict[str, str] = {}
            header_params: Dict[str, str] = {}
            body_sample: Any = None
            for p in (path_item.get("parameters") or []) + (op.get("parameters") or []):
                if not isinstance(p, dict):
                    continue
                pname = str(p.get("name") or "")
                pin = str(p.get("in") or "query").lower()
                pschema = p.get("schema") or {}
                pval = str(_resolve_json_schema_sample(pschema, components))
                if pname:
                    if pin == "query":
                        query_params[pname] = pval
                    elif pin == "header":
                        header_params[pname] = pval
                    elif pin == "body":
                        body_sample = _resolve_json_schema_sample(pschema, components)
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content") or {}
                if isinstance(content, dict):
                    json_ct = content.get("application/json") or next(iter(content.values()), None)
                    if isinstance(json_ct, dict) and isinstance(json_ct.get("schema"), dict):
                        body_sample = _resolve_json_schema_sample(json_ct["schema"], components)
            specs.append({
                "path": str(path_key),
                "method": method.upper(),
                "query_params": query_params,
                "header_params": header_params,
                "body": body_sample,
            })
    return specs


_JSON_STRING_INJECTIONS = [
    "",
    "A" * 256,
    "../../etc/passwd",
    "' OR 1=1--",
    "{{7*7}}",
    "<script>alert(1)</script>",
    "admin",
    "true",
    "../%2e%2e/admin",
    "null",
]
_JSON_INT_BOUNDARIES = [0, -1, 1, 2147483647, -2147483648, 9999999999999]
_MASS_ASSIGNMENT_FIELDS = [
    ("role", "admin"),
    ("isAdmin", True),
    ("is_admin", True),
    ("admin", True),
    ("privilege", "root"),
    ("__proto__", {"polluted": True}),
]


def mutate_json_payload(obj: Any, rng: Optional[random.Random] = None) -> Any:
    """Applies structured type-aware and security-aware mutations to JSON objects/arrays."""
    r = rng or random
    if isinstance(obj, dict):
        mutated = {k: v for k, v in obj.items()}
        op = r.randint(0, 4)
        if op == 0 and mutated:
            k = r.choice(list(mutated.keys()))
            mutated[k] = mutate_json_payload(mutated[k], rng=r)
        elif op == 1:
            mk, mv = r.choice(_MASS_ASSIGNMENT_FIELDS)
            mutated[mk] = mv
        elif op == 2 and len(mutated) > 1:
            k = r.choice(list(mutated.keys()))
            del mutated[k]
        elif op == 3 and mutated:
            k = r.choice(list(mutated.keys()))
            mutated[k] = r.choice([None, [], {}, True, False, 0, -1])
        else:
            for k in list(mutated.keys())[:2]:
                mutated[k] = mutate_json_payload(mutated[k], rng=r)
        return mutated
    if isinstance(obj, list):
        if not obj:
            return [r.choice(_JSON_STRING_INJECTIONS)]
        mutated_list = list(obj)
        op = r.randint(0, 2)
        if op == 0:
            idx = r.randint(0, len(mutated_list) - 1)
            mutated_list[idx] = mutate_json_payload(mutated_list[idx], rng=r)
        elif op == 1:
            mutated_list.append(mutated_list[0])
        else:
            mutated_list = []
        return mutated_list
    if isinstance(obj, bool):
        return r.choice([not obj, "true", 1, None, []])
    if isinstance(obj, int):
        return r.choice(_JSON_INT_BOUNDARIES + ["0", "-1", None])
    if isinstance(obj, float):
        return r.choice([0.0, -1.0, 1e308, "NaN", None])
    if isinstance(obj, str):
        return r.choice(_JSON_STRING_INJECTIONS + [12345, None, {"nested": obj}])
    return r.choice(_JSON_STRING_INJECTIONS + [0, -1, True])


def _join_http_url(base_url: str, path_suffix: str = "") -> str:
    if not path_suffix:
        return base_url
    parsed = urllib.parse.urlsplit(base_url)
    base_path = parsed.path.rstrip("/")
    suffix = "/" + path_suffix.lstrip("/")
    joined_path = base_path + suffix if base_path else suffix
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, joined_path, parsed.query, parsed.fragment))


def run_http_target(
    base_url: str,
    input_bytes: bytes,
    timeout_sec: float,
    method: str = "POST",
    headers: Optional[Dict[str, str]] = None,
    path_suffix: str = "",
    query_params: Optional[Dict[str, str]] = None,
) -> Tuple[int, bytes, bytes, bool]:
    """Runs an HTTP differential probe with mandatory SSRF/ProgramProfile guard loaded."""
    global _GUARD
    if _GUARD is None:
        _GUARD = _load_artex_guard()
    payload_str = input_bytes.decode("utf-8", errors="replace")
    m = (method or "POST").upper()
    url = _join_http_url(base_url, path_suffix)
    if query_params:
        q_pairs = urllib.parse.urlencode(query_params)
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{q_pairs}"
    data = None
    if m in ("GET", "HEAD", "DELETE"):
        if not query_params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}input={urllib.parse.quote_plus(payload_str[:512])}"
    else:
        data = input_bytes[:65536]
    try:
        _GUARD.wait_target_guard(url)
        _GUARD.enforce_program_profile(url, method=m)
        _GUARD.check_ssrf_url(url)
    except ValueError as guard_err:
        return -996, b"", str(guard_err).encode("utf-8", errors="replace"), False
    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent", _GUARD.default_user_agent())
    if data is not None and not any(k.lower() == "content-type" for k in hdrs):
        stripped = data.lstrip()
        if stripped.startswith((b"{", b"[")):
            hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=m)
    eff_timeout = _scale_timeout(timeout_sec)
    try:
        with _GUARD.guarded_urlopen(req, timeout=eff_timeout) as resp:
            body = resp.read(65536)
            err_sig = any(tok in body for tok in (b"Traceback", b"SQLSTATE", b"SyntaxError", b"NullPointerException", b"panic:"))
            return int(getattr(resp, "status", 200)), body, b"", err_sig
    except urllib.error.HTTPError as he:
        body = b""
        try:
            body = he.read(65536)
        except Exception:
            pass
        finally:
            try:
                he.close()
            except Exception:
                pass
        is_5xx = int(he.code) >= 500
        return int(he.code), body, f"HTTP {he.code}".encode("utf-8"), is_5xx
    except Exception as exc:
        return -997, b"", str(exc).encode("utf-8", errors="replace"), False


def _run_libfuzzer_focus_stage(
    binary_path: str,
    focus_functions: List[str],
    sync_corpus_dir: str,
    artifact_dir: str,
    max_runs: int,
    timeout_sec: float,
) -> None:
    if not binary_path or not os.path.isfile(binary_path):
        return
    args = build_libfuzzer_focus_args(
        focus_functions=focus_functions,
        corpus_sync_dir=sync_corpus_dir,
        max_runs=max_runs,
        timeout_sec=timeout_sec,
        artifact_dir=artifact_dir,
    )
    eff_timeout = max(3.0, _scale_timeout(timeout_sec) * 6.0)
    try:
        subprocess.run(
            [binary_path] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=eff_timeout,
        )
    except Exception:
        pass


def run_differential_fuzz(
    unpatched: str,
    patched: str,
    seeds: List[bytes],
    max_inputs: int = 50,
    timeout_sec: float = 2.0,
    out_dir: str = "./fuzz_workspace",
    mode: str = "stdin",
    cli_args_template: str = "",
    unpatched_url: str = "",
    patched_url: str = "",
    method: str = "POST",
    headers: Optional[Dict[str, str]] = None,
    focus_functions: Optional[List[str]] = None,
    diff_file: str = "",
    sync_corpus_dir: str = "",
    openapi_spec: str = "",
    json_template: str = "",
) -> Dict[str, Any]:
    """
    Executes cross-target differential patch fuzzing across stdin, cli_arg, file, libfuzzer, or http modes.
    Supports patch-site -focus_function targeting, corpus sync, and structured OpenAPI/JSON HTTP probing.
    """
    start_time = time.time()
    regression_seeds = []
    incomplete_fix_seeds = []
    divergence_details = []
    divergence_count = 0

    os.makedirs(out_dir, exist_ok=True)
    mode = (mode or "stdin").strip().lower()

    diff_text = ""
    if diff_file and os.path.isfile(diff_file):
        try:
            with open(diff_file, "r", encoding="utf-8", errors="replace") as df:
                diff_text = df.read()
        except Exception:
            diff_text = ""

    resolved_focus: List[str] = []
    for fn in (focus_functions or []):
        for part in str(fn).split(","):
            p = part.strip()
            if p and p not in resolved_focus:
                resolved_focus.append(p)
    if not resolved_focus and diff_text:
        resolved_focus = extract_focus_functions_from_diff(diff_text)

    patch_tokens = extract_patch_tokens_from_diff(diff_text, resolved_focus)

    # Initial test with base seeds
    pool = list(seeds) if seeds else [b"test\n", b"A" * 64, b"\x00" * 32]
    corpus_synced_count = 0

    if mode != "http" and unpatched and patched:
        local_sync = os.path.join(out_dir, "sync_corpus")
        is_lf = (mode == "libfuzzer") or (bool(resolved_focus) and is_libfuzzer_binary(unpatched))
        if is_lf:
            os.makedirs(local_sync, exist_ok=True)
            for idx_s, sdata in enumerate(pool[:50]):
                with open(os.path.join(local_sync, f"seed_init_{idx_s}.bin"), "wb") as sf:
                    sf.write(sdata)
            lf_runs = max(20, min(max_inputs, 200))
            _run_libfuzzer_focus_stage(
                unpatched, resolved_focus, local_sync,
                os.path.join(out_dir, "lf_unpatched_artifacts"), lf_runs, timeout_sec,
            )
            _run_libfuzzer_focus_stage(
                patched, resolved_focus, local_sync,
                os.path.join(out_dir, "lf_patched_artifacts"), lf_runs, timeout_sec,
            )
            discovered = _collect_corpus_seeds_from_dir(local_sync, max_files=200)
            existing_set = set(pool)
            for d in discovered:
                if d not in existing_set:
                    pool.append(d)
                    existing_set.add(d)
            if sync_corpus_dir:
                corpus_synced_count += sync_corpus_dirs([local_sync], sync_corpus_dir)

    openapi_probes: List[Dict[str, Any]] = []
    json_seed_objs: List[Any] = []
    structured_http_probes = 0
    if mode == "http":
        if openapi_spec:
            openapi_probes = load_openapi_probe_specs(openapi_spec)
        if json_template:
            raw_tpl = json_template
            if os.path.isfile(json_template):
                try:
                    with open(json_template, "r", encoding="utf-8", errors="replace") as jf:
                        raw_tpl = jf.read()
                except Exception:
                    raw_tpl = ""
            if raw_tpl:
                try:
                    json_seed_objs.append(json.loads(raw_tpl))
                except Exception:
                    pass
        for op in openapi_probes:
            if op.get("body") is not None:
                json_seed_objs.append(op["body"])
        for s in list(pool):
            try:
                stripped = s.lstrip()
                if stripped.startswith((b"{", b"[")):
                    json_seed_objs.append(json.loads(stripped.decode("utf-8", errors="strict")))
            except Exception:
                pass
        if openapi_probes and not seeds:
            pool = []
            for op in openapi_probes:
                if op.get("body") is not None:
                    pool.append(json.dumps(op["body"]).encode("utf-8"))
                elif op.get("query_params"):
                    pool.append(json.dumps(op["query_params"]).encode("utf-8"))
            if not pool:
                pool = [b"{}"]
        elif json_seed_objs and not seeds:
            pool = [json.dumps(obj).encode("utf-8") for obj in json_seed_objs]

    max_details = _resolve_cap(25)
    max_pool = _resolve_cap(200)

    def _eval_pair(cur_seed: bytes, idx: int, http_spec: Optional[Dict[str, Any]] = None):
        nonlocal divergence_count, structured_http_probes
        if mode == "http":
            eff_method = (http_spec or {}).get("method") or method
            eff_path = (http_spec or {}).get("path") or ""
            eff_q = (http_spec or {}).get("query_params")
            if http_spec and eff_method in ("GET", "HEAD", "DELETE") and cur_seed.lstrip().startswith(b"{"):
                try:
                    parsed_q = json.loads(cur_seed.decode("utf-8"))
                    if isinstance(parsed_q, dict):
                        eff_q = {str(k): str(v) for k, v in parsed_q.items()}
                except Exception:
                    pass
            eff_hdrs = dict(headers or {})
            for hk, hv in ((http_spec or {}).get("header_params") or {}).items():
                eff_hdrs.setdefault(str(hk), str(hv))
            if http_spec or cur_seed.lstrip().startswith((b"{", b"[")):
                structured_http_probes += 1

            u_code, u_out, u_err, u_bad = run_http_target(
                unpatched_url, cur_seed, timeout_sec, eff_method, eff_hdrs,
                path_suffix=eff_path, query_params=eff_q,
            )
            p_code, p_out, p_err, p_bad = run_http_target(
                patched_url, cur_seed, timeout_sec, eff_method, eff_hdrs,
                path_suffix=eff_path, query_params=eff_q,
            )
            if u_code == -996 or p_code == -996:
                raise ValueError((p_err or u_err).decode("utf-8", errors="replace"))
            u_ok = (200 <= u_code < 400) and not u_bad
            p_fail = (p_code >= 500 or p_bad)
            if u_ok and p_fail:
                reg_path = os.path.join(out_dir, f"regression_seed_{idx}.bin")
                with open(reg_path, "wb") as f:
                    f.write(cur_seed)
                regression_seeds.append(reg_path)
            if u_bad and p_bad:
                inc_path = os.path.join(out_dir, f"incomplete_fix_seed_{idx}.bin")
                with open(inc_path, "wb") as f:
                    f.write(cur_seed)
                incomplete_fix_seeds.append(inc_path)
            if u_code != p_code or (u_ok and not (200 <= p_code < 400)):
                divergence_count += 1
                if max_details == 0 or len(divergence_details) < max_details:
                    divergence_details.append(f"seed#{idx}({eff_method} {eff_path or '/'}): unpatched={u_code} vs patched={p_code}")
            return

        bin_mode = "stdin" if mode == "libfuzzer" else mode
        u_code, u_out, u_err, u_crash = run_target(unpatched, cur_seed, timeout_sec, mode=bin_mode, cli_args_template=cli_args_template)
        p_code, p_out, p_err, p_crash = run_target(patched, cur_seed, timeout_sec, mode=bin_mode, cli_args_template=cli_args_template)

        # Check for regression: unpatched passed (code 0), but patched crashed or exited non-zero
        if u_code == 0 and not u_crash and (p_code != 0 or p_crash):
            reg_path = os.path.join(out_dir, f"regression_seed_{idx}.bin")
            with open(reg_path, "wb") as f:
                f.write(cur_seed)
            regression_seeds.append(reg_path)

        # Check for incomplete fix: both triggered crash/sanitizer/fatal exit
        both_crashed = u_crash and p_crash
        if both_crashed:
            inc_path = os.path.join(out_dir, f"incomplete_fix_seed_{idx}.bin")
            with open(inc_path, "wb") as f:
                f.write(cur_seed)
            incomplete_fix_seeds.append(inc_path)

        # Check for non-crashing behavioral divergence across all modes
        if (u_code == 0 and p_code != 0 and not p_crash) or (u_code == 0 and p_code == 0 and u_out != p_out):
            divergence_count += 1
            if max_details == 0 or len(divergence_details) < max_details:
                divergence_details.append(f"seed#{idx}: exit({u_code} vs {p_code}) len({len(u_out)} vs {len(p_out)})")

    inputs_tested = 0
    for idx_seed, cur_seed in enumerate(pool[:]):
        if inputs_tested >= max_inputs:
            break
        inputs_tested += 1
        spec = openapi_probes[idx_seed % len(openapi_probes)] if openapi_probes else None
        _eval_pair(cur_seed, inputs_tested, http_spec=spec)

    # Mutate seeds up to max_inputs (using JSON structural mutations for API/web when applicable)
    while inputs_tested < max_inputs:
        spec = openapi_probes[inputs_tested % len(openapi_probes)] if openapi_probes else None
        if mode == "http" and (json_seed_objs or (spec and spec.get("body") is not None)) and random.random() < 0.8:
            base_obj = spec.get("body") if (spec and spec.get("body") is not None) else random.choice(json_seed_objs)
            mutated_obj = mutate_json_payload(base_obj)
            mutated = json.dumps(mutated_obj).encode("utf-8")
        else:
            base = random.choice(pool)
            mutated = mutate_input(base, patch_tokens=patch_tokens)
        if max_pool == 0 or len(pool) < max_pool:
            pool.append(mutated)
        inputs_tested += 1
        _eval_pair(mutated, inputs_tested, http_spec=spec)

    if sync_corpus_dir and mode != "http":
        corpus_synced_count += sync_corpus_dirs([out_dir], sync_corpus_dir)

    elapsed = round(time.time() - start_time, 3)

    return {
        "status": "success",
        "mode": mode,
        "total_inputs_tested": inputs_tested,
        "regression_detected": len(regression_seeds) > 0,
        "incomplete_fix_detected": len(incomplete_fix_seeds) > 0,
        "divergence_count": divergence_count,
        "regression_seeds": regression_seeds,
        "incomplete_fix_seeds": incomplete_fix_seeds,
        "divergence_details": divergence_details,
        "focus_functions": resolved_focus,
        "patch_tokens_count": len(patch_tokens),
        "corpus_synced_count": corpus_synced_count,
        "structured_http_probes": structured_http_probes,
        "execution_time_sec": elapsed
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX Differential Patch Fuzzer")
    parser.add_argument("--mode", default="stdin", choices=["stdin", "cli_arg", "file", "libfuzzer", "http"], help="Differential execution mode")
    parser.add_argument("--unpatched", default="", help="Path to unpatched target binary")
    parser.add_argument("--patched", default="", help="Path to patched target binary")
    parser.add_argument("--unpatched-url", default="", help="URL to unpatched HTTP target")
    parser.add_argument("--patched-url", default="", help="URL to patched HTTP target")
    parser.add_argument("--method", default="POST", help="HTTP method when mode=http")
    parser.add_argument("--headers-json", default="", help="Optional JSON headers for mode=http")
    parser.add_argument("--cli-args-template", default="", help="CLI args template using {input} or {file}")
    parser.add_argument("--corpus-dir", help="Directory containing initial seeds")
    parser.add_argument("--pov-seed", help="Path to initial PoV crash seed")
    parser.add_argument("--focus-function", action="append", default=[], help="Target function symbol(s) for libFuzzer -focus_function / patch-site focus")
    parser.add_argument("--diff-file", default="", help="Optional unified diff file to extract changed symbols and patch tokens")
    parser.add_argument("--sync-corpus-dir", default="", help="Optional shared corpus directory to sync discovered seeds")
    parser.add_argument("--openapi-spec", default="", help="Optional OpenAPI/Swagger JSON file for structured HTTP differential probing")
    parser.add_argument("--json-template", default="", help="Optional JSON payload template or file for structured HTTP mutation")
    parser.add_argument("--max-inputs", type=int, default=50, help="Max mutated inputs to test")
    parser.add_argument("--timeout", type=float, default=2.0, help="Per-execution timeout in seconds")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Directory to save regression seeds")
    args = parser.parse_args()

    if args.mode == "http":
        if not args.unpatched_url or not args.patched_url:
            parser.error("--unpatched-url and --patched-url are required for mode=http")
    else:
        if not args.unpatched or not args.patched:
            parser.error("--unpatched and --patched are required for binary/cli/file/libfuzzer modes")

    hdrs = None
    if args.headers_json:
        try:
            hdrs = json.loads(args.headers_json)
        except Exception:
            hdrs = None

    seeds = []
    if args.pov_seed and os.path.isfile(args.pov_seed):
        with open(args.pov_seed, "rb") as f:
            seeds.append(f.read())

    if args.corpus_dir and os.path.isdir(args.corpus_dir):
        seeds.extend(_collect_corpus_seeds_from_dir(args.corpus_dir))

    report = run_differential_fuzz(
        unpatched=args.unpatched,
        patched=args.patched,
        seeds=seeds,
        max_inputs=args.max_inputs,
        timeout_sec=args.timeout,
        out_dir=args.out_dir,
        mode=args.mode,
        cli_args_template=args.cli_args_template,
        unpatched_url=args.unpatched_url,
        patched_url=args.patched_url,
        method=args.method,
        headers=hdrs,
        focus_functions=args.focus_function,
        diff_file=args.diff_file,
        sync_corpus_dir=args.sync_corpus_dir,
        openapi_spec=args.openapi_spec,
        json_template=args.json_template,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

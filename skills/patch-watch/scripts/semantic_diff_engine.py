#!/usr/bin/env python3
"""
semantic_diff_engine.py - Pre-vs-Post Cross-Domain Semantic Patch Diff Engine
=============================================================================
Inspects unified diffs, directory pairs (v_{n-1} vs v_n), API schemas,
Cloud/IaC/K8s manifests, and Android Manifest/JADX/JNI artifacts to detect:
  - added_guard (with condition inversion & incomplete-fix checks)
  - weakened_check (removed conjunctive predicates, lowered bounds, removed middleware)
  - removed_guard (deleted auth/permission/nonce/CSRF/bounds checks)
  - new_sink_regression (new dangerous sinks introduced on + lines without sanitizer)
  - caller_callee_1_2_hop (enclosing routes/entrypoints -> sinks)
  - schema_drift (OpenAPI/GraphQL/Proto auth/param/field loosening)
  - iam_widening (Terraform/IAM/K8s RBAC/PodSecurityContext privilege expansion)
  - manifest_exposure (AndroidManifest exported/permission/WebView/JNI deltas)
"""

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_TS_PARSERS: Dict[str, Any] = {}
_TS_INITIALIZED = False


def _get_ts_parser(lang: str) -> Optional[Any]:
    """Lazily initializes optional Tree-Sitter parser for lang, returning None if grammar is unavailable."""
    global _TS_INITIALIZED
    if not _TS_INITIALIZED:
        _TS_INITIALIZED = True
        try:
            import tree_sitter
            try:
                import tree_sitter_languages
                for l in ("c", "cpp", "go", "python", "java", "javascript", "typescript", "php", "rust", "csharp", "ruby"):
                    try:
                        _TS_PARSERS[l] = tree_sitter_languages.get_parser(l)
                    except Exception:
                        pass
            except ImportError:
                for l, mod_name, fn_name in (
                    ("c", "tree_sitter_c", "language"),
                    ("cpp", "tree_sitter_cpp", "language"),
                    ("go", "tree_sitter_go", "language"),
                    ("python", "tree_sitter_python", "language"),
                    ("java", "tree_sitter_java", "language"),
                    ("javascript", "tree_sitter_javascript", "language"),
                    ("typescript", "tree_sitter_typescript", "language_typescript"),
                    ("php", "tree_sitter_php", "language_php"),
                    ("rust", "tree_sitter_rust", "language"),
                    ("csharp", "tree_sitter_c_sharp", "language"),
                    ("ruby", "tree_sitter_ruby", "language"),
                ):
                    try:
                        mod = __import__(mod_name)
                        lfn = getattr(mod, fn_name, None) or getattr(mod, "language", None)
                        if lfn is None:
                            continue
                        _TS_PARSERS[l] = tree_sitter.Parser(tree_sitter.Language(lfn()))
                    except Exception:
                        pass
        except ImportError:
            pass
    return _TS_PARSERS.get((lang or "").lower())


_GUARD_PATTERNS = [
    re.compile(r"\b(if|unless|guard)\b.*?(isadmin|is_admin|admin|user|session|account|login|principal|auth|authorized|authenticated|role|permission|perm|owner|csrf|nonce|token|verify|validate|sanitize|escape|allowlist|whitelist|check_scope|realpath|clean|len\s*\(|<=|>=|<|>|!=|==)", re.I),
    re.compile(r"@(login_required|PreAuthorize|RolesAllowed|Secured|RequireAuth|Middleware|auth)", re.I),
    re.compile(r"\b(abort|return\s+(?:401|403|false|nil|err|null)|throw\s+new\s+(?:Unauthorized|Forbidden|Security)|wp_die|check_ajax_referer|current_user_can)\b", re.I),
]

_SINK_PATTERNS = [
    ("CMDI", re.compile(r"\b(exec\.Command|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|child_process\.(?:exec|spawn)|subprocess\.(?:Popen|run|call|check_output)|os\.system|shell_exec|passthru|proc_open|system|popen)\s*\(", re.I)),
    ("SQLI", re.compile(r"(\.query|\.raw|\bexecute\b|\brawQuery\b|\bStatement\.execute|\bgorm\.Raw|\bPDO->query|\$wpdb->(?:query|get_results)|cursor\.execute)\s*\(.*(\+|%s|\$\{|\{\}|\.format|f[\"'])", re.I)),
    ("XSS", re.compile(r"(\.innerHTML\s*=|\.outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|v-html|eval\s*\(|new\s+Function\s*\()", re.I)),
    ("SSTI", re.compile(r"(render_template_string|Template\s*\(.*\)\.render|jinja2\.Template|freemarker|velocity|Mustache\.render|eval\s*\()", re.I)),
    ("SSRF", re.compile(r"(requests\.(?:get|post|request)|urllib\.request\.urlopen|http\.(?:Get|Post)|fetch\s*\(|axios\.(?:get|post|request)|curl_exec|WebClient)", re.I)),
    ("TRAVERSAL", re.compile(r"(send_file|sendFile|fs\.(?:readFile|createReadStream)|os\.(?:ReadFile|Open)|file_get_contents|openFile|include|require|unpack)\s*\(", re.I)),
    ("DESER_XXE", re.compile(r"(pickle\.loads|yaml\.(?:load|unsafe_load)|unserialize|ObjectInputStream|readObject|marshal\.loads|DocumentBuilderFactory|DOMParser)", re.I)),
    ("PROTOTYPE_POLLUTION", re.compile(r"(Object\.assign|lodash\.merge|_\.merge|deepMerge|extend\s*\(|__proto__|constructor\.prototype)", re.I)),
    ("MEMORY", re.compile(r"\b(memcpy|strcpy|strcat|sprintf|vsprintf|gets|scanf|memmove|realloc|free)\s*\(", re.I)),
    ("ANDROID_WEBVIEW", re.compile(r"(addJavascriptInterface|setJavaScriptEnabled\s*\(\s*true\s*\)|setAllowFileAccess\s*\(\s*true\s*\)|setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|loadUrl\s*\(|Intent\.parseUri)", re.I)),
]

_SANITIZER_HINT = re.compile(r"\b(sanitize|escape|clean|filepath\.Clean|basename|prepared|parameteriz|int\s*\(|strconv|SafeHTML|DOMPurify|validate|allowlist|whitelist|yaml\.safe_load|Loader=SafeLoader|wp_kses|esc_sql|esc_html)\b", re.I)

_ROUTE_RE = re.compile(
    r"(?:@(?:app|router|bp|api|Get|Post|Put|Patch|Delete|RequestMapping)\b[^\n]*\([\"']([^\"']+)[\"']|"
    r"\b(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|get|post|put|patch|delete|add_action)\s*\(\s*[\"']([^\"']+)[\"'])",
    re.I,
)
_FUNC_RE = re.compile(
    r"(?:^|\s)(?:async\s+)?(?:def|func|function|public|private|protected|fn)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|"
    r"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\(",
)


def _truncate_limit(default_limit: int) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return default_limit
    try:
        return int(raw)
    except ValueError:
        return default_limit


def _truncate_text(text: str, default_limit: int) -> str:
    lim = _truncate_limit(default_limit)
    if lim <= 0:
        return text
    return text[:lim]


def _slice_cap(items: list, default_limit: int) -> list:
    lim = _truncate_limit(default_limit)
    if lim <= 0:
        return items
    return items[:lim]


def _locate_cpg_scripts_dir() -> Optional[Path]:
    candidates: List[Path] = []
    skill_dir = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if skill_dir:
        candidates.append(Path(skill_dir) / "cpg-taint" / "scripts")
    candidates.append(Path(__file__).resolve().parents[2] / "cpg-taint" / "scripts")
    skills_path = (os.environ.get("ARTEX_SKILLS_PATH") or "").strip()
    if skills_path:
        candidates.append(Path(skills_path) / "cpg-taint" / "scripts")
    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def detect_language(path: str) -> str:
    ext = Path(path).suffix.lower()
    mapping = {
        ".go": "go", ".py": "python", ".js": "javascript", ".jsx": "javascript",
        ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript",
        ".php": "php", ".java": "java", ".kt": "kotlin", ".c": "c", ".h": "c",
        ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".rs": "rust",
        ".rb": "ruby", ".cs": "csharp", ".yaml": "yaml", ".yml": "yaml",
        ".json": "json", ".tf": "terraform", ".tfvars": "terraform", ".hcl": "terraform",
        ".proto": "proto", ".xml": "xml",
    }
    return mapping.get(ext, "generic")


def alpha_normalize_code(snippet: str, lang: str = "generic") -> str:
    """Normalizes local/minified identifier names while preserving literals, APIs & control structure."""
    if not snippet:
        return ""
    s = re.sub(r"//[^\n]*", "", snippet)
    if lang in ("python", "yaml", "terraform", "ruby"):
        s = re.sub(r"#[^\n]*", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    if lang in ("javascript", "typescript"):
        s = re.sub(r"(?<!\.)\b([a-z_$][a-zA-Z0-9_$]{0,1})\b(?=\s*[,)=.;\]+\-*!=<>?:])", "_V_", s)
    return s


def extract_guards_and_sinks(lines: List[str], lang: str = "generic") -> Tuple[List[str], List[Tuple[str, str]], List[str]]:
    guards: List[str] = []
    sinks: List[Tuple[str, str]] = []
    routes: List[str] = []
    in_block_comment = False
    for ln in lines:
        raw_s = ln.strip()
        if not raw_s:
            continue
        if in_block_comment:
            if "*/" in raw_s:
                in_block_comment = False
            continue
        if raw_s.startswith("/*"):
            if "*/" not in raw_s[2:]:
                in_block_comment = True
            continue
        if raw_s.startswith(("//", "#", "*")):
            continue
        s = _strip_config_comment(raw_s)
        if not s:
            continue
        for gp in _GUARD_PATTERNS:
            if gp.search(s):
                guards.append(_truncate_text(s, 220))
                break
        for cls, sp in _SINK_PATTERNS:
            if sp.search(s):
                sinks.append((cls, _truncate_text(s, 220)))
        for rm in _ROUTE_RE.finditer(s):
            rt = rm.group(1) or rm.group(2)
            if rt:
                routes.append(rt)
    return guards, sinks, routes


def _count_conjuncts(expr: str) -> int:
    return len(re.findall(r"&&|\|\||\band\b|\bor\b", expr, re.I))


def _invert_guard_hint(guard_line: str) -> str:
    s = guard_line.strip()
    s = re.sub(r"^if\s*\(?|\)?\s*\{?$", "", s).strip()
    if "!=" in s:
        return s.replace("!=", "==", 1)
    if "==" in s:
        return s.replace("==", "!=", 1)
    if "<=" in s:
        return s.replace("<=", ">", 1)
    if ">=" in s:
        return s.replace(">=", "<", 1)
    if "<" in s:
        return s.replace("<", ">=", 1)
    if ">" in s:
        return s.replace(">", "<=", 1)
    if s.startswith("!"):
        return s[1:].strip()
    if re.match(r"(?i)^not\s+", s):
        return s[4:].strip()
    return f"negate({s})"


def parse_unified_diff(diff_text: str) -> List[Dict[str, Any]]:
    """Parses git/unified diff into structured per-hunk pre(-) vs post(+) blocks handling /dev/null & renames."""
    hunks: List[Dict[str, Any]] = []
    cur_file = ""
    old_file = ""
    cur_hunk: Optional[Dict[str, Any]] = None

    def flush():
        if cur_hunk is not None:
            hunks.append(cur_hunk)

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            flush()
            cur_hunk = None
            parts = raw.split()
            if len(parts) >= 4:
                old_file = parts[2][2:] if parts[2].startswith("a/") else parts[2]
                cur_file = parts[3][2:] if parts[3].startswith("b/") else parts[3]
            continue
        if raw.startswith("--- "):
            f = raw[4:].strip().split("\t")[0]
            if f != "/dev/null":
                old_file = f[2:] if f.startswith("a/") else f
            continue
        if raw.startswith("+++ "):
            f = raw[4:].strip().split("\t")[0]
            if f == "/dev/null":
                cur_file = old_file
            else:
                cur_file = f[2:] if f.startswith("b/") else f
            continue
        if raw.startswith("rename to "):
            cur_file = raw[10:].strip()
            continue
        if raw.startswith("@@"):
            flush()
            m_fn = re.search(r"@@[^@]*@@\s*(.*)", raw)
            header_ctx = m_fn.group(1).strip() if m_fn else ""
            sym = ""
            if header_ctx:
                fm = _FUNC_RE.search(header_ctx)
                if fm:
                    sym = fm.group(1) or fm.group(2) or ""
            m_ln = re.search(r"\+(\d+)", raw)
            start_ln = int(m_ln.group(1)) if m_ln else 1
            cur_hunk = {
                "file": cur_file or "unknown",
                "language": detect_language(cur_file or ""),
                "start_line": start_ln,
                "header_context": header_ctx,
                "symbol": sym,
                "removed": [],
                "added": [],
                "context": [],
                "pre_lines": [],
                "post_lines": [],
            }
            continue
        if cur_hunk is None:
            continue
        if raw.startswith("-") and not raw.startswith("---"):
            line = raw[1:]
            cur_hunk["removed"].append(line)
            cur_hunk["pre_lines"].append(line)
        elif raw.startswith("+") and not raw.startswith("+++"):
            line = raw[1:]
            cur_hunk["added"].append(line)
            cur_hunk["post_lines"].append(line)
            if not cur_hunk["symbol"]:
                fm = _FUNC_RE.search(line)
                if fm:
                    cur_hunk["symbol"] = fm.group(1) or fm.group(2) or ""
        else:
            line = raw[1:] if raw.startswith(" ") else raw
            cur_hunk["context"].append(line)
            cur_hunk["pre_lines"].append(line)
            cur_hunk["post_lines"].append(line)
            if not cur_hunk["symbol"]:
                fm = _FUNC_RE.search(line)
                if fm:
                    cur_hunk["symbol"] = fm.group(1) or fm.group(2) or ""
    flush()
    return hunks


def _resolve_1_2_hop_call_chain(project_dir: Optional[str], symbol: str, file_path: str) -> List[Dict[str, Any]]:
    if not project_dir or not symbol or not os.path.isdir(project_dir):
        return []
    chain: List[Dict[str, Any]] = []
    scripts_dir = _locate_cpg_scripts_dir()
    if scripts_dir is not None and str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    try:
        import cpg_graph_builder
        G, _ = cpg_graph_builder.build_call_graph(project_dir)
        matched_nodes = [n for n in G.nodes() if n == symbol or n.endswith("::" + symbol)]
        for node in matched_nodes[:3]:
            for caller in list(G.predecessors(node))[:5]:
                ndata = G.nodes.get(caller, {})
                chain.append({
                    "hop": -1,
                    "direction": "caller",
                    "symbol": ndata.get("symbol_name", caller),
                    "file": ndata.get("file", ""),
                    "line": ndata.get("start_line", 0),
                })
                for c2 in list(G.predecessors(caller))[:3]:
                    c2d = G.nodes.get(c2, {})
                    chain.append({
                        "hop": -2,
                        "direction": "caller",
                        "symbol": c2d.get("symbol_name", c2),
                        "file": c2d.get("file", ""),
                        "line": c2d.get("start_line", 0),
                    })
            for callee in list(G.successors(node))[:5]:
                cdata = G.nodes.get(callee, {})
                chain.append({
                    "hop": 1,
                    "direction": "callee",
                    "symbol": cdata.get("symbol_name", callee),
                    "file": cdata.get("file", ""),
                    "line": cdata.get("start_line", 0),
                })
    except Exception as exc:
        sys.stderr.write(f"[semantic_diff_engine] CPG call-chain resolution skipped: {exc}\n")
    return _slice_cap(chain, 20)


def _make_drafts(finding: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    kind = finding["finding_kind"]
    domain = finding["domain_kind"]
    sink_cls = finding.get("sink_class") or "GENERIC"
    route = finding.get("route_or_entrypoint") or "/"
    sym = finding.get("symbol_name") or ""
    inv = (finding.get("ast_delta_json") or {}).get("inversion_hint", "")
    draft_a: Dict[str, Any] = {}
    draft_b: Dict[str, Any] = {}

    if kind in ("added_guard", "removed_guard", "weakened_check"):
        draft_a = {
            "draft_kind": "A_unpatched",
            "domain": domain,
            "vuln_class": sink_cls,
            "target_route": route,
            "symbol": sym,
            "hypothesis": f"Trigger pre-patch path or bypass {kind} predicate ({inv}) via encoding/normalization/method-override/race.",
            "bypass_vectors": ["path_normalization", "content_type_confusion", "case_or_unicode_encoding", "multi_step_race"],
            "condition_hint": inv,
        }
    if kind in ("new_sink_regression", "weakened_check", "schema_drift", "iam_widening", "manifest_exposure", "extension_manifest_widening"):
        draft_b = {
            "draft_kind": "B_regression",
            "domain": domain,
            "vuln_class": sink_cls,
            "target_route": route,
            "symbol": sym,
            "hypothesis": f"Exercise newly introduced or widened surface ({kind}: {sink_cls}) present on patched/unknown build.",
            "probe_focus": finding.get("ast_delta_json", {}),
        }
    return draft_a, draft_b


_TS_FUNC_NODE_TYPES = {
    "function_definition", "function_declaration", "method_declaration",
    "method_definition", "function_item", "arrow_function",
}
_TS_COND_NODE_TYPES = {
    "if_statement", "if_expression", "elif_clause", "unless_statement",
    "guard_statement", "conditional_expression", "switch_statement",
}
_TS_CALL_NODE_TYPES = {
    "call_expression", "call", "new_expression", "method_invocation",
}
_TS_ASSIGN_NODE_TYPES = {
    "assignment_expression", "assignment", "variable_declarator",
    "init_declarator", "short_var_declaration",
}
_TS_COMMENT_NODE_TYPES = {"comment", "line_comment", "block_comment"}


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _ast_count_conjuncts(node: Any, src_bytes: bytes) -> int:
    count = 0
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in _TS_COMMENT_NODE_TYPES:
            continue
        if cur.type in ("binary_expression", "logical_expression", "boolean_operator"):
            op_text = ""
            for ch in cur.children:
                if not ch.is_named:
                    tok = _node_text(ch, src_bytes).strip().lower()
                    if tok in ("&&", "||", "and", "or"):
                        op_text = tok
                        break
            if op_text:
                count += 1
        stack.extend(cur.children)
    return count


def _extract_ts_ast_features(code_text: str, lang: str) -> Optional[Dict[str, Any]]:
    parser = _get_ts_parser(lang)
    if parser is None or not code_text.strip():
        return None
    src_bytes = code_text.encode("utf-8", errors="replace")
    try:
        tree = parser.parse(src_bytes)
    except Exception:
        return None

    guards: List[str] = []
    guard_conjuncts: List[int] = []
    sinks: List[Tuple[str, str]] = []
    routes: List[str] = []
    symbols: List[str] = []
    sanitized_vars: set = set()
    ast_sigs: List[str] = []

    def walk(node: Any):
        if node.type in _TS_COMMENT_NODE_TYPES:
            return
        txt = _node_text(node, src_bytes).strip()

        if node.type in _TS_FUNC_NODE_TYPES:
            name_node = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            if name_node is not None:
                nt = _node_text(name_node, src_bytes)
                fm = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", nt.lstrip("*& "))
                if fm and fm.group(1) not in symbols:
                    symbols.append(fm.group(1))

        if node.type in _TS_COND_NODE_TYPES:
            cond_node = node.child_by_field_name("condition") or node
            header_line = txt.splitlines()[0].strip() if txt else ""
            if any(gp.search(txt) for gp in _GUARD_PATTERNS):
                guards.append(_truncate_text(header_line, 220))
                guard_conjuncts.append(_ast_count_conjuncts(cond_node, src_bytes))
            ast_sigs.append(f"COND:{alpha_normalize_code(_truncate_text(header_line, 120), lang)}")

        elif node.type == "decorated_definition" or node.type == "decorator":
            first_ln = txt.splitlines()[0].strip() if txt else ""
            if any(gp.search(first_ln) for gp in _GUARD_PATTERNS):
                guards.append(_truncate_text(first_ln, 220))
                guard_conjuncts.append(0)
            for rm in _ROUTE_RE.finditer(first_ln):
                rt = rm.group(1) or rm.group(2)
                if rt and rt not in routes:
                    routes.append(rt)

        if node.type in _TS_ASSIGN_NODE_TYPES:
            lhs = node.child_by_field_name("left") or node.child_by_field_name("name") or node.child_by_field_name("declarator")
            rhs = node.child_by_field_name("right") or node.child_by_field_name("value")
            if lhs is not None and rhs is not None:
                rhs_txt = _node_text(rhs, src_bytes)
                if _SANITIZER_HINT.search(rhs_txt):
                    lhs_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", _node_text(lhs, src_bytes).strip())
                    if lhs_m:
                        sanitized_vars.add(lhs_m.group(1))
            if any(sp.search(txt) for _, sp in _SINK_PATTERNS):
                for cls, sp in _SINK_PATTERNS:
                    if sp.search(txt):
                        sinks.append((cls, _truncate_text(re.sub(r"\s+", " ", txt), 220)))
                        ast_sigs.append(f"SINK:{cls}:{alpha_normalize_code(txt, lang)}")

        if node.type in _TS_CALL_NODE_TYPES:
            flat_txt = re.sub(r"\s+", " ", txt)
            for cls, sp in _SINK_PATTERNS:
                if sp.search(flat_txt):
                    sinks.append((cls, _truncate_text(flat_txt, 220)))
                    ast_sigs.append(f"CALL:{cls}:{alpha_normalize_code(flat_txt, lang)}")
            for rm in _ROUTE_RE.finditer(flat_txt):
                rt = rm.group(1) or rm.group(2)
                if rt and rt not in routes:
                    routes.append(rt)
            if any(gp.search(flat_txt) for gp in _GUARD_PATTERNS) and len(flat_txt) <= 180:
                ast_sigs.append(f"GUARDCALL:{alpha_normalize_code(flat_txt, lang)}")

        for ch in node.children:
            walk(ch)

    walk(tree.root_node)

    # Deduplicate sinks while preserving order
    dedup_sinks: List[Tuple[str, str]] = []
    seen_s: set = set()
    for cls, expr in sinks:
        key = (cls, alpha_normalize_code(expr, lang))
        if key not in seen_s:
            seen_s.add(key)
            dedup_sinks.append((cls, expr))

    return {
        "guards": list(dict.fromkeys(guards)),
        "guard_conjuncts": guard_conjuncts,
        "sinks": dedup_sinks,
        "routes": routes,
        "symbols": symbols,
        "sanitized_vars": sanitized_vars,
        "ast_sigs": list(dict.fromkeys(ast_sigs)),
    }


def _sink_expr_is_sanitized(sink_expr: str, added_lines: List[str], ast_sanitized_vars: Optional[set] = None) -> bool:
    if _SANITIZER_HINT.search(sink_expr or ""):
        return True
    assigned_sanitized: set = set(ast_sanitized_vars or set())
    for ln in added_lines:
        if _SANITIZER_HINT.search(ln):
            m_asg = re.match(r"\s*(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::?=)\s*", ln)
            if m_asg:
                assigned_sanitized.add(m_asg.group(1))
    if not assigned_sanitized:
        return False
    tokens = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", sink_expr or ""))
    return bool(tokens & assigned_sanitized)


def analyze_code_hunk(h: Dict[str, Any], domain_kind: str = "git_repo", project_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    lang = h.get("language") or detect_language(h.get("file", ""))
    pre_text = "\n".join(h.get("pre_lines") or (h["context"] + h["removed"]))
    post_text = "\n".join(h.get("post_lines") or (h["context"] + h["added"]))

    pre_ast = _extract_ts_ast_features(pre_text, lang)
    post_ast = _extract_ts_ast_features(post_text, lang)
    ctx_ast = _extract_ts_ast_features("\n".join(h.get("context") or []), lang)

    analysis_mode = "regex_fallback"
    ast_node_delta: Dict[str, Any] = {}
    ast_sanitized_vars: set = set()

    if pre_ast is not None and post_ast is not None:
        analysis_mode = "tree_sitter"
        pre_sigs = set(pre_ast["ast_sigs"])
        post_sigs = set(post_ast["ast_sigs"])
        added_sigs = sorted(post_sigs - pre_sigs)
        removed_sigs = sorted(pre_sigs - post_sigs)
        ast_node_delta = {
            "added_ast_nodes": _slice_cap(added_sigs, 12),
            "removed_ast_nodes": _slice_cap(removed_sigs, 12),
        }
        ast_sanitized_vars = set(post_ast["sanitized_vars"])

        ctx_guard_set = set((ctx_ast or {}).get("guards") or [])
        rem_guards = [g for g in pre_ast["guards"] if g not in set(post_ast["guards"]) and g not in ctx_guard_set]
        add_guards = [g for g in post_ast["guards"] if g not in set(pre_ast["guards"]) and g not in ctx_guard_set]
        # Supplement with line-level guards if AST missed non-standard framework decorators/throws
        rx_rem_g, rx_rem_s, rx_rem_r = extract_guards_and_sinks(h["removed"])
        rx_add_g, rx_add_s, rx_add_r = extract_guards_and_sinks(h["added"])
        if not rem_guards and rx_rem_g:
            rem_guards = rx_rem_g
        if not add_guards and rx_add_g:
            add_guards = rx_add_g

        pre_sink_norms = {alpha_normalize_code(s, lang) for _, s in pre_ast["sinks"]}
        ctx_sink_norms = {alpha_normalize_code(s, lang) for _, s in ((ctx_ast or {}).get("sinks") or [])}
        rem_sinks = [(c, s) for c, s in pre_ast["sinks"] if alpha_normalize_code(s, lang) not in ctx_sink_norms]
        add_sinks = [(c, s) for c, s in post_ast["sinks"] if alpha_normalize_code(s, lang) not in ctx_sink_norms]
        ctx_sinks = (ctx_ast or {}).get("sinks") or []

        rem_routes = pre_ast["routes"] or rx_rem_r
        add_routes = post_ast["routes"] or rx_add_r
        ctx_routes = (ctx_ast or {}).get("routes") or []
        if not h.get("symbol"):
            syms = post_ast["symbols"] or pre_ast["symbols"]
            if syms:
                h["symbol"] = syms[0]

        rem_conj = sum(pre_ast["guard_conjuncts"]) if pre_ast["guard_conjuncts"] else sum(_count_conjuncts(g) for g in rem_guards)
        add_conj = sum(post_ast["guard_conjuncts"]) if post_ast["guard_conjuncts"] else sum(_count_conjuncts(g) for g in add_guards)
    else:
        rem_guards, rem_sinks, rem_routes = extract_guards_and_sinks(h["removed"])
        add_guards, add_sinks, add_routes = extract_guards_and_sinks(h["added"])
        ctx_guards, ctx_sinks, ctx_routes = extract_guards_and_sinks(h["context"])
        rem_conj = sum(_count_conjuncts(g) for g in rem_guards)
        add_conj = sum(_count_conjuncts(g) for g in add_guards)

    all_routes = list(dict.fromkeys(add_routes + rem_routes + ctx_routes))
    route = all_routes[0] if all_routes else ""
    sink_cls = (add_sinks[0][0] if add_sinks else (rem_sinks[0][0] if rem_sinks else (ctx_sinks[0][0] if ctx_sinks else "AUTHZ")))
    chain = _resolve_1_2_hop_call_chain(project_dir, h.get("symbol", ""), h.get("file", ""))
    if not route:
        for c in chain:
            if c.get("direction") == "caller" and "/" in str(c.get("symbol", "")):
                route = c["symbol"]
                break

    findings: List[Dict[str, Any]] = []

    if rem_guards and add_guards:
        rem_strict = any(k in "\n".join(rem_guards).lower() for k in ("isadmin", "is_admin", "current_user_can", "preauthorize", "===", "allowlist"))
        add_strict = any(k in "\n".join(add_guards).lower() for k in ("isadmin", "is_admin", "current_user_can", "preauthorize", "===", "allowlist"))
        if (rem_conj > add_conj) or (rem_strict and not add_strict) or (len(rem_guards) > len(add_guards)):
            delta_payload: Dict[str, Any] = {
                "analysis_mode": analysis_mode,
                "removed_guards": _slice_cap(rem_guards, 6),
                "added_guards": _slice_cap(add_guards, 6),
                "normalized_removed": alpha_normalize_code(rem_guards[0], lang),
                "normalized_added": alpha_normalize_code(add_guards[0], lang),
                "inversion_hint": _invert_guard_hint(add_guards[0]),
            }
            if ast_node_delta:
                delta_payload["ast_node_delta"] = ast_node_delta
            f = {
                "finding_kind": "weakened_check",
                "domain_kind": domain_kind,
                "language": lang,
                "file_path": h["file"],
                "symbol_name": h["symbol"],
                "route_or_entrypoint": route,
                "sink_class": sink_cls,
                "confidence": 0.90 if analysis_mode == "tree_sitter" else 0.86,
                "ast_delta_json": delta_payload,
                "call_chain_json": chain,
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)

    if rem_guards and not add_guards:
        delta_payload = {
            "analysis_mode": analysis_mode,
            "removed_guards": _slice_cap(rem_guards, 6),
            "inversion_hint": "guard_removed_in_patch",
        }
        if ast_node_delta:
            delta_payload["ast_node_delta"] = ast_node_delta
        f = {
            "finding_kind": "removed_guard",
            "domain_kind": domain_kind,
            "language": lang,
            "file_path": h["file"],
            "symbol_name": h["symbol"],
            "route_or_entrypoint": route,
            "sink_class": sink_cls,
            "confidence": 0.91 if analysis_mode == "tree_sitter" else 0.88,
            "ast_delta_json": delta_payload,
            "call_chain_json": chain,
        }
        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
        findings.append(f)

    if add_guards and not (rem_guards and len(rem_guards) > len(add_guards)):
        inv = _invert_guard_hint(add_guards[0])
        delta_payload = {
            "analysis_mode": analysis_mode,
            "added_guards": _slice_cap(add_guards, 6),
            "normalized_added": alpha_normalize_code(add_guards[0], lang),
            "inversion_hint": inv,
        }
        if ast_node_delta:
            delta_payload["ast_node_delta"] = ast_node_delta
        f = {
            "finding_kind": "added_guard",
            "domain_kind": domain_kind,
            "language": lang,
            "file_path": h["file"],
            "symbol_name": h["symbol"],
            "route_or_entrypoint": route,
            "sink_class": sink_cls,
            "confidence": 0.86 if analysis_mode == "tree_sitter" else 0.82,
            "ast_delta_json": delta_payload,
            "call_chain_json": chain,
        }
        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
        findings.append(f)

    rem_sink_sigs = {alpha_normalize_code(s, lang) for _, s in rem_sinks}
    new_sinks = [
        (cls, expr)
        for cls, expr in add_sinks
        if alpha_normalize_code(expr, lang) not in rem_sink_sigs
        and not _sink_expr_is_sanitized(expr, h["added"], ast_sanitized_vars=ast_sanitized_vars)
    ]
    if new_sinks:
        cls, _expr = new_sinks[0]
        delta_payload = {
            "analysis_mode": analysis_mode,
            "new_sinks": [{"class": c, "expr": e, "norm": alpha_normalize_code(e, lang)} for c, e in _slice_cap(new_sinks, 6)],
            "has_sanitizer_on_added_lines": False,
        }
        if ast_node_delta:
            delta_payload["ast_node_delta"] = ast_node_delta
        f = {
            "finding_kind": "new_sink_regression",
            "domain_kind": domain_kind,
            "language": lang,
            "file_path": h["file"],
            "symbol_name": h["symbol"],
            "route_or_entrypoint": route,
            "sink_class": cls,
            "confidence": 0.88 if analysis_mode == "tree_sitter" else 0.84,
            "ast_delta_json": delta_payload,
            "call_chain_json": chain,
        }
        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
        findings.append(f)

    return findings


def diff_api_schemas(prev_obj: Dict[str, Any], curr_obj: Dict[str, Any], source_label: str = "openapi") -> List[Dict[str, Any]]:
    """Semantically diffs two OpenAPI/GraphQL JSON surface objects."""
    findings: List[Dict[str, Any]] = []
    prev_paths = prev_obj.get("paths") or {}
    curr_paths = curr_obj.get("paths") or {}
    if isinstance(prev_paths, dict) and isinstance(curr_paths, dict):
        for path, methods in curr_paths.items():
            if not isinstance(methods, dict):
                continue
            prev_methods = prev_paths.get(path) if isinstance(prev_paths.get(path), dict) else {}
            for m, op in methods.items():
                if m.lower() not in ("get", "post", "put", "patch", "delete", "options", "head") or not isinstance(op, dict):
                    continue
                prev_op = prev_methods.get(m) if isinstance(prev_methods, dict) else None
                if prev_op is None:
                    f = {
                        "finding_kind": "schema_drift",
                        "domain_kind": "api_schema",
                        "language": source_label,
                        "file_path": path,
                        "symbol_name": f"{m.upper()} {path}",
                        "route_or_entrypoint": path,
                        "sink_class": "NEW_ENDPOINT",
                        "confidence": 0.80,
                        "ast_delta_json": {"change": "added_operation", "method": m.upper(), "path": path, "security": op.get("security")},
                        "call_chain_json": [],
                    }
                    f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
                    findings.append(f)
                elif isinstance(prev_op, dict):
                    p_sec = prev_op.get("security") or []
                    c_sec = op.get("security") or []
                    if p_sec and not c_sec:
                        f = {
                            "finding_kind": "weakened_check",
                            "domain_kind": "api_schema",
                            "language": source_label,
                            "file_path": path,
                            "symbol_name": f"{m.upper()} {path}",
                            "route_or_entrypoint": path,
                            "sink_class": "AUTHZ",
                            "confidence": 0.92,
                            "ast_delta_json": {"change": "security_removed", "prev_security": p_sec, "inversion_hint": "omit_auth_header"},
                            "call_chain_json": [],
                        }
                        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
                        findings.append(f)
                    p_params = {p.get("name"): p for p in (prev_op.get("parameters") or []) if isinstance(p, dict)}
                    c_params = {p.get("name"): p for p in (op.get("parameters") or []) if isinstance(p, dict)}
                    added_params = [k for k in c_params if k not in p_params]
                    unrequired = [k for k, v in c_params.items() if k in p_params and p_params[k].get("required") and not v.get("required")]
                    if added_params or unrequired:
                        f = {
                            "finding_kind": "schema_drift",
                            "domain_kind": "api_schema",
                            "language": source_label,
                            "file_path": path,
                            "symbol_name": f"{m.upper()} {path}",
                            "route_or_entrypoint": path,
                            "sink_class": "MASS_ASSIGNMENT_OR_PARAM",
                            "confidence": 0.78,
                            "ast_delta_json": {"added_params": added_params, "relaxed_required": unrequired},
                            "call_chain_json": [],
                        }
                        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
                        findings.append(f)

    p_gql_types = (prev_obj.get("__schema") or prev_obj).get("types")
    c_gql_types = (curr_obj.get("__schema") or curr_obj).get("types")
    if isinstance(p_gql_types, list) and isinstance(c_gql_types, list):
        def _gql_fields(tlist):
            out = {}
            for t in tlist:
                if not isinstance(t, dict):
                    continue
                tname = t.get("name") or ""
                if not tname or tname.startswith("__"):
                    continue
                for fld in (t.get("fields") or []):
                    if isinstance(fld, dict) and fld.get("name"):
                        out[f"{tname}.{fld['name']}"] = fld
            return out
        pf, cf = _gql_fields(p_gql_types), _gql_fields(c_gql_types)
        for k, _fld in cf.items():
            if k not in pf:
                f = {
                    "finding_kind": "schema_drift",
                    "domain_kind": "api_schema",
                    "language": "graphql",
                    "file_path": "/graphql",
                    "symbol_name": k,
                    "route_or_entrypoint": "/graphql",
                    "sink_class": "NEW_ENDPOINT" if k.startswith(("Query.", "Mutation.")) else "MASS_ASSIGNMENT_OR_PARAM",
                    "confidence": 0.80,
                    "ast_delta_json": {"change": "graphql_field_added", "field": k},
                    "call_chain_json": [],
                }
                f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
                findings.append(f)
    return findings


def diff_text_api_schemas(prev_text: str, curr_text: str, file_path: str = "schema.graphql") -> List[Dict[str, Any]]:
    """Diffs GraphQL SDL (.graphql/.gql) and Protobuf (.proto) schemas for new operations or removed auth directives."""
    findings: List[Dict[str, Any]] = []
    fp_low = (file_path or "").lower()
    if fp_low.endswith(".proto") or "rpc " in curr_text:
        rpc_re = re.compile(r"\brpc\s+([A-Za-z0-9_]+)\s*\(")
        prev_rpcs = set(rpc_re.findall(prev_text or ""))
        curr_rpcs = set(rpc_re.findall(curr_text or ""))
        for rname in sorted(curr_rpcs - prev_rpcs):
            f = {
                "finding_kind": "schema_drift",
                "domain_kind": "api_schema",
                "language": "proto",
                "file_path": file_path,
                "symbol_name": rname,
                "route_or_entrypoint": f"/{rname}",
                "sink_class": "NEW_ENDPOINT",
                "confidence": 0.80,
                "ast_delta_json": {"change": "proto_rpc_added", "rpc": rname},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)
        if re.search(r"auth|role|require_auth|security", prev_text or "", re.I) and not re.search(r"auth|role|require_auth|security", curr_text or "", re.I):
            f = {
                "finding_kind": "weakened_check",
                "domain_kind": "api_schema",
                "language": "proto",
                "file_path": file_path,
                "symbol_name": Path(file_path).stem,
                "route_or_entrypoint": "/",
                "sink_class": "AUTHZ",
                "confidence": 0.88,
                "ast_delta_json": {"change": "proto_auth_option_removed", "inversion_hint": "omit_auth_metadata"},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)
    else:
        gql_op_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:", re.M)
        prev_ops = set(gql_op_re.findall(prev_text or ""))
        curr_ops = set(gql_op_re.findall(curr_text or ""))
        for op in sorted(curr_ops - prev_ops):
            f = {
                "finding_kind": "schema_drift",
                "domain_kind": "api_schema",
                "language": "graphql",
                "file_path": file_path,
                "symbol_name": op,
                "route_or_entrypoint": "/graphql",
                "sink_class": "NEW_ENDPOINT",
                "confidence": 0.78,
                "ast_delta_json": {"change": "graphql_sdl_field_added", "field": op},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)
        if re.search(r"@(?:auth|hasRole|authenticated|requiresAuth)", prev_text or "", re.I) and not re.search(r"@(?:auth|hasRole|authenticated|requiresAuth)", curr_text or "", re.I):
            f = {
                "finding_kind": "weakened_check",
                "domain_kind": "api_schema",
                "language": "graphql",
                "file_path": file_path,
                "symbol_name": Path(file_path).stem,
                "route_or_entrypoint": "/graphql",
                "sink_class": "AUTHZ",
                "confidence": 0.90,
                "ast_delta_json": {"change": "graphql_auth_directive_removed", "inversion_hint": "unauth_graphql_query"},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)
    return findings


def _strip_config_comment(line: str) -> str:
    s = line.strip()
    if not s or s.startswith(("#", "//", "/*", "*")):
        return ""
    # Strip unquoted inline # or // comments
    in_q = ""
    i = 0
    while i < len(s):
        ch = s[i]
        if ch in ('"', "'"):
            if not in_q:
                in_q = ch
            elif in_q == ch and (i == 0 or s[i - 1] != "\\"):
                in_q = ""
        elif not in_q:
            if ch == "#" and (i == 0 or s[i - 1].isspace()):
                return s[:i].rstrip()
            if ch == "/" and i + 1 < len(s) and s[i + 1] == "/" and (i == 0 or s[i - 1].isspace()):
                return s[:i].rstrip()
        i += 1
    return s


def diff_cloud_k8s_manifests(prev_text: str, curr_text: str, file_path: str = "manifest.yaml") -> List[Dict[str, Any]]:
    """Detects privilege escalations and IAM/K8s/Terraform widening between pre and post configs."""
    findings: List[Dict[str, Any]] = []
    risk_checks = [
        ("PRIVILEGED_CONTAINER", re.compile(r"privileged\s*:\s*true", re.I), 0.92),
        ("HOST_NAMESPACE_ESCAPE", re.compile(r"(?:hostPID|hostNetwork|hostIPC)\s*:\s*true", re.I), 0.89),
        ("DANGEROUS_CAPABILITY", re.compile(r"(?:SYS_ADMIN|NET_ADMIN|ALL)\b"), 0.86),
        ("IAM_WILDCARD_POLICY", re.compile(r'["\'](?:Action|Principal|Resource)["\']\s*[:=]\s*(?:\[\s*)?["\']\*["\']', re.I), 0.90),
        ("IAM_PASSROLE", re.compile(r"iam:PassRole|sts:AssumeRole", re.I), 0.80),
        ("PUBLIC_ACL_OR_INGRESS", re.compile(r"(?:0\.0\.0\.0/0|public-read|allUsers|allAuthenticatedUsers)", re.I), 0.84),
        ("ROOT_FILESYSTEM_WRITABLE", re.compile(r"readOnlyRootFilesystem\s*:\s*false|allowPrivilegeEscalation\s*:\s*true", re.I), 0.84),
    ]
    prev_lines = {c for l in prev_text.splitlines() if (c := _strip_config_comment(l))}
    curr_lines = [c for l in curr_text.splitlines() if (c := _strip_config_comment(l))]
    for line in curr_lines:
        if line in prev_lines:
            continue
        for cls, rx, conf in risk_checks:
            if rx.search(line):
                f = {
                    "finding_kind": "iam_widening",
                    "domain_kind": "k8s" if ("kind:" in curr_text or "apiVersion:" in curr_text) else "cloud_iac",
                    "language": detect_language(file_path),
                    "file_path": file_path,
                    "symbol_name": cls,
                    "route_or_entrypoint": file_path,
                    "sink_class": cls,
                    "confidence": conf,
                    "ast_delta_json": {"added_line": _truncate_text(line, 240), "risk": cls},
                    "call_chain_json": [],
                }
                f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
                findings.append(f)

    prev_active = "\n".join(prev_lines)
    curr_active = "\n".join(curr_lines)
    if ("NetworkPolicy" in prev_active and "NetworkPolicy" not in curr_active) or ('"Condition"' in prev_active and '"Condition"' not in curr_active):
        f = {
            "finding_kind": "weakened_check",
            "domain_kind": "cloud_iac",
            "language": detect_language(file_path),
            "file_path": file_path,
            "symbol_name": "REMOVED_IAM_OR_NETPOL_GUARD",
            "route_or_entrypoint": file_path,
            "sink_class": "CLOUD_IAM",
            "confidence": 0.90,
            "ast_delta_json": {"change": "condition_or_network_policy_removed", "inversion_hint": "direct_unconditional_access"},
            "call_chain_json": [],
        }
        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
        findings.append(f)
    return findings


def diff_android_manifests(prev_xml: str, curr_xml: str, file_path: str = "AndroidManifest.xml") -> List[Dict[str, Any]]:
    """Semantically diffs two AndroidManifest XML strings (or partial manifest hunk fragments)."""
    AND_NS = "{http://schemas.android.com/apk/res/android}"
    findings: List[Dict[str, Any]] = []

    def parse_comps(xml_text: str) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str], bool]:
        comps: Dict[str, Dict[str, Any]] = {}
        app_flags: Dict[str, str] = {}
        try:
            root = ET.fromstring(xml_text)
        except Exception:
            return comps, app_flags, False
        app = root if root.tag == "application" else root.find("application")
        if app is not None:
            for attr in ("debuggable", "allowBackup", "usesCleartextTraffic"):
                app_flags[attr] = app.attrib.get(AND_NS + attr, app.attrib.get("android:" + attr, ""))
            for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                for el in app.findall(tag):
                    name = el.attrib.get(AND_NS + "name", el.attrib.get("android:name", ""))
                    if not name:
                        continue
                    exp = el.attrib.get(AND_NS + "exported", el.attrib.get("android:exported", ""))
                    perm = el.attrib.get(AND_NS + "permission", el.attrib.get("android:permission", ""))
                    grant_uri = el.attrib.get(AND_NS + "grantUriPermissions", el.attrib.get("android:grantUriPermissions", ""))
                    intents = len(el.findall("intent-filter"))
                    is_exp = (exp.lower() == "true") or (exp == "" and intents > 0)
                    comps[f"{tag}:{name}"] = {"exported": is_exp, "permission": perm, "grant_uri": grant_uri, "intents": intents}
        return comps, app_flags, True

    p_comps, p_flags, p_ok = parse_comps(prev_xml)
    c_comps, c_flags, c_ok = parse_comps(curr_xml)

    # Partial hunk fallback when diff contains attribute lines without balanced XML tags
    if not p_ok or not c_ok:
        for attr in ("debuggable", "allowBackup", "usesCleartextTraffic"):
            if re.search(rf'android:{attr}\s*=\s*["\']true["\']', curr_xml) and not re.search(rf'android:{attr}\s*=\s*["\']true["\']', prev_xml):
                c_flags[attr] = "true"
            elif attr in ("allowBackup", "usesCleartextTraffic") and re.search(rf'android:{attr}\s*=\s*["\']false["\']', prev_xml) and not re.search(rf'android:{attr}\s*=\s*["\']false["\']', curr_xml):
                p_flags[attr] = "false"
                c_flags[attr] = ""
        for m in re.finditer(r'<(activity|activity-alias|service|receiver|provider)\b([^>]*)>', curr_xml):
            tag, attrs = m.group(1), m.group(2)
            nm = re.search(r'android:name\s*=\s*["\']([^"\']+)["\']', attrs)
            if not nm:
                continue
            cname = nm.group(1)
            exp_m = re.search(r'android:exported\s*=\s*["\']([^"\']+)["\']', attrs)
            grant_m = re.search(r'android:grantUriPermissions\s*=\s*["\']([^"\']+)["\']', attrs)
            is_exp = bool(exp_m and exp_m.group(1).lower() == "true")
            grant_val = grant_m.group(1) if grant_m else ""
            if is_exp or grant_val.lower() == "true":
                c_comps[f"{tag}:{cname}"] = {"exported": is_exp, "permission": "", "grant_uri": grant_val, "intents": 0}
        if re.search(r'android:exported\s*=\s*["\']true["\']', curr_xml) and not c_comps:
            c_comps["component:manifest_hunk"] = {"exported": True, "permission": "", "grant_uri": "", "intents": 0}
        if re.search(r'android:grantUriPermissions\s*=\s*["\']true["\']', curr_xml) and not c_comps:
            c_comps["provider:manifest_hunk"] = {"exported": False, "permission": "", "grant_uri": "true", "intents": 0}

    for attr in ("debuggable", "allowBackup", "usesCleartextTraffic"):
        curr_v = c_flags.get(attr, "").lower()
        prev_v = p_flags.get(attr, "").lower()
        enabled_now = (curr_v == "true" and prev_v != "true")
        hardening_removed = (attr in ("allowBackup", "usesCleartextTraffic") and prev_v == "false" and curr_v != "false")
        if enabled_now or hardening_removed:
            f = {
                "finding_kind": "manifest_exposure",
                "domain_kind": "android_apk",
                "language": "xml",
                "file_path": file_path,
                "symbol_name": f"application.{attr}",
                "route_or_entrypoint": attr,
                "sink_class": "ANDROID_CONFIG",
                "confidence": 0.90 if enabled_now else 0.85,
                "ast_delta_json": {
                    "flag": attr,
                    "prev": p_flags.get(attr, ""),
                    "curr": c_flags.get(attr, ""),
                    "rule": "enabled" if enabled_now else "hardening_removed",
                },
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)

    for key, info in c_comps.items():
        prev_info = p_comps.get(key)
        newly_exported = info["exported"] and (not prev_info or not prev_info["exported"])
        perm_removed = prev_info and prev_info.get("permission") and not info.get("permission")
        grant_uri_enabled = info.get("grant_uri", "").lower() == "true" and (not prev_info or prev_info.get("grant_uri", "").lower() != "true")
        if newly_exported or perm_removed:
            f = {
                "finding_kind": "manifest_exposure",
                "domain_kind": "android_apk",
                "language": "xml",
                "file_path": file_path,
                "symbol_name": key,
                "route_or_entrypoint": key,
                "sink_class": "ANDROID_IPC",
                "confidence": 0.91 if newly_exported else 0.88,
                "ast_delta_json": {"component": key, "prev": prev_info, "curr": info},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)
        if grant_uri_enabled:
            f = {
                "finding_kind": "manifest_exposure",
                "domain_kind": "android_apk",
                "language": "xml",
                "file_path": file_path,
                "symbol_name": f"{key}.grantUriPermissions",
                "route_or_entrypoint": key,
                "sink_class": "ANDROID_CONTENT_PROVIDER",
                "confidence": 0.90,
                "ast_delta_json": {"component": key, "flag": "grantUriPermissions", "prev": prev_info, "curr": info},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)
    return findings


_EXT_HIGH_RISK_PERMS = {
    "cookies", "webrequest", "webrequestblocking", "declarativenetrequest",
    "debugger", "management", "nativemessaging", "downloads", "clipboardread",
    "<all_urls>", "http://*/*", "https://*/*", "*://*/*", "tabs", "scripting",
}


def diff_extension_manifests(prev_text: str, curr_text: str, file_path: str = "manifest.json") -> List[Dict[str, Any]]:
    """Semantically diffs two WebExtension manifest.json files for permission/host/WAR/connectable/CSP widening."""
    findings: List[Dict[str, Any]] = []

    def _parse_manifest(txt: str) -> Dict[str, Any]:
        cleaned = txt.split("\n// extension_scripts:", 1)[0].strip()
        return json.loads(cleaned or "{}")

    try:
        prev_m = _parse_manifest(prev_text)
        curr_m = _parse_manifest(curr_text)
    except Exception:
        return findings

    prev_perms = {str(x).lower() for x in (prev_m.get("permissions") or []) + (prev_m.get("host_permissions") or []) + (prev_m.get("optional_permissions") or [])}
    curr_perms_raw = (curr_m.get("permissions") or []) + (curr_m.get("host_permissions") or []) + (curr_m.get("optional_permissions") or [])
    for raw_p in curr_perms_raw:
        p = str(raw_p)
        pl = p.lower()
        if pl not in prev_perms and (pl in _EXT_HIGH_RISK_PERMS or pl.startswith(("http://", "https://", "*://"))):
            f = {
                "finding_kind": "extension_manifest_widening",
                "domain_kind": "browser_extension",
                "language": "json",
                "file_path": file_path,
                "symbol_name": f"permission:{p}",
                "route_or_entrypoint": f"manifest.permissions:{p}",
                "sink_class": "EXT_MANIFEST",
                "confidence": 0.92,
                "ast_delta_json": {"added_permission": p},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)

    prev_war = json.dumps(prev_m.get("web_accessible_resources") or [], sort_keys=True)
    curr_war = curr_m.get("web_accessible_resources") or []
    curr_war_s = json.dumps(curr_war, sort_keys=True)
    if curr_war and curr_war_s != prev_war:
        has_wild = "<all_urls>" in curr_war_s or "*://*/*" in curr_war_s or "https://*/*" in curr_war_s
        f = {
            "finding_kind": "extension_manifest_widening",
            "domain_kind": "browser_extension",
            "language": "json",
            "file_path": file_path,
            "symbol_name": "web_accessible_resources",
            "route_or_entrypoint": "manifest.web_accessible_resources",
            "sink_class": "EXT_MANIFEST",
            "confidence": 0.90 if has_wild else 0.80,
            "ast_delta_json": {"wildcard_matches": has_wild, "curr": curr_war[:10] if isinstance(curr_war, list) else curr_war},
            "call_chain_json": [],
        }
        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
        findings.append(f)

    prev_ec = prev_m.get("externally_connectable") or {}
    curr_ec = curr_m.get("externally_connectable") or {}
    if isinstance(curr_ec, dict) and curr_ec != prev_ec:
        added_matches = sorted(set(str(x) for x in (curr_ec.get("matches") or [])) - set(str(x) for x in (prev_ec.get("matches") or [])))
        added_ids = sorted(set(str(x) for x in (curr_ec.get("ids") or [])) - set(str(x) for x in (prev_ec.get("ids") or [])))
        if added_matches or added_ids:
            f = {
                "finding_kind": "extension_manifest_widening",
                "domain_kind": "browser_extension",
                "language": "json",
                "file_path": file_path,
                "symbol_name": "externally_connectable",
                "route_or_entrypoint": "manifest.externally_connectable",
                "sink_class": "EXT_IPC",
                "confidence": 0.93 if ("*" in added_ids or any("*." in m or "<all_urls>" in m for m in added_matches)) else 0.84,
                "ast_delta_json": {"added_matches": added_matches, "added_ids": added_ids},
                "call_chain_json": [],
            }
            f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
            findings.append(f)

    prev_csp = json.dumps(prev_m.get("content_security_policy") or "", sort_keys=True)
    curr_csp = json.dumps(curr_m.get("content_security_policy") or "", sort_keys=True)
    if curr_csp != prev_csp and any(tok in curr_csp for tok in ("unsafe-eval", "unsafe-inline", "wasm-unsafe-eval", "http://", "*")):
        f = {
            "finding_kind": "extension_manifest_widening",
            "domain_kind": "browser_extension",
            "language": "json",
            "file_path": file_path,
            "symbol_name": "content_security_policy",
            "route_or_entrypoint": "manifest.content_security_policy",
            "sink_class": "EXT_CSP",
            "confidence": 0.89,
            "ast_delta_json": {"prev_csp": prev_m.get("content_security_policy"), "curr_csp": curr_m.get("content_security_policy")},
            "call_chain_json": [],
        }
        f["draft_a_json"], f["draft_b_json"] = _make_drafts(f)
        findings.append(f)

    return findings


def analyze_diff(
    diff_text: str = "",
    domain_kind: str = "git_repo",
    project_dir: Optional[str] = None,
    prev_manifest: Optional[str] = None,
    curr_manifest: Optional[str] = None,
    prev_schema: Optional[str] = None,
    curr_schema: Optional[str] = None,
    prev_iac: Optional[str] = None,
    curr_iac: Optional[str] = None,
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    if diff_text:
        for h in parse_unified_diff(diff_text):
            fp = (h.get("file") or "").lower()
            rem_text = "\n".join(h["removed"])
            add_text = "\n".join(h["added"])
            combined_hunk = rem_text + "\n" + add_text + "\n" + "\n".join(h.get("context") or [])
            if fp.endswith("androidmanifest.xml"):
                low_hunk = (rem_text + "\n" + add_text).lower()
                if any(tok in low_hunk for tok in (
                    "android:exported", "android:debuggable", "android:permission",
                    "android:allowbackup", "android:usescleartexttraffic", "android:granturipermissions",
                )):
                    findings.extend(diff_android_manifests(rem_text, add_text, h["file"]))
            elif fp.endswith((".graphql", ".gql", ".proto")):
                findings.extend(diff_text_api_schemas(rem_text, add_text, h["file"]))
            elif fp.endswith((".tf", ".tfvars", ".hcl")) or ("iam" in fp and fp.endswith(".json")) or ("k8s" in fp or "helm" in fp) or (
                fp.endswith((".yaml", ".yml")) and re.search(r"(?:apiVersion|kind:|privileged|hostPID|hostNetwork|hostIPC|NetworkPolicy|capabilities|allowPrivilegeEscalation)", combined_hunk, re.I)
            ):
                findings.extend(diff_cloud_k8s_manifests(rem_text, add_text, h["file"]))
            elif fp.endswith("manifest.json") and ('"manifest_version"' in combined_hunk or domain_kind == "browser_extension"):
                try:
                    json.loads((rem_text or "{}").split("\n// extension_scripts:", 1)[0])
                    json.loads((add_text or "{}").split("\n// extension_scripts:", 1)[0])
                    findings.extend(diff_extension_manifests(rem_text or "{}", add_text or "{}", h["file"]))
                except Exception:
                    findings.extend(analyze_code_hunk(h, domain_kind=domain_kind, project_dir=project_dir))
            elif fp.endswith(".json") and ('"paths"' in combined_hunk or '"__schema"' in combined_hunk):
                try:
                    findings.extend(diff_api_schemas(json.loads(rem_text or "{}"), json.loads(add_text or "{}"), Path(fp).stem))
                except Exception:
                    findings.extend(analyze_code_hunk(h, domain_kind=domain_kind, project_dir=project_dir))
            else:
                findings.extend(analyze_code_hunk(h, domain_kind=domain_kind, project_dir=project_dir))
    if prev_schema and curr_schema:
        try:
            findings.extend(diff_api_schemas(json.loads(prev_schema), json.loads(curr_schema)))
        except Exception:
            findings.extend(diff_text_api_schemas(prev_schema, curr_schema))
    if prev_iac and curr_iac:
        findings.extend(diff_cloud_k8s_manifests(prev_iac, curr_iac))
    if prev_manifest and curr_manifest:
        if (domain_kind or "").lower() == "browser_extension" or '"manifest_version"' in curr_manifest:
            findings.extend(diff_extension_manifests(prev_manifest, curr_manifest))
        else:
            findings.extend(diff_android_manifests(prev_manifest, curr_manifest))

    by_kind: Dict[str, int] = {}
    for f in findings:
        k = f["finding_kind"]
        by_kind[k] = by_kind.get(k, 0) + 1

    return {
        "status": "success",
        "total_findings": len(findings),
        "by_kind": by_kind,
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX Cross-Domain Pre-vs-Post Semantic Patch Diff Engine")
    parser.add_argument("--diff-file", default="", help="Path to unified diff file (or stdin '-')")
    parser.add_argument("--domain", default="git_repo")
    parser.add_argument("--project-dir", default="")
    parser.add_argument("--old-manifest", default="")
    parser.add_argument("--new-manifest", default="")
    parser.add_argument("--old-schema", default="")
    parser.add_argument("--new-schema", default="")
    parser.add_argument("--old-iac", default="")
    parser.add_argument("--new-iac", default="")
    parser.add_argument("--out-json", default="")
    args = parser.parse_args()

    def _read_opt(path: str) -> str:
        if not path:
            return ""
        if path == "-":
            return sys.stdin.buffer.read().decode("utf-8", errors="replace")
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    res = analyze_diff(
        diff_text=_read_opt(args.diff_file),
        domain_kind=args.domain,
        project_dir=args.project_dir or None,
        prev_manifest=_read_opt(args.old_manifest) or None,
        curr_manifest=_read_opt(args.new_manifest) or None,
        prev_schema=_read_opt(args.old_schema) or None,
        curr_schema=_read_opt(args.new_schema) or None,
        prev_iac=_read_opt(args.old_iac) or None,
        curr_iac=_read_opt(args.new_iac) or None,
    )
    if args.out_json:
        os.makedirs(os.path.dirname(os.path.abspath(args.out_json)), exist_ok=True)
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()

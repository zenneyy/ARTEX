#!/usr/bin/env python3
"""
cpg_analyzer.py - Code Property Graph & Semantic Taint Analysis Engine
Performs source-to-sink reachability analysis and extracts minimal code slices.
"""

import sys
import os
import re
import json
import argparse

# Comprehensive taxonomy of Sources, Sinks, and Sanitizers by language
TAINT_CONFIG = {
    "c": {
        "sources": [
            r"\b(recv|read|fgets|gets|recvfrom|readlink|getenv)\b",
            r"\bargv\[\d+\]",
        ],
        "sinks": {
            "CODE_EXECUTION": [r"\b(system|popen|execl|execlp|execle|execv|execvp|execvpe)\s*\("],
            "MEMORY_CORRUPTION": [r"\b(strcpy|strcat|sprintf|vsprintf|memcpy|memmove)\s*\("],
            "ARBITRARY_READ": [r"\b(fopen|open)\s*\("]
        },
        "sanitizers": [r"\b(snprintf|strncpy|strncat|validate|sanitize|escape)\b"]
    },
    "python": {
        "sources": [
            r"\b(request\.(args|form|values|json|data|headers)|sys\.argv|input|os\.environ)\b",
            r"\b(socket\.recv|recvfrom)\b"
        ],
        "sinks": {
            "CODE_EXECUTION": [
                r"\b(os\.system|subprocess\.(Popen|run|call|check_output)|eval|exec)\s*\(",
                r"\b(pickle\.loads|yaml\.load|yaml\.unsafe_load)\s*\("
            ],
            "ARBITRARY_READ": [r"\b(open|pathlib\.Path)\s*\("],
            "SSRF_PIVOT": [r"\b(requests\.(get|post|put|delete)|urllib\.request\.urlopen)\s*\("]
        },
        "sanitizers": [r"\b(shlex\.quote|escape|is_safe|int|float|UUID)\b"]
    },
    "javascript": {
        "sources": [
            r"\b(req\.(body|query|params|headers)|process\.argv)\b",
            r"\b(location\.(search|hash)|document\.cookie)\b"
        ],
        "sinks": {
            "CODE_EXECUTION": [
                r"\b(child_process\.(exec|execSync|spawn|spawnSync)|eval|vm\.runInContext)\s*\(",
                r"\bFunction\s*\("
            ],
            "ARBITRARY_READ": [r"\b(fs\.(readFile|readFileSync|createReadStream))\s*\("],
            "SSRF_PIVOT": [r"\b(axios|fetch|http\.get|https\.get)\s*\("]
        },
        "sanitizers": [r"\b(validator|escape|encodeURIComponent|DOMPurify)\b"]
    },
    "go": {
        "sources": [
            r"\b(r\.URL\.Query|r\.Body|r\.FormValue|r\.Header|os\.Args)\b",
            r"\b(net\.Conn\.Read)\b"
        ],
        "sinks": {
            "CODE_EXECUTION": [r"\b(exec\.Command|exec\.CommandContext)\s*\("],
            "ARBITRARY_READ": [r"\b(os\.Open|os\.ReadFile|ioutil\.ReadFile)\s*\("],
            "SSRF_PIVOT": [r"\b(http\.Get|http\.Post|client\.Do)\s*\("]
        },
        "sanitizers": [r"\b(filepath\.Clean|url\.QueryEscape|strconv\.Atoi)\b"]
    }
}

class TaintPath:
    def __init__(self, file_path, source_line, source_text, sink_line, sink_text, sink_class, var_name, sanitized=False):
        self.file_path = file_path
        self.source_line = source_line
        self.source_text = source_text.strip()
        self.sink_line = sink_line
        self.sink_text = sink_text.strip()
        self.sink_class = sink_class
        self.var_name = var_name
        self.sanitized = sanitized

    def to_dict(self):
        return {
            "file": self.file_path,
            "source_line": self.source_line,
            "source": self.source_text,
            "sink_line": self.sink_line,
            "sink": self.sink_text,
            "sink_class": self.sink_class,
            "tainted_var": self.var_name,
            "is_sanitized": self.sanitized
        }

def analyze_file(file_path, lang):
    cfg = TAINT_CONFIG.get(lang)
    if not cfg:
        return []

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception:
        return []

    paths = []
    active_taints = {} # var_name -> (line_num, line_text)

    source_regexes = [re.compile(s) for s in cfg["sources"]]
    sanitizer_regexes = [re.compile(s) for s in cfg["sanitizers"]]

    for line_idx, line in enumerate(lines, 1):
        # 1. Check for Sources
        for s_re in source_regexes:
            if s_re.search(line):
                # Try to extract the variable being assigned to: var = ... or char var[...]
                assign_match = re.search(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|:=)", line)
                if assign_match:
                    var = assign_match.group(1)
                    active_taints[var] = (line_idx, line)
                else:
                    active_taints["<direct_input>"] = (line_idx, line)

        # 2. Check for intermediate variable propagation (e.g. y = x)
        for var in list(active_taints.keys()):
            prop_match = re.search(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|:=).*\b" + re.escape(var) + r"\b", line)
            if prop_match:
                new_var = prop_match.group(1)
                active_taints[new_var] = (line_idx, line)

        # 3. Check for Sinks
        for sink_class, sink_patterns in cfg["sinks"].items():
            for sink_pat in sink_patterns:
                sink_re = re.compile(sink_pat)
                if sink_re.search(line):
                    # Check if any tainted variable flows into this sink call
                    for var, (src_line, src_text) in active_taints.items():
                        if var == "<direct_input>" or re.search(r"\b" + re.escape(var) + r"\b", line):
                            # Check if line contains a sanitizer
                            sanitized = any(san_re.search(line) for san_re in sanitizer_regexes)
                            paths.append(TaintPath(
                                file_path=os.path.abspath(file_path),
                                source_line=src_line,
                                source_text=src_text,
                                sink_line=line_idx,
                                sink_text=line,
                                sink_class=sink_class,
                                var_name=var,
                                sanitized=sanitized
                            ))

    return paths

def detect_language(ext):
    ext = ext.lower()
    if ext in [".c", ".h", ".cpp", ".cc", ".cxx"]:
        return "c"
    elif ext in [".py"]:
        return "python"
    elif ext in [".js", ".ts", ".jsx", ".tsx"]:
        return "javascript"
    elif ext in [".go"]:
        return "go"
    return None

def scan_directory(target_dir):
    results = []
    for root, _, files in os.walk(target_dir):
        for f in files:
            ext = os.path.splitext(f)[1]
            lang = detect_language(ext)
            if lang:
                file_path = os.path.join(root, f)
                file_paths = analyze_file(file_path, lang)
                for p in file_paths:
                    results.append(p.to_dict())
    return results

def main():
    parser = argparse.ArgumentParser(description="Code Property Graph & Semantic Taint Analyzer")
    parser.add_argument("--dir", required=True, help="Target codebase directory to scan")
    parser.add_argument("--file", help="Single source file to analyze")

    args = parser.parse_args()

    if args.file and os.path.isfile(args.file):
        ext = os.path.splitext(args.file)[1]
        lang = detect_language(ext)
        if not lang:
            print(json.dumps({"error": f"Unsupported language for file: {args.file}"}))
            sys.exit(1)
        taint_paths = [p.to_dict() for p in analyze_file(args.file, lang)]
    else:
        taint_paths = scan_directory(args.dir)

    output = {
        "status": "success",
        "total_paths": len(taint_paths),
        "unmitigated_paths": [p for p in taint_paths if not p["is_sanitized"]],
        "sanitized_paths": [p for p in taint_paths if p["is_sanitized"]]
    }
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()

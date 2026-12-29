#!/usr/bin/env python3
"""
java_build_interceptor.py - Java Build System Ingestion & Classpath Interceptor
Inspects Maven (pom.xml), Gradle (build.gradle), and raw Java code to resolve classpaths,
build directories, library dependencies, and discover public API entrypoints for Jazzer fuzzing.
"""

import os
import sys
import re
import json
import argparse
import xml.etree.ElementTree as ET
from pathlib import Path

_SKIP_DIRS = {".git", "node_modules", "target", "build", ".gradle", "__pycache__"}

# Java method declaration pattern: public [static] [final] ReturnType methodName(args) [throws ...] {
JAVA_METHOD_PATTERN = re.compile(
    r'(?P<mods>(?:(?:public|protected|private|static|final|synchronized|abstract|native)\s+)*)'
    r'(?P<ret>[a-zA-Z_?][a-zA-Z0-9_.<>\[\],\s?]*?)\s+'
    r'(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*'
    r'\((?P<params>[^)]*)\)\s*'
    r'(?:throws\s+[a-zA-Z0-9_.,\s]+)?\s*\{',
    re.MULTILINE
)


def _split_top_level_params(params_str: str) -> list:
    parts, cur, depth_p, depth_t, depth_b = [], [], 0, 0, 0
    for ch in params_str:
        if ch == '(':
            depth_p += 1
        elif ch == ')':
            depth_p = max(0, depth_p - 1)
        elif ch == '<':
            depth_t += 1
        elif ch == '>':
            depth_t = max(0, depth_t - 1)
        elif ch == '[':
            depth_b += 1
        elif ch == ']':
            depth_b = max(0, depth_b - 1)
        elif ch == ',' and depth_p == 0 and depth_t == 0 and depth_b == 0:
            tok = "".join(cur).strip()
            if tok:
                parts.append(tok)
            cur = []
            continue
        cur.append(ch)
    if cur:
        tok = "".join(cur).strip()
        if tok:
            parts.append(tok)
    return parts

def strip_ns(tag: str) -> str:
    """Strips XML namespace from tag."""
    return tag.split('}')[-1] if '}' in tag else tag

class JavaProjectInterceptor:
    """
    Ingests Maven, Gradle, or raw Java project structures.
    """

    def __init__(self, project_dir: str, build_tool: str = "auto"):
        self.project_dir = os.path.abspath(project_dir)
        self.build_tool = build_tool.lower() if build_tool else "auto"

    def analyze(self) -> dict:
        if not os.path.exists(self.project_dir):
            return {"error": f"Project directory not found: {self.project_dir}"}

        # 1. Detect build tool
        tool = self.build_tool
        if tool == "auto":
            if os.path.exists(os.path.join(self.project_dir, "pom.xml")):
                tool = "maven"
            elif os.path.exists(os.path.join(self.project_dir, "build.gradle")) or os.path.exists(os.path.join(self.project_dir, "build.gradle.kts")):
                tool = "gradle"
            else:
                tool = "javac"

        # 2. Extract build configuration
        if tool == "maven":
            manifest = self._parse_maven()
        elif tool == "gradle":
            manifest = self._parse_gradle()
        else:
            manifest = self._parse_raw_javac()

        # 3. Discover public API entrypoints in Java sources
        entrypoints = self._discover_entrypoints(manifest.get("source_dirs", [self.project_dir]))
        manifest["entrypoints"] = entrypoints
        manifest["entrypoints_count"] = len(entrypoints)

        return manifest

    def _parse_maven(self) -> dict:
        pom_path = os.path.join(self.project_dir, "pom.xml")
        group_id = "unknown"
        artifact_id = os.path.basename(self.project_dir)
        version = "1.0.0"
        packaging = "jar"
        dependencies = []
        modules = []

        parse_errors = []
        try:
            tree = ET.parse(pom_path)
            root = tree.getroot()

            for elem in root:
                tag = strip_ns(elem.tag)
                if tag == "groupId" and elem.text:
                    group_id = elem.text.strip()
                elif tag == "artifactId" and elem.text:
                    artifact_id = elem.text.strip()
                elif tag == "version" and elem.text:
                    version = elem.text.strip()
                elif tag == "packaging" and elem.text:
                    packaging = elem.text.strip()
                elif tag == "modules":
                    for mod in elem:
                        if strip_ns(mod.tag) == "module" and mod.text:
                            mpath = os.path.join(self.project_dir, mod.text.strip())
                            if os.path.isdir(mpath):
                                modules.append(mpath)
                elif tag == "dependencies":
                    for dep in elem:
                        dep_info = {}
                        for d_elem in dep:
                            d_tag = strip_ns(d_elem.tag)
                            if d_elem.text:
                                dep_info[d_tag] = d_elem.text.strip()
                        if dep_info:
                            dependencies.append(dep_info)
        except Exception as e:
            parse_errors.append(f"pom.xml parse error: {e}")

        src_dirs = []
        for mod_dir in modules:
            msrc = os.path.join(mod_dir, "src", "main", "java")
            if os.path.exists(msrc):
                src_dirs.append(msrc)
            elif os.path.exists(mod_dir):
                src_dirs.append(mod_dir)
        root_src = os.path.join(self.project_dir, "src", "main", "java")
        if os.path.exists(root_src):
            src_dirs.append(root_src)
        if not src_dirs:
            src_dirs = [self.project_dir]

        target_classes = os.path.join(self.project_dir, "target", "classes")
        target_test_classes = os.path.join(self.project_dir, "target", "test-classes")
        target_deps_dir = os.path.join(self.project_dir, "target", "dependency")
        lib_dir = os.path.join(self.project_dir, "lib")
        sep = ":" if os.name != "nt" else ";"
        cp_items = [target_classes, target_test_classes]
        if os.path.isdir(target_deps_dir):
            cp_items.append(os.path.join(target_deps_dir, "*"))
        if os.path.isdir(lib_dir):
            cp_items.append(os.path.join(lib_dir, "*"))
        m2_repo = os.path.join(os.path.expanduser("~"), ".m2", "repository")
        for dep in dependencies:
            gid = dep.get("groupId", "")
            aid = dep.get("artifactId", "")
            ver = dep.get("version", "")
            if gid and aid and ver and not ver.startswith("${"):
                jar_cand = os.path.join(m2_repo, *gid.split("."), aid, ver, f"{aid}-{ver}.jar")
                if os.path.isfile(jar_cand):
                    cp_items.append(jar_cand)
        for mod_dir in modules:
            cp_items.append(os.path.join(mod_dir, "target", "classes"))
        classpath = sep.join(cp_items)

        res = {
            "status": "success",
            "build_tool": "maven",
            "project_dir": self.project_dir,
            "project_name": artifact_id,
            "group_id": group_id,
            "artifact_id": artifact_id,
            "version": version,
            "packaging": packaging,
            "modules": modules,
            "source_dirs": src_dirs,
            "classpath": classpath,
            "dependencies": dependencies,
            "build_cmd": "mvn clean package -DskipTests"
        }
        if parse_errors:
            res["parse_warnings"] = parse_errors
        return res

    def _parse_gradle(self) -> dict:
        gradle_path = os.path.join(self.project_dir, "build.gradle")
        if not os.path.exists(gradle_path):
            gradle_path = os.path.join(self.project_dir, "build.gradle.kts")

        dependencies = []
        parse_errors = []
        if os.path.exists(gradle_path):
            try:
                with open(gradle_path, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                    # Match Groovy ('g:a:v') and Kotlin DSL ("g:a:v") implementation/api/compileOnly/runtimeOnly/testImplementation
                    dep_pattern = re.compile(
                        r'(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*[\'"]([^\'"]+)[\'"]\s*\)?'
                    )
                    for m in dep_pattern.finditer(content):
                        dep_str = m.group(1)
                        parts = dep_str.split(':')
                        if len(parts) >= 2:
                            dependencies.append({
                                "groupId": parts[0],
                                "artifactId": parts[1],
                                "version": parts[2] if len(parts) > 2 else "latest"
                            })
                    # Match named Gradle map syntax: group = "...", name = "...", version = "..."
                    kv_pat = re.compile(
                        r'(?:implementation|api|compileOnly|runtimeOnly)\s*\([^)]*group\s*[:=]\s*[\'"]([^\'"]+)[\'"][^)]*name\s*[:=]\s*[\'"]([^\'"]+)[\'"](?:[^)]*version\s*[:=]\s*[\'"]([^\'"]+)[\'"])?[^)]*\)'
                    )
                    for km in kv_pat.finditer(content):
                        dependencies.append({
                            "groupId": km.group(1),
                            "artifactId": km.group(2),
                            "version": km.group(3) or "latest",
                        })
            except Exception as e:
                parse_errors.append(f"gradle parse error: {e}")

        src_dir = os.path.join(self.project_dir, "src", "main", "java")
        if not os.path.exists(src_dir):
            src_dir = self.project_dir

        build_classes = os.path.join(self.project_dir, "build", "classes", "java", "main")
        build_libs = os.path.join(self.project_dir, "build", "libs", "*")
        sep = ":" if os.name != "nt" else ";"
        classpath = sep.join([build_classes, build_libs])

        res = {
            "status": "success",
            "build_tool": "gradle",
            "project_dir": self.project_dir,
            "project_name": os.path.basename(self.project_dir),
            "source_dirs": [src_dir],
            "classpath": classpath,
            "dependencies": dependencies,
            "build_cmd": "./gradlew build -x test"
        }
        if parse_errors:
            res["parse_warnings"] = parse_errors
        return res

    def _parse_raw_javac(self) -> dict:
        src_dirs = []
        for cand in ["src/main/java", "src", "."]:
            p = os.path.join(self.project_dir, cand)
            if os.path.exists(p) and any(f.endswith(".java") for _, _, files in os.walk(p) for f in files):
                src_dirs.append(os.path.abspath(p))
                break
        if not src_dirs:
            src_dirs = [self.project_dir]

        bin_dir = os.path.join(self.project_dir, "bin")
        return {
            "status": "success",
            "build_tool": "javac",
            "project_dir": self.project_dir,
            "project_name": os.path.basename(self.project_dir),
            "source_dirs": src_dirs,
            "classpath": bin_dir,
            "dependencies": [],
            "build_cmd": f"javac -d {bin_dir} $(find {' '.join(src_dirs)} -name '*.java')"
        }

    def _discover_entrypoints(self, source_dirs: list) -> list:
        """Finds candidate public classes and methods in source dirs (including multi-class files)."""
        entrypoints = []
        pkg_pattern = re.compile(r'^\s*package\s+(?P<pkg>[a-zA-Z0-9_.]+)\s*;', re.MULTILINE)
        class_pattern = re.compile(r'(?:public\s+)?(?:final\s+|abstract\s+|static\s+)*class\s+(?P<cls>[a-zA-Z0-9_]+)')

        for s_dir in source_dirs:
            for root, dirnames, files in os.walk(s_dir):
                dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
                for f in files:
                    if f.endswith(".java"):
                        f_path = os.path.join(root, f)
                        try:
                            with open(f_path, "r", encoding="utf-8", errors="replace") as jf:
                                content = jf.read()

                            pkg_match = pkg_pattern.search(content)
                            pkg = pkg_match.group('pkg') if pkg_match else ""

                            class_spans = [(cm.start(), cm.group('cls')) for cm in class_pattern.finditer(content)]
                            if not class_spans:
                                continue

                            # Extract public methods, associating each with nearest enclosing class declaration
                            for m in JAVA_METHOD_PATTERN.finditer(content):
                                mods = m.group('mods').strip()
                                if "public" not in mods:
                                    continue
                                ret_type = m.group('ret').strip()
                                m_name = m.group('name').strip()
                                params_str = m.group('params').strip()
                                is_static = "static" in mods

                                cls_name = class_spans[0][1]
                                for cpos, cname in class_spans:
                                    if cpos <= m.start():
                                        cls_name = cname
                                    else:
                                        break
                                fqcn = f"{pkg}.{cls_name}" if pkg else cls_name

                                # Ignore constructor methods and common object methods
                                if m_name == cls_name or m_name in ["equals", "hashCode", "toString"]:
                                    continue

                                parsed_params = self._classify_java_params(params_str)
                                # Check if method has suitable fuzzer inputs (byte[], InputStream, String, etc.)
                                has_fuzz_input = any(p["role"] in ["BYTE_ARRAY", "INPUT_STREAM", "STRING"] for p in parsed_params)

                                entrypoints.append({
                                    "class_name": cls_name,
                                    "fully_qualified_class": fqcn,
                                    "method_name": m_name,
                                    "return_type": ret_type,
                                    "is_static": is_static,
                                    "parameters": parsed_params,
                                    "has_fuzz_input": has_fuzz_input,
                                    "file": f_path
                                })
                        except Exception:
                            continue

        # Sort: methods with suitable fuzz inputs first
        entrypoints.sort(key=lambda e: (0 if e.get("has_fuzz_input") else 1, e["class_name"]))
        return entrypoints

    def _classify_java_params(self, params_str: str) -> list:
        if not params_str:
            return []
        params = []
        for part in _split_top_level_params(params_str):
            part = part.strip()
            if not part:
                continue
            tokens = part.split()
            if not tokens:
                continue
            name = tokens[-1]
            p_type = " ".join(tokens[:-1]) if len(tokens) > 1 else tokens[0]

            role = "GENERIC_OBJECT"
            if "byte[]" in p_type or "byte []" in p_type or "Byte[]" in p_type:
                role = "BYTE_ARRAY"
            elif "InputStream" in p_type or "Reader" in p_type:
                role = "INPUT_STREAM"
            elif "String" in p_type or "CharSequence" in p_type:
                role = "STRING"
            elif p_type in ["int", "long", "short", "Integer", "Long"]:
                role = "NUMERIC"
            elif p_type in ["boolean", "Boolean"]:
                role = "BOOLEAN"

            params.append({
                "name": name,
                "type": p_type,
                "role": role
            })
        return params

def main():
    parser = argparse.ArgumentParser(description="Java Build System Ingestion & Classpath Interceptor")
    parser.add_argument("--project-dir", required=True, help="Target Java project directory")
    parser.add_argument("--build-tool", choices=["auto", "maven", "gradle", "javac"], default="auto", help="Build tool override")
    parser.add_argument("--out-json", help="Path to write JSON manifest")

    args = parser.parse_args()

    interceptor = JavaProjectInterceptor(args.project_dir, args.build_tool)
    manifest = interceptor.analyze()

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    print(json.dumps(manifest, indent=2))

if __name__ == "__main__":
    main()

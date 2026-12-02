#!/usr/bin/env python3
"""
java_vuln_sanitizers.py - JVM Vulnerability Sanitizers & Jazzer Method Hook Generator
Generates Jazzer @MethodHook classes to detect JVM-specific critical vulnerabilities
(Insecure Deserialization, JNDI Injection, SpEL/OGNL Expression Injection, Command Execution,
Path Traversal, and SSRF) during fuzzing execution.
"""

import os
import sys
import json
import argparse
from pathlib import Path

JVM_SECURITY_HOOKS_TEMPLATE = """package {package_name};

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical;
import com.code_intelligence.jazzer.api.HookType;
import com.code_intelligence.jazzer.api.MethodHook;
import java.lang.invoke.MethodHandle;

/**
 * ArtexSecurityHooks - JVM Vulnerability Sanitizer Matrix
 * Intercepts dangerous sink invocations during Jazzer fuzzing and reports findings.
 */
public class ArtexSecurityHooks {{

    // 1. Insecure Deserialization (CWE-502)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.io.ObjectInputStream", targetMethodName = "readObject")
    public static void hookObjectInputStreamReadObject(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Insecure Deserialization triggered via ObjectInputStream.readObject()");
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "com.thoughtworks.xstream.XStream", targetMethodName = "fromXML")
    public static void hookXStreamFromXML(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Insecure Deserialization triggered via XStream.fromXML()");
    }}

    // 2. JNDI Lookup Injection (CWE-917 / Log4Shell pattern)
    @MethodHook(type = HookType.BEFORE, targetClassName = "javax.naming.Context", targetMethodName = "lookup")
    public static void hookJNDILookup(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (args != null && args.length > 0 && args[0] instanceof String) {{
            String target = ((String) args[0]).toLowerCase();
            if (target.contains("ldap:") || target.contains("rmi:") || target.contains("dns:") || target.contains("iiop:")) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: Remote JNDI Injection lookup detected: " + target);
            }}
        }}
    }}

    // 3. Expression Language Injection (SpEL, OGNL)
    @MethodHook(type = HookType.BEFORE, targetClassName = "org.springframework.expression.ExpressionParser", targetMethodName = "parseExpression")
    public static void hookSpELParseExpression(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Spring Expression Language (SpEL) injection detected via parseExpression()");
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "ognl.Ognl", targetMethodName = "parseExpression")
    public static void hookOGNLParseExpression(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: OGNL Expression injection detected via parseExpression()");
    }}

    // 4. Command Execution (CWE-78)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.lang.Runtime", targetMethodName = "exec")
    public static void hookRuntimeExec(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Arbitrary Command Execution triggered via Runtime.getRuntime().exec()");
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "java.lang.ProcessBuilder", targetMethodName = "start")
    public static void hookProcessBuilderStart(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Process Execution triggered via ProcessBuilder.start()");
    }}

    // 5. Path Traversal (CWE-22)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.io.FileInputStream", targetMethodName = "<init>")
    public static void hookFileInputStream(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (args != null && args.length > 0 && args[0] instanceof String) {{
            String path = (String) args[0];
            if (path.contains("..") || path.startsWith("/etc/") || path.contains("windows/win.ini")) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: Arbitrary Path Traversal file read detected: " + path);
            }}
        }}
    }}

    // 6. Server-Side Request Forgery (CWE-918)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.net.URL", targetMethodName = "openConnection")
    public static void hookURLOpenConnection(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Server-Side Request Forgery (SSRF) connection triggered via URL.openConnection()");
    }}
}}
"""

class JavaVulnSanitizers:
    """
    Generates and configures Jazzer security hooks.
    """

    def __init__(self, package_name: str = "com.code_intelligence.jazzer.sanitizers"):
        self.package_name = package_name

    def generate_hooks(self, out_dir: str) -> dict:
        out_dir = os.path.abspath(out_dir)
        os.makedirs(out_dir, exist_ok=True)
        out_file = os.path.join(out_dir, "ArtexSecurityHooks.java")

        content = JVM_SECURITY_HOOKS_TEMPLATE.format(package_name=self.package_name)
        with open(out_file, "w", encoding="utf-8") as f:
            f.write(content)

        hook_catalog = [
            {"vuln_class": "INSECURE_DESERIALIZATION", "cwe": "CWE-502", "target": "ObjectInputStream.readObject", "severity": "CRITICAL"},
            {"vuln_class": "INSECURE_DESERIALIZATION", "cwe": "CWE-502", "target": "XStream.fromXML", "severity": "CRITICAL"},
            {"vuln_class": "JNDI_INJECTION", "cwe": "CWE-917", "target": "Context.lookup", "severity": "CRITICAL"},
            {"vuln_class": "EXPRESSION_LANGUAGE_INJECTION", "cwe": "CWE-917", "target": "SpEL/OGNL parseExpression", "severity": "HIGH"},
            {"vuln_class": "COMMAND_EXECUTION", "cwe": "CWE-78", "target": "Runtime.exec / ProcessBuilder", "severity": "CRITICAL"},
            {"vuln_class": "PATH_TRAVERSAL", "cwe": "CWE-22", "target": "FileInputStream.<init>", "severity": "HIGH"},
            {"vuln_class": "SSRF", "cwe": "CWE-918", "target": "URL.openConnection", "severity": "HIGH"}
        ]

        return {
            "status": "success",
            "hooks_file": out_file,
            "package_name": self.package_name,
            "total_hooks": len(hook_catalog),
            "hook_catalog": hook_catalog
        }

def main():
    parser = argparse.ArgumentParser(description="JVM Vulnerability Sanitizers & Jazzer Hook Generator")
    parser.add_argument("--out-dir", default="./fuzz_workspace/jazzer/sanitizers", help="Output directory")
    parser.add_argument("--package-name", default="fuzz.sanitizers", help="Package name for generated class")
    parser.add_argument("--out-json", help="Path to write JSON catalog")

    args = parser.parse_args()

    sanitizers = JavaVulnSanitizers(args.package_name)
    res = sanitizers.generate_hooks(args.out_dir)

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()

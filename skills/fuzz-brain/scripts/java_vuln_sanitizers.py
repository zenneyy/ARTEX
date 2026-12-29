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
        if (args != null && args.length > 0 && args[0] != null) {{
            String path = args[0].toString();
            String low = path.toLowerCase();
            if (low.startsWith("jar:") || low.startsWith("jrt:")) {{
                return;
            }}
            if (low.contains("..") || low.startsWith("/etc/passwd") || low.startsWith("/etc/shadow") || low.contains("windows/win.ini") || low.contains("windows\\\\win.ini")) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: Arbitrary Path Traversal file read detected: " + path);
            }}
        }}
    }}

    // 6. Server-Side Request Forgery (CWE-918)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.net.URL", targetMethodName = "openConnection")
    public static void hookURLOpenConnection(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        String urlStr = thisObject != null ? thisObject.toString() : "";
        String low = urlStr.toLowerCase();
        // Ignore benign internal JVM/classpath resource loads
        if (low.startsWith("jar:file:") || low.startsWith("jrt:") || low.startsWith("bundle:")) {{
            return;
        }}
        if (low.startsWith("http://") || low.startsWith("https://") || low.startsWith("ftp://") || low.startsWith("gopher://") || low.startsWith("netdoc://") || low.contains("169.254.169.254") || low.contains("/etc/")) {{
            throw new FuzzerSecurityIssueCritical("VULNERABILITY: Server-Side Request Forgery (SSRF) connection triggered via URL.openConnection(): " + urlStr);
        }}
    }}

    // 7. JDBC SQL Injection (CWE-89)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.sql.Statement", targetMethodName = "execute")
    public static void hookJdbcStatementExecute(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (args != null && args.length > 0 && args[0] instanceof String) {{
            String sql = ((String) args[0]).toLowerCase();
            if (sql.contains("'") || sql.contains("--") || sql.contains("union ") || sql.contains("sleep(")) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: SQL Injection candidate reached Statement.execute(): " + args[0]);
            }}
        }}
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "java.sql.Statement", targetMethodName = "executeQuery")
    public static void hookJdbcStatementExecuteQuery(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        hookJdbcStatementExecute(method, thisObject, args, hookId);
    }}

    // 8. XXE / Unsafe XML Parser Configuration (CWE-611)
    @MethodHook(type = HookType.BEFORE, targetClassName = "javax.xml.parsers.DocumentBuilder", targetMethodName = "parse")
    public static void hookDocumentBuilderParse(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (args != null && args.length > 0 && args[0] != null) {{
            String src = args[0].toString();
            String low = src.toLowerCase();
            if (low.startsWith("jar:file:") || low.startsWith("jrt:")) {{
                return;
            }}
            if (low.startsWith("http://") || low.startsWith("https://") || low.startsWith("ftp://") || low.contains("..") || low.contains("/etc/")) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: XML External Entity (XXE) external URI sink reached via DocumentBuilder.parse(): " + src);
            }}
        }}
        if (thisObject instanceof javax.xml.parsers.DocumentBuilder) {{
            javax.xml.parsers.DocumentBuilder db = (javax.xml.parsers.DocumentBuilder) thisObject;
            if (db.isXIncludeAware()) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: XML XInclude-enabled DocumentBuilder.parse() reached");
            }}
        }}
    }}

    // 9. ReDoS / Catastrophic Backtracking Pattern Sink (CWE-1333)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.util.regex.Pattern", targetMethodName = "matcher")
    public static void hookPatternMatcher(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (thisObject != null && args != null && args.length > 0 && args[0] != null) {{
            String pat = thisObject.toString();
            int inLen = args[0].toString().length();
            if (inLen > 4096 && (pat.contains("+)+") || pat.contains("*)+") || pat.contains("(.*)*"))) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: ReDoS catastrophic backtracking candidate on Pattern.matcher()");
            }}
        }}
    }}

    // 10. Arbitrary Reflective Class Loading (CWE-470)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.lang.Class", targetMethodName = "forName")
    public static void hookClassForName(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (args != null && args.length > 0 && args[0] instanceof String) {{
            String cls = ((String) args[0]);
            if (cls.startsWith("javax.script.") || cls.startsWith("com.sun.rowset.") || cls.startsWith("java.lang.Process")) {{
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: Dangerous Class.forName() gadget reflection: " + cls);
            }}
        }}
    }}

    // 11. Polymorphic JSON Deserialization (Fastjson / Jackson DefaultTyping)
    @MethodHook(type = HookType.BEFORE, targetClassName = "com.alibaba.fastjson.JSON", targetMethodName = "parseObject")
    public static void hookFastjsonParseObject(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        if (args != null && args.length > 0 && args[0] != null && args[0].toString().contains("@type")) {{
            throw new FuzzerSecurityIssueCritical("VULNERABILITY: Fastjson polymorphic @type deserialization detected");
        }}
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "com.fasterxml.jackson.databind.ObjectMapper", targetMethodName = "enableDefaultTyping")
    public static void hookJacksonDefaultTyping(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Jackson unsafe enableDefaultTyping() polymorphic deserialization");
    }}

    // 12. Java SSTI Template Sink (FreeMarker / Velocity / SnakeYAML / ScriptEngine)
    @MethodHook(type = HookType.BEFORE, targetClassName = "freemarker.template.Template", targetMethodName = "process")
    public static void hookFreeMarkerProcess(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: FreeMarker SSTI template processing sink reached");
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "org.yaml.snakeyaml.Yaml", targetMethodName = "load")
    public static void hookSnakeYamlLoad(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Unsafe SnakeYAML deserialization via Yaml.load()");
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "javax.naming.InitialContext", targetMethodName = "doLookup")
    public static void hookInitialContextDoLookup(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        hookJNDILookup(method, thisObject, args, hookId);
    }}

    @MethodHook(type = HookType.BEFORE, targetClassName = "java.sql.Statement", targetMethodName = "executeUpdate")
    public static void hookJdbcStatementExecuteUpdate(MethodHandle method, Object thisObject, Object[] args, int hookId) {{
        hookJdbcStatementExecute(method, thisObject, args, hookId);
    }}
}}
"""

class JavaVulnSanitizers:
    """
    Generates and configures Jazzer security hooks.
    """

    def __init__(self, package_name: str = "fuzz.sanitizers"):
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
            {"vuln_class": "SSRF", "cwe": "CWE-918", "target": "URL.openConnection", "severity": "HIGH"},
            {"vuln_class": "SQL_INJECTION", "cwe": "CWE-89", "target": "Statement.execute/executeQuery", "severity": "CRITICAL"},
            {"vuln_class": "XXE", "cwe": "CWE-611", "target": "DocumentBuilder.parse", "severity": "CRITICAL"},
            {"vuln_class": "REDOS", "cwe": "CWE-1333", "target": "Pattern.matcher", "severity": "MEDIUM"},
            {"vuln_class": "REFLECTION_INJECTION", "cwe": "CWE-470", "target": "Class.forName", "severity": "HIGH"},
            {"vuln_class": "POLYMORPHIC_DESERIALIZATION", "cwe": "CWE-502", "target": "Fastjson.parseObject / Jackson.enableDefaultTyping", "severity": "CRITICAL"},
            {"vuln_class": "SSTI", "cwe": "CWE-94", "target": "FreeMarker Template.process", "severity": "CRITICAL"},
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

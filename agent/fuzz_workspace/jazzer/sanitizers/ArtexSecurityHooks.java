package fuzz.sanitizers;

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical;
import com.code_intelligence.jazzer.api.HookType;
import com.code_intelligence.jazzer.api.MethodHook;
import java.lang.invoke.MethodHandle;

/**
 * ArtexSecurityHooks - JVM Vulnerability Sanitizer Matrix
 * Intercepts dangerous sink invocations during Jazzer fuzzing and reports findings.
 */
public class ArtexSecurityHooks {

    // 1. Insecure Deserialization (CWE-502)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.io.ObjectInputStream", targetMethodName = "readObject")
    public static void hookObjectInputStreamReadObject(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Insecure Deserialization triggered via ObjectInputStream.readObject()");
    }

    @MethodHook(type = HookType.BEFORE, targetClassName = "com.thoughtworks.xstream.XStream", targetMethodName = "fromXML")
    public static void hookXStreamFromXML(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Insecure Deserialization triggered via XStream.fromXML()");
    }

    // 2. JNDI Lookup Injection (CWE-917 / Log4Shell pattern)
    @MethodHook(type = HookType.BEFORE, targetClassName = "javax.naming.Context", targetMethodName = "lookup")
    public static void hookJNDILookup(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        if (args != null && args.length > 0 && args[0] instanceof String) {
            String target = ((String) args[0]).toLowerCase();
            if (target.contains("ldap:") || target.contains("rmi:") || target.contains("dns:") || target.contains("iiop:")) {
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: Remote JNDI Injection lookup detected: " + target);
            }
        }
    }

    // 3. Expression Language Injection (SpEL, OGNL)
    @MethodHook(type = HookType.BEFORE, targetClassName = "org.springframework.expression.ExpressionParser", targetMethodName = "parseExpression")
    public static void hookSpELParseExpression(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Spring Expression Language (SpEL) injection detected via parseExpression()");
    }

    @MethodHook(type = HookType.BEFORE, targetClassName = "ognl.Ognl", targetMethodName = "parseExpression")
    public static void hookOGNLParseExpression(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: OGNL Expression injection detected via parseExpression()");
    }

    // 4. Command Execution (CWE-78)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.lang.Runtime", targetMethodName = "exec")
    public static void hookRuntimeExec(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Arbitrary Command Execution triggered via Runtime.getRuntime().exec()");
    }

    @MethodHook(type = HookType.BEFORE, targetClassName = "java.lang.ProcessBuilder", targetMethodName = "start")
    public static void hookProcessBuilderStart(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Process Execution triggered via ProcessBuilder.start()");
    }

    // 5. Path Traversal (CWE-22)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.io.FileInputStream", targetMethodName = "<init>")
    public static void hookFileInputStream(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        if (args != null && args.length > 0 && args[0] instanceof String) {
            String path = (String) args[0];
            if (path.contains("..") || path.startsWith("/etc/") || path.contains("windows/win.ini")) {
                throw new FuzzerSecurityIssueCritical("VULNERABILITY: Arbitrary Path Traversal file read detected: " + path);
            }
        }
    }

    // 6. Server-Side Request Forgery (CWE-918)
    @MethodHook(type = HookType.BEFORE, targetClassName = "java.net.URL", targetMethodName = "openConnection")
    public static void hookURLOpenConnection(MethodHandle method, Object thisObject, Object[] args, int hookId) {
        throw new FuzzerSecurityIssueCritical("VULNERABILITY: Server-Side Request Forgery (SSRF) connection triggered via URL.openConnection()");
    }
}

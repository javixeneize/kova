package io.kova.agent.detection;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Detects dangerous Java ObjectInputStream gadget classes, unsafe SnakeYAML tags,
 * and Jackson polymorphic default typing gadgets.
 */
public final class DeserializeDetector {
    public static final String GADGET = "gadget";
    public static final String DATA = "data";

    private static final List<String> GADGET_PREFIXES = List.of(
            "org.apache.commons.collections.functors.",
            "org.apache.commons.collections4.functors.",
            "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
            "org.apache.xalan.xsltc.trax.TemplatesImpl",
            "com.sun.rowset.JdbcRowSetImpl",
            "sun.reflect.annotation.AnnotationInvocationHandler",
            "javax.management.BadAttributeValueExpException",
            "org.springframework.beans.factory.ObjectFactory",
            "org.springframework.aop.framework.JdkDynamicAopProxy",
            "org.codehaus.groovy.runtime.ConvertedClosure",
            "org.codehaus.groovy.runtime.MethodClosure",
            "javax.script.ScriptEngineManager",
            "java.lang.ProcessBuilder",
            "java.lang.Runtime",
            "java.net.URLClassLoader",
            "bsh.XThis",
            "com.mchange.v2.c3p0.impl.PoolBackedDataSourceBase"
    );

    private static final Pattern YAML_GADGET_RE = Pattern.compile(
            "!!(?:javax?\\.|org\\.|com\\.|sun\\.|python/|js/)|tag:yaml\\.org,2002:(?:java|python|js)/",
            Pattern.CASE_INSENSITIVE
    );

    private DeserializeDetector() {}

    public static boolean isGadgetClass(String className) {
        if (className == null || className.isEmpty()) return false;
        for (String prefix : GADGET_PREFIXES) {
            if (className.equals(prefix) || className.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    public static String classifyYaml(String text, String value) {
        if (text == null || value == null || value.isEmpty() || !text.contains(value)) return null;
        if (YAML_GADGET_RE.matcher(text).find() && YAML_GADGET_RE.matcher(value).find()) {
            return GADGET;
        }
        return DATA;
    }
}

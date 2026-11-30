package io.kova.agent.context;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Per-request execution context holding lazy request sources, route resolution, and per-request notes.
 */
public final class RequestContext {
    private volatile String framework;
    private final String method;
    private final String rawPath;
    private final Supplier<List<Source>> sourceLoader;
    private volatile Supplier<String> routeResolver;

    private final Object sourcesLock = new Object();
    private List<Source> sources;
    private final List<Source> extraSources = new ArrayList<>();
    private final Set<String> seenKeys = new HashSet<>();

    private final Map<String, Object> notes = new ConcurrentHashMap<>();
    private final AtomicBoolean ended = new AtomicBoolean(false);

    public RequestContext(String framework, String method, String rawPath,
                          Supplier<List<Source>> sourceLoader, Supplier<String> routeResolver) {
        this.framework = (framework == null || framework.isEmpty()) ? "servlet" : framework;
        this.method = (method == null || method.isEmpty()) ? "GET" : method.toUpperCase(Locale.ROOT);
        this.rawPath = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
        this.sourceLoader = sourceLoader;
        this.routeResolver = routeResolver;
    }

    public RequestContext(String framework, String method, String rawPath, Supplier<List<Source>> sourceLoader) {
        this(framework, method, rawPath, sourceLoader, null);
    }

    public String getFramework() {
        return framework;
    }

    public void setFramework(String framework) {
        if (framework != null && !framework.isEmpty()) {
            this.framework = framework;
        }
    }

    public String getMethod() {
        return method;
    }

    public String getRawPath() {
        return rawPath;
    }

    public Supplier<String> getRouteResolver() {
        return routeResolver;
    }

    public void setRouteResolver(Supplier<String> routeResolver) {
        if (routeResolver != null) {
            this.routeResolver = routeResolver;
        }
    }

    public String getPath() {
        Supplier<String> resolver = this.routeResolver;
        if (resolver != null) {
            try {
                String resolved = resolver.get();
                if (resolved != null && !resolved.isEmpty()) {
                    return resolved;
                }
            } catch (Throwable ignored) {
                // Fallback to raw path
            }
        }
        return rawPath;
    }

    public boolean isMatchedRoute() {
        Supplier<String> resolver = this.routeResolver;
        if (resolver == null) return true;
        try {
            String resolved = resolver.get();
            return resolved != null && !resolved.isEmpty();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public List<Source> getSources() {
        synchronized (sourcesLock) {
            if (sources == null) {
                sources = new ArrayList<>();
                if (sourceLoader != null) {
                    try {
                        List<Source> loaded = sourceLoader.get();
                        if (loaded != null) {
                            for (Source s : loaded) {
                                pushUniqueLocked(s);
                            }
                        }
                    } catch (Throwable ignored) {
                        // Fail open
                    }
                }
                for (Source extra : extraSources) {
                    pushUniqueLocked(extra);
                }
                extraSources.clear();
            }
            return Collections.unmodifiableList(new ArrayList<>(sources));
        }
    }

    public void addSource(String origin, String name, String value) {
        if (value == null || value.isEmpty()) return;
        Source s = new Source(origin, name, value);
        synchronized (sourcesLock) {
            if (sources != null) {
                pushUniqueLocked(s);
            } else {
                extraSources.add(s);
            }
        }
    }

    public void addSources(Collection<Source> list) {
        if (list == null || list.isEmpty()) return;
        for (Source s : list) {
            if (s != null) {
                addSource(s.origin, s.name, s.value);
            }
        }
    }

    private void pushUniqueLocked(Source s) {
        if (s == null || s.value == null || s.value.isEmpty()) return;
        String key = s.origin + "\0" + s.name + "\0" + s.value;
        if (seenKeys.add(key)) {
            sources.add(s);
        }
    }

    public Map<String, Object> getNotes() {
        return notes;
    }

    public boolean markEnded() {
        return ended.compareAndSet(false, true);
    }
}

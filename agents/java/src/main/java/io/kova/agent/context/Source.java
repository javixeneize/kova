package io.kova.agent.context;

import java.util.Objects;

/**
 * A single request input value (query param, path variable, header, cookie, form/JSON/XML field, filename).
 */
public final class Source {
    public final String origin;
    public final String name;
    public final String value;

    public Source(String origin, String name, String value) {
        this.origin = origin == null ? "query" : origin;
        this.name = name == null ? "" : name;
        this.value = value == null ? "" : value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Source)) return false;
        Source s = (Source) o;
        return Objects.equals(origin, s.origin) && Objects.equals(name, s.name) && Objects.equals(value, s.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(origin, name, value);
    }

    @Override
    public String toString() {
        return origin + ":" + name;
    }
}

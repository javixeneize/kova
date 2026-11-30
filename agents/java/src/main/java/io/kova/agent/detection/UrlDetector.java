package io.kova.agent.detection;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * URL classifier for SSRF (outbound fetches) and Open Redirect (Location headers).
 * Mirrors iast_agent/detection/url.py, including legacy IPv4 forms, CGNAT, IPv6 NAT64/6to4/Teredo,
 * and WHATWG backslash redirect normalization.
 */
public final class UrlDetector {
    public static final String INTERNAL = "internal";
    public static final String DESTINATION = "destination";
    public static final String OFFSITE = "offsite";
    public static final String TARGET = "target";

    private static final Map<String, Integer> RANK = Map.of(
            TARGET, 1,
            DESTINATION, 2,
            OFFSITE, 3,
            INTERNAL, 4
    );

    public static final Set<String> WEB_SCHEMES = Set.of("http", "https");
    private static final Set<String> SCRIPT_SCHEMES = Set.of("javascript", "data", "vbscript");
    private static final Set<String> INTERNAL_NAMES = Set.of(
            "localhost", "metadata", "metadata.google.internal", "instance-data"
    );

    private static final Pattern URL_SPLIT_RE = Pattern.compile(
            "^(?:([a-zA-Z][a-zA-Z0-9+.-]*):)?(?://([^/?#]*))?([^?#]*)(?:\\?([^#]*))?(?:#(.*))?$",
            Pattern.DOTALL
    );

    private UrlDetector() {}

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    public static boolean hasMeta(String value) {
        if (value == null || value.isEmpty()) return false;
        return value.contains("://") || value.startsWith("//") || value.startsWith("/\\") || value.startsWith("\\\\");
    }

    public static final class Parts {
        public final String scheme;
        public final String netloc;
        public final String hostname;
        public final String pathname;

        Parts(String scheme, String netloc, String hostname, String pathname) {
            this.scheme = scheme;
            this.netloc = netloc;
            this.hostname = hostname;
            this.pathname = pathname;
        }
    }

    public static Parts safeUrlSplit(String target) {
        if (target == null) return null;
        Matcher m = URL_SPLIT_RE.matcher(target);
        if (!m.matches()) return null;
        String scheme = m.group(1) == null ? "" : m.group(1).toLowerCase(Locale.ROOT);
        String netloc = m.group(2) == null ? "" : m.group(2);
        String pathname = m.group(3) == null ? "" : m.group(3);
        String hostname = "";
        if (!netloc.isEmpty()) {
            int at = netloc.lastIndexOf('@');
            String hostport = at >= 0 ? netloc.substring(at + 1) : netloc;
            if (hostport.startsWith("[")) {
                int close = hostport.indexOf(']');
                if (close < 0) return null;
                hostname = hostport.substring(1, close).toLowerCase(Locale.ROOT);
            } else {
                int colon = hostport.indexOf(':');
                hostname = (colon >= 0 ? hostport.substring(0, colon) : hostport).toLowerCase(Locale.ROOT);
            }
        }
        return new Parts(scheme, netloc, hostname, pathname);
    }

    private static boolean isInternalIpv4Int(long ip) {
        long a = (ip >>> 24) & 0xffL;
        long b = (ip >>> 16) & 0xffL;
        long c = (ip >>> 8) & 0xffL;
        if (a == 0 || a == 10 || a == 127 || a >= 224) return true;
        if (a == 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
        if (a == 169 && b == 254) return true;            // Link-local / cloud metadata
        if (a == 172 && b >= 16 && b <= 31) return true;  // RFC 1918
        if (a == 192 && b == 0 && (c == 0 || c == 2)) return true;
        if (a == 192 && b == 168) return true;            // RFC 1918
        if (a == 198 && (b == 18 || b == 19)) return true;
        if (a == 198 && b == 51 && c == 100) return true;
        if (a == 203 && b == 0 && c == 113) return true;
        return false;
    }

    private static Long parseLegacyIpv4(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length < 1 || parts.length > 4) return null;
        long[] nums = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) return null;
            try {
                long val;
                if (part.startsWith("0x") || part.startsWith("0X")) {
                    val = Long.parseLong(part.substring(2), 16);
                } else if (part.length() > 1 && part.startsWith("0") && part.matches("[0-7]+")) {
                    val = Long.parseLong(part, 8);
                } else if (part.matches("[0-9]+")) {
                    val = Long.parseLong(part, 10);
                } else {
                    return null;
                }
                if (val < 0) return null;
                nums[i] = val;
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        for (int i = 0; i < nums.length - 1; i++) {
            if (nums[i] > 0xffL) return null;
        }
        int shift = 8 * (4 - nums.length);
        if (nums[nums.length - 1] >= (1L << (8 + shift))) return null;
        long value = nums[nums.length - 1];
        for (int i = 0; i < nums.length - 1; i++) {
            value |= nums[i] << (8 * (3 - i));
        }
        return value & 0xffffffffL;
    }

    private static boolean isInternalIpv6Bytes(byte[] b) {
        if (b == null || b.length != 16) return false;
        int[] h = new int[8];
        for (int i = 0; i < 8; i++) {
            h[i] = ((b[2 * i] & 0xff) << 8) | (b[2 * i + 1] & 0xff);
        }
        boolean allZero = true;
        for (int x : h) if (x != 0) { allZero = false; break; }
        if (allZero) return true; // ::
        if (h[0] == 0 && h[1] == 0 && h[2] == 0 && h[3] == 0 && h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] == 1) {
            return true; // ::1
        }
        // IPv4-mapped ::ffff:0:0/96
        if (h[0] == 0 && h[1] == 0 && h[2] == 0 && h[3] == 0 && h[4] == 0 && h[5] == 0xffff) {
            long v4 = (((long) h[6] << 16) | h[7]) & 0xffffffffL;
            return isInternalIpv4Int(v4);
        }
        // NAT64 64:ff9b::/96
        if (h[0] == 0x0064 && h[1] == 0xff9b && h[2] == 0 && h[3] == 0 && h[4] == 0 && h[5] == 0) {
            long v4 = (((long) h[6] << 16) | h[7]) & 0xffffffffL;
            return isInternalIpv4Int(v4);
        }
        // 6to4 2002::/16
        if (h[0] == 0x2002) {
            long v4 = (((long) h[1] << 16) | h[2]) & 0xffffffffL;
            if (isInternalIpv4Int(v4)) return true;
        }
        // Teredo 2001:0000::/32
        if (h[0] == 0x2001 && h[1] == 0x0000) {
            long serverV4 = (((long) h[2] << 16) | h[3]) & 0xffffffffL;
            long clientV4 = (((long) (~h[6] & 0xffff) << 16) | (~h[7] & 0xffff)) & 0xffffffffL;
            if (isInternalIpv4Int(serverV4) || isInternalIpv4Int(clientV4)) return true;
        }
        if ((h[0] & 0xfe00) == 0xfc00) return true; // fc00::/7 ULA
        if ((h[0] & 0xffc0) == 0xfe80) return true; // fe80::/10 link-local
        if ((h[0] & 0xffc0) == 0xfec0) return true; // fec0::/10 site-local
        if ((h[0] & 0xff00) == 0xff00) return true; // ff00::/8 multicast
        if (h[0] == 0x2001 && h[1] == 0x0db8) return true; // 2001:db8::/32 doc
        return false;
    }

    private static byte[] parseIpv6Literal(String host) {
        String raw = host;
        int pct = raw.indexOf('%');
        if (pct >= 0) raw = raw.substring(0, pct);
        if (!raw.contains(":")) return null;
        try {
            // Only parse IP literals (never trigger DNS lookup!)
            String check = raw;
            if (!check.matches("[0-9a-fA-F:.]+")) return null;
            InetAddress addr = InetAddress.getByName("[" + check + "]");
            if (addr instanceof Inet6Address) {
                return addr.getAddress();
            }
            if (addr instanceof Inet4Address) {
                // JVM turns ::ffff:a.b.c.d into Inet4Address!
                byte[] v4 = addr.getAddress();
                byte[] mapped = new byte[16];
                mapped[10] = (byte) 0xff;
                mapped[11] = (byte) 0xff;
                System.arraycopy(v4, 0, mapped, 12, 4);
                return mapped;
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    public static boolean isInternal(String rawHost) {
        if (rawHost == null) return false;
        String host = rawHost.trim().replaceAll("^\\[+|]+$", "").replaceAll("\\.+$", "").toLowerCase(Locale.ROOT);
        if (host.isEmpty()) return false;
        if (INTERNAL_NAMES.contains(host) || host.endsWith(".localhost")
                || host.endsWith(".internal") || host.endsWith(".local")) {
            return true;
        }
        if (host.contains(":")) {
            byte[] v6 = parseIpv6Literal(host);
            if (v6 != null) return isInternalIpv6Bytes(v6);
        }
        Long v4 = parseLegacyIpv4(host);
        if (v4 != null) {
            return isInternalIpv4Int(v4);
        }
        return false;
    }

    private static int[] hostSpan(String target, Parts parts) {
        if (parts.netloc.isEmpty()) return null;
        int schemeSep = target.indexOf("://");
        int searchFrom = schemeSep != -1 ? schemeSep + 3 : (target.startsWith("//") ? 2 : 0);
        int netlocStart = target.indexOf(parts.netloc, searchFrom);
        if (netlocStart == -1) return null;
        int at = parts.netloc.lastIndexOf('@');
        int hostOffset = at != -1 ? at + 1 : 0;
        String hostport = parts.netloc.substring(hostOffset);
        int hostLen;
        if (hostport.startsWith("[")) {
            int close = hostport.indexOf(']');
            hostLen = close != -1 ? close + 1 : hostport.length();
        } else {
            int colon = hostport.indexOf(':');
            hostLen = colon != -1 ? colon : hostport.length();
        }
        int start = netlocStart + hostOffset;
        return new int[]{start, start + hostLen};
    }

    public static String classifyFetch(String target, String value) {
        if (value == null || value.isEmpty() || target == null || !target.contains(value)) return null;
        Parts parts = safeUrlSplit(target);
        if (parts == null) return null;
        boolean unsafe = !WEB_SCHEMES.contains(parts.scheme) || isInternal(parts.hostname);

        if (target.startsWith(value) && (value.contains("://")
                || (!parts.scheme.isEmpty() && !WEB_SCHEMES.contains(parts.scheme) && value.contains(":")))) {
            return unsafe ? INTERNAL : DESTINATION;
        }

        int[] span = hostSpan(target, parts);
        if (span == null) return null;
        int hostStart = span[0];
        int hostEnd = span[1];
        int start = target.indexOf(value);
        while (start != -1) {
            int end = start + value.length();
            if (start < hostEnd && end > hostStart) {
                char before = start > 0 ? target.charAt(start - 1) : '\0';
                char after = end < target.length() ? target.charAt(end) : '\0';
                boolean okBefore = before == '\0' || before == '/' || before == '@' || before == '.' || before == '[';
                boolean okAfter = after == '\0' || after == '/' || after == ':' || after == '.'
                        || after == '?' || after == '#' || after == ']';
                if (okBefore && okAfter) {
                    return unsafe ? INTERNAL : DESTINATION;
                }
            }
            start = target.indexOf(value, start + 1);
        }
        return null;
    }

    public static String classifyRedirect(String location, String value, String ownHost) {
        if (value == null || value.isEmpty() || location == null || location.isEmpty()) return null;
        String loc = lstripWs(location);
        String val = lstripWs(value);
        if (val.isEmpty()) val = value;

        boolean atStart = loc.startsWith(val) || location.startsWith(value);
        boolean afterSlash = !atStart && loc.startsWith("/" + val) && (loc.startsWith("//") || loc.startsWith("/\\"));
        boolean afterScheme = false;
        if (!atStart && !afterSlash) {
            String lowerLoc = loc.toLowerCase(Locale.ROOT);
            for (String prefix : new String[]{"http://", "https://", "//"}) {
                if (lowerLoc.startsWith(prefix) && loc.substring(prefix.length()).startsWith(val)) {
                    afterScheme = true;
                    break;
                }
            }
        }
        if (!(atStart || afterSlash || afterScheme)) return null;

        String lowered = loc.toLowerCase(Locale.ROOT);
        String normalized = (lowered.startsWith("http://") || lowered.startsWith("https://")
                || lowered.startsWith("//") || lowered.startsWith("/\\") || lowered.startsWith("\\\\"))
                ? loc.replace('\\', '/')
                : loc;

        Parts parts = safeUrlSplit(normalized);
        if (parts == null) return null;
        if (SCRIPT_SCHEMES.contains(parts.scheme)) return OFFSITE;

        String host = parts.hostname.toLowerCase(Locale.ROOT);
        String own = ownHost == null ? "" : ownHost.split(":")[0].toLowerCase(Locale.ROOT);
        if (normalized.startsWith("//") || !parts.netloc.isEmpty()) {
            if (host.isEmpty() || !host.equals(own)) {
                return OFFSITE;
            }
            return TARGET;
        }
        return atStart ? TARGET : null;
    }

    private static String lstripWs(String s) {
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
            else break;
        }
        return s.substring(i);
    }
}

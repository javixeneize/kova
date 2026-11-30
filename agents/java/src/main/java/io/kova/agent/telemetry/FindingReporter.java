package io.kova.agent.telemetry;

import io.kova.agent.Log;
import io.kova.agent.frames.FrameAttribution;
import io.kova.agent.json.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Deduplicates findings per JVM process, appends JSON lines, logs to stderr, and forwards every
 * occurrence to TelemetrySender.
 */
public final class FindingReporter {
    private static final int MAX_SEEN = 10_000;
    private static final Pattern CTRL_RE = Pattern.compile("[\\x00-\\x1f\\x7f-\\x9f]+");

    private static final Object LOCK = new Object();
    private static final Map<String, Boolean> SEEN = new LinkedHashMap<>(256, 0.75f, false) {
        private static final long serialVersionUID = 1L;
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > MAX_SEEN;
        }
    };
    private static int total = 0;

    private FindingReporter() {}

    private static String cleanLog(Object v) {
        if (v == null) return "";
        return CTRL_RE.matcher(v.toString()).replaceAll(" ");
    }

    @SuppressWarnings("unchecked")
    public static String findingKey(Map<String, Object> finding) {
        Map<String, Object> loc = (Map<String, Object>) finding.get("location");
        Map<String, Object> src = (Map<String, Object>) finding.get("source");
        return Json.stringify(List.of(
                str(finding.get("rule")),
                str(finding.get("kind")),
                loc == null ? "" : str(loc.get("file")),
                loc == null ? "" : str(loc.get("function")),
                str(finding.get("sink")),
                src == null ? "" : str(src.get("origin")),
                src == null ? "" : str(src.get("name"))
        ));
    }

    private static String str(Object o) {
        return o == null ? "" : o.toString();
    }

    @SuppressWarnings("unchecked")
    public static String describe(Map<String, Object> finding) {
        Map<String, Object> loc = (Map<String, Object>) finding.get("location");
        Map<String, Object> src = (Map<String, Object>) finding.get("source");
        String sev = cleanLog(finding.getOrDefault("severity", "?")).toUpperCase(Locale.ROOT);
        String paddedSev = String.format("%-8s", sev);
        String kind = "exploit".equals(finding.get("kind")) ? "attack" : cleanLog(finding.get("kind"));
        String file = loc == null ? "?" : cleanLog(loc.getOrDefault("relative", loc.getOrDefault("file", "?")));
        String line = loc == null ? "?" : cleanLog(loc.getOrDefault("line", "?"));
        String origin = src == null ? "" : cleanLog(src.get("origin"));
        String name = src == null ? "" : cleanLog(src.get("name"));
        String text = paddedSev + " " + cleanLog(finding.get("rule")) + " (" + kind + ") at "
                + file + ":" + line + ": " + origin + " '" + name + "' reached " + cleanLog(finding.get("sink"));
        if (Boolean.TRUE.equals(finding.get("blocked"))) {
            text += " [blocked]";
        }
        return text;
    }

    public static boolean record(Map<String, Object> finding, String outputPath, boolean quiet,
                                 Set<String> appPackages, Map<String, Object> explicitLocation, boolean repeat) {
        if (explicitLocation != null) {
            finding.put("location", explicitLocation);
            finding.put("stack", Collections.emptyList());
        } else {
            FrameAttribution.LocationInfo loc = FrameAttribution.appLocation(appPackages, 10);
            finding.put("location", loc.location);
            finding.put("stack", loc.stack);
        }
        finding.put("time", Instant.now().toString());
        finding.put("pid", ProcessHandle.current().pid());

        boolean isNew;
        synchronized (LOCK) {
            String k = findingKey(finding);
            isNew = !SEEN.containsKey(k);
            if (isNew) {
                SEEN.put(k, Boolean.TRUE);
                total++;
            }
        }

        if (isNew || repeat) {
            TelemetrySender.send(finding);
        }
        if (isNew) {
            if (outputPath != null && !outputPath.isEmpty() && !"/dev/null".equals(outputPath)) {
                appendJsonl(outputPath, finding);
            }
            if (!quiet) {
                Log.info(describe(finding));
            }
        }
        return isNew;
    }

    private static void appendJsonl(String outputPath, Map<String, Object> finding) {
        String line = Json.stringify(finding) + "\n";
        synchronized (LOCK) {
            try {
                Path p = Paths.get(outputPath).toAbsolutePath();
                if (p.getParent() != null && !Files.isDirectory(p.getParent())) {
                    Files.createDirectories(p.getParent());
                }
                Files.writeString(p, line, StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException err) {
                Log.debug("could not write finding to " + outputPath, err);
            }
        }
    }

    public static int count() {
        synchronized (LOCK) {
            return total;
        }
    }

    public static void reset() {
        synchronized (LOCK) {
            SEEN.clear();
            total = 0;
        }
    }
}

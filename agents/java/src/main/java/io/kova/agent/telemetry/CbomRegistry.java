package io.kova.agent.telemetry;

import io.kova.agent.Identity;
import io.kova.agent.Log;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.frames.FrameAttribution;
import io.kova.agent.json.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-dependency Runtime Cryptography Bill of Materials (CBOM) registry & CycloneDX 1.6 writer
 * for the Java agent. Bootstrap-classloader safe (never invokes JCA MessageDigest internally).
 */
public final class CbomRegistry {
    public static final int MAX_ASSETS = 1000;
    private static final long INTERVAL_SECONDS = 10L;

    private static final DateTimeFormatter ISO_UTC = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(ZoneOffset.UTC);
    private static final Pattern BITS_RE = Pattern.compile("(?:^|[-_/])(56|64|112|128|160|192|224|256|384|512|1024|2048|3072|4096|8192)(?:$|[-_/])");
    private static final String[] PQC_TOKENS = {"ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa", "sphincs"};
    private static final String[] WEAK_TLS_SUITES = {"rc4", "3des", "des_cbc", "_des_", "null", "export", "md5", "anon"};

    private static final Map<String, String> OIDS = buildOids();

    private static final Object LOCK = new Object();
    private static Map<String, Map<String, Object>> pending = new LinkedHashMap<>();
    private static Map<String, Map<String, Object>> allAssets = new LinkedHashMap<>();

    private static volatile boolean enabled = true;
    private static volatile Supplier<String> serviceSupplier = () -> "java-app";
    private static volatile Supplier<String> envSupplier = () -> "";
    private static volatile Supplier<String> releaseSupplier = () -> "";
    private static volatile Supplier<Set<String>> appPackagesSupplier = Collections::emptySet;
    private static volatile BooleanSupplier collectorEnabled = () -> false;
    private static volatile BooleanSupplier flushOnRequest = () -> false;

    private static ScheduledExecutorService scheduler;
    private static ScheduledFuture<?> task;

    private static final ThreadLocal<Integer> SUPPRESS = ThreadLocal.withInitial(() -> 0);

    private CbomRegistry() {}

    private static Map<String, String> buildOids() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("MD5", "1.2.840.113549.2.5");
        m.put("SHA-1", "1.3.14.3.2.26");
        m.put("SHA-224", "2.16.840.1.101.3.4.2.4");
        m.put("SHA-256", "2.16.840.1.101.3.4.2.1");
        m.put("SHA-384", "2.16.840.1.101.3.4.2.2");
        m.put("SHA-512", "2.16.840.1.101.3.4.2.3");
        m.put("SHA3-256", "2.16.840.1.101.3.4.2.8");
        m.put("SHA3-384", "2.16.840.1.101.3.4.2.9");
        m.put("SHA3-512", "2.16.840.1.101.3.4.2.10");
        m.put("HMAC-MD5", "1.3.6.1.5.5.8.1.1");
        m.put("HMAC-SHA1", "1.2.840.113549.2.7");
        m.put("HMAC-SHA256", "1.2.840.113549.2.9");
        m.put("HMAC-SHA384", "1.2.840.113549.2.10");
        m.put("HMAC-SHA512", "1.2.840.113549.2.11");
        m.put("AES-128-CBC", "2.16.840.1.101.3.4.1.2");
        m.put("AES-128-GCM", "2.16.840.1.101.3.4.1.6");
        m.put("AES-128-ECB", "2.16.840.1.101.3.4.1.1");
        m.put("AES-192-CBC", "2.16.840.1.101.3.4.1.22");
        m.put("AES-192-GCM", "2.16.840.1.101.3.4.1.26");
        m.put("AES-256-CBC", "2.16.840.1.101.3.4.1.42");
        m.put("AES-256-GCM", "2.16.840.1.101.3.4.1.46");
        m.put("AES-256-ECB", "2.16.840.1.101.3.4.1.41");
        m.put("3DES", "1.2.840.113549.3.7");
        m.put("DES", "1.3.14.3.2.7");
        m.put("RC4", "1.2.840.113549.3.4");
        m.put("CHACHA20-POLY1305", "1.2.840.113549.1.9.16.3.18");
        m.put("RSA", "1.2.840.113549.1.1.1");
        m.put("ECDSA", "1.2.840.10045.2.1");
        m.put("ED25519", "1.3.101.112");
        m.put("ED448", "1.3.101.113");
        m.put("X25519", "1.3.101.110");
        m.put("X448", "1.3.101.111");
        m.put("PBKDF2", "1.2.840.113549.1.5.12");
        return Collections.unmodifiableMap(m);
    }

    public static void configure(boolean cbomEnabled,
                                 Supplier<String> getService,
                                 Supplier<String> getEnv,
                                 Supplier<String> getRelease,
                                 Supplier<Set<String>> getAppPackages,
                                 BooleanSupplier hasCollector,
                                 BooleanSupplier isFlushOnRequest) {
        enabled = cbomEnabled;
        if (getService != null) serviceSupplier = getService;
        if (getEnv != null) envSupplier = getEnv;
        if (getRelease != null) releaseSupplier = getRelease;
        if (getAppPackages != null) appPackagesSupplier = getAppPackages;
        if (hasCollector != null) collectorEnabled = hasCollector;
        if (isFlushOnRequest != null) flushOnRequest = isFlushOnRequest;
    }

    public static boolean isEnabled() {
        return enabled;
    }

    private static void ensureSchedulerLocked() {
        if (!collectorEnabled.getAsBoolean() || flushOnRequest.getAsBoolean()) {
            return;
        }
        if (scheduler == null) {
            scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "kova-cbom");
                t.setDaemon(true);
                return t;
            });
        }
        if (task == null || task.isCancelled()) {
            task = scheduler.scheduleAtFixedRate(CbomRegistry::report, INTERVAL_SECONDS, INTERVAL_SECONDS, TimeUnit.SECONDS);
        }
    }

    /**
     * Resolve caller location. Returns null for agent-internal calls or pure JDK-internal calls
     * (such as JVM JAR signature verification during startup).
     */
    private static String[] callerLocation(boolean allowAgent) {
        Set<String> appPkgs = appPackagesSupplier.get();
        StackTraceElement[] trace = Thread.currentThread().getStackTrace();
        boolean checkedDirect = false;
        String[] firstNonStdlib = null;
        String[] firstApp = null;

        for (int i = 2; i < trace.length && i < 40; i++) {
            StackTraceElement el = trace[i];
            String cls = el.getClassName();
            if (cls == null) continue;
            if (cls.equals(CbomRegistry.class.getName())
                    || cls.startsWith("io.kova.agent.sinks.SinkBridge")
                    || cls.startsWith("io.kova.agent.sinks.SinkTransformers")) {
                continue;
            }
            String kind = FrameAttribution.classifyClass(cls, appPkgs);
            if (!checkedDirect) {
                checkedDirect = true;
                if (FrameAttribution.AGENT.equals(kind) && !allowAgent) {
                    return null;
                }
            }
            if (FrameAttribution.AGENT.equals(kind)) {
                continue;
            }
            if (!FrameAttribution.STDLIB.equals(kind)) {
                String[] loc = new String[]{
                        FrameAttribution.sourcePath(el),
                        String.valueOf(Math.max(0, el.getLineNumber())),
                        cls + "." + el.getMethodName()
                };
                if (firstNonStdlib == null) firstNonStdlib = loc;
                if (FrameAttribution.APP.equals(kind)) {
                    firstApp = loc;
                    break;
                }
            }
        }
        if (firstApp != null) return firstApp;
        if (firstNonStdlib != null) return firstNonStdlib;
        // Skip pure JDK-internal invocations (e.g. JarVerifier / JCA self-tests) unless explicit.
        return allowAgent ? new String[]{"", "0", ""} : null;
    }

    public static void record(String assetType, String name, String algorithm, String primitive,
                              String mode, Integer keyBits, String protocolVersion, String cipherSuite,
                              String target, String library, String api,
                              Map<String, Object> explicitLocation, boolean allowWhileBusy) {
        if (!enabled || algorithm == null || algorithm.trim().isEmpty()) return;
        int depth = SUPPRESS.get();
        if (depth > 0) return;
        if (!allowWhileBusy && ContextHolder.isBusy()) return;

        SUPPRESS.set(depth + 1);
        try {
            String file = "";
            int line = 0;
            String fn = "";
            if (explicitLocation != null) {
                Object rel = explicitLocation.get("relative");
                Object f = rel != null ? rel : explicitLocation.get("file");
                file = f == null ? "" : String.valueOf(f);
                Object l = explicitLocation.get("line");
                line = (l instanceof Number) ? Math.max(0, ((Number) l).intValue()) : 0;
                Object func = explicitLocation.get("function");
                fn = func == null ? "" : String.valueOf(func);
            } else {
                String[] loc = callerLocation(allowWhileBusy);
                if (loc == null) return;
                file = loc[0];
                line = Integer.parseInt(loc[1]);
                fn = loc[2];
            }

            String type = (assetType == null || assetType.isEmpty()) ? "algorithm" : assetType;
            String alg = algorithm.trim();
            String disp = (name == null || name.trim().isEmpty()) ? alg : name.trim();
            String prim = (primitive == null || primitive.isEmpty()) ? "other" : primitive;
            String cleanMode = (mode == null || mode.trim().isEmpty()) ? null : mode.trim().toLowerCase(Locale.ROOT);
            Integer cleanBits = (keyBits != null && keyBits > 0) ? keyBits : null;

            String key = type + "\0" + alg + "\0" + prim + "\0"
                    + (cleanMode == null ? "" : cleanMode) + "\0"
                    + (cleanBits == null ? 0 : cleanBits) + "\0"
                    + (protocolVersion == null ? "" : protocolVersion) + "\0"
                    + (cipherSuite == null ? "" : cipherSuite) + "\0"
                    + (target == null ? "" : target) + "\0"
                    + (library == null ? "" : library) + "\0"
                    + (api == null ? "" : api) + "\0"
                    + file + "\0" + line + "\0" + fn;

            synchronized (LOCK) {
                ensureSchedulerLocked();
                upsertLocked(pending, key, type, disp, alg, prim, cleanMode, cleanBits,
                        protocolVersion, cipherSuite, target, library, api, file, line, fn);
                upsertLocked(allAssets, key, type, disp, alg, prim, cleanMode, cleanBits,
                        protocolVersion, cipherSuite, target, library, api, file, line, fn);
            }
        } catch (Throwable ignored) {
            // Fail open
        } finally {
            SUPPRESS.set(depth);
        }
    }

    private static void upsertLocked(Map<String, Map<String, Object>> store, String key,
                                     String assetType, String name, String algorithm, String primitive,
                                     String mode, Integer keyBits, String protocolVersion, String cipherSuite,
                                     String target, String library, String api,
                                     String file, int line, String fn) {
        Map<String, Object> existing = store.get(key);
        if (existing != null) {
            int uses = ((Number) existing.get("uses")).intValue();
            existing.put("uses", uses + 1);
            return;
        }
        if (store.size() >= MAX_ASSETS) return;
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("asset_type", assetType);
        entry.put("name", name);
        entry.put("algorithm", algorithm);
        entry.put("primitive", primitive);
        if (mode != null) entry.put("mode", mode);
        if (keyBits != null) entry.put("key_bits", keyBits);
        if (protocolVersion != null && !protocolVersion.isEmpty()) entry.put("protocol_version", protocolVersion);
        if (cipherSuite != null && !cipherSuite.isEmpty()) entry.put("cipher_suite", cipherSuite);
        if (target != null && !target.isEmpty()) entry.put("target", target);
        if (library != null && !library.isEmpty()) entry.put("library", library);
        if (api != null && !api.isEmpty()) entry.put("api", api);
        if (file != null && !file.isEmpty()) entry.put("file", file);
        if (line > 0) entry.put("line", line);
        if (fn != null && !fn.isEmpty()) entry.put("function", fn);
        entry.put("uses", 1);
        store.put(key, entry);
    }

    // ── Convenience JCA / JSSE / JWT recorders ──

    public static void recordMessageDigest(String rawAlg) {
        if (rawAlg == null || rawAlg.trim().isEmpty()) return;
        String alg = normalizeHashName(rawAlg);
        record("algorithm", alg, alg, "hash", null, hashBits(alg), null, null, null,
                "java.security", "MessageDigest.getInstance", null, false);
    }

    public static void recordCipher(String transformation) {
        if (transformation == null || transformation.trim().isEmpty()) return;
        String raw = transformation.trim();
        String[] parts = raw.split("/");
        String base = parts[0].trim();
        String lowBase = base.toLowerCase(Locale.ROOT);
        String rawMode = parts.length >= 2 ? parts[1].trim().toLowerCase(Locale.ROOT) : "";

        // Java JCA uses "RSA/ECB/PKCS1Padding" where "ECB" is a JCA placeholder, not symmetric ECB!
        if (lowBase.startsWith("rsa")) {
            record("algorithm", "RSA", "RSA", "pke", null, null, null, null, null,
                    "javax.crypto", "Cipher.getInstance", null, false);
            return;
        }
        if (lowBase.contains("chacha20-poly1305") || lowBase.contains("chacha20poly1305")) {
            record("algorithm", "ChaCha20-Poly1305", "ChaCha20-Poly1305", "ae", null, 256, null, null, null,
                    "javax.crypto", "Cipher.getInstance", null, false);
            return;
        }
        if (lowBase.equals("chacha20")) {
            record("algorithm", "ChaCha20", "ChaCha20", "stream-cipher", null, 256, null, null, null,
                    "javax.crypto", "Cipher.getInstance", null, false);
            return;
        }
        if (lowBase.equals("rc4") || lowBase.equals("arcfour") || lowBase.equals("arc4")) {
            record("algorithm", "RC4", "RC4", "stream-cipher", null, null, null, null, null,
                    "javax.crypto", "Cipher.getInstance", null, false);
            return;
        }

        // Bare "AES", "DES", "DESede" in JCA defaults to ECB mode!
        String mode = rawMode;
        if (mode.isEmpty() && (lowBase.equals("aes") || lowBase.equals("des") || lowBase.equals("desede"))) {
            mode = "ecb";
        }
        String normBase = lowBase.equals("desede") ? "3DES"
                : lowBase.equals("des") ? "DES"
                : base.toUpperCase(Locale.ROOT);
        String alg = mode.isEmpty() ? normBase : normBase + "-" + mode.toUpperCase(Locale.ROOT);
        String prim = ("gcm".equals(mode) || "ccm".equals(mode) || "ocb".equals(mode)) ? "ae" : "block-cipher";
        Integer bits = "DES".equals(normBase) ? Integer.valueOf(56)
                : ("3DES".equals(normBase) ? Integer.valueOf(168) : extractBits(raw));
        record("algorithm", alg, alg, prim, mode.isEmpty() ? null : mode, bits, null, null, null,
                "javax.crypto", "Cipher.getInstance", null, false);
    }

    public static void recordMac(String rawAlg) {
        if (rawAlg == null || rawAlg.trim().isEmpty()) return;
        String clean = rawAlg.trim();
        String low = clean.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
        String alg;
        if (low.equals("hmacsha256")) alg = "HMAC-SHA256";
        else if (low.equals("hmacsha384")) alg = "HMAC-SHA384";
        else if (low.equals("hmacsha512")) alg = "HMAC-SHA512";
        else if (low.equals("hmacsha1")) alg = "HMAC-SHA1";
        else if (low.equals("hmacmd5")) alg = "HMAC-MD5";
        else alg = clean;
        record("algorithm", alg, alg, "mac", null, null, null, null, null,
                "javax.crypto", "Mac.getInstance", null, false);
    }

    public static void recordSignature(String rawAlg) {
        if (rawAlg == null || rawAlg.trim().isEmpty()) return;
        String alg = rawAlg.trim();
        record("algorithm", alg, alg, "signature", null, null, null, null, null,
                "java.security", "Signature.getInstance", null, false);
    }

    public static void recordSecretKeyFactory(String rawAlg) {
        if (rawAlg == null || rawAlg.trim().isEmpty()) return;
        String raw = rawAlg.trim();
        String low = raw.toLowerCase(Locale.ROOT);
        String alg = raw;
        String prim = "kdf";
        if (low.startsWith("pbkdf2withhmac")) {
            String suffix = raw.substring("pbkdf2withhmac".length()).toUpperCase(Locale.ROOT);
            alg = "PBKDF2-HMAC-" + suffix;
        } else if (low.contains("desede")) {
            alg = "3DES";
            prim = "block-cipher";
        } else if (low.equals("des")) {
            alg = "DES";
            prim = "block-cipher";
        }
        record("algorithm", alg, alg, prim, null, null, null, null, null,
                "javax.crypto", "SecretKeyFactory.getInstance", null, false);
    }

    public static void recordKeyPairGenerator(String rawAlg, int keySize) {
        if (rawAlg == null || rawAlg.trim().isEmpty()) return;
        String raw = rawAlg.trim();
        String low = raw.toLowerCase(Locale.ROOT);
        String alg;
        String prim;
        Integer bits = keySize > 0 ? keySize : null;
        if (low.startsWith("rsa")) {
            alg = bits != null ? "RSA-" + bits : "RSA";
            prim = "pke";
        } else if (low.equals("ec") || low.startsWith("ecdsa")) {
            alg = bits != null ? "ECDSA-" + bits : "ECDSA";
            prim = "signature";
        } else if (low.equals("ed25519") || low.equals("eddsa")) {
            alg = "Ed25519";
            prim = "signature";
            if (bits == null) bits = 256;
        } else if (low.equals("x25519") || low.equals("xdh")) {
            alg = "X25519";
            prim = "key-agree";
            if (bits == null) bits = 256;
        } else if (low.equals("dsa")) {
            alg = bits != null ? "DSA-" + bits : "DSA";
            prim = "signature";
        } else {
            alg = raw.toUpperCase(Locale.ROOT);
            prim = "pke";
        }
        record("algorithm", alg, alg, prim, null, bits, null, null, null,
                "java.security", "KeyPairGenerator.initialize", null, false);
    }

    public static void recordTlsSession(String protocol, String cipherSuite, String peerHost, int peerPort) {
        if ((protocol == null || protocol.trim().isEmpty()) && (cipherSuite == null || cipherSuite.trim().isEmpty())) {
            return;
        }
        String ver = normalizeTlsVersion(protocol);
        String disp = (ver != null && !ver.isEmpty() && Character.isDigit(ver.charAt(0)))
                ? "TLSv" + ver
                : (protocol == null || protocol.isEmpty() ? "TLS" : protocol.trim());
        String target = null;
        if (peerHost != null && !peerHost.isEmpty()) {
            target = peerPort > 0 ? peerHost + ":" + peerPort : peerHost;
        }
        record("protocol", disp, disp, "tls", null, null, ver, cipherSuite, target,
                "javax.net.ssl", "SSLSocket.startHandshake", null, false);
    }

    public static void recordJwt(String rawAlg, Map<String, Object> location) {
        if (rawAlg == null || rawAlg.trim().isEmpty()) return;
        String clean = rawAlg.trim();
        String low = clean.toLowerCase(Locale.ROOT);
        String prim = "signature";
        Integer bits = null;
        String label = clean;
        if ("hs256".equals(low) || "hs384".equals(low) || "hs512".equals(low)) {
            prim = "mac";
            bits = Integer.parseInt(low.substring(2));
            label = clean.toUpperCase(Locale.ROOT);
        } else if ("es256".equals(low) || "es384".equals(low) || "es512".equals(low)) {
            bits = Integer.parseInt(low.substring(2));
            label = clean.toUpperCase(Locale.ROOT);
        } else if ("eddsa".equals(low)) {
            bits = 256;
            label = "EdDSA";
        } else if ("none".equals(low)) {
            label = "none";
        } else if (low.startsWith("rs") || low.startsWith("ps")) {
            label = clean.toUpperCase(Locale.ROOT);
        }
        record("algorithm", "JWT " + label, label, prim, null, bits, null, null, null,
                "jwt", "JWT header.alg", location, true);
    }

    // ── Snapshot / Flush / Lifecycle ──

    public static List<Map<String, Object>> take() {
        Map<String, Map<String, Object>> drained;
        synchronized (LOCK) {
            drained = pending;
            pending = new LinkedHashMap<>();
        }
        List<Map<String, Object>> out = new ArrayList<>(drained.size());
        for (Map<String, Object> item : drained.values()) {
            out.add(new LinkedHashMap<>(item));
        }
        return out;
    }

    public static List<Map<String, Object>> snapshot() {
        synchronized (LOCK) {
            List<Map<String, Object>> out = new ArrayList<>(allAssets.size());
            for (Map<String, Object> item : allAssets.values()) {
                out.add(new LinkedHashMap<>(item));
            }
            return out;
        }
    }

    private static void putBack(List<Map<String, Object>> items) {
        synchronized (LOCK) {
            for (Map<String, Object> item : items) {
                String key = item.get("asset_type") + "\0" + item.get("algorithm") + "\0" + item.get("primitive")
                        + "\0" + strOrEmpty(item.get("mode")) + "\0" + intOrZero(item.get("key_bits"))
                        + "\0" + strOrEmpty(item.get("protocol_version")) + "\0" + strOrEmpty(item.get("cipher_suite"))
                        + "\0" + strOrEmpty(item.get("target")) + "\0" + strOrEmpty(item.get("library"))
                        + "\0" + strOrEmpty(item.get("api")) + "\0" + strOrEmpty(item.get("file"))
                        + "\0" + intOrZero(item.get("line")) + "\0" + strOrEmpty(item.get("function"));
                Map<String, Object> existing = pending.get(key);
                if (existing != null) {
                    int a = ((Number) existing.get("uses")).intValue();
                    int b = intOrZero(item.get("uses"));
                    existing.put("uses", a + Math.max(1, b));
                } else if (pending.size() < MAX_ASSETS) {
                    pending.put(key, new LinkedHashMap<>(item));
                }
            }
        }
    }

    public static void report() {
        report(5000L);
    }

    public static void report(long timeoutMs) {
        if (!enabled || !collectorEnabled.getAsBoolean()) return;
        List<Map<String, Object>> items = take();
        if (items.isEmpty()) return;
        try {
            TelemetrySender.postCrypto(serviceSupplier.get(), items, (int) Math.min(Integer.MAX_VALUE, Math.max(50L, timeoutMs)));
        } catch (Exception err) {
            putBack(items);
            Log.debug("could not send " + items.size() + " crypto asset(s) to collector", err);
        }
    }

    public static void prepareForCheckpoint() {
        synchronized (LOCK) {
            if (task != null) {
                task.cancel(false);
                task = null;
            }
            if (scheduler != null) {
                scheduler.shutdownNow();
                scheduler = null;
            }
        }
    }

    public static void afterRestore() {
        synchronized (LOCK) {
            task = null;
            scheduler = null;
        }
    }

    public static void reset() {
        synchronized (LOCK) {
            pending.clear();
            allAssets.clear();
            if (task != null) {
                task.cancel(false);
                task = null;
            }
        }
    }

    // ── CycloneDX 1.6 local CBOM serializer ──

    public static Map<String, Object> toCycloneDx() {
        return toCycloneDx(snapshot(), serviceSupplier.get());
    }

    public static Map<String, Object> toCycloneDx(List<Map<String, Object>> items, String service) {
        String svc = (service == null || service.trim().isEmpty()) ? "java-app" : service.trim();
        String envTag = envSupplier.get();
        String relTag = releaseSupplier.get();

        List<Map<String, Object>> components = new ArrayList<>(items.size());
        for (Map<String, Object> asset : items) {
            String assetType = strOrDefault(asset.get("asset_type"), "algorithm");
            String alg = strOrDefault(asset.get("algorithm"), strOrDefault(asset.get("name"), "UNKNOWN"));
            String prim = strOrDefault(asset.get("primitive"), "other");
            String mode = strOrNull(asset.get("mode"));
            Integer keyBits = asset.get("key_bits") instanceof Number ? ((Number) asset.get("key_bits")).intValue() : null;
            String protoVer = strOrNull(asset.get("protocol_version"));
            String suite = strOrNull(asset.get("cipher_suite"));

            Classification c = classifyLocal(assetType, alg, prim, mode, keyBits, protoVer, suite);

            String seed = svc + "|" + assetType + "|" + alg + "|" + prim + "|" + strOrEmpty(mode) + "|"
                    + (keyBits == null ? "" : keyBits) + "|" + strOrEmpty(protoVer) + "|" + strOrEmpty(suite)
                    + "|" + strOrEmpty(asset.get("file")) + "|" + intOrZero(asset.get("line"))
                    + "|" + strOrEmpty(asset.get("function"));
            String bomRef = "crypto-" + fnv1aHex64(seed);

            String displayName;
            Map<String, Object> cryptoProps = new LinkedHashMap<>();
            if ("protocol".equals(assetType) || "tls".equals(prim)) {
                displayName = (protoVer != null && !protoVer.isEmpty()) ? "TLSv" + protoVer : strOrDefault(asset.get("name"), alg);
                Map<String, Object> protoProps = new LinkedHashMap<>();
                protoProps.put("type", "tls");
                if (protoVer != null) protoProps.put("version", protoVer);
                if (suite != null) {
                    Map<String, Object> cs = new LinkedHashMap<>();
                    cs.put("name", suite);
                    protoProps.put("cipherSuites", Collections.singletonList(cs));
                }
                cryptoProps.put("assetType", "protocol");
                cryptoProps.put("protocolProperties", protoProps);
            } else {
                displayName = strOrDefault(asset.get("name"), alg);
                String cdxPrim = isKnownCdxPrimitive(prim) ? prim : "other";
                Map<String, Object> algProps = new LinkedHashMap<>();
                algProps.put("primitive", cdxPrim);
                algProps.put("cryptoFunctions", cryptoFunctions(cdxPrim));
                algProps.put("nistQuantumSecurityLevel", c.nistLevel);
                if (keyBits != null && keyBits > 0) algProps.put("parameterSetIdentifier", String.valueOf(keyBits));
                if (mode != null) algProps.put("mode", mode);
                if (c.classicalBits > 0) algProps.put("classicalSecurityLevel", c.classicalBits);
                cryptoProps.put("assetType", "algorithm");
                cryptoProps.put("algorithmProperties", algProps);
                String oid = oidFor(alg);
                if (oid != null) cryptoProps.put("oid", oid);
            }

            List<Map<String, Object>> props = new ArrayList<>();
            props.add(prop("kova:risk", c.risk));
            props.add(prop("kova:pqc_status", c.pqcStatus));
            props.add(prop("kova:service", svc));
            props.add(prop("kova:language", Identity.LANGUAGE));
            if (envTag != null && !envTag.isEmpty()) props.add(prop("kova:environment", envTag));
            if (relTag != null && !relTag.isEmpty()) props.add(prop("kova:release", relTag));
            if (asset.get("library") != null) props.add(prop("kova:library", String.valueOf(asset.get("library"))));
            if (asset.get("api") != null) props.add(prop("kova:api", String.valueOf(asset.get("api"))));
            if (asset.get("target") != null) props.add(prop("kova:target", String.valueOf(asset.get("target"))));
            props.add(prop("kova:reason", c.reason));
            if (asset.get("uses") != null) props.add(prop("kova:uses", String.valueOf(asset.get("uses"))));

            Map<String, Object> comp = new LinkedHashMap<>();
            comp.put("type", "cryptographic-asset");
            comp.put("bom-ref", bomRef);
            comp.put("name", displayName);
            comp.put("cryptoProperties", cryptoProps);
            comp.put("properties", props);

            String file = strOrNull(asset.get("file"));
            if (file != null) {
                Map<String, Object> occ = new LinkedHashMap<>();
                occ.put("location", file);
                int line = intOrZero(asset.get("line"));
                if (line > 0) occ.put("line", line);
                String fn = strOrNull(asset.get("function"));
                if (fn != null) occ.put("symbol", fn);
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("occurrences", Collections.singletonList(occ));
                comp.put("evidence", evidence);
            }
            components.add(comp);
        }

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("type", "application");
        tool.put("name", "kova");
        tool.put("version", Identity.AGENT_VERSION);
        tool.put("description", "Zero-code Runtime IAST + RASP + CBOM agent");

        Map<String, Object> tools = new LinkedHashMap<>();
        tools.put("components", Collections.singletonList(tool));

        Map<String, Object> appComp = new LinkedHashMap<>();
        appComp.put("type", "application");
        appComp.put("name", svc);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", ISO_UTC.format(Instant.now()));
        metadata.put("tools", tools);
        metadata.put("component", appComp);

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("$schema", "http://cyclonedx.org/schema/bom-1.6.schema.json");
        doc.put("bomFormat", "CycloneDX");
        doc.put("specVersion", "1.6");
        doc.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        doc.put("version", 1);
        doc.put("metadata", metadata);
        doc.put("components", components);
        return doc;
    }

    public static Map<String, Object> writeCbom(String outputPath) throws IOException {
        Map<String, Object> doc = toCycloneDx();
        Path dest = Paths.get(outputPath).toAbsolutePath().normalize();
        if (dest.getParent() != null) {
            Files.createDirectories(dest.getParent());
        }
        Path tmp = Paths.get(dest.toString() + "." + System.nanoTime() + ".tmp");
        Files.write(tmp, (Json.stringifyPretty(doc) + "\n").getBytes(StandardCharsets.UTF_8));
        Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        return doc;
    }

    private static final class Classification {
        final String risk;
        final String pqcStatus;
        final int nistLevel;
        final int classicalBits;
        final String reason;

        Classification(String risk, String pqcStatus, int nistLevel, int classicalBits, String reason) {
            this.risk = risk;
            this.pqcStatus = pqcStatus;
            this.nistLevel = nistLevel;
            this.classicalBits = classicalBits;
            this.reason = reason;
        }
    }

    private static Classification classifyLocal(String assetType, String alg, String prim, String mode,
                                                Integer bits, String protoVer, String suite) {
        String low = alg.toLowerCase(Locale.ROOT).replace('_', '-');
        String lowSuite = suite == null ? "" : suite.toLowerCase(Locale.ROOT);
        String ver = protoVer == null ? "" : protoVer;

        if ("protocol".equals(assetType) || "tls".equals(prim)) {
            for (String tok : PQC_TOKENS) {
                if (low.contains(tok) || lowSuite.contains(tok)) {
                    return new Classification("quantum-safe", "ready", 3, 256, "Hybrid post-quantum TLS (" + alg + ").");
                }
            }
            if ("1.0".equals(ver) || "1.1".equals(ver) || ver.toLowerCase(Locale.ROOT).contains("ssl")) {
                return new Classification("weak", "broken", 0, 0, "Deprecated TLS/SSL protocol (" + ver + ") prohibited by RFC 8996.");
            }
            for (String tok : WEAK_TLS_SUITES) {
                if (lowSuite.contains(tok)) {
                    return new Classification("weak", "broken", 0, 0, "TLS negotiated a weak cipher suite (" + suite + ").");
                }
            }
            return new Classification("quantum-vulnerable", "migrate", 0, 128,
                    "Classical TLS " + ver + " key exchange is vulnerable to harvest-now-decrypt-later.");
        }

        if ("none".equals(low)) {
            return new Classification("weak", "broken", 0, 0, "Unsigned algorithm ('none') provides no cryptographic protection.");
        }
        for (String tok : PQC_TOKENS) {
            if (low.contains(tok)) {
                return new Classification("quantum-safe", "ready", 3, 256, "NIST-standardized post-quantum algorithm (" + alg + ").");
            }
        }
        if (low.contains("md5") || low.contains("md4") || low.contains("md2")
                || "sha-1".equals(low) || "sha1".equals(low) || "hmac-sha1".equals(low) || "hmac-sha-1".equals(low)
                || low.startsWith("pbkdf2-hmac-sha1") || low.startsWith("pbkdf2-hmac-md5")
                || low.startsWith("sha1with") || low.startsWith("md5with")) {
            return new Classification("weak", "broken", 0, 0, "Broken hash/MAC/signature construction (" + alg + ").");
        }
        if (low.contains("rc4") || low.contains("arc4") || low.contains("rc2") || low.contains("blowfish")
                || low.contains("3des") || low.contains("desede") || "des".equals(low) || low.startsWith("des-")) {
            return new Classification("weak", "broken", 0, 56, "Deprecated or weak symmetric cipher (" + alg + ").");
        }
        if ("ecb".equals(mode)) {
            return new Classification("weak", "broken", 0, 0, "ECB block mode leaks plaintext structure across identical blocks.");
        }
        if (low.contains("rsa") || low.contains("ecdsa") || low.contains("ed25519") || low.contains("ed448")
                || low.contains("x25519") || low.contains("x448") || low.contains("ecdh")
                || low.equals("rs256") || low.equals("rs384") || low.equals("rs512")
                || low.equals("ps256") || low.equals("ps384") || low.equals("ps512")
                || low.equals("es256") || low.equals("es384") || low.equals("es512") || low.equals("eddsa")) {
            if (low.contains("rsa") && bits != null && bits < 2048) {
                return new Classification("weak", "broken", 0, 80, "RSA-" + bits + " is below the NIST 2048-bit minimum.");
            }
            return new Classification("quantum-vulnerable", "migrate", 0, 128,
                    "Classical public-key primitive (" + alg + ") is vulnerable to Shor's algorithm.");
        }
        if (low.equals("dsa") || low.startsWith("dsa-")) {
            return new Classification("weak", "broken", 0, 80, "DSA is deprecated by NIST FIPS 186-5.");
        }

        int resolvedBits = bits != null ? bits : inferSymmetricBits(alg, low);
        int nist = resolvedBits >= 256 ? 5 : 1;
        return new Classification("quantum-safe", "ready", nist, resolvedBits,
                "Modern symmetric/hash/KDF primitive (" + alg + ") retains security against Grover's algorithm.");
    }

    private static int inferSymmetricBits(String alg, String low) {
        if (low.contains("512")) return 512;
        if (low.contains("384")) return 384;
        if (low.contains("224")) return 224;
        if (low.contains("256")) return 256;
        if (low.contains("192")) return 192;
        if (low.contains("128")) return 128;
        Integer m = extractBits(alg);
        return m != null ? m : 256;
    }

    private static String normalizeHashName(String raw) {
        String low = raw.trim().toLowerCase(Locale.ROOT).replace('_', '-');
        if ("md5".equals(low)) return "MD5";
        if ("md4".equals(low)) return "MD4";
        if ("md2".equals(low)) return "MD2";
        if ("sha1".equals(low) || "sha-1".equals(low) || "sha".equals(low)) return "SHA-1";
        if ("sha224".equals(low) || "sha-224".equals(low)) return "SHA-224";
        if ("sha256".equals(low) || "sha-256".equals(low)) return "SHA-256";
        if ("sha384".equals(low) || "sha-384".equals(low)) return "SHA-384";
        if ("sha512".equals(low) || "sha-512".equals(low)) return "SHA-512";
        if ("sha3-224".equals(low)) return "SHA3-224";
        if ("sha3-256".equals(low)) return "SHA3-256";
        if ("sha3-384".equals(low)) return "SHA3-384";
        if ("sha3-512".equals(low)) return "SHA3-512";
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    private static Integer hashBits(String norm) {
        if ("MD5".equals(norm) || "MD4".equals(norm) || "MD2".equals(norm)) return 128;
        if ("SHA-1".equals(norm)) return 160;
        if ("SHA-224".equals(norm) || "SHA3-224".equals(norm)) return 224;
        if ("SHA-256".equals(norm) || "SHA3-256".equals(norm)) return 256;
        if ("SHA-384".equals(norm) || "SHA3-384".equals(norm)) return 384;
        if ("SHA-512".equals(norm) || "SHA3-512".equals(norm)) return 512;
        return null;
    }

    private static Integer extractBits(String text) {
        Matcher m = BITS_RE.matcher(text);
        if (m.find()) {
            try {
                return Integer.parseInt(m.group(1));
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private static String normalizeTlsVersion(String raw) {
        if (raw == null || raw.trim().isEmpty()) return null;
        String low = raw.trim().toLowerCase(Locale.ROOT);
        if (low.contains("1.3")) return "1.3";
        if (low.contains("1.2")) return "1.2";
        if (low.contains("1.1")) return "1.1";
        if (low.contains("1.0") || "tlsv1".equals(low) || "tls1".equals(low)) return "1.0";
        if (low.contains("ssl")) return raw.trim().toUpperCase(Locale.ROOT);
        return raw.trim();
    }

    private static String oidFor(String alg) {
        String up = alg.toUpperCase(Locale.ROOT);
        if (OIDS.containsKey(up)) return OIDS.get(up);
        if (up.startsWith("RSA")) return OIDS.get("RSA");
        if (up.startsWith("ECDSA")) return OIDS.get("ECDSA");
        if (up.startsWith("PBKDF2")) return OIDS.get("PBKDF2");
        return null;
    }

    private static boolean isKnownCdxPrimitive(String p) {
        return "hash".equals(p) || "block-cipher".equals(p) || "stream-cipher".equals(p)
                || "ae".equals(p) || "mac".equals(p) || "kdf".equals(p)
                || "pke".equals(p) || "signature".equals(p) || "key-agree".equals(p) || "other".equals(p);
    }

    private static List<String> cryptoFunctions(String prim) {
        switch (prim) {
            case "hash": return Collections.singletonList("digest");
            case "mac": return List.of("tag", "verify");
            case "kdf":
            case "key-agree": return Collections.singletonList("keyderive");
            case "ae": return List.of("encrypt", "decrypt", "tag");
            case "block-cipher":
            case "stream-cipher": return List.of("encrypt", "decrypt");
            case "signature": return List.of("sign", "verify");
            case "pke": return List.of("encrypt", "decrypt", "keygen");
            default: return Collections.singletonList("other");
        }
    }

    private static String fnv1aHex64(String input) {
        long h = 0xcbf29ce484222325L;
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            h ^= (b & 0xffL);
            h *= 0x100000001b3L;
        }
        return String.format(Locale.ROOT, "%016x", h);
    }

    private static Map<String, Object> prop(String name, String value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("value", value);
        return m;
    }

    private static String strOrEmpty(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    private static String strOrNull(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static String strOrDefault(Object o, String def) {
        String s = strOrNull(o);
        return s == null ? def : s;
    }

    private static int intOrZero(Object o) {
        return (o instanceof Number) ? ((Number) o).intValue() : 0;
    }
}

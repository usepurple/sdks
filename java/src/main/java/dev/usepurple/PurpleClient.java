package dev.usepurple;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URI;
import java.net.URL;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

public final class PurpleClient implements AutoCloseable {
    public static final String VERSION = "1.3.1";
    static final String UNREACHABLE = "Couldn't reach the license server. Check your internet connection and try again.";
    private static final List<String> KEPT_REFUSALS = Arrays.asList("disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit");
    private static final DateTimeFormatter MILLIS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter SECONDS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private final PurpleOptions o;
    private final Store store;
    private final Supplier<Instant> now;
    private final Object gate = new Object();
    private final ScheduledExecutorService scheduler;
    private String device;
    private ScheduledFuture<?> timer;
    private Boolean lastValid;
    private volatile Consumer<LicenseState> stateListener;

    public PurpleClient(PurpleOptions options) {
        if (options == null) throw new IllegalArgumentException("purple: options are required.");
        o = options;
        if (o.productId == null || o.productId.trim().isEmpty()) throw new IllegalArgumentException("purple: productId is required.");
        if (o.publicKeys == null || o.publicKeys.isEmpty()) throw new IllegalArgumentException("purple: add your public signing key (Settings, Developers) to publicKeys.");
        if (o.appVersion == null || o.appVersion.trim().isEmpty()) throw new IllegalArgumentException("purple: appVersion is required.");
        for (String k : o.publicKeys) {
            byte[] b = k == null ? null : fromBase64(k);
            if (b == null || b.length != 32) throw new IllegalArgumentException("purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys.");
        }
        o.apiBase = normalizeApiBase(o.apiBase);
        store = o.store != null ? o.store : new FileStore(defaultPath(o.productId));
        now = o.now != null ? o.now : Instant::now;
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "purple-heartbeat");
            t.setDaemon(true);
            return t;
        });
    }

    public void setStateListener(Consumer<LicenseState> listener) { stateListener = listener; }

    @Override
    public void close() {
        stop();
        scheduler.shutdownNow();
    }

    static String normalizeApiBase(String base) {
        String b = base == null || base.isEmpty() ? Table.API : base;
        while (b.endsWith("/")) b = b.substring(0, b.length() - 1);
        if (b.endsWith("/v1")) {
            b = b.substring(0, b.length() - 3);
            while (b.endsWith("/")) b = b.substring(0, b.length() - 1);
        }
        return b;
    }

    public String getApiBase() { return o.apiBase; }

    static boolean isAndroid() {
        String vm = System.getProperty("java.vm.name", "");
        return vm.toLowerCase(Locale.ROOT).contains("dalvik") || System.getProperty("java.vendor", "").toLowerCase(Locale.ROOT).contains("android");
    }

    static String osName() {
        if (isAndroid()) return "android";
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) return "windows";
        if (os.contains("mac") || os.contains("darwin")) return "mac";
        return "linux";
    }

    static String safeName(String productId) {
        StringBuilder safe = new StringBuilder();
        for (char c : productId.toCharArray()) safe.append(Character.isLetterOrDigit(c) || c == '.' || c == '-' || c == '_' ? c : '_');
        return safe.toString();
    }

    static String defaultPath(String productId) {
        String home = System.getProperty("user.home", ".");
        String base;
        String os = osName();
        if (os.equals("windows")) {
            String appData = System.getenv("APPDATA");
            base = appData != null && !appData.isEmpty() ? appData : home + File.separator + "AppData" + File.separator + "Roaming";
        } else if (os.equals("mac")) {
            base = home + "/Library/Application Support";
        } else {
            String x = System.getenv("XDG_CONFIG_HOME");
            base = x != null && !x.isEmpty() ? x : home + "/.config";
        }
        return base + File.separator + "purple" + File.separator + safeName(productId) + ".json";
    }

    static String hostName() {
        String n = System.getenv("COMPUTERNAME");
        if (n == null || n.isEmpty()) n = System.getenv("HOSTNAME");
        if (n == null || n.isEmpty()) {
            try { n = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { n = "unknown"; }
        }
        return n;
    }

    private String deviceName() { return o.deviceName != null ? o.deviceName : hostName(); }

    static byte[] fromBase64(String s) {
        try {
            String t = s.trim().replace('-', '+').replace('_', '/');
            while (t.length() % 4 != 0) t += "=";
            return Base64.getDecoder().decode(t);
        } catch (Exception e) {
            return null;
        }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    static byte[] sha256(byte[] b) {
        try { return MessageDigest.getInstance("SHA-256").digest(b); } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static String run(String... cmd) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String out = new String(readAll(p.getInputStream()), StandardCharsets.UTF_8);
            p.waitFor(30, TimeUnit.SECONDS);
            return p.exitValue() + "\n" + out;
        } catch (Exception e) {
            return "";
        }
    }

    static String output(String... cmd) {
        String r = run(cmd);
        int i = r.indexOf('\n');
        return i < 0 ? "" : r.substring(i + 1);
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        return out.toByteArray();
    }

    private static volatile String integrityMemo;
    private static volatile boolean integrityDone;
    private static final Map<String, String> codeMemo = new java.util.concurrent.ConcurrentHashMap<>();

    public static String defaultCodeFile() {
        String cp = System.getProperty("java.class.path");
        if (cp == null || cp.isEmpty() || cp.contains(File.pathSeparator)) return null;
        File f = new File(cp);
        return f.isFile() && cp.toLowerCase(Locale.ROOT).endsWith(".jar") ? f.getAbsolutePath() : null;
    }

    public static String integrityReport() { return integrityReport(defaultCodeFile()); }

    public static String integrityReport(String codeFile) {
        String base = baseIntegrityReport();
        if (base == null || codeFile == null || codeFile.isEmpty()) return base;
        String code = codeMemo.computeIfAbsent(codeFile, f -> {
            try { return hex(sha256(Files.readAllBytes(new File(f).toPath()))); } catch (Throwable e) { return ""; }
        });
        if (code.isEmpty()) return base;
        return base.substring(0, base.length() - 1) + ",\"code\":" + Json.quote(code) + "}";
    }

    private static String baseIntegrityReport() {
        if (integrityDone) return integrityMemo;
        String os = osName();
        String path = null;
        try {
            Class<?> ph = Class.forName("java.lang.ProcessHandle");
            Object handle = ph.getMethod("current").invoke(null);
            Object info = ph.getMethod("info").invoke(handle);
            Object cmd = Class.forName("java.lang.ProcessHandle$Info").getMethod("command").invoke(info);
            if (cmd instanceof java.util.Optional && ((java.util.Optional<?>) cmd).isPresent()) path = String.valueOf(((java.util.Optional<?>) cmd).get());
        } catch (Throwable e) {
            path = null;
        }
        Boolean signed = null;
        String signer = null;
        String sha = null;
        if (path != null && !os.equals("android")) {
            if (os.equals("mac")) {
                int i = path.indexOf(".app/");
                String target = i >= 0 ? path.substring(0, i + 4) : path;
                String v = run("/usr/bin/codesign", "--verify", "--strict", target);
                signed = v.startsWith("0\n") ? Boolean.TRUE : v.startsWith("1\n") || v.startsWith("3\n") ? Boolean.FALSE : null;
                if (Boolean.TRUE.equals(signed)) {
                    for (String line : run("/usr/bin/codesign", "-dv", "--verbose=2", target).split("\n")) {
                        if (line.startsWith("TeamIdentifier=")) {
                            String t = line.substring(15).trim();
                            signer = t.equals("not set") || t.isEmpty() ? null : t;
                        }
                    }
                }
            } else if (os.equals("windows")) {
                String q = path.replace("'", "''");
                String[] r = run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$s = Get-AuthenticodeSignature -LiteralPath '" + q + "'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject").split("\n");
                String status = r.length > 1 ? r[1].trim() : "";
                signed = status.equals("Valid") || status.equals("NotTrusted") ? Boolean.TRUE : status.equals("NotSigned") || status.equals("HashMismatch") ? Boolean.FALSE : null;
                if (Boolean.TRUE.equals(signed) && r.length > 2) {
                    for (String part : r[2].split(",")) {
                        String p = part.trim();
                        if (p.startsWith("CN=")) { signer = p.substring(3).replace("\"", "").trim(); break; }
                    }
                }
            }
            try { sha = hex(sha256(Files.readAllBytes(new File(path).toPath()))); } catch (Throwable e) { sha = null; }
        }
        String wire = os.equals("mac") ? "darwin" : os.equals("windows") ? "win32" : os;
        integrityMemo = "{\"v\":1,\"os\":" + Json.quote(wire) + ",\"signed\":" + (signed == null ? "null" : signed ? "true" : "false") + ",\"signer\":" + Json.quote(signer) + ",\"sha256\":" + Json.quote(sha) + "}";
        integrityDone = true;
        return integrityMemo;
    }

    private static final String[][] VM_PATTERNS = {
        {"vmware", " vmware"},
        {"virtualbox", " virtualbox", " innotek"},
        {"parallels", " parallels"},
        {"qemu", " qemu"},
        {"kvm", " kvm "},
        {"xen", " xen ", " hvm domu "},
        {"bochs", " bochs"},
        {"bhyve", " bhyve"},
        {"apple", " virtualmac"},
        {"hyperv", " microsoft corporation virtual machine "},
        {"amazon", " amazon ec2 "},
        {"google", " google compute engine "},
        {"digitalocean", " digitalocean"},
        {"openstack", " openstack"},
        {"android_emulator", " goldfish ", " ranchu ", " sdk gphone"},
    };

    public static String vmClassify(String vendor, String product, boolean hypervisor) {
        String lower = ((vendor == null ? "" : vendor) + " " + (product == null ? "" : product)).toLowerCase(Locale.ROOT);
        String text = " " + lower.replaceAll("[^a-z0-9]+", " ").trim() + " ";
        for (String[] p : VM_PATTERNS) {
            for (int i = 1; i < p.length; i++) if (text.contains(p[i])) return p[0];
        }
        return hypervisor ? "other" : "";
    }

    private static String readTrimmed(String path) {
        try { return new String(Files.readAllBytes(new File(path).toPath()), StandardCharsets.UTF_8).trim(); } catch (Throwable e) { return ""; }
    }

    private static String buildField(String name) {
        try {
            Object v = Class.forName("android.os.Build").getField(name).get(null);
            return v == null ? "" : String.valueOf(v);
        } catch (Throwable e) {
            return "";
        }
    }

    private static volatile String vmMemo;
    private static volatile boolean vmDone;

    public static String vmReport() {
        if (vmDone) return vmMemo;
        String vendor = "", product = "";
        boolean hypervisor = false;
        try {
            String os = osName();
            if (os.equals("android")) {
                vendor = buildField("HARDWARE");
                product = buildField("PRODUCT") + " " + buildField("FINGERPRINT");
            } else if (os.equals("mac")) {
                product = output("/usr/sbin/sysctl", "-n", "hw.model").trim();
                hypervisor = output("/usr/sbin/sysctl", "-n", "kern.hv_vmm_present").trim().equals("1");
            } else if (os.equals("windows")) {
                String key = "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS";
                String m = regValue(key, "SystemManufacturer"), n = regValue(key, "SystemProductName");
                vendor = m == null ? "" : m.trim();
                product = n == null ? "" : n.trim();
            } else {
                String dmi = "/sys/class/dmi/id/";
                StringBuilder v = new StringBuilder();
                for (String p : new String[] {dmi + "sys_vendor", dmi + "board_vendor", "/sys/hypervisor/type"}) {
                    String t = readTrimmed(p);
                    if (!t.isEmpty()) v.append(v.length() > 0 ? " " : "").append(t);
                }
                vendor = v.toString();
                product = readTrimmed(dmi + "product_name");
                for (String line : readTrimmed("/proc/cpuinfo").split("\n")) {
                    if (line.startsWith("flags")) { hypervisor = (" " + line + " ").contains(" hypervisor "); break; }
                }
            }
        } catch (Throwable e) {
            vendor = "";
            product = "";
            hypervisor = false;
        }
        String name = vmClassify(vendor, product, hypervisor);
        vmMemo = name.isEmpty() ? null : name;
        vmDone = true;
        return vmMemo;
    }

    private String deviceSecret() {
        synchronized (gate) {
            Saved s = load();
            if (s.deviceSecret != null) return s.deviceSecret;
            byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            s.deviceSecret = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
            save(s);
            return s.deviceSecret;
        }
    }

    public static String openSealed(String deviceSecret, String instanceId, Map<String, Object> sealedValues) {
        if (sealedValues == null || !"chacha20-poly1305".equals(sealedValues.get("alg"))) return null;
        Object n = sealedValues.get("nonce");
        Object d = sealedValues.get("data");
        return n instanceof String && d instanceof String ? openSealed(deviceSecret, instanceId, (String) n, (String) d) : null;
    }

    public static String openSealed(String deviceSecret, String instanceId, String nonceB64Url, String dataB64Url) {
        byte[] key = fromBase64(deviceSecret);
        byte[] nonce = fromBase64(nonceB64Url);
        byte[] data = fromBase64(dataB64Url);
        if (key == null || nonce == null || data == null || key.length != 32 || nonce.length != 12) return null;
        byte[] plain = ChaChaPoly.open(key, nonce, data, instanceId.getBytes(StandardCharsets.UTF_8));
        return plain == null ? null : new String(plain, StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    public Map<String, String> protectedValues() {
        Map<String, String> result = new LinkedHashMap<>();
        LicenseState st = status();
        if (!st.valid || st.license == null) return result;
        Object p = st.license.getRaw().get("protected");
        if (!(p instanceof Map)) return result;
        Saved s = load();
        if (s.deviceSecret == null || s.instanceId == null) return result;
        String text = openSealed(s.deviceSecret, s.instanceId, (Map<String, Object>) p);
        if (text == null) return result;
        try {
            Object j = Json.parse(text);
            if (j instanceof Map) for (Map.Entry<String, Object> e : ((Map<String, Object>) j).entrySet()) if (e.getValue() instanceof String) result.put(e.getKey(), (String) e.getValue());
        } catch (Exception e) {
            return result;
        }
        return result;
    }

    public String protectedValue(String name) { return protectedValues().get(name); }

    public List<String> features() {
        LicenseState st = status();
        return st.valid && st.license != null ? st.license.getFeatures() : Collections.<String>emptyList();
    }

    public boolean hasFeature(String code) { return features().contains(code); }

    private static boolean hasCode(LicenseState st, String code) {
        return st.valid && st.license != null && st.license.getFeatures().contains(code);
    }

    public boolean checkFeature(String code) {
        if (code == null || code.isEmpty()) return false;
        byte[] b = new byte[18];
        new SecureRandom().nextBytes(b);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("feature", code);
        extra.put("nonce", nonce);
        extra.put("count_launch", "false");
        LicenseState st = checkOnce(extra);
        if (!hasCode(st, code)) return false;
        return st.offline || nonce.equals(Json.str(st.license.getRaw(), "nonce"));
    }

    public boolean verify() { return verify(null); }

    public boolean verify(String feature) {
        LicenseState st = status();
        refreshIfStale(st);
        if (!st.valid) return false;
        return feature == null || hasCode(st, feature);
    }

    public static boolean isStrictCheckpoint(String productId, String appVersion, String seed, String name) {
        return (sha256((Table.CHECKPOINT + productId + ":" + appVersion + ":" + seed + ":" + name).getBytes(StandardCharsets.UTF_8))[0] & 0xff) < 128;
    }

    public boolean checkpoint(String name) { return checkpoint(name, null); }

    public boolean checkpoint(String name, String feature) {
        if (name == null || name.isEmpty() || !verify(feature)) return false;
        LicenseState st = status();
        String seed = st.license != null ? Json.str(st.license.getRaw(), "check_seed") : null;
        if (!isStrictCheckpoint(o.productId, o.appVersion, seed != null ? seed : "", name)) return true;
        if (o.integrityCheck) {
            String rep = o.integrityReport != null ? o.integrityReport.get() : integrityReport(o.codeFile != null ? o.codeFile : defaultCodeFile());
            if (rep != null && rep.contains("\"signed\":false")) return false;
        }
        return !(o.antiDebug && debuggerAttached());
    }

    public static boolean debuggerAttached() {
        try {
            Class<?> debug = Class.forName("android.os.Debug");
            if (Boolean.TRUE.equals(debug.getMethod("isDebuggerConnected").invoke(null))) return true;
        } catch (Throwable ignored) { }
        try {
            Class<?> mf = Class.forName("java.lang.management.ManagementFactory");
            Object bean = mf.getMethod("getRuntimeMXBean").invoke(null);
            Object args = bean.getClass().getMethod("getInputArguments").invoke(bean);
            if (args instanceof List) for (Object a : (List<?>) args) {
                String s = String.valueOf(a);
                if (s.startsWith("-agentlib:jdwp") || s.startsWith("-Xrunjdwp") || s.startsWith("-agentpath:") && s.contains("jdwp")) return true;
            }
        } catch (Throwable ignored) { }
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.contains("win")) return windowsDebugger();
            if (os.contains("mac")) return output("/bin/ps", "-o", "stat=", "-p", String.valueOf(ownPid())).contains("X");
        } catch (Throwable ignored) { }
        try {
            for (String line : Files.readAllLines(new File("/proc/self/status").toPath(), StandardCharsets.UTF_8))
                if (line.startsWith("TracerPid:")) return !line.substring(10).trim().equals("0");
        } catch (Throwable ignored) { }
        return false;
    }

    private static long windowsDebuggerAt;
    private static boolean windowsDebuggerOn;

    static String windowsDebuggerScript(long pid) {
        return "$t = Add-Type -PassThru -Name PurpleDbg -Namespace PurpleDbg -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern bool CheckRemoteDebuggerPresent(IntPtr h, ref bool p);'; "
            + "$on = $false; [void]$t::CheckRemoteDebuggerPresent([System.Diagnostics.Process]::GetProcessById(" + pid + ").Handle, [ref]$on); Write-Output $on";
    }

    private static synchronized boolean windowsDebugger() throws Exception {
        long now = System.currentTimeMillis();
        if (windowsDebuggerAt != 0 && now - windowsDebuggerAt < 60_000) return windowsDebuggerOn;
        windowsDebuggerOn = output("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", Base64.getEncoder().encodeToString(windowsDebuggerScript(ownPid()).getBytes(StandardCharsets.UTF_16LE))).toLowerCase(Locale.ROOT).contains("true");
        windowsDebuggerAt = now;
        return windowsDebuggerOn;
    }

    private static long ownPid() throws Exception {
        Class<?> ph = Class.forName("java.lang.ProcessHandle");
        Object me = ph.getMethod("current").invoke(null);
        return (Long) ph.getMethod("pid").invoke(me);
    }

    private final Object refreshGate = new Object();
    private boolean refreshing;
    private Instant lastRefresh;

    private void refreshIfStale(LicenseState st) {
        if (st.licenseKey == null && !(st.license != null && st.license.isTrial())) return;
        Instant t = now.get();
        Instant c = st.license == null ? null : st.license.getCheckedAt();
        if (c != null && t.isBefore(c.plus(Duration.ofHours(24)))) return;
        synchronized (refreshGate) {
            if (refreshing || (lastRefresh != null && t.isBefore(lastRefresh.plus(Duration.ofHours(1))))) return;
            refreshing = true;
            lastRefresh = t;
        }
        Thread th = new Thread(() -> {
            try {
                Map<String, String> extra = new LinkedHashMap<>();
                extra.put("count_launch", "false");
                checkOnce(extra);
            } catch (RuntimeException e) {
            } finally {
                synchronized (refreshGate) { refreshing = false; }
            }
        }, "purple-refresh");
        th.setDaemon(true);
        th.start();
    }

    public Usage usage() {
        SignedLicense lic = status().license;
        return lic == null ? new Usage(null, 0, null, null) : new Usage(lic.getUsageLimit(), lic.getUsageUsed(), lic.getUsageLeft(), lic.getUsageResetsAt());
    }

    @SuppressWarnings("unchecked")
    public Bundle bundle() {
        SignedLicense lic = status().license;
        Object b = lic == null ? null : lic.getRaw().get("bundle");
        if (!(b instanceof Map)) return null;
        Map<String, Object> m = (Map<String, Object>) b;
        if (!(m.get("id") instanceof String)) return null;
        java.util.function.Function<String, String> str = k -> m.get(k) instanceof String ? (String) m.get(k) : "";
        return new Bundle((String) m.get("id"), str.apply("name"), str.apply("tier_id"), str.apply("tier"));
    }

    public UsageResult recordUsage() { return recordUsage(1); }

    public UsageResult recordUsage(long amount) {
        if (amount == 0 || Math.abs(amount) > 1000000) throw new IllegalArgumentException("amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000");
        Saved s = load();
        if (s.licenseKey == null || s.instanceId == null) return new UsageResult(false, "not_activated", null, usage());
        Reply r = call("use", s, amount);
        if (r.status == 0 || r.status >= 500) return new UsageResult(false, "unreachable", null, usage());
        Map<String, Object> block = Json.obj(r.json, "purple");
        String payload = Json.str(block, "payload");
        String sig = Json.str(block, "signature");
        if (payload != null && sig != null && verifySignature(payload, sig, o.publicKeys)) {
            SignedLicense lic = decode(payload);
            if (lic != null && lic.isValid() && s.instanceId.equals(lic.getInstanceId())) {
                synchronized (gate) {
                    Saved t = load();
                    t.payload = payload;
                    t.signature = sig;
                    save(t);
                }
            }
        }
        boolean ok = Json.isTrue(r.json, "used");
        String code = Json.str(r.json, "error_code");
        return new UsageResult(ok, ok ? null : code != null ? code : "server", ok ? null : Json.str(r.json, "error"), usage());
    }

    public static boolean verifySignature(String payload, String signature, List<String> publicKeys) {
        byte[] sig = signature == null ? null : fromBase64(signature);
        if (sig == null || sig.length != 64 || payload == null) return false;
        byte[] msg = payload.getBytes(StandardCharsets.UTF_8);
        for (String k : publicKeys) {
            byte[] pk = k == null ? null : fromBase64(k);
            if (pk != null && pk.length == 32 && Ed25519.verify(pk, msg, sig)) return true;
        }
        return false;
    }

    public static String deviceIdFor(String productId, String machineId) {
        return hex(sha256((Table.DEVICE + productId + ":" + machineId.trim().toLowerCase(Locale.ROOT)).getBytes(StandardCharsets.UTF_8)));
    }

    public static String rawMachineId() {
        try {
            String os = osName();
            if (os.equals("windows")) {
                for (String line : output("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64").split("\n")) {
                    int i = line.toUpperCase(Locale.ROOT).indexOf("REG_SZ");
                    if (line.toLowerCase(Locale.ROOT).contains("machineguid") && i >= 0) return line.substring(i + 6).trim();
                }
            } else if (os.equals("mac")) {
                String out = output("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice");
                int at = out.indexOf("\"IOPlatformUUID\"");
                if (at >= 0) {
                    int q1 = out.indexOf('"', out.indexOf('=', at) + 1);
                    int q2 = out.indexOf('"', q1 + 1);
                    if (q1 > 0 && q2 > q1) return out.substring(q1 + 1, q2);
                }
            } else if (os.equals("linux")) {
                for (String p : new String[] {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
                    File f = new File(p);
                    if (f.isFile()) {
                        String v = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).trim();
                        if (!v.isEmpty()) return v;
                    }
                }
            }
        } catch (Exception e) {
            return "host:" + hostName();
        }
        return "host:" + hostName();
    }

    public String getDeviceId() {
        if (device == null) device = deviceIdFor(o.productId, o.machineId != null ? o.machineId : rawMachineId());
        return device;
    }

    static final class Saved {
        String licenseKey;
        String instanceId;
        String payload;
        String signature;
        Instant latestSeen;
        boolean beta;
        Boolean betaAllowed;
        boolean trial;
        boolean floating;
        String deviceSecret;
    }

    private Saved load() {
        Saved s = new Saved();
        String t = store.read();
        if (t == null || t.isEmpty()) return s;
        try {
            Object j = Json.parse(t);
            Double v = Json.num(j, "v");
            if (v == null || v != 1) return s;
            s.licenseKey = Json.str(j, "license_key");
            s.instanceId = Json.str(j, "instance_id");
            s.payload = Json.str(j, "payload");
            s.signature = Json.str(j, "signature");
            s.latestSeen = SignedLicense.date(Json.str(j, "latest_seen"));
            s.beta = Json.isTrue(j, "beta");
            s.betaAllowed = Json.bool(j, "beta_allowed");
            s.trial = Json.isTrue(j, "trial");
            s.floating = Json.isTrue(j, "floating");
            s.deviceSecret = Json.str(j, "device_secret");
        } catch (Exception e) {
            return s;
        }
        return s;
    }

    private void save(Saved s) {
        StringBuilder sb = new StringBuilder("{\"v\":1");
        sb.append(",\"license_key\":").append(Json.quote(s.licenseKey));
        sb.append(",\"instance_id\":").append(Json.quote(s.instanceId));
        sb.append(",\"payload\":").append(Json.quote(s.payload));
        sb.append(",\"signature\":").append(Json.quote(s.signature));
        sb.append(",\"latest_seen\":").append(Json.quote(s.latestSeen == null ? null : MILLIS.format(s.latestSeen)));
        sb.append(",\"beta\":").append(s.beta ? "true" : "false");
        sb.append(",\"beta_allowed\":").append(s.betaAllowed == null ? "null" : s.betaAllowed ? "true" : "false");
        if (s.trial) sb.append(",\"trial\":true");
        if (s.floating) sb.append(",\"floating\":true");
        String secret = s.deviceSecret != null ? s.deviceSecret : load().deviceSecret;
        if (secret != null) sb.append(",\"device_secret\":").append(Json.quote(secret));
        store.write(sb.append('}').toString());
    }

    private static LicenseState no(Saved s, LicenseReason why, boolean offline, String msg, SignedLicense lic) {
        LicenseState r = new LicenseState();
        r.valid = false;
        r.reason = why;
        r.offline = offline;
        r.message = msg;
        r.licenseKey = s.licenseKey;
        r.license = lic;
        return r;
    }

    @SuppressWarnings("unchecked")
    static SignedLicense decode(String payload) {
        byte[] raw = fromBase64(payload);
        if (raw == null) return null;
        try {
            Object j = Json.parse(new String(raw, StandardCharsets.UTF_8));
            return j instanceof Map ? new SignedLicense((Map<String, Object>) j) : null;
        } catch (Exception e) {
            return null;
        }
    }

    static LicenseReason reasonFor(String code, LicenseReason fallback) {
        if (code == null) return fallback;
        switch (code) {
            case "key_not_found": return LicenseReason.NO_LICENSE;
            case "instance_not_found": return LicenseReason.NOT_ACTIVATED;
            case "disabled": return LicenseReason.DISABLED;
            case "expired": return LicenseReason.EXPIRED;
            case "wrong_version": return LicenseReason.WRONG_VERSION;
            case "no_launches": return LicenseReason.NO_LAUNCHES;
            case "activation_limit": return LicenseReason.ACTIVATION_LIMIT;
            case "no_seats": return LicenseReason.NO_SEATS;
            case "tampered": return LicenseReason.TAMPERED;
            case "vm_limit": return LicenseReason.VM_LIMIT;
            default: return fallback;
        }
    }

    private LicenseState judge(Saved s, String payload, String signature, boolean offline, String serverMessage) {
        if (!verifySignature(payload, signature, o.publicKeys)) return no(s, LicenseReason.BAD_SIGNATURE, offline, serverMessage, null);
        SignedLicense lic = decode(payload);
        if (lic == null) return no(s, LicenseReason.BAD_SIGNATURE, offline, serverMessage, null);
        if (!o.productId.equals(lic.getProductId())) return out(s, lic, LicenseReason.WRONG_PRODUCT, offline, serverMessage);
        if ("disabled".equals(lic.getStatus())) return out(s, lic, LicenseReason.DISABLED, offline, serverMessage);
        if (!lic.isValid()) return out(s, lic, reasonFor(lic.getErrorCode(), "expired".equals(lic.getStatus()) ? LicenseReason.EXPIRED : LicenseReason.SERVER), offline, serverMessage);
        if (lic.getInstanceId() == null || !lic.getInstanceId().equals(s.instanceId)) return out(s, lic, LicenseReason.NOT_ACTIVATED, offline, serverMessage);
        if (lic.getDevice() != null && !lic.getDevice().equals(getDeviceId())) return out(s, lic, LicenseReason.WRONG_DEVICE, offline, serverMessage);
        Instant t = now.get();
        Instant latest = s.latestSeen != null ? s.latestSeen : Instant.MIN;
        Instant c = lic.getCheckedAt();
        if (c != null && c.isAfter(latest)) latest = c;
        if (offline && latest != Instant.MIN && t.isBefore(latest.minus(Duration.ofDays(1)))) return out(s, lic, LicenseReason.CLOCK_CHANGED, offline, serverMessage);
        if (t.isAfter(latest)) {
            s.latestSeen = t;
            save(s);
        }
        Instant until = lic.getValidUntil();
        if (offline && (until == null || t.isAfter(until))) return out(s, lic, lic.getLaunchLimit() != null ? LicenseReason.NOT_ACTIVATED : LicenseReason.OFFLINE_TOO_LONG, offline, serverMessage);
        return out(s, lic, LicenseReason.NONE, offline, serverMessage);
    }

    private static LicenseState out(Saved s, SignedLicense lic, LicenseReason why, boolean offline, String msg) {
        LicenseState r = no(s, why, offline, msg, lic);
        r.valid = why == LicenseReason.NONE;
        return r;
    }

    public LicenseState status() {
        synchronized (gate) {
            Saved s = load();
            if (s.licenseKey == null && !(s.trial && s.payload != null)) return no(s, LicenseReason.NO_LICENSE, true, null, null);
            if (s.payload == null || s.signature == null || s.instanceId == null) return no(s, LicenseReason.NOT_ACTIVATED, true, null, null);
            return judge(s, s.payload, s.signature, true, null);
        }
    }

    public String offlineRequest() {
        StringBuilder sb = new StringBuilder("{\n  \"format\": \"purple-activation-request\",\n  \"v\": 1");
        sb.append(",\n  \"product_id\": ").append(Json.quote(o.productId));
        sb.append(",\n  \"fingerprint\": ").append(Json.quote(getDeviceId()));
        sb.append(",\n  \"instance_name\": ").append(Json.quote(deviceName()));
        sb.append(",\n  \"app_version\": ").append(Json.quote(o.appVersion));
        sb.append(",\n  \"created_at\": ").append(Json.quote(SECONDS.format(now.get())));
        return sb.append("\n}\n").toString();
    }

    public LicenseState importLicenseFile(String text) {
        synchronized (gate) {
            Object f = null;
            try { f = Json.parse(text == null ? "" : text); } catch (Exception e) { f = null; }
            String key = Json.str(f, "license_key");
            String inst = Json.str(f, "instance_id");
            String payload = Json.str(f, "payload");
            String sig = Json.str(f, "signature");
            Double v = Json.num(f, "v");
            if (!"purple-license".equals(Json.str(f, "format")) || v == null || v != 1 || key == null || inst == null || payload == null || sig == null) {
                LicenseState r = new LicenseState();
                r.reason = LicenseReason.BAD_SIGNATURE;
                r.offline = true;
                r.message = "That isn't a purple license file.";
                return r;
            }
            Saved prev = load();
            Saved s = new Saved();
            s.licenseKey = key;
            s.instanceId = inst;
            s.payload = payload;
            s.signature = sig;
            s.latestSeen = prev.latestSeen;
            s.beta = prev.beta;
            s.betaAllowed = prev.betaAllowed;
            LicenseState r = judge(s, payload, sig, true, null);
            save(r.valid ? s : prev);
            return r;
        }
    }

    public LicenseState startTrial() { return startTrial(null); }

    private LicenseState startTrial(Map<String, String> extra) {
        Saved s = load();
        if (s.licenseKey != null) return extra != null ? checkOnce(extra) : check();
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"product_id\":").append(Json.quote(o.productId));
        sb.append(",\"fingerprint\":").append(Json.quote(getDeviceId()));
        sb.append(",\"instance_name\":").append(Json.quote(deviceName()));
        sb.append(",\"app_version\":").append(Json.quote(o.appVersion));
        String vm = o.vmCheck ? vmReport() : null;
        if (vm != null) sb.append(",\"vm\":").append(Json.quote(vm));
        if (extra != null) for (String k : new String[] { "nonce", "feature" }) if (extra.get(k) != null) sb.append(',').append(Json.quote(k)).append(':').append(Json.quote(extra.get(k)));
        sb.append('}');
        Reply r = post(Table.TRIALS, sb.toString(), "application/json");
        Map<String, Object> block = Json.obj(r.json, "purple");
        String payload = Json.str(block, "payload");
        String sig = Json.str(block, "signature");
        String msg = Json.str(r.json, "error");
        if (payload == null || sig == null) {
            if (s.trial && s.payload != null && (r.status == 0 || r.status >= 500)) return status();
            LicenseState n = new LicenseState();
            n.reason = reasonFor(Json.str(r.json, "error_code"), LicenseReason.SERVER);
            n.offline = r.status == 0;
            n.message = r.status == 0 ? UNREACHABLE : msg;
            return n;
        }
        synchronized (gate) {
            Saved t = new Saved();
            t.trial = true;
            SignedLicense lic = decode(payload);
            t.instanceId = lic == null ? null : lic.getInstanceId();
            t.payload = payload;
            t.signature = sig;
            t.latestSeen = s.latestSeen;
            t.beta = s.beta;
            t.betaAllowed = s.betaAllowed;
            LicenseState res = judge(t, payload, sig, false, msg);
            if (res.license != null && res.license.isTrial()) save(t);
            return res;
        }
    }

    static final class Reply {
        final int status;
        final Object json;
        Reply(int status, Object json) { this.status = status; this.json = json; }
    }

    private Proxy proxyFor(URL url) {
        String p = o.proxy;
        if ("none".equals(p)) return Proxy.NO_PROXY;
        if (p == null) {
            if (noProxy(url.getHost())) return Proxy.NO_PROXY;
            p = System.getenv("HTTPS_PROXY");
            if (p == null || p.isEmpty()) p = System.getenv("https_proxy");
            if (p == null || p.isEmpty()) return null;
        }
        try {
            URI u = new URI(p.contains("://") ? p : "http://" + p);
            int port = u.getPort() > 0 ? u.getPort() : 80;
            return new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(u.getHost(), port));
        } catch (Exception e) {
            return null;
        }
    }

    private String proxyAuth() {
        String p = o.proxy;
        if ("none".equals(p)) return null;
        if (p == null) {
            p = System.getenv("HTTPS_PROXY");
            if (p == null || p.isEmpty()) p = System.getenv("https_proxy");
        }
        if (p == null || p.isEmpty()) return null;
        try {
            URI u = new URI(p.contains("://") ? p : "http://" + p);
            String info = u.getRawUserInfo();
            if (info == null || info.isEmpty()) return null;
            String[] parts = info.split(":", 2);
            String user = URLDecoder.decode(parts[0], "UTF-8");
            String pass = parts.length > 1 ? URLDecoder.decode(parts[1], "UTF-8") : "";
            return "Basic " + Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    static boolean noProxy(String host) {
        String list = System.getenv("NO_PROXY");
        if (list == null || list.isEmpty()) list = System.getenv("no_proxy");
        if (list == null || list.isEmpty()) return false;
        String h = host.toLowerCase(Locale.ROOT);
        for (String item : list.split(",")) {
            String e = item.trim().toLowerCase(Locale.ROOT);
            if (e.isEmpty()) continue;
            if (e.equals("*")) return true;
            if (e.startsWith("*")) e = e.substring(1);
            if (e.startsWith(".")) e = e.substring(1);
            if (h.equals(e) || h.endsWith("." + e)) return true;
        }
        return false;
    }

    HttpURLConnection open(String address) throws IOException {
        URL url = new URL(address);
        Proxy proxy = proxyFor(url);
        HttpURLConnection c = (HttpURLConnection) (proxy == null ? url.openConnection() : url.openConnection(proxy));
        int ms = (int) Math.max(1, o.timeout.toMillis());
        c.setConnectTimeout(ms);
        c.setReadTimeout(ms);
        c.setRequestProperty("User-Agent", "purple-java/" + VERSION);
        String auth = proxy != null && proxy != Proxy.NO_PROXY ? proxyAuth() : null;
        if (auth != null) c.setRequestProperty("Proxy-Authorization", auth);
        return c;
    }

    private Reply post(String path, String body, String type) {
        HttpURLConnection c = null;
        try {
            c = open(o.apiBase + path);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", type + "; charset=utf-8");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            c.setFixedLengthStreamingMode(bytes.length);
            try (OutputStream out = c.getOutputStream()) { out.write(bytes); }
            int status = c.getResponseCode();
            InputStream in = status >= 400 ? c.getErrorStream() : c.getInputStream();
            String text = in == null ? "" : new String(readAll(in), StandardCharsets.UTF_8);
            try { return new Reply(status, Json.parse(text)); } catch (Exception e) { return new Reply(0, null); }
        } catch (Exception e) {
            return new Reply(0, null);
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private Reply call(String kind, Saved s, long amount) { return call(kind, s, amount, null); }

    private Reply call(String kind, Saved s, long amount, Map<String, String> extra) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"license_key\":").append(Json.quote(s.licenseKey != null ? s.licenseKey : ""));
        sb.append(",\"product_id\":").append(Json.quote(o.productId));
        sb.append(",\"app_version\":").append(Json.quote(o.appVersion));
        if (o.appReleasedAt != null) sb.append(",\"app_released_at\":").append(Json.quote(o.appReleasedAt));
        if (kind.equals("activate")) {
            sb.append(",\"instance_name\":").append(Json.quote(deviceName()));
            sb.append(",\"fingerprint\":").append(Json.quote(getDeviceId()));
        } else {
            sb.append(",\"instance_id\":").append(Json.quote(s.instanceId != null ? s.instanceId : ""));
        }
        if (!kind.equals("deactivate")) {
            sb.append(",\"device_secret\":").append(Json.quote(deviceSecret()));
            if (o.integrityCheck) {
                String rep = o.integrityReport != null ? o.integrityReport.get() : integrityReport(o.codeFile != null ? o.codeFile : defaultCodeFile());
                if (rep != null) sb.append(",\"integrity\":").append(Json.quote(rep));
            }
            String vm = o.vmCheck ? vmReport() : null;
            if (vm != null) sb.append(",\"vm\":").append(Json.quote(vm));
        }
        if (kind.equals("use")) sb.append(",\"amount\":").append(Json.quote(Long.toString(amount)));
        if (extra != null) for (Map.Entry<String, String> e : extra.entrySet()) sb.append(',').append(Json.quote(e.getKey())).append(':').append(Json.quote(e.getValue()));
        sb.append('}');
        return post(Table.LICENSES + kind, sb.toString(), "application/json");
    }

    public LicenseState activate(String licenseKey) { return afterCheck(activateOnce(licenseKey), false); }

    private LicenseState activateOnce(String licenseKey) { return activateOnce(licenseKey, null); }

    private LicenseState activateOnce(String licenseKey, Map<String, String> extra) {
        Saved prev = load();
        Saved s = new Saved();
        s.licenseKey = licenseKey == null ? "" : licenseKey.trim();
        s.latestSeen = prev.latestSeen;
        s.beta = prev.beta;
        s.betaAllowed = prev.betaAllowed;
        Reply r = call("activate", s, 0, extra);
        if (r.status == 0) return no(s, LicenseReason.SERVER, true, UNREACHABLE, null);
        Map<String, Object> block = Json.obj(r.json, "purple");
        String payload = Json.str(block, "payload");
        String sig = Json.str(block, "signature");
        String msg = Json.str(r.json, "error");
        if (!Json.isTrue(r.json, "activated") || payload == null || sig == null) {
            SignedLicense lic = payload != null ? decode(payload) : null;
            String code = Json.str(r.json, "error_code");
            LicenseReason fallback = r.status == 404 ? LicenseReason.NO_LICENSE
                : lic != null && "expired".equals(lic.getStatus()) ? LicenseReason.EXPIRED
                : lic != null && "disabled".equals(lic.getStatus()) ? LicenseReason.DISABLED
                : LicenseReason.SERVER;
            LicenseReason why = reasonFor(code, fallback);
            if ("no_seats".equals(code)) {
                synchronized (gate) {
                    s.floating = true;
                    save(s);
                }
            }
            LicenseState n = no(s, why, false, msg, lic);
            n.registrationUrl = Json.str(Json.obj(r.json, "registration"), "url");
            n.errorCode = code;
            return n;
        }
        synchronized (gate) {
            SignedLicense lic = decode(payload);
            String inst = Json.str(Json.obj(r.json, "instance"), "id");
            s.instanceId = inst != null ? inst : lic == null ? null : lic.getInstanceId();
            s.payload = payload;
            s.signature = sig;
            s.floating = lic != null && lic.isFloating();
            save(s);
            return judge(s, payload, sig, false, msg);
        }
    }

    public LicenseState check() { return afterCheck(checkOnce(), false); }

    private LicenseState checkOnce() { return checkOnce(null); }

    private LicenseState checkOnce(Map<String, String> extra) {
        Saved s = load();
        String managed = managedKey();
        if (managed != null && !managed.equals(s.licenseKey)) {
            LicenseState r = activateOnce(managed, extra);
            if (r.valid || s.licenseKey == null) return r;
            s = load();
        }
        if (s.licenseKey == null && s.trial) return startTrial(extra);
        if (s.licenseKey != null && s.instanceId == null && s.floating) return activateOnce(s.licenseKey, extra);
        if (s.licenseKey == null || s.instanceId == null) return status();
        Reply r = call("validate", s, 0, extra);
        if (r.status == 0 || r.status >= 500) return status();
        Map<String, Object> block = Json.obj(r.json, "purple");
        String payload = Json.str(block, "payload");
        String sig = Json.str(block, "signature");
        String msg = Json.str(r.json, "error");
        SignedLicense savedLic = s.payload != null ? decode(s.payload) : null;
        boolean wasFloating = s.floating || (savedLic != null && savedLic.isFloating());
        String code = Json.str(r.json, "error_code");
        boolean instanceGone = "instance_not_found".equals(code) || (code == null && msg != null && msg.contains("instance"));
        if (wasFloating && r.status == 404 && instanceGone) return activateOnce(s.licenseKey, extra);
        if ("no_seats".equals(code)) {
            LicenseState n = no(s, LicenseReason.NO_SEATS, false, msg, payload != null ? decode(payload) : null);
            n.errorCode = code;
            return n;
        }
        synchronized (gate) {
            if (r.status == 404) {
                s.payload = null;
                s.signature = null;
                if (instanceGone) s.instanceId = null;
                save(s);
                LicenseState gone = no(s, instanceGone ? LicenseReason.NOT_ACTIVATED : LicenseReason.NO_LICENSE, false, msg, null);
                gone.errorCode = code;
                return gone;
            }
            if (payload == null || sig == null) return status();
            s.payload = payload;
            s.signature = sig;
            SignedLicense signed = verifySignature(payload, sig, o.publicKeys) ? decode(payload) : null;
            String refusal = code != null ? code : signed != null && signed.getErrorCode() != null ? signed.getErrorCode() : "";
            if (signed != null && (signed.isValid() || KEPT_REFUSALS.contains(refusal))) save(s);
            LicenseState state = judge(s, payload, sig, false, msg);
            state.errorCode = code;
            return state;
        }
    }

    private synchronized LicenseState afterCheck(LicenseState state, boolean automatic) {
        stop();
        boolean changed = lastValid != null && lastValid != state.valid;
        lastValid = state.valid;
        Consumer<LicenseState> listener = stateListener;
        if (automatic && changed && listener != null) {
            try { listener.accept(state); } catch (RuntimeException e) { }
        }
        boolean floating = (state.license != null && state.license.isFloating()) || load().floating;
        if (floating && state.licenseKey != null && o.heartbeat && !scheduler.isShutdown() && (state.valid || state.reason == LicenseReason.NO_SEATS || state.offline)) {
            Integer hb = state.license == null ? null : state.license.getHeartbeatSeconds();
            long every = state.valid && !state.offline ? Math.max(60, hb != null ? hb : 600) : 60;
            timer = scheduler.schedule(this::beat, every, TimeUnit.SECONDS);
        }
        return state;
    }

    private void beat() {
        try { afterCheck(checkOnce(), true); } catch (RuntimeException e) { }
    }

    public synchronized void stop() {
        ScheduledFuture<?> t = timer;
        timer = null;
        if (t != null) t.cancel(false);
    }

    public Result release() {
        stop();
        Saved s = load();
        SignedLicense lic = s.payload != null ? decode(s.payload) : null;
        if (lic == null || !lic.isFloating() || s.licenseKey == null || s.instanceId == null) return new Result(true, null);
        Reply r = call("deactivate", s, 0);
        if (r.status == 0) return new Result(false, "Couldn't reach the license server. The seat comes back on its own in a few minutes.");
        boolean ok = Json.isTrue(r.json, "deactivated") || r.status == 404;
        if (ok) {
            synchronized (gate) {
                s.instanceId = null;
                s.payload = null;
                s.signature = null;
                s.floating = true;
                save(s);
            }
        }
        return new Result(ok, ok ? null : Json.str(r.json, "error"));
    }

    public Result deactivate() {
        stop();
        Saved s = load();
        if (s.licenseKey == null || s.instanceId == null) {
            forget();
            return new Result(true, null);
        }
        Reply r = call("deactivate", s, 0);
        if (r.status == 0) return new Result(false, UNREACHABLE);
        boolean ok = Json.isTrue(r.json, "deactivated") || r.status == 404;
        if (ok) forget();
        return new Result(ok, ok ? null : Json.str(r.json, "error"));
    }

    public void forget() {
        synchronized (gate) {
            Saved s = load();
            Saved t = new Saved();
            t.beta = s.beta;
            t.betaAllowed = s.betaAllowed;
            save(t);
        }
    }

    public boolean isBeta() { return load().beta; }

    public void setBeta(boolean value) {
        synchronized (gate) {
            Saved s = load();
            s.beta = value;
            save(s);
        }
    }

    public Boolean getBetaAllowed() { return load().betaAllowed; }

    static String thisPlatform() {
        String os = osName();
        return os.equals("windows") ? "windows" : os.equals("mac") ? "mac" : os.equals("android") ? "android" : "linux";
    }

    static String thisArch() {
        String a = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        if (a.equals("aarch64") || a.equals("arm64")) return "arm64";
        if (a.equals("amd64") || a.equals("x86_64")) return "x64";
        if (a.equals("x86") || a.equals("i386") || a.equals("i686")) return "x86";
        return "";
    }

    private static String enc(String s) {
        try { return URLEncoder.encode(s, "UTF-8").replace("+", "%20"); } catch (Exception e) { return s; }
    }

    public UpdateCheck checkForUpdates() { return checkForUpdates(null, null, null); }

    public UpdateCheck checkForUpdates(Boolean beta, String platform, String arch) {
        Saved s = load();
        List<String> q = new ArrayList<>();
        q.add("product_id=" + enc(o.productId));
        q.add("version=" + enc(o.appVersion));
        q.add("platform=" + enc(platform != null ? platform : o.platform != null ? o.platform : thisPlatform()));
        q.add("arch=" + enc(arch != null ? arch : thisArch()));
        q.add("channel=" + ((beta != null ? beta : s.beta) ? "beta" : "stable"));
        String osv = System.getProperty("os.version", "");
        if (!osv.isEmpty()) q.add("os_version=" + enc(osv));
        if (s.licenseKey != null) q.add("license_key=" + enc(s.licenseKey));
        if (s.instanceId != null) q.add("instance_id=" + enc(s.instanceId));
        UpdateCheck r = new UpdateCheck();
        r.betaAllowed = s.betaAllowed != null && s.betaAllowed;
        Object j;
        int status;
        HttpURLConnection c = null;
        try {
            c = open(o.apiBase + Table.UPDATES);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=utf-8");
            byte[] bytes = String.join("&", q).getBytes(StandardCharsets.UTF_8);
            c.setFixedLengthStreamingMode(bytes.length);
            try (OutputStream out = c.getOutputStream()) { out.write(bytes); }
            status = c.getResponseCode();
            InputStream in = status >= 400 ? c.getErrorStream() : c.getInputStream();
            String text = in == null ? "" : new String(readAll(in), StandardCharsets.UTF_8);
            try {
                j = Json.parse(text);
            } catch (Exception e) {
                r.error = "The update server answered with HTTP " + status + ".";
                return r;
            }
        } catch (Exception e) {
            r.error = "Couldn't reach the update server.";
            return r;
        } finally {
            if (c != null) c.disconnect();
        }
        if (status != 200) {
            String err = Json.str(j, "error");
            r.error = err != null ? err : "HTTP " + status;
            return r;
        }
        r.betaAllowed = Json.isTrue(j, "beta_allowed");
        if (s.betaAllowed == null || s.betaAllowed != r.betaAllowed) {
            synchronized (gate) {
                Saved t = load();
                t.betaAllowed = r.betaAllowed;
                save(t);
            }
        }
        r.available = Json.isTrue(j, "update_available");
        String ch = Json.str(j, "channel");
        r.channel = ch != null ? ch : "stable";
        Map<String, Object> l = Json.obj(j, "latest");
        if (l != null) {
            Update u = new Update();
            u.version = orEmpty(Json.str(l, "version"));
            u.build = Json.str(l, "build");
            String lc = Json.str(l, "channel");
            u.channel = lc != null ? lc : "stable";
            u.releasedAt = Json.str(l, "released_at");
            u.notes = orEmpty(Json.str(l, "notes"));
            u.notesHtml = orEmpty(Json.str(l, "notes_html"));
            String inst = Json.str(l, "install");
            u.install = inst != null ? inst : "in_app";
            u.pageUrl = Json.str(l, "page_url");
            u.critical = Json.isTrue(l, "critical");
            Map<String, Object> f = Json.obj(l, "file");
            if (f != null) {
                UpdateFile uf = new UpdateFile();
                uf.url = orEmpty(Json.str(f, "url"));
                uf.filename = orEmpty(Json.str(f, "filename"));
                Double size = Json.num(f, "size");
                uf.size = size == null ? 0 : size.longValue();
                uf.sha256 = orEmpty(Json.str(f, "sha256"));
                uf.edSignature = Json.str(f, "ed_signature");
                uf.platform = Json.str(f, "platform");
                uf.arch = Json.str(f, "arch");
                uf.minOs = Json.str(f, "min_os");
                u.file = uf;
            }
            r.update = u;
        }
        if (r.update != null && compareVersions(r.update.version, o.appVersion) <= 0) r.update = null;
        r.available = r.available && r.update != null;
        Map<String, Object> b = Json.obj(j, "blocked");
        if (b != null && compareVersions(orEmpty(Json.str(b, "version")), o.appVersion) > 0) {
            r.blockedVersion = Json.str(b, "version");
            r.blockedMessage = Json.str(b, "message");
        }
        return r;
    }

    public static int compareVersions(String a, String b) {
        String[][] pa = splitVersion(a), pb = splitVersion(b);
        for (int i = 0; i < Math.max(pa[0].length, pb[0].length); i++) {
            int d = versionPart(i < pa[0].length ? pa[0][i] : "0", i < pb[0].length ? pb[0][i] : "0");
            if (d != 0) return d;
        }
        if (pa[1] == null && pb[1] == null) return 0;
        if (pa[1] == null) return 1;
        if (pb[1] == null) return -1;
        for (int i = 0; i < Math.max(pa[1].length, pb[1].length); i++) {
            if (i >= pa[1].length) return -1;
            if (i >= pb[1].length) return 1;
            int d = versionPart(pa[1][i], pb[1][i]);
            if (d != 0) return d;
        }
        return 0;
    }

    private static String[][] splitVersion(String v) {
        String t = v == null ? "" : v.trim();
        if (t.startsWith("v") || t.startsWith("V")) t = t.substring(1);
        int at = t.indexOf('-');
        String main = at < 0 ? t : t.substring(0, at);
        String pre = at < 0 ? "" : t.substring(at + 1);
        String[] parts = main.split("[.+_]", -1);
        for (int i = 0; i < parts.length; i++) parts[i] = parts[i].trim();
        return new String[][] {parts, pre.isEmpty() ? null : pre.split("\\.", -1)};
    }

    private static int versionPart(String x, String y) {
        boolean xn = x.matches("\\d+"), yn = y.matches("\\d+");
        if (xn && yn) {
            String xt = x.replaceFirst("^0+", ""), yt = y.replaceFirst("^0+", "");
            if (xt.length() != yt.length()) return xt.length() < yt.length() ? -1 : 1;
            return Integer.signum(xt.compareTo(yt));
        }
        if (xn != yn) return xn ? 1 : -1;
        return Integer.signum(x.compareTo(y));
    }

    private static String orEmpty(String s) { return s == null ? "" : s; }

    public File downloadUpdate(Update update, File path) throws IOException { return downloadUpdate(update, path, null); }

    public File downloadUpdate(Update update, File path, LongConsumer progress) throws IOException {
        if (update.file == null) throw new IllegalStateException("purple: this update has no file to download; open its pageUrl instead.");
        File dir = path.getAbsoluteFile().getParentFile();
        if (dir != null) dir.mkdirs();
        HttpURLConnection c = open(update.file.url);
        try {
            c.setInstanceFollowRedirects(true);
            int status = c.getResponseCode();
            if (status < 200 || status >= 300) throw new IOException("purple: the download failed (HTTP " + status + ").");
            MessageDigest sha;
            try { sha = MessageDigest.getInstance("SHA-256"); } catch (Exception e) { throw new IOException(e); }
            try (InputStream in = c.getInputStream(); OutputStream out = new FileOutputStream(path)) {
                byte[] buf = new byte[81920];
                long got = 0;
                int n;
                while ((n = in.read(buf)) > 0) {
                    sha.update(buf, 0, n);
                    out.write(buf, 0, n);
                    got += n;
                    if (progress != null) progress.accept(got);
                }
            }
            if (!hex(sha.digest()).equalsIgnoreCase(update.file.sha256)) {
                path.delete();
                throw new IOException("purple: the downloaded file doesn't match its checksum, so it was deleted. Try again.");
            }
        } finally {
            c.disconnect();
        }
        return path;
    }

    public static String managedLicenseKey(String productId, String bundleId, String vendor, String appName, String stateDir) {
        String k;
        String os = osName();
        if (os.equals("mac")) {
            String bundle = bundleId != null ? bundleId : ownBundleId();
            if (bundle != null && (k = macManaged(bundle)) != null) return k;
        }
        if (os.equals("windows") && vendor != null && !vendor.isEmpty() && appName != null && !appName.isEmpty()) {
            for (String hive : new String[] {"HKLM", "HKCU"}) {
                if ((k = clean(regValue(hive + "\\SOFTWARE\\Policies\\" + vendor + "\\" + appName, "LicenseKey"))) != null) return k;
            }
        }
        if ((k = clean(System.getenv("PURPLE_LICENSE_KEY"))) != null) return k;
        String name = safeName(productId) + ".license-key";
        String system;
        if (os.equals("windows")) {
            String pd = System.getenv("ProgramData");
            system = (pd != null && !pd.isEmpty() ? pd : "C:\\ProgramData") + File.separator + "purple";
        } else {
            system = "/etc/purple";
        }
        for (String d : new String[] {stateDir, system}) {
            if (d == null || d.isEmpty()) continue;
            try {
                k = clean(new String(Files.readAllBytes(new File(d, name).toPath()), StandardCharsets.UTF_8));
                if (k != null) return k;
            } catch (Exception e) {
                k = null;
            }
        }
        return null;
    }

    public String managedKey() {
        if (!o.managedKey) return null;
        File f = store instanceof FileStore ? ((FileStore) store).getFile() : new File(defaultPath(o.productId));
        File dir = f.getAbsoluteFile().getParentFile();
        return managedLicenseKey(o.productId, o.bundleId, o.vendor, o.appName, dir == null ? null : dir.getPath());
    }

    static String clean(String s) {
        if (s == null) return null;
        String t = s.trim();
        if (t.length() < 4 || t.length() > 200) return null;
        for (char c : t.toCharArray()) if (Character.isWhitespace(c)) return null;
        return t;
    }

    private static String regValue(String key, String value) {
        for (String line : output("reg", "query", key, "/v", value).split("\n")) {
            String[] parts = line.trim().split(" {4}", 3);
            if (parts.length == 3 && parts[0].trim().equals(value) && parts[1].trim().startsWith("REG_")) return parts[2];
        }
        return null;
    }

    private static String ownBundleId() {
        try {
            File dir = new File(System.getProperty("java.home", "")).getAbsoluteFile();
            for (File d = dir; d != null; d = d.getParentFile()) {
                File plist = new File(d, "Info.plist");
                if (d.getName().equals("Contents") && plist.isFile() && new File(d, "MacOS").isDirectory()) return clean(output("/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-", plist.getPath()));
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    private static String macManaged(String bundle) {
        String user = System.getProperty("user.name", "");
        for (String path : new String[] {"/Library/Managed Preferences/" + user + "/" + bundle + ".plist", "/Library/Managed Preferences/" + bundle + ".plist"}) {
            if (!new File(path).isFile()) continue;
            String k = clean(output("/usr/bin/plutil", "-extract", "LicenseKey", "raw", "-o", "-", path));
            if (k != null) return k;
        }
        return null;
    }
}

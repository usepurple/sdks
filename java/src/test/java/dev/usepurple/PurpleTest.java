package dev.usepurple;

import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class PurpleTest {
    private static int checks;
    private static int failures;

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) {
            failures++;
            System.out.println("FAIL " + what);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object o, String key) { return (Map<String, Object>) ((Map<String, Object>) o).get(key); }

    private static String s(Map<String, Object> m, String key) { return (String) m.get(key); }

    private static byte[] hex(String h) {
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        return b;
    }

    @SuppressWarnings("unchecked")
    private static String json(Object o) {
        if (o == null) return "null";
        if (o instanceof String) return Json.quote((String) o);
        if (o instanceof Boolean) return o.toString();
        if (o instanceof Number) {
            double d = ((Number) o).doubleValue();
            return d == Math.rint(d) ? Long.toString((long) d) : Double.toString(d);
        }
        if (o instanceof List) {
            StringBuilder b = new StringBuilder("[");
            for (Object x : (List<Object>) o) { if (b.length() > 1) b.append(','); b.append(json(x)); }
            return b.append(']').toString();
        }
        StringBuilder b = new StringBuilder("{");
        for (Map.Entry<String, Object> e : ((Map<String, Object>) o).entrySet()) {
            if (b.length() > 1) b.append(',');
            b.append(Json.quote(e.getKey())).append(':').append(json(e.getValue()));
        }
        return b.append('}').toString();
    }

    private static String read(File f) throws IOException { return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8); }

    private static String saved(Map<String, Object> m) {
        return "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + s(m, "payload") + "\",\"signature\":\"" + s(m, "signature") + "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}";
    }

    private static PurpleClient make(String product, String key, Store store, String machine, String when) {
        return new PurpleClient(new PurpleOptions().productId(product).publicKeys(key).appVersion("1.0.0").store(store).machineId(machine)
            .now(() -> Instant.parse(when)).apiBase("http://127.0.0.1:9").heartbeat(false));
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        File dir = new File(args.length > 0 ? args[0] : "../testdata");
        Object v = Json.parse(read(new File(dir, "vectors.json")));
        Map<String, Object> dev = obj(v, "device");
        Map<String, Object> sig = obj(v, "signature");
        String pk = s(sig, "public_key");
        String otherPk = s(sig, "other_public_key");

        check(PurpleClient.deviceIdFor(s(dev, "product_id"), s(dev, "machine_id")).equals(s(dev, "expected")), "device id");
        check(PurpleClient.verifySignature(s(sig, "payload"), s(sig, "signature"), Arrays.asList(pk)), "good signature");
        check(PurpleClient.verifySignature(s(sig, "payload"), s(sig, "signature"), Arrays.asList(otherPk, pk)), "any key");
        check(!PurpleClient.verifySignature(s(sig, "tampered_payload"), s(sig, "signature"), Arrays.asList(pk)), "tampered refused");
        check(!PurpleClient.verifySignature(s(sig, "payload"), s(sig, "signature"), Arrays.asList(otherPk)), "wrong key refused");
        check(Ed25519.verify(hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), new byte[0],
            hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")), "RFC 8032 test 1");
        check(Ed25519.verify(hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), hex("72"),
            hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")), "RFC 8032 test 2");
        check(!Ed25519.verify(hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), hex("73"),
            hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")), "RFC 8032 test 2, changed message");

        {
            Map<String, Object> f = obj(v, "features");
            MemoryStore store = new MemoryStore();
            store.write(saved(f));
            try (PurpleClient p = make("prod_test", s(f, "public_key"), store, "abc-123", "2026-12-05T00:00:00Z")) {
                check(String.join(",", p.features()).equals("export_pdf,team_sync"), "features listed");
                for (Object c : (List<?>) f.get("has")) check(p.hasFeature((String) c), "has " + c);
                for (Object c : (List<?>) f.get("has_not")) check(!p.hasFeature((String) c), "not " + c);
            }
            try (PurpleClient other = make("prod_other", s(f, "public_key"), store, "abc-123", "2026-12-05T00:00:00Z")) {
                check(!other.hasFeature("export_pdf"), "no features when the license isn't valid");
            }
        }

        {
            Map<String, Object> cp = obj(v, "checkpoints");
            for (Object c : (List<?>) cp.get("cases")) {
                @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) c;
                boolean got = PurpleClient.isStrictCheckpoint(s(cp, "productId"), s(m, "version"), s(m, "seed"), s(m, "name"));
                check(got == Boolean.TRUE.equals(m.get("strict")), "checkpoint " + s(m, "version") + " " + s(m, "name") + " gave " + got);
            }
            Map<String, Object> f = obj(v, "features");
            MemoryStore store = new MemoryStore();
            store.write(saved(f));
            try (PurpleClient p = new PurpleClient(new PurpleOptions().productId("prod_test").publicKeys(s(f, "public_key")).appVersion("2.4.1").store(store).machineId("abc-123")
                    .now(() -> Instant.parse("2026-12-05T00:00:00Z")).proxy("none").heartbeat(false).vmCheck(false).antiDebug(true).apiBase("http://127.0.0.1:9"))) {
                check(p.checkpoint("save") && p.checkpoint("render", "export_pdf") && !p.checkpoint("render", "sso") && !p.checkpoint(""), "checkpoints need a valid license and their feature");
            }
            try (PurpleClient p = new PurpleClient(new PurpleOptions().productId("prod_test").publicKeys(s(f, "public_key")).appVersion("2.4.1").store(new MemoryStore()).machineId("abc-123")
                    .proxy("none").heartbeat(false).vmCheck(false).apiBase("http://127.0.0.1:9"))) {
                check(!p.checkpoint("save"), "no checkpoint passes without a license");
            }
            check(!PurpleClient.debuggerAttached(), "no debugger attached to the tests");
            check(PurpleClient.windowsDebuggerScript(4242).contains("GetProcessById(4242).Handle, [ref]$on"), "the Windows debugger check asks about this process");
        }
        for (Object c : (List<?>) obj(v, "vm").get("cases")) {
            @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) c;
            String got = PurpleClient.vmClassify(s(m, "vendor"), s(m, "product"), Boolean.TRUE.equals(m.get("hypervisor")));
            check(got.equals(s(m, "vm")), "vm " + s(m, "vendor") + " " + s(m, "product") + " gave " + got);
        }
        for (Object c : (List<?>) obj(v, "versions").get("cases")) {
            @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) c;
            int got = PurpleClient.compareVersions(s(m, "a"), s(m, "b"));
            check(got == ((Number) m.get("result")).intValue(), "version " + s(m, "a") + " vs " + s(m, "b") + " gave " + got);
        }
        {
            String[] latest = {""};
            HttpServer fake = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            fake.createContext("/", ex -> {
                byte[] out = ("{\"update_available\":true,\"channel\":\"stable\",\"beta_allowed\":false,\"latest\":{\"version\":\"" + latest[0]
                    + "\",\"channel\":\"stable\",\"install\":\"in_app\",\"file\":null},\"blocked\":{\"version\":\"" + latest[0]
                    + "\",\"reason\":\"renew\",\"message\":\"Renew to get it.\"}}").getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, out.length);
                try (OutputStream o = ex.getResponseBody()) { o.write(out); }
            });
            fake.start();
            try (PurpleClient p = new PurpleClient(new PurpleOptions().productId("p").appVersion("1.0.0").publicKeys(s(obj(v, "signature"), "public_key"))
                    .apiBase("http://127.0.0.1:" + fake.getAddress().getPort()).store(new MemoryStore()).proxy("none").heartbeat(false))) {
                for (String[] t : new String[][] {{"1.0.0", "no"}, {"1.0", "no"}, {"v1.0.0", "no"}, {"0.9.9", "no"}, {"1.0.0-beta.1", "no"}, {"1.0.1", "yes"}}) {
                    latest[0] = t[0];
                    UpdateCheck u = p.checkForUpdates(null, "linux", "x64");
                    boolean offered = t[1].equals("yes");
                    check(u.isAvailable() == offered && (u.getUpdate() != null) == offered && (u.getBlockedVersion() != null) == offered, "version " + t[0] + " offered to 1.0.0: " + u.isAvailable());
                }
            }
            fake.stop(0);
        }
        check(PurpleClient.reasonFor("vm_limit", LicenseReason.SERVER) == LicenseReason.VM_LIMIT && LicenseReason.VM_LIMIT.code().equals("vm_limit"), "vm_limit reason");

        {
            Map<String, Object> b = obj(v, "bundle");
            MemoryStore store = new MemoryStore();
            store.write(saved(b));
            try (PurpleClient p = make("prod_test", s(b, "public_key"), store, "abc-123", "2026-12-05T00:00:00Z")) {
                check(p.status().valid, "bundle key valid");
                Bundle n = p.bundle();
                check(n != null && s(b, "id").equals(n.getId()) && s(b, "name").equals(n.getName()) && s(b, "tier_id").equals(n.getTierId()) && s(b, "tier").equals(n.getTier()), "bundle fields");
            }
            Map<String, Object> u = obj(v, "usage");
            MemoryStore other = new MemoryStore();
            other.write(saved(u));
            try (PurpleClient p = make("prod_test", s(u, "public_key"), other, "abc-123", "2026-12-05T00:00:00Z")) {
                check(p.bundle() == null, "no bundle on a single-app key");
            }
        }

        {
            Map<String, Object> u = obj(v, "usage");
            MemoryStore store = new MemoryStore();
            store.write(saved(u));
            try (PurpleClient p = make("prod_test", s(u, "public_key"), store, "abc-123", "2026-12-05T00:00:00Z")) {
                Usage n = p.usage();
                check(n.getLimit() != null && n.getLimit() == ((Double) u.get("limit")).longValue(), "usage limit");
                check(n.getUsed() == ((Double) u.get("used")).longValue(), "usage used");
                check(n.getLeft() != null && n.getLeft() == ((Double) u.get("left")).longValue(), "usage left");
                check(Instant.parse(s(u, "resets_at")).equals(n.getResetsAt()), "usage resets");
                UsageResult r = p.recordUsage(1);
                check(!r.isOk() && "unreachable".equals(r.getErrorCode()), "usage offline");
                boolean threw = false;
                try { p.recordUsage(0); } catch (IllegalArgumentException e) { threw = true; }
                check(threw, "usage amount checked");
            }
        }

        {
            MemoryStore store = new MemoryStore();
            store.write(saved(sig));
            LicenseState st = make("prod_test", pk, store, "abc-123", "2026-12-05T00:00:00Z").status();
            check(st.isValid() && st.isOffline() && "Standard".equals(st.getLicense().getTier()) && Integer.valueOf(2).equals(st.getLicense().getActivationLimit()), "valid offline " + st.getReason());
            check(make("prod_test", pk, store, "abc-123", "2026-12-05T00:00:00Z").check().isValid(), "no network: saved reply");
            check(make("prod_test", pk, store, "abc-123", "2026-12-16T00:00:00Z").status().getReason() == LicenseReason.OFFLINE_TOO_LONG, "offline too long");
            check(make("prod_test", pk, store, "abc-123", "2026-12-05T00:00:00Z").status().getReason() == LicenseReason.CLOCK_CHANGED, "clock changed");
            check(make("prod_test", pk, store, "other", "2026-12-20T00:00:00Z").status().getReason() == LicenseReason.WRONG_DEVICE, "wrong device");
            check(make("prod_x", pk, store, "abc-123", "2026-12-20T00:00:00Z").status().getReason() == LicenseReason.WRONG_PRODUCT, "wrong product");
            check(make("prod_test", otherPk, store, "abc-123", "2026-12-20T00:00:00Z").status().getReason() == LicenseReason.BAD_SIGNATURE, "bad signature");
            try {
                new PurpleClient(new PurpleOptions().productId("p").appVersion("1"));
                check(false, "keys required");
            } catch (IllegalArgumentException e) {
                check(e.getMessage().contains("public signing key"), "keys required");
            }
            for (String[] bad : new String[][] {{"not-a-key"}, {pk + "AAAA"}, {pk, "not-a-key"}}) {
                try {
                    new PurpleClient(new PurpleOptions().productId("p").appVersion("1").publicKeys(bad).store(new MemoryStore()));
                    check(false, "malformed key refused");
                } catch (IllegalArgumentException e) {
                    check(e.getMessage().contains("isn't a purple signing key"), "malformed key refused");
                }
            }
            for (String b : new String[] {"https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com"}) {
                try (PurpleClient p = new PurpleClient(new PurpleOptions().productId("p").appVersion("1").publicKeys(pk).apiBase(b).store(new MemoryStore()))) {
                    check(p.getApiBase().equals("https://example.com"), "api base " + b);
                }
            }
        }

        {
            MemoryStore store = new MemoryStore();
            PurpleOptions base = new PurpleOptions().productId("prod_test").publicKeys(pk).appVersion("1.0.0").store(store).machineId("abc-123")
                .deviceName("Lab \"PC\"").now(() -> Instant.parse("2026-12-05T00:00:00Z")).apiBase("http://127.0.0.1:9");
            PurpleClient p = new PurpleClient(base);
            Object req = Json.parse(p.offlineRequest());
            check("purple-activation-request".equals(Json.str(req, "format")) && p.getDeviceId().equals(Json.str(req, "fingerprint"))
                && "Lab \"PC\"".equals(Json.str(req, "instance_name")) && "2026-12-05T00:00:00Z".equals(Json.str(req, "created_at")), "request file");
            check(p.importLicenseFile("hello").getReason() == LicenseReason.BAD_SIGNATURE, "junk refused");
            String good = "{\"format\":\"purple-license\",\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + s(sig, "payload") + "\",\"signature\":\"" + s(sig, "signature") + "\"}";
            String tampered = good.replace(s(sig, "payload"), s(sig, "tampered_payload"));
            check(p.importLicenseFile(tampered).getReason() == LicenseReason.BAD_SIGNATURE, "tampered file refused");
            check(p.status().getReason() == LicenseReason.NO_LICENSE, "nothing saved after a bad file");
            PurpleClient other = new PurpleClient(new PurpleOptions().productId("prod_test").publicKeys(pk).appVersion("1.0.0").store(store).machineId("other-mac")
                .now(() -> Instant.parse("2026-12-05T00:00:00Z")).apiBase("http://127.0.0.1:9"));
            check(other.importLicenseFile(good).getReason() == LicenseReason.WRONG_DEVICE, "another computer refused");
            check(p.importLicenseFile(good).isValid(), "imported");
            check(p.status().isValid(), "and saved");
        }

        {
            File path = new File(new File(System.getProperty("java.io.tmpdir"), "purple-java-" + UUID.randomUUID()), "x/lic.json");
            FileStore fs = new FileStore(path);
            fs.write("{}");
            check("{}".equals(fs.read()), "file store");
            if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
                Set<PosixFilePermission> perms = Files.getPosixFilePermissions(path.toPath());
                check(perms.equals(EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)), "file is private");
            }
            fs.remove();
            check(fs.read() == null, "file removed");
        }

        {
            File bdir = new File(System.getProperty("java.io.tmpdir"), "purple-java-biz-" + UUID.randomUUID());
            bdir.mkdirs();
            if (System.getenv("PURPLE_LICENSE_KEY") == null) {
                check(PurpleClient.managedLicenseKey("prod_b", null, null, null, bdir.getPath()) == null, "no managed key");
                Files.write(new File(bdir, "prod_b.license-key").toPath(), "  GOOD-FILE-1234\n".getBytes(StandardCharsets.UTF_8));
                check("GOOD-FILE-1234".equals(PurpleClient.managedLicenseKey("prod_b", null, null, null, bdir.getPath())), "managed key from the file");
                Files.write(new File(bdir, "prod_b.license-key").toPath(), "has a space".getBytes(StandardCharsets.UTF_8));
                check(PurpleClient.managedLicenseKey("prod_b", null, null, null, bdir.getPath()) == null, "junk is ignored");
            }
            for (File f : bdir.listFiles()) f.delete();
            bdir.delete();
        }

        {
            Object pv = Json.parse(read(new File(dir, "protected.json")));
            Map<String, Object> m = (Map<String, Object>) pv;
            Map<String, Object> sv = obj(pv, "sealed");
            check(s(m, "plaintext").equals(PurpleClient.openSealed(s(m, "device_secret"), s(m, "instance_id"), s(sv, "nonce"), s(sv, "data"))), "protected vector opens");
            check(PurpleClient.openSealed(s(m, "device_secret"), "another-instance", s(sv, "nonce"), s(sv, "data")) == null, "another instance can't open it");
            check(PurpleClient.openSealed(s(m, "device_secret"), s(m, "instance_id"), s(sv, "nonce"), "AAAA" + s(sv, "data").substring(4)) == null, "a changed byte is refused");
        }

        {
            Map<String, Object> n = obj(v, "nonce");
            Map<String, Object> f = obj(v, "features");
            check(PurpleClient.verifySignature(s(n, "payload"), s(n, "signature"), Arrays.asList(s(n, "public_key"))), "nonce vector signature");
            TestSigner rfc = new TestSigner(hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
            check(Arrays.equals(rfc.publicKey, hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")), "test signer makes the RFC 8032 public key");
            check(Arrays.equals(rfc.sign(new byte[0]), hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")), "test signer makes the RFC 8032 signature");
            byte[] seed = new byte[32];
            new java.security.SecureRandom().nextBytes(seed);
            TestSigner kp = new TestSigner(seed);
            String ownKey = java.util.Base64.getEncoder().encodeToString(kp.publicKey);
            Map<String, Object> lic = obj(n, "license");
            List<Object> seen = new ArrayList<>();
            String[] mode = {"echo"};
            HttpServer fake = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            fake.createContext("/", ex -> {
                byte[] in = ex.getRequestBody().readAllBytes();
                Object body;
                try { body = Json.parse(new String(in, StandardCharsets.UTF_8)); } catch (Exception e) { body = null; }
                seen.add(body);
                String text;
                int status = 200;
                if (mode[0].equals("gone")) {
                    status = 404;
                    text = "{\"valid\":false,\"error\":\"Key not found.\",\"error_code\":\"not_found\"}";
                } else if (mode[0].equals("replay")) {
                    text = "{\"valid\":true,\"purple\":{\"payload\":\"" + s(n, "payload") + "\",\"signature\":\"" + s(n, "signature") + "\"}}";
                } else {
                    @SuppressWarnings("unchecked") Map<String, Object> asked = (Map<String, Object>) body;
                    StringBuilder j = new StringBuilder("{");
                    for (Map.Entry<String, Object> e : lic.entrySet()) {
                        if (e.getKey().equals("nonce")) continue;
                        if (j.length() > 1) j.append(',');
                        j.append(Json.quote(e.getKey())).append(':').append(json(e.getValue()));
                    }
                    j.append(",\"nonce\":").append(Json.quote(s(asked, "nonce"))).append('}');
                    String payload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(j.toString().getBytes(StandardCharsets.UTF_8));
                    String sg = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(kp.sign(payload.getBytes(StandardCharsets.US_ASCII)));
                    text = "{\"valid\":true,\"purple\":{\"payload\":\"" + payload + "\",\"signature\":\"" + sg + "\"}}";
                }
                byte[] out = text.getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(status, out.length);
                try (OutputStream o = ex.getResponseBody()) { o.write(out); }
            });
            fake.start();
            String api = "http://127.0.0.1:" + fake.getAddress().getPort();
            String feature = s(n, "feature");
            String missing = s(n, "missing_feature");
            for (String m : new String[] {"echo", "replay", "gone", "offline"}) {
                mode[0] = m;
                MemoryStore store = new MemoryStore();
                store.write(saved(f));
                try (PurpleClient p = new PurpleClient(new PurpleOptions().productId("prod_test").publicKeys(s(n, "public_key"), s(f, "public_key"), ownKey).appVersion("1.0.0")
                        .store(store).machineId("abc-123").now(() -> Instant.parse("2026-12-05T00:00:00Z")).proxy("none").heartbeat(false).integrityCheck(false).vmCheck(false)
                        .apiBase(m.equals("offline") ? "http://127.0.0.1:9" : api))) {
                    boolean has = p.checkFeature(feature);
                    boolean hasNot = p.checkFeature(missing);
                    boolean want = m.equals("echo") || m.equals("offline");
                    check(has == want && !hasNot, "checkFeature " + m + " gave " + has + " and " + hasNot);
                }
            }
            @SuppressWarnings("unchecked") Map<String, Object> first = (Map<String, Object>) seen.get(0);
            @SuppressWarnings("unchecked") Map<String, Object> second = (Map<String, Object>) seen.get(1);
            check(feature.equals(s(first, "feature")) && "false".equals(s(first, "count_launch")) && s(first, "nonce") != null && !s(first, "nonce").equals(s(second, "nonce")), "checkFeature sends a fresh nonce");
            fake.stop(0);
        }
        {
            Map<String, Object> f = obj(v, "features");
            List<Object> seen = new ArrayList<>();
            HttpServer fake = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            fake.createContext("/", ex -> {
                seen.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                ex.sendResponseHeaders(503, -1);
                ex.close();
            });
            fake.start();
            Instant[] clock = {Instant.parse("2026-12-01T13:00:00Z")};
            MemoryStore store = new MemoryStore();
            store.write(saved(f));
            @SuppressWarnings("unchecked") List<Object> has = (List<Object>) f.get("has");
            @SuppressWarnings("unchecked") List<Object> hasNot = (List<Object>) f.get("has_not");
            try (PurpleClient p = new PurpleClient(new PurpleOptions().productId("prod_test").publicKeys(s(f, "public_key")).appVersion("1.0.0").store(store).machineId("abc-123")
                    .now(() -> clock[0]).proxy("none").heartbeat(false).integrityCheck(false).vmCheck(false).apiBase("http://127.0.0.1:" + fake.getAddress().getPort()))) {
                check(p.verify() && p.verify((String) has.get(0)) && !p.verify((String) hasNot.get(0)), "verify answers offline");
                Thread.sleep(100);
                check(seen.isEmpty(), "a fresh reply starts no background check");
                clock[0] = Instant.parse("2026-12-05T00:00:00Z");
                check(p.verify(), "verify still valid after a day");
                for (int i = 0; i < 100 && seen.isEmpty(); i++) Thread.sleep(20);
                Thread.sleep(200);
                p.verify();
                Thread.sleep(100);
                check(seen.size() == 1 && ((String) seen.get(0)).contains("\"count_launch\":\"false\""), "one quiet background check, got " + seen.size());
                store.write(saved(f).replace(s(f, "payload"), s(obj(v, "signature"), "tampered_payload")));
                check(!p.verify(), "verify refuses a changed saved reply");
            }
            fake.stop(0);
        }
        {
            File jar = File.createTempFile("purple-code", ".jar");
            Files.write(jar.toPath(), "app code".getBytes(StandardCharsets.UTF_8));
            String rep = PurpleClient.integrityReport(jar.getAbsolutePath());
            check(rep != null && rep.endsWith(",\"code\":\"58b4a8c08a3c3143ea106169da90122780328604ad1447a1a56d773103425768\"}"), "integrity report carries the code checksum");
            jar.delete();
        }

        if (args.length > 1 && new File(args[1]).isFile()) live(Json.parse(read(new File(args[1]))));

        String fl = System.getenv("PURPLE_FLOAT");
        if (fl != null && fl.split("\\|").length == 4) floating(fl.split("\\|"));

        System.out.println((checks - failures) + "/" + checks + " checks passed");
        System.exit(failures == 0 ? 0 : 1);
    }

    @SuppressWarnings("unchecked")
    private static void live(Object fx) throws Exception {
        Map<String, Object> f = (Map<String, Object>) fx;
        List<String> keys = new ArrayList<>();
        for (Object k : (List<Object>) f.get("keys")) keys.add((String) k);
        String api = s(f, "api");
        MemoryStore store = new MemoryStore();
        PurpleClient p = mk(f, "java-a", store, api);
        check(p.status().getReason() == LicenseReason.NO_LICENSE, "nothing yet");
        LicenseState r = p.activate("PRPL-NOPE-NOPE-NOPE");
        check(!r.isValid() && r.getReason() == LicenseReason.NO_LICENSE && r.getMessage() != null && r.getMessage().contains("not found"), "wrong key");
        r = p.activate(s(f, "otherKey"));
        check(r.getReason() == LicenseReason.NO_LICENSE, "other product's key");
        r = p.activate(keys.get(0));
        check(r.isValid() && !r.isOffline() && p.getDeviceId().equals(r.getLicense().getDevice()) && r.getLicense().getActivationUsage() == 1, "activate " + r.getReason() + " " + r.getMessage());
        String inst = r.getLicense().getInstanceId();
        check(p.status().isValid() && p.status().isOffline(), "offline after activation");
        check(p.check().isValid(), "online check");
        r = mk(f, "java-a", new MemoryStore(), api).activate(keys.get(0));
        check(inst.equals(r.getLicense().getInstanceId()) && r.getLicense().getActivationUsage() == 1, "reinstall reuses the seat");
        r = mk(f, "java-b", new MemoryStore(), api).activate(keys.get(0));
        check(r.isValid() && r.getLicense().getActivationUsage() == 2, "second seat");
        r = mk(f, "java-c", new MemoryStore(), api).activate(keys.get(0));
        check(!r.isValid() && r.getMessage() != null && r.getMessage().contains("activation limit"), "third refused");
        p.activate("PRPL-NOPE-NOPE-NOPE");
        check(p.status().isValid(), "typo doesn't sign out");
        UpdateCheck u = p.checkForUpdates(null, "linux", "x64");
        check(u.getError() == null && u.isAvailable() && "2.0.0".equals(u.getUpdate().getVersion()) && u.getUpdate().getFile().getSha256().length() == 64
            && u.getUpdate().getNotesHtml().contains("<li>Faster</li>"), "update " + u.getError());
        check(u.isBetaAllowed() && Boolean.TRUE.equals(p.getBetaAllowed()), "beta allowed");
        p.setBeta(true);
        u = p.checkForUpdates(null, "linux", "x64");
        check("beta".equals(u.getChannel()) && "2.1.0-beta.1".equals(u.getUpdate().getVersion()), "beta channel");

        byte[] body = "purple update file".getBytes(StandardCharsets.UTF_8);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) { out.write(body); }
        });
        server.start();
        File tmp = new File(System.getProperty("java.io.tmpdir"), "purple-dl-" + UUID.randomUUID());
        String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/f";
        Update good = new Update("2.0.0", new UpdateFile(url, PurpleClient.hex(PurpleClient.sha256(body))));
        long[] seen = {0};
        PurpleClient direct = new PurpleClient(new PurpleOptions().productId(s(f, "productId")).publicKeys(s(f, "publicKey")).appVersion("1.0.0").store(store).proxy("none"));
        File got = direct.downloadUpdate(good, new File(tmp, "ok.bin"), n -> seen[0] = n);
        check(Arrays.equals(Files.readAllBytes(got.toPath()), body) && seen[0] == body.length, "download");
        Update bad = new Update("2.0.0", new UpdateFile(url, "0000000000000000000000000000000000000000000000000000000000000000"));
        try {
            direct.downloadUpdate(bad, new File(tmp, "bad.bin"));
            check(false, "bad checksum throws");
        } catch (IOException e) {
            check(!new File(tmp, "bad.bin").exists(), "bad file removed");
        }
        server.stop(0);

        Result d = p.deactivate();
        check(d.isOk() && p.status().getReason() == LicenseReason.NO_LICENSE && p.isBeta(), "deactivate keeps beta choice");
        MemoryStore s2 = new MemoryStore();
        check(mk(f, "java-d", s2, api).activate(keys.get(1)).isValid(), "activate key 2");
        LicenseState down = mk(f, "java-d", s2, "http://127.0.0.1:9").check();
        check(down.isValid() && down.isOffline(), "unreachable: saved reply");

        MemoryStore ts = new MemoryStore();
        LicenseState t1 = mk(f, "java-trial", ts, api).startTrial();
        check(t1.isValid() && t1.getLicense().isTrial() && t1.getLicenseKey() == null, "trial starts " + t1.getReason() + " " + t1.getMessage());
        LicenseState t2 = mk(f, "java-trial", ts, api).status();
        check(t2.isValid() && t2.isOffline() && t2.getLicense().isTrial(), "trial works offline");
        t2 = mk(f, "java-trial", ts, api).check();
        check(t2.isValid() && t2.getLicense().getInstanceId().equals(t1.getLicense().getInstanceId()), "check refreshes the trial");
        t2 = mk(f, "java-trial", new MemoryStore(), api).startTrial();
        check(t2.getLicense().getInstanceId().equals(t1.getLicense().getInstanceId()) && t2.getLicense().getExpiresAt().equals(t1.getLicense().getExpiresAt()), "reinstall: same trial");
        t2 = mk(f, "java-trial", ts, api).activate(keys.get(2));
        check(t2.isValid() && !t2.getLicense().isTrial(), "a key replaces the trial");
        LicenseState t3 = mk(f, "java-trial-2", new MemoryStore(), "http://127.0.0.1:9").startTrial();
        check(!t3.isValid() && t3.getReason() == LicenseReason.SERVER, "no network, no trial yet");
    }

    private static PurpleClient mk(Map<String, Object> f, String machine, Store store, String api) {
        return new PurpleClient(new PurpleOptions().productId(s(f, "productId")).publicKeys(s(f, "publicKey")).appVersion("1.0.0").apiBase(api)
            .store(store).machineId(machine).deviceName("Java Test PC").proxy("none").heartbeat(false));
    }

    private static void floating(String[] fp) {
        PurpleOptions a = new PurpleOptions().productId(fp[1]).publicKeys(fp[3]).appVersion("1.0.0").apiBase(fp[0]).store(new MemoryStore()).machineId("java-a").deviceName("java-a").proxy("none");
        PurpleOptions b = new PurpleOptions().productId(fp[1]).publicKeys(fp[3]).appVersion("1.0.0").apiBase(fp[0]).store(new MemoryStore()).machineId("java-b").deviceName("java-b").proxy("none");
        try (PurpleClient fa = new PurpleClient(a); PurpleClient fb = new PurpleClient(b)) {
            LicenseState a1 = fa.activate(fp[2]);
            check(a1.isValid() && a1.getLicense().isFloating() && a1.getLicense().getLeaseExpiresAt() != null, "floating: A takes the seat");
            LicenseState b1 = fb.activate(fp[2]);
            check(!b1.isValid() && b1.getReason() == LicenseReason.NO_SEATS, "floating: B finds it taken");
            check(fa.check().isValid(), "floating: A checks in");
            check(fa.release().isOk(), "floating: A gives it back");
            check(fb.check().isValid(), "floating: B's next check takes it");
            LicenseState a2 = fa.check();
            check(!a2.isValid() && a2.getReason() == LicenseReason.NO_SEATS, "floating: A's next launch finds it taken");
            check(fb.release().isOk() && fa.check().isValid(), "floating: and gets it once B quits");
            fa.release();
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using UsePurple;

int checks = 0, failures = 0;
void Check(bool ok, string what) { checks++; if (!ok) { failures++; Console.WriteLine("FAIL " + what); } }

var dir = args.Length > 0 ? args[0] : "../../testdata";
var v = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "vectors.json"))).RootElement;
var dev = v.GetProperty("device"); var sig = v.GetProperty("signature");
string S(JsonElement e, string k) => e.GetProperty(k).GetString()!;

// Shared vectors
Check(PurpleClient.DeviceIdFor(S(dev, "product_id"), S(dev, "machine_id")) == S(dev, "expected"), "device id");
Check(PurpleClient.VerifySignature(S(sig, "payload"), S(sig, "signature"), new[] { S(sig, "public_key") }), "good signature");
Check(PurpleClient.VerifySignature(S(sig, "payload"), S(sig, "signature"), new[] { S(sig, "other_public_key"), S(sig, "public_key") }), "any key");
Check(!PurpleClient.VerifySignature(S(sig, "tampered_payload"), S(sig, "signature"), new[] { S(sig, "public_key") }), "tampered refused");
Check(!PurpleClient.VerifySignature(S(sig, "payload"), S(sig, "signature"), new[] { S(sig, "other_public_key") }), "wrong key refused");
// RFC 8032 test 1 (empty message) and test 2 (one byte).
byte[] H(string h) => Convert.FromHexString(h);
Check(Ed25519.Verify(H("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), Array.Empty<byte>(),
    H("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")), "RFC 8032 test 1");
Check(Ed25519.Verify(H("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), H("72"),
    H("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")), "RFC 8032 test 2");
Check(!Ed25519.Verify(H("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), H("73"),
    H("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")), "RFC 8032 test 2, changed message");

{
    var f = v.GetProperty("features");
    var store = new MemoryStore();
    store.Write("{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + S(f, "payload") + "\",\"signature\":\"" + S(f, "signature") + "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    PurpleClient Mk(string product) => new PurpleClient(new PurpleOptions
    { ProductId = product, PublicKeys = new[] { S(f, "public_key") }, AppVersion = "1.0.0", Store = store, MachineId = "abc-123", Now = () => DateTimeOffset.Parse("2026-12-05T00:00:00Z"), ApiBase = "http://127.0.0.1:9" });
    using var p = Mk("prod_test");
    Check(string.Join(",", p.Features()) == "export_pdf,team_sync", "features listed");
    foreach (var c in f.GetProperty("has").EnumerateArray()) Check(p.HasFeature(c.GetString()!), "has " + c.GetString());
    foreach (var c in f.GetProperty("has_not").EnumerateArray()) Check(!p.HasFeature(c.GetString()!), "not " + c.GetString());
    using var other = Mk("prod_other");
    Check(!other.HasFeature("export_pdf"), "no features when the license isn't valid");
}

{
    var b = v.GetProperty("bundle");
    var u = v.GetProperty("usage");
    PurpleClient Saved(JsonElement x)
    {
        var store = new MemoryStore();
        store.Write("{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + S(x, "payload") + "\",\"signature\":\"" + S(x, "signature") + "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
        return new PurpleClient(new PurpleOptions
        { ProductId = "prod_test", PublicKeys = new[] { S(x, "public_key") }, AppVersion = "1.0.0", Store = store, MachineId = "abc-123", Now = () => DateTimeOffset.Parse("2026-12-05T00:00:00Z"), ApiBase = "http://127.0.0.1:9" });
    }
    using var p = Saved(b);
    Check(p.Status().Valid, "bundle key valid");
    var n = p.Bundle();
    Check(n != null && n.Id == S(b, "id") && n.Name == S(b, "name") && n.TierId == S(b, "tier_id") && n.Tier == S(b, "tier"), "bundle fields");
    using var single = Saved(u);
    Check(single.Bundle() == null, "no bundle on a single-app key");
}

{
    var u = v.GetProperty("usage");
    var store = new MemoryStore();
    store.Write("{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + S(u, "payload") + "\",\"signature\":\"" + S(u, "signature") + "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    using var p = new PurpleClient(new PurpleOptions
    { ProductId = "prod_test", PublicKeys = new[] { S(u, "public_key") }, AppVersion = "1.0.0", Store = store, MachineId = "abc-123", Now = () => DateTimeOffset.Parse("2026-12-05T00:00:00Z"), ApiBase = "http://127.0.0.1:9" });
    var n = p.Usage();
    Check(n.Limit == u.GetProperty("limit").GetInt64(), "usage limit");
    Check(n.Used == u.GetProperty("used").GetInt64(), "usage used");
    Check(n.Left == u.GetProperty("left").GetInt64(), "usage left");
    Check(n.ResetsAt == DateTimeOffset.Parse(S(u, "resets_at")), "usage resets");
    var r = p.RecordUsageAsync(1).GetAwaiter().GetResult();
    Check(!r.Ok && r.ErrorCode == "unreachable", "usage offline");
}

foreach (var c in v.GetProperty("vm").GetProperty("cases").EnumerateArray())
{
    var got = PurpleClient.VmClassify(S(c, "vendor"), S(c, "product"), c.GetProperty("hypervisor").GetBoolean());
    Check(got == S(c, "vm"), "vm " + S(c, "vendor") + " " + S(c, "product") + " gave " + got);
}

foreach (var c in v.GetProperty("versions").GetProperty("cases").EnumerateArray())
{
    var got = PurpleClient.CompareVersions(S(c, "a"), S(c, "b"));
    Check(got == c.GetProperty("result").GetInt32(), "version " + S(c, "a") + " vs " + S(c, "b") + " gave " + got);
}
{
    var latest = new[] { "" };
    var fake = new FakeUpdates(() => "{\"update_available\":true,\"channel\":\"stable\",\"beta_allowed\":false,\"latest\":{\"version\":\"" + latest[0]
        + "\",\"channel\":\"stable\",\"install\":\"in_app\",\"file\":null},\"blocked\":{\"version\":\"" + latest[0] + "\",\"reason\":\"renew\",\"message\":\"Renew to get it.\"}}");
    using var p = new PurpleClient(new PurpleOptions { ProductId = "p", AppVersion = "1.0.0", PublicKeys = new[] { S(sig, "public_key") }, Store = new MemoryStore(), Handler = fake, ApiBase = "https://api.example.test" });
    foreach (var (version, offered) in new[] { ("1.0.0", false), ("1.0", false), ("v1.0.0", false), ("0.9.9", false), ("1.0.0-beta.1", false), ("1.0.1", true) })
    {
        latest[0] = version;
        var u = await p.CheckForUpdatesAsync(platform: "linux", arch: "x64");
        Check(u.Available == offered && (u.Update != null) == offered && (u.BlockedVersion != null) == offered, "version " + version + " offered to 1.0.0: " + u.Available);
    }
}

// Offline decisions
{
    var store = new MemoryStore();
    store.Write("{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + S(sig, "payload") + "\",\"signature\":\"" + S(sig, "signature") + "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    PurpleClient Mk(string when, string machine = "abc-123", string product = "prod_test", string? key = null) => new PurpleClient(new PurpleOptions
    { ProductId = product, PublicKeys = new[] { key ?? S(sig, "public_key") }, AppVersion = "1.0.0", Store = store, MachineId = machine, Now = () => DateTimeOffset.Parse(when), ApiBase = "http://127.0.0.1:9" });
    var st = Mk("2026-12-05T00:00:00Z").Status();
    Check(st.Valid && st.Offline && st.License!.Tier == "Standard" && st.License.ActivationLimit == 2, "valid offline " + st.Reason);
    Check(Mk("2026-12-05T00:00:00Z").CheckAsync().Result.Valid, "no network: saved reply");
    Check(Mk("2026-12-16T00:00:00Z").Status().Reason == LicenseReason.OfflineTooLong, "offline too long");
    Check(Mk("2026-12-05T00:00:00Z").Status().Reason == LicenseReason.ClockChanged, "clock changed");
    Check(Mk("2026-12-20T00:00:00Z", machine: "other").Status().Reason == LicenseReason.WrongDevice, "wrong device");
    Check(Mk("2026-12-20T00:00:00Z", product: "prod_x").Status().Reason == LicenseReason.WrongProduct, "wrong product");
    Check(Mk("2026-12-20T00:00:00Z", key: S(sig, "other_public_key")).Status().Reason == LicenseReason.BadSignature, "bad signature");
    try { new PurpleClient(new PurpleOptions { ProductId = "p", AppVersion = "1" }); Check(false, "keys required"); } catch (ArgumentException e) { Check(e.Message.Contains("public signing key"), "keys required"); }
    foreach (var bad in new[] { new[] { "not-a-key" }, new[] { S(sig, "public_key") + "AAAA" }, new[] { S(sig, "public_key"), "not-a-key" } })
    {
        try { new PurpleClient(new PurpleOptions { ProductId = "p", AppVersion = "1", PublicKeys = bad, Store = new MemoryStore() }); Check(false, "malformed key refused"); }
        catch (ArgumentException e) { Check(e.Message.Contains("isn't a purple signing key"), "malformed key refused"); }
    }
    foreach (var b in new[] { "https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com" })
    {
        var opts = new PurpleOptions { ProductId = "p", AppVersion = "1", PublicKeys = new[] { S(sig, "public_key") }, ApiBase = b, Store = new MemoryStore() };
        using (new PurpleClient(opts)) Check(opts.ApiBase == "https://example.com", "api base " + b);
    }
}

// Offline activation
{
    var store = new MemoryStore();
    PurpleClient Mk(string machine = "abc-123") => new PurpleClient(new PurpleOptions
    { ProductId = "prod_test", PublicKeys = new[] { S(sig, "public_key") }, AppVersion = "1.0.0", Store = store, MachineId = machine, DeviceName = "Lab \"PC\"", Now = () => DateTimeOffset.Parse("2026-12-05T00:00:00Z"), ApiBase = "http://127.0.0.1:9" });
    var req = JsonDocument.Parse(Mk().OfflineRequest()).RootElement;
    Check(S(req, "format") == "purple-activation-request" && S(req, "fingerprint") == Mk().DeviceId && S(req, "instance_name") == "Lab \"PC\"" && S(req, "created_at") == "2026-12-05T00:00:00Z", "request file");
    Check(Mk().ImportLicenseFile("hello").Reason == LicenseReason.BadSignature, "junk refused");
    string File_(string payload) => "{\"format\":\"purple-license\",\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + payload + "\",\"signature\":\"" + S(sig, "signature") + "\"}";
    Check(Mk().ImportLicenseFile(File_(S(sig, "tampered_payload"))).Reason == LicenseReason.BadSignature, "tampered file refused");
    Check(Mk().Status().Reason == LicenseReason.NoLicense, "nothing saved after a bad file");
    Check(Mk("other-mac").ImportLicenseFile(File_(S(sig, "payload"))).Reason == LicenseReason.WrongDevice, "another computer refused");
    Check(Mk().ImportLicenseFile(File_(S(sig, "payload"))).Valid, "imported");
    Check(Mk().Status().Valid, "and saved");
}

// FileStore
{
    var path = Path.Combine(Path.GetTempPath(), "purple-net-" + Guid.NewGuid().ToString("N"), "x", "lic.json");
    var fs = new FileStore(path); fs.Write("{}"); Check(fs.Read() == "{}", "file store");
    if (!OperatingSystem.IsWindows()) Check((File.GetUnixFileMode(path) & (UnixFileMode)0x1ff) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "file is private");
    fs.Remove(); Check(fs.Read() == null, "file removed");
}

// Live, against a local purple
if (args.Length > 1 && File.Exists(args[1]))
{
    var f = JsonDocument.Parse(File.ReadAllText(args[1])).RootElement;
    var keys = f.GetProperty("keys").EnumerateArray().Select(k => k.GetString()!).ToArray();
    PurpleClient Mk(string machine, IStore? store = null, string api = "") => new PurpleClient(new PurpleOptions
    { ProductId = S(f, "productId"), PublicKeys = new[] { S(f, "publicKey") }, AppVersion = "1.0.0", ApiBase = api == "" ? S(f, "api") : api, Store = store ?? new MemoryStore(), MachineId = machine, DeviceName = ".NET Test PC" });
    var store = new MemoryStore();
    var p = Mk("net-a", store);
    Check(p.Status().Reason == LicenseReason.NoLicense, "nothing yet");
    var r = await p.ActivateAsync("PRPL-NOPE-NOPE-NOPE"); Check(!r.Valid && r.Reason == LicenseReason.NoLicense && r.Message!.Contains("not found"), "wrong key");
    r = await p.ActivateAsync(S(f, "otherKey")); Check(r.Reason == LicenseReason.NoLicense, "other product's key");
    r = await p.ActivateAsync(keys[0]); Check(r.Valid && !r.Offline && r.License!.Device == p.DeviceId && r.License.ActivationUsage == 1, "activate " + r.Reason + " " + r.Message);
    var inst = r.License!.InstanceId;
    Check(p.Status().Valid && p.Status().Offline, "offline after activation");
    Check((await p.CheckAsync()).Valid, "online check");
    r = await Mk("net-a").ActivateAsync(keys[0]); Check(r.License!.InstanceId == inst && r.License.ActivationUsage == 1, "reinstall reuses the seat");
    r = await Mk("net-b").ActivateAsync(keys[0]); Check(r.Valid && r.License!.ActivationUsage == 2, "second seat");
    r = await Mk("net-c").ActivateAsync(keys[0]); Check(!r.Valid && r.Message!.Contains("activation limit"), "third refused");
    await p.ActivateAsync("PRPL-NOPE-NOPE-NOPE"); Check(p.Status().Valid, "typo doesn't sign out");
    var u = await p.CheckForUpdatesAsync(platform: "linux", arch: "x64");
    Check(u.Error == null && u.Available && u.Update!.Version == "2.0.0" && u.Update.File!.Sha256.Length == 64 && u.Update.NotesHtml.Contains("<li>Faster</li>"), "update " + u.Error);
    Check(u.BetaAllowed && p.BetaAllowed == true, "beta allowed");
    p.Beta = true;
    u = await p.CheckForUpdatesAsync(platform: "linux", arch: "x64"); Check(u.Channel == "beta" && u.Update!.Version == "2.1.0-beta.1", "beta channel");
    var miss = await Mk("net-z").CheckForUpdatesAsync(); Check(miss.Error == null || miss.Error.Length > 0, "no-key update check answers");
    // Download check against a local server.
    var body = Encoding.UTF8.GetBytes("purple update file");
    var listener = new HttpListener(); var port = new Random().Next(20000, 40000); listener.Prefixes.Add($"http://127.0.0.1:{port}/"); listener.Start();
    _ = Task.Run(async () => { while (listener.IsListening) { try { var ctx = await listener.GetContextAsync(); ctx.Response.OutputStream.Write(body); ctx.Response.Close(); } catch { break; } } });
    var tmp = Path.Combine(Path.GetTempPath(), "purple-dl-" + Guid.NewGuid().ToString("N"));
    var good = u.Update!; good.GetType().GetProperty("File")!.SetValue(good, null);
    var file = (UpdateFile)Activator.CreateInstance(typeof(UpdateFile), true)!;
    typeof(UpdateFile).GetProperty("Url")!.SetValue(file, $"http://127.0.0.1:{port}/f");
    typeof(UpdateFile).GetProperty("Sha256")!.SetValue(file, Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant());
    typeof(Update).GetProperty("File")!.SetValue(good, file);
    long seen = 0;
    var got = await p.DownloadUpdateAsync(good, Path.Combine(tmp, "ok.bin"), new Progress<long>(n => seen = n));
    Check(File.ReadAllBytes(got).SequenceEqual(body), "download");
    typeof(UpdateFile).GetProperty("Sha256")!.SetValue(file, new string('0', 64));
    try { await p.DownloadUpdateAsync(good, Path.Combine(tmp, "bad.bin")); Check(false, "bad checksum throws"); } catch (IOException) { Check(!File.Exists(Path.Combine(tmp, "bad.bin")), "bad file removed"); }
    listener.Stop();
    var (ok, _) = await p.DeactivateAsync(); Check(ok && p.Status().Reason == LicenseReason.NoLicense && p.Beta, "deactivate keeps beta choice");
    var s2 = new MemoryStore();
    Check((await Mk("net-d", s2).ActivateAsync(keys[1])).Valid, "activate key 2");
    var down = await Mk("net-d", s2, "http://127.0.0.1:9").CheckAsync(); Check(down.Valid && down.Offline, "unreachable: saved reply");
    // Free trial
    var ts = new MemoryStore();
    var t1 = await Mk("net-trial", ts).StartTrialAsync(); Check(t1.Valid && t1.License!.Trial && t1.LicenseKey == null, "trial starts " + t1.Reason + " " + t1.Message);
    var t2 = Mk("net-trial", ts).Status(); Check(t2.Valid && t2.Offline && t2.License!.Trial, "trial works offline");
    t2 = await Mk("net-trial", ts).CheckAsync(); Check(t2.Valid && t2.License!.InstanceId == t1.License!.InstanceId, "check refreshes the trial");
    t2 = await Mk("net-trial").StartTrialAsync(); Check(t2.License!.InstanceId == t1.License!.InstanceId && t2.License.ExpiresAt == t1.License.ExpiresAt, "reinstall: same trial");
    t2 = await Mk("net-trial", ts).ActivateAsync(keys[2]); Check(t2.Valid && !t2.License!.Trial, "a key replaces the trial");
    Check(Mk("net-trial", ts).Status().Valid && !Mk("net-trial", ts).Status().License!.Trial, "and stays");
    var t3 = await Mk("net-trial-2", new MemoryStore(), "http://127.0.0.1:9").StartTrialAsync(); Check(!t3.Valid && t3.Reason == LicenseReason.Server, "no network, no trial yet");
}

// Floating keys, against a local purple with a 1-seat floating key (PURPLE_FLOAT="api|product|key|publicKey").
// Business deployment: where a key set by IT is found.
{
    var bdir = Path.Combine(Path.GetTempPath(), "purple-net-biz-" + Environment.ProcessId);
    Directory.CreateDirectory(bdir);
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", null);
    Check(PurpleClient.ManagedLicenseKey("prod_b", stateDir: bdir) == null, "no managed key");
    File.WriteAllText(Path.Combine(bdir, "prod_b.license-key"), "  GOOD-FILE-1234\n");
    Check(PurpleClient.ManagedLicenseKey("prod_b", stateDir: bdir) == "GOOD-FILE-1234", "managed key from the file");
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", "GOOD-ENVV-5678");
    Check(PurpleClient.ManagedLicenseKey("prod_b", stateDir: bdir) == "GOOD-ENVV-5678", "the environment comes first");
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", "has a space");
    Check(PurpleClient.ManagedLicenseKey("prod_b", stateDir: bdir) == "GOOD-FILE-1234", "junk is ignored");
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", null);
    Directory.Delete(bdir, true);
}

// Live: a key set by IT is activated silently, through the proxy in PURPLE_TEST_PROXY.
if (args.Length > 1 && File.Exists(args[1]) && Environment.GetEnvironmentVariable("PURPLE_TEST_PROXY") is string px)
{
    var f = JsonDocument.Parse(File.ReadAllText(args[1])).RootElement;
    var key = f.GetProperty("keys").EnumerateArray().Select(k => k.GetString()!).ToArray()[2];
    PurpleClient B(string proxy, bool managed = true) => new PurpleClient(new PurpleOptions
    { ProductId = S(f, "productId"), PublicKeys = new[] { S(f, "publicKey") }, AppVersion = "1.0.0", ApiBase = S(f, "api"), Store = new MemoryStore(), MachineId = "net-biz", Proxy = proxy, ManagedKey = managed, Heartbeat = false });
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", key);
    using var b = B(px);
    var s = await b.CheckAsync(); Check(s.Valid && s.LicenseKey == key, "IT's key activated silently " + s.Reason + " " + s.Message);
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", "PRPL-NOPE-NOPE-NOPE");
    s = await b.CheckAsync(); Check(s.Valid && s.LicenseKey == key, "a wrong key from IT signs no one out");
    using var off = B(px, false);
    Check((await off.CheckAsync()).Reason == LicenseReason.NoLicense, "ManagedKey = false turns it off");
    Environment.SetEnvironmentVariable("PURPLE_LICENSE_KEY", null);
    using var dead = B("http://127.0.0.1:1");
    var d = await dead.ActivateAsync(key); Check(!d.Valid && d.Reason == LicenseReason.Server, "a dead proxy is really used " + d.Reason);
}

if (Environment.GetEnvironmentVariable("PURPLE_FLOAT") is string fl && fl.Split('|') is { Length: 4 } fp)
{
    PurpleClient F(string machine) => new PurpleClient(new PurpleOptions { ProductId = fp[1], PublicKeys = new[] { fp[3] }, AppVersion = "1.0.0", ApiBase = fp[0], Store = new MemoryStore(), MachineId = machine, DeviceName = machine });
    using var fa = F("net-a"); using var fb = F("net-b");
    var a1 = await fa.ActivateAsync(fp[2]); Check(a1.Valid && a1.License?.Floating == true && a1.License.LeaseExpiresAt != null, "floating: A takes the seat");
    var b1 = await fb.ActivateAsync(fp[2]); Check(!b1.Valid && b1.Reason == LicenseReason.NoSeats, "floating: B finds it taken");
    Check((await fa.CheckAsync()).Valid, "floating: A checks in");
    Check((await fa.ReleaseAsync()).ok, "floating: A gives it back");
    Check((await fb.CheckAsync()).Valid, "floating: B's next check takes it");
    var a2 = await fa.CheckAsync(); Check(!a2.Valid && a2.Reason == LicenseReason.NoSeats, "floating: A's next launch finds it taken");
    Check((await fb.ReleaseAsync()).ok && (await fa.CheckAsync()).Valid, "floating: and gets it once B quits");
    await fa.ReleaseAsync();
}

// Protected content: the shared vector, then (PURPLE_PROTECTED, PURPLE_PROTECTED_KEY) a live activation.
{
    var pv = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "protected.json"))).RootElement;
    var sv = pv.GetProperty("sealed");
    Check(PurpleClient.OpenSealed(S(pv, "device_secret"), S(pv, "instance_id"), S(sv, "nonce"), S(sv, "data")) == S(pv, "plaintext"), "protected vector opens");
    Check(PurpleClient.OpenSealed(S(pv, "device_secret"), "another-instance", S(sv, "nonce"), S(sv, "data")) == null, "another instance can't open it");
    Check(PurpleClient.OpenSealed(S(pv, "device_secret"), S(pv, "instance_id"), S(sv, "nonce"), "AAAA" + S(sv, "data").Substring(4)) == null, "a changed byte is refused");
}
if (Environment.GetEnvironmentVariable("PURPLE_PROTECTED") is string pf && Environment.GetEnvironmentVariable("PURPLE_PROTECTED_KEY") is string pk)
{
    var f = JsonDocument.Parse(File.ReadAllText(pf)).RootElement;
    var pc = new PurpleClient(new PurpleOptions { ProductId = S(f, "productId"), PublicKeys = new[] { S(f, "publicKey") }, AppVersion = "1.0.0", Store = new MemoryStore(), MachineId = "cs-prot", ApiBase = S(f, "api") });
    Check(pc.ProtectedValue("presets_key") == null, "nothing before activating");
    Check((await pc.ActivateAsync(pk)).Valid, "activate");
    Check(pc.ProtectedValue("presets_key") == "crumb-42" && pc.ProtectedValue("max_slices") == "4", "protected values open");
    Check((await pc.CheckAsync()).Valid && pc.ProtectedValues().Count == 2, "still there after a check");
}

{
    var n = v.GetProperty("nonce");
    var f = v.GetProperty("features");
    Check(PurpleClient.VerifySignature(S(n, "payload"), S(n, "signature"), new[] { S(n, "public_key") }), "nonce vector signature");
    var bodies = new List<string>();
    var status = 200;
    var reply = "{\"valid\":true,\"purple\":{\"payload\":\"" + S(n, "payload") + "\",\"signature\":\"" + S(n, "signature") + "\"}}";
    PurpleClient Mk(string api, HttpMessageHandler? handler)
    {
        var store = new MemoryStore();
        store.Write("{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + S(f, "payload") + "\",\"signature\":\"" + S(f, "signature") + "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
        return new PurpleClient(new PurpleOptions
        {
            ProductId = "prod_test", PublicKeys = new[] { S(n, "public_key"), S(f, "public_key") }, AppVersion = "1.0.0", Store = store, MachineId = "abc-123",
            Now = () => DateTimeOffset.Parse("2026-12-05T00:00:00Z"), ApiBase = api, Handler = handler, IntegrityCheck = false, VmCheck = false, Heartbeat = false
        });
    }
    var fake = new FakeLicense(body => { lock (bodies) bodies.Add(body); return (status, reply); });
    using (var p = Mk("https://api.example.test", fake))
    {
        Check(!await p.CheckFeatureAsync(S(n, "feature")), "a reply with another nonce never counts");
        var sent = JsonDocument.Parse(bodies[0]).RootElement;
        Check(S(sent, "feature") == S(n, "feature") && S(sent, "count_launch") == "false" && S(sent, "nonce").Length == 24, "CheckFeatureAsync sends the feature, a nonce and no launch");
    }
    status = 404;
    reply = "{\"valid\":false,\"error\":\"Key not found.\",\"error_code\":\"not_found\"}";
    using (var p = Mk("https://api.example.test", fake)) Check(!await p.CheckFeatureAsync(S(n, "feature")) && !p.Verify(), "a removed key fails");
    using (var p = Mk("http://127.0.0.1:9", null))
    {
        Check(await p.CheckFeatureAsync(S(n, "feature")) && !await p.CheckFeatureAsync(S(n, "missing_feature")), "offline, the saved reply decides");
        Check(p.Verify() && p.Verify(S(n, "feature")) && !p.Verify(S(n, "missing_feature")), "Verify checks the saved reply and the feature");
        Check(p.Checkpoint("save") && p.Checkpoint("render", S(n, "feature")) && !p.Checkpoint("render", S(n, "missing_feature")) && !p.Checkpoint(""), "checkpoints need a valid license and their feature");
    }
    var cp = v.GetProperty("checkpoints");
    foreach (var c in cp.GetProperty("cases").EnumerateArray())
        Check(PurpleClient.IsStrictCheckpoint(S(cp, "productId"), S(c, "version"), S(c, "seed"), S(c, "name")) == c.GetProperty("strict").GetBoolean(), "checkpoint " + S(c, "version") + " " + S(c, "name"));
    Check(!PurpleClient.DebuggerAttached(), "no debugger attached to the tests");
    var code = Path.GetTempFileName();
    File.WriteAllText(code, "app code");
    var rep = PurpleClient.IntegrityReport(code);
    Check(rep != null && rep.EndsWith(",\"code\":\"58b4a8c08a3c3143ea106169da90122780328604ad1447a1a56d773103425768\"}"), "integrity report carries the code checksum");
    File.Delete(code);
}

Console.WriteLine($"{checks - failures}/{checks} checks passed");
return failures == 0 ? 0 : 1;

sealed class FakeUpdates : HttpMessageHandler
{
    private readonly Func<string> reply;
    public FakeUpdates(Func<string> reply) { this.reply = reply; }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, System.Threading.CancellationToken ct) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(reply(), Encoding.UTF8, "application/json") });
}

sealed class FakeLicense : HttpMessageHandler
{
    private readonly Func<string, (int, string)> reply;
    public FakeLicense(Func<string, (int, string)> reply) { this.reply = reply; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, System.Threading.CancellationToken ct)
    {
        var body = request.Content == null ? "" : await request.Content.ReadAsStringAsync();
        var (status, text) = reply(body);
        return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(text, Encoding.UTF8, "application/json") };
    }
}

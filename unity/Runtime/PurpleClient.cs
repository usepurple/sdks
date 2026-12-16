// A copy of dotnet/src/Purple (the .NET SDK), so Unity gets the same code. Change it there, not here.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace UsePurple
{
    /// <summary>Why a license isn't valid. The same reasons as every purple SDK.</summary>
    public enum LicenseReason { None, NoLicense, NotActivated, Expired, Disabled, WrongProduct, WrongDevice, OfflineTooLong, ClockChanged, BadSignature, Server, NoSeats, WrongVersion, NoLaunches, ActivationLimit, Tampered, VmLimit }

    public sealed class Usage
    {
        public long? Limit { get; internal set; }
        public long Used { get; internal set; }
        public long? Left { get; internal set; }
        public DateTimeOffset? ResetsAt { get; internal set; }
    }

    public sealed class Bundle
    {
        public string Id { get; internal set; } = "";
        public string Name { get; internal set; } = "";
        public string TierId { get; internal set; } = "";
        public string Tier { get; internal set; } = "";
    }

    public sealed class UsageResult
    {
        public bool Ok { get; internal set; }
        public string? ErrorCode { get; internal set; }
        public string? Message { get; internal set; }
        public Usage Usage { get; internal set; } = new Usage();
    }

    /// <summary>What purple signed about a license.</summary>
    public sealed class SignedLicense
    {
        internal SignedLicense(Dictionary<string, object?> raw) { Raw = raw; }
        /// <summary>Every field, including ones this version of the SDK doesn't know yet.</summary>
        public IReadOnlyDictionary<string, object?> Raw { get; }
        public string? LicenseId => Json.Str(Raw, "license_id");
        public string? ProductId => Json.Str(Raw, "product_id");
        public string? TierId => Json.Str(Raw, "tier_id");
        public string? Tier => Json.Str(Raw, "tier");
        public IReadOnlyList<string> Features
        {
            get
            {
                var list = new List<string>();
                if (Raw.TryGetValue("features", out var f) && f is List<object?> items) foreach (var x in items) if (x is string code) list.Add(code);
                return list;
            }
        }
        /// <summary>active, inactive, expired or disabled.</summary>
        public string? Status => Json.Str(Raw, "status");
        public bool Valid => Json.True(Raw, "valid");
        public string? InstanceId => Json.Str(Raw, "instance_id");
        public string? Device => Json.Str(Raw, "device");
        public int? ActivationLimit => (int?)Json.Num(Raw, "activation_limit");
        public int ActivationUsage => (int)(Json.Num(Raw, "activation_usage") ?? 0);
        public DateTimeOffset? ExpiresAt => Date(Json.Str(Raw, "expires_at"));
        public int? LaunchLimit => (int?)Json.Num(Raw, "launch_limit");
        public int? LaunchesLeft => (int?)Json.Num(Raw, "launches_left");
        public DateTimeOffset? CheckedAt => Date(Json.Str(Raw, "checked_at"));
        public DateTimeOffset? ValidUntil => Date(Json.Str(Raw, "valid_until"));
        public bool TestMode => Json.True(Raw, "test_mode");
        /// <summary>A floating key: this reply holds a seat until LeaseExpiresAt. The client checks in every HeartbeatSeconds while the app runs.</summary>
        public bool Floating => Json.True(Raw, "floating");
        public DateTimeOffset? LeaseExpiresAt => Date(Json.Str(Raw, "lease_expires_at"));
        public int? HeartbeatSeconds => (int?)Json.Num(Raw, "heartbeat_seconds");
        /// <summary>Set when purple refused the request this reply answers. Such a reply never grants anything: Valid is false.</summary>
        public string? ErrorCode => Json.Str(Raw, "error_code");
        /// <summary>A free trial (StartTrialAsync), not a bought key. It ends at ExpiresAt.</summary>
        public bool Trial => Json.True(Raw, "trial");
        public long? UsageLimit => (long?)Json.Num(Raw, "usage_limit");
        public long UsageUsed => (long)(Json.Num(Raw, "usage_used") ?? 0);
        public long? UsageLeft => (long?)Json.Num(Raw, "usage_left");
        public string? UsagePeriod => Json.Str(Raw, "usage_period");
        public DateTimeOffset? UsageResetsAt => Date(Json.Str(Raw, "usage_resets_at"));
        internal static DateTimeOffset? Date(string? s) => s != null && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : (DateTimeOffset?)null;
    }

    public sealed class LicenseState
    {
        /// <summary>Use the paid features.</summary>
        public bool Valid { get; internal set; }
        /// <summary>Why not, when Valid is false.</summary>
        public LicenseReason Reason { get; internal set; }
        /// <summary>purple's own words, to show the person.</summary>
        public string? Message { get; internal set; }
        /// <summary>Decided from the saved reply, not from purple just now.</summary>
        public bool Offline { get; internal set; }
        public SignedLicense? License { get; internal set; }
        /// <summary>When the saved reply stops working without going online.</summary>
        public DateTimeOffset? ValidUntil => License?.ValidUntil;
        public string? LicenseKey { get; internal set; }
        /// <summary>Where to send the person if their key must be registered first.</summary>
        public string? RegistrationUrl { get; internal set; }
        /// <summary>purple's stable code when it refused this request just now (key_not_found, instance_not_found, expired, wrong_version, no_seats, ...). The Message text may change; these don't.</summary>
        public string? ErrorCode { get; internal set; }
    }

    public sealed class UpdateFile
    {
        public string Url { get; internal set; } = "";
        public string Filename { get; internal set; } = "";
        public long Size { get; internal set; }
        public string Sha256 { get; internal set; } = "";
        public string? EdSignature { get; internal set; }
        public string? Platform { get; internal set; }
        public string? Arch { get; internal set; }
        public string? MinOs { get; internal set; }
    }

    public sealed class Update
    {
        public string Version { get; internal set; } = "";
        public string? Build { get; internal set; }
        public string Channel { get; internal set; } = "stable";
        public string? ReleasedAt { get; internal set; }
        public string Notes { get; internal set; } = "";
        public string NotesHtml { get; internal set; } = "";
        /// <summary>in_app: download and install it. manual: open PageUrl (or the file) for the person.</summary>
        public string Install { get; internal set; } = "in_app";
        public string? PageUrl { get; internal set; }
        /// <summary>The person must update before using the app again.</summary>
        public bool Critical { get; internal set; }
        public UpdateFile? File { get; internal set; }
    }

    public sealed class UpdateCheck
    {
        public bool Available { get; internal set; }
        public Update? Update { get; internal set; }
        public string Channel { get; internal set; } = "stable";
        /// <summary>Show the Beta toggle only when this is true.</summary>
        public bool BetaAllowed { get; internal set; }
        public string? BlockedVersion { get; internal set; }
        public string? BlockedMessage { get; internal set; }
        public string? Error { get; internal set; }
    }

    /// <summary>Where the SDK keeps the key and the last reply.</summary>
    public interface IStore { string? Read(); void Write(string text); void Remove(); }

    /// <summary>One JSON file, only for this user.</summary>
    public sealed class FileStore : IStore
    {
        public FileStore(string path) { Path = path; }
        public string Path { get; }
        public string? Read() { try { return File.ReadAllText(Path, Encoding.UTF8); } catch { return null; } }
        public void Write(string text)
        {
            var dir = System.IO.Path.GetDirectoryName(Path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = Path + ".tmp";
            File.WriteAllText(tmp, text, new UTF8Encoding(false));
#if NET6_0_OR_GREATER
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
#endif
            if (File.Exists(Path)) File.Delete(Path);
            File.Move(tmp, Path);
        }
        public void Remove() { try { File.Delete(Path); } catch { } }
    }

    public sealed class MemoryStore : IStore
    {
        string? text;
        public string? Read() => text;
        public void Write(string t) => text = t;
        public void Remove() => text = null;
    }

    internal static class Table
    {
        internal static readonly string Api = Reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f");
        internal static readonly string Licenses = Reveal("74b8c8abec5036a287bf9e06df");
        internal static readonly string Trials = Reveal("74b8c8abf44b3ca685bfd40684387ea0");
        internal static readonly string Updates = Reveal("74b8c8abf54931a69da988");
        internal static readonly string Device = Reveal("2bbb8bf4ec5c78a38cba921695747ae591");
        internal static readonly string Checkpoint = Reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa");

        internal static string Reveal(string hex)
        {
            byte[] k = { 0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15 };
            var b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++)
                b[i] = (byte)(Convert.ToByte(hex.Substring(i * 2, 2), 16) ^ k[i % k.Length] ^ ((i * 47) & 0xff));
            return Encoding.UTF8.GetString(b);
        }
    }

    public sealed class PurpleOptions
    {
        /// <summary>From the product's page in the dashboard.</summary>
        public string ProductId { get; set; } = "";
        /// <summary>Settings, Developers, Signing keys (base64). More than one while rotating.</summary>
        public IList<string> PublicKeys { get; set; } = new List<string>();
        /// <summary>This build's version, like "2.4.1".</summary>
        public string AppVersion { get; set; } = "";
        /// <summary>This build's release date (ISO), for keys that keep versions released before they expired.</summary>
        public string? AppReleasedAt { get; set; }
        public string ApiBase { get; set; } = Table.Api;
        /// <summary>Shown in the dashboard. Defaults to the computer's name.</summary>
        public string? DeviceName { get; set; }
        /// <summary>Defaults to a file in %APPDATA%\purple (or the platform's equivalent).</summary>
        public IStore? Store { get; set; }
        public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);
        /// <summary>For tests.</summary>
        public Func<DateTimeOffset>? Now { get; set; }
        /// <summary>For tests: the raw machine id.</summary>
        public string? MachineId { get; set; }
        /// <summary>For tests. Replaces <see cref="Proxy"/>.</summary>
        public HttpMessageHandler? Handler { get; set; }
        /// <summary>
        /// null: HTTPS_PROXY and NO_PROXY, then the computer's own setting (Windows, Mac). "none": always direct. Or a
        /// proxy like "http://proxy.corp:3128" (with user:password@ if it needs a sign-in).
        /// </summary>
        public string? Proxy { get; set; }
        /// <summary>Business deployment: use a key IT set for this app (see <see cref="PurpleClient.ManagedLicenseKey"/>). Default true.</summary>
        public bool ManagedKey { get; set; } = true;
        /// <summary>Tamper checks: send whether this app's code signature is intact, and who signed it, with each activation and check. Default true.</summary>
        public bool IntegrityCheck { get; set; } = true;
        public bool VmCheck { get; set; } = true;
        public string? CodeFile { get; set; }
        public bool AntiDebug { get; set; }
        /// <summary>Windows: IT sets the key at HKLM\SOFTWARE\Policies\&lt;Vendor&gt;\&lt;AppName&gt;, value LicenseKey.</summary>
        public string? Vendor { get; set; }
        public string? AppName { get; set; }
        /// <summary>Mac: whose managed preferences can set LicenseKey. Defaults to the app's own bundle ID.</summary>
        public string? BundleId { get; set; }
        /// <summary>Floating keys: check in automatically while the app runs. Default true. Turn it off to call CheckAsync yourself.</summary>
        public bool Heartbeat { get; set; } = true;
    }

    /// <summary>purple licensing and updates. Thread-safe for one call at a time per instance.</summary>
    public sealed partial class PurpleClient : IDisposable
    {
        public const string Version = "1.3.0";
        readonly PurpleOptions o;
        readonly IStore store;
        readonly HttpClient http;
        readonly Func<DateTimeOffset> now;
        readonly object gate = new object();
        string? device;
        Timer? timer;
        bool? lastValid;

        /// <summary>
        /// Floating keys: raised after an automatic check-in whose answer changed (the seat was lost or taken back), on a
        /// background thread. Show the license window when <c>Valid</c> turns false, for example with reason NoSeats.
        /// </summary>
        public event Action<LicenseState>? StateChanged;

        public PurpleClient(PurpleOptions options)
        {
            o = options ?? throw new ArgumentNullException(nameof(options));
            if (string.IsNullOrWhiteSpace(o.ProductId)) throw new ArgumentException("purple: ProductId is required.");
            if (o.PublicKeys == null || o.PublicKeys.Count == 0) throw new ArgumentException("purple: add your public signing key (Settings, Developers) to PublicKeys.");
            if (string.IsNullOrWhiteSpace(o.AppVersion)) throw new ArgumentException("purple: AppVersion is required.");
            foreach (var k in o.PublicKeys)
                if (k == null || FromBase64(k)?.Length != 32) throw new ArgumentException("purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys.");
            o.ApiBase = o.ApiBase.TrimEnd('/');
            if (o.ApiBase.EndsWith("/v1", StringComparison.Ordinal)) o.ApiBase = o.ApiBase.Substring(0, o.ApiBase.Length - 3).TrimEnd('/');
            store = o.Store ?? new FileStore(DefaultPath(o.ProductId));
            http = o.Handler != null ? new HttpClient(o.Handler, false) : new HttpClient(HandlerFor(o.Proxy), true);
            http.Timeout = o.Timeout;
            http.DefaultRequestHeaders.UserAgent.ParseAdd("purple-dotnet/" + Version);
            now = o.Now ?? (() => DateTimeOffset.UtcNow);
        }

        public void Dispose() { Stop(); http.Dispose(); }

        static string DefaultPath(string productId)
        {
            string baseDir;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) baseDir = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Personal), "Library", "Application Support");
            else baseDir = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is string x && x.Length > 0 ? x : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Personal), ".config");
            var safe = new StringBuilder();
            foreach (var c in productId) safe.Append(char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_' ? c : '_');
            return Path.Combine(baseDir, "purple", safe + ".json");
        }

        // ---------------------------------------------------------------------------------------------------------
        // Signatures and the device

        static string? integrityMemo;
        static bool integrityDone;

        static readonly (string Name, string[] Needles)[] VmPatterns =
        {
            ("vmware", new[] { " vmware" }),
            ("virtualbox", new[] { " virtualbox", " innotek" }),
            ("parallels", new[] { " parallels" }),
            ("qemu", new[] { " qemu" }),
            ("kvm", new[] { " kvm " }),
            ("xen", new[] { " xen ", " hvm domu " }),
            ("bochs", new[] { " bochs" }),
            ("bhyve", new[] { " bhyve" }),
            ("apple", new[] { " virtualmac" }),
            ("hyperv", new[] { " microsoft corporation virtual machine " }),
            ("amazon", new[] { " amazon ec2 " }),
            ("google", new[] { " google compute engine " }),
            ("digitalocean", new[] { " digitalocean" }),
            ("openstack", new[] { " openstack" }),
            ("android_emulator", new[] { " goldfish ", " ranchu ", " sdk gphone" }),
        };

        public static string VmClassify(string? vendor, string? product, bool hypervisor)
        {
            var lower = ((vendor ?? "") + " " + (product ?? "")).ToLowerInvariant();
            var sb = new StringBuilder(" ");
            var space = true;
            foreach (var c in lower)
            {
                if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) { sb.Append(c); space = false; }
                else if (!space) { sb.Append(' '); space = true; }
            }
            if (!space) sb.Append(' ');
            var text = sb.ToString();
            foreach (var p in VmPatterns)
                foreach (var n in p.Needles)
                    if (text.Contains(n)) return p.Name;
            return hypervisor ? "other" : "";
        }

        static string ReadTrimmed(string path)
        {
            try { return File.ReadAllText(path).Trim(); } catch { return ""; }
        }

        static string? vmMemo;
        static bool vmDone;

        public static string? VmReport()
        {
            if (vmDone) return vmMemo;
            string vendor = "", product = "";
            var hypervisor = false;
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    product = Run("/usr/sbin/sysctl", "-n hw.model").Trim();
                    hypervisor = Run("/usr/sbin/sysctl", "-n kern.hv_vmm_present").Trim() == "1";
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    const string key = "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS";
                    vendor = (RegValue(key, "SystemManufacturer") ?? "").Trim();
                    product = (RegValue(key, "SystemProductName") ?? "").Trim();
                }
                else
                {
                    const string dmi = "/sys/class/dmi/id/";
                    var parts = new List<string>();
                    foreach (var f in new[] { dmi + "sys_vendor", dmi + "board_vendor", "/sys/hypervisor/type" })
                    {
                        var t = ReadTrimmed(f);
                        if (t.Length > 0) parts.Add(t);
                    }
                    vendor = string.Join(" ", parts);
                    product = ReadTrimmed(dmi + "product_name");
                    foreach (var line in ReadTrimmed("/proc/cpuinfo").Split('\n'))
                    {
                        if (!line.StartsWith("flags", StringComparison.Ordinal)) continue;
                        hypervisor = (" " + line + " ").Contains(" hypervisor ");
                        break;
                    }
                }
            }
            catch { vendor = ""; product = ""; hypervisor = false; }
            var name = VmClassify(vendor, product, hypervisor);
            vmMemo = name.Length == 0 ? null : name;
            vmDone = true;
            return vmMemo;
        }

        static string RunTool(string file, string args)
        {
            try
            {
                var psi = new ProcessStartInfo(file, args) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
                using (var p = Process.Start(psi)!)
                {
                    var outText = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                    p.WaitForExit(30000);
                    return p.ExitCode + "\n" + outText;
                }
            }
            catch { return ""; }
        }

        /// <summary>
        /// Tamper checks: this app's own code signature as one short JSON string, worked out once per run.
        /// {"os","signed","signer","sha256"}; signed is null when it can't be told (Linux, or the system tool is missing).
        /// </summary>
        public static string? DefaultCodeFile()
        {
            try
            {
                var path = System.Reflection.Assembly.GetEntryAssembly()?.Location;
                return string.IsNullOrEmpty(path) || !File.Exists(path) ? null : path;
            }
            catch { return null; }
        }

        static readonly Dictionary<string, string> codeMemo = new Dictionary<string, string>();

        public static string? IntegrityReport(string? codeFile)
        {
            var b = IntegrityReport();
            if (b == null || string.IsNullOrEmpty(codeFile)) return b;
            string code = "";
            lock (codeMemo)
            {
                if (codeMemo.TryGetValue(codeFile!, out var known)) code = known ?? "";
                else
                {
                    try { using (var f = File.OpenRead(codeFile!)) using (var h = SHA256.Create()) code = BitConverter.ToString(h.ComputeHash(f)).Replace("-", "").ToLowerInvariant(); } catch { }
                    codeMemo[codeFile!] = code;
                }
            }
            return code.Length == 0 ? b : b.Substring(0, b.Length - 1) + ",\"code\":" + Json.Quote(code) + "}";
        }

        public static string? IntegrityReport()
        {
            if (integrityDone) return integrityMemo;
            string? path = null;
            try { path = Process.GetCurrentProcess().MainModule?.FileName; } catch { }
            bool? signed = null; string? signer = null; string? sha = null;
            var mac = RuntimeInformation.IsOSPlatform(OSPlatform.OSX);
            var win = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            if (path != null)
            {
                if (mac)
                {
                    var i = path.IndexOf(".app/", StringComparison.Ordinal);
                    var target = i >= 0 ? path.Substring(0, i + 4) : path;
                    var v = RunTool("/usr/bin/codesign", "--verify --strict \"" + target + "\"");
                    signed = v.StartsWith("0\n") ? true : v.StartsWith("1\n") || v.StartsWith("3\n") ? false : (bool?)null;
                    if (signed == true)
                        foreach (var line in RunTool("/usr/bin/codesign", "-dv --verbose=2 \"" + target + "\"").Split('\n'))
                            if (line.StartsWith("TeamIdentifier=", StringComparison.Ordinal)) { var t = line.Substring(15).Trim(); signer = t == "not set" || t.Length == 0 ? null : t; }
                }
                else if (win)
                {
                    var q = path.Replace("'", "''");
                    var r = RunTool("powershell.exe", "-NoProfile -NonInteractive -Command \"$s = Get-AuthenticodeSignature -LiteralPath '" + q + "'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject\"").Split('\n');
                    var status = r.Length > 1 ? r[1].Trim() : "";
                    signed = status == "Valid" || status == "NotTrusted" ? true : status == "NotSigned" || status == "HashMismatch" ? false : (bool?)null;
                    if (signed == true && r.Length > 2)
                        foreach (var part in r[2].Split(','))
                            if (part.Trim().StartsWith("CN=", StringComparison.Ordinal)) { signer = part.Trim().Substring(3).Trim('"').Trim(); break; }
                }
                try { using (var f = File.OpenRead(path)) using (var h = SHA256.Create()) sha = BitConverter.ToString(h.ComputeHash(f)).Replace("-", "").ToLowerInvariant(); } catch { }
            }
            var os = mac ? "darwin" : win ? "win32" : "linux";
            integrityMemo = "{\"v\":1,\"os\":" + Json.Quote(os) + ",\"signed\":" + (signed == null ? "null" : signed.Value ? "true" : "false") + ",\"signer\":" + Json.Quote(signer) + ",\"sha256\":" + Json.Quote(sha) + "}";
            integrityDone = true;
            return integrityMemo;
        }

        /// <summary>This copy's secret, made once and kept with the saved state.</summary>
        string DeviceSecret()
        {
            lock (gate)
            {
                var s = Load();
                if (s.DeviceSecret != null) return s.DeviceSecret;
                var b = new byte[32];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
                s.DeviceSecret = Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                Save(s);
                return s.DeviceSecret;
            }
        }

        /// <summary>Opens protected content: ChaCha20-Poly1305 with the copy's secret, bound to its instance ID. Null if it doesn't open.</summary>
        public static string? OpenSealed(string deviceSecret, string instanceId, IReadOnlyDictionary<string, object?> sealedValues)
        {
            if (!(sealedValues.TryGetValue("alg", out var alg) && alg as string == "chacha20-poly1305")) return null;
            sealedValues.TryGetValue("nonce", out var n); sealedValues.TryGetValue("data", out var d);
            return n is string ns && d is string ds ? OpenSealed(deviceSecret, instanceId, ns, ds) : null;
        }

        /// <summary>The same, from the sealed values' nonce and data (base64url).</summary>
        public static string? OpenSealed(string deviceSecret, string instanceId, string nonceB64Url, string dataB64Url)
        {
            byte[]? key = FromBase64(deviceSecret), nonce = FromBase64(nonceB64Url), data = FromBase64(dataB64Url);
            if (key == null || nonce == null || data == null) return null;
            var plain = ChaChaPoly.Open(key, nonce, data, Encoding.UTF8.GetBytes(instanceId));
            return plain == null ? null : Encoding.UTF8.GetString(plain);
        }

        /// <summary>
        /// Protected content: values the seller set in purple, sent only to activated copies and sealed for this computer.
        /// Empty when the license isn't valid right now (offline checks included), or nothing is protected.
        /// </summary>
        public IReadOnlyDictionary<string, string> ProtectedValues()
        {
            var result = new Dictionary<string, string>();
            var st = Status();
            if (!st.Valid || st.License == null || !st.License.Raw.TryGetValue("protected", out var p) || !(p is Dictionary<string, object?> sealedValues)) return result;
            var s = Load();
            if (s.DeviceSecret == null || s.InstanceId == null) return result;
            var text = OpenSealed(s.DeviceSecret, s.InstanceId, sealedValues);
            if (text == null) return result;
            try { if (Json.Parse(text) is Dictionary<string, object?> j) foreach (var kv in j) if (kv.Value is string v) result[kv.Key] = v; } catch { }
            return result;
        }

        /// <summary>One protected value by name, or null.</summary>
        public string? ProtectedValue(string name) => ProtectedValues().TryGetValue(name, out var v) ? v : null;

        public IReadOnlyList<string> Features()
        {
            var st = Status();
            return st.Valid && st.License != null ? st.License.Features : new List<string>();
        }

        public bool HasFeature(string code)
        {
            foreach (var f in Features()) if (f == code) return true;
            return false;
        }

        static bool HasCode(LicenseState st, string code)
        {
            if (!st.Valid || st.License == null) return false;
            foreach (var f in st.License.Features) if (f == code) return true;
            return false;
        }

        public async Task<bool> CheckFeatureAsync(string code, CancellationToken ct = default)
        {
            if (string.IsNullOrEmpty(code)) return false;
            var b = new byte[18];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            var nonce = Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var extra = new Dictionary<string, string> { ["feature"] = code, ["nonce"] = nonce, ["count_launch"] = "false" };
            var st = await CheckOnce(ct, extra).ConfigureAwait(false);
            if (!HasCode(st, code)) return false;
            return st.Offline || Json.Str(st.License!.Raw, "nonce") == nonce;
        }

        public bool Verify(string? feature = null)
        {
            var st = Status();
            RefreshIfStale(st);
            if (!st.Valid) return false;
            return feature == null || HasCode(st, feature);
        }

        public static bool IsStrictCheckpoint(string productId, string appVersion, string seed, string name)
        {
            using (var h = SHA256.Create())
                return h.ComputeHash(Encoding.UTF8.GetBytes(Table.Checkpoint + productId + ":" + appVersion + ":" + seed + ":" + name))[0] < 128;
        }

        public bool Checkpoint(string name, string? feature = null)
        {
            if (string.IsNullOrEmpty(name) || !Verify(feature)) return false;
            var seed = Json.Str(Status().License?.Raw, "check_seed") ?? "";
            if (!IsStrictCheckpoint(o.ProductId, o.AppVersion, seed, name)) return true;
            if (o.IntegrityCheck && IntegrityReport() is string rep && rep.Contains("\"signed\":false")) return false;
            if (o.AntiDebug && DebuggerAttached()) return false;
            return true;
        }

        [DllImport("kernel32.dll")] static extern bool IsDebuggerPresent();
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool CheckRemoteDebuggerPresent(IntPtr process, ref bool present);
        [DllImport("libc", EntryPoint = "sysctl")] static extern int Sysctl(int[] name, uint namelen, byte[] oldp, ref IntPtr oldlenp, IntPtr newp, IntPtr newlen);

        public static bool DebuggerAttached()
        {
            if (Debugger.IsAttached) return true;
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    if (IsDebuggerPresent()) return true;
                    var remote = false;
                    return CheckRemoteDebuggerPresent(Process.GetCurrentProcess().Handle, ref remote) && remote;
                }
                if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    var info = new byte[648];
                    var size = (IntPtr)info.Length;
                    if (Sysctl(new[] { 1, 14, 1, Process.GetCurrentProcess().Id }, 4, info, ref size, IntPtr.Zero, IntPtr.Zero) != 0) return false;
                    return (BitConverter.ToInt32(info, 32) & 0x800) != 0;
                }
                foreach (var line in File.ReadAllLines("/proc/self/status"))
                    if (line.StartsWith("TracerPid:", StringComparison.Ordinal)) return line.Substring(10).Trim() != "0";
            }
            catch { }
            return false;
        }

        readonly object refreshGate = new object();
        bool refreshing;
        DateTimeOffset? lastRefresh;

        void RefreshIfStale(LicenseState st)
        {
            if (st.LicenseKey == null && st.License?.Trial != true) return;
            var t = now();
            var c = st.License?.CheckedAt;
            if (c != null && t - c.Value < TimeSpan.FromHours(24)) return;
            lock (refreshGate)
            {
                if (refreshing || (lastRefresh != null && t - lastRefresh.Value < TimeSpan.FromHours(1))) return;
                refreshing = true;
                lastRefresh = t;
            }
            Task.Run(async () =>
            {
                try { await CheckOnce(CancellationToken.None, new Dictionary<string, string> { ["count_launch"] = "false" }).ConfigureAwait(false); }
                catch { }
                finally { lock (refreshGate) refreshing = false; }
            });
        }

        public Usage Usage()
        {
            var lic = Status().License;
            return new Usage { Limit = lic?.UsageLimit, Used = lic?.UsageUsed ?? 0, Left = lic?.UsageLeft, ResetsAt = lic?.UsageResetsAt };
        }

        public Bundle? Bundle()
        {
            var lic = Status().License;
            if (lic == null || !lic.Raw.TryGetValue("bundle", out var b) || !(b is Dictionary<string, object?> d)) return null;
            var id = Json.Str(d, "id");
            if (id == null) return null;
            return new Bundle { Id = id, Name = Json.Str(d, "name") ?? "", TierId = Json.Str(d, "tier_id") ?? "", Tier = Json.Str(d, "tier") ?? "" };
        }

        public async Task<UsageResult> RecordUsageAsync(long amount = 1, CancellationToken ct = default)
        {
            if (amount == 0 || Math.Abs(amount) > 1000000) throw new ArgumentOutOfRangeException(nameof(amount), "amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000");
            var s = Load();
            if (s.LicenseKey == null || s.InstanceId == null) return new UsageResult { ErrorCode = "not_activated", Usage = Usage() };
            var (status, j) = await Call("use", s, ct, amount).ConfigureAwait(false);
            if (status == 0 || status >= 500) return new UsageResult { ErrorCode = "unreachable", Usage = Usage() };
            var block = Json.Obj(j, "purple");
            var payload = Json.Str(block, "payload");
            var sig = Json.Str(block, "signature");
            if (payload != null && sig != null && VerifySignature(payload, sig, o.PublicKeys))
            {
                var lic = Decode(payload);
                if (lic != null && lic.Valid && lic.InstanceId == s.InstanceId)
                    lock (gate) { var t = Load(); t.Payload = payload; t.Signature = sig; Save(t); }
            }
            var ok = j is Dictionary<string, object?> d && Json.True(d, "used");
            var code = Json.Str(j, "error_code");
            return new UsageResult { Ok = ok, ErrorCode = ok ? null : (code ?? "server"), Message = ok ? null : Json.Str(j, "error"), Usage = Usage() };
        }

        static byte[]? FromBase64(string s)
        {
            try
            {
                s = s.Trim().Replace('-', '+').Replace('_', '/');
                while (s.Length % 4 != 0) s += "=";
                return Convert.FromBase64String(s);
            }
            catch { return null; }
        }

        static readonly string[] KeptRefusals = { "disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit" };

        /// <summary>True if <paramref name="signature"/> (base64url) is a valid Ed25519 signature of <paramref name="payload"/> by one of <paramref name="publicKeys"/>.</summary>
        public static bool VerifySignature(string payload, string signature, IEnumerable<string> publicKeys)
        {
            var sig = FromBase64(signature);
            if (sig == null || sig.Length != 64) return false;
            var msg = Encoding.UTF8.GetBytes(payload);
            foreach (var k in publicKeys)
            {
                var pk = FromBase64(k ?? "");
                if (pk != null && pk.Length == 32 && Ed25519.Verify(pk, msg, sig)) return true;
            }
            return false;
        }

        static string Hex(byte[] b) { var sb = new StringBuilder(b.Length * 2); foreach (var x in b) sb.Append(x.ToString("x2", CultureInfo.InvariantCulture)); return sb.ToString(); }

        /// <summary>The same in every purple SDK: hex SHA-256 of "purple-device-v1:{productId}:{machine id}".</summary>
        public static string DeviceIdFor(string productId, string machineId)
        {
            using (var sha = SHA256.Create())
                return Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(Table.Device + productId + ":" + machineId.Trim().ToLowerInvariant())));
        }

        /// <summary>The Mac's IOPlatformUUID, Windows' MachineGuid, or Linux's /etc/machine-id.</summary>
        public static string RawMachineId()
        {
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    var outp = Run("reg", "query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid /reg:64");
                    foreach (var line in outp.Split('\n'))
                    {
                        var i = line.IndexOf("REG_SZ", StringComparison.OrdinalIgnoreCase);
                        if (line.IndexOf("MachineGuid", StringComparison.OrdinalIgnoreCase) >= 0 && i >= 0) return line.Substring(i + 6).Trim();
                    }
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    var outp = Run("/usr/sbin/ioreg", "-rd1 -c IOPlatformExpertDevice");
                    var at = outp.IndexOf("\"IOPlatformUUID\"", StringComparison.Ordinal);
                    if (at >= 0)
                    {
                        var q1 = outp.IndexOf('"', outp.IndexOf('=', at) + 1);
                        var q2 = outp.IndexOf('"', q1 + 1);
                        if (q1 > 0 && q2 > q1) return outp.Substring(q1 + 1, q2 - q1 - 1);
                    }
                }
                else
                {
                    foreach (var p in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
                        if (File.Exists(p)) { var v = File.ReadAllText(p).Trim(); if (v.Length > 0) return v; }
                }
            }
            catch { }
            return "host:" + Environment.MachineName;
        }

        static string Run(string file, string args)
        {
            using (var p = Process.Start(new ProcessStartInfo(file, args) { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true })!)
            {
                var s = p.StandardOutput.ReadToEnd();
                p.WaitForExit(5000);
                return s;
            }
        }

        /// <summary>This device's fingerprint.</summary>
        public string DeviceId => device ??= DeviceIdFor(o.ProductId, o.MachineId ?? RawMachineId());

        // ---------------------------------------------------------------------------------------------------------
        // Saved state

        sealed class Saved
        {
            public string? LicenseKey, InstanceId, Payload, Signature;
            public DateTimeOffset? LatestSeen;
            public bool Beta;
            public bool? BetaAllowed;
            public bool Trial;
            /// <summary>The key is floating: with no seat held (after ReleaseAsync, or when all were taken), CheckAsync takes one.</summary>
            public bool Floating;
            /// <summary>This copy's own secret (32 bytes, base64url), sent with each activation and check. Protected content is sealed with it.</summary>
            public string? DeviceSecret;
        }

        Saved Load()
        {
            var s = new Saved();
            var t = store.Read();
            if (string.IsNullOrEmpty(t)) return s;
            try
            {
                var j = Json.Parse(t!);
                if (Json.Num(j, "v") != 1) return s;
                s.LicenseKey = Json.Str(j, "license_key"); s.InstanceId = Json.Str(j, "instance_id");
                s.Payload = Json.Str(j, "payload"); s.Signature = Json.Str(j, "signature");
                s.LatestSeen = SignedLicense.Date(Json.Str(j, "latest_seen"));
                s.Beta = Json.True(j, "beta"); s.BetaAllowed = Json.Bool(j, "beta_allowed"); s.Trial = Json.True(j, "trial"); s.Floating = Json.True(j, "floating");
                s.DeviceSecret = Json.Str(j, "device_secret");
            }
            catch { }
            return s;
        }

        void Save(Saved s)
        {
            var sb = new StringBuilder("{\"v\":1");
            sb.Append(",\"license_key\":").Append(Json.Quote(s.LicenseKey));
            sb.Append(",\"instance_id\":").Append(Json.Quote(s.InstanceId));
            sb.Append(",\"payload\":").Append(Json.Quote(s.Payload));
            sb.Append(",\"signature\":").Append(Json.Quote(s.Signature));
            sb.Append(",\"latest_seen\":").Append(Json.Quote(s.LatestSeen?.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture)));
            sb.Append(",\"beta\":").Append(s.Beta ? "true" : "false");
            sb.Append(",\"beta_allowed\":").Append(s.BetaAllowed == null ? "null" : s.BetaAllowed.Value ? "true" : "false");
            if (s.Trial) sb.Append(",\"trial\":true");
            if (s.Floating) sb.Append(",\"floating\":true");
            // The copy's secret outlives every other change to the saved state (a new Saved keeps the stored one).
            var secret = s.DeviceSecret ?? Load().DeviceSecret;
            if (secret != null) sb.Append(",\"device_secret\":").Append(Json.Quote(secret));
            store.Write(sb.Append('}').ToString());
        }

        // ---------------------------------------------------------------------------------------------------------
        // Licensing

        static LicenseState No(Saved s, LicenseReason why, bool offline, string? msg = null, SignedLicense? lic = null) =>
            new LicenseState { Valid = false, Reason = why, Offline = offline, Message = msg, LicenseKey = s.LicenseKey, License = lic };

        static SignedLicense? Decode(string payload)
        {
            var raw = FromBase64(payload);
            if (raw == null) return null;
            try { return Json.Parse(Encoding.UTF8.GetString(raw)) is Dictionary<string, object?> d ? new SignedLicense(d) : null; } catch { return null; }
        }

        /// <summary>The reason for a refusal purple explained with an error code.</summary>
        static LicenseReason ReasonFor(string? code, LicenseReason fallback) => code switch
        {
            "key_not_found" => LicenseReason.NoLicense,
            "instance_not_found" => LicenseReason.NotActivated,
            "disabled" => LicenseReason.Disabled,
            "expired" => LicenseReason.Expired,
            "wrong_version" => LicenseReason.WrongVersion,
            "no_launches" => LicenseReason.NoLaunches,
            "activation_limit" => LicenseReason.ActivationLimit,
            "no_seats" => LicenseReason.NoSeats,
            "tampered" => LicenseReason.Tampered,
            "vm_limit" => LicenseReason.VmLimit,
            _ => fallback,
        };

        LicenseState Judge(Saved s, string payload, string signature, bool offline, string? serverMessage)
        {
            if (!VerifySignature(payload, signature, o.PublicKeys)) return No(s, LicenseReason.BadSignature, offline, serverMessage);
            var lic = Decode(payload);
            if (lic == null) return No(s, LicenseReason.BadSignature, offline, serverMessage);
            LicenseState Out(LicenseReason why) => new LicenseState { Valid = why == LicenseReason.None, Reason = why, Offline = offline, Message = serverMessage, LicenseKey = s.LicenseKey, License = lic };
            if (lic.ProductId != o.ProductId) return Out(LicenseReason.WrongProduct);
            // A "no" from purple (suspended, expired) comes without an instance, so it's decided first.
            if (lic.Status == "disabled") return Out(LicenseReason.Disabled);
            if (!lic.Valid) return Out(ReasonFor(lic.ErrorCode, lic.Status == "expired" ? LicenseReason.Expired : LicenseReason.Server));
            if (lic.InstanceId == null || lic.InstanceId != s.InstanceId) return Out(LicenseReason.NotActivated);
            if (lic.Device != null && lic.Device != DeviceId) return Out(LicenseReason.WrongDevice);
            var t = now();
            var latest = s.LatestSeen ?? DateTimeOffset.MinValue;
            if (lic.CheckedAt is DateTimeOffset c && c > latest) latest = c;
            if (offline && t < latest - TimeSpan.FromDays(1)) return Out(LicenseReason.ClockChanged);
            if (t > latest) { s.LatestSeen = t; Save(s); }
            if (offline && (lic.ValidUntil == null || t > lic.ValidUntil)) return Out(lic.LaunchLimit != null ? LicenseReason.NotActivated : LicenseReason.OfflineTooLong);
            return Out(LicenseReason.None);
        }

        /// <summary>Decide from the saved reply only, without the network.</summary>
        public LicenseState Status()
        {
            lock (gate)
            {
                var s = Load();
                if (s.LicenseKey == null && !(s.Trial && s.Payload != null)) return No(s, LicenseReason.NoLicense, true);
                if (s.Payload == null || s.Signature == null || s.InstanceId == null) return No(s, LicenseReason.NotActivated, true);
                return Judge(s, s.Payload, s.Signature, true, null);
            }
        }

        /// <summary>
        /// Offline activation, step 1: this computer's activation request, as text to save to a file. The person uploads it on
        /// their customer page from any computer that's online, and gets a license file back.
        /// </summary>
        public string OfflineRequest()
        {
            var sb = new StringBuilder("{\n  \"format\": \"purple-activation-request\",\n  \"v\": 1");
            sb.Append(",\n  \"product_id\": ").Append(Json.Quote(o.ProductId));
            sb.Append(",\n  \"fingerprint\": ").Append(Json.Quote(DeviceId));
            sb.Append(",\n  \"instance_name\": ").Append(Json.Quote(o.DeviceName ?? Environment.MachineName));
            sb.Append(",\n  \"app_version\": ").Append(Json.Quote(o.AppVersion));
            sb.Append(",\n  \"created_at\": ").Append(Json.Quote(now().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)));
            return sb.Append("\n}\n").ToString();
        }

        /// <summary>
        /// Offline activation, step 2: the text of the license file from the customer page. It's checked (signature, product,
        /// this computer) and, if it's good, saved like an online activation.
        /// </summary>
        public LicenseState ImportLicenseFile(string text)
        {
            lock (gate)
            {
                object? f = null;
                try { f = Json.Parse(text ?? ""); } catch { }
                string? key = Json.Str(f, "license_key"), inst = Json.Str(f, "instance_id"), payload = Json.Str(f, "payload"), sig = Json.Str(f, "signature");
                if (Json.Str(f, "format") != "purple-license" || Json.Num(f, "v") != 1 || key == null || inst == null || payload == null || sig == null)
                    return new LicenseState { Valid = false, Reason = LicenseReason.BadSignature, Offline = true, Message = "That isn't a purple license file." };
                var prev = Load();
                var s = new Saved { LicenseKey = key, InstanceId = inst, Payload = payload, Signature = sig, LatestSeen = prev.LatestSeen, Beta = prev.Beta, BetaAllowed = prev.BetaAllowed };
                var r = Judge(s, payload, sig, true, null);
                Save(r.Valid ? s : prev);
                return r;
            }
        }

        /// <summary>
        /// Start the free trial on this computer, or pick up the one it already has: a reinstall gets the same trial and end
        /// date. Check <c>License.Trial</c> and <c>License.ExpiresAt</c>. CheckAsync refreshes a saved trial; ActivateAsync with a
        /// key replaces it.
        /// </summary>
        public Task<LicenseState> StartTrialAsync(CancellationToken ct = default) => StartTrialCore(ct, null);

        async Task<LicenseState> StartTrialCore(CancellationToken ct, IDictionary<string, string>? extra)
        {
            var s = Load();
            if (s.LicenseKey != null) return extra != null ? await CheckOnce(ct, extra).ConfigureAwait(false) : await CheckAsync(ct).ConfigureAwait(false);
            var sb = new StringBuilder("{");
            sb.Append("\"product_id\":").Append(Json.Quote(o.ProductId));
            sb.Append(",\"fingerprint\":").Append(Json.Quote(DeviceId));
            sb.Append(",\"instance_name\":").Append(Json.Quote(o.DeviceName ?? Environment.MachineName));
            sb.Append(",\"app_version\":").Append(Json.Quote(o.AppVersion));
            if (o.VmCheck && VmReport() is string vm) sb.Append(",\"vm\":").Append(Json.Quote(vm));
            if (extra != null)
                foreach (var k in new[] { "nonce", "feature" })
                    if (extra.TryGetValue(k, out var v)) sb.Append(',').Append(Json.Quote(k)).Append(':').Append(Json.Quote(v));
            sb.Append('}');
            var (status, j) = await PostJson(Table.Trials, sb.ToString(), ct).ConfigureAwait(false);
            var block = Json.Obj(j, "purple");
            string? payload = Json.Str(block, "payload"), sig = Json.Str(block, "signature"), msg = Json.Str(j, "error");
            if (payload == null || sig == null)
            {
                if (s.Trial && s.Payload != null && (status == 0 || status >= 500)) return Status();
                return new LicenseState { Valid = false, Reason = ReasonFor(Json.Str(j, "error_code"), LicenseReason.Server), Offline = status == 0, Message = status == 0 ? Unreachable : msg };
            }
            lock (gate)
            {
                var t = new Saved { Trial = true, InstanceId = Decode(payload)?.InstanceId, Payload = payload, Signature = sig, LatestSeen = s.LatestSeen, Beta = s.Beta, BetaAllowed = s.BetaAllowed };
                var r = Judge(t, payload, sig, false, msg);
                if (r.License?.Trial == true) Save(t);
                return r;
            }
        }

        async Task<(int status, object? json)> PostJson(string path, string json, CancellationToken ct)
        {
            try
            {
                using (var content = new StringContent(json, Encoding.UTF8, "application/json"))
                using (var res = await http.PostAsync(o.ApiBase + path, content, ct).ConfigureAwait(false))
                {
                    var text = await res.Content.ReadAsStringAsync().ConfigureAwait(false);
                    try { return ((int)res.StatusCode, Json.Parse(text)); } catch { return (0, null); }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { return (0, null); }
        }

        async Task<(int status, object? json)> Call(string kind, Saved s, CancellationToken ct, long amount = 0, IDictionary<string, string>? extra = null)
        {
            var sb = new StringBuilder("{");
            sb.Append("\"license_key\":").Append(Json.Quote(s.LicenseKey ?? ""));
            sb.Append(",\"product_id\":").Append(Json.Quote(o.ProductId));
            sb.Append(",\"app_version\":").Append(Json.Quote(o.AppVersion));
            if (o.AppReleasedAt != null) sb.Append(",\"app_released_at\":").Append(Json.Quote(o.AppReleasedAt));
            if (kind == "activate")
            {
                sb.Append(",\"instance_name\":").Append(Json.Quote(o.DeviceName ?? Environment.MachineName));
                sb.Append(",\"fingerprint\":").Append(Json.Quote(DeviceId));
            }
            else sb.Append(",\"instance_id\":").Append(Json.Quote(s.InstanceId ?? ""));
            if (kind != "deactivate") sb.Append(",\"device_secret\":").Append(Json.Quote(DeviceSecret()));
            if (kind != "deactivate" && o.IntegrityCheck && IntegrityReport(o.CodeFile ?? DefaultCodeFile()) is string rep) sb.Append(",\"integrity\":").Append(Json.Quote(rep));
            if (kind != "deactivate" && o.VmCheck && VmReport() is string vm) sb.Append(",\"vm\":").Append(Json.Quote(vm));
            if (kind == "use") sb.Append(",\"amount\":").Append(Json.Quote(amount.ToString(CultureInfo.InvariantCulture)));
            if (extra != null) foreach (var e in extra) sb.Append(',').Append(Json.Quote(e.Key)).Append(':').Append(Json.Quote(e.Value));
            sb.Append('}');
            try
            {
                using (var content = new StringContent(sb.ToString(), Encoding.UTF8, "application/json"))
                using (var res = await http.PostAsync(o.ApiBase + Table.Licenses + kind, content, ct).ConfigureAwait(false))
                {
                    var text = await res.Content.ReadAsStringAsync().ConfigureAwait(false);
                    try { return ((int)res.StatusCode, Json.Parse(text)); } catch { return (0, null); }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { return (0, null); }
        }

        const string Unreachable = "Couldn't reach the license server. Check your internet connection and try again.";

        /// <summary>Activate a key on this device (when the person enters it).</summary>
        public async Task<LicenseState> ActivateAsync(string licenseKey, CancellationToken ct = default) =>
            AfterCheck(await ActivateOnce(licenseKey, ct).ConfigureAwait(false), false);

        async Task<LicenseState> ActivateOnce(string licenseKey, CancellationToken ct, IDictionary<string, string>? extra = null)
        {
            var prev = Load();
            var s = new Saved { LicenseKey = (licenseKey ?? "").Trim(), LatestSeen = prev.LatestSeen, Beta = prev.Beta, BetaAllowed = prev.BetaAllowed };
            var (status, j) = await Call("activate", s, ct, 0, extra).ConfigureAwait(false);
            if (status == 0) return No(s, LicenseReason.Server, true, Unreachable);
            var block = Json.Obj(j, "purple");
            var payload = Json.Str(block, "payload");
            var sig = Json.Str(block, "signature");
            var msg = Json.Str(j, "error");
            if (!Json.True(j, "activated") || payload == null || sig == null)
            {
                var lic = payload != null ? Decode(payload) : null;
                var code = Json.Str(j, "error_code");
                var noSeats = code == "no_seats";
                var why = ReasonFor(code, status == 404 ? LicenseReason.NoLicense : lic?.Status == "expired" ? LicenseReason.Expired : lic?.Status == "disabled" ? LicenseReason.Disabled : LicenseReason.Server);
                // Floating, all seats taken: keep the key, so the next check tries for a seat again.
                if (noSeats) lock (gate) { s.Floating = true; Save(s); }
                // Otherwise keep whatever worked before: a wrong key typed later shouldn't sign anyone out.
                var r = No(s, why, false, msg, lic);
                r.RegistrationUrl = Json.Str(Json.Obj(j, "registration"), "url");
                r.ErrorCode = code;
                return r;
            }
            lock (gate)
            {
                s.InstanceId = Json.Str(Json.Obj(j, "instance"), "id") ?? Decode(payload)?.InstanceId;
                s.Payload = payload; s.Signature = sig;
                s.Floating = Decode(payload)?.Floating == true;
                Save(s);
                return Judge(s, payload, sig, false, msg);
            }
        }

        /// <summary>Check with purple, or from the saved reply when purple can't be reached (at launch).</summary>
        public async Task<LicenseState> CheckAsync(CancellationToken ct = default) =>
            AfterCheck(await CheckOnce(ct).ConfigureAwait(false), false);

        async Task<LicenseState> CheckOnce(CancellationToken ct, IDictionary<string, string>? extra = null)
        {
            var s = Load();
            // Business deployment: a key IT set wins, and is activated silently the first time it's seen. If it doesn't
            // work, the key the app already has carries on.
            var managed = ManagedKey();
            if (managed != null && managed != s.LicenseKey)
            {
                var r = await ActivateOnce(managed, ct, extra).ConfigureAwait(false);
                if (r.Valid || s.LicenseKey == null) return r;
                s = Load();
            }
            if (s.LicenseKey == null && s.Trial) return await StartTrialCore(ct, extra).ConfigureAwait(false);
            if (s.LicenseKey != null && s.InstanceId == null && s.Floating) return await ActivateOnce(s.LicenseKey, ct, extra).ConfigureAwait(false);
            if (s.LicenseKey == null || s.InstanceId == null) return Status();
            var (status, j) = await Call("validate", s, ct, 0, extra).ConfigureAwait(false);
            if (status == 0 || status >= 500) return Status();
            var block = Json.Obj(j, "purple");
            var payload = Json.Str(block, "payload");
            var sig = Json.Str(block, "signature");
            var msg = Json.Str(j, "error");
            // Floating: this copy's seat was freed (by the buyer, or after it stopped checking in). Take one again.
            var wasFloating = s.Floating || (s.Payload != null && Decode(s.Payload)?.Floating == true);
            var code = Json.Str(j, "error_code");
            var instanceGone = code == "instance_not_found" || (code == null && msg != null && msg.Contains("instance"));
            if (wasFloating && status == 404 && instanceGone) return await ActivateOnce(s.LicenseKey, ct, extra).ConfigureAwait(false);
            if (code == "no_seats") { var n = No(s, LicenseReason.NoSeats, false, msg, payload != null ? Decode(payload) : null); n.ErrorCode = code; return n; }
            lock (gate)
            {
                if (status == 404)
                {
                    // The key or this device's activation no longer exists (deleted, or deactivated from the dashboard).
                    s.Payload = null; s.Signature = null;
                    if (instanceGone) s.InstanceId = null;
                    Save(s);
                    var gone = No(s, instanceGone ? LicenseReason.NotActivated : LicenseReason.NoLicense, false, msg);
                    gone.ErrorCode = code;
                    return gone;
                }
                if (payload == null || sig == null) return Status();
                s.Payload = payload; s.Signature = sig;
                var signed = VerifySignature(payload, sig, o.PublicKeys) ? Decode(payload) : null;
                if (signed != null && (signed.Valid || Array.IndexOf(KeptRefusals, code ?? signed.ErrorCode ?? "") >= 0)) Save(s);
                var state = Judge(s, payload, sig, false, msg);
                state.ErrorCode = code;
                return state;
            }
        }

        /// <summary>Floating keys: keep checking in while the seat is held, and raise StateChanged when the answer changes.</summary>
        LicenseState AfterCheck(LicenseState state, bool automatic)
        {
            Stop();
            var changed = lastValid != null && lastValid != state.Valid;
            lastValid = state.Valid;
            if (automatic && changed) { try { StateChanged?.Invoke(state); } catch { } }
            var floating = state.License?.Floating == true || Load().Floating;
            if (floating && state.LicenseKey != null && o.Heartbeat && (state.Valid || state.Reason == LicenseReason.NoSeats || state.Offline))
            {
                // Check in on purple's schedule. While all seats are taken, or purple can't be reached, try again every minute.
                var every = state.Valid && !state.Offline ? Math.Max(60, state.License?.HeartbeatSeconds ?? 600) : 60;
                timer = new Timer(_ => { _ = Beat(); }, null, TimeSpan.FromSeconds(every), System.Threading.Timeout.InfiniteTimeSpan);
            }
            return state;
        }

        async Task Beat()
        {
            try { AfterCheck(await CheckOnce(CancellationToken.None).ConfigureAwait(false), true); } catch { }
        }

        /// <summary>Stop automatic check-ins without giving the seat back.</summary>
        public void Stop() { var t = Interlocked.Exchange(ref timer, null); t?.Dispose(); }

        /// <summary>
        /// Floating keys: give this copy's seat back now, keeping the key, so another computer can use it. Call it when the app
        /// quits (for example in FormClosing or Application.Exit). The next CheckAsync takes a seat again. Does nothing for other keys.
        /// </summary>
        public async Task<(bool ok, string? message)> ReleaseAsync(CancellationToken ct = default)
        {
            Stop();
            var s = Load();
            var lic = s.Payload != null ? Decode(s.Payload) : null;
            if (lic?.Floating != true || s.LicenseKey == null || s.InstanceId == null) return (true, null);
            var (status, j) = await Call("deactivate", s, ct).ConfigureAwait(false);
            if (status == 0) return (false, "Couldn't reach the license server. The seat comes back on its own in a few minutes.");
            var ok = Json.True(j, "deactivated") || status == 404;
            if (ok) lock (gate) { s.InstanceId = null; s.Payload = null; s.Signature = null; s.Floating = true; Save(s); }
            return (ok, ok ? null : Json.Str(j, "error"));
        }

        /// <summary>Free this device's seat and forget the key. Message says why, if it fails.</summary>
        public async Task<(bool ok, string? message)> DeactivateAsync(CancellationToken ct = default)
        {
            Stop();
            var s = Load();
            if (s.LicenseKey == null || s.InstanceId == null) { Forget(); return (true, null); }
            var (status, j) = await Call("deactivate", s, ct).ConfigureAwait(false);
            if (status == 0) return (false, Unreachable);
            var ok = Json.True(j, "deactivated") || status == 404;
            if (ok) Forget();
            return (ok, ok ? null : Json.Str(j, "error"));
        }

        /// <summary>Forget the key on this device without telling purple.</summary>
        public void Forget() { lock (gate) { var s = Load(); Save(new Saved { Beta = s.Beta, BetaAllowed = s.BetaAllowed }); } }

        // ---------------------------------------------------------------------------------------------------------
        // Updates

        /// <summary>The app's Beta toggle. Saved on this device.</summary>
        public bool Beta { get => Load().Beta; set { lock (gate) { var s = Load(); s.Beta = value; Save(s); } } }
        /// <summary>From the last update check: whether to show the Beta toggle. null before the first check.</summary>
        public bool? BetaAllowed => Load().BetaAllowed;

        static string ThisPlatform() => RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "windows" : RuntimeInformation.IsOSPlatform(OSPlatform.OSX) ? "mac" : "linux";
        static string ThisArch() => RuntimeInformation.OSArchitecture switch { Architecture.Arm64 => "arm64", Architecture.X64 => "x64", Architecture.X86 => "x86", _ => "" };

        public async Task<UpdateCheck> CheckForUpdatesAsync(bool? beta = null, string? platform = null, string? arch = null, CancellationToken ct = default)
        {
            var s = Load();
            var q = new List<string>
            {
                "product_id=" + Uri.EscapeDataString(o.ProductId), "version=" + Uri.EscapeDataString(o.AppVersion),
                "platform=" + Uri.EscapeDataString(platform ?? ThisPlatform()), "arch=" + Uri.EscapeDataString(arch ?? ThisArch()),
                "channel=" + ((beta ?? s.Beta) ? "beta" : "stable"),
            };
            var osv = Environment.OSVersion.Version;
            q.Add("os_version=" + osv.Major + "." + osv.Minor + (osv.Build > 0 ? "." + osv.Build : ""));
            if (s.LicenseKey != null) q.Add("license_key=" + Uri.EscapeDataString(s.LicenseKey));
            if (s.InstanceId != null) q.Add("instance_id=" + Uri.EscapeDataString(s.InstanceId));
            var r = new UpdateCheck { BetaAllowed = s.BetaAllowed ?? false };
            object? j;
            int status;
            try
            {
                using (var content = new StringContent(string.Join("&", q), Encoding.UTF8, "application/x-www-form-urlencoded"))
                using (var res = await http.PostAsync(o.ApiBase + Table.Updates, content, ct).ConfigureAwait(false))
                {
                    status = (int)res.StatusCode;
                    var text = await res.Content.ReadAsStringAsync().ConfigureAwait(false);
                    try { j = Json.Parse(text); } catch { r.Error = "The update server answered with HTTP " + status + "."; return r; }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { r.Error = "Couldn't reach the update server."; return r; }
            if (status != 200) { r.Error = Json.Str(j, "error") ?? "HTTP " + status; return r; }
            r.BetaAllowed = Json.True(j, "beta_allowed");
            if (s.BetaAllowed != r.BetaAllowed) lock (gate) { var t = Load(); t.BetaAllowed = r.BetaAllowed; Save(t); }
            r.Available = Json.True(j, "update_available");
            r.Channel = Json.Str(j, "channel") ?? "stable";
            var l = Json.Obj(j, "latest");
            if (l != null)
            {
                var u = new Update
                {
                    Version = Json.Str(l, "version") ?? "", Build = Json.Str(l, "build"), Channel = Json.Str(l, "channel") ?? "stable", ReleasedAt = Json.Str(l, "released_at"),
                    Notes = Json.Str(l, "notes") ?? "", NotesHtml = Json.Str(l, "notes_html") ?? "", Install = Json.Str(l, "install") ?? "in_app",
                    PageUrl = Json.Str(l, "page_url"), Critical = Json.True(l, "critical"),
                };
                var f = Json.Obj(l, "file");
                if (f != null) u.File = new UpdateFile
                {
                    Url = Json.Str(f, "url") ?? "", Filename = Json.Str(f, "filename") ?? "", Size = (long)(Json.Num(f, "size") ?? 0), Sha256 = Json.Str(f, "sha256") ?? "",
                    EdSignature = Json.Str(f, "ed_signature"), Platform = Json.Str(f, "platform"), Arch = Json.Str(f, "arch"), MinOs = Json.Str(f, "min_os"),
                };
                r.Update = u;
            }
            if (r.Update != null && CompareVersions(r.Update.Version, o.AppVersion) <= 0) r.Update = null;
            r.Available = r.Available && r.Update != null;
            var b = Json.Obj(j, "blocked");
            if (b != null && CompareVersions(Json.Str(b, "version") ?? "", o.AppVersion) > 0) { r.BlockedVersion = Json.Str(b, "version"); r.BlockedMessage = Json.Str(b, "message"); }
            return r;
        }

        public static int CompareVersions(string a, string b)
        {
            var (am, ap) = SplitVersion(a);
            var (bm, bp) = SplitVersion(b);
            for (var i = 0; i < Math.Max(am.Length, bm.Length); i++)
            {
                var d = VersionPart(i < am.Length ? am[i] : "0", i < bm.Length ? bm[i] : "0");
                if (d != 0) return d;
            }
            if (ap == null && bp == null) return 0;
            if (ap == null) return 1;
            if (bp == null) return -1;
            for (var i = 0; i < Math.Max(ap.Length, bp.Length); i++)
            {
                if (i >= ap.Length) return -1;
                if (i >= bp.Length) return 1;
                var d = VersionPart(ap[i], bp[i]);
                if (d != 0) return d;
            }
            return 0;
        }

        private static (string[] main, string[]? pre) SplitVersion(string? v)
        {
            var t = (v ?? "").Trim();
            if (t.StartsWith("v", StringComparison.OrdinalIgnoreCase)) t = t.Substring(1);
            var at = t.IndexOf('-');
            var main = at < 0 ? t : t.Substring(0, at);
            var pre = at < 0 ? "" : t.Substring(at + 1);
            var parts = main.Split('.', '+', '_');
            for (var i = 0; i < parts.Length; i++) parts[i] = parts[i].Trim();
            return (parts, pre.Length == 0 ? null : pre.Split('.'));
        }

        private static int VersionPart(string x, string y)
        {
            bool Digits(string s) { if (s.Length == 0) return false; foreach (var c in s) if (c < '0' || c > '9') return false; return true; }
            bool xn = Digits(x), yn = Digits(y);
            if (xn && yn)
            {
                string xt = x.TrimStart('0'), yt = y.TrimStart('0');
                if (xt.Length != yt.Length) return xt.Length < yt.Length ? -1 : 1;
                return Math.Sign(string.CompareOrdinal(xt, yt));
            }
            if (xn != yn) return xn ? 1 : -1;
            return Math.Sign(string.CompareOrdinal(x, y));
        }

        /// <summary>Downloads the update's file to <paramref name="path"/>, checking its SHA-256. Throws (and deletes the file) if it doesn't match.</summary>
        public async Task<string> DownloadUpdateAsync(Update update, string path, IProgress<long>? progress = null, CancellationToken ct = default)
        {
            if (update.File == null) throw new InvalidOperationException("purple: this update has no file to download; open its PageUrl instead.");
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            using (var res = await http.GetAsync(update.File.Url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
            {
                if (!res.IsSuccessStatusCode) throw new IOException("purple: the download failed (HTTP " + (int)res.StatusCode + ").");
                using (var sha = SHA256.Create())
                using (var input = await res.Content.ReadAsStreamAsync().ConfigureAwait(false))
                {
                    using (var output = File.Create(path))
                    {
                        var buf = new byte[81920];
                        long got = 0;
                        int n;
                        while ((n = await input.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false)) > 0)
                        {
                            sha.TransformBlock(buf, 0, n, null, 0);
                            await output.WriteAsync(buf, 0, n, ct).ConfigureAwait(false);
                            got += n;
                            progress?.Report(got);
                        }
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    if (!string.Equals(Hex(sha.Hash!), update.File.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        File.Delete(path);
                        throw new IOException("purple: the downloaded file doesn't match its checksum, so it was deleted. Try again.");
                    }
                }
            }
            return path;
        }
    }
}

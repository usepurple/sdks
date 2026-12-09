// A copy of dotnet/src/Purple (the .NET SDK), so Unity gets the same code. Change it there, not here.
// Business deployment: a license key set by IT, and the company's proxy. The same rules as every purple SDK.
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;

namespace UsePurple
{
    public sealed partial class PurpleClient
    {
        /// <summary>
        /// The license key IT set for this app on this computer, or null. The first of: the Mac's managed preferences (a
        /// configuration profile for <paramref name="bundleId"/>, key LicenseKey); Windows' HKLM, then HKCU,
        /// SOFTWARE\Policies\&lt;vendor&gt;\&lt;appName&gt;, value LicenseKey; the PURPLE_LICENSE_KEY environment variable;
        /// a &lt;productId&gt;.license-key file in <paramref name="stateDir"/>, then in /etc/purple (Mac and Linux) or
        /// %ProgramData%\purple (Windows).
        /// </summary>
        public static string? ManagedLicenseKey(string productId, string? bundleId = null, string? vendor = null, string? appName = null, string? stateDir = null)
        {
            string? k;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                var bundle = bundleId ?? OwnBundleId();
                if (bundle != null && (k = MacManaged(bundle)) != null) return k;
            }
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && !string.IsNullOrEmpty(vendor) && !string.IsNullOrEmpty(appName))
            {
                foreach (var hive in new[] { "HKLM", "HKCU" })
                    if ((k = Clean(RegValue($"{hive}\\SOFTWARE\\Policies\\{vendor}\\{appName}", "LicenseKey"))) != null) return k;
            }
            if ((k = Clean(Environment.GetEnvironmentVariable("PURPLE_LICENSE_KEY"))) != null) return k;
            var safe = new StringBuilder();
            foreach (var c in productId) safe.Append(char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_' ? c : '_');
            var name = safe + ".license-key";
            var system = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "purple")
                : "/etc/purple";
            foreach (var dir in new[] { stateDir, system })
            {
                if (string.IsNullOrEmpty(dir)) continue;
                try { if ((k = Clean(File.ReadAllText(Path.Combine(dir, name)))) != null) return k; } catch { }
            }
            return null;
        }

        /// <summary>The license key IT set for this app on this computer, or null. <see cref="CheckAsync"/> activates it silently.</summary>
        public string? ManagedKey()
        {
            if (!o.ManagedKey) return null;
            var dir = store is FileStore f ? Path.GetDirectoryName(f.Path) : Path.GetDirectoryName(DefaultPath(o.ProductId));
            return ManagedLicenseKey(o.ProductId, o.BundleId, o.Vendor, o.AppName, dir);
        }

        // A key: 4 to 200 characters, no spaces, after trimming.
        static string? Clean(string? s)
        {
            if (s == null) return null;
            s = s.Trim();
            if (s.Length < 4 || s.Length > 200) return null;
            foreach (var c in s) if (char.IsWhiteSpace(c)) return null;
            return s;
        }

        static string? RegValue(string key, string value)
        {
            try
            {
                var outp = Run("reg", $"query \"{key}\" /v {value}");
                foreach (var line in outp.Split('\n'))
                {
                    var parts = line.Trim().Split(new[] { "    " }, 3, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length == 3 && parts[0].Trim() == value && parts[1].Trim().StartsWith("REG_", StringComparison.Ordinal)) return parts[2];
                }
            }
            catch { }
            return null;
        }

        // The bundle ID of the .app this program runs in: Contents/Info.plist next to Contents/MacOS.
        static string? OwnBundleId()
        {
            try
            {
                var dir = new DirectoryInfo(AppContext.BaseDirectory);
                for (var d = dir; d != null; d = d.Parent)
                {
                    var plist = Path.Combine(d.FullName, "Info.plist");
                    if (d.Name == "Contents" && File.Exists(plist)) return Clean(Run("/usr/bin/plutil", $"-extract CFBundleIdentifier raw -o - \"{plist}\""));
                }
            }
            catch { }
            return null;
        }

        static string? MacManaged(string bundle)
        {
            var user = Environment.UserName;
            foreach (var path in new[] { $"/Library/Managed Preferences/{user}/{bundle}.plist", $"/Library/Managed Preferences/{bundle}.plist" })
            {
                try
                {
                    if (!File.Exists(path) || path.Contains("\"")) continue;
                    var k = Clean(Run("/usr/bin/plutil", $"-extract LicenseKey raw -o - \"{path}\""));
                    if (k != null) return k;
                }
                catch { }
            }
            return null;
        }

        // The HTTP handler for PurpleOptions.Proxy. Without one, .NET already uses HTTPS_PROXY and NO_PROXY, then the
        // computer's own setting (Windows Internet Options, Mac Network settings).
        static HttpMessageHandler HandlerFor(string? proxy)
        {
            var h = new HttpClientHandler();
            if (proxy == null) return h;
            if (proxy == "none") { h.UseProxy = false; return h; }
            var u = new Uri(proxy);
            var wp = new WebProxy(new Uri(u.GetLeftPart(UriPartial.Authority)));
            if (!string.IsNullOrEmpty(u.UserInfo))
            {
                var parts = u.UserInfo.Split(new[] { ':' }, 2);
                wp.Credentials = new NetworkCredential(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
            }
            h.Proxy = wp;
            h.UseProxy = true;
            return h;
        }
    }
}

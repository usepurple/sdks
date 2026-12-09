//! Business deployment: a license key set by IT, and the computer's proxy. The same rules as every purple SDK.
use std::path::{Path, PathBuf};
use std::process::Command;

fn clean(v: &str) -> Option<String> {
    let t = v.trim();
    (t.len() >= 4 && t.len() <= 200 && !t.chars().any(char::is_whitespace)).then(|| t.to_string())
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Where IT can set the key for an app.
#[derive(Debug, Clone, Default)]
pub struct ManagedKeyPlaces<'a> {
    pub product_id: &'a str,
    /// Mac: the app's bundle ID, whose managed preferences (a configuration profile) can set LicenseKey.
    pub bundle_id: Option<&'a str>,
    /// Windows: HKLM\SOFTWARE\Policies\<vendor>\<app_name>, value LicenseKey (then the same under HKCU).
    pub vendor: Option<&'a str>,
    pub app_name: Option<&'a str>,
    /// The folder the saved state is in: a <product_id>.license-key file there counts.
    pub state_dir: Option<&'a Path>,
}

/// The license key IT set for this app on this computer, or None. The first of: the Mac's managed preferences;
/// Windows' HKLM, then HKCU, policy value; the PURPLE_LICENSE_KEY environment variable; a <product_id>.license-key file
/// next to the saved state, then in /etc/purple (Mac and Linux) or %ProgramData%\purple (Windows).
pub fn managed_license_key(p: &ManagedKeyPlaces) -> Option<String> {
    if cfg!(target_os = "macos") {
        if let Some(b) = p.bundle_id {
            let user = std::env::var("USER").unwrap_or_default();
            let mut places = Vec::new();
            if !user.is_empty() { places.push(format!("/Library/Managed Preferences/{user}/{b}.plist")); }
            places.push(format!("/Library/Managed Preferences/{b}.plist"));
            for f in places {
                if Path::new(&f).exists() {
                    if let Some(v) = run("/usr/bin/plutil", &["-extract", "LicenseKey", "raw", "-o", "-", &f]).and_then(|v| clean(&v)) { return Some(v); }
                }
            }
        }
    }
    if cfg!(windows) {
        if let (Some(v), Some(a)) = (p.vendor, p.app_name) {
            for hive in ["HKLM", "HKCU"] {
                let path = format!(r"{hive}\SOFTWARE\Policies\{v}\{a}");
                if let Some(out) = run("reg", &["query", &path, "/v", "LicenseKey"]) {
                    if let Some(line) = out.lines().find(|l| l.trim_start().starts_with("LicenseKey")) {
                        if let Some(k) = line.split_whitespace().last().and_then(clean) { return Some(k); }
                    }
                }
            }
        }
    }
    if let Some(v) = std::env::var("PURPLE_LICENSE_KEY").ok().and_then(|v| clean(&v)) { return Some(v); }
    let name: String = p.product_id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' { c } else { '_' }).collect();
    let system = if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("purple")
    } else {
        PathBuf::from("/etc/purple")
    };
    for dir in p.state_dir.map(Path::to_path_buf).into_iter().chain(std::iter::once(system)) {
        if let Some(v) = std::fs::read_to_string(dir.join(format!("{name}.license-key"))).ok().and_then(|v| clean(&v)) { return Some(v); }
    }
    None
}

fn bypassed(host: &str, no_proxy: &str) -> bool {
    no_proxy.split(|c: char| c == ',' || c.is_whitespace()).filter(|e| !e.is_empty()).any(|e| {
        if e == "*" { return true; }
        let d = e.trim_start_matches('*').trim_start_matches('.');
        let d = d.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(d).to_lowercase();
        host == d || host.ends_with(&format!(".{d}"))
    })
}

fn env(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))
}

fn system_proxy() -> Option<(String, String)> {
    if cfg!(windows) {
        let out = run("reg", &["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"])?;
        let val = |name: &str| out.lines().find(|l| l.trim_start().starts_with(name)).and_then(|l| l.split_whitespace().nth(2)).map(str::to_string);
        if val("ProxyEnable")? != "0x1" { return None; }
        let server = val("ProxyServer")?;
        let https = if server.contains('=') { server.split(';').find_map(|x| x.strip_prefix("https=")).map(str::to_string)? } else { server };
        let bypass = val("ProxyOverride").unwrap_or_default().replace(';', ",").replace("<local>", "");
        return Some((if https.contains("://") { https } else { format!("http://{https}") }, bypass));
    }
    if cfg!(target_os = "macos") {
        let out = run("/usr/sbin/scutil", &["--proxy"])?;
        let val = |name: &str| out.lines().find(|l| l.trim_start().starts_with(&format!("{name} :"))).and_then(|l| l.split(':').nth(1)).map(|v| v.trim().to_string());
        if val("HTTPSEnable")? != "1" { return None; }
        let host = val("HTTPSProxy")?;
        let port = val("HTTPSPort").unwrap_or_else(|| "8080".into());
        let ex = out.split("ExceptionsList").nth(1).and_then(|r| r.split('}').next()).unwrap_or("");
        let bypass = ex.lines().filter_map(|l| l.split_once(':').map(|(_, v)| v.trim().to_string())).filter(|v| !v.is_empty() && v != "<array> {").collect::<Vec<_>>().join(",");
        return Some((format!("http://{host}:{port}"), bypass));
    }
    None
}

/// The proxy to reach `url` through, or None to go direct: HTTPS_PROXY (or https_proxy, ALL_PROXY) unless NO_PROXY
/// covers the host, otherwise the computer's own proxy setting on Windows and Mac.
pub fn proxy_for(url: &str) -> Option<String> {
    let host = url.split("://").nth(1)?.split(['/', '?']).next()?.rsplit_once('@').map(|(_, h)| h).unwrap_or_else(|| url.split("://").nth(1).unwrap().split(['/', '?']).next().unwrap());
    let host = if host.starts_with('[') { host.split(']').next().unwrap_or(host).trim_start_matches('[') } else { host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host) }.to_lowercase();
    if host == "localhost" || host == "127.0.0.1" || host == "::1" { return None; }
    if let Some(p) = env(&["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]) {
        return (!bypassed(&host, &env(&["NO_PROXY", "no_proxy"]).unwrap_or_default())).then_some(p);
    }
    static SYSTEM: std::sync::OnceLock<Option<(String, String)>> = std::sync::OnceLock::new();
    let (p, bypass) = SYSTEM.get_or_init(system_proxy).as_ref()?;
    (!bypassed(&host, bypass)).then(|| p.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_proxy_rules() {
        assert!(bypassed("internal.corp", "internal.corp,.svc.local"));
        assert!(bypassed("a.internal.corp", "internal.corp"));
        assert!(!bypassed("notinternal.corp", "internal.corp"));
        assert!(bypassed("x.svc.local", "*.svc.local"));
        assert!(bypassed("anything", "*"));
        assert!(bypassed("api.example.com", "api.example.com:443"));
    }
}

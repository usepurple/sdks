//! purple licensing for Rust apps, Tauri apps and command-line tools: activation, offline checks with signed replies,
//! free trials, floating seats, offline activation, update checks and a Beta toggle. Pure Rust (rustls for HTTPS,
//! ed25519-dalek for signatures), and it behaves exactly like every other purple SDK.
//!
//! ```no_run
//! use usepurple::{Config, Purple};
//!
//! # fn show_license_window(_: &Option<usepurple::Reason>, _: &Option<String>) {}
//! # fn main() -> Result<(), usepurple::Error> {
//! let purple = Purple::new(Config::new("prod_...", ["YOUR_PUBLIC_KEY"], "2.4.0"))?;
//! let state = purple.check();                    // at launch: online if possible, the saved reply if not
//! if !state.valid { show_license_window(&state.reason, &state.message); }
//! # Ok(()) }
//! ```
//!
//! Calls block (run them off your UI thread). With the `tokio` feature every call also has an `_async` version.
//! Nothing panics or errors for an ordinary "no" (a wrong key, no network, an expired license): it's all in the
//! returned [`LicenseState`].

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod business;
pub use business::{managed_license_key, proxy_for, ManagedKeyPlaces};

/// This crate's version, sent to purple in the User-Agent.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
fn reveal(hex: &str) -> String {
    const K: [u8; 16] = [0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15];
    let b: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0) ^ K[i % K.len()] ^ ((i * 47) & 0xff) as u8)
        .collect();
    String::from_utf8_lossy(&b).into_owned()
}

fn table(i: usize) -> &'static str {
    static T: OnceLock<[String; 6]> = OnceLock::new();
    &T.get_or_init(|| [
        reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f"),
        reveal("74b8c8abec5036a287bf9e06df"),
        reveal("74b8c8abf44b3ca685bfd40684387ea0"),
        reveal("74b8c8abf54931a69da988"),
        reveal("2bbb8bf4ec5c78a38cba921695747ae591"),
        reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa"),
    ])[i]
}
const DAY_MS: i64 = 86_400_000;
const UNREACHABLE: &str = "Couldn't reach the license server. Check your internet connection and try again.";

// ---------------------------------------------------------------------------------------------------------------------
// Answers

/// Why a license isn't valid. The same reasons, with the same names, as every purple SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    NoLicense,
    NotActivated,
    Expired,
    Disabled,
    WrongProduct,
    WrongDevice,
    OfflineTooLong,
    ClockChanged,
    BadSignature,
    NoSeats,
    WrongVersion,
    NoLaunches,
    /// This copy of the app was modified (its code signature is broken or someone else signed it).
    Tampered,
    VmLimit,
    ActivationLimit,
    Server,
}

impl Reason {
    /// The name every purple SDK uses: "no_license", "offline_too_long" and so on.
    pub fn as_str(&self) -> &'static str {
        match self {
            Reason::NoLicense => "no_license",
            Reason::NotActivated => "not_activated",
            Reason::Expired => "expired",
            Reason::Disabled => "disabled",
            Reason::WrongProduct => "wrong_product",
            Reason::WrongDevice => "wrong_device",
            Reason::OfflineTooLong => "offline_too_long",
            Reason::ClockChanged => "clock_changed",
            Reason::BadSignature => "bad_signature",
            Reason::NoSeats => "no_seats",
            Reason::WrongVersion => "wrong_version",
            Reason::NoLaunches => "no_launches",
            Reason::ActivationLimit => "activation_limit",
            Reason::Tampered => "tampered",
            Reason::VmLimit => "vm_limit",
            Reason::Server => "server",
        }
    }

    /// The reason for a refusal purple explained with a stable error code.
    fn from_code(code: Option<&str>, fallback: Reason) -> Reason {
        match code {
            Some("key_not_found") => Reason::NoLicense,
            Some("instance_not_found") => Reason::NotActivated,
            Some("disabled") => Reason::Disabled,
            Some("expired") => Reason::Expired,
            Some("wrong_version") => Reason::WrongVersion,
            Some("no_launches") => Reason::NoLaunches,
            Some("activation_limit") => Reason::ActivationLimit,
            Some("tampered") => Reason::Tampered,
            Some("vm_limit") => Reason::VmLimit,
            Some("no_seats") => Reason::NoSeats,
            _ => fallback,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
}

/// What purple signed about the license. Every field, including ones this version doesn't know yet, is in `raw`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct License {
    #[serde(deserialize_with = "null_as_default")]
    pub license_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub product_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub tier_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub tier: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub features: Vec<String>,
    /// active, inactive, expired or disabled.
    #[serde(deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(deserialize_with = "null_as_default")]
    pub valid: bool,
    pub instance_id: Option<String>,
    pub device: Option<String>,
    /// None is unlimited.
    pub activation_limit: Option<u64>,
    #[serde(deserialize_with = "null_as_default")]
    pub activation_usage: u64,
    #[serde(deserialize_with = "null_as_default")]
    pub registered: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub registration_required: bool,
    pub expires_at: Option<String>,
    pub subscription_status: Option<String>,
    pub paid_through: Option<String>,
    pub version_major: Option<u64>,
    pub version_major_max: Option<u64>,
    pub keep_versions_released_before: Option<String>,
    pub launch_limit: Option<u64>,
    #[serde(deserialize_with = "null_as_default")]
    pub launches_used: u64,
    pub launches_left: Option<u64>,
    pub usage_limit: Option<u64>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub usage_used: u64,
    pub usage_left: Option<u64>,
    #[serde(default)]
    pub usage_period: Option<String>,
    #[serde(default)]
    pub usage_resets_at: Option<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub checked_at: String,
    #[serde(deserialize_with = "null_as_default")]
    pub valid_until: String,
    #[serde(deserialize_with = "null_as_default")]
    pub test_mode: bool,
    /// A free trial ([`Purple::start_trial`]), not a bought key. It ends at `expires_at`.
    #[serde(deserialize_with = "null_as_default")]
    pub trial: bool,
    /// A license file from offline activation.
    #[serde(deserialize_with = "null_as_default")]
    pub offline_activation: bool,
    /// A floating key: this reply holds a seat until `lease_expires_at`. Call [`Purple::check`] every
    /// `heartbeat_seconds` while the app runs, and [`Purple::release`] when it quits.
    #[serde(deserialize_with = "null_as_default")]
    pub floating: bool,
    pub lease_expires_at: Option<String>,
    pub heartbeat_seconds: Option<u64>,
    /// Set when purple refused the request this reply answers. Such a reply never grants anything: `valid` is false.
    pub error_code: Option<String>,
    pub bundle: Option<Bundle>,
    #[serde(skip)]
    pub raw: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Bundle {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub tier_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub tier: String,
}

const KEPT_REFUSALS: [&str; 6] = ["disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit"];

fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// The answer to every license call.
#[derive(Debug, Clone)]
pub struct LicenseState {
    /// Use the paid features.
    pub valid: bool,
    /// Why not, when `valid` is false.
    pub reason: Option<Reason>,
    /// purple's own words, to show the person.
    pub message: Option<String>,
    /// This answer came from the saved reply, not from purple just now.
    pub offline: bool,
    pub license: Option<License>,
    /// When the saved reply stops working without going online.
    pub valid_until: Option<SystemTime>,
    /// The key on this computer, if one was entered.
    pub license_key: Option<String>,
    /// Where to send the person if their key has to be registered first.
    pub registration_url: Option<String>,
    /// purple's stable code when it refused this request just now (key_not_found, instance_not_found, expired,
    /// wrong_version, no_seats, ...). The message may be reworded; these codes don't change.
    pub error_code: Option<String>,
}

impl LicenseState {
    fn no(reason: Reason, message: Option<String>, offline: bool, license_key: Option<String>) -> Self {
        LicenseState { valid: false, reason: Some(reason), message, offline, license: None, valid_until: None, license_key, registration_url: None, error_code: None }
    }
}

/// The answer to [`Purple::deactivate`] and [`Purple::release`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub limit: Option<u64>,
    pub used: u64,
    pub left: Option<u64>,
    pub resets_at: Option<SystemTime>,
}

#[derive(Debug, Clone)]
pub struct UsageResult {
    pub ok: bool,
    pub error_code: Option<String>,
    pub message: Option<String>,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    /// Why not, when `ok` is false.
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateFile {
    pub url: String,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    /// Sparkle's EdDSA signature, if the release has one.
    pub ed_signature: Option<String>,
    pub platform: Option<String>,
    pub arch: Option<String>,
    pub min_os: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Update {
    pub version: String,
    pub build: Option<String>,
    /// "stable" or "beta".
    pub channel: String,
    pub released_at: String,
    /// Markdown, and the same as HTML.
    pub notes: String,
    pub notes_html: String,
    /// "in_app": download and install it. "manual": open `page_url` or the file for the person.
    pub install: String,
    pub page_url: Option<String>,
    /// The person must update before using the app again.
    pub critical: bool,
    pub file: Option<UpdateFile>,
}

/// A newer version the key doesn't cover, with a message to show (for example, to renew).
#[derive(Debug, Clone)]
pub struct Blocked {
    pub version: String,
    pub reason: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct UpdateCheck {
    pub available: bool,
    pub update: Option<Update>,
    pub channel: String,
    /// Show the Beta toggle only when this is true.
    pub beta_allowed: bool,
    pub blocked: Option<Blocked>,
    /// Why the check failed, if it did.
    pub error: Option<String>,
}

/// A config purple can't start with, or an update download that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for Error {}

// ---------------------------------------------------------------------------------------------------------------------
// Saving

/// Where the key and the last signed reply are kept.
pub trait Store: Send + Sync {
    fn read(&self) -> Option<String>;
    fn write(&self, text: &str);
    fn remove(&self);
}

/// One JSON file, readable only by this user. The default is in the user's app-data folder.
#[derive(Debug, Clone)]
pub struct FileStore {
    pub path: PathBuf,
}

impl FileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self { FileStore { path: path.into() } }
}

impl Store for FileStore {
    fn read(&self) -> Option<String> { fs::read_to_string(&self.path).ok() }
    fn write(&self, text: &str) {
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = self.path.with_extension("json.tmp");
        if fs::write(&tmp, text).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::rename(&tmp, &self.path);
        }
    }
    fn remove(&self) { let _ = fs::remove_file(&self.path); }
}

/// Keeps everything in memory (tests, or apps that save state themselves).
#[derive(Debug, Default)]
pub struct MemoryStore {
    text: Mutex<Option<String>>,
}

impl MemoryStore {
    pub fn new() -> Self { Self::default() }
}

impl Store for MemoryStore {
    fn read(&self) -> Option<String> { self.text.lock().unwrap().clone() }
    fn write(&self, text: &str) { *self.text.lock().unwrap() = Some(text.to_string()); }
    fn remove(&self) { *self.text.lock().unwrap() = None; }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    v: u8,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    trial: bool,
    license_key: Option<String>,
    instance_id: Option<String>,
    payload: Option<String>,
    signature: Option<String>,
    latest_seen: Option<String>,
    beta: bool,
    beta_allowed: Option<bool>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    floating: bool,
    /// This copy's own secret (32 bytes, base64url), sent with each activation and check. Protected content is sealed with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    device_secret: Option<String>,
}

fn empty() -> Saved { Saved { v: 1, ..Default::default() } }

fn default_store_path(product_id: &str) -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let base = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| home.join("AppData").join("Roaming"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config"))
    };
    let name: String = product_id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' { c } else { '_' }).collect();
    base.join("purple").join(format!("{name}.json"))
}

// ---------------------------------------------------------------------------------------------------------------------
// Configuration

/// How to reach purple and what this app is. Make one with [`Config::new`], then change what you need.
#[derive(Clone)]
pub struct Config {
    /// From the product's page in the dashboard.
    pub product_id: String,
    /// Settings, Developers, Signing keys: base64 Ed25519 public keys, built into the app. More than one while rotating.
    pub public_keys: Vec<String>,
    /// This build's version, like "2.4.1".
    pub app_version: String,
    /// This build's release date (ISO), for keys that keep the versions released before they expired.
    pub app_released_at: Option<String>,
    /// Default <https://api.usepurple.dev>, or your own domain connected in Settings, Domain.
    pub api_base: String,
    /// Shown in the dashboard and on the customer page. Default the computer's name.
    pub device_name: String,
    /// Where to save the key and the last reply. Default a file in the user's app-data folder.
    pub store: Option<Arc<dyn Store>>,
    /// For tests: the raw machine id.
    pub machine_id: Option<String>,
    /// How long to wait for purple before using the saved reply. Default 10 seconds.
    pub timeout: Duration,
    /// For tests: the current time.
    pub clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>>,
    /// Business deployment: a key IT sets is used when the app has none, or a different one. Default true. See
    /// [`managed_license_key`] for where IT can set it.
    pub managed_key: bool,
    /// Tamper checks: send this app's code-signature report with each activation and check. Default true.
    pub integrity_check: bool,
    pub vm_check: bool,
    pub anti_debug: bool,
    /// Mac: the app's bundle ID, whose managed preferences (a configuration profile) can set LicenseKey.
    pub bundle_id: Option<String>,
    /// Windows: HKLM\SOFTWARE\Policies\<vendor>\<app_name>, whose LicenseKey value IT can set.
    pub vendor: Option<String>,
    pub app_name: Option<String>,
    /// The proxy: [`Proxy::System`] (default: HTTPS_PROXY and NO_PROXY, then the computer's setting on Windows and
    /// Mac), [`Proxy::None`], or [`Proxy::Url`].
    pub proxy: Proxy,
    state_dir: Option<PathBuf>,
}

/// Which proxy purple's requests go through.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Proxy {
    /// HTTPS_PROXY and NO_PROXY, then the computer's own proxy setting (Windows and Mac).
    #[default]
    System,
    /// Always connect directly.
    None,
    /// This proxy, like "http://proxy.corp:3128" (user:password@ if it needs one).
    Url(String),
}

impl Config {
    pub fn new<K: Into<String>>(product_id: impl Into<String>, public_keys: impl IntoIterator<Item = K>, app_version: impl Into<String>) -> Self {
        Config {
            product_id: product_id.into(),
            public_keys: public_keys.into_iter().map(Into::into).collect(),
            app_version: app_version.into(),
            app_released_at: None,
            api_base: table(0).to_string(),
            device_name: computer_name(),
            store: None,
            machine_id: None,
            timeout: Duration::from_secs(10),
            clock: None,
            managed_key: true,
            integrity_check: true,
            vm_check: true,
            anti_debug: false,
            bundle_id: None,
            vendor: None,
            app_name: None,
            proxy: Proxy::System,
            state_dir: None,
        }
    }
    /// Business deployment on a Mac: the app's bundle ID, whose managed preferences can set LicenseKey.
    pub fn bundle_id(mut self, id: impl Into<String>) -> Self { self.bundle_id = Some(id.into()); self }
    /// Business deployment on Windows: HKLM\SOFTWARE\Policies\<vendor>\<app_name>, value LicenseKey.
    pub fn policy(mut self, vendor: impl Into<String>, app_name: impl Into<String>) -> Self { self.vendor = Some(vendor.into()); self.app_name = Some(app_name.into()); self }
    /// Turn off reading a key set by IT.
    pub fn managed_key(mut self, on: bool) -> Self { self.managed_key = on; self }
    /// Tamper checks (on by default): send whether this app's code signature is intact, and who signed it.
    pub fn integrity_check(mut self, on: bool) -> Self { self.integrity_check = on; self }
    pub fn vm_check(mut self, on: bool) -> Self { self.vm_check = on; self }
    pub fn anti_debug(mut self, on: bool) -> Self { self.anti_debug = on; self }
    pub fn proxy(mut self, proxy: Proxy) -> Self { self.proxy = proxy; self }
    pub fn api_base(mut self, url: impl Into<String>) -> Self { self.api_base = url.into(); self }
    pub fn device_name(mut self, name: impl Into<String>) -> Self { self.device_name = name.into(); self }
    pub fn app_released_at(mut self, iso: impl Into<String>) -> Self { self.app_released_at = Some(iso.into()); self }
    /// Save to this file instead of the default.
    pub fn store_path(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        self.state_dir = path.parent().map(Path::to_path_buf);
        self.store = Some(Arc::new(FileStore::new(path)));
        self
    }
    pub fn store(mut self, store: impl Store + 'static) -> Self { self.store = Some(Arc::new(store)); self }
    pub fn timeout(mut self, timeout: Duration) -> Self { self.timeout = timeout; self }
    pub fn machine_id(mut self, id: impl Into<String>) -> Self { self.machine_id = Some(id.into()); self }
    pub fn clock(mut self, now: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self { self.clock = Some(Arc::new(now)); self }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config").field("product_id", &self.product_id).field("app_version", &self.app_version).field("api_base", &self.api_base).finish_non_exhaustive()
    }
}

fn computer_name() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() { return v.trim().to_string(); }
        }
    }
    for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(v) = fs::read_to_string(path) {
            if !v.trim().is_empty() { return v.trim().to_string(); }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("/usr/sbin/scutil").args(["--get", "ComputerName"]).output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !v.is_empty() { return v; }
    }
    "Computer".to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// Signatures, time and the device

fn b64url(s: &str) -> Option<Vec<u8>> {
    let t = s.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(t).ok().or_else(|| STANDARD_NO_PAD.decode(t).ok()).or_else(|| URL_SAFE.decode(s.trim()).ok())
}

/// True if `signature` (base64url) is a valid Ed25519 signature of `payload` by one of `public_keys` (base64, raw 32
/// bytes).
pub fn verify_signature<K: AsRef<str>>(payload: &str, signature: &str, public_keys: &[K]) -> bool {
    let Some(sig) = b64url(signature) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(sig.as_slice()) else { return false };
    let sig = Signature::from_bytes(&sig);
    public_keys.iter().any(|k| {
        let k = k.as_ref().trim();
        let raw = STANDARD.decode(k).ok().or_else(|| b64url(k));
        let Some(raw) = raw else { return false };
        let Ok(raw) = <[u8; 32]>::try_from(raw.as_slice()) else { return false };
        VerifyingKey::from_bytes(&raw).map(|key| key.verify(payload.as_bytes(), &sig).is_ok()).unwrap_or(false)
    })
}

pub fn is_strict_checkpoint(product_id: &str, app_version: &str, seed: &str, name: &str) -> bool {
    Sha256::digest(format!("{}{product_id}:{app_version}:{seed}:{name}", table(5)).as_bytes())[0] < 128
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn IsDebuggerPresent() -> i32;
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn CheckRemoteDebuggerPresent(process: *mut std::ffi::c_void, present: *mut i32) -> i32;
}

pub fn debugger_attached() -> bool {
    #[cfg(windows)]
    {
        let mut present = 0i32;
        unsafe { IsDebuggerPresent() != 0 || (CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0 && present != 0) }
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/bin/ps").args(["-o", "stat=", "-p", &std::process::id().to_string()]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains('X')).unwrap_or(false)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        fs::read_to_string("/proc/self/status").ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("TracerPid:")).map(|l| l["TracerPid:".len()..].trim() != "0"))
            .unwrap_or(false)
    }
}

/// The signed license inside a payload (base64url JSON).
/// Tamper checks: this app's own code signature as one short JSON string, worked out once per run.
/// {"os","signed","signer","sha256"}; signed is null when it can't be told (Linux, or the system tool is missing).
pub fn integrity_report() -> Option<String> {
    static MEMO: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    MEMO.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        let path = exe.to_string_lossy().to_string();
        let (mut signed, mut signer): (Option<bool>, Option<String>) = (None, None);
        if cfg!(target_os = "macos") {
            let target = path.find(".app/").map(|i| path[..i + 4].to_string()).unwrap_or_else(|| path.clone());
            if let Ok(v) = std::process::Command::new("/usr/bin/codesign").args(["--verify", "--strict", &target]).output() {
                signed = match v.status.code() { Some(0) => Some(true), Some(1) | Some(3) => Some(false), _ => None };
            }
            if signed == Some(true) {
                if let Ok(d) = std::process::Command::new("/usr/bin/codesign").args(["-dv", "--verbose=2", &target]).output() {
                    let text = format!("{}{}", String::from_utf8_lossy(&d.stderr), String::from_utf8_lossy(&d.stdout));
                    signer = text.lines().find_map(|l| l.strip_prefix("TeamIdentifier=")).map(|t| t.trim().to_string()).filter(|t| t != "not set" && !t.is_empty());
                }
            }
        } else if cfg!(windows) {
            let q = path.replace('\'', "''");
            let cmd = format!("$s = Get-AuthenticodeSignature -LiteralPath '{q}'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject");
            if let Ok(r) = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &cmd]).output() {
                let out = String::from_utf8_lossy(&r.stdout).to_string();
                let mut lines = out.lines().map(str::trim);
                let status = lines.next().unwrap_or("");
                signed = match status { "Valid" | "NotTrusted" => Some(true), "NotSigned" | "HashMismatch" => Some(false), _ => None };
                if signed == Some(true) {
                    let subject = lines.next().unwrap_or("");
                    signer = subject.split(',').map(str::trim).find_map(|p| p.strip_prefix("CN=")).map(|c| c.trim_matches('"').to_string());
                }
            }
        }
        let sha256 = fs::read(&exe).ok().map(|b| Sha256::digest(&b).iter().map(|x| format!("{x:02x}")).collect::<String>());
        let os = if cfg!(target_os = "macos") { "darwin" } else if cfg!(windows) { "win32" } else { "linux" };
        Some(json!({ "v": 1, "os": os, "signed": signed, "signer": signer, "sha256": sha256 }).to_string())
    }).clone()
}

const VM_PATTERNS: [(&[&str], &str); 15] = [
    (&[" vmware"], "vmware"),
    (&[" virtualbox", " innotek"], "virtualbox"),
    (&[" parallels"], "parallels"),
    (&[" qemu"], "qemu"),
    (&[" kvm "], "kvm"),
    (&[" xen ", " hvm domu "], "xen"),
    (&[" bochs"], "bochs"),
    (&[" bhyve"], "bhyve"),
    (&[" virtualmac"], "apple"),
    (&[" microsoft corporation virtual machine "], "hyperv"),
    (&[" amazon ec2 "], "amazon"),
    (&[" google compute engine "], "google"),
    (&[" digitalocean"], "digitalocean"),
    (&[" openstack"], "openstack"),
    (&[" goldfish ", " ranchu ", " sdk gphone"], "android_emulator"),
];

pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn split(v: &str) -> (Vec<String>, Option<Vec<String>>) {
        let t = v.trim();
        let t = t.strip_prefix('v').or_else(|| t.strip_prefix('V')).unwrap_or(t);
        let (main, pre) = match t.split_once('-') { Some((m, p)) => (m, p), None => (t, "") };
        let main = main.split(['.', '+', '_']).map(|x| x.trim().to_string()).collect();
        (main, if pre.is_empty() { None } else { Some(pre.split('.').map(str::to_string).collect()) })
    }
    fn part(x: &str, y: &str) -> Ordering {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
        match (digits(x), digits(y)) {
            (true, true) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then_with(|| x.cmp(y))
            }
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => x.cmp(y),
        }
    }
    let ((am, ap), (bm, bp)) = (split(a), split(b));
    for i in 0..am.len().max(bm.len()) {
        let d = part(am.get(i).map_or("0", String::as_str), bm.get(i).map_or("0", String::as_str));
        if d != Ordering::Equal { return d; }
    }
    match (ap, bp) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(ap), Some(bp)) => {
            for i in 0..ap.len().max(bp.len()) {
                let (Some(x), Some(y)) = (ap.get(i), bp.get(i)) else { return if ap.len() <= i { Ordering::Less } else { Ordering::Greater } };
                let d = part(x, y);
                if d != Ordering::Equal { return d; }
            }
            Ordering::Equal
        }
    }
}

pub fn vm_classify(vendor: &str, product: &str, hypervisor: bool) -> String {
    let cleaned: String = format!("{vendor} {product}").to_lowercase().chars().map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { ' ' }).collect();
    let text = format!(" {} ", cleaned.split_whitespace().collect::<Vec<_>>().join(" "));
    for (needles, name) in VM_PATTERNS {
        if needles.iter().any(|n| text.contains(n)) { return name.to_string(); }
    }
    if hypervisor { "other".to_string() } else { String::new() }
}

fn vm_inputs() -> (String, String, bool) {
    let run = |cmd: &str, args: &[&str]| std::process::Command::new(cmd).args(args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if cfg!(target_os = "macos") {
        return (String::new(), run("/usr/sbin/sysctl", &["-n", "hw.model"]), run("/usr/sbin/sysctl", &["-n", "kern.hv_vmm_present"]) == "1");
    }
    if cfg!(windows) {
        let out = run("reg.exe", &["query", "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS"]);
        let value = |name: &str| out.lines().map(str::trim).find_map(|l| l.strip_prefix(name)?.trim_start().strip_prefix("REG_SZ").map(|v| v.trim().to_string())).unwrap_or_default();
        return (value("SystemManufacturer"), value("SystemProductName"), false);
    }
    let read = |p: &str| fs::read_to_string(p).map(|t| t.trim().to_string()).unwrap_or_default();
    let dmi = "/sys/class/dmi/id/";
    let vendor = [read(&format!("{dmi}sys_vendor")), read(&format!("{dmi}board_vendor")), read("/sys/hypervisor/type")].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
    let cpu = read("/proc/cpuinfo");
    let flags = cpu.lines().find(|l| l.starts_with("flags")).unwrap_or("");
    (vendor, read(&format!("{dmi}product_name")), format!(" {flags} ").contains(" hypervisor "))
}

pub fn vm_report() -> Option<String> {
    static MEMO: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    MEMO.get_or_init(|| {
        let (vendor, product, hypervisor) = vm_inputs();
        Some(vm_classify(&vendor, &product, hypervisor)).filter(|v| !v.is_empty())
    }).clone()
}

/// Opens protected content: ChaCha20-Poly1305 with the copy's secret, bound to its instance ID.
pub fn open_sealed(device_secret: &str, instance_id: &str, sealed: &Value) -> Result<String, Error> {
    let bad = || Error("purple: sealed values don't open".into());
    if sealed.get("alg").and_then(Value::as_str) != Some("chacha20-poly1305") { return Err(bad()); }
    let d = |v: Option<&Value>| v.and_then(Value::as_str).and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok());
    let key = URL_SAFE_NO_PAD.decode(device_secret.trim_end_matches('=')).map_err(|_| bad())?;
    let (Some(nonce), Some(data)) = (d(sealed.get("nonce")), d(sealed.get("data"))) else { return Err(bad()) };
    if key.len() != 32 || nonce.len() != 12 { return Err(bad()); }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let plain = cipher.decrypt(Nonce::from_slice(&nonce), Payload { msg: &data, aad: instance_id.as_bytes() }).map_err(|_| bad())?;
    String::from_utf8(plain).map_err(|_| bad())
}

pub fn decode_payload(payload: &str) -> Option<License> {
    let bytes = b64url(payload)?;
    let raw: Value = serde_json::from_slice(&bytes).ok()?;
    let mut lic: License = serde_json::from_value(raw.clone()).ok()?;
    lic.raw = raw;
    Some(lic)
}

/// The same on every purple SDK: hex SHA-256 of "purple-device-v1:{product_id}:{machine id}".
pub fn device_id_for(product_id: &str, machine_id: &str) -> String {
    let h = Sha256::digest(format!("{}{}:{}", table(4), product_id, machine_id.trim().to_lowercase()).as_bytes());
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// The machine's own id: the Mac's IOPlatformUUID, Windows' MachineGuid, or Linux's /etc/machine-id.
pub fn raw_machine_id() -> String {
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().find(|l| l.contains("\"IOPlatformUUID\"")) {
            if let Some(v) = line.split('"').nth(3) { return v.to_string(); }
        }
    }
    #[cfg(windows)]
    if let Ok(out) = std::process::Command::new("reg").args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().find(|l| l.contains("MachineGuid")) {
            if let Some(v) = line.split_whitespace().last() { return v.to_string(); }
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(v) = fs::read_to_string(p) {
            if !v.trim().is_empty() { return v.trim().to_string(); }
        }
    }
    format!("host:{}", computer_name())
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// Milliseconds since 1970 for an ISO 8601 UTC time like "2026-12-15T12:00:00.000Z" (offsets like +02:00 too).
fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 10 { return None; }
    let num = |a: usize, n: usize| -> Option<i64> { s.get(a..a + n)?.parse().ok() };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (mut h, mut mi, mut se, mut ms, mut off) = (0, 0, 0, 0i64, 0i64);
    if b.len() >= 19 {
        h = num(11, 2)?;
        mi = num(14, 2)?;
        se = num(17, 2)?;
        let mut i = 19;
        if b.get(i) == Some(&b'.') {
            let start = i + 1;
            i = start;
            while i < b.len() && b[i].is_ascii_digit() { i += 1; }
            let frac = &s[start..i];
            let three = format!("{:0<3}", &frac[..frac.len().min(3)]);
            ms = three.parse().ok()?;
        }
        match b.get(i) {
            Some(b'+') | Some(b'-') => {
                let sign = if b[i] == b'-' { -1 } else { 1 };
                let oh: i64 = s.get(i + 1..i + 3)?.parse().ok()?;
                let om: i64 = s.get(i + 4..i + 6).and_then(|x| x.parse().ok()).unwrap_or(0);
                off = sign * (oh * 60 + om) * 60_000;
            }
            _ => {}
        }
    }
    Some((days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se) * 1000 + ms - off)
}

fn format_time(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, d, rem / 3_600_000, rem / 60_000 % 60, rem / 1000 % 60, rem % 1000)
}

fn to_ms(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    }
}

fn from_ms(ms: i64) -> SystemTime {
    if ms >= 0 { UNIX_EPOCH + Duration::from_millis(ms as u64) } else { UNIX_EPOCH - Duration::from_millis((-ms) as u64) }
}

// ---------------------------------------------------------------------------------------------------------------------
// The client

/// An HTTP agent that reaches `url` through the configured proxy.
fn agent_for(cfg: &Config, url: &str, timeout: Option<Duration>) -> Result<ureq::Agent, Error> {
    let mut b = ureq::AgentBuilder::new().user_agent(&format!("purple-rust/{VERSION}"));
    if let Some(t) = timeout { b = b.timeout(t); }
    let proxy = match &cfg.proxy {
        Proxy::None => None,
        Proxy::Url(u) => Some(u.clone()),
        Proxy::System => proxy_for(url),
    };
    if let Some(p) = proxy {
        b = b.proxy(ureq::Proxy::new(&p).map_err(|e| Error(format!("purple: the proxy {p} isn't usable ({e}).")))?);
    }
    Ok(b.build())
}

struct Inner {
    cfg: Config,
    store: Arc<dyn Store>,
    device: OnceLock<String>,
    agent: ureq::Agent,
    // Reads and writes of the saved state happen one at a time.
    lock: Mutex<()>,
    refresh: Mutex<(bool, i64)>,
}

enum Reply {
    Unreachable,
    Got(u16, Map<String, Value>),
}

/// purple for this app. Cheap to clone; clones share the same saved state.
#[derive(Clone)]
pub struct Purple {
    inner: Arc<Inner>,
}

impl fmt::Debug for Purple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("Purple").field("config", &self.inner.cfg).finish_non_exhaustive() }
}

fn s(v: &Map<String, Value>, k: &str) -> Option<String> { v.get(k).and_then(Value::as_str).map(str::to_string) }

impl Purple {
    /// Errors only for a config purple can't use: no product ID, no public key, a malformed public key or no app version.
    pub fn new(config: Config) -> Result<Purple, Error> {
        if config.product_id.trim().is_empty() { return Err(Error("purple: product_id is required.".into())); }
        if config.public_keys.iter().all(|k| k.trim().is_empty()) {
            return Err(Error("purple: add your public signing key (Settings, Developers) to public_keys.".into()));
        }
        if config.app_version.trim().is_empty() { return Err(Error("purple: app_version is required.".into())); }
        for k in &config.public_keys {
            let k = k.trim();
            let raw = STANDARD.decode(k).ok().or_else(|| b64url(k));
            if raw.map(|r| r.len()) != Some(32) {
                return Err(Error("purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys.".into()));
            }
        }
        let mut cfg = config;
        let base = cfg.api_base.trim_end_matches('/');
        cfg.api_base = base.strip_suffix("/v1").map_or(base, |b| b.trim_end_matches('/')).to_string();
        if cfg.store.is_none() {
            cfg.state_dir = default_store_path(&cfg.product_id).parent().map(Path::to_path_buf);
        }
        let store: Arc<dyn Store> = cfg.store.clone().unwrap_or_else(|| Arc::new(FileStore::new(default_store_path(&cfg.product_id))));
        let agent = agent_for(&cfg, &cfg.api_base, Some(cfg.timeout))?;
        Ok(Purple { inner: Arc::new(Inner { cfg, store, device: OnceLock::new(), agent, lock: Mutex::new(()), refresh: Mutex::new((false, 0)) }) })
    }

    pub fn config(&self) -> &Config { &self.inner.cfg }

    /// The license key IT set for this app on this computer (business deployment), or None.
    pub fn managed_key(&self) -> Option<String> {
        let c = &self.inner.cfg;
        if !c.managed_key { return None; }
        managed_license_key(&ManagedKeyPlaces {
            product_id: &c.product_id, bundle_id: c.bundle_id.as_deref(), vendor: c.vendor.as_deref(), app_name: c.app_name.as_deref(), state_dir: c.state_dir.as_deref(),
        })
    }

    /// This computer's fingerprint: 64 hex characters, the same in every purple SDK.
    pub fn device_id(&self) -> String {
        let c = &self.inner.cfg;
        self.inner.device.get_or_init(|| device_id_for(&c.product_id, &c.machine_id.clone().unwrap_or_else(raw_machine_id))).clone()
    }

    fn now_ms(&self) -> i64 { to_ms(self.inner.cfg.clock.as_ref().map(|f| f()).unwrap_or_else(SystemTime::now)) }

    fn load(&self) -> Saved {
        match self.inner.store.read().and_then(|t| serde_json::from_str::<Saved>(&t).ok()) {
            Some(s) if s.v == 1 => s,
            _ => empty(),
        }
    }

    fn save(&self, s: &Saved) {
        if let Ok(t) = serde_json::to_string(s) { self.inner.store.write(&t); }
    }

    fn post(&self, path: &str, body: Value) -> Reply {
        let url = format!("{}{}", self.inner.cfg.api_base, path);
        let res = self.inner.agent.post(&url).set("Accept", "application/json").send_json(body);
        let resp = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(_) => return Reply::Unreachable,
        };
        let status = resp.status();
        match resp.into_json::<Value>() {
            Ok(Value::Object(m)) => Reply::Got(status, m),
            _ => Reply::Unreachable,
        }
    }

    fn call(&self, kind: &str, st: &mut Saved) -> Reply { self.call_with(kind, st, None, &Map::new()) }

    fn call_with(&self, kind: &str, st: &mut Saved, amount: Option<i64>, extra: &Map<String, Value>) -> Reply {
        let c = &self.inner.cfg;
        let mut body = json!({ "license_key": st.license_key.clone().unwrap_or_default(), "product_id": c.product_id, "app_version": c.app_version });
        if let Some(r) = &c.app_released_at { body["app_released_at"] = json!(r); }
        if kind == "activate" {
            body["instance_name"] = json!(c.device_name);
            body["fingerprint"] = json!(self.device_id());
        } else {
            body["instance_id"] = json!(st.instance_id.clone().unwrap_or_default());
        }
        if kind != "deactivate" {
            if st.device_secret.is_none() {
                // Made once and kept with the saved state (written now, so it's never lost if this request fails).
                let mut b = [0u8; 32];
                OsRng.fill_bytes(&mut b);
                let secret = self.load().device_secret.unwrap_or_else(|| URL_SAFE_NO_PAD.encode(b));
                let mut stored = self.load();
                if stored.device_secret.is_none() { stored.device_secret = Some(secret.clone()); self.save(&stored); }
                st.device_secret = Some(secret);
            }
            body["device_secret"] = json!(st.device_secret);
            if c.integrity_check { if let Some(r) = integrity_report() { body["integrity"] = json!(r); } }
            if c.vm_check { if let Some(vm) = vm_report() { body["vm"] = json!(vm); } }
        }
        if let Some(a) = amount { body["amount"] = json!(a.to_string()); }
        for (k, v) in extra { body[k] = v.clone(); }
        self.post(&format!("{}{kind}", table(1)), body)
    }

    /// Decide from a signed payload. Also records the latest time seen (to notice a clock turned back).
    fn judge(&self, st: &mut Saved, payload: &str, signature: &str, offline: bool, message: Option<String>) -> LicenseState {
        let mut out = LicenseState { valid: false, reason: None, message, offline, license: None, valid_until: None, license_key: st.license_key.clone(), registration_url: None, error_code: None };
        if !verify_signature(payload, signature, &self.inner.cfg.public_keys) {
            out.reason = Some(Reason::BadSignature);
            return out;
        }
        let Some(lic) = decode_payload(payload) else {
            out.reason = Some(Reason::BadSignature);
            return out;
        };
        let valid_until = parse_time(&lic.valid_until);
        out.valid_until = valid_until.map(from_ms);
        let reason = (|| {
            if lic.product_id != self.inner.cfg.product_id { return Some(Reason::WrongProduct); }
            // A "no" from purple (suspended, expired) comes without an instance, so it's decided before the device checks.
            if lic.status == "disabled" { return Some(Reason::Disabled); }
            if !lic.valid {
                return Some(Reason::from_code(lic.error_code.as_deref(), if lic.status == "expired" { Reason::Expired } else { Reason::Server }));
            }
            if lic.instance_id.is_none() || lic.instance_id != st.instance_id { return Some(Reason::NotActivated); }
            if let Some(d) = &lic.device {
                if *d != self.device_id() { return Some(Reason::WrongDevice); }
            }
            let now = self.now_ms();
            let seen = st.latest_seen.as_deref().and_then(parse_time).unwrap_or(0);
            let latest = seen.max(parse_time(&lic.checked_at).unwrap_or(0));
            if offline && now < latest - DAY_MS { return Some(Reason::ClockChanged); }
            if now > latest {
                st.latest_seen = Some(format_time(now));
                self.save(st);
            }
            if offline && valid_until.map(|v| now > v).unwrap_or(true) {
                return Some(if lic.launch_limit.is_some() { Reason::NotActivated } else { Reason::OfflineTooLong });
            }
            None
        })();
        out.valid = reason.is_none();
        out.reason = reason;
        out.license = Some(lic);
        out
    }

    /// Protected content: values the seller set in purple, sent only to activated copies and sealed for this computer.
    /// Empty when the license isn't valid right now (offline checks included), or nothing is protected.
    pub fn protected_values(&self) -> std::collections::BTreeMap<String, String> {
        let st = self.status();
        let sealed = if st.valid { st.license.as_ref().and_then(|l| l.raw.get("protected").cloned()) } else { None };
        let saved = { let _g = self.inner.lock.lock().unwrap(); self.load() };
        let (Some(sealed), Some(secret), Some(inst)) = (sealed, saved.device_secret, saved.instance_id) else { return Default::default() };
        open_sealed(&secret, &inst, &sealed).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    /// One protected value by name.
    pub fn protected_value(&self, name: &str) -> Option<String> { self.protected_values().remove(name) }

    pub fn features(&self) -> Vec<String> {
        let st = self.status();
        if !st.valid { return Vec::new() }
        st.license.map(|l| l.features).unwrap_or_default()
    }

    pub fn has_feature(&self, code: &str) -> bool { self.features().iter().any(|f| f == code) }

    pub fn usage(&self) -> Usage {
        let Some(l) = self.status().license else { return Usage::default() };
        Usage { limit: l.usage_limit, used: l.usage_used, left: l.usage_left, resets_at: l.usage_resets_at.as_deref().and_then(parse_time).map(from_ms) }
    }

    pub fn bundle(&self) -> Option<Bundle> {
        self.status().license.and_then(|l| l.bundle).filter(|b| !b.id.is_empty())
    }

    pub fn record_usage(&self, amount: i64) -> Result<UsageResult, Error> {
        if amount == 0 || amount.abs() > 1_000_000 {
            return Err(Error("amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000".into()));
        }
        let g = self.inner.lock.lock().unwrap();
        let mut st = self.load();
        let fail = |code: &str, message: Option<String>| UsageResult { ok: false, error_code: Some(code.to_string()), message, usage: Usage::default() };
        if st.license_key.is_none() || st.instance_id.is_none() {
            drop(g);
            return Ok(UsageResult { usage: self.usage(), ..fail("not_activated", None) });
        }
        let j = match self.call_with("use", &mut st, Some(amount), &Map::new()) {
            Reply::Got(code, j) if code < 500 => j,
            _ => { drop(g); return Ok(UsageResult { usage: self.usage(), ..fail("unreachable", None) }); }
        };
        let block = j.get("purple").and_then(Value::as_object);
        if let (Some(payload), Some(sig)) = (block.and_then(|b| s(b, "payload")), block.and_then(|b| s(b, "signature"))) {
            let fresh = verify_signature(&payload, &sig, &self.inner.cfg.public_keys).then(|| decode_payload(&payload)).flatten();
            if fresh.is_some_and(|l| l.valid && l.instance_id == st.instance_id) {
                let mut now = self.load();
                now.payload = Some(payload);
                now.signature = Some(sig);
                self.save(&now);
            }
        }
        drop(g);
        let ok = j.get("used") == Some(&Value::Bool(true));
        let out = if ok { UsageResult { ok: true, error_code: None, message: None, usage: Usage::default() } } else { fail(s(&j, "error_code").as_deref().unwrap_or("server"), s(&j, "error")) };
        Ok(UsageResult { usage: self.usage(), ..out })
    }

    /// Decide from the saved reply only, without the network.
    pub fn status(&self) -> LicenseState {
        let _g = self.inner.lock.lock().unwrap();
        let mut st = self.load();
        if st.license_key.is_none() && !(st.trial && st.payload.is_some()) {
            return LicenseState::no(Reason::NoLicense, None, true, None);
        }
        let (Some(p), Some(sig), Some(_)) = (st.payload.clone(), st.signature.clone(), st.instance_id.clone()) else {
            return LicenseState::no(Reason::NotActivated, None, true, st.license_key.clone());
        };
        self.judge(&mut st, &p, &sig, true, None)
    }

    /// Activate a key on this computer. Call it when the person enters their key.
    pub fn activate(&self, license_key: &str) -> LicenseState {
        let _g = self.inner.lock.lock().unwrap();
        self.activate_once(license_key, &Map::new())
    }

    fn activate_once(&self, license_key: &str, extra: &Map<String, Value>) -> LicenseState {
        let key = license_key.trim().to_string();
        let prev = self.load();
        let mut st = prev.clone();
        st.license_key = Some(key.clone());
        let (status, j) = match self.call_with("activate", &mut st, None, extra) {
            Reply::Unreachable => return LicenseState::no(Reason::Server, Some(UNREACHABLE.into()), true, Some(key)),
            Reply::Got(code, j) => (code, j),
        };
        let block = j.get("purple").and_then(Value::as_object);
        let payload = block.and_then(|b| s(b, "payload"));
        let sig = block.and_then(|b| s(b, "signature"));
        let message = s(&j, "error");
        let code = s(&j, "error_code");
        let registration_url = j.get("registration").and_then(Value::as_object).and_then(|r| s(r, "url"));
        let (Some(payload), Some(sig), true) = (payload.clone(), sig, j.get("activated") == Some(&Value::Bool(true))) else {
            if code.as_deref() == Some("no_seats") {
                // Floating, all seats taken: keep the key, so the next check() tries for a seat again.
                let mut k = st.clone();
                k.instance_id = None;
                k.payload = None;
                k.signature = None;
                k.floating = true;
                k.trial = false;
                self.save(&k);
            } else if prev.license_key.is_some() && prev.payload.is_some() {
                // Keep whatever worked before (a wrong key typed later shouldn't sign anyone out).
                self.save(&prev);
            }
            let lic = payload.as_deref().and_then(decode_payload);
            let fallback = if status == 404 { Reason::NoLicense } else {
                match lic.as_ref().map(|l| l.status.as_str()) { Some("expired") => Reason::Expired, Some("disabled") => Reason::Disabled, _ => Reason::Server }
            };
            return LicenseState {
                valid: false, reason: Some(Reason::from_code(code.as_deref(), fallback)), message, offline: false, license: lic, valid_until: None,
                license_key: Some(key), registration_url, error_code: code,
            };
        };
        let decoded = decode_payload(&payload);
        st.instance_id = j.get("instance").and_then(Value::as_object).and_then(|i| s(i, "id")).or_else(|| decoded.as_ref().and_then(|l| l.instance_id.clone()));
        st.trial = false;
        st.payload = Some(payload.clone());
        st.signature = Some(sig.clone());
        st.floating = decoded.map(|l| l.floating).unwrap_or(false);
        self.save(&st);
        self.judge(&mut st, &payload, &sig, false, message)
    }

    /// Check the license: with purple when it can be reached, from the saved reply when it can't. Call it at launch,
    /// and for floating keys every `heartbeat_seconds` while the app runs.
    pub fn check(&self) -> LicenseState { self.check_with(&Map::new()) }

    fn check_with(&self, extra: &Map<String, Value>) -> LicenseState {
        let _g = self.inner.lock.lock().unwrap();
        let mut st = self.load();
        // Business deployment: a key IT set wins, and is activated silently the first time it's seen.
        if let Some(managed) = self.managed_key() {
            if st.license_key.as_deref() != Some(managed.as_str()) {
                let r = self.activate_once(&managed, extra);
                // If IT's key doesn't work, the key the app already has carries on.
                if r.valid || st.license_key.is_none() { return r; }
                st = self.load();
            }
        }
        if st.license_key.is_none() && st.trial {
            drop(_g);
            return self.start_trial_with(extra);
        }
        let Some(key) = st.license_key.clone() else { drop(_g); return self.status() };
        if st.instance_id.is_none() {
            if st.floating { return self.activate_once(&key, extra); }
            drop(_g);
            return self.status();
        }
        let (status, j) = match self.call_with("validate", &mut st, None, extra) {
            Reply::Got(code, j) if code < 500 => (code, j),
            _ => { drop(_g); return self.status(); }
        };
        let block = j.get("purple").and_then(Value::as_object);
        let payload = block.and_then(|b| s(b, "payload"));
        let sig = block.and_then(|b| s(b, "signature"));
        let message = s(&j, "error");
        let code = s(&j, "error_code");
        let was_floating = st.floating || st.payload.as_deref().and_then(decode_payload).map(|l| l.floating).unwrap_or(false);
        let gone = code.as_deref() == Some("instance_not_found") || (code.is_none() && message.as_deref().map(|m| m.contains("instance")).unwrap_or(false));
        // Floating: this copy's seat was freed (by the buyer, or after it stopped checking in). Take one again.
        if was_floating && status == 404 && gone { return self.activate_once(&key, extra); }
        if status == 404 {
            // The key or this computer's activation no longer exists (deleted, or deactivated from the dashboard).
            st.payload = None;
            st.signature = None;
            if gone { st.instance_id = None; }
            self.save(&st);
            let mut out = LicenseState::no(if gone { Reason::NotActivated } else { Reason::NoLicense }, message, false, Some(key));
            out.error_code = code;
            return out;
        }
        let (Some(payload), Some(sig)) = (payload, sig) else { drop(_g); return self.status() };
        if code.as_deref() == Some("no_seats") {
            let mut out = LicenseState::no(Reason::NoSeats, message, false, Some(key));
            out.license = decode_payload(&payload);
            out.error_code = code;
            return out;
        }
        st.payload = Some(payload.clone());
        st.signature = Some(sig.clone());
        let keep = verify_signature(&payload, &sig, &self.inner.cfg.public_keys)
            .then(|| decode_payload(&payload))
            .flatten()
            .is_some_and(|l| l.valid || KEPT_REFUSALS.contains(&code.as_deref().or(l.error_code.as_deref()).unwrap_or("")));
        if keep { self.save(&st); }
        let mut out = self.judge(&mut st, &payload, &sig, false, message);
        out.error_code = code;
        out
    }

    /// Start the free trial on this computer, or pick up the one it already has. A trial belongs to the computer:
    /// asking again (after a reinstall, say) gives back the same trial and end date. Activating a key replaces it.
    pub fn start_trial(&self) -> LicenseState { self.start_trial_with(&Map::new()) }

    fn start_trial_with(&self, extra: &Map<String, Value>) -> LicenseState {
        let _g = self.inner.lock.lock().unwrap();
        let st = self.load();
        if st.license_key.is_some() { drop(_g); return self.check_with(extra); }
        let c = &self.inner.cfg;
        let mut body = json!({ "product_id": c.product_id, "fingerprint": self.device_id(), "instance_name": c.device_name, "app_version": c.app_version });
        if c.vm_check { if let Some(vm) = vm_report() { body["vm"] = json!(vm); } }
        for k in ["nonce", "feature"] { if let Some(v) = extra.get(k) { body[k] = v.clone(); } }
        let (status, j) = match self.post(table(2), body) {
            Reply::Got(code, j) => (code, j),
            Reply::Unreachable => {
                drop(_g);
                return if st.trial { self.status() } else { LicenseState::no(Reason::Server, Some(UNREACHABLE.into()), true, None) };
            }
        };
        let block = j.get("purple").and_then(Value::as_object);
        let message = s(&j, "error");
        let (Some(payload), Some(sig)) = (block.and_then(|b| s(b, "payload")), block.and_then(|b| s(b, "signature"))) else {
            if status >= 500 && st.trial { drop(_g); return self.status(); }
            return LicenseState::no(Reason::from_code(j.get("error_code").and_then(Value::as_str), Reason::Server), message, false, None);
        };
        let mut t = Saved { trial: true, license_key: None, instance_id: decode_payload(&payload).and_then(|l| l.instance_id), payload: Some(payload.clone()), signature: Some(sig.clone()), ..st };
        let out = self.judge(&mut t, &payload, &sig, false, message);
        if out.license.as_ref().map(|l| l.trial).unwrap_or(false) { self.save(&t); }
        out
    }

    pub fn check_feature(&self, code: &str) -> bool {
        if code.is_empty() { return false; }
        let mut b = [0u8; 18];
        OsRng.fill_bytes(&mut b);
        let nonce = URL_SAFE_NO_PAD.encode(b);
        let mut extra = Map::new();
        extra.insert("feature".into(), json!(code));
        extra.insert("nonce".into(), json!(nonce));
        extra.insert("count_launch".into(), json!("false"));
        let st = self.check_with(&extra);
        let Some(lic) = st.license.as_ref().filter(|l| st.valid && l.features.iter().any(|f| f == code)) else { return false };
        st.offline || lic.raw.get("nonce").and_then(Value::as_str) == Some(nonce.as_str())
    }

    pub fn verify(&self, feature: Option<&str>) -> bool {
        let st = self.status();
        self.refresh_if_stale(&st);
        if !st.valid { return false; }
        match (feature, st.license.as_ref()) {
            (Some(f), Some(l)) => l.features.iter().any(|x| x == f),
            (Some(_), None) => false,
            _ => true,
        }
    }

    pub fn checkpoint(&self, name: &str, feature: Option<&str>) -> bool {
        if name.is_empty() || !self.verify(feature) { return false; }
        let c = &self.inner.cfg;
        let st = self.status();
        let seed = st.license.as_ref().and_then(|l| l.raw.get("check_seed")).and_then(Value::as_str).unwrap_or("");
        if !is_strict_checkpoint(&c.product_id, &c.app_version, seed, name) { return true; }
        if c.integrity_check && integrity_report().map(|r| r.contains("\"signed\":false")).unwrap_or(false) { return false; }
        !(c.anti_debug && debugger_attached())
    }

    fn refresh_if_stale(&self, st: &LicenseState) {
        if st.license_key.is_none() && !st.license.as_ref().map(|l| l.trial).unwrap_or(false) { return; }
        let now = self.now_ms();
        let checked = st.license.as_ref().and_then(|l| parse_time(&l.checked_at)).unwrap_or(0);
        if now - checked < DAY_MS { return; }
        {
            let mut r = self.inner.refresh.lock().unwrap();
            if r.0 || (r.1 != 0 && now - r.1 < DAY_MS / 24) { return; }
            *r = (true, now);
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let mut extra = Map::new();
            extra.insert("count_launch".into(), json!("false"));
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| me.check_with(&extra)));
            me.inner.refresh.lock().unwrap().0 = false;
        });
    }

    /// Offline activation, step 1: this computer's activation request, as text to save to a file (for example
    /// "activation-request.json"). The person uploads it on their customer page from any computer that's online.
    pub fn offline_request(&self) -> String {
        let c = &self.inner.cfg;
        let v = json!({
            "format": "purple-activation-request", "v": 1, "product_id": c.product_id, "fingerprint": self.device_id(),
            "instance_name": c.device_name, "app_version": c.app_version, "created_at": format_time(self.now_ms()),
        });
        serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
    }

    /// Offline activation, step 2: open the license file from the customer page (its text). It's checked (signature,
    /// product, this computer) and, if it's good, saved like an online activation.
    pub fn import_license_file(&self, text: &str) -> LicenseState {
        let _g = self.inner.lock.lock().unwrap();
        let bad = || LicenseState::no(Reason::BadSignature, Some("That isn't a purple license file.".into()), true, None);
        let Ok(Value::Object(f)) = serde_json::from_str::<Value>(text) else { return bad() };
        let (Some(key), Some(inst), Some(payload), Some(sig)) = (s(&f, "license_key"), s(&f, "instance_id"), s(&f, "payload"), s(&f, "signature")) else { return bad() };
        if s(&f, "format").as_deref() != Some("purple-license") || f.get("v").and_then(Value::as_u64) != Some(1) { return bad(); }
        let prev = self.load();
        let mut st = Saved { trial: false, license_key: Some(key), instance_id: Some(inst), payload: Some(payload.clone()), signature: Some(sig.clone()), ..prev.clone() };
        let out = self.judge(&mut st, &payload, &sig, true, None);
        if out.valid { self.save(&st); } else { self.save(&prev); }
        out
    }

    /// Floating keys: give this copy's seat back now, keeping the key, so another computer can use it. Call it when the
    /// app quits. The next check() takes a seat again. Does nothing for other keys.
    pub fn release(&self) -> Outcome {
        let _g = self.inner.lock.lock().unwrap();
        let mut st = self.load();
        let floating = st.payload.as_deref().and_then(decode_payload).map(|l| l.floating).unwrap_or(false);
        if !floating || st.license_key.is_none() || st.instance_id.is_none() { return Outcome { ok: true, message: None }; }
        match self.call("deactivate", &mut st.clone()) {
            Reply::Unreachable => Outcome { ok: false, message: Some("Couldn't reach the license server. The seat comes back on its own in a few minutes.".into()) },
            Reply::Got(code, j) => {
                let ok = j.get("deactivated") == Some(&Value::Bool(true)) || code == 404;
                if ok {
                    st.instance_id = None;
                    st.payload = None;
                    st.signature = None;
                    st.floating = true;
                    self.save(&st);
                }
                Outcome { ok, message: if ok { None } else { s(&j, "error") } }
            }
        }
    }

    /// Free this computer's seat and forget the key here.
    pub fn deactivate(&self) -> Outcome {
        let g = self.inner.lock.lock().unwrap();
        let st = self.load();
        if st.license_key.is_none() || st.instance_id.is_none() {
            drop(g);
            self.forget();
            return Outcome { ok: true, message: None };
        }
        match self.call("deactivate", &mut st.clone()) {
            Reply::Unreachable => Outcome { ok: false, message: Some(UNREACHABLE.into()) },
            Reply::Got(code, j) => {
                let ok = j.get("deactivated") == Some(&Value::Bool(true)) || code == 404;
                drop(g);
                if ok { self.forget(); }
                Outcome { ok, message: if ok { None } else { s(&j, "error") } }
            }
        }
    }

    /// Remove the key and saved reply from this computer without telling purple.
    pub fn forget(&self) {
        let _g = self.inner.lock.lock().unwrap();
        let st = self.load();
        self.save(&Saved { beta: st.beta, beta_allowed: st.beta_allowed, ..empty() });
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Updates

    /// The app's Beta toggle. Saved on this computer.
    pub fn beta(&self) -> bool { self.load().beta }
    pub fn set_beta(&self, on: bool) {
        let _g = self.inner.lock.lock().unwrap();
        let mut st = self.load();
        st.beta = on;
        self.save(&st);
    }
    /// From the last update check: whether to show the Beta toggle. None until the first check.
    pub fn beta_allowed(&self) -> Option<bool> { self.load().beta_allowed }

    /// Is there a newer version this copy may install? `beta`: None to use the saved toggle. `platform` ("mac",
    /// "windows", "linux") and `arch` ("arm64", "x64"...): None for this build's.
    pub fn check_for_updates(&self, beta: Option<bool>, platform: Option<&str>, arch: Option<&str>) -> UpdateCheck {
        let st = self.load();
        let c = &self.inner.cfg;
        let none = |error: String| UpdateCheck { available: false, update: None, channel: "stable".into(), beta_allowed: st.beta_allowed.unwrap_or(false), blocked: None, error: Some(error) };
        let plat = platform.map(str::to_string).unwrap_or_else(|| match std::env::consts::OS { "macos" => "mac".into(), "windows" => "windows".into(), o => o.into() });
        let ar = arch.map(str::to_string).unwrap_or_else(|| match std::env::consts::ARCH { "x86_64" => "x64".into(), "aarch64" => "arm64".into(), "x86" => "x86".into(), a => a.into() });
        let channel = if beta.unwrap_or(st.beta) { "beta" } else { "stable" };
        let mut body = json!({ "product_id": c.product_id, "version": c.app_version, "platform": plat, "arch": ar, "channel": channel });
        if let Some(k) = &st.license_key { body["license_key"] = json!(k); }
        if let Some(i) = &st.instance_id { body["instance_id"] = json!(i); }
        let req = self.inner.agent.post(&format!("{}{}", c.api_base, table(3))).set("Accept", "application/json");
        let resp = match req.send_json(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(_) => return none("Couldn't reach the update server.".into()),
        };
        let code = resp.status();
        let Ok(Value::Object(j)) = resp.into_json::<Value>() else { return none(format!("The update server answered with HTTP {code}.")) };
        if !(200..300).contains(&code) { return none(s(&j, "error").unwrap_or_else(|| format!("HTTP {code}"))); }
        let allowed = j.get("beta_allowed") == Some(&Value::Bool(true));
        if st.beta_allowed != Some(allowed) {
            let _g = self.inner.lock.lock().unwrap();
            let mut t = self.load();
            t.beta_allowed = Some(allowed);
            self.save(&t);
        }
        let update = j.get("latest").and_then(Value::as_object).map(|l| Update {
            version: s(l, "version").unwrap_or_default(),
            build: s(l, "build"),
            channel: if s(l, "channel").as_deref() == Some("beta") { "beta".into() } else { "stable".into() },
            released_at: s(l, "released_at").unwrap_or_default(),
            notes: s(l, "notes").unwrap_or_default(),
            notes_html: s(l, "notes_html").unwrap_or_default(),
            install: if s(l, "install").as_deref() == Some("manual") { "manual".into() } else { "in_app".into() },
            page_url: s(l, "page_url"),
            critical: l.get("critical") == Some(&Value::Bool(true)),
            file: l.get("file").and_then(Value::as_object).map(|f| UpdateFile {
                url: s(f, "url").unwrap_or_default(),
                filename: s(f, "filename").unwrap_or_default(),
                size: f.get("size").and_then(Value::as_u64).unwrap_or(0),
                sha256: s(f, "sha256").unwrap_or_default(),
                ed_signature: s(f, "ed_signature"),
                platform: s(f, "platform"),
                arch: s(f, "arch"),
                min_os: s(f, "min_os"),
            }),
        });
        let newer = |v: &str| compare_versions(v, &c.app_version) == std::cmp::Ordering::Greater;
        let update = update.filter(|u| newer(&u.version));
        let blocked = j.get("blocked").and_then(Value::as_object).map(|b| Blocked {
            version: s(b, "version").unwrap_or_default(), reason: s(b, "reason").unwrap_or_default(), message: s(b, "message").unwrap_or_default(),
        }).filter(|b| newer(&b.version));
        UpdateCheck {
            available: j.get("update_available") == Some(&Value::Bool(true)) && update.is_some(),
            update,
            channel: if s(&j, "channel").as_deref() == Some("beta") { "beta".into() } else { "stable".into() },
            beta_allowed: allowed,
            blocked,
            error: None,
        }
    }

    /// Download an update's file to `path`, checking its SHA-256. If it doesn't match, the file is deleted and this
    /// returns an error. `on_progress` gets (bytes so far, total).
    pub fn download_update(&self, update: &Update, path: impl AsRef<Path>, mut on_progress: impl FnMut(u64, u64)) -> Result<PathBuf, Error> {
        let path = path.as_ref();
        let Some(file) = &update.file else { return Err(Error("purple: this update has no file to download; open its page_url instead.".into())) };
        let agent = agent_for(&self.inner.cfg, &file.url, None)?;
        let resp = agent.get(&file.url).call().map_err(|e| Error(format!("purple: the download failed ({e}).")))?;
        if let Some(dir) = path.parent() { let _ = fs::create_dir_all(dir); }
        let mut out = fs::File::create(path).map_err(|e| Error(format!("purple: couldn't write the download ({e}).")))?;
        let mut reader = resp.into_reader();
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|e| Error(format!("purple: the download stopped ({e}).")))?;
            if n == 0 { break; }
            hash.update(&buf[..n]);
            std::io::Write::write_all(&mut out, &buf[..n]).map_err(|e| Error(format!("purple: couldn't write the download ({e}).")))?;
            got += n as u64;
            on_progress(got, file.size);
        }
        drop(out);
        let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if hex != file.sha256.to_lowercase() {
            let _ = fs::remove_file(path);
            return Err(Error("purple: the downloaded file doesn't match its checksum, so it was deleted. Try again.".into()));
        }
        Ok(path.to_path_buf())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Async (feature "tokio"): the same calls, run on Tokio's blocking pool.

#[cfg(feature = "tokio")]
macro_rules! asyncs {
    ($($name:ident => $sync:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty;)*) => {
        impl Purple {
            $(
                #[doc = concat!("[`Purple::", stringify!($sync), "`], without blocking the async runtime.")]
                pub async fn $name(&self $(, $arg: $ty)*) -> $ret {
                    let me = self.clone();
                    tokio::task::spawn_blocking(move || me.$sync($(&$arg),*)).await.expect("purple: a background task panicked")
                }
            )*
        }
    };
}

#[cfg(feature = "tokio")]
impl Purple {
    /// [`Purple::check`], without blocking the async runtime.
    pub async fn check_async(&self) -> LicenseState {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.check()).await.expect("purple: a background task panicked")
    }
    /// [`Purple::start_trial`], without blocking the async runtime.
    pub async fn start_trial_async(&self) -> LicenseState {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.start_trial()).await.expect("purple: a background task panicked")
    }
    /// [`Purple::release`], without blocking the async runtime.
    pub async fn release_async(&self) -> Outcome {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.release()).await.expect("purple: a background task panicked")
    }
    /// [`Purple::deactivate`], without blocking the async runtime.
    pub async fn deactivate_async(&self) -> Outcome {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.deactivate()).await.expect("purple: a background task panicked")
    }
    /// [`Purple::check_for_updates`], without blocking the async runtime.
    pub async fn check_for_updates_async(&self, beta: Option<bool>, platform: Option<String>, arch: Option<String>) -> UpdateCheck {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.check_for_updates(beta, platform.as_deref(), arch.as_deref())).await.expect("purple: a background task panicked")
    }
    pub async fn record_usage_async(&self, amount: i64) -> Result<UsageResult, Error> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.record_usage(amount)).await.expect("purple: a background task panicked")
    }
    pub async fn check_feature_async(&self, code: String) -> bool {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.check_feature(&code)).await.expect("purple: a background task panicked")
    }
}

#[cfg(feature = "tokio")]
asyncs! {
    activate_async => activate(license_key: String) -> LicenseState;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_round_trip() {
        let t = parse_time("2026-12-15T12:00:00.000Z").unwrap();
        assert_eq!(t, 1_797_336_000_000);
        assert_eq!(format_time(t), "2026-12-15T12:00:00.000Z");
        assert_eq!(parse_time("2026-12-15T14:00:00+02:00"), Some(t));
        assert_eq!(parse_time("2026-12-15T12:00:00.5Z"), Some(t + 500));
        assert_eq!(parse_time("2026-12-15"), Some(1_797_292_800_000));
    }
}

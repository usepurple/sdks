// purple for C++17: licensing that works offline (signed replies, Ed25519), device identity, update checks and a
// Beta toggle. A header-only layer over purple's C library, so a key behaves exactly as it does in every purple SDK.
//
//     #include <purple/purple.hpp>
//
//     purple::Config config;
//     config.product_id = "prod_...";
//     config.public_keys = { "YOUR_PUBLIC_KEY" };   // Settings, Developers, Signing keys
//     config.app_version = "2.4.0";
//     purple::Client client(config);
//     auto state = client.check();                   // at launch, off the UI or audio thread
//     if (!state.valid) showLicenseWindow(state.reason, state.message);
//
// No exceptions: every call returns a value you check. A Client whose config isn't usable answers every call with
// valid == false and its error in message; client.ok() and client.error() say so up front.
// A Client is not thread-safe: use it from one thread, or lock around calls. It can be moved, not copied.
#ifndef PURPLE_HPP
#define PURPLE_HPP

#include <cstdlib>
#include <memory>
#include <algorithm>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <purple.h>

namespace purple {

/// Why a license isn't valid. The same reasons as every purple SDK.
enum class Reason {
    Ok = PURPLE_OK,
    NoLicense = PURPLE_NO_LICENSE,
    NotActivated = PURPLE_NOT_ACTIVATED,
    Expired = PURPLE_EXPIRED,
    Disabled = PURPLE_DISABLED,
    WrongProduct = PURPLE_WRONG_PRODUCT,
    WrongDevice = PURPLE_WRONG_DEVICE,
    OfflineTooLong = PURPLE_OFFLINE_TOO_LONG,
    ClockChanged = PURPLE_CLOCK_CHANGED,
    BadSignature = PURPLE_BAD_SIGNATURE,
    Server = PURPLE_SERVER,
    NoSeats = PURPLE_NO_SEATS,
    WrongVersion = PURPLE_WRONG_VERSION,
    NoLaunches = PURPLE_NO_LAUNCHES,
    ActivationLimit = PURPLE_ACTIVATION_LIMIT,
    Tampered = PURPLE_TAMPERED,
    VmLimit = PURPLE_VM_LIMIT,
};

/// The reason as purple writes it in every SDK: "no_license", "offline_too_long" and so on.
inline std::string reason_name(Reason r) { return purple_reason_name(static_cast<purple_reason>(r)); }

struct Config {
    std::string product_id;                    // required: from the product's page in the dashboard
    std::vector<std::string> public_keys;      // required: base64 Ed25519 public keys (more than one while rotating)
    std::string app_version;                   // required: this build's version, like "2.4.1"
    std::optional<std::string> app_released_at;  // this build's release date (ISO), for keys that keep older versions
    std::optional<std::string> api_base;       // default https://api.usepurple.dev, or your own domain
    std::optional<std::string> device_name;    // shown in the dashboard; default the computer's name
    std::optional<std::string> store_path;     // where to save state; default the user's app-data folder
    std::optional<std::string> machine_id;     // for tests: the raw machine id
    long timeout_seconds = 10;
    // Business deployment (all optional). A key IT sets is used when the app has none, or a different one: see
    // Client::managed_key().
    std::optional<std::string> vendor;         // Windows: HKLM\SOFTWARE\Policies\<vendor>\<app_name>, value LicenseKey
    std::optional<std::string> app_name;
    std::optional<std::string> bundle_id;      // Mac: whose managed preferences can set LicenseKey; default the app's own
    bool managed_key = true;                   // false: don't read a key set by IT
    bool vm_check = true;
    std::optional<std::string> proxy;          // empty: HTTPS_PROXY/NO_PROXY, then the computer's setting (Windows, Mac);
                                               // "none": always direct; or a proxy like "http://proxy.corp:3128"
    std::optional<std::string> self_check_team_id;
    bool self_check_thorough = false;
    bool anti_debug = false;
};

/// The answer to activate(), check(), status() and the rest.
struct State {
    bool valid = false;                        // use the paid features
    Reason reason = Reason::NoLicense;         // why not, when valid is false
    bool offline = false;                      // decided from the saved reply, not from purple just now
    std::string message;                       // purple's own words, to show the person
    std::optional<std::string> license_key;
    std::optional<std::string> registration_url;  // where to register the key first, if it must be
    std::optional<std::string> error_code;     // purple's stable code when it refused this request just now
    // From the signed reply:
    std::optional<std::string> license_id, tier, status, instance_id, expires_at, valid_until, lease_expires_at;
    std::optional<long> activation_limit;      // empty = unlimited
    long activation_usage = 0;
    std::optional<long> launches_left;         // empty = not limited
    bool test_mode = false;
    bool trial = false;                        // a free trial, not a bought key; it ends at expires_at
    bool floating = false;                     // a floating key: this copy holds a seat until lease_expires_at
    std::optional<long> heartbeat_seconds;     // floating keys: call check() this often while the app runs
    std::string license_json;                  // the whole signed payload, decoded
    std::vector<std::string> features;
    bool has_feature(const std::string &code) const { return valid && std::find(features.begin(), features.end(), code) != features.end(); }
};

struct Bundle {
    std::string id;
    std::string name;
    std::string tier_id;
    std::string tier;
};

struct Usage {
    bool ok = false;
    std::optional<long long> limit;
    long long used = 0;
    std::optional<long long> left;
    std::optional<std::string> period;
    std::optional<std::string> resets_at;
    std::optional<std::string> error_code;
    std::string message;
    explicit operator bool() const { return ok; }
};

/// The answer to deactivate(), release() and download_update().
struct Outcome {
    bool ok = false;
    std::string message;                       // why not, when ok is false
    explicit operator bool() const { return ok; }
};

struct Update {
    std::string version, build, channel, released_at;
    std::string install;                       // "in_app": download and install. "manual": open page_url for the person
    bool critical = false;                     // the person must update before using the app again
    std::optional<std::string> page_url, url, filename, ed_signature;
    long long size = 0;
    std::string sha256;
    std::string notes, notes_html;             // Markdown, and the same as HTML
};

struct UpdateCheck {
    bool ok = false;                           // false: the check failed (see error); nothing is known
    std::string error;
    bool beta_allowed = false;                 // show the Beta toggle only when this is true
    std::optional<Update> update;              // a newer version this copy may install, if there is one
    std::optional<std::string> blocked_version, blocked_message;  // a newer version the key doesn't cover
};

namespace detail {
inline std::optional<std::string> opt(const char *s) { return s && *s ? std::optional<std::string>(s) : std::nullopt; }
inline const char *c(const std::optional<std::string> &s) { return s ? s->c_str() : nullptr; }
inline State from(const purple_state &s) {
    State r;
    r.valid = s.valid != 0;
    r.reason = static_cast<Reason>(s.reason);
    r.offline = s.offline != 0;
    r.message = s.message;
    r.license_key = opt(s.license_key);
    r.registration_url = opt(s.registration_url);
    r.error_code = opt(s.error_code);
    r.license_id = opt(s.license_id); r.tier = opt(s.tier); r.status = opt(s.status); r.instance_id = opt(s.instance_id);
    r.expires_at = opt(s.expires_at); r.valid_until = opt(s.valid_until); r.lease_expires_at = opt(s.lease_expires_at);
    if (s.activation_limit >= 0) r.activation_limit = s.activation_limit;
    r.activation_usage = s.activation_usage;
    if (s.launches_left >= 0) r.launches_left = s.launches_left;
    r.test_mode = s.test_mode != 0;
    r.trial = s.trial != 0;
    r.floating = s.floating != 0;
    if (s.heartbeat_seconds > 0) r.heartbeat_seconds = s.heartbeat_seconds;
    r.license_json = s.license_json;
    std::string list(8192, '\0');
    long n = purple_features(&s, list.data(), list.size());
    if (n > 0) {
        list.resize(static_cast<size_t>(n));
        size_t at = 0;
        while (at <= list.size()) {
            size_t end = list.find('\n', at);
            if (end == std::string::npos) end = list.size();
            r.features.push_back(list.substr(at, end - at));
            at = end + 1;
        }
    }
    return r;
}
inline Usage usage_from(const purple_usage &u) {
    Usage r;
    r.ok = u.ok != 0;
    if (u.limit >= 0) r.limit = u.limit;
    r.used = u.used;
    if (u.left >= 0) r.left = u.left;
    r.period = opt(u.period); r.resets_at = opt(u.resets_at); r.error_code = opt(u.error_code);
    r.message = u.message;
    return r;
}
inline std::optional<Bundle> bundle_from(const purple_bundle &b) {
    if (!b.found) return std::nullopt;
    return Bundle{b.id, b.name, b.tier_id, b.tier};
}
struct Free { void operator()(purple_t *p) const { purple_free(p); } };
}  // namespace detail

class Client {
public:
    explicit Client(const Config &config) {
        std::vector<const char *> keys;
        for (const auto &k : config.public_keys) keys.push_back(k.c_str());
        purple_config c{};
        c.product_id = config.product_id.c_str();
        c.public_keys = keys.data();
        c.public_key_count = keys.size();
        c.app_version = config.app_version.c_str();
        c.app_released_at = detail::c(config.app_released_at);
        c.api_base = detail::c(config.api_base);
        c.device_name = detail::c(config.device_name);
        c.store_path = detail::c(config.store_path);
        c.machine_id = detail::c(config.machine_id);
        c.timeout_seconds = config.timeout_seconds;
        c.vendor = detail::c(config.vendor);
        c.app_name = detail::c(config.app_name);
        c.bundle_id = detail::c(config.bundle_id);
        c.managed_key_off = config.managed_key ? 0 : 1;
        c.vm_check_off = config.vm_check ? 0 : 1;
        c.proxy = detail::c(config.proxy);
        c.self_check_team_id = detail::c(config.self_check_team_id);
        c.self_check_thorough = config.self_check_thorough ? 1 : 0;
        c.anti_debug = config.anti_debug ? 1 : 0;
        char err[256] = {0};
        p_.reset(purple_new(&c, err, sizeof err));
        if (!p_) error_ = err[0] ? err : "purple couldn't start with this configuration.";
    }

    /// False when the config wasn't usable (a missing product ID or public key, say); error() says why.
    bool ok() const { return p_ != nullptr; }
    const std::string &error() const { return error_; }

    /// Activate a key on this computer (when the person enters it).
    State activate(const std::string &license_key) { return p_ ? detail::from(purple_activate(p_.get(), license_key.c_str())) : broken(); }
    /// Check with purple, or from the saved reply when purple can't be reached (at launch).
    State check() { return p_ ? detail::from(purple_check(p_.get())) : broken(); }
    /// Decide from the saved reply only, without the network.
    State status() { return p_ ? detail::from(purple_status(p_.get())) : broken(); }
    /// Start the free trial on this computer, or pick up the one it already has.
    State start_trial() { return p_ ? detail::from(purple_start_trial(p_.get())) : broken(); }
    /// Offline activation, step 2: the license file's text from the customer page. Checked, then saved if good.
    State import_license_file(const std::string &text) { return p_ ? detail::from(purple_import_license_file(p_.get(), text.c_str())) : broken(); }

    bool check_feature(const std::string &code) { return p_ && purple_check_feature(p_.get(), code.c_str()) == 1; }
    bool verify() { return p_ && purple_verify(p_.get(), nullptr) == 1; }
    bool verify(const std::string &feature) { return p_ && purple_verify(p_.get(), feature.c_str()) == 1; }
    bool checkpoint(const std::string &name) { return p_ && purple_checkpoint(p_.get(), name.c_str(), nullptr) == 1; }
    bool checkpoint(const std::string &name, const std::string &feature) { return p_ && purple_checkpoint(p_.get(), name.c_str(), feature.c_str()) == 1; }

    Usage usage() { if (!p_) return {}; purple_state s = purple_status(p_.get()); return detail::usage_from(purple_usage_of(&s)); }
    std::optional<Bundle> bundle() { if (!p_) return std::nullopt; purple_state s = purple_status(p_.get()); return detail::bundle_from(purple_bundle_of(&s)); }
    Usage record_usage(long amount = 1) { return p_ ? detail::usage_from(purple_record_usage(p_.get(), amount)) : Usage{}; }

    /// Free this computer's seat and forget the key.
    Outcome deactivate() { return outcome(purple_deactivate); }
    /// Floating keys: give the seat back now (when the app quits), keeping the key. The next check() takes one again.
    Outcome release() { return outcome(purple_release); }
    /// Forget the key on this computer without telling purple.
    void forget() { if (p_) purple_forget(p_.get()); }

    /// Offline activation, step 1: this computer's activation request, as JSON text to save to a file.
    std::string offline_request() {
        if (!p_) return {};
        char *s = purple_offline_request(p_.get());
        std::string out = s ? s : "";
        std::free(s);
        return out;
    }

    /// Business deployment: the license key IT set for this app on this computer, if any. The first of: the Mac's
    /// managed preferences (key LicenseKey); Windows' HKLM, then HKCU, SOFTWARE\Policies\<vendor>\<app_name>, value
    /// LicenseKey; the PURPLE_LICENSE_KEY environment variable; a <product_id>.license-key file next to the saved state,
    /// then in /etc/purple (Mac and Linux) or %ProgramData%\purple (Windows). check() activates it silently.
    /// Protected content: values the seller set in purple, sent only to activated copies and sealed for this computer.
    /// nullopt when there's no such value, or the license isn't valid right now (offline checks included).
    std::optional<std::string> protected_value(const std::string& name) {
        if (!p_) return std::nullopt;
        std::string out(64 * 1024 + 1, '\0');
        long n = purple_protected_value(p_.get(), name.c_str(), out.data(), out.size());
        if (n <= 0) return std::nullopt;
        out.resize(static_cast<size_t>(n));
        return out;
    }
    /// Every protected value, as one JSON object ("{}" when there are none).
    std::string protected_values() {
        if (!p_) return "{}";
        std::string out(64 * 1024 + 1, '\0');
        long n = purple_protected_values(p_.get(), out.data(), out.size());
        if (n <= 0) return "{}";
        out.resize(static_cast<size_t>(n));
        return out;
    }

    std::optional<std::string> managed_key() {
        char key[256];
        if (!p_ || !purple_managed_key(p_.get(), key, sizeof key)) return std::nullopt;
        return std::string(key);
    }

    /// This computer's fingerprint: 64 hex characters, the same in every purple SDK.
    std::string device_id() { return p_ ? purple_device_id(p_.get()) : std::string(); }

    /// The app's Beta toggle (saved).
    void set_beta(bool on) { if (p_) purple_set_beta(p_.get(), on ? 1 : 0); }
    bool beta() { return p_ && purple_beta(p_.get()) == 1; }
    /// Whether to show the Beta toggle; empty before the first update check.
    std::optional<bool> beta_allowed() {
        if (!p_) return std::nullopt;
        int b = purple_beta_allowed(p_.get());
        return b < 0 ? std::nullopt : std::optional<bool>(b == 1);
    }

    /// Is there a newer version this copy may install? beta: empty to use the saved toggle. platform/arch: empty for
    /// this build's.
    UpdateCheck check_for_updates(std::optional<bool> beta = std::nullopt, const std::optional<std::string> &platform = std::nullopt,
                                  const std::optional<std::string> &arch = std::nullopt) {
        UpdateCheck r;
        if (!p_) { r.error = error_; return r; }
        purple_update u = purple_check_for_updates(p_.get(), beta ? (*beta ? 1 : 0) : -1, detail::c(platform), detail::c(arch));
        r.ok = u.error[0] == 0;
        r.error = u.error;
        r.beta_allowed = u.beta_allowed != 0;
        r.blocked_version = detail::opt(u.blocked_version);
        r.blocked_message = detail::opt(u.blocked_message);
        if (u.available) {
            Update x;
            x.version = u.version; x.build = u.build; x.channel = u.channel; x.released_at = u.released_at; x.install = u.install;
            x.critical = u.critical != 0;
            x.page_url = detail::opt(u.page_url); x.url = detail::opt(u.url); x.filename = detail::opt(u.filename);
            x.ed_signature = detail::opt(u.ed_signature);
            x.size = u.size; x.sha256 = u.sha256;
            x.notes = u.notes ? u.notes : ""; x.notes_html = u.notes_html ? u.notes_html : "";
            r.update = std::move(x);
        }
        purple_update_free(&u);
        return r;
    }

    /// Downloads the update's file to path and checks its SHA-256 (the file is deleted if it doesn't match).
    Outcome download_update(const Update &update, const std::string &path) {
        Outcome o;
        if (!p_) { o.message = error_; return o; }
        purple_update u{};
        copy(u.url, sizeof u.url, update.url);
        copy(u.filename, sizeof u.filename, update.filename);
        copy(u.sha256, sizeof u.sha256, update.sha256);
        copy(u.version, sizeof u.version, update.version);
        u.size = update.size;
        u.available = 1;
        char err[256] = {0};
        o.ok = purple_download_update(p_.get(), &u, path.c_str(), err, sizeof err) == 1;
        if (!o.ok) o.message = err;
        return o;
    }

    /// The C handle, for calls this layer doesn't wrap. It stays owned by the Client.
    purple_t *handle() const { return p_.get(); }

private:
    std::unique_ptr<purple_t, detail::Free> p_;
    std::string error_;

    State broken() const { State s; s.reason = Reason::Server; s.message = error_; return s; }
    Outcome outcome(int (*fn)(purple_t *, char *, size_t)) {
        Outcome o;
        if (!p_) { o.message = error_; return o; }
        char msg[512] = {0};
        o.ok = fn(p_.get(), msg, sizeof msg) == 1;
        if (!o.ok) o.message = msg;
        return o;
    }
    static void copy(char *dst, size_t cap, const std::optional<std::string> &src) { copy(dst, cap, src ? *src : std::string()); }
    static void copy(char *dst, size_t cap, const std::string &src) {
        size_t n = src.size() < cap - 1 ? src.size() : cap - 1;
        src.copy(dst, n);
        dst[n] = 0;
    }
};

inline int compare_versions(const std::string &a, const std::string &b) { return purple_compare_versions(a.c_str(), b.c_str()); }

struct SignatureCheck {
    bool ok = false;
    std::string problem;
    std::optional<std::string> team_id;
};

inline SignatureCheck check_signature(const std::string &team_id, bool thorough = false) {
    purple_signature r = purple_check_signature(team_id.c_str(), thorough ? 1 : 0);
    return SignatureCheck{r.ok != 0, purple_signature_problem_name(r.problem), detail::opt(r.team_id)};
}

inline void require_signature(const std::string &team_id, bool thorough = false) { purple_require_signature(team_id.c_str(), thorough ? 1 : 0); }

inline bool is_strict_checkpoint(const std::string &product_id, const std::string &app_version, const std::string &seed, const std::string &name) {
    return purple_is_strict_checkpoint(product_id.c_str(), app_version.c_str(), seed.c_str(), name.c_str()) == 1;
}

inline bool debugger_attached() { return purple_debugger_attached() == 1; }

/// Verify a signed payload against public keys (lower level; the Client does this for you).
inline bool verify_signature(const std::string &payload, const std::string &signature, const std::vector<std::string> &public_keys) {
    std::vector<const char *> keys;
    for (const auto &k : public_keys) keys.push_back(k.c_str());
    return purple_verify_signature(payload.c_str(), signature.c_str(), keys.data(), keys.size()) == 1;
}

}  // namespace purple

#endif

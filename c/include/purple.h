/*
 * purple for C, C++ and anything that can call C (Rust, Go, Python, Swift, Delphi...).
 *
 * Licensing that works offline (signed replies, Ed25519), device identity, update checks and a Beta toggle.
 * Behaves like every purple SDK; see sdks/README.md.
 *
 *     const char *keys[] = { "MCowBQ..." };                     // Settings, Developers, Signing keys
 *     purple_config cfg = { .product_id = "prod_...", .public_keys = keys, .public_key_count = 1, .app_version = "2.4.1" };
 *     char err[256];
 *     purple_t *p = purple_new(&cfg, err, sizeof err);
 *     purple_state s = purple_check(p);                         // at launch
 *     if (!s.valid) show_license_window(s.message);
 *     ...
 *     purple_free(p);
 *
 * Needs libcurl. A purple_t is not thread-safe: use it from one thread, or lock around calls.
 * Every string in the structs below is NUL-terminated UTF-8; empty means "none".
 */
#ifndef PURPLE_H
#define PURPLE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PURPLE_SDK_VERSION "1.3.0"

typedef struct purple_handle purple_t;  /* the tag isn't "purple", so C++ code can have namespace purple */

typedef struct {
    const char *product_id;          /* required: from the product's page in the dashboard */
    const char *const *public_keys;  /* required: base64 Ed25519 public keys (more than one while rotating) */
    size_t public_key_count;
    const char *app_version;         /* required: this build's version, like "2.4.1" */
    const char *app_released_at;     /* optional: this build's release date (ISO) */
    const char *api_base;            /* optional: default https://api.usepurple.dev, or your own domain */
    const char *device_name;         /* optional: shown in the dashboard; default the computer's name */
    const char *store_path;          /* optional: where to save state; default the user's app-data folder */
    const char *machine_id;          /* optional, for tests: the raw machine id */
    long timeout_seconds;            /* optional: default 10 */
    /* Business deployment (all optional). A key IT sets is used when the app has none, or a different one: see
       purple_managed_key. */
    const char *vendor;              /* Windows: HKLM\SOFTWARE\Policies\<vendor>\<app_name>, value LicenseKey */
    const char *app_name;
    const char *bundle_id;           /* Mac: whose managed preferences can set LicenseKey; default the app's own */
    int managed_key_off;             /* 1: don't read a key set by IT */
    int integrity_check_off;         /* 1: don't send the tamper-check report (code signature) with activations and checks */
    int vm_check_off;
    const char *proxy;               /* NULL: HTTPS_PROXY/NO_PROXY, then the computer's setting (Windows, Mac);
                                        "none": always direct; or a proxy like "http://proxy.corp:3128" */
    const char *self_check_team_id;
    int self_check_thorough;
    int anti_debug;
} purple_config;

typedef enum {
    PURPLE_OK = 0,
    PURPLE_NO_LICENSE,
    PURPLE_NOT_ACTIVATED,
    PURPLE_EXPIRED,
    PURPLE_DISABLED,
    PURPLE_WRONG_PRODUCT,
    PURPLE_WRONG_DEVICE,
    PURPLE_OFFLINE_TOO_LONG,
    PURPLE_CLOCK_CHANGED,
    PURPLE_BAD_SIGNATURE,
    PURPLE_SERVER,
    PURPLE_NO_SEATS,                 /* floating key: every seat is in use right now; purple_check tries again */
    PURPLE_WRONG_VERSION,            /* the key is for other major versions of the app */
    PURPLE_NO_LAUNCHES,              /* a launch-limited key has none left */
    PURPLE_ACTIVATION_LIMIT,         /* every device this key allows is already activated */
    PURPLE_TAMPERED,                 /* this copy of the app was modified (broken code signature, or someone else signed it) */
    PURPLE_VM_LIMIT
} purple_reason;

typedef enum {
    PURPLE_SIGNATURE_GOOD = 0,
    PURPLE_SIGNATURE_NOT_CHECKED,
    PURPLE_SIGNATURE_UNSIGNED,
    PURPLE_SIGNATURE_AD_HOC,
    PURPLE_SIGNATURE_WRONG_TEAM,
    PURPLE_SIGNATURE_INVALID,
    PURPLE_SIGNATURE_UNREADABLE
} purple_signature_problem;

typedef struct {
    int ok;
    purple_signature_problem problem;
    char team_id[32];
} purple_signature;

typedef struct {
    int valid;                       /* use the paid features */
    purple_reason reason;            /* why not, when valid is 0 */
    int offline;                     /* decided from the saved reply, not from purple just now */
    char message[512];               /* purple's own words, to show the person */
    char license_key[128];
    char registration_url[512];      /* where to register the key first, if it must be */
    /* From the signed reply: */
    char license_id[64];
    char tier[128];
    char status[16];                 /* active, inactive, expired, disabled */
    char instance_id[64];
    char expires_at[40];
    char valid_until[40];            /* when the saved reply stops working offline */
    long activation_limit;           /* -1 = unlimited */
    long activation_usage;
    long launches_left;              /* -1 = not limited */
    int test_mode;
    int trial;                       /* a free trial (purple_start_trial), not a bought key; it ends at expires_at */
    int floating;                    /* a floating key: this copy holds a seat until lease_expires_at */
    long heartbeat_seconds;          /* floating keys: call purple_check this often while the app runs (0 otherwise) */
    char lease_expires_at[40];
    char license_json[8192];         /* the whole signed payload, decoded */
    char error_code[32];             /* purple's stable code when it refused this request just now (key_not_found,
                                        instance_not_found, expired, wrong_version, no_seats, ...); message may change, these don't */
} purple_state;

typedef struct {
    int ok;
    long long limit;
    long long used;
    long long left;
    char period[8];
    char resets_at[40];
    char error_code[32];
    char message[512];
} purple_usage;

typedef struct {
    int found;
    char id[64];
    char name[256];
    char tier_id[64];
    char tier[128];
} purple_bundle;

typedef struct {
    int available;
    int beta_allowed;                /* show the Beta toggle only when this is 1 */
    char channel[16];                /* stable or beta */
    char version[64];
    char build[64];
    char released_at[40];
    char install[16];                /* in_app: download and install. manual: open page_url or the file for the person */
    int critical;                    /* the person must update before using the app again */
    char page_url[1024];
    char url[2048];                  /* the file; empty for manual updates without a file */
    char filename[256];
    long long size;
    char sha256[65];
    char ed_signature[128];          /* Sparkle's EdDSA signature, if the release has one */
    char blocked_version[64];        /* a newer version the key doesn't cover */
    char blocked_message[512];
    char error[256];                 /* why the check failed, if it did */
    char *notes;                     /* markdown; free with purple_update_free */
    char *notes_html;
} purple_update;

/* Returns NULL and writes why into err if the config isn't usable. */
purple_t *purple_new(const purple_config *config, char *err, size_t err_len);
void purple_free(purple_t *p);

/* Activate a key on this device (when the person enters it). */
purple_state purple_activate(purple_t *p, const char *license_key);
/* Check with purple, or from the saved reply when purple can't be reached (at launch). */
purple_state purple_check(purple_t *p);
/* Decide from the saved reply only, without the network. */
purple_state purple_status(purple_t *p);
/* Free this device's seat and forget the key. Returns 1 on success; message gets purple's reason otherwise. */
int purple_deactivate(purple_t *p, char *message, size_t message_len);
/* Forget the key on this device without telling purple. */
void purple_forget(purple_t *p);
/* Floating keys: give this copy's seat back now, keeping the key, so another computer can use it. Call it when the app
 * quits. The next purple_check takes a seat again. While the app runs, call purple_check every heartbeat_seconds (from
 * a timer, off the UI or audio thread) to keep the seat. Returns 1 on success; does nothing for other keys. */
int purple_release(purple_t *p, char *message, size_t message_len);

/* Offline activation, for computers that never go online.
 * 1. purple_offline_request: this computer's activation request, as JSON text to save to a file. Free it with free().
 *    The person uploads that file on their customer page from any computer that's online, and gets a license file back.
 * 2. purple_import_license_file: the license file's text. It's checked (signature, product, this computer) and, if
 *    it's good, saved like an online activation. */
char *purple_offline_request(purple_t *p);
/* Start the free trial on this computer, or pick up the one it already has (a reinstall gets the same trial and end
 * date). purple_check refreshes a saved trial; purple_activate with a key replaces it. */
purple_state purple_start_trial(purple_t *p);
purple_state purple_import_license_file(purple_t *p, const char *text);
/* Business deployment: the license key IT set for this app on this computer, copied into out. Returns 1 if there is
 * one. The first of: the Mac's managed preferences (a configuration profile for the app's bundle ID, key LicenseKey);
 * Windows' HKLM, then HKCU, SOFTWARE\Policies\<vendor>\<app_name>, value LicenseKey; the PURPLE_LICENSE_KEY environment
 * variable; a <product_id>.license-key file next to the saved state, then in /etc/purple (Mac and Linux) or
 * %ProgramData%\purple (Windows). purple_check activates it silently when it differs from the saved key. */
int purple_managed_key(purple_t *p, char *out, size_t cap);

/* This device's fingerprint: 64 hex characters, the same in every purple SDK. */
const char *purple_device_id(purple_t *p);

/* Protected content: values the seller set in purple, sent only to activated copies and sealed for this computer.
 * purple_protected_value copies one value (NUL-terminated) into out and returns its length; 0 when there's no such
 * value or the license isn't valid right now (offline checks included); -1 when out is too small.
 * purple_protected_values writes all of them as one JSON object, the same way. */
long purple_protected_value(purple_t *p, const char *name, char *out, size_t cap);
long purple_protected_values(purple_t *p, char *out, size_t cap);
int purple_has_feature(const purple_state *s, const char *code);
int purple_check_feature(purple_t *p, const char *code);
int purple_verify(purple_t *p, const char *feature);
int purple_checkpoint(purple_t *p, const char *name, const char *feature);
int purple_is_strict_checkpoint(const char *product_id, const char *app_version, const char *seed, const char *name);
int purple_debugger_attached(void);
long purple_features(const purple_state *s, char *out, size_t cap);
purple_usage purple_usage_of(const purple_state *s);
purple_usage purple_record_usage(purple_t *p, long amount);
purple_bundle purple_bundle_of(const purple_state *s);
/* Tamper checks: this app's own code signature as one short JSON string, worked out once per run:
 * {"v":1,"os","signed","signer","sha256"}. signed is null when it can't be told (Linux, or the system tool is missing). */
const char *purple_integrity_report(void);
purple_signature purple_check_signature(const char *team_id, int thorough);
void purple_require_signature(const char *team_id, int thorough);
const char *purple_signature_problem_name(purple_signature_problem problem);
const char *purple_vm_classify(const char *vendor, const char *product, int hypervisor);
const char *purple_vm_report(void);
/* The low-level opener (ChaCha20-Poly1305, key = device secret, associated data = instance ID). -1 if it doesn't open. */
long purple_open_sealed(const char *device_secret, const char *instance_id, const char *nonce_b64url, const char *data_b64url, char *out, size_t cap);

/* The app's Beta toggle (saved). purple_beta_allowed: 1, 0, or -1 before the first update check. */
void purple_set_beta(purple_t *p, int on);
int purple_beta(purple_t *p);
int purple_beta_allowed(purple_t *p);

/* beta: 1 or 0, or -1 to use the saved toggle. platform/arch: NULL to use this build's. */
purple_update purple_check_for_updates(purple_t *p, int beta, const char *platform, const char *arch);
int purple_compare_versions(const char *a, const char *b);
void purple_update_free(purple_update *u);
/* Downloads the update's file to path and checks its SHA-256 (the file is deleted if it doesn't match). 1 on success. */
int purple_download_update(purple_t *p, const purple_update *u, const char *path, char *err, size_t err_len);

/* Lower level, also for tests. */
int purple_verify_signature(const char *payload, const char *signature_b64url, const char *const *public_keys, size_t count);
void purple_device_id_for(const char *product_id, const char *machine_id, char out[65]);
const char *purple_reason_name(purple_reason r);

#ifdef __cplusplus
}
#endif
#endif

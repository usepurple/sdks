/* purple C SDK. See include/purple.h and sdks/README.md. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#  define _DARWIN_C_SOURCE
#endif
#include "purple.h"
#include "purple_internal.h"
#include "../vendor/monocypher/monocypher.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#ifdef _WIN32
#  include <windows.h>
#  include <wincrypt.h>
#  include <direct.h>
#  define PP_MKDIR(p) _mkdir(p)
#else
#  include <sys/stat.h>
#  include <unistd.h>
#  define PP_MKDIR(p) mkdir(p, 0700)
#endif
#ifdef __APPLE__
#  include <mach-o/dyld.h>
#  include <CoreFoundation/CoreFoundation.h>
#  include <IOKit/IOKitLib.h>
#  include <CFNetwork/CFNetwork.h>
#  include <Security/Security.h>
#  include <sys/sysctl.h>
#endif

static const char *pp_reveal(int which) {
    static const char *hex[] = {"33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f", "74b8c8abec5036a287bf9e06df", "74b8c8abf44b3ca685bfd40684387ea0", "74b8c8abf54931a69da988", "2bbb8bf4ec5c78a38cba921695747ae591", "2bbb8bf4ec5c78a481a9981e803665badfd39f45aa"};
    static const unsigned char k[16] = {0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15};
    static char out[6][48];
    static int done[6];
    if (which < 0 || which > 5) return "";
    if (!done[which]) {
        const char *h = hex[which];
        size_t i, n = strlen(h) / 2;
        for (i = 0; i < n && i < sizeof out[0] - 1; i++) {
            unsigned v = 0;
            sscanf(h + i * 2, "%2x", &v);
            out[which][i] = (char)(v ^ k[i % 16] ^ ((i * 47) & 0xff));
        }
        out[which][i] = 0;
        done[which] = 1;
    }
    return out[which];
}
#define DEFAULT_API pp_reveal(0)
#define DAY 86400LL

struct purple_handle {
    char *product_id, *app_version, *app_released_at, *api_base, *device_name, *store_path, *machine_id;
    char *vendor, *app_name, *bundle_id, *proxy;   /* business deployment */
    int managed_off, integrity_off, vm_off, anti_debug;
    char self_team[16];
    int self_thorough, self_done;
    purple_signature self_result;
    char **keys;
    size_t key_count;
    long timeout;
    char device[65];
    long long now_override;   /* tests only (purple_test_set_now) */
    const char *feature, *nonce;
    int quiet;
    char test_nonce[32];
};

typedef struct {
    char *license_key, *instance_id, *payload, *signature;
    long long latest_seen;
    int beta, beta_allowed;   /* beta_allowed: -1 unknown */
    int trial;                /* a free trial is saved (no key) */
    int floating;             /* a floating key: with no seat held, purple_check takes one */
} saved_t;

static char *dup_or_null(const char *s) { return s && *s ? strdup(s) : NULL; }
static void copy(char *dst, size_t cap, const char *src) { if (!cap) return; if (!src) { dst[0] = 0; return; } strncpy(dst, src, cap - 1); dst[cap - 1] = 0; }
static long long now_s(purple_t *p) { return p->now_override ? p->now_override : (long long)time(NULL); }

/* Tests can pin the clock (not in the public header). */
void purple_test_set_now(purple_t *p, long long unix_seconds) { p->now_override = unix_seconds; }
void purple_test_set_nonce(purple_t *p, const char *nonce) { copy(p->test_nonce, sizeof p->test_nonce, nonce); }

const char *purple_reason_name(purple_reason r) {
    static const char *names[] = {"ok", "no_license", "not_activated", "expired", "disabled", "wrong_product", "wrong_device",
                                  "offline_too_long", "clock_changed", "bad_signature", "server", "no_seats",
                                  "wrong_version", "no_launches", "activation_limit", "tampered", "vm_limit"};
    return (unsigned)r < sizeof names / sizeof names[0] ? names[r] : "server";
}

/* The reason for a refusal purple explained with a stable error code. */
static purple_reason reason_for(const char *code, purple_reason fallback) {
    if (!code) return fallback;
    if (!strcmp(code, "key_not_found")) return PURPLE_NO_LICENSE;
    if (!strcmp(code, "instance_not_found")) return PURPLE_NOT_ACTIVATED;
    if (!strcmp(code, "disabled")) return PURPLE_DISABLED;
    if (!strcmp(code, "expired")) return PURPLE_EXPIRED;
    if (!strcmp(code, "wrong_version")) return PURPLE_WRONG_VERSION;
    if (!strcmp(code, "no_launches")) return PURPLE_NO_LAUNCHES;
    if (!strcmp(code, "activation_limit")) return PURPLE_ACTIVATION_LIMIT;
    if (!strcmp(code, "no_seats")) return PURPLE_NO_SEATS;
    if (!strcmp(code, "tampered")) return PURPLE_TAMPERED;
    if (!strcmp(code, "vm_limit")) return PURPLE_VM_LIMIT;
    return fallback;
}

static int pp_team_id(const char *in, char out[16]) {
    char t[16];
    size_t n = 0;
    if (!in) return 0;
    while (*in == ' ' || *in == '\t' || *in == '\n' || *in == '\r') in++;
    for (; *in && n < sizeof t - 1; in++) {
        char c = *in;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') break;
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return 0;
        t[n++] = c;
    }
    while (*in == ' ' || *in == '\t' || *in == '\n' || *in == '\r') in++;
    if (*in || n != 10) return 0;
    t[n] = 0;
    if (out) memcpy(out, t, n + 1);
    return 1;
}

const char *purple_signature_problem_name(purple_signature_problem problem) {
    static const char *names[] = {"good", "not_checked", "unsigned", "ad_hoc", "wrong_team", "invalid", "unreadable"};
    return (unsigned)problem < sizeof names / sizeof names[0] ? names[problem] : "unreadable";
}

purple_signature purple_check_signature(const char *team_id, int thorough) {
    purple_signature r;
    char team[16];
    memset(&r, 0, sizeof r);
    if (!pp_team_id(team_id, team)) { r.problem = PURPLE_SIGNATURE_WRONG_TEAM; return r; }
#if defined(__APPLE__)
    {
        SecCodeRef me = NULL;
        SecStaticCodeRef disk = NULL;
        CFDictionaryRef info = NULL;
        CFStringRef text = NULL;
        SecRequirementRef req = NULL;
        char req_text[128];
        r.problem = PURPLE_SIGNATURE_UNREADABLE;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &me) != errSecSuccess || !me) goto done;
        if (SecCodeCopyStaticCode(me, kSecCSDefaultFlags, &disk) != errSecSuccess || !disk) goto done;
        if (SecCodeCopySigningInformation(disk, kSecCSSigningInformation, &info) != errSecSuccess || !info) goto done;
        if (!CFDictionaryContainsKey(info, kSecCodeInfoIdentifier)) { r.problem = PURPLE_SIGNATURE_UNSIGNED; goto done; }
        {
            CFTypeRef flags = CFDictionaryGetValue(info, kSecCodeInfoFlags);
            SInt64 f = 0;
            if (flags && CFGetTypeID(flags) == CFNumberGetTypeID()) CFNumberGetValue((CFNumberRef)flags, kCFNumberSInt64Type, &f);
            if (f & kSecCodeSignatureAdhoc) { r.problem = PURPLE_SIGNATURE_AD_HOC; goto done; }
        }
        {
            CFTypeRef found = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
            if (found && CFGetTypeID(found) == CFStringGetTypeID()) CFStringGetCString((CFStringRef)found, r.team_id, sizeof r.team_id, kCFStringEncodingUTF8);
        }
        if (strcmp(r.team_id, team)) { r.problem = PURPLE_SIGNATURE_WRONG_TEAM; goto done; }
        snprintf(req_text, sizeof req_text, "anchor apple generic and certificate leaf[subject.OU] = \"%s\"", team);
        text = CFStringCreateWithCString(kCFAllocatorDefault, req_text, kCFStringEncodingUTF8);
        if (!text || SecRequirementCreateWithString(text, kSecCSDefaultFlags, &req) != errSecSuccess || !req) goto done;
        r.problem = PURPLE_SIGNATURE_INVALID;
        if (SecCodeCheckValidity(me, kSecCSDefaultFlags, req) != errSecSuccess) goto done;
        if (thorough && SecStaticCodeCheckValidity(disk, (SecCSFlags)(kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSCheckAllArchitectures), req) != errSecSuccess) goto done;
        r.ok = 1;
        r.problem = PURPLE_SIGNATURE_GOOD;
    done:
        if (req) CFRelease(req);
        if (text) CFRelease(text);
        if (info) CFRelease(info);
        if (disk) CFRelease(disk);
        if (me) CFRelease(me);
    }
#else
    (void)thorough;
    r.ok = 1;
    r.problem = PURPLE_SIGNATURE_NOT_CHECKED;
#endif
    return r;
}

void purple_require_signature(const char *team_id, int thorough) {
    if (!purple_check_signature(team_id, thorough).ok) exit(EXIT_FAILURE);
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* Signatures and the device */

int purple_verify_signature(const char *payload, const char *sig_b64url, const char *const *keys, size_t count) {
    uint8_t sig[64 + 4], pk[32 + 4], hash[64], hram[32];
    size_t i;
    if (!payload || !sig_b64url || pp_b64_decode(sig_b64url, sig, sizeof sig) != 64) return 0;
    for (i = 0; i < count; i++) {
        pp_sha512 h;
        if (!keys[i] || pp_b64_decode(keys[i], pk, sizeof pk) != 32) continue;
        /* Ed25519: check [s]B = R + [SHA-512(R || A || M)]A, with Monocypher's equation check. */
        pp_sha512_init(&h);
        pp_sha512_update(&h, sig, 32);
        pp_sha512_update(&h, pk, 32);
        pp_sha512_update(&h, payload, strlen(payload));
        pp_sha512_final(&h, hash);
        crypto_eddsa_reduce(hram, hash);
        if (crypto_eddsa_check_equation(sig, pk, hram) == 0) return 1;
    }
    return 0;
}

static void hex(const uint8_t *in, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[i*2] = d[in[i] >> 4]; out[i*2+1] = d[in[i] & 15]; }
    out[n*2] = 0;
}

void purple_device_id_for(const char *product_id, const char *machine_id, char out[65]) {
    pp_sha256 c;
    uint8_t h[32];
    const char *s = machine_id ? machine_id : "", *e;
    char *low;
    size_t n, i;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\n' || e[-1] == '\r')) e--;
    n = (size_t)(e - s);
    low = (char *)malloc(n + 1);
    for (i = 0; i < n; i++) low[i] = (s[i] >= 'A' && s[i] <= 'Z') ? (char)(s[i] + 32) : s[i];
    pp_sha256_init(&c);
    pp_sha256_update(&c, pp_reveal(4), strlen(pp_reveal(4)));
    pp_sha256_update(&c, product_id, strlen(product_id));
    pp_sha256_update(&c, ":", 1);
    pp_sha256_update(&c, low, n);
    pp_sha256_final(&c, h);
    free(low);
    hex(h, 32, out);
}

static void raw_machine_id(char *out, size_t cap) {
    out[0] = 0;
#if defined(__APPLE__)
    {
        io_service_t svc = IOServiceGetMatchingService(0 /* kIOMainPortDefault */, IOServiceMatching("IOPlatformExpertDevice"));
        if (svc) {
            CFStringRef s = (CFStringRef)IORegistryEntryCreateCFProperty(svc, CFSTR("IOPlatformUUID"), kCFAllocatorDefault, 0);
            if (s) { CFStringGetCString(s, out, (CFIndex)cap, kCFStringEncodingUTF8); CFRelease(s); }
            IOObjectRelease(svc);
        }
    }
#elif defined(_WIN32)
    {
        DWORD len = (DWORD)cap;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, out, &len) != ERROR_SUCCESS) out[0] = 0;
    }
#else
    {
        const char *paths[] = {"/etc/machine-id", "/var/lib/dbus/machine-id"};
        size_t i;
        for (i = 0; i < 2 && !out[0]; i++) {
            FILE *f = fopen(paths[i], "r");
            if (f) { if (!fgets(out, (int)cap, f)) out[0] = 0; fclose(f); }
        }
    }
#endif
    if (!out[0]) {
        char host[256] = "unknown";
#ifdef _WIN32
        DWORD n = sizeof host; GetComputerNameA(host, &n);
#else
        gethostname(host, sizeof host);
#endif
        snprintf(out, cap, "host:%s", host);
    }
}

const char *purple_device_id(purple_t *p) {
    if (!p->device[0]) {
        char raw[256];
        if (p->machine_id) copy(raw, sizeof raw, p->machine_id); else raw_machine_id(raw, sizeof raw);
        purple_device_id_for(p->product_id, raw, p->device);
    }
    return p->device;
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* Saving */

static void mkdirs(const char *path) {
    char *t = strdup(path), *q;
    for (q = t + 1; *q; q++) if (*q == '/' || *q == '\\') { char c = *q; *q = 0; PP_MKDIR(t); *q = c; }
    free(t);
}
static char *default_store(const char *product_id) {
    char base[1024], *out;
    const char *home;
    size_t i, n;
#if defined(_WIN32)
    const char *appdata = getenv("APPDATA");
    snprintf(base, sizeof base, "%s\\purple", appdata ? appdata : ".");
#elif defined(__APPLE__)
    home = getenv("HOME");
    snprintf(base, sizeof base, "%s/Library/Application Support/purple", home ? home : ".");
#else
    const char *xdg = getenv("XDG_CONFIG_HOME");
    home = getenv("HOME");
    if (xdg && *xdg) snprintf(base, sizeof base, "%s/purple", xdg); else snprintf(base, sizeof base, "%s/.config/purple", home ? home : ".");
#endif
    n = strlen(base) + strlen(product_id) + 8;
    out = (char *)malloc(n);
    snprintf(out, n, "%s/%s.json", base, product_id);
    for (i = strlen(base) + 1; out[i]; i++) if (!(out[i] == '.' || out[i] == '-' || out[i] == '_' || (out[i] >= '0' && out[i] <= '9') || (out[i] >= 'a' && out[i] <= 'z') || (out[i] >= 'A' && out[i] <= 'Z'))) out[i] = '_';
    return out;
}
static void saved_free(saved_t *s) { free(s->license_key); free(s->instance_id); free(s->payload); free(s->signature); memset(s, 0, sizeof *s); s->beta_allowed = -1; }
static saved_t load(purple_t *p) {
    saved_t s;
    FILE *f;
    memset(&s, 0, sizeof s); s.beta_allowed = -1;
    f = fopen(p->store_path, "rb");
    if (f) {
        pp_buf b = {0};
        char chunk[4096];
        size_t n;
        pj *j;
        while ((n = fread(chunk, 1, sizeof chunk, f)) > 0) pp_buf_add(&b, chunk, n);
        fclose(f);
        j = pj_parse(b.s);
        if (j) {
            double v;
            if (pj_has_number(j, "v", &v) && v == 1) {
                s.license_key = dup_or_null(pj_str(j, "license_key"));
                s.instance_id = dup_or_null(pj_str(j, "instance_id"));
                s.payload = dup_or_null(pj_str(j, "payload"));
                s.signature = dup_or_null(pj_str(j, "signature"));
                s.latest_seen = pj_str(j, "latest_seen") ? pp_parse_time(pj_str(j, "latest_seen")) : 0;
                if (s.latest_seen < 0) s.latest_seen = 0;
                s.beta = pj_is_true(j, "beta");
                s.trial = pj_is_true(j, "trial");
                s.floating = pj_is_true(j, "floating");
                s.beta_allowed = pj_is_null(j, "beta_allowed") ? -1 : pj_is_true(j, "beta_allowed");
            }
            pj_free(j);
        }
        pp_buf_free(&b);
    }
    return s;
}
static void save(purple_t *p, const saved_t *s) {
    pp_buf b = {0};
    char t[32], *tmp;
    FILE *f;
    size_t n;
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":"); pp_buf_json_string(&b, s->license_key);
    pp_buf_adds(&b, ",\"instance_id\":"); pp_buf_json_string(&b, s->instance_id);
    pp_buf_adds(&b, ",\"payload\":"); pp_buf_json_string(&b, s->payload);
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, s->signature);
    pp_buf_adds(&b, ",\"latest_seen\":");
    if (s->latest_seen > 0) { pp_format_time(s->latest_seen, t); pp_buf_json_string(&b, t); } else pp_buf_adds(&b, "null");
    pp_buf_adds(&b, s->beta ? ",\"beta\":true" : ",\"beta\":false");
    if (s->trial) pp_buf_adds(&b, ",\"trial\":true");
    if (s->floating) pp_buf_adds(&b, ",\"floating\":true");
    pp_buf_adds(&b, s->beta_allowed < 0 ? ",\"beta_allowed\":null}" : s->beta_allowed ? ",\"beta_allowed\":true}" : ",\"beta_allowed\":false}");
    mkdirs(p->store_path);
    n = strlen(p->store_path) + 5;
    tmp = (char *)malloc(n);
    snprintf(tmp, n, "%s.tmp", p->store_path);
    f = fopen(tmp, "wb");
    if (f) {
        fwrite(b.s, 1, b.len, f);
        fclose(f);
#ifndef _WIN32
        chmod(tmp, 0600);
#else
        remove(p->store_path);
#endif
        rename(tmp, p->store_path);
    }
    free(tmp);
    pp_buf_free(&b);
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* HTTP */

static size_t on_body(char *ptr, size_t size, size_t n, void *ud) { pp_buf_add((pp_buf *)ud, ptr, size * n); return size * n; }
static int global_init_done = 0;

/* ---------------------------------------------------------------------------------------------------------------- */
/* Business deployment: a key set by IT, and the computer's proxy. The same rules as every purple SDK. */

/* A key: 4 to 200 characters, no spaces, after trimming. */
static int clean_key(const char *in, char *out, size_t cap) {
    size_t a = 0, b, i;
    if (!in) return 0;
    b = strlen(in);
    while (a < b && (in[a] == ' ' || in[a] == '\t' || in[a] == '\r' || in[a] == '\n')) a++;
    while (b > a && (in[b - 1] == ' ' || in[b - 1] == '\t' || in[b - 1] == '\r' || in[b - 1] == '\n')) b--;
    if (b - a < 4 || b - a > 200 || b - a >= cap) return 0;
    for (i = a; i < b; i++) if (in[i] == ' ' || in[i] == '\t' || in[i] == '\r' || in[i] == '\n') return 0;
    memcpy(out, in + a, b - a);
    out[b - a] = 0;
    return 1;
}

static int key_from_file(const char *path, char *out, size_t cap) {
    char buf[512];
    size_t n;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return clean_key(buf, out, cap);
}

#ifdef __APPLE__
static int mac_managed(const char *bundle, char *out, size_t cap) {
    char path[1024], cmd[1400], buf[512];
    const char *user = getenv("USER");
    int i;
    for (i = 0; i < 2; i++) {
        FILE *f;
        size_t n;
        if (i == 0 && !(user && *user)) continue;
        if (i == 0) snprintf(path, sizeof path, "/Library/Managed Preferences/%s/%s.plist", user, bundle);
        else snprintf(path, sizeof path, "/Library/Managed Preferences/%s.plist", bundle);
        if (access(path, R_OK) != 0 || strchr(path, '\'')) continue;
        snprintf(cmd, sizeof cmd, "/usr/bin/plutil -extract LicenseKey raw -o - '%s' 2>/dev/null", path);
        f = popen(cmd, "r");
        if (!f) continue;
        n = fread(buf, 1, sizeof buf - 1, f);
        pclose(f);
        buf[n] = 0;
        if (clean_key(buf, out, cap)) return 1;
    }
    return 0;
}
#endif

int purple_managed_key(purple_t *p, char *out, size_t cap) {
    char path[1200], name[256], sysdir[600];
    const char *dirs[2];
    size_t i;
    char *slash;
    if (!p || !out || !cap) return 0;
    out[0] = 0;
    if (p->managed_off) return 0;
#ifdef __APPLE__
    {
        char bundle[256] = {0};
        if (p->bundle_id) copy(bundle, sizeof bundle, p->bundle_id);
        else {
            CFBundleRef b = CFBundleGetMainBundle();
            CFStringRef id = b ? CFBundleGetIdentifier(b) : NULL;
            if (id) CFStringGetCString(id, bundle, sizeof bundle, kCFStringEncodingUTF8);
        }
        if (bundle[0] && mac_managed(bundle, out, cap)) return 1;
    }
#endif
#ifdef _WIN32
    if (p->vendor && p->app_name) {
        HKEY hives[2] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
        char sub[600], val[512];
        int h;
        snprintf(sub, sizeof sub, "SOFTWARE\\Policies\\%s\\%s", p->vendor, p->app_name);
        for (h = 0; h < 2; h++) {
            DWORD size = sizeof val;
            if (RegGetValueA(hives[h], sub, "LicenseKey", RRF_RT_REG_SZ, NULL, val, &size) == ERROR_SUCCESS && clean_key(val, out, cap)) return 1;
        }
    }
#endif
    if (clean_key(getenv("PURPLE_LICENSE_KEY"), out, cap)) return 1;
    snprintf(name, sizeof name, "%s.license-key", p->product_id);
    for (i = 0; name[i]; i++) if (!(name[i] == '.' || name[i] == '-' || name[i] == '_' || (name[i] >= '0' && name[i] <= '9') || (name[i] >= 'a' && name[i] <= 'z') || (name[i] >= 'A' && name[i] <= 'Z'))) name[i] = '_';
    copy(path, sizeof path, p->store_path);
    slash = strrchr(path, '/');
#ifdef _WIN32
    { char *bs = strrchr(path, '\\'); if (bs && (!slash || bs > slash)) slash = bs; }
#endif
    dirs[0] = NULL;
    if (slash) { *slash = 0; dirs[0] = path; }
#ifdef _WIN32
    { const char *pd = getenv("ProgramData"); snprintf(sysdir, sizeof sysdir, "%s\\purple", pd && *pd ? pd : "C:\\ProgramData"); dirs[1] = sysdir; }
#else
    (void)sysdir;
    dirs[1] = "/etc/purple";
#endif
    for (i = 0; i < 2; i++) {
        char full[1500];
        if (!dirs[i]) continue;
        snprintf(full, sizeof full, "%s/%s", dirs[i], name);
        if (key_from_file(full, out, cap)) return 1;
    }
    out[0] = 0;
    return 0;
}

/* The computer's own proxy setting (Windows Internet Options, Mac Network settings), as "http://host:port", and the
 * addresses it skips. 0 if there's none. */
static int system_proxy(char *url, size_t cap, char *bypass, size_t bcap) {
    bypass[0] = 0;
#if defined(_WIN32)
    {
        DWORD on = 0, size = sizeof on;
        char server[512], skip[1024], *https;
        const char *k = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        if (RegGetValueA(HKEY_CURRENT_USER, k, "ProxyEnable", RRF_RT_REG_DWORD, NULL, &on, &size) != ERROR_SUCCESS || !on) return 0;
        size = sizeof server;
        if (RegGetValueA(HKEY_CURRENT_USER, k, "ProxyServer", RRF_RT_REG_SZ, NULL, server, &size) != ERROR_SUCCESS) return 0;
        https = strstr(server, "https=");
        if (https) { char *end = strchr(https, ';'); if (end) *end = 0; https += 6; }
        else if (strchr(server, '=')) return 0;
        else https = server;
        if (strstr(https, "://")) snprintf(url, cap, "%s", https); else snprintf(url, cap, "http://%s", https);
        size = sizeof skip;
        if (RegGetValueA(HKEY_CURRENT_USER, k, "ProxyOverride", RRF_RT_REG_SZ, NULL, skip, &size) == ERROR_SUCCESS) {
            size_t i, o = 0;
            for (i = 0; skip[i] && o + 1 < bcap; i++) {
                if (!strncmp(skip + i, "<local>", 7)) { i += 6; continue; }
                bypass[o++] = skip[i] == ';' ? ',' : skip[i];
            }
            bypass[o] = 0;
        }
        return 1;
    }
#elif defined(__APPLE__)
    {
        CFDictionaryRef d = CFNetworkCopySystemProxySettings();
        int on = 0, port = 8080, ok = 0;
        char host[256] = {0};
        CFNumberRef n;
        CFStringRef h;
        CFArrayRef ex;
        if (!d) return 0;
        n = (CFNumberRef)CFDictionaryGetValue(d, CFSTR("HTTPSEnable"));
        if (n) CFNumberGetValue(n, kCFNumberIntType, &on);
        h = (CFStringRef)CFDictionaryGetValue(d, CFSTR("HTTPSProxy"));
        n = (CFNumberRef)CFDictionaryGetValue(d, CFSTR("HTTPSPort"));
        if (n) CFNumberGetValue(n, kCFNumberIntType, &port);
        if (on && h && CFStringGetCString(h, host, sizeof host, kCFStringEncodingUTF8) && host[0]) {
            CFIndex i, c;
            size_t o = 0;
            snprintf(url, cap, "http://%s:%d", host, port);
            ex = (CFArrayRef)CFDictionaryGetValue(d, CFSTR("ExceptionsList"));
            c = ex ? CFArrayGetCount(ex) : 0;
            for (i = 0; i < c; i++) {
                char one[256];
                CFStringRef s = (CFStringRef)CFArrayGetValueAtIndex(ex, i);
                if (s && CFStringGetCString(s, one, sizeof one, kCFStringEncodingUTF8) && o + strlen(one) + 2 < bcap) {
                    if (o) bypass[o++] = ',';
                    strcpy(bypass + o, one);
                    o += strlen(one);
                }
            }
            ok = 1;
        }
        CFRelease(d);
        return ok;
    }
#else
    (void)url; (void)cap; (void)bcap;
    return 0;
#endif
}

/* Sets this request's proxy. libcurl itself reads HTTPS_PROXY (and https_proxy, ALL_PROXY) and NO_PROXY. */
static void use_proxy(purple_t *p, CURL *c, const char *url) {
    static int looked = 0, have = 0;
    static char sys[512], skip[1024];
    const char *h = strstr(url, "://");
    if (p->proxy && !strcmp(p->proxy, "none")) { curl_easy_setopt(c, CURLOPT_PROXY, ""); return; }
    if (p->proxy) { curl_easy_setopt(c, CURLOPT_PROXY, p->proxy); curl_easy_setopt(c, CURLOPT_NOPROXY, ""); return; }
    /* This computer itself is never reached through a proxy. */
    h = h ? h + 3 : url;
    if (!strncmp(h, "localhost", 9) || !strncmp(h, "127.0.0.1", 9) || !strncmp(h, "[::1]", 5)) { curl_easy_setopt(c, CURLOPT_PROXY, ""); return; }
    if ((getenv("HTTPS_PROXY") && *getenv("HTTPS_PROXY")) || (getenv("https_proxy") && *getenv("https_proxy")) || (getenv("ALL_PROXY") && *getenv("ALL_PROXY")) || (getenv("all_proxy") && *getenv("all_proxy"))) return;
    if (!looked) { have = system_proxy(sys, sizeof sys, skip, sizeof skip); looked = 1; }
    if (have) {
        curl_easy_setopt(c, CURLOPT_PROXY, sys);
        curl_easy_setopt(c, CURLOPT_NOPROXY, skip[0] ? skip : "localhost,127.0.0.1,::1");
    }
}

/* Returns the HTTP status, or 0 if purple couldn't be reached. body gets the reply. */
static long http(purple_t *p, const char *method, const char *url, const char *json, pp_buf *body) {
    CURL *c;
    struct curl_slist *h = NULL;
    long status = 0;
    char ua[64];
    if (!global_init_done) { curl_global_init(CURL_GLOBAL_DEFAULT); global_init_done = 1; }
    c = curl_easy_init();
    if (!c) return 0;
    snprintf(ua, sizeof ua, "purple-c/%s", PURPLE_SDK_VERSION);
    h = curl_slist_append(h, "Accept: application/json");
    if (json) h = curl_slist_append(h, "Content-Type: application/json");
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, h);
    curl_easy_setopt(c, CURLOPT_USERAGENT, ua);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, p->timeout);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, body);
    if (!strcmp(method, "POST")) curl_easy_setopt(c, CURLOPT_POSTFIELDS, json ? json : "");
    use_proxy(p, c, url);
    if (curl_easy_perform(c) == CURLE_OK) curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(h);
    curl_easy_cleanup(c);
    return status;
}

/* ---------------------------------------------------------------------------------------------------------------- */

purple_t *purple_new(const purple_config *cfg, char *err, size_t err_len) {
    purple_t *p;
    size_t i;
    if (err && err_len) err[0] = 0;
    if (!cfg || !cfg->product_id || !*cfg->product_id) { if (err) copy(err, err_len, "purple: product_id is required."); return NULL; }
    if (!cfg->public_keys || !cfg->public_key_count) { if (err) copy(err, err_len, "purple: add your public signing key (Settings, Developers) to public_keys."); return NULL; }
    if (!cfg->app_version || !*cfg->app_version) { if (err) copy(err, err_len, "purple: app_version is required."); return NULL; }
    if (cfg->self_check_team_id && *cfg->self_check_team_id && !pp_team_id(cfg->self_check_team_id, NULL)) { if (err) copy(err, err_len, "purple: self_check_team_id must be your 10-character Apple Team ID, like A1B2C3D4E5 (Apple Developer, Membership details)."); return NULL; }
    for (i = 0; i < cfg->public_key_count; i++) {
        uint8_t pk[32 + 4];
        if (!cfg->public_keys[i] || pp_b64_decode(cfg->public_keys[i], pk, sizeof pk) != 32) { if (err) copy(err, err_len, "purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys."); return NULL; }
    }
    p = (purple_t *)calloc(1, sizeof *p);
    p->product_id = strdup(cfg->product_id);
    p->app_version = strdup(cfg->app_version);
    p->app_released_at = dup_or_null(cfg->app_released_at);
    p->api_base = strdup(cfg->api_base && *cfg->api_base ? cfg->api_base : DEFAULT_API);
    {
        size_t n = strlen(p->api_base);
        while (n && p->api_base[n - 1] == '/') p->api_base[--n] = 0;
        if (n >= 3 && !strcmp(p->api_base + n - 3, "/v1")) { n -= 3; p->api_base[n] = 0; }
        while (n && p->api_base[n - 1] == '/') p->api_base[--n] = 0;
    }
    if (cfg->device_name && *cfg->device_name) p->device_name = strdup(cfg->device_name);
    else {
        char host[256] = "Computer";
#ifdef _WIN32
        DWORD n = sizeof host; GetComputerNameA(host, &n);
#else
        gethostname(host, sizeof host);
#endif
        p->device_name = strdup(host);
    }
    p->store_path = cfg->store_path && *cfg->store_path ? strdup(cfg->store_path) : default_store(cfg->product_id);
    p->vendor = dup_or_null(cfg->vendor);
    p->app_name = dup_or_null(cfg->app_name);
    p->bundle_id = dup_or_null(cfg->bundle_id);
    p->proxy = dup_or_null(cfg->proxy);
    p->managed_off = cfg->managed_key_off;
    p->integrity_off = cfg->integrity_check_off;
    p->vm_off = cfg->vm_check_off;
    p->anti_debug = cfg->anti_debug ? 1 : 0;
    if (cfg->self_check_team_id && *cfg->self_check_team_id) pp_team_id(cfg->self_check_team_id, p->self_team);
    p->self_thorough = cfg->self_check_thorough ? 1 : 0;
    p->machine_id = dup_or_null(cfg->machine_id);
    p->keys = (char **)calloc(cfg->public_key_count, sizeof(char *));
    for (i = 0; i < cfg->public_key_count; i++) p->keys[p->key_count++] = strdup(cfg->public_keys[i] ? cfg->public_keys[i] : "");
    p->timeout = cfg->timeout_seconds > 0 ? cfg->timeout_seconds : 10;
    return p;
}

void purple_free(purple_t *p) {
    size_t i;
    if (!p) return;
    for (i = 0; i < p->key_count; i++) free(p->keys[i]);
    free(p->keys); free(p->product_id); free(p->app_version); free(p->app_released_at); free(p->api_base);
    free(p->device_name); free(p->store_path); free(p->machine_id);
    free(p->vendor); free(p->app_name); free(p->bundle_id); free(p->proxy); free(p);
}

static purple_state blank(const saved_t *s, int offline) {
    purple_state r;
    memset(&r, 0, sizeof r);
    r.offline = offline;
    r.activation_limit = -1; r.launches_left = -1;
    if (s) copy(r.license_key, sizeof r.license_key, s->license_key);
    return r;
}
static purple_state fail(purple_state r, purple_reason why, const char *msg) { r.valid = 0; r.reason = why; if (msg) copy(r.message, sizeof r.message, msg); return r; }

static int self_check_fails(purple_t *p) {
    if (!p->self_team[0]) return 0;
    if (!p->self_done) { p->self_result = purple_check_signature(p->self_team, p->self_thorough); p->self_done = 1; }
    return !p->self_result.ok;
}

static purple_state tampered(purple_t *p) {
    saved_t s = load(p);
    purple_state r = fail(blank(&s, 1), PURPLE_TAMPERED, "This copy of the app has been modified, so the license can't be used with it. Download the app again from its official site.");
    saved_free(&s);
    return r;
}

/* Whether a saved payload is for a floating key. */
static int purple__payload_floating(const char *payload) {
    uint8_t *raw = (uint8_t *)malloc(strlen(payload) + 4);
    long n = pp_b64_decode(payload, raw, strlen(payload) + 4);
    int f = 0;
    if (n >= 0) { pj *lic; raw[n] = 0; lic = pj_parse((const char *)raw); if (lic) { f = pj_is_true(lic, "floating"); pj_free(lic); } }
    free(raw);
    return f;
}

/* Decide from a signed payload, the same way as every purple SDK. */
static void copy_license_json(char *out, size_t cap, const char *raw) {
    const char *at = strstr(raw, "\"protected\":{");
    const char *end = at ? strchr(at, '}') : NULL;
    size_t head, tail;
    out[0] = 0;
    if (!at || !end) { head = strlen(raw); if (head + 1 <= cap) memcpy(out, raw, head + 1); return; }
    if (at > raw && at[-1] == ',') at--;
    else if (end[1] == ',') end++;
    head = (size_t)(at - raw);
    tail = strlen(end + 1);
    if (head + tail + 1 > cap) return;
    memcpy(out, raw, head);
    memcpy(out + head, end + 1, tail + 1);
}

static int keep_reply(purple_t *p, const char *payload, const char *sig, const char *code) {
    static const char *const kept[] = { "disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit" };
    uint8_t *raw;
    long n;
    pj *lic;
    size_t i;
    int keep = 0;
    if (!purple_verify_signature(payload, sig, (const char *const *)p->keys, p->key_count)) return 0;
    raw = (uint8_t *)malloc(strlen(payload) + 4);
    if (!raw) return 0;
    n = pp_b64_decode(payload, raw, strlen(payload) + 4);
    if (n >= 0) {
        raw[n] = 0;
        lic = pj_parse((const char *)raw);
        if (lic) {
            const char *c = code ? code : pj_str(lic, "error_code");
            if (pj_is_true(lic, "valid")) keep = 1;
            else if (c) for (i = 0; i < sizeof kept / sizeof kept[0]; i++) if (!strcmp(c, kept[i])) keep = 1;
            pj_free(lic);
        }
    }
    free(raw);
    return keep;
}

static purple_state judge(purple_t *p, saved_t *s, const char *payload, const char *signature, int offline, const char *server_msg) {
    purple_state r = blank(s, offline);
    uint8_t *raw;
    long n;
    pj *lic;
    const char *st;
    double d;
    long long now, latest, until;
    if (self_check_fails(p)) return tampered(p);
    if (server_msg) copy(r.message, sizeof r.message, server_msg);
    if (!purple_verify_signature(payload, signature, (const char *const *)p->keys, p->key_count)) return fail(r, PURPLE_BAD_SIGNATURE, NULL);
    raw = (uint8_t *)malloc(strlen(payload) + 4);
    n = pp_b64_decode(payload, raw, strlen(payload) + 4);
    if (n < 0) { free(raw); return fail(r, PURPLE_BAD_SIGNATURE, NULL); }
    raw[n] = 0;
    lic = pj_parse((const char *)raw);
    copy_license_json(r.license_json, sizeof r.license_json, (const char *)raw);
    free(raw);
    if (!lic) return fail(r, PURPLE_BAD_SIGNATURE, NULL);
    copy(r.license_id, sizeof r.license_id, pj_str(lic, "license_id"));
    copy(r.tier, sizeof r.tier, pj_str(lic, "tier"));
    st = pj_str(lic, "status");
    copy(r.status, sizeof r.status, st);
    copy(r.instance_id, sizeof r.instance_id, pj_str(lic, "instance_id"));
    copy(r.expires_at, sizeof r.expires_at, pj_str(lic, "expires_at"));
    copy(r.valid_until, sizeof r.valid_until, pj_str(lic, "valid_until"));
    if (pj_has_number(lic, "activation_limit", &d)) r.activation_limit = (long)d;
    if (pj_has_number(lic, "activation_usage", &d)) r.activation_usage = (long)d;
    if (pj_has_number(lic, "launches_left", &d)) r.launches_left = (long)d;
    r.test_mode = pj_is_true(lic, "test_mode");
    r.trial = pj_is_true(lic, "trial");
    r.floating = pj_is_true(lic, "floating");
    if (pj_has_number(lic, "heartbeat_seconds", &d)) r.heartbeat_seconds = (long)d;
    copy(r.lease_expires_at, sizeof r.lease_expires_at, pj_str(lic, "lease_expires_at"));
#define DONE(why) do { purple_reason why_ = (why); pj_free(lic); return fail(r, why_, NULL); } while (0)
    if (!pj_str(lic, "product_id") || strcmp(pj_str(lic, "product_id"), p->product_id)) DONE(PURPLE_WRONG_PRODUCT);
    /* A "no" from purple (suspended, expired) comes without an instance, so it's decided first. */
    if (st && !strcmp(st, "disabled")) DONE(PURPLE_DISABLED);
    if (!pj_is_true(lic, "valid")) DONE(reason_for(pj_str(lic, "error_code"), st && !strcmp(st, "expired") ? PURPLE_EXPIRED : PURPLE_SERVER));
    if (!pj_str(lic, "instance_id") || !s->instance_id || strcmp(pj_str(lic, "instance_id"), s->instance_id)) DONE(PURPLE_NOT_ACTIVATED);
    if (pj_str(lic, "device") && strcmp(pj_str(lic, "device"), purple_device_id(p))) DONE(PURPLE_WRONG_DEVICE);
    now = now_s(p);
    latest = s->latest_seen;
    { long long checked = pp_parse_time(pj_str(lic, "checked_at")); if (checked > latest) latest = checked; }
    if (offline && now < latest - DAY) DONE(PURPLE_CLOCK_CHANGED);
    if (now > latest) { s->latest_seen = now; save(p, s); }
    until = pp_parse_time(pj_str(lic, "valid_until"));
    if (offline && (until < 0 || now > until)) DONE(pj_is_null(lic, "launch_limit") ? PURPLE_OFFLINE_TOO_LONG : PURPLE_NOT_ACTIVATED);
#undef DONE
    pj_free(lic);
    r.valid = 1; r.reason = PURPLE_OK;
    return r;
}

purple_state purple_status(purple_t *p) {
    saved_t s;
    purple_state r;
    if (self_check_fails(p)) return tampered(p);
    s = load(p);
    if (!s.license_key && !(s.trial && s.payload)) r = fail(blank(&s, 1), PURPLE_NO_LICENSE, NULL);
    else if (!s.payload || !s.signature || !s.instance_id) r = fail(blank(&s, 1), PURPLE_NOT_ACTIVATED, NULL);
    else r = judge(p, &s, s.payload, s.signature, 1, NULL);
    saved_free(&s);
    return r;
}

#if defined(__APPLE__) || defined(_WIN32)
/* Runs a command and keeps the first `cap` bytes of what it prints. Returns its exit status, or -1. */
static int run_capture(const char *cmd, char *out, size_t cap) {
    FILE *f;
    size_t n;
#ifdef _WIN32
    f = _popen(cmd, "r");
#else
    f = popen(cmd, "r");
#endif
    out[0] = 0;
    if (!f) return -1;
    n = fread(out, 1, cap - 1, f);
    out[n] = 0;
#ifdef _WIN32
    return _pclose(f);
#else
    { int st = pclose(f); return st >= 0 && (st & 0x7f) == 0 ? (st >> 8) & 0xff : -1; }
#endif
}
#endif

const char *purple_integrity_report(void) {
    static char report[300];
    static int done;
    char path[2048] = {0}, out[4096], sha_hex[65] = {0}, signer[160] = {0};
    const char *signed_s = "null", *os;
    if (done) return report;
    done = 1;
#if defined(__APPLE__)
    { uint32_t sz = sizeof path; if (_NSGetExecutablePath(path, &sz) != 0) path[0] = 0; }
    os = "darwin";
#elif defined(_WIN32)
    GetModuleFileNameA(NULL, path, sizeof path);
    os = "win32";
#else
    { ssize_t n = readlink("/proc/self/exe", path, sizeof path - 1); path[n > 0 ? n : 0] = 0; }
    os = "linux";
#endif
    if (*path && !strchr(path, '\'') && !strchr(path, '"')) {
#if defined(__APPLE__) || defined(_WIN32)
        char cmd[2300];
#endif
#if defined(__APPLE__)
        char target[2048];
        char *app = strstr(path, ".app/");
        int st;
        snprintf(target, sizeof target, "%.*s", app ? (int)(app - path + 4) : (int)strlen(path), path);
        snprintf(cmd, sizeof cmd, "/usr/bin/codesign --verify --strict '%s' 2>/dev/null", target);
        st = run_capture(cmd, out, sizeof out);
        signed_s = st == 0 ? "true" : st == 1 || st == 3 ? "false" : "null";
        if (st == 0) {
            char *t;
            snprintf(cmd, sizeof cmd, "/usr/bin/codesign -dv --verbose=2 '%s' 2>&1", target);
            run_capture(cmd, out, sizeof out);
            t = strstr(out, "TeamIdentifier=");
            if (t) { size_t k = 0; t += 15; while (t[k] && t[k] != '\n' && k < sizeof signer - 1) { signer[k] = t[k]; k++; } signer[k] = 0; if (!strcmp(signer, "not set")) signer[0] = 0; }
        }
#elif defined(_WIN32)
        char *nl, *cn;
        snprintf(cmd, sizeof cmd, "powershell.exe -NoProfile -NonInteractive -Command \"$s = Get-AuthenticodeSignature -LiteralPath '%s'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject\"", path);
        run_capture(cmd, out, sizeof out);
        nl = strchr(out, '\n');
        if (nl) *nl = 0;
        { size_t k = strlen(out); while (k && (out[k - 1] == '\r' || out[k - 1] == ' ')) out[--k] = 0; }
        signed_s = !strcmp(out, "Valid") || !strcmp(out, "NotTrusted") ? "true" : !strcmp(out, "NotSigned") || !strcmp(out, "HashMismatch") ? "false" : "null";
        if (nl && !strcmp(signed_s, "true") && (cn = strstr(nl + 1, "CN=")) != NULL) {
            size_t k = 0; cn += 3; if (*cn == '"') cn++;
            while (cn[k] && cn[k] != ',' && cn[k] != '"' && cn[k] != '\r' && cn[k] != '\n' && k < sizeof signer - 1) { signer[k] = cn[k]; k++; }
            signer[k] = 0;
        }
#endif
    }
    if (*path) {
        FILE *f = fopen(path, "rb");
        if (f) {
            pp_sha256 c; uint8_t d[32]; size_t n, i;
            pp_sha256_init(&c);
            while ((n = fread(out, 1, sizeof out, f)) > 0) pp_sha256_update(&c, out, n);
            fclose(f);
            pp_sha256_final(&c, d);
            for (i = 0; i < 32; i++) snprintf(sha_hex + i * 2, 3, "%02x", d[i]);
        }
    }
    {
        size_t k;
        for (k = 0; signer[k]; k++) if (signer[k] == '"' || signer[k] == '\\' || (unsigned char)signer[k] < 32) signer[k] = '_';
    }
    snprintf(report, sizeof report, "{\"v\":1,\"os\":\"%s\",\"signed\":%s,\"signer\":%s%s%s,\"sha256\":%s%s%s}", os, signed_s,
             *signer ? "\"" : "", *signer ? signer : "null", *signer ? "\"" : "", *sha_hex ? "\"" : "", *sha_hex ? sha_hex : "null", *sha_hex ? "\"" : "");
    return report;
}

const char *purple_vm_classify(const char *vendor, const char *product, int hypervisor) {
    static const struct { const char *needles[3]; const char *name; } patterns[] = {
        {{" vmware"}, "vmware"},
        {{" virtualbox", " innotek"}, "virtualbox"},
        {{" parallels"}, "parallels"},
        {{" qemu"}, "qemu"},
        {{" kvm "}, "kvm"},
        {{" xen ", " hvm domu "}, "xen"},
        {{" bochs"}, "bochs"},
        {{" bhyve"}, "bhyve"},
        {{" virtualmac"}, "apple"},
        {{" microsoft corporation virtual machine "}, "hyperv"},
        {{" amazon ec2 "}, "amazon"},
        {{" google compute engine "}, "google"},
        {{" digitalocean"}, "digitalocean"},
        {{" openstack"}, "openstack"},
        {{" goldfish ", " ranchu ", " sdk gphone"}, "android_emulator"},
    };
    const char *parts[2];
    char text[1100];
    size_t n = 0, i, k;
    int space = 1;
    parts[0] = vendor ? vendor : "";
    parts[1] = product ? product : "";
    text[n++] = ' ';
    for (i = 0; i < 2; i++) {
        const char *c;
        for (c = parts[i]; *c && n < sizeof text - 2; c++) {
            char ch = *c;
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) { text[n++] = ch; space = 0; }
            else if (!space) { text[n++] = ' '; space = 1; }
        }
        if (!space) { text[n++] = ' '; space = 1; }
    }
    text[n] = 0;
    for (i = 0; i < sizeof patterns / sizeof patterns[0]; i++)
        for (k = 0; k < 3 && patterns[i].needles[k]; k++)
            if (strstr(text, patterns[i].needles[k])) return patterns[i].name;
    return hypervisor ? "other" : "";
}

#if !defined(__APPLE__) && !defined(_WIN32)
static void vm_read(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "r");
    size_t n = 0;
    out[0] = 0;
    if (!f) return;
    n = fread(out, 1, cap - 1, f);
    fclose(f);
    out[n] = 0;
    while (n && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) out[--n] = 0;
}
#endif

const char *purple_vm_report(void) {
    static char memo[32];
    static int done;
    char vendor[600] = {0}, product[300] = {0};
    int hypervisor = 0;
    if (done) return *memo ? memo : NULL;
    done = 1;
#if defined(__APPLE__)
    {
        size_t len = sizeof product - 1;
        int present = 0;
        if (sysctlbyname("hw.model", product, &len, NULL, 0) != 0) product[0] = 0;
        else product[len < sizeof product ? len : sizeof product - 1] = 0;
        len = sizeof present;
        if (sysctlbyname("kern.hv_vmm_present", &present, &len, NULL, 0) == 0) hypervisor = present == 1;
    }
#elif defined(_WIN32)
    {
        DWORD len = sizeof vendor;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer", RRF_RT_REG_SZ, NULL, vendor, &len) != ERROR_SUCCESS) vendor[0] = 0;
        len = sizeof product;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName", RRF_RT_REG_SZ, NULL, product, &len) != ERROR_SUCCESS) product[0] = 0;
    }
#else
    {
        static const char *const sources[] = { "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor", "/sys/hypervisor/type" };
        char part[200], line[16384];
        size_t i;
        FILE *f;
        for (i = 0; i < sizeof sources / sizeof sources[0]; i++) {
            vm_read(sources[i], part, sizeof part);
            if (*part && strlen(vendor) + strlen(part) + 2 < sizeof vendor) { if (*vendor) strcat(vendor, " "); strcat(vendor, part); }
        }
        vm_read("/sys/class/dmi/id/product_name", product, sizeof product);
        f = fopen("/proc/cpuinfo", "r");
        if (f) {
            while (fgets(line, sizeof line, f)) {
                if (strncmp(line, "flags", 5)) continue;
                { size_t m = strlen(line); if (m && line[m - 1] == '\n') line[m - 1] = ' '; else if (m + 1 < sizeof line) { line[m] = ' '; line[m + 1] = 0; } }
                hypervisor = strstr(line, " hypervisor ") != NULL;
                break;
            }
            fclose(f);
        }
    }
#endif
    snprintf(memo, sizeof memo, "%s", purple_vm_classify(vendor, product, hypervisor));
    return *memo ? memo : NULL;
}

/* This copy's own secret (32 random bytes, base64url), made once and kept beside the saved state. Protected content is
 * sealed with it. Returns 1 with out filled, 0 if no randomness was available. */
static int random_bytes(uint8_t *b, size_t n) {
#ifdef _WIN32
    HCRYPTPROV h;
    int ok = CryptAcquireContextA(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) && CryptGenRandom(h, (DWORD)n, b);
    if (ok) CryptReleaseContext(h, 0);
    return ok;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got = f ? fread(b, 1, n, f) : 0;
    if (f) fclose(f);
    return got == n;
#endif
}
static void b64url_encode(const uint8_t *in, size_t n, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) { unsigned v = in[i] << 16 | in[i + 1] << 8 | in[i + 2]; out[o++] = T[v >> 18]; out[o++] = T[v >> 12 & 63]; out[o++] = T[v >> 6 & 63]; out[o++] = T[v & 63]; }
    if (n - i == 1) { unsigned v = in[i] << 16; out[o++] = T[v >> 18]; out[o++] = T[v >> 12 & 63]; }
    else if (n - i == 2) { unsigned v = in[i] << 16 | in[i + 1] << 8; out[o++] = T[v >> 18]; out[o++] = T[v >> 12 & 63]; out[o++] = T[v >> 6 & 63]; }
    out[o] = 0;
}
static int device_secret(purple_t *p, char out[48]) {
    char path[1100];
    FILE *f;
    uint8_t b[32];
    size_t n;
    snprintf(path, sizeof path, "%s.secret", p->store_path);
    f = fopen(path, "rb");
    if (f) { n = fread(out, 1, 43, f); fclose(f); out[n] = 0; if (n == 43) return 1; }
    if (!random_bytes(b, sizeof b)) return 0;
    b64url_encode(b, sizeof b, out);
    crypto_wipe(b, sizeof b);
    f = fopen(path, "wb");
    if (f) { fwrite(out, 1, 43, f); fclose(f); }
#ifndef _WIN32
    chmod(path, 0600);
#endif
    return 1;
}

long purple_open_sealed(const char *device_secret_b64, const char *instance_id, const char *nonce_b64, const char *data_b64, char *out, size_t cap) {
    uint8_t key[33], nonce[13], *data;
    long n, len;
    crypto_aead_ctx ctx;
    if (!device_secret_b64 || !instance_id || !nonce_b64 || !data_b64 || !out || !cap) return -1;
    if (pp_b64_decode(device_secret_b64, key, sizeof key) != 32 || pp_b64_decode(nonce_b64, nonce, sizeof nonce) != 12) return -1;
    data = (uint8_t *)malloc(strlen(data_b64) + 4);
    n = data ? pp_b64_decode(data_b64, data, strlen(data_b64) + 4) : -1;
    if (n < 16 || (size_t)(n - 16) + 1 > cap) { free(data); crypto_wipe(key, sizeof key); return -1; }
    len = n - 16;
    crypto_aead_init_ietf(&ctx, key, nonce);
    if (crypto_aead_read(&ctx, (uint8_t *)out, data + len, (const uint8_t *)instance_id, strlen(instance_id), data, (size_t)len)) len = -1;
    else out[len] = 0;
    crypto_wipe(&ctx, sizeof ctx); crypto_wipe(key, sizeof key); free(data);
    if (len < 0) out[0] = 0;
    return len;
}

/* The decrypted values (a JSON object), malloc'd, or NULL. */
static char *open_values(purple_t *p) {
    purple_state st = purple_status(p);
    saved_t s;
    char secret[48], *res = NULL;
    uint8_t *raw;
    long n;
    pj *lic;
    const pj *sealed;
    if (!st.valid) return NULL;
    s = load(p);
    if (s.payload && s.instance_id && device_secret(p, secret)) {
        raw = (uint8_t *)malloc(strlen(s.payload) + 4);
        n = raw ? pp_b64_decode(s.payload, raw, strlen(s.payload) + 4) : -1;
        if (n >= 0) {
            raw[n] = 0;
            lic = pj_parse((const char *)raw);
            sealed = lic ? pj_get(lic, "protected") : NULL;
            if (sealed && pj_str(sealed, "data") && pj_str(sealed, "nonce") && pj_str(sealed, "alg") && !strcmp(pj_str(sealed, "alg"), "chacha20-poly1305")) {
                size_t cap = strlen(pj_str(sealed, "data")) + 1;
                res = (char *)malloc(cap);
                if (res && purple_open_sealed(secret, s.instance_id, pj_str(sealed, "nonce"), pj_str(sealed, "data"), res, cap) < 0) { free(res); res = NULL; }
            }
            pj_free(lic);
        }
        free(raw);
    }
    crypto_wipe(secret, sizeof secret);
    saved_free(&s);
    return res;
}

long purple_protected_values(purple_t *p, char *out, size_t cap) {
    char *v = open_values(p);
    long n;
    if (!out || !cap) { free(v); return -1; }
    out[0] = 0;
    if (!v) return 0;
    n = (long)strlen(v);
    if ((size_t)n + 1 > cap) n = -1; else memcpy(out, v, (size_t)n + 1);
    free(v);
    return n;
}

long purple_protected_value(purple_t *p, const char *name, char *out, size_t cap) {
    char *v = open_values(p);
    pj *j;
    const char *x;
    long n = 0;
    if (!out || !cap || !name) { free(v); return -1; }
    out[0] = 0;
    if (!v) return 0;
    j = pj_parse(v);
    x = j ? pj_str(j, name) : NULL;
    if (x) { n = (long)strlen(x); if ((size_t)n + 1 > cap) n = -1; else memcpy(out, x, (size_t)n + 1); }
    pj_free(j);
    free(v);
    return n;
}

static const pj *features_of(const purple_state *s, pj **doc) {
    const pj *f;
    *doc = NULL;
    if (!s || !s->valid || !s->license_json[0]) return NULL;
    *doc = pj_parse(s->license_json);
    f = *doc ? pj_get(*doc, "features") : NULL;
    return f && f->type == PJ_ARRAY ? f : NULL;
}

int purple_has_feature(const purple_state *s, const char *code) {
    pj *doc;
    const pj *f = features_of(s, &doc), *x;
    int found = 0;
    if (code && f) for (x = f->child; x && !found; x = x->next) found = x->type == PJ_STRING && !strcmp(x->str, code);
    pj_free(doc);
    return found;
}

long purple_features(const purple_state *s, char *out, size_t cap) {
    pj *doc;
    const pj *f = features_of(s, &doc), *x;
    size_t n = 0, len;
    if (!out || !cap) { pj_free(doc); return -1; }
    out[0] = 0;
    if (f) for (x = f->child; x; x = x->next) {
        if (x->type != PJ_STRING) continue;
        len = strlen(x->str);
        if (n + (n ? 1 : 0) + len + 1 > cap) { pj_free(doc); out[0] = 0; return -1; }
        if (n) out[n++] = '\n';
        memcpy(out + n, x->str, len + 1);
        n += len;
    }
    pj_free(doc);
    return (long)n;
}

/* POST /v1/licenses/{kind}. Returns the HTTP status (0 = unreachable) and the parsed reply. */
static long call_with(purple_t *p, const char *kind, const saved_t *s, long amount, pj **reply) {
    pp_buf body = {0}, out = {0};
    char url[1200];
    long status;
    pp_buf_adds(&body, "{\"license_key\":"); pp_buf_json_string(&body, s->license_key ? s->license_key : "");
    pp_buf_adds(&body, ",\"product_id\":"); pp_buf_json_string(&body, p->product_id);
    pp_buf_adds(&body, ",\"app_version\":"); pp_buf_json_string(&body, p->app_version);
    if (p->app_released_at) { pp_buf_adds(&body, ",\"app_released_at\":"); pp_buf_json_string(&body, p->app_released_at); }
    if (!strcmp(kind, "activate")) {
        pp_buf_adds(&body, ",\"instance_name\":"); pp_buf_json_string(&body, p->device_name);
        pp_buf_adds(&body, ",\"fingerprint\":"); pp_buf_json_string(&body, purple_device_id(p));
    } else { pp_buf_adds(&body, ",\"instance_id\":"); pp_buf_json_string(&body, s->instance_id ? s->instance_id : ""); }
    if (strcmp(kind, "deactivate")) {
        char secret[48];
        if (device_secret(p, secret)) { pp_buf_adds(&body, ",\"device_secret\":"); pp_buf_json_string(&body, secret); }
        crypto_wipe(secret, sizeof secret);
        if (!p->integrity_off) { pp_buf_adds(&body, ",\"integrity\":"); pp_buf_json_string(&body, purple_integrity_report()); }
        if (!p->vm_off && purple_vm_report()) { pp_buf_adds(&body, ",\"vm\":"); pp_buf_json_string(&body, purple_vm_report()); }
    }
    if (amount) { char a[32]; snprintf(a, sizeof a, "%ld", amount); pp_buf_adds(&body, ",\"amount\":"); pp_buf_json_string(&body, a); }
    if (strcmp(kind, "use") && strcmp(kind, "deactivate")) {
        if (p->feature) { pp_buf_adds(&body, ",\"feature\":"); pp_buf_json_string(&body, p->feature); }
        if (p->nonce) { pp_buf_adds(&body, ",\"nonce\":"); pp_buf_json_string(&body, p->nonce); }
        if (p->quiet) pp_buf_adds(&body, ",\"count_launch\":\"false\"");
    }
    pp_buf_adds(&body, "}");
    snprintf(url, sizeof url, "%s%s%s", p->api_base, pp_reveal(1), kind);
    status = http(p, "POST", url, body.s, &out);
    *reply = status ? pj_parse(out.s) : NULL;
    if (status && !*reply) status = 0;   /* not JSON: treat as unreachable */
    pp_buf_free(&body); pp_buf_free(&out);
    return status;
}

static long call(purple_t *p, const char *kind, const saved_t *s, pj **reply) { return call_with(p, kind, s, 0, reply); }

purple_usage purple_usage_of(const purple_state *s) {
    purple_usage u;
    pj *lic;
    double d;
    const char *t;
    memset(&u, 0, sizeof u);
    u.limit = -1; u.left = -1;
    if (!s || !s->license_json[0] || !(lic = pj_parse(s->license_json))) return u;
    u.ok = 1;
    if (pj_has_number(lic, "usage_limit", &d)) u.limit = (long long)d;
    if (pj_has_number(lic, "usage_used", &d)) u.used = (long long)d;
    if (pj_has_number(lic, "usage_left", &d)) u.left = (long long)d;
    if ((t = pj_str(lic, "usage_period"))) copy(u.period, sizeof u.period, t);
    if ((t = pj_str(lic, "usage_resets_at"))) copy(u.resets_at, sizeof u.resets_at, t);
    pj_free(lic);
    return u;
}

purple_bundle purple_bundle_of(const purple_state *s) {
    purple_bundle b;
    pj *lic;
    const pj *o;
    const char *t;
    memset(&b, 0, sizeof b);
    if (!s || !s->license_json[0] || !(lic = pj_parse(s->license_json))) return b;
    o = pj_get(lic, "bundle");
    if (o && (t = pj_str(o, "id"))) {
        b.found = 1;
        copy(b.id, sizeof b.id, t);
        if ((t = pj_str(o, "name"))) copy(b.name, sizeof b.name, t);
        if ((t = pj_str(o, "tier_id"))) copy(b.tier_id, sizeof b.tier_id, t);
        if ((t = pj_str(o, "tier"))) copy(b.tier, sizeof b.tier, t);
    }
    pj_free(lic);
    return b;
}

static purple_usage record_usage_inner(purple_t *p, long amount) {
    saved_t s = load(p);
    pj *j = NULL;
    long status;
    const pj *block;
    const char *payload, *sig, *code, *msg;
    purple_state st;
    purple_usage u;
    int ok;
    if (!amount || amount > 1000000 || amount < -1000000) {
        saved_free(&s);
        st = purple_status(p); u = purple_usage_of(&st); u.ok = 0;
        copy(u.error_code, sizeof u.error_code, "invalid_request");
        copy(u.message, sizeof u.message, "The amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000.");
        return u;
    }
    if (!s.license_key || !s.instance_id) {
        saved_free(&s);
        st = purple_status(p); u = purple_usage_of(&st); u.ok = 0;
        copy(u.error_code, sizeof u.error_code, "not_activated");
        return u;
    }
    status = call_with(p, "use", &s, amount, &j);
    if (!status || status >= 500) {
        pj_free(j); saved_free(&s);
        st = purple_status(p); u = purple_usage_of(&st); u.ok = 0;
        copy(u.error_code, sizeof u.error_code, "unreachable");
        return u;
    }
    block = pj_get(j, "purple");
    payload = pj_str(block, "payload"); sig = pj_str(block, "signature");
    if (payload && sig && keep_reply(p, payload, sig, NULL)) {
        saved_t fresh = load(p);
        free(fresh.payload); free(fresh.signature);
        fresh.payload = strdup(payload); fresh.signature = strdup(sig);
        st = judge(p, &fresh, fresh.payload, fresh.signature, 0, NULL);
        if (st.valid) save(p, &fresh);
        saved_free(&fresh);
    }
    ok = pj_is_true(j, "used");
    code = pj_str(j, "error_code"); msg = pj_str(j, "error");
    st = purple_status(p);
    u = purple_usage_of(&st);
    u.ok = ok;
    if (!ok) { copy(u.error_code, sizeof u.error_code, code ? code : "server"); copy(u.message, sizeof u.message, msg); }
    pj_free(j); saved_free(&s);
    return u;
}

purple_usage purple_record_usage(purple_t *p, long amount) {
    purple_state st;
    purple_usage u;
    if (!self_check_fails(p)) return record_usage_inner(p, amount);
    st = tampered(p);
    u = purple_usage_of(&st);
    u.ok = 0;
    copy(u.error_code, sizeof u.error_code, "tampered");
    memcpy(u.message, st.message, sizeof u.message < sizeof st.message ? sizeof u.message : sizeof st.message);
    u.message[sizeof u.message - 1] = 0;
    return u;
}

static purple_state activate_inner(purple_t *p, const char *key) {
    saved_t s = load(p), prev;
    pj *j = NULL;
    long status;
    const pj *block;
    const char *payload, *sig, *msg;
    purple_state r;
    char *k = strdup(key ? key : ""), *t = k;
    while (*t == ' ' || *t == '\t' || *t == '\n') t++;
    { size_t n = strlen(t); while (n && (t[n - 1] == ' ' || t[n - 1] == '\n' || t[n - 1] == '\r' || t[n - 1] == '\t')) t[--n] = 0; }
    prev = s;
    memset(&s, 0, sizeof s);
    s.license_key = strdup(t); s.latest_seen = prev.latest_seen; s.beta = prev.beta; s.beta_allowed = prev.beta_allowed; s.floating = prev.floating;
    free(k);
    status = call(p, "activate", &s, &j);
    if (!status) {
        r = fail(blank(&s, 1), PURPLE_SERVER, "Couldn't reach the license server. Check your internet connection and try again.");
        saved_free(&s); saved_free(&prev);
        return r;
    }
    block = pj_get(j, "purple");
    payload = pj_str(block, "payload"); sig = pj_str(block, "signature"); msg = pj_str(j, "error");
    if (!pj_is_true(j, "activated") || !payload || !sig) {
        const char *code = pj_str(j, "error_code");
        int no_seats = code && !strcmp(code, "no_seats");
        purple_reason why = reason_for(code, status == 404 ? PURPLE_NO_LICENSE : PURPLE_SERVER);
        r = fail(blank(&s, 0), why, msg);
        r.floating = no_seats;
        copy(r.error_code, sizeof r.error_code, code);
        /* Floating, all seats taken: keep the key, so the next purple_check tries for a seat again. */
        if (no_seats) { s.floating = 1; save(p, &s); }
        { const pj *reg = pj_get(j, "registration"); copy(r.registration_url, sizeof r.registration_url, pj_str(reg, "url")); }
        if (payload) {
            /* Show the license's details (status, tier) even though it's a no. */
            uint8_t *raw = (uint8_t *)malloc(strlen(payload) + 4);
            long n = pp_b64_decode(payload, raw, strlen(payload) + 4);
            if (n >= 0) { pj *lic; raw[n] = 0; lic = pj_parse((const char *)raw);
                if (lic) { const char *st = pj_str(lic, "status"); copy(r.status, sizeof r.status, st);
                    if (!code) {
                        if (st && !strcmp(st, "expired")) r.reason = PURPLE_EXPIRED;
                        else if (st && !strcmp(st, "disabled")) r.reason = PURPLE_DISABLED;
                    }
                    pj_free(lic); } }
            free(raw);
        }
        /* Keep whatever worked before: a wrong key typed later shouldn't sign anyone out. */
        pj_free(j); saved_free(&s); saved_free(&prev);
        return r;
    }
    s.instance_id = dup_or_null(pj_str(pj_get(j, "instance"), "id"));
    s.payload = strdup(payload); s.signature = strdup(sig);
    s.floating = purple__payload_floating(payload);
    save(p, &s);
    r = judge(p, &s, s.payload, s.signature, 0, msg);
    pj_free(j); saved_free(&s); saved_free(&prev);
    return r;
}

purple_state purple_activate(purple_t *p, const char *key) {
    if (self_check_fails(p)) return tampered(p);
    return activate_inner(p, key);
}

/* This device's activation is gone: purple said so with a code, or (older servers) in its message. */
static int instance_gone(const char *code, const char *msg) {
    if (code) return !strcmp(code, "instance_not_found");
    return msg && strstr(msg, "instance") != NULL;
}

static purple_state check_inner(purple_t *p) {
    saved_t s = load(p);
    pj *j = NULL;
    long status;
    const pj *block;
    const char *payload, *sig, *msg;
    purple_state r;
    {
        /* Business deployment: a key IT set wins, and is activated silently the first time it's seen. */
        char managed[256];
        if (purple_managed_key(p, managed, sizeof managed) && !(s.license_key && !strcmp(s.license_key, managed))) {
            purple_state r = purple_activate(p, managed);
            /* If IT's key doesn't work, the key the app already has carries on. */
            if (r.valid || !s.license_key) { saved_free(&s); return r; }
            saved_free(&s);
            s = load(p);
        }
    }
    if (!s.license_key && s.trial) { saved_free(&s); return purple_start_trial(p); }
    /* Floating, no seat held (after purple_release, or when all were taken): take one. */
    if (s.license_key && !s.instance_id && s.floating) { char *k = strdup(s.license_key); saved_free(&s); r = purple_activate(p, k); free(k); return r; }
    if (!s.license_key || !s.instance_id) { saved_free(&s); return purple_status(p); }
    status = call(p, "validate", &s, &j);
    if (!status || status >= 500) { pj_free(j); saved_free(&s); return purple_status(p); }
    block = pj_get(j, "purple");
    payload = pj_str(block, "payload"); sig = pj_str(block, "signature"); msg = pj_str(j, "error");
    {
        /* Floating: this copy's seat was freed (by the buyer, or after it stopped checking in). Take one again. */
        int was_floating = s.floating || (s.payload && purple__payload_floating(s.payload));
        const char *code = pj_str(j, "error_code");
        if (was_floating && status == 404 && instance_gone(code, msg)) { char *k = strdup(s.license_key); pj_free(j); saved_free(&s); r = purple_activate(p, k); free(k); return r; }
        if (code && !strcmp(code, "no_seats")) { r = fail(blank(&s, 0), PURPLE_NO_SEATS, msg); r.floating = 1; copy(r.error_code, sizeof r.error_code, code); pj_free(j); saved_free(&s); return r; }
    }
    if (status == 404) {
        /* The key or this device's activation is gone (deleted, or the device was removed in the dashboard). */
        const char *code = pj_str(j, "error_code");
        int inst = instance_gone(code, msg);
        free(s.payload); free(s.signature); s.payload = s.signature = NULL;
        if (inst) { free(s.instance_id); s.instance_id = NULL; }
        save(p, &s);
        r = fail(blank(&s, 0), inst ? PURPLE_NOT_ACTIVATED : PURPLE_NO_LICENSE, msg);
        copy(r.error_code, sizeof r.error_code, code);
        pj_free(j); saved_free(&s);
        return r;
    }
    if (!payload || !sig) { pj_free(j); saved_free(&s); return purple_status(p); }
    free(s.payload); free(s.signature);
    s.payload = strdup(payload); s.signature = strdup(sig);
    if (keep_reply(p, payload, sig, pj_str(j, "error_code"))) save(p, &s);
    r = judge(p, &s, s.payload, s.signature, 0, msg);
    copy(r.error_code, sizeof r.error_code, pj_str(j, "error_code"));
    pj_free(j); saved_free(&s);
    return r;
}

purple_state purple_check(purple_t *p) {
    if (self_check_fails(p)) return tampered(p);
    return check_inner(p);
}

char *purple_offline_request(purple_t *p) {
    pp_buf b = {0};
    char when[32];
    time_t t = (time_t)now_s(p);
    struct tm tmv;
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tmv);
    pp_buf_adds(&b, "{\n  \"format\": \"purple-activation-request\",\n  \"v\": 1,\n  \"product_id\": "); pp_buf_json_string(&b, p->product_id);
    pp_buf_adds(&b, ",\n  \"fingerprint\": "); pp_buf_json_string(&b, purple_device_id(p));
    pp_buf_adds(&b, ",\n  \"instance_name\": "); pp_buf_json_string(&b, p->device_name);
    pp_buf_adds(&b, ",\n  \"app_version\": "); pp_buf_json_string(&b, p->app_version);
    pp_buf_adds(&b, ",\n  \"created_at\": "); pp_buf_json_string(&b, when);
    pp_buf_adds(&b, "\n}\n");
    return b.s;
}

static purple_state import_license_file_inner(purple_t *p, const char *text) {
    pj *f = text ? pj_parse(text) : NULL;
    saved_t prev, s;
    purple_state r;
    double v = 0;
    const char *fmt = pj_str(f, "format"), *key = pj_str(f, "license_key"), *inst = pj_str(f, "instance_id"), *payload = pj_str(f, "payload"), *sig = pj_str(f, "signature");
    if (!f || !fmt || strcmp(fmt, "purple-license") || !pj_has_number(f, "v", &v) || v != 1 || !key || !inst || !payload || !sig) {
        pj_free(f);
        return fail(blank(NULL, 1), PURPLE_BAD_SIGNATURE, "That isn't a purple license file.");
    }
    prev = load(p);
    memset(&s, 0, sizeof s);
    s.license_key = strdup(key); s.instance_id = strdup(inst); s.payload = strdup(payload); s.signature = strdup(sig);
    s.latest_seen = prev.latest_seen; s.beta = prev.beta; s.beta_allowed = prev.beta_allowed;
    pj_free(f);
    r = judge(p, &s, s.payload, s.signature, 1, NULL);
    save(p, r.valid ? &s : &prev);
    saved_free(&s); saved_free(&prev);
    return r;
}

purple_state purple_import_license_file(purple_t *p, const char *text) {
    if (self_check_fails(p)) return tampered(p);
    return import_license_file_inner(p, text);
}

static purple_state start_trial_inner(purple_t *p) {
    saved_t s = load(p), t;
    pp_buf body = {0}, out = {0};
    char url[1200];
    long status;
    pj *j = NULL;
    const pj *block;
    const char *payload, *sig, *msg;
    purple_state r;
    if (s.license_key) { saved_free(&s); return purple_check(p); }
    pp_buf_adds(&body, "{\"product_id\":"); pp_buf_json_string(&body, p->product_id);
    pp_buf_adds(&body, ",\"fingerprint\":"); pp_buf_json_string(&body, purple_device_id(p));
    pp_buf_adds(&body, ",\"instance_name\":"); pp_buf_json_string(&body, p->device_name);
    pp_buf_adds(&body, ",\"app_version\":"); pp_buf_json_string(&body, p->app_version);
    if (!p->vm_off && purple_vm_report()) { pp_buf_adds(&body, ",\"vm\":"); pp_buf_json_string(&body, purple_vm_report()); }
    if (p->feature) { pp_buf_adds(&body, ",\"feature\":"); pp_buf_json_string(&body, p->feature); }
    if (p->nonce) { pp_buf_adds(&body, ",\"nonce\":"); pp_buf_json_string(&body, p->nonce); }
    pp_buf_adds(&body, "}");
    snprintf(url, sizeof url, "%s%s", p->api_base, pp_reveal(2));
    status = http(p, "POST", url, body.s, &out);
    j = status ? pj_parse(out.s) : NULL;
    pp_buf_free(&body); pp_buf_free(&out);
    block = pj_get(j, "purple");
    payload = pj_str(block, "payload"); sig = pj_str(block, "signature"); msg = pj_str(j, "error");
    if (!j || !payload || !sig) {
        int had = s.trial && s.payload;
        if (had && (!j || status >= 500)) { pj_free(j); saved_free(&s); return purple_status(p); }
        r = fail(blank(NULL, !j), j ? reason_for(pj_str(j, "error_code"), PURPLE_SERVER) : PURPLE_SERVER, j ? msg : "Couldn't reach the license server. Check your internet connection and try again.");
        pj_free(j); saved_free(&s);
        return r;
    }
    memset(&t, 0, sizeof t);
    t.trial = 1; t.latest_seen = s.latest_seen; t.beta = s.beta; t.beta_allowed = s.beta_allowed;
    t.payload = strdup(payload); t.signature = strdup(sig);
    { uint8_t *raw = (uint8_t *)malloc(strlen(payload) + 4); long n = pp_b64_decode(payload, raw, strlen(payload) + 4);
      if (n >= 0) { pj *lic; raw[n] = 0; lic = pj_parse((const char *)raw); t.instance_id = dup_or_null(pj_str(lic, "instance_id")); pj_free(lic); }
      free(raw); }
    r = judge(p, &t, t.payload, t.signature, 0, msg);
    if (r.trial) save(p, &t);
    pj_free(j); saved_free(&s); saved_free(&t);
    return r;
}

purple_state purple_start_trial(purple_t *p) {
    if (self_check_fails(p)) return tampered(p);
    return start_trial_inner(p);
}

int purple_check_feature(purple_t *p, const char *code) {
    uint8_t raw[18];
    char nonce[32];
    purple_state r;
    pj *lic;
    const char *echoed;
    int ok;
    if (!p || !code || !*code || !random_bytes(raw, sizeof raw)) return 0;
    b64url_encode(raw, sizeof raw, nonce);
    if (p->test_nonce[0]) memcpy(nonce, p->test_nonce, sizeof nonce);
    p->feature = code; p->nonce = nonce; p->quiet = 1;
    r = purple_check(p);
    p->feature = p->nonce = NULL; p->quiet = 0;
    if (!purple_has_feature(&r, code)) return 0;
    if (r.offline) return 1;
    lic = pj_parse(r.license_json);
    echoed = pj_str(lic, "nonce");
    ok = echoed && !strcmp(echoed, nonce);
    pj_free(lic);
    return ok;
}

int purple_verify(purple_t *p, const char *feature) {
    purple_state r;
    if (!p) return 0;
    r = purple_status(p);
    if (!r.valid) return 0;
    return !feature || purple_has_feature(&r, feature);
}

int purple_is_strict_checkpoint(const char *product_id, const char *app_version, const char *seed, const char *name) {
    const char *tag = pp_reveal(5);
    pp_sha256 c;
    uint8_t h[32];
    pp_sha256_init(&c);
    pp_sha256_update(&c, tag, strlen(tag));
    pp_sha256_update(&c, product_id ? product_id : "", strlen(product_id ? product_id : ""));
    pp_sha256_update(&c, ":", 1);
    pp_sha256_update(&c, app_version ? app_version : "", strlen(app_version ? app_version : ""));
    pp_sha256_update(&c, ":", 1);
    pp_sha256_update(&c, seed ? seed : "", strlen(seed ? seed : ""));
    pp_sha256_update(&c, ":", 1);
    pp_sha256_update(&c, name ? name : "", strlen(name ? name : ""));
    pp_sha256_final(&c, h);
    return h[0] < 128;
}

int purple_debugger_attached(void) {
#if defined(_WIN32)
    BOOL remote = FALSE;
    if (IsDebuggerPresent()) return 1;
    return CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote ? 1 : 0;
#elif defined(__APPLE__)
    struct kinfo_proc info;
    size_t size = sizeof info;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, 0};
    mib[3] = (int)getpid();
    memset(&info, 0, sizeof info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0) return 0;
    return (info.kp_proc.p_flag & P_TRACED) != 0;
#else
    char line[256];
    int pid = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "TracerPid:", 10)) { pid = atoi(line + 10); break; }
    }
    fclose(f);
    return pid != 0;
#endif
}

int purple_checkpoint(purple_t *p, const char *name, const char *feature) {
    purple_state r;
    pj *lic;
    int strict;
    if (!p || !name || !*name) return 0;
    r = purple_status(p);
    if (!r.valid || (feature && !purple_has_feature(&r, feature))) return 0;
    lic = pj_parse(r.license_json);
    strict = purple_is_strict_checkpoint(p->product_id, p->app_version, pj_str(lic, "check_seed"), name);
    pj_free(lic);
    if (!strict) return 1;
    if (!p->integrity_off && strstr(purple_integrity_report(), "\"signed\":false")) return 0;
    if (p->anti_debug && purple_debugger_attached()) return 0;
    return 1;
}

void purple_forget(purple_t *p) {
    saved_t s = load(p), keep;
    memset(&keep, 0, sizeof keep);
    keep.beta = s.beta; keep.beta_allowed = s.beta_allowed;
    save(p, &keep);
    saved_free(&s);
}

int purple_release(purple_t *p, char *message, size_t len) {
    saved_t s = load(p);
    pj *j = NULL;
    long status;
    int ok;
    if (message && len) message[0] = 0;
    if (!s.license_key || !s.instance_id || !s.payload || !purple__payload_floating(s.payload)) { saved_free(&s); return 1; }
    status = call(p, "deactivate", &s, &j);
    if (!status) { if (message) copy(message, len, "Couldn't reach the license server. The seat comes back on its own in a few minutes."); saved_free(&s); return 0; }
    ok = pj_is_true(j, "deactivated") || status == 404;
    if (ok) { free(s.instance_id); free(s.payload); free(s.signature); s.instance_id = s.payload = s.signature = NULL; s.floating = 1; save(p, &s); }
    else if (message) copy(message, len, pj_str(j, "error"));
    pj_free(j); saved_free(&s);
    return ok;
}

int purple_deactivate(purple_t *p, char *message, size_t len) {
    saved_t s = load(p);
    pj *j = NULL;
    long status;
    int ok;
    if (message && len) message[0] = 0;
    if (!s.license_key || !s.instance_id) { saved_free(&s); purple_forget(p); return 1; }
    status = call(p, "deactivate", &s, &j);
    if (!status) { if (message) copy(message, len, "Couldn't reach the license server. Check your internet connection and try again."); saved_free(&s); return 0; }
    ok = pj_is_true(j, "deactivated") || status == 404;
    if (ok) purple_forget(p); else if (message) copy(message, len, pj_str(j, "error"));
    pj_free(j); saved_free(&s);
    return ok;
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* Updates */

void purple_set_beta(purple_t *p, int on) { saved_t s = load(p); s.beta = on ? 1 : 0; save(p, &s); saved_free(&s); }
int purple_beta(purple_t *p) { saved_t s = load(p); int b = s.beta; saved_free(&s); return b; }
int purple_beta_allowed(purple_t *p) { saved_t s = load(p); int b = s.beta_allowed; saved_free(&s); return b; }

static const char *this_platform(void) {
#if defined(__APPLE__)
    return "mac";
#elif defined(_WIN32)
    return "windows";
#else
    return "linux";
#endif
}
static const char *this_arch(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__x86_64__) || defined(_M_X64)
    return "x64";
#elif defined(__i386__) || defined(_M_IX86)
    return "x86";
#else
    return "";
#endif
}

purple_update purple_check_for_updates(purple_t *p, int beta, const char *platform, const char *arch) {
    purple_update u;
    saved_t s = load(p);
    pp_buf q = {0}, out = {0};
    char *url;
    long status;
    pj *j;
    double d;
    memset(&u, 0, sizeof u);
    u.beta_allowed = s.beta_allowed > 0;
    copy(u.channel, sizeof u.channel, "stable");
    if (!global_init_done) { curl_global_init(CURL_GLOBAL_DEFAULT); global_init_done = 1; }
    pp_buf_adds(&q, "{\"product_id\":"); pp_buf_json_string(&q, p->product_id);
    pp_buf_adds(&q, ",\"version\":"); pp_buf_json_string(&q, p->app_version);
    pp_buf_adds(&q, ",\"platform\":"); pp_buf_json_string(&q, platform ? platform : this_platform());
    pp_buf_adds(&q, ",\"arch\":"); pp_buf_json_string(&q, arch ? arch : this_arch());
    pp_buf_adds(&q, ",\"channel\":"); pp_buf_json_string(&q, (beta < 0 ? s.beta : beta) ? "beta" : "stable");
    if (s.license_key) { pp_buf_adds(&q, ",\"license_key\":"); pp_buf_json_string(&q, s.license_key); }
    if (s.instance_id) { pp_buf_adds(&q, ",\"instance_id\":"); pp_buf_json_string(&q, s.instance_id); }
    pp_buf_adds(&q, "}");
    url = (char *)malloc(strlen(p->api_base) + 20);
    sprintf(url, "%s%s", p->api_base, pp_reveal(3));
    status = http(p, "POST", url, q.s, &out);
    free(url); pp_buf_free(&q);
    if (!status) { copy(u.error, sizeof u.error, "Couldn't reach the update server."); pp_buf_free(&out); saved_free(&s); return u; }
    j = pj_parse(out.s);
    pp_buf_free(&out);
    if (!j) { snprintf(u.error, sizeof u.error, "The update server answered with HTTP %ld.", status); saved_free(&s); return u; }
    if (status != 200) { copy(u.error, sizeof u.error, pj_str(j, "error") ? pj_str(j, "error") : "The update check failed."); pj_free(j); saved_free(&s); return u; }
    u.beta_allowed = pj_is_true(j, "beta_allowed");
    if (s.beta_allowed != u.beta_allowed) { s.beta_allowed = u.beta_allowed; save(p, &s); }
    copy(u.channel, sizeof u.channel, pj_str(j, "channel"));
    u.available = pj_is_true(j, "update_available");
    {
        const pj *l = pj_get(j, "latest"), *f = pj_get(l, "file"), *b = pj_get(j, "blocked");
        if (l && l->type == PJ_OBJECT) {
            copy(u.version, sizeof u.version, pj_str(l, "version"));
            copy(u.build, sizeof u.build, pj_str(l, "build"));
            copy(u.released_at, sizeof u.released_at, pj_str(l, "released_at"));
            copy(u.install, sizeof u.install, pj_str(l, "install"));
            copy(u.page_url, sizeof u.page_url, pj_str(l, "page_url"));
            u.critical = pj_is_true(l, "critical");
            u.notes = dup_or_null(pj_str(l, "notes"));
            u.notes_html = dup_or_null(pj_str(l, "notes_html"));
        }
        if (f && f->type == PJ_OBJECT) {
            copy(u.url, sizeof u.url, pj_str(f, "url"));
            copy(u.filename, sizeof u.filename, pj_str(f, "filename"));
            copy(u.sha256, sizeof u.sha256, pj_str(f, "sha256"));
            copy(u.ed_signature, sizeof u.ed_signature, pj_str(f, "ed_signature"));
            if (pj_has_number(f, "size", &d)) u.size = (long long)d;
        }
        if (b && b->type == PJ_OBJECT) { copy(u.blocked_version, sizeof u.blocked_version, pj_str(b, "version")); copy(u.blocked_message, sizeof u.blocked_message, pj_str(b, "message")); }
    }
    pj_free(j); saved_free(&s);
    pp_only_newer(&u, p->app_version);
    return u;
}

static int ver_digits(const char *s, size_t n) {
    size_t i;
    if (!n) return 0;
    for (i = 0; i < n; i++) if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}

static int ver_part(const char *x, size_t xn, const char *y, size_t yn) {
    int xd = ver_digits(x, xn), yd = ver_digits(y, yn), d;
    size_t m;
    if (xd && yd) {
        while (xn && *x == '0') { x++; xn--; }
        while (yn && *y == '0') { y++; yn--; }
        if (xn != yn) return xn < yn ? -1 : 1;
        d = xn ? memcmp(x, y, xn) : 0;
        return d < 0 ? -1 : d > 0 ? 1 : 0;
    }
    if (xd != yd) return xd ? 1 : -1;
    m = xn < yn ? xn : yn;
    d = m ? memcmp(x, y, m) : 0;
    if (d) return d < 0 ? -1 : 1;
    return xn == yn ? 0 : xn < yn ? -1 : 1;
}

static int ver_field(const char *s, size_t n, const char *seps, size_t want, const char **out, size_t *out_n) {
    size_t i, start = 0, at = 0;
    for (i = 0; i <= n; i++) {
        if (i == n || strchr(seps, s[i])) {
            if (at == want) {
                const char *a = s + start;
                size_t len = i - start;
                if (seps[1]) {
                    while (len && (*a == ' ' || *a == '\t' || *a == '\n' || *a == '\r')) { a++; len--; }
                    while (len && (a[len - 1] == ' ' || a[len - 1] == '\t' || a[len - 1] == '\n' || a[len - 1] == '\r')) len--;
                }
                *out = a; *out_n = len;
                return 1;
            }
            at++;
            start = i + 1;
        }
    }
    return 0;
}

static size_t ver_count(const char *s, size_t n, const char *seps) {
    size_t i, c = 1;
    for (i = 0; i < n; i++) if (strchr(seps, s[i])) c++;
    return c;
}

static void ver_split(const char *v, const char **main, size_t *main_n, const char **pre, size_t *pre_n) {
    const char *a = v ? v : "", *dash;
    size_t n;
    while (*a == ' ' || *a == '\t' || *a == '\n' || *a == '\r') a++;
    n = strlen(a);
    while (n && (a[n - 1] == ' ' || a[n - 1] == '\t' || a[n - 1] == '\n' || a[n - 1] == '\r')) n--;
    if (n && (*a == 'v' || *a == 'V')) { a++; n--; }
    dash = memchr(a, '-', n);
    *main = a;
    *main_n = dash ? (size_t)(dash - a) : n;
    *pre = dash ? dash + 1 : a + n;
    *pre_n = dash ? n - *main_n - 1 : 0;
}

int purple_compare_versions(const char *a, const char *b) {
    const char *am, *ap, *bm, *bp, *x, *y;
    size_t amn, apn, bmn, bpn, xn, yn, i, na, nb;
    int d;
    ver_split(a, &am, &amn, &ap, &apn);
    ver_split(b, &bm, &bmn, &bp, &bpn);
    na = ver_count(am, amn, ".+_");
    nb = ver_count(bm, bmn, ".+_");
    for (i = 0; i < na || i < nb; i++) {
        if (!ver_field(am, amn, ".+_", i, &x, &xn)) { x = "0"; xn = 1; }
        if (!ver_field(bm, bmn, ".+_", i, &y, &yn)) { y = "0"; yn = 1; }
        if ((d = ver_part(x, xn, y, yn)) != 0) return d;
    }
    if (!apn && !bpn) return 0;
    if (!apn) return 1;
    if (!bpn) return -1;
    na = ver_count(ap, apn, ".");
    nb = ver_count(bp, bpn, ".");
    for (i = 0; i < na || i < nb; i++) {
        if (i >= na) return -1;
        if (i >= nb) return 1;
        ver_field(ap, apn, ".", i, &x, &xn);
        ver_field(bp, bpn, ".", i, &y, &yn);
        if ((d = ver_part(x, xn, y, yn)) != 0) return d;
    }
    return 0;
}

void pp_only_newer(purple_update *u, const char *installed) {
    if (u->version[0] && purple_compare_versions(u->version, installed) <= 0) {
        free(u->notes); free(u->notes_html);
        u->notes = u->notes_html = NULL;
        u->version[0] = u->build[0] = u->released_at[0] = u->install[0] = u->page_url[0] = 0;
        u->url[0] = u->filename[0] = u->sha256[0] = u->ed_signature[0] = 0;
        u->size = 0;
        u->critical = 0;
    }
    if (!u->version[0]) u->available = 0;
    if (u->blocked_version[0] && purple_compare_versions(u->blocked_version, installed) <= 0) u->blocked_version[0] = u->blocked_message[0] = 0;
}

void purple_update_free(purple_update *u) { if (!u) return; free(u->notes); free(u->notes_html); u->notes = u->notes_html = NULL; }

typedef struct { FILE *f; pp_sha256 h; } dl_t;
static size_t on_file(char *ptr, size_t size, size_t n, void *ud) {
    dl_t *d = (dl_t *)ud;
    pp_sha256_update(&d->h, ptr, size * n);
    return fwrite(ptr, size, n, d->f) * size;
}

int purple_download_update(purple_t *p, const purple_update *u, const char *path, char *err, size_t err_len) {
    CURL *c;
    dl_t d;
    long status = 0;
    uint8_t h[32];
    char got[65], ua[64];
    CURLcode rc;
    size_t i;
    if (err && err_len) err[0] = 0;
    if (!u || !u->url[0]) { if (err) copy(err, err_len, "This update has no file to download; open its page_url instead."); return 0; }
    mkdirs(path);
    d.f = fopen(path, "wb");
    if (!d.f) { if (err) snprintf(err, err_len, "Can't write %s: %s", path, strerror(errno)); return 0; }
    pp_sha256_init(&d.h);
    if (!global_init_done) { curl_global_init(CURL_GLOBAL_DEFAULT); global_init_done = 1; }
    c = curl_easy_init();
    snprintf(ua, sizeof ua, "purple-c/%s", PURPLE_SDK_VERSION);
    curl_easy_setopt(c, CURLOPT_URL, u->url);
    curl_easy_setopt(c, CURLOPT_USERAGENT, ua);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, on_file);
    use_proxy(p, c, u->url);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &d);
    rc = curl_easy_perform(c);
    if (rc == CURLE_OK) curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(c);
    fclose(d.f);
    (void)p;
    if (rc != CURLE_OK || status < 200 || status >= 300) { remove(path); if (err) snprintf(err, err_len, "The download failed (%s).", rc != CURLE_OK ? curl_easy_strerror(rc) : "HTTP error"); return 0; }
    pp_sha256_final(&d.h, h);
    hex(h, 32, got);
    for (i = 0; u->sha256[i]; i++) if ((u->sha256[i] | 0x20) != got[i]) break;
    if (u->sha256[i] || got[i]) { remove(path); if (err) copy(err, err_len, "The downloaded file doesn't match its checksum, so it was deleted. Try again."); return 0; }
    return 1;
}

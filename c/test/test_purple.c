/* Tests for the purple C SDK. Shared vectors always run; the live part runs when PURPLE_FIXTURE names a fixture file
 * describing a purple test workspace (see testdata/README.md). */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#  define _DARWIN_C_SOURCE
#endif
#include "purple.h"
#include "../src/purple_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

void purple_test_set_now(purple_t *p, long long unix_seconds);
void purple_test_set_nonce(purple_t *p, const char *nonce);

static int failures = 0, checks = 0;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    pp_buf b = {0};
    char chunk[4096];
    size_t n;
    if (!f) return NULL;
    while ((n = fread(chunk, 1, sizeof chunk, f)) > 0) pp_buf_add(&b, chunk, n);
    fclose(f);
    return b.s;
}
static void put(const char *path, const char *text) { FILE *f = fopen(path, "wb"); fputs(text, f); fclose(f); }

static void sha_vectors(void) {
    pp_sha256 a; pp_sha512 b; uint8_t h[64]; char hexs[129]; int i;
    pp_sha256_init(&a); pp_sha256_update(&a, "abc", 3); pp_sha256_final(&a, h);
    for (i = 0; i < 32; i++) sprintf(hexs + i * 2, "%02x", h[i]);
    CHECK(!strcmp(hexs, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256(abc) = %s", hexs);
    pp_sha512_init(&b); pp_sha512_update(&b, "abc", 3); pp_sha512_final(&b, h);
    for (i = 0; i < 64; i++) sprintf(hexs + i * 2, "%02x", h[i]);
    CHECK(!strcmp(hexs, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), "sha512(abc) = %s", hexs);
    {
        char *big = malloc(1000000); memset(big, 'a', 1000000);
        pp_sha256_init(&a); pp_sha256_update(&a, big, 1000000); pp_sha256_final(&a, h); free(big);
        for (i = 0; i < 32; i++) sprintf(hexs + i * 2, "%02x", h[i]);
        CHECK(!strcmp(hexs, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "sha256(million a) = %s", hexs);
    }
    CHECK(pp_parse_time("2026-12-15T12:00:00.000Z") == 1797336000LL, "parse time %lld", pp_parse_time("2026-12-15T12:00:00.000Z"));
    { char t[32]; pp_format_time(1797336000LL, t); CHECK(!strcmp(t, "2026-12-15T12:00:00.000Z"), "format time %s", t); }
}

static void shared_vectors(const char *dir) {
    char path[1024], *text;
    pj *v;
    const pj *dev, *sig;
    char id[65];
    const char *keys[2];
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    CHECK(v != NULL, "vectors.json parses");
    if (!v) return;
    dev = pj_get(v, "device"); sig = pj_get(v, "signature");
    purple_device_id_for(pj_str(dev, "product_id"), pj_str(dev, "machine_id"), id);
    CHECK(!strcmp(id, pj_str(dev, "expected")), "device id %s", id);
    keys[0] = pj_str(sig, "public_key"); keys[1] = pj_str(sig, "other_public_key");
    CHECK(purple_verify_signature(pj_str(sig, "payload"), pj_str(sig, "signature"), keys, 1), "good signature");
    CHECK(purple_verify_signature(pj_str(sig, "payload"), pj_str(sig, "signature"), keys + 1, 1) == 0, "wrong key refused");
    { const char *both[2] = {keys[1], keys[0]}; CHECK(purple_verify_signature(pj_str(sig, "payload"), pj_str(sig, "signature"), both, 2), "any of two keys"); }
    CHECK(purple_verify_signature(pj_str(sig, "tampered_payload"), pj_str(sig, "signature"), keys, 1) == 0, "tampered refused");

    /* Offline decisions from the vector reply. */
    {
        const char *store = "/tmp/purple-c-test-store.json";
        pp_buf b = {0};
        purple_config cfg; purple_t *p; purple_state s; char err[200];
        memset(&cfg, 0, sizeof cfg);
        cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
        cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9";
        pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(sig, "payload"));
        pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(sig, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
        put(store, b.s); pp_buf_free(&b);
        p = purple_new(&cfg, err, sizeof err);
        purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        s = purple_status(p); CHECK(s.valid && s.offline, "valid offline (%s)", purple_reason_name(s.reason));
        CHECK(!strcmp(s.tier, "Standard") && s.activation_limit == 2 && s.activation_usage == 1, "fields");
        s = purple_check(p); CHECK(s.valid && s.offline, "no network: saved reply used (%s)", purple_reason_name(s.reason));
        purple_test_set_now(p, pp_parse_time("2026-12-16T00:00:00Z"));
        s = purple_status(p); CHECK(s.reason == PURPLE_OFFLINE_TOO_LONG, "offline too long (%s)", purple_reason_name(s.reason));
        purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        s = purple_status(p); CHECK(s.reason == PURPLE_CLOCK_CHANGED, "clock changed (%s)", purple_reason_name(s.reason));
        purple_free(p);
        cfg.machine_id = "other-mac"; p = purple_new(&cfg, err, sizeof err); purple_test_set_now(p, pp_parse_time("2026-12-20T00:00:00Z"));
        s = purple_status(p); CHECK(s.reason == PURPLE_WRONG_DEVICE, "wrong device (%s)", purple_reason_name(s.reason)); purple_free(p);
        cfg.machine_id = "abc-123"; cfg.product_id = "prod_other"; p = purple_new(&cfg, err, sizeof err);
        s = purple_status(p); CHECK(s.reason == PURPLE_WRONG_PRODUCT, "wrong product (%s)", purple_reason_name(s.reason)); purple_free(p);
        cfg.product_id = "prod_test"; cfg.public_keys = keys + 1; p = purple_new(&cfg, err, sizeof err);
        s = purple_status(p); CHECK(s.reason == PURPLE_BAD_SIGNATURE, "bad signature (%s)", purple_reason_name(s.reason)); purple_free(p);
        { const char *bad[2] = {"not-a-key", "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="}; size_t b; for (b = 0; b < 2; b++) { cfg.public_keys = bad + b; CHECK(purple_new(&cfg, err, sizeof err) == NULL && strstr(err, "signing key"), "malformed key %d refused", (int)b); } }
        cfg.public_key_count = 0; CHECK(purple_new(&cfg, err, sizeof err) == NULL && strstr(err, "public signing key"), "keys required");
        remove(store);
    }
    /* Offline activation: the request file, and importing a license file. */
    {
        const char *store = "/tmp/purple-c-test-offline.json";
        pp_buf b = {0};
        purple_config cfg; purple_t *p; purple_state s; char err[200]; char *req; pj *rj;
        memset(&cfg, 0, sizeof cfg);
        cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
        cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9"; cfg.device_name = "Lab \"PC\"";
        remove(store);
        p = purple_new(&cfg, err, sizeof err);
        purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        req = purple_offline_request(p); rj = pj_parse(req);
        CHECK(rj && !strcmp(pj_str(rj, "format"), "purple-activation-request") && !strcmp(pj_str(rj, "fingerprint"), purple_device_id(p)) && !strcmp(pj_str(rj, "instance_name"), "Lab \"PC\"") && !strcmp(pj_str(rj, "created_at"), "2026-12-05T00:00:00Z"), "request file: %s", req);
        pj_free(rj); free(req);
        s = purple_import_license_file(p, "hello"); CHECK(!s.valid && s.reason == PURPLE_BAD_SIGNATURE, "junk refused");
        pp_buf_adds(&b, "{\"format\":\"purple-license\",\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(sig, "tampered_payload"));
        pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(sig, "signature")); pp_buf_adds(&b, "}");
        s = purple_import_license_file(p, b.s); CHECK(s.reason == PURPLE_BAD_SIGNATURE, "tampered file refused");
        s = purple_status(p); CHECK(s.reason == PURPLE_NO_LICENSE, "nothing saved after a bad file (%s)", purple_reason_name(s.reason));
        pp_buf_free(&b);
        pp_buf_adds(&b, "{\"format\":\"purple-license\",\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(sig, "payload"));
        pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(sig, "signature")); pp_buf_adds(&b, "}");
        purple_free(p); cfg.machine_id = "other-mac"; p = purple_new(&cfg, err, sizeof err); purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        s = purple_import_license_file(p, b.s); CHECK(s.reason == PURPLE_WRONG_DEVICE, "another computer refused (%s)", purple_reason_name(s.reason));
        purple_free(p); cfg.machine_id = "abc-123"; p = purple_new(&cfg, err, sizeof err); purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        s = purple_import_license_file(p, b.s); CHECK(s.valid && !strcmp(s.license_key, "K"), "imported (%s)", purple_reason_name(s.reason));
        s = purple_status(p); CHECK(s.valid, "and saved (%s)", purple_reason_name(s.reason));
        pp_buf_free(&b); purple_free(p); remove(store);
    }
    pj_free(v); free(text);
}

static void live(const char *fixture) {
    char *text = slurp(fixture);
    pj *f = pj_parse(text);
    const pj *keys, *k;
    const char *key0, *key1, *pubk[1];
    purple_config cfg;
    purple_t *p, *q;
    purple_state s;
    char err[256], first_instance[64];
    const char *store = "/tmp/purple-c-live.json", *store2 = "/tmp/purple-c-live2.json";
    if (!f) { printf("live: no fixture\n"); return; }
    keys = pj_get(f, "keys"); k = keys->child; key0 = k->str; key1 = k->next->str;
    pubk[0] = pj_str(f, "publicKey");
    remove(store); remove(store2);
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = pj_str(f, "productId"); cfg.public_keys = pubk; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.api_base = pj_str(f, "api"); cfg.store_path = store; cfg.machine_id = "c-mac-a"; cfg.device_name = "C Test Mac";
    p = purple_new(&cfg, err, sizeof err);
    s = purple_status(p); CHECK(s.reason == PURPLE_NO_LICENSE, "nothing yet");
    s = purple_activate(p, "PRPL-NOPE-NOPE-NOPE"); CHECK(!s.valid && s.reason == PURPLE_NO_LICENSE && strstr(s.message, "not found"), "wrong key: %s", s.message);
    s = purple_activate(p, pj_str(f, "otherKey")); CHECK(s.reason == PURPLE_NO_LICENSE, "other product's key");
    s = purple_activate(p, key0); CHECK(s.valid && !s.offline && s.activation_usage == 1, "activate: %s %s", purple_reason_name(s.reason), s.message);
    strcpy(first_instance, s.instance_id);
    CHECK(strstr(s.license_json, purple_device_id(p)) != NULL, "signed reply names this device");
    s = purple_status(p); CHECK(s.valid && s.offline, "offline after activation");
    s = purple_check(p); CHECK(s.valid && !s.offline, "online check");
    /* Reinstall on the same machine: same seat. */
    cfg.store_path = store2; q = purple_new(&cfg, err, sizeof err);
    s = purple_activate(q, key0); CHECK(s.valid && !strcmp(s.instance_id, first_instance) && s.activation_usage == 1, "reinstall reuses the seat");
    purple_free(q); remove(store2);
    /* Two more machines: the second fits, the third doesn't. */
    cfg.machine_id = "c-mac-b"; q = purple_new(&cfg, err, sizeof err); s = purple_activate(q, key0); CHECK(s.valid && s.activation_usage == 2, "second seat"); purple_free(q); remove(store2);
    cfg.machine_id = "c-mac-c"; q = purple_new(&cfg, err, sizeof err); s = purple_activate(q, key0); CHECK(!s.valid && strstr(s.message, "activation limit"), "third refused: %s", s.message); purple_free(q); remove(store2);
    /* A wrong key typed later doesn't sign the person out. */
    s = purple_activate(p, "PRPL-NOPE-NOPE-NOPE"); s = purple_status(p); CHECK(s.valid, "still valid after a typo");
    /* Updates and the beta toggle. */
    {
        purple_update u = purple_check_for_updates(p, 0, "linux", "x64");
        CHECK(!u.error[0] && u.available && !strcmp(u.version, "2.0.0") && !strcmp(u.install, "in_app") && strlen(u.sha256) == 64, "update: %s %s", u.error, u.version);
        CHECK(u.notes_html && strstr(u.notes_html, "<li>Faster</li>"), "notes html");
        CHECK(u.beta_allowed && purple_beta_allowed(p) == 1, "beta allowed");
        purple_update_free(&u);
        purple_set_beta(p, 1); CHECK(purple_beta(p) == 1, "beta saved");
        u = purple_check_for_updates(p, -1, "linux", "x64");
        CHECK(!strcmp(u.channel, "beta") && !strcmp(u.version, "2.1.0-beta.1"), "beta channel: %s", u.version);
        purple_update_free(&u);
    }
    /* Deactivate frees the seat. */
    { char msg[256]; CHECK(purple_deactivate(p, msg, sizeof msg) == 1, "deactivate: %s", msg); }
    s = purple_status(p); CHECK(s.reason == PURPLE_NO_LICENSE, "forgotten after deactivate");
    CHECK(purple_beta(p) == 1, "beta choice kept after deactivate");
    purple_free(p);
    /* Free trial: starts, works offline, a reinstall gets the same one, a key replaces it. */
    {
        purple_state t1, t2;
        char first[64];
        cfg.machine_id = "c-trial"; cfg.store_path = store2; remove(store2);
        q = purple_new(&cfg, err, sizeof err);
        t1 = purple_start_trial(q); CHECK(t1.valid && t1.trial && !t1.license_key[0], "trial starts (%s %s)", purple_reason_name(t1.reason), t1.message);
        snprintf(first, sizeof first, "%s", t1.instance_id);
        t2 = purple_status(q); CHECK(t2.valid && t2.trial && t2.offline, "trial works offline");
        t2 = purple_check(q); CHECK(t2.valid && t2.trial && !strcmp(t2.instance_id, first), "check refreshes the trial");
        purple_free(q); remove(store2); q = purple_new(&cfg, err, sizeof err);
        t2 = purple_start_trial(q); CHECK(t2.valid && !strcmp(t2.instance_id, first) && !strcmp(t2.expires_at, t1.expires_at), "reinstall: same trial");
        t2 = purple_activate(q, key1); CHECK(t2.valid && !t2.trial, "a key replaces the trial");
        t2 = purple_status(q); CHECK(t2.valid && !t2.trial, "and stays");
        purple_free(q); remove(store2);
    }
    /* No network at all. */
    cfg.machine_id = "c-mac-d"; cfg.store_path = store; remove(store);
    p = purple_new(&cfg, err, sizeof err); s = purple_activate(p, key1); CHECK(s.valid, "activate key 2"); purple_free(p);
    cfg.api_base = "http://127.0.0.1:9"; p = purple_new(&cfg, err, sizeof err);
    s = purple_check(p); CHECK(s.valid && s.offline, "unreachable: saved reply");
    purple_free(p); remove(store);
    pj_free(f); free(text);
}

/* Floating keys, against a local purple with a 1-seat floating key: PURPLE_FLOAT="api|product|key|publicKey". */
static void floating(const char *spec) {
    char buf[1024], *parts[4], *t, err[256], msg[256];
    const char *keys[1];
    int n = 0;
    purple_config cfg;
    purple_t *a, *b;
    purple_state s;
    const char *sa = "/tmp/purple-c-float-a.json", *sb = "/tmp/purple-c-float-b.json";
    snprintf(buf, sizeof buf, "%s", spec);
    for (t = strtok(buf, "|"); t && n < 4; t = strtok(NULL, "|")) parts[n++] = t;
    if (n != 4) { CHECK(0, "PURPLE_FLOAT has 4 parts"); return; }
    keys[0] = parts[3];
    remove(sa); remove(sb);
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = parts[1]; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0"; cfg.api_base = parts[0];
    cfg.machine_id = "c-float-a"; cfg.device_name = "C A"; cfg.store_path = sa; a = purple_new(&cfg, err, sizeof err);
    cfg.machine_id = "c-float-b"; cfg.device_name = "C B"; cfg.store_path = sb; b = purple_new(&cfg, err, sizeof err);
    s = purple_activate(a, parts[2]); CHECK(s.valid && s.floating && s.heartbeat_seconds >= 60 && s.lease_expires_at[0], "floating: A takes the seat");
    s = purple_activate(b, parts[2]); CHECK(!s.valid && s.reason == PURPLE_NO_SEATS, "floating: B finds it taken");
    s = purple_check(a); CHECK(s.valid, "floating: A checks in");
    CHECK(purple_release(a, msg, sizeof msg), "floating: A gives it back");
    s = purple_check(b); CHECK(s.valid, "floating: B's next check takes it");
    s = purple_check(a); CHECK(!s.valid && s.reason == PURPLE_NO_SEATS, "floating: A's next launch finds it taken");
    CHECK(purple_release(b, msg, sizeof msg), "floating: B gives it back");
    s = purple_check(a); CHECK(s.valid, "floating: A gets it");
    purple_release(a, msg, sizeof msg);
    purple_free(a); purple_free(b); remove(sa); remove(sb);
}

/* Business deployment: where a key set by IT is found, in order. */
static void managed(void) {
    purple_config cfg;
    purple_t *p;
    char err[256], key[256];
    const char *pubk[1] = {"Vmj8YP//FVNs/GWWjzZeJqt4JJcQpCemblETWwbbH58="};
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = "prod_biz"; cfg.public_keys = pubk; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.store_path = "/tmp/purple-c-biz/state.json"; cfg.machine_id = "c-biz";
    if (system("rm -rf /tmp/purple-c-biz && mkdir -p /tmp/purple-c-biz")) {}
    unsetenv("PURPLE_LICENSE_KEY");
    p = purple_new(&cfg, err, sizeof err);
    CHECK(p && !purple_managed_key(p, key, sizeof key), "no managed key yet");
    put("/tmp/purple-c-biz/prod_biz.license-key", "  PRPL-FILE-FILE-FILE\n");
    CHECK(purple_managed_key(p, key, sizeof key) && !strcmp(key, "PRPL-FILE-FILE-FILE"), "file next to the state: %s", key);
    setenv("PURPLE_LICENSE_KEY", "PRPL-ENVV-ENVV-ENVV", 1);
    CHECK(purple_managed_key(p, key, sizeof key) && !strcmp(key, "PRPL-ENVV-ENVV-ENVV"), "environment wins over the file: %s", key);
    setenv("PURPLE_LICENSE_KEY", "has a space", 1);
    CHECK(purple_managed_key(p, key, sizeof key) && !strcmp(key, "PRPL-FILE-FILE-FILE"), "a malformed key is skipped");
    purple_free(p);
    cfg.managed_key_off = 1; p = purple_new(&cfg, err, sizeof err);
    CHECK(!purple_managed_key(p, key, sizeof key), "turned off");
    purple_free(p);
    unsetenv("PURPLE_LICENSE_KEY");
    if (system("rm -rf /tmp/purple-c-biz")) {}
}

/* A key set by IT is activated silently on check, through the proxy named in PURPLE_TEST_PROXY. */
static void business_live(const char *fixture, const char *proxy) {
    char *text = slurp(fixture);
    pj *f = pj_parse(text);
    const char *pubk[1], *key1;
    purple_config cfg;
    purple_t *p;
    purple_state s;
    char err[256];
    if (!f) return;
    key1 = pj_get(f, "keys")->child->next->next->str;
    pubk[0] = pj_str(f, "publicKey");
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = pj_str(f, "productId"); cfg.public_keys = pubk; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.api_base = pj_str(f, "api"); cfg.store_path = "/tmp/purple-c-biz.json"; cfg.machine_id = "c-biz-mac"; cfg.proxy = proxy;
    remove(cfg.store_path);
    setenv("PURPLE_LICENSE_KEY", key1, 1);
    p = purple_new(&cfg, err, sizeof err);
    s = purple_check(p); CHECK(s.valid && !strcmp(s.license_key, key1), "IT's key activated silently: %s %s", purple_reason_name(s.reason), s.message);
    setenv("PURPLE_LICENSE_KEY", "PRPL-NOPE-NOPE-NOPE", 1);
    s = purple_check(p); CHECK(s.valid && !strcmp(s.license_key, key1), "a wrong key from IT signs no one out");
    purple_free(p);
    cfg.proxy = "http://127.0.0.1:1"; cfg.store_path = "/tmp/purple-c-biz2.json"; remove(cfg.store_path);
    unsetenv("PURPLE_LICENSE_KEY");
    p = purple_new(&cfg, err, sizeof err);
    s = purple_activate(p, key1); CHECK(!s.valid && s.reason == PURPLE_SERVER, "a dead proxy is really used: %s", purple_reason_name(s.reason));
    purple_free(p);
    remove("/tmp/purple-c-biz.json"); remove("/tmp/purple-c-biz2.json");
    pj_free(f); free(text);
}

/* Protected content: the shared vector opens; another instance or a changed byte doesn't. */
static void large_vector(const char *dir) {
    const char *store = "/tmp/purple-c-test-large.json";
    char path[1024], err[200], *text;
    const char *keys[1];
    pp_buf b = {0};
    purple_config cfg;
    purple_t *p;
    purple_state s;
    pj *v, *lic;
    snprintf(path, sizeof path, "%s/large.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    CHECK(v != NULL, "large.json parses");
    if (!v) { free(text); return; }
    keys[0] = pj_str(v, "public_key");
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9";
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(v, "payload"));
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(v, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    put(store, b.s); pp_buf_free(&b);
    p = purple_new(&cfg, err, sizeof err);
    purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
    s = purple_status(p);
    CHECK(s.valid, "large reply is valid (%s)", purple_reason_name(s.reason));
    lic = pj_parse(s.license_json);
    CHECK(lic != NULL, "license_json is whole JSON (%zu bytes)", strlen(s.license_json));
    CHECK(lic && !strcmp(pj_str(lic, "license_id"), "lic_test") && pj_get(lic, "protected") == NULL, "license_json keeps the fields and leaves out the sealed block");
    pj_free(lic);
    purple_free(p);
    remove(store);
    pj_free(v);
    free(text);
}

static void features_vector(const char *dir) {
    const char *store = "/tmp/purple-c-test-features.json";
    char path[1024], err[200], out[256], *text;
    const char *keys[1];
    pp_buf b = {0};
    purple_config cfg;
    purple_t *p;
    purple_state s;
    pj *v;
    const pj *f;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    f = v ? pj_get(v, "features") : NULL;
    CHECK(f != NULL, "vectors.json has the features vector");
    if (!f) { pj_free(v); free(text); return; }
    keys[0] = pj_str(f, "public_key");
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9";
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(f, "payload"));
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(f, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    put(store, b.s); pp_buf_free(&b);
    p = purple_new(&cfg, err, sizeof err);
    purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
    s = purple_status(p);
    CHECK(s.valid, "features reply is valid (%s)", purple_reason_name(s.reason));
    CHECK(purple_has_feature(&s, "export_pdf") && purple_has_feature(&s, "team_sync"), "has the tier's features");
    CHECK(!purple_has_feature(&s, "sso") && !purple_has_feature(&s, "EXPORT_PDF"), "not other features");
    CHECK(purple_features(&s, out, sizeof out) == 20 && !strcmp(out, "export_pdf\nteam_sync"), "features lists them (%s)", out);
    CHECK(purple_features(&s, out, 5) == -1, "too small a buffer says so");
    s.valid = 0;
    CHECK(!purple_has_feature(&s, "export_pdf"), "no features when the license isn't valid");
    purple_free(p);
    remove(store);
    pj_free(v);
    free(text);
}

static void checkpoints_vector(const char *dir) {
    const char *store = "/tmp/purple-c-test-checkpoints.json";
    char path[1024], err[200], *text;
    const char *keys[1];
    pp_buf b = {0};
    purple_config cfg;
    purple_t *p;
    pj *v;
    const pj *c, *cases, *f;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    c = v ? pj_get(v, "checkpoints") : NULL;
    f = v ? pj_get(v, "features") : NULL;
    cases = c ? pj_get(c, "cases") : NULL;
    CHECK(cases != NULL && f != NULL, "vectors.json has the checkpoints vector");
    if (!cases || !f) { pj_free(v); free(text); return; }
    for (c = cases->child; c; c = c->next) {
        int got = purple_is_strict_checkpoint(pj_str(pj_get(v, "checkpoints"), "productId"), pj_str(c, "version"), pj_str(c, "seed"), pj_str(c, "name"));
        CHECK(got == pj_is_true(c, "strict"), "checkpoint %s %s [%s] strict %d", pj_str(c, "version"), pj_str(c, "name"), pj_str(c, "seed"), got);
    }
    keys[0] = pj_str(f, "public_key");
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "2.4.1";
    cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9"; cfg.anti_debug = 1;
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(f, "payload"));
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(f, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    put(store, b.s); pp_buf_free(&b);
    p = purple_new(&cfg, err, sizeof err);
    purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
    CHECK(!purple_debugger_attached(), "no debugger attached to the tests");
    CHECK(purple_checkpoint(p, "save", NULL) && purple_checkpoint(p, "export", NULL), "checkpoints pass with a valid license");
    CHECK(purple_checkpoint(p, "render", "export_pdf"), "a checkpoint with a feature the key has passes");
    CHECK(!purple_checkpoint(p, "render", "sso"), "a checkpoint with a feature the key lacks fails");
    CHECK(!purple_checkpoint(p, "", NULL) && !purple_checkpoint(NULL, "save", NULL), "a checkpoint needs a name");
    purple_free(p);
    remove(store);
    p = purple_new(&cfg, err, sizeof err);
    CHECK(!purple_checkpoint(p, "save", NULL), "no checkpoint passes without a license");
    purple_free(p);
    remove(store);
    pj_free(v);
    free(text);
}

static void bundle_vector(const char *dir) {
    const char *names[2] = {"bundle", "usage"};
    char path[1024], err[200], *text;
    const char *keys[1];
    purple_config cfg;
    purple_t *p;
    purple_state s;
    purple_bundle got;
    pj *v;
    const pj *f;
    int i;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    for (i = 0; i < 2; i++) {
        pp_buf b = {0};
        const char *store = i ? "/tmp/purple-c-test-single.json" : "/tmp/purple-c-test-bundle.json";
        f = v ? pj_get(v, names[i]) : NULL;
        CHECK(f != NULL, "vectors.json has the %s vector", names[i]);
        if (!f) continue;
        keys[0] = pj_str(f, "public_key");
        memset(&cfg, 0, sizeof cfg);
        cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
        cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9";
        pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(f, "payload"));
        pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(f, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
        put(store, b.s); pp_buf_free(&b);
        p = purple_new(&cfg, err, sizeof err);
        purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        s = purple_status(p);
        got = purple_bundle_of(&s);
        if (i == 0) {
            CHECK(s.valid, "a bundle key is valid in its app");
            CHECK(got.found && !strcmp(got.id, pj_str(f, "id")) && !strcmp(got.name, pj_str(f, "name")) && !strcmp(got.tier_id, pj_str(f, "tier_id")) && !strcmp(got.tier, pj_str(f, "tier")), "bundle fields (%s)", got.id);
        } else {
            CHECK(!got.found, "a single-app key has no bundle");
        }
        purple_free(p);
        remove(store);
    }
    pj_free(v);
    free(text);
}

static void usage_vector(const char *dir) {
    const char *store = "/tmp/purple-c-test-usage.json";
    char path[1024], err[200], *text;
    const char *keys[1];
    pp_buf b = {0};
    purple_config cfg;
    purple_t *p;
    purple_state s;
    purple_usage u;
    pj *v;
    const pj *f;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    f = v ? pj_get(v, "usage") : NULL;
    CHECK(f != NULL, "vectors.json has the usage vector");
    if (!f) { pj_free(v); free(text); return; }
    keys[0] = pj_str(f, "public_key");
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9";
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(f, "payload"));
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(f, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    put(store, b.s); pp_buf_free(&b);
    p = purple_new(&cfg, err, sizeof err);
    purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
    s = purple_status(p);
    u = purple_usage_of(&s);
    CHECK(u.limit == 100 && u.used == 40 && u.left == 60, "usage counts from the reply (%lld %lld %lld)", u.limit, u.used, u.left);
    CHECK(!strcmp(u.period, "month") && !strcmp(u.resets_at, "2027-01-01T00:00:00.000Z"), "usage period and reset");
    u = purple_record_usage(p, 2);
    CHECK(!u.ok && !strcmp(u.error_code, "unreachable") && u.used == 40, "recording needs purple (%s)", u.error_code);
    u = purple_record_usage(p, 0);
    CHECK(!u.ok && !strcmp(u.error_code, "invalid_request"), "a zero amount is refused");
    purple_free(p);
    remove(store);
    pj_free(v);
    free(text);
}

static void vm_vector(const char *dir) {
    char path[1024], *text;
    pj *v;
    const pj *f, *cases, *c;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    f = v ? pj_get(v, "vm") : NULL;
    cases = f ? pj_get(f, "cases") : NULL;
    CHECK(cases != NULL, "vectors.json has the vm vector");
    if (cases)
        for (c = cases->child; c; c = c->next) {
            const char *got = purple_vm_classify(pj_str(c, "vendor"), pj_str(c, "product"), pj_is_true(c, "hypervisor"));
            CHECK(!strcmp(got, pj_str(c, "vm")), "vm %s %s gives %s (%s)", pj_str(c, "vendor"), pj_str(c, "product"), pj_str(c, "vm"), got);
        }
    CHECK(!strcmp(purple_reason_name(PURPLE_VM_LIMIT), "vm_limit"), "vm_limit reason name");
    pj_free(v);
    free(text);
}

static void versions_vector(const char *dir) {
    char path[1024], *text;
    pj *v;
    const pj *f, *cases, *c;
    const char *versions[] = { "1.0.0", "1.0", "v1.0.0", "0.9.9", "1.0.0-beta.1", "1.0.1" };
    size_t i;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    f = v ? pj_get(v, "versions") : NULL;
    cases = f ? pj_get(f, "cases") : NULL;
    CHECK(cases != NULL, "vectors.json has the versions vector");
    if (cases)
        for (c = cases->child; c; c = c->next) {
            double want = 0;
            int got = purple_compare_versions(pj_str(c, "a"), pj_str(c, "b"));
            pj_has_number(c, "result", &want);
            CHECK(got == (int)want, "version %s vs %s gives %d (%d)", pj_str(c, "a"), pj_str(c, "b"), (int)want, got);
        }
    for (i = 0; i < sizeof versions / sizeof versions[0]; i++) {
        purple_update u;
        int offered = i == 5;
        memset(&u, 0, sizeof u);
        u.available = 1;
        snprintf(u.version, sizeof u.version, "%s", versions[i]);
        snprintf(u.url, sizeof u.url, "https://example.com/f");
        snprintf(u.blocked_version, sizeof u.blocked_version, "%s", versions[i]);
        u.notes = strdup("Faster");
        pp_only_newer(&u, "1.0.0");
        CHECK(u.available == offered && (u.version[0] != 0) == offered && (u.url[0] != 0) == offered && (u.blocked_version[0] != 0) == offered,
              "version %s offered to 1.0.0: %d", versions[i], u.available);
        purple_update_free(&u);
    }
    pj_free(v);
    free(text);
}

static void protected_vector(const char *dir) {
    char path[1024], out[512], *text, *bad;
    pj *v;
    const pj *sealed;
    long n;
    snprintf(path, sizeof path, "%s/protected.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    CHECK(v != NULL, "protected.json parses");
    if (!v) return;
    sealed = pj_get(v, "sealed");
    n = purple_open_sealed(pj_str(v, "device_secret"), pj_str(v, "instance_id"), pj_str(sealed, "nonce"), pj_str(sealed, "data"), out, sizeof out);
    CHECK(n > 0 && !strcmp(out, pj_str(v, "plaintext")), "protected vector opens (%ld)", n);
    CHECK(purple_open_sealed(pj_str(v, "device_secret"), "another-instance", pj_str(sealed, "nonce"), pj_str(sealed, "data"), out, sizeof out) == -1, "another instance can't open it");
    bad = strdup(pj_str(sealed, "data")); bad[3] = bad[3] == 'A' ? 'B' : 'A';
    CHECK(purple_open_sealed(pj_str(v, "device_secret"), pj_str(v, "instance_id"), pj_str(sealed, "nonce"), bad, out, sizeof out) == -1, "a changed byte is refused");
    free(bad); pj_free(v); free(text);
}

/* Protected content against a local purple (PURPLE_PROTECTED names /tmp/e2e/protfix.json). */
static void protected_live(const char *fixture) {
    char *text = slurp(fixture), out[256];
    pj *f = pj_parse(text);
    purple_config c;
    purple_t *p;
    char err[256], store[256];
    const char *keys[1];
    if (!f) return;
    memset(&c, 0, sizeof c);
    keys[0] = pj_str(f, "publicKey");
    snprintf(store, sizeof store, "/tmp/purple-c-prot-%ld.json", (long)time(NULL));
    c.product_id = pj_str(f, "productId"); c.public_keys = keys; c.public_key_count = 1; c.app_version = "1.0.0";
    c.api_base = pj_str(f, "api"); c.store_path = store; c.machine_id = "c-prot";
    p = purple_new(&c, err, sizeof err);
    CHECK(p != NULL, "client (%s)", err);
    if (!p) return;
    CHECK(purple_protected_value(p, "presets_key", out, sizeof out) == 0, "nothing before activating");
    CHECK(purple_activate(p, getenv("PURPLE_PROTECTED_KEY")).valid, "activate");
    CHECK(purple_protected_value(p, "presets_key", out, sizeof out) == 8 && !strcmp(out, "crumb-42"), "protected value opens (%s)", out);
    CHECK(purple_protected_value(p, "max_slices", out, sizeof out) == 1 && !strcmp(out, "4"), "tier value wins");
    CHECK(purple_protected_value(p, "presets_key", out, 4) == -1, "too small a buffer says so");
    CHECK(purple_check(p).valid && purple_protected_value(p, "presets_key", out, sizeof out) == 8, "still there after a check");
    purple_free(p); pj_free(f); free(text);
}

static void self_check(const char *dir) {
    char path[1024], *text, err[300];
    pj *v;
    const pj *sig;
    const char *keys[1];
    const char *store = "/tmp/purple-c-self-check-store.json";
    pp_buf b = {0};
    purple_config cfg;
    purple_t *p;
    purple_state s;
    purple_signature g;
    purple_usage u;
    g = purple_check_signature("not a team", 0);
    CHECK(!g.ok && g.problem == PURPLE_SIGNATURE_WRONG_TEAM, "a malformed Team ID never passes (%s)", purple_signature_problem_name(g.problem));
    CHECK(!strcmp(purple_signature_problem_name(PURPLE_SIGNATURE_AD_HOC), "ad_hoc"), "problem names");
    g = purple_check_signature(" abcde12345 ", 0);
#if defined(__APPLE__)
    CHECK(!g.ok && g.problem != PURPLE_SIGNATURE_GOOD, "the ad hoc signed test binary fails the self-check (%s)", purple_signature_problem_name(g.problem));
#else
    CHECK(g.ok && g.problem == PURPLE_SIGNATURE_NOT_CHECKED, "not checked off macOS (%s)", purple_signature_problem_name(g.problem));
#endif
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    if (!v) { free(text); return; }
    sig = pj_get(v, "signature");
    keys[0] = pj_str(sig, "public_key");
    memset(&cfg, 0, sizeof cfg);
    cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 1; cfg.app_version = "1.0.0";
    cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = "http://127.0.0.1:9";
    cfg.self_check_team_id = "TEAM";
    p = purple_new(&cfg, err, sizeof err);
    CHECK(!p && strstr(err, "self_check_team_id"), "a malformed self_check_team_id is refused (%s)", err);
    purple_free(p);
    cfg.self_check_team_id = "ABCDE12345";
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(sig, "payload"));
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(sig, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    put(store, b.s); pp_buf_free(&b);
    p = purple_new(&cfg, err, sizeof err);
    CHECK(p != NULL, "self-check config accepted (%s)", err);
    if (p) {
        purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        s = purple_status(p);
        u = purple_record_usage(p, 1);
#if defined(__APPLE__)
        CHECK(!s.valid && s.reason == PURPLE_TAMPERED && s.offline && s.message[0], "a copy that fails the self-check is refused (%s)", purple_reason_name(s.reason));
        CHECK(!strcmp(s.license_key, "K"), "the saved key is kept");
        s = purple_check(p);
        CHECK(!s.valid && s.reason == PURPLE_TAMPERED, "check refuses without the network (%s)", purple_reason_name(s.reason));
        s = purple_activate(p, "OTHER");
        CHECK(!s.valid && s.reason == PURPLE_TAMPERED, "activate refuses (%s)", purple_reason_name(s.reason));
        CHECK(!u.ok && !strcmp(u.error_code, "tampered"), "usage refused (%s)", u.error_code);
        { char out[64]; CHECK(purple_protected_values(p, out, sizeof out) == 0, "no protected content"); }
#else
        CHECK(s.valid, "the self-check doesn't apply off macOS (%s)", purple_reason_name(s.reason));
        CHECK(!u.ok && strcmp(u.error_code, "tampered"), "usage goes on as usual (%s)", u.error_code);
#endif
        purple_free(p);
    }
    remove(store);
    pj_free(v); free(text);
}

#ifndef _WIN32
static pid_t serve(int *port, int status, const char *reply, const char *log) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);
    pid_t pid;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 8) || getsockname(fd, (struct sockaddr *)&a, &n)) { close(fd); return -1; }
    *port = ntohs(a.sin_port);
    pid = fork();
    if (pid) { close(fd); return pid; }
    for (;;) {
        char buf[65536], head[256];
        size_t got = 0;
        long want = -1;
        int c = accept(fd, NULL, NULL);
        FILE *f;
        if (c < 0) _exit(0);
        for (;;) {
            ssize_t r = recv(c, buf + got, sizeof buf - 1 - got, 0);
            char *end, *cl;
            if (r <= 0) break;
            got += (size_t)r; buf[got] = 0;
            end = strstr(buf, "\r\n\r\n");
            if (end && want < 0) { cl = strstr(buf, "Content-Length:"); if (!cl) cl = strstr(buf, "content-length:"); want = (long)(end + 4 - buf) + (cl ? atol(cl + 15) : 0); }
            if (want >= 0 && (long)got >= want) break;
        }
        f = fopen(log, "ab");
        if (f) { char *body = strstr(buf, "\r\n\r\n"); fputs(body ? body + 4 : "", f); fputs("\n", f); fclose(f); }
        snprintf(head, sizeof head, "HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", status, strlen(reply));
        send(c, head, strlen(head), 0);
        send(c, reply, strlen(reply), 0);
        close(c);
    }
}

static void stop(pid_t pid) { if (pid > 0) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); } }

static void nonce_vector(const char *dir) {
    const char *store = "/tmp/purple-c-test-nonce.json", *log = "/tmp/purple-c-test-nonce.log";
    char path[1024], err[200], api[64], reply[4096], *text, *seen;
    const char *keys[2];
    pp_buf b = {0};
    purple_config cfg;
    pj *v;
    const pj *n, *f;
    int port = 0, round;
    pid_t pid;
    snprintf(path, sizeof path, "%s/vectors.json", dir);
    text = slurp(path);
    v = pj_parse(text);
    n = v ? pj_get(v, "nonce") : NULL;
    f = v ? pj_get(v, "features") : NULL;
    CHECK(n != NULL, "vectors.json has the nonce vector");
    if (!n || !f) { pj_free(v); free(text); return; }
    keys[0] = pj_str(n, "public_key"); keys[1] = pj_str(f, "public_key");
    CHECK(purple_verify_signature(pj_str(n, "payload"), pj_str(n, "signature"), keys, 1), "nonce vector signature");
    snprintf(reply, sizeof reply, "{\"valid\":true,\"purple\":{\"payload\":\"%s\",\"signature\":\"%s\"}}", pj_str(n, "payload"), pj_str(n, "signature"));
    pp_buf_adds(&b, "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":"); pp_buf_json_string(&b, pj_str(f, "payload"));
    pp_buf_adds(&b, ",\"signature\":"); pp_buf_json_string(&b, pj_str(f, "signature")); pp_buf_adds(&b, ",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}");
    for (round = 0; round < 4; round++) {
        purple_t *p;
        int has, missing;
        remove(log);
        pid = round == 3 ? 0 : serve(&port, round == 2 ? 404 : 200, round == 2 ? "{\"valid\":false,\"error\":\"Key not found.\",\"error_code\":\"not_found\"}" : reply, log);
        snprintf(api, sizeof api, "http://127.0.0.1:%d", round == 3 ? 9 : port);
        memset(&cfg, 0, sizeof cfg);
        cfg.product_id = "prod_test"; cfg.public_keys = keys; cfg.public_key_count = 2; cfg.app_version = "1.0.0";
        cfg.store_path = store; cfg.machine_id = "abc-123"; cfg.api_base = api; cfg.proxy = "none";
        cfg.integrity_check_off = 1; cfg.vm_check_off = 1; cfg.managed_key_off = 1;
        put(store, b.s);
        p = purple_new(&cfg, err, sizeof err);
        purple_test_set_now(p, pp_parse_time("2026-12-05T00:00:00Z"));
        purple_test_set_nonce(p, round == 1 ? pj_str(n, "other_nonce") : round == 0 ? pj_str(n, "nonce") : "");
        has = purple_check_feature(p, pj_str(n, "feature"));
        missing = purple_check_feature(p, pj_str(n, "missing_feature"));
        CHECK(has == (round == 0 || round == 3) && !missing, "check_feature round %d gave %d and %d", round, has, missing);
        if (round == 0) {
            seen = slurp(log);
            CHECK(seen && strstr(seen, "\"feature\":\"export_pdf\"") && strstr(seen, "\"nonce\":\"Fk3qW9xZr2LmT7pVb8Ns4A\"") && strstr(seen, "\"count_launch\":\"false\""), "check_feature sends the feature and nonce");
            free(seen);
        }
        CHECK(purple_verify(p, NULL) == (round != 2) && purple_verify(p, "export_pdf") == (round != 2) && !purple_verify(p, "sso"), "verify round %d", round);
        purple_free(p);
        stop(pid);
    }
    pp_buf_free(&b);
    remove(store); remove(log);
    pj_free(v);
    free(text);
}
#endif

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "../testdata";
    const char *fixture = getenv("PURPLE_FIXTURE");
    sha_vectors();
    shared_vectors(dir);
    protected_vector(dir);
    large_vector(dir);
    features_vector(dir);
#ifndef _WIN32
    nonce_vector(dir);
#endif
    usage_vector(dir);
    bundle_vector(dir);
    vm_vector(dir);
    versions_vector(dir);
    checkpoints_vector(dir);
    managed();
    self_check(dir);
    if (fixture) live(fixture);
    if (getenv("PURPLE_PROTECTED")) protected_live(getenv("PURPLE_PROTECTED"));
    if (fixture && getenv("PURPLE_TEST_PROXY")) business_live(fixture, getenv("PURPLE_TEST_PROXY"));
    if (getenv("PURPLE_FLOAT")) floating(getenv("PURPLE_FLOAT"));
    printf("%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}

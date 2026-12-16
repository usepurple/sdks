// Tests for purple's C++ layer: the shared vectors (device id, signatures), offline decisions from a saved reply, and
// offline activation, through the C++ API. Built with -std=c++17 -pedantic-errors so the examples stay C++17.
#include <purple/purple.hpp>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <regex>
#include <sstream>
#include <string>

extern "C" void purple_test_set_now(purple_t *p, long long unix_seconds);

static int failures = 0, checks = 0;
#define CHECK(cond, what) do { checks++; if (!(cond)) { failures++; std::printf("FAIL line %d: %s\n", __LINE__, std::string(what).c_str()); } } while (0)

static std::string slurp(const std::string &path) { std::ifstream f(path, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }
// The value of "key" inside the "section" object of vectors.json (all the values used here are plain strings).
static std::string field(const std::string &json, const std::string &section, const std::string &key) {
    auto at = json.find("\"" + section + "\"");
    std::smatch m;
    std::string rest = json.substr(at);
    std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
    if (!std::regex_search(rest, m, re)) return std::string();
    std::string out = m[1].str();
    for (size_t i; (i = out.find("\\n")) != std::string::npos;) out.replace(i, 2, "\n");  // the only escape the vectors use
    return out;
}
static long long t(const char *iso) {  // UTC seconds for "YYYY-MM-DDT00:00:00Z"
    int y, mo, d; std::sscanf(iso, "%d-%d-%d", &y, &mo, &d);
    y -= mo <= 2; long long era = y / 400; long long yoe = y - era * 400;
    long long doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1; long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (era * 146097 + doe - 719468) * 86400;
}

int main(int argc, char **argv) {
    std::string dir = argc > 1 ? argv[1] : "../testdata";
    std::string v = slurp(dir + "/vectors.json");
    CHECK(!v.empty(), "vectors.json readable");

    const std::string key = field(v, "signature", "public_key"), other = field(v, "signature", "other_public_key");
    const std::string payload = field(v, "signature", "payload"), sig = field(v, "signature", "signature");
    CHECK(purple::verify_signature(payload, sig, {key}), "good signature");
    CHECK(!purple::verify_signature(payload, sig, {other}), "wrong key refused");
    CHECK(purple::verify_signature(payload, sig, {other, key}), "any of two keys");
    CHECK(!purple::verify_signature(field(v, "signature", "tampered_payload"), sig, {key}), "tampered refused");
    {
        auto bad = purple::check_signature("nope");
        CHECK(!bad.ok && bad.problem == "wrong_team", "a malformed Team ID never passes");
        auto mine = purple::check_signature("ABCDE12345");
#if defined(__APPLE__)
        CHECK(!mine.ok, "the ad hoc signed test binary fails the self-check: " + mine.problem);
#else
        CHECK(mine.ok && mine.problem == "not_checked", "not checked off macOS: " + mine.problem);
#endif
    }

    // A config that isn't usable: no exceptions, a clear answer from every call.
    {
        purple::Config bad;
        bad.product_id = "prod_test";
        bad.app_version = "1.0.0";
        purple::Client c(bad);
        CHECK(!c.ok() && c.error().find("public signing key") != std::string::npos, "keys required: " + c.error());
        auto s = c.check();
        CHECK(!s.valid && s.reason == purple::Reason::Server && s.message == c.error(), "broken client answers");
        CHECK(purple::reason_name(purple::Reason::VmLimit) == "vm_limit" && purple::reason_name(purple::Reason::Tampered) == "tampered", "vm_limit and tampered reason names");
        CHECK(!c.deactivate() && !c.check_for_updates().ok, "broken client calls");
    }
    CHECK(purple::compare_versions("1.0.1", "1.0.1") == 0 && purple::compare_versions("1.0", "1.0.0") == 0 && purple::compare_versions("v1.0.1", "1.0.1") == 0,
          "the same version compares equal");
    CHECK(purple::compare_versions("1.10", "1.9") == 1 && purple::compare_versions("2.0.0-beta.3", "2.0.0") == -1 && purple::compare_versions("2.0.0-beta.10", "2.0.0-beta.3") == 1,
          "newer and older versions compare by number");

    // Business deployment: a key IT set, from the environment or the file next to the saved state.
    {
        purple::Config cfg;
        cfg.product_id = "prod_biz";
        cfg.public_keys = {key};
        cfg.app_version = "1.0.0";
        cfg.store_path = "/tmp/purple-cpp-biz.json";
        cfg.machine_id = "cpp-biz";
        unsetenv("PURPLE_LICENSE_KEY");
        std::remove("/tmp/prod_biz.license-key");
        purple::Client c(cfg);
        CHECK(!c.managed_key(), "no managed key");
        setenv("PURPLE_LICENSE_KEY", " PRPL-ENVV-ENVV-ENVV\n", 1);
        CHECK(c.managed_key() == std::optional<std::string>("PRPL-ENVV-ENVV-ENVV"), "managed key from the environment");
        cfg.managed_key = false;
        purple::Client off(cfg);
        CHECK(!off.managed_key(), "managed key turned off");
        unsetenv("PURPLE_LICENSE_KEY");
    }

    // The device id matches every SDK.
    {
        purple::Config cfg;
        cfg.product_id = field(v, "device", "product_id");
        cfg.public_keys = {key};
        cfg.app_version = "1.0.0";
        cfg.machine_id = field(v, "device", "machine_id");
        cfg.store_path = "/tmp/purple-cpp-dev.json";
        purple::Client c(cfg);
        CHECK(c.device_id() == field(v, "device", "expected"), "device id " + c.device_id());
        std::remove("/tmp/purple-cpp-dev.json");
    }

    {
        const char *store = "/tmp/purple-cpp-features.json";
        std::ofstream(store) << "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" << field(v, "features", "payload") << "\",\"signature\":\""
                             << field(v, "features", "signature") << "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}";
        purple::Config cfg;
        cfg.product_id = "prod_test";
        cfg.public_keys = {field(v, "features", "public_key")};
        cfg.app_version = "1.0.0";
        cfg.store_path = store;
        cfg.machine_id = "abc-123";
        cfg.api_base = "http://127.0.0.1:9";
        purple::Client c(cfg);
        purple_test_set_now(c.handle(), t("2026-12-05T00:00:00Z"));
        auto s = c.status();
        CHECK(s.valid, "features reply valid: " + purple::reason_name(s.reason));
        CHECK((s.features == std::vector<std::string>{"export_pdf", "team_sync"}), "features listed");
        CHECK(s.has_feature("export_pdf") && !s.has_feature("sso"), "has_feature");
        CHECK(c.verify() && c.verify("export_pdf") && !c.verify("sso"), "verify");
        CHECK(c.check_feature("export_pdf") && !c.check_feature("sso"), "check_feature offline uses the saved reply");
        CHECK(c.checkpoint("save") && c.checkpoint("render", "export_pdf") && !c.checkpoint("render", "sso") && !c.checkpoint(""), "checkpoints");
        CHECK(!purple::debugger_attached(), "no debugger attached");
        CHECK(purple::is_strict_checkpoint("prod_test", "2.4.1", "", "save") && !purple::is_strict_checkpoint("prod_test", "2.4.1", "", "export"), "strict checkpoints rotate");
        std::remove(store);
    }

    {
        const char *store = "/tmp/purple-cpp-usage.json";
        std::ofstream(store) << "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" << field(v, "usage", "payload") << "\",\"signature\":\""
                             << field(v, "usage", "signature") << "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}";
        purple::Config cfg;
        cfg.product_id = "prod_test";
        cfg.public_keys = {field(v, "usage", "public_key")};
        cfg.app_version = "1.0.0";
        cfg.store_path = store;
        cfg.machine_id = "abc-123";
        cfg.api_base = "http://127.0.0.1:9";
        purple::Client c(cfg);
        purple_test_set_now(c.handle(), t("2026-12-05T00:00:00Z"));
        auto u = c.usage();
        CHECK(u.limit == 100LL && u.used == 40 && u.left == 60LL && u.period == std::string("month"), "usage counts");
        auto r = c.record_usage(2);
        CHECK(!r && r.error_code == std::string("unreachable"), "recording needs purple");
        std::remove(store);
    }

    for (const char *name : {"bundle", "usage"}) {
        const char *store = "/tmp/purple-cpp-bundle.json";
        std::ofstream(store) << "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" << field(v, name, "payload") << "\",\"signature\":\""
                             << field(v, name, "signature") << "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}";
        purple::Config cfg;
        cfg.product_id = "prod_test";
        cfg.public_keys = {field(v, name, "public_key")};
        cfg.app_version = "1.0.0";
        cfg.store_path = store;
        cfg.machine_id = "abc-123";
        cfg.api_base = "http://127.0.0.1:9";
        purple::Client c(cfg);
        purple_test_set_now(c.handle(), t("2026-12-05T00:00:00Z"));
        auto b = c.bundle();
        if (std::string(name) == "bundle") {
            CHECK(c.status().valid, "a bundle key is valid in its app");
            const std::string signed_part = v.substr(v.find("\"bundle\"") + 8);
            CHECK(b && b->id == field(signed_part, "bundle", "id") && b->name == field(signed_part, "bundle", "name") && b->tier_id == field(signed_part, "bundle", "tier_id") && b->tier == field(signed_part, "bundle", "tier"), "bundle fields");
            CHECK(b && b->id == "prod_bundle" && b->tier == "Lifetime", "bundle values");
        } else {
            CHECK(!b, "a single-app key has no bundle");
        }
        std::remove(store);
    }

    // Offline decisions from a saved reply.
    {
        const char *store = "/tmp/purple-cpp-test-store.json";
        std::ofstream(store) << "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" << payload << "\",\"signature\":\"" << sig
                             << "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}";
        purple::Config cfg;
        cfg.product_id = "prod_test";
        cfg.public_keys = {key};
        cfg.app_version = "1.0.0";
        cfg.store_path = store;
        cfg.machine_id = "abc-123";
        cfg.api_base = "http://127.0.0.1:9";
        {
            purple::Client c(cfg);
            purple_test_set_now(c.handle(), t("2026-12-05T00:00:00Z"));
            auto s = c.status();
            CHECK(s.valid && s.offline, "valid offline: " + purple::reason_name(s.reason));
            CHECK(s.tier == std::optional<std::string>("Standard") && s.activation_limit == std::optional<long>(2) && s.activation_usage == 1, "fields");
            CHECK(s.license_key == std::optional<std::string>("K") && !s.registration_url && !s.launches_left, "optionals");
            s = c.check();
            CHECK(s.valid && s.offline, "no network: saved reply used: " + purple::reason_name(s.reason));
            purple_test_set_now(c.handle(), t("2026-12-16T00:00:00Z"));
            CHECK(c.status().reason == purple::Reason::OfflineTooLong, "offline too long");
            purple_test_set_now(c.handle(), t("2026-12-05T00:00:00Z"));
            CHECK(c.status().reason == purple::Reason::ClockChanged, "clock changed");
        }
        {
            auto other_mac = cfg; other_mac.machine_id = "other-mac";
            purple::Client c(other_mac);
            purple_test_set_now(c.handle(), t("2026-12-20T00:00:00Z"));
            CHECK(c.status().reason == purple::Reason::WrongDevice, "wrong device");
        }
        {
            auto wrong = cfg; wrong.product_id = "prod_other";
            CHECK(purple::Client(wrong).status().reason == purple::Reason::WrongProduct, "wrong product");
            auto forged = cfg; forged.public_keys = {other};
            CHECK(purple::Client(forged).status().reason == purple::Reason::BadSignature, "bad signature");
        }
        std::ofstream(store) << "{\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" << payload << "\",\"signature\":\"" << sig
                             << "\",\"latest_seen\":null,\"beta\":false,\"beta_allowed\":null}";
        {
            purple::Client c(cfg);
            purple::Client moved(std::move(c));  // RAII: moves, doesn't copy
            purple_test_set_now(moved.handle(), t("2026-12-05T00:00:00Z"));
            CHECK(moved.status().valid, "moved client keeps working");
            moved.forget();
            CHECK(moved.status().reason == purple::Reason::NoLicense, "forget");
        }
        std::remove(store);
    }

    // Offline activation: the request file, and importing a license file.
    {
        const char *store = "/tmp/purple-cpp-test-offline.json";
        std::remove(store);
        purple::Config cfg;
        cfg.product_id = "prod_test";
        cfg.public_keys = {key};
        cfg.app_version = "1.0.0";
        cfg.store_path = store;
        cfg.machine_id = "abc-123";
        cfg.api_base = "http://127.0.0.1:9";
        cfg.device_name = "Lab PC";
        purple::Client c(cfg);
        purple_test_set_now(c.handle(), t("2026-12-05T00:00:00Z"));
        auto req = c.offline_request();
        CHECK(req.find("\"purple-activation-request\"") != std::string::npos && req.find(c.device_id()) != std::string::npos, "request file: " + req);
        CHECK(c.import_license_file("hello").reason == purple::Reason::BadSignature, "junk refused");
        std::string file = "{\"format\":\"purple-license\",\"v\":1,\"license_key\":\"K\",\"instance_id\":\"inst-1\",\"payload\":\"" + payload +
                           "\",\"signature\":\"" + sig + "\"}";
        auto s = c.import_license_file(file);
        CHECK(s.valid && s.license_key == std::optional<std::string>("K"), "imported: " + purple::reason_name(s.reason));
        CHECK(c.status().valid, "and saved");
        std::remove(store);
    }

    // Live, against a local purple, when PURPLE_FIXTURE names a fixture file describing a purple test workspace (see testdata/README.md).
    if (const char *fx = std::getenv("PURPLE_FIXTURE")) {
        std::string f = slurp(fx);
        auto str = [&](const std::string &k) { std::smatch m; return std::regex_search(f, m, std::regex("\"" + k + "\"\\s*:\\s*\"([^\"]*)\"")) ? m[1].str() : std::string(); };
        std::smatch km; std::regex_search(f, km, std::regex("\"keys\"\\s*:\\s*\\[\"([^\"]+)\"")); const std::string k0 = km[1].str();
        const char *store = "/tmp/purple-cpp-live.json";
        std::remove(store);
        purple::Config cfg;
        cfg.product_id = str("productId");
        cfg.public_keys = {str("publicKey")};
        cfg.app_version = "1.0.0";
        cfg.api_base = str("api");
        cfg.store_path = store;
        cfg.machine_id = "cpp-live";
        purple::Client c(cfg);
        auto bad = c.activate("PRPL-NOPE-NOPE-NOPE");
        CHECK(!bad.valid && bad.reason == purple::Reason::NoLicense && bad.error_code == std::optional<std::string>("key_not_found"), "unknown key: " + purple::reason_name(bad.reason));
        auto s = c.activate(k0);
        CHECK(s.valid && !s.offline && s.instance_id, "activate: " + purple::reason_name(s.reason) + " " + s.message);
        s = c.check();
        CHECK(s.valid && !s.offline, "check online: " + purple::reason_name(s.reason));
        auto u = c.check_for_updates(false, std::string("linux"), std::string("x64"));
        CHECK(u.ok && u.update && u.update->version == "2.0.0", "update check: " + u.error);
        auto d = c.deactivate();
        CHECK(d.ok, "deactivate: " + d.message);
        CHECK(c.status().reason == purple::Reason::NoLicense, "forgotten after deactivate");
        std::remove(store);
    }

    std::printf("%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}

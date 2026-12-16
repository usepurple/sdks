//! The shared vectors every purple SDK passes (testdata/vectors.json), offline decisions from a saved reply, and
//! offline activation.
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use usepurple::{compare_versions, debugger_attached, device_id_for, is_strict_checkpoint, verify_signature, vm_classify, Config, MemoryStore, Purple, Reason, Store};

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/vectors.json")).unwrap()).unwrap()
}
fn at(day: &str) -> SystemTime {
    // "2026-12-05" at midnight UTC.
    let p: Vec<i64> = day.split('-').map(|x| x.parse().unwrap()).collect();
    let (y, m, d) = (if p[1] <= 2 { p[0] - 1 } else { p[0] }, p[1], p[2]);
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    UNIX_EPOCH + Duration::from_secs((days * 86_400) as u64)
}

struct Shared(Arc<MemoryStore>);
impl Store for Shared {
    fn read(&self) -> Option<String> { self.0.read() }
    fn write(&self, t: &str) { self.0.write(t) }
    fn remove(&self) { self.0.remove() }
}

#[test]
fn signatures_and_device() {
    let v = vectors();
    let sig = &v["signature"];
    let (key, other) = (sig["public_key"].as_str().unwrap(), sig["other_public_key"].as_str().unwrap());
    let (payload, signature) = (sig["payload"].as_str().unwrap(), sig["signature"].as_str().unwrap());
    assert!(verify_signature(payload, signature, &[key]));
    assert!(!verify_signature(payload, signature, &[other]));
    assert!(verify_signature(payload, signature, &[other, key]));
    assert!(!verify_signature(sig["tampered_payload"].as_str().unwrap(), signature, &[key]));
    let d = &v["device"];
    assert_eq!(device_id_for(d["product_id"].as_str().unwrap(), d["machine_id"].as_str().unwrap()), d["expected"].as_str().unwrap());
}

#[test]
fn config_needs_a_key() {
    let e = Purple::new(Config::new("prod_test", Vec::<String>::new(), "1.0.0")).unwrap_err();
    assert!(e.0.contains("public signing key"), "{e}");
    let v = vectors();
    let key = v["signature"]["public_key"].as_str().unwrap().to_string();
    for bad in [vec!["not-a-key".to_string()], vec![format!("{key}AAAA")], vec![key.clone(), "not-a-key".to_string()]] {
        let e = Purple::new(Config::new("prod_test", bad, "1.0.0").store(MemoryStore::new())).unwrap_err();
        assert!(e.0.contains("isn't a purple signing key"), "{e}");
    }
    for base in ["https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com"] {
        let p = Purple::new(Config::new("prod_test", [key.clone()], "1.0.0").api_base(base).store(MemoryStore::new())).unwrap();
        assert_eq!(p.config().api_base, "https://example.com");
    }
}

#[test]
fn features_vector() {
    let v = vectors();
    let f = &v["features"];
    let key = f["public_key"].as_str().unwrap();
    let saved = serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string();
    let mk = |product: &str| {
        let store = MemoryStore::new();
        store.write(&saved);
        Purple::new(Config::new(product, [key.to_string()], "1.0.0").api_base("http://127.0.0.1:9").machine_id("abc-123").store(store).clock(|| at("2026-12-05"))).unwrap()
    };
    let p = mk("prod_test");
    let has: Vec<String> = f["has"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(p.features(), has);
    for c in &has { assert!(p.has_feature(c)); }
    for c in f["has_not"].as_array().unwrap() { assert!(!p.has_feature(c.as_str().unwrap())); }
    assert!(!mk("prod_other").has_feature(&has[0]));
}

#[test]
fn checkpoints_vector() {
    let v = vectors();
    let c = &v["checkpoints"];
    let product = c["productId"].as_str().unwrap();
    for k in c["cases"].as_array().unwrap() {
        let s = |n: &str| k[n].as_str().unwrap();
        assert_eq!(is_strict_checkpoint(product, s("version"), s("seed"), s("name")), k["strict"].as_bool().unwrap(), "{k}");
    }
    let f = &v["features"];
    let key = f["public_key"].as_str().unwrap();
    let saved = serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string();
    let store = MemoryStore::new();
    store.write(&saved);
    let p = Purple::new(Config::new("prod_test", [key.to_string()], "2.4.1").api_base("http://127.0.0.1:9").machine_id("abc-123").store(store).vm_check(false).anti_debug(true).clock(|| at("2026-12-01"))).unwrap();
    assert!(p.checkpoint("save", None));
    assert!(p.checkpoint("render", Some("export_pdf")));
    assert!(!p.checkpoint("render", Some("sso")));
    assert!(!p.checkpoint("", None));
    let empty = Purple::new(Config::new("prod_test", [key.to_string()], "2.4.1").api_base("http://127.0.0.1:9").machine_id("abc-123").store(MemoryStore::new()).vm_check(false)).unwrap();
    assert!(!empty.checkpoint("save", None));
    assert!(!debugger_attached());
}

#[test]
fn vm_vector() {
    let v = vectors();
    for c in v["vm"]["cases"].as_array().unwrap() {
        let got = vm_classify(c["vendor"].as_str().unwrap(), c["product"].as_str().unwrap(), c["hypervisor"].as_bool().unwrap());
        assert_eq!(got, c["vm"].as_str().unwrap(), "{c}");
    }
    assert_eq!(Reason::VmLimit.as_str(), "vm_limit");
}

#[test]
fn versions_vector() {
    let v = vectors();
    for c in v["versions"]["cases"].as_array().unwrap() {
        let got = compare_versions(c["a"].as_str().unwrap(), c["b"].as_str().unwrap()) as i64;
        assert_eq!(got, c["result"].as_i64().unwrap(), "{c}");
    }
}

#[test]
fn bundle_vector() {
    let v = vectors();
    let saved = |x: &serde_json::Value| serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": x["payload"], "signature": x["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string();
    let mk = |x: &serde_json::Value| {
        let store = MemoryStore::new();
        store.write(&saved(x));
        Purple::new(Config::new("prod_test", [x["public_key"].as_str().unwrap().to_string()], "1.0.0").api_base("http://127.0.0.1:9").machine_id("abc-123").store(store).clock(|| at("2026-12-05"))).unwrap()
    };
    let b = &v["bundle"];
    let p = mk(b);
    assert!(p.status().valid);
    let got = p.bundle().expect("bundle");
    assert_eq!(got.id, b["id"].as_str().unwrap());
    assert_eq!(got.name, b["name"].as_str().unwrap());
    assert_eq!(got.tier_id, b["tier_id"].as_str().unwrap());
    assert_eq!(got.tier, b["tier"].as_str().unwrap());
    assert!(mk(&v["usage"]).bundle().is_none());
}

#[test]
fn usage_vector() {
    let v = vectors();
    let u = &v["usage"];
    let key = u["public_key"].as_str().unwrap();
    let saved = serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": u["payload"], "signature": u["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string();
    let store = MemoryStore::new();
    store.write(&saved);
    let p = Purple::new(Config::new("prod_test", [key.to_string()], "1.0.0").api_base("http://127.0.0.1:9").machine_id("abc-123").store(store).clock(|| at("2026-12-05"))).unwrap();
    let got = p.usage();
    assert_eq!(got.limit, u["limit"].as_u64());
    assert_eq!(got.used, u["used"].as_u64().unwrap());
    assert_eq!(got.left, u["left"].as_u64());
    assert!(got.resets_at.is_some());
    let r = p.record_usage(2).unwrap();
    assert!(!r.ok);
    assert_eq!(r.error_code.as_deref(), Some("unreachable"));
    assert!(p.record_usage(0).is_err());
}

#[test]
fn offline_decisions() {
    let v = vectors();
    let sig = &v["signature"];
    let (key, other) = (sig["public_key"].as_str().unwrap(), sig["other_public_key"].as_str().unwrap());
    let saved = serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": sig["payload"], "signature": sig["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string();
    let now = Arc::new(Mutex::new(at("2026-12-05")));
    let mk = |product: &str, machine: &str, keys: &[&str], store: Arc<MemoryStore>| {
        let n = now.clone();
        Purple::new(Config::new(product, keys.iter().map(|k| k.to_string()), "1.0.0").api_base("http://127.0.0.1:9").machine_id(machine)
            .store(Shared(store)).clock(move || *n.lock().unwrap())).unwrap()
    };
    let store = Arc::new(MemoryStore::new());
    store.write(&saved);
    let p = mk("prod_test", "abc-123", &[key], store.clone());
    let s = p.status();
    assert!(s.valid && s.offline, "{:?}", s.reason);
    let lic = s.license.as_ref().unwrap();
    assert_eq!((lic.tier.as_str(), lic.activation_limit, lic.activation_usage), ("Standard", Some(2), 1));
    let s = p.check();
    assert!(s.valid && s.offline, "no network: the saved reply is used ({:?})", s.reason);
    *now.lock().unwrap() = at("2026-12-16");
    assert_eq!(p.status().reason, Some(Reason::OfflineTooLong));
    *now.lock().unwrap() = at("2026-12-05");
    assert_eq!(p.status().reason, Some(Reason::ClockChanged));

    let fresh = || { let s = Arc::new(MemoryStore::new()); s.write(&saved); s };
    *now.lock().unwrap() = at("2026-12-05");
    assert_eq!(mk("prod_test", "other-mac", &[key], fresh()).status().reason, Some(Reason::WrongDevice));
    assert_eq!(mk("prod_other", "abc-123", &[key], fresh()).status().reason, Some(Reason::WrongProduct));
    assert_eq!(mk("prod_test", "abc-123", &[other], fresh()).status().reason, Some(Reason::BadSignature));
    let p = mk("prod_test", "abc-123", &[key], fresh());
    p.forget();
    assert_eq!(p.status().reason, Some(Reason::NoLicense));
}

#[test]
fn offline_activation() {
    let v = vectors();
    let sig = &v["signature"];
    let key = sig["public_key"].as_str().unwrap();
    let mk = |machine: &str, store: Arc<MemoryStore>| {
        Purple::new(Config::new("prod_test", [key], "1.0.0").api_base("http://127.0.0.1:9").machine_id(machine).device_name("Lab \"PC\"")
            .store(Shared(store)).clock(|| at("2026-12-05"))).unwrap()
    };
    let store = Arc::new(MemoryStore::new());
    let p = mk("abc-123", store.clone());
    let req: Value = serde_json::from_str(&p.offline_request()).unwrap();
    assert_eq!(req["format"], "purple-activation-request");
    assert_eq!(req["fingerprint"], p.device_id().as_str());
    assert_eq!(req["instance_name"], "Lab \"PC\"");
    assert_eq!(req["created_at"], "2026-12-05T00:00:00.000Z");
    assert_eq!(p.import_license_file("hello").reason, Some(Reason::BadSignature));
    let file = |payload: &Value| serde_json::json!({ "format": "purple-license", "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": payload, "signature": sig["signature"] }).to_string();
    assert_eq!(p.import_license_file(&file(&sig["tampered_payload"])).reason, Some(Reason::BadSignature));
    assert_eq!(p.status().reason, Some(Reason::NoLicense), "nothing saved after a bad file");
    assert_eq!(mk("other-mac", Arc::new(MemoryStore::new())).import_license_file(&file(&sig["payload"])).reason, Some(Reason::WrongDevice));
    let s = p.import_license_file(&file(&sig["payload"]));
    assert!(s.valid && s.license_key.as_deref() == Some("K"), "{:?}", s.reason);
    assert!(p.status().valid, "and saved");
}

#[test]
fn reason_names() {
    assert_eq!(Reason::OfflineTooLong.as_str(), "offline_too_long");
    assert_eq!(serde_json::to_string(&Reason::NoSeats).unwrap(), "\"no_seats\"");
}

#[test]
fn protected_content_vector() {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/protected.json")).unwrap()).unwrap();
    let secret = v["device_secret"].as_str().unwrap();
    let inst = v["instance_id"].as_str().unwrap();
    assert_eq!(usepurple::open_sealed(secret, inst, &v["sealed"]).unwrap(), v["plaintext"].as_str().unwrap());
    assert!(usepurple::open_sealed(secret, "another-instance", &v["sealed"]).is_err());
}

#[test]
fn payload_with_null_fields_decodes() {
    use base64::Engine;
    let mut lic = vectors()["license"].clone();
    for k in ["tier_id", "tier", "checked_at", "activation_usage", "registered"] {
        lic[k] = Value::Null;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(lic.to_string());
    let decoded = usepurple::decode_payload(&payload).expect("decodes");
    assert_eq!(decoded.product_id, "prod_test");
    assert_eq!(decoded.tier_id, "");
    assert_eq!(decoded.tier, "");
    assert_eq!(decoded.activation_usage, 0);
    assert!(!decoded.registered);
}

fn serve(reply: impl Fn(&Value) -> (u16, String) + Send + 'static) -> (String, Arc<Mutex<Vec<Value>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut length = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" { break; }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") { length = v.trim().parse().unwrap_or(0); }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            let mut json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            json["path"] = Value::String(path);
            let (status, text) = reply(&json);
            log.lock().unwrap().push(json);
            let _ = write!(conn, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        }
    });
    (base, seen)
}

#[test]
fn check_feature_needs_its_nonce() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    let v = vectors();
    let n = v["nonce"].clone();
    let f = v["features"].clone();
    assert!(verify_signature(n["payload"].as_str().unwrap(), n["signature"].as_str().unwrap(), &[n["public_key"].as_str().unwrap()]));
    let signer = SigningKey::from_bytes(&[7u8; 32]);
    let keys = vec![n["public_key"].as_str().unwrap().to_string(), f["public_key"].as_str().unwrap().to_string(), STANDARD.encode(signer.verifying_key().to_bytes())];
    let saved = serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string();
    let mk = |base: &str| {
        let store = MemoryStore::new();
        store.write(&saved);
        Purple::new(Config::new("prod_test", keys.clone(), "1.0.0").api_base(base).machine_id("abc-123").store(store).integrity_check(false).vm_check(false).clock(|| at("2026-12-05"))).unwrap()
    };
    let license = n["license"].clone();
    let (base, seen) = serve(move |b| {
        let mut lic = license.clone();
        lic["nonce"] = b["nonce"].clone();
        let payload = URL_SAFE_NO_PAD.encode(lic.to_string());
        let sig = URL_SAFE_NO_PAD.encode(signer.sign(payload.as_bytes()).to_bytes());
        (200, serde_json::json!({ "valid": true, "purple": { "payload": payload, "signature": sig } }).to_string())
    });
    let p = mk(&base);
    assert!(p.check_feature(n["feature"].as_str().unwrap()));
    assert!(!p.check_feature(n["missing_feature"].as_str().unwrap()));
    {
        let s = seen.lock().unwrap();
        assert_eq!(s[0]["path"], "/v1/licenses/validate");
        assert_eq!(s[0]["feature"], n["feature"]);
        assert_eq!(s[0]["count_launch"], "false");
        assert_ne!(s[0]["nonce"], s[1]["nonce"]);
    }
    let old = serde_json::json!({ "valid": true, "purple": { "payload": n["payload"], "signature": n["signature"] } }).to_string();
    let (base, _) = serve(move |_| (200, old.clone()));
    assert!(!mk(&base).check_feature(n["feature"].as_str().unwrap()), "a reply with another nonce never counts");
    let (base, _) = serve(|_| (404, r#"{"valid":false,"error":"Key not found.","error_code":"not_found"}"#.to_string()));
    assert!(!mk(&base).check_feature(n["feature"].as_str().unwrap()));
    let offline = mk("http://127.0.0.1:9");
    assert!(offline.check_feature(n["feature"].as_str().unwrap()), "offline, the saved reply decides");
    assert!(!offline.check_feature(n["missing_feature"].as_str().unwrap()));
}

#[test]
fn verify_rechecks_and_refreshes_quietly() {
    let v = vectors();
    let f = v["features"].clone();
    let store = Arc::new(MemoryStore::new());
    store.write(&serde_json::json!({ "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": null, "beta": false, "beta_allowed": null }).to_string());
    let (base, seen) = serve(|_| (503, "{}".to_string()));
    let now = Arc::new(Mutex::new(at("2026-12-01") + Duration::from_secs(13 * 3600)));
    let clock = now.clone();
    let p = Purple::new(Config::new("prod_test", [f["public_key"].as_str().unwrap().to_string()], "1.0.0").api_base(&base).machine_id("abc-123").store(Shared(store.clone())).integrity_check(false).vm_check(false).clock(move || *clock.lock().unwrap())).unwrap();
    assert!(p.verify(None));
    assert!(p.verify(Some(f["has"][0].as_str().unwrap())));
    assert!(!p.verify(Some(f["has_not"][0].as_str().unwrap())));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(seen.lock().unwrap().len(), 0);
    *now.lock().unwrap() = at("2026-12-05");
    assert!(p.verify(None));
    for _ in 0..100 {
        if !seen.lock().unwrap().is_empty() { break; }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(100));
    p.verify(None);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(seen.lock().unwrap()[0]["count_launch"], "false");
    let mut s: Value = serde_json::from_str(&store.read().unwrap()).unwrap();
    s["payload"] = v["signature"]["tampered_payload"].clone();
    store.write(&s.to_string());
    assert!(!p.verify(None));
}

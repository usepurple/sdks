//! Business deployment: a key set by IT is activated silently, through a proxy. A fake purple and a small proxy run
//! on this computer.
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use usepurple::{managed_license_key, Config, ManagedKeyPlaces, MemoryStore, Proxy, Purple, Reason, Store};

struct Shared(Arc<MemoryStore>);
impl Store for Shared {
    fn read(&self) -> Option<String> { self.0.read() }
    fn write(&self, t: &str) { self.0.write(t) }
    fn remove(&self) { self.0.remove() }
}

fn read_request(s: &mut BufReader<TcpStream>) -> Option<(String, Vec<String>, Vec<u8>)> {
    let mut line = String::new();
    s.read_line(&mut line).ok()?;
    if line.is_empty() { return None; }
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        s.read_line(&mut h).ok()?;
        if h == "\r\n" || h.is_empty() { break; }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") { len = v.trim().parse().unwrap_or(0); }
        headers.push(h.trim_end().to_string());
    }
    let mut body = vec![0; len];
    s.read_exact(&mut body).ok()?;
    Some((line.trim_end().to_string(), headers, body))
}

/// A fake purple: activates keys starting with GOOD-.
fn fake_purple(key: SigningKey) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut r = BufReader::new(c.try_clone().unwrap());
            let Some((_, _, body)) = read_request(&mut r) else { continue };
            let b: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let k = b["license_key"].as_str().unwrap_or_default();
            let good = k.starts_with("GOOD-");
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let iso = |s: u64| { let d = s / 86_400; let (y, m, dd) = civil(d as i64); format!("{y:04}-{m:02}-{dd:02}T{:02}:{:02}:{:02}.000Z", s % 86_400 / 3600, s % 3600 / 60, s % 60) };
            let lic = serde_json::json!({ "product_id": "prod_b", "status": "active", "valid": good, "instance_id": if good { Some("inst_1") } else { None },
                "device": if good { b["fingerprint"].as_str() } else { None }, "checked_at": iso(now), "valid_until": iso(now + 14 * 86_400), "launch_limit": null });
            let payload = URL_SAFE_NO_PAD.encode(lic.to_string());
            let sig = URL_SAFE_NO_PAD.encode(key.sign(payload.as_bytes()).to_bytes());
            let (status, out) = if good {
                (200, serde_json::json!({ "activated": true, "valid": true, "instance": { "id": "inst_1" }, "purple": { "payload": payload, "signature": sig } }))
            } else {
                (404, serde_json::json!({ "activated": false, "error": "license_key not found.", "error_code": "key_not_found" }))
            };
            let text = out.to_string();
            let mut c = c;
            let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        }
    });
    port
}

fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// A proxy that tunnels CONNECT and forwards plain requests, counting both.
fn proxy(count: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            let count = count.clone();
            thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let Some((line, headers, body)) = read_request(&mut r) else { return };
                count.fetch_add(1, Ordering::SeqCst);
                let target = line.split_whitespace().nth(1).unwrap_or_default().to_string();
                let mut c = c;
                if line.starts_with("CONNECT") {
                    let up = TcpStream::connect(&target).unwrap();
                    let _ = c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let (mut a, mut b) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                    let mut up2 = up;
                    let mut c2 = c;
                    thread::spawn(move || { let _ = std::io::copy(&mut a, &mut up2); });
                    let _ = std::io::copy(&mut b, &mut c2);
                } else {
                    let rest = target.trim_start_matches("http://");
                    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
                    let mut up = TcpStream::connect(hostport).unwrap();
                    let method = line.split_whitespace().next().unwrap_or("GET");
                    let mut req = format!("{method} /{path} HTTP/1.1\r\n");
                    for h in headers.iter().filter(|h| !h.to_ascii_lowercase().starts_with("proxy-")) { req += &format!("{h}\r\n"); }
                    req += "\r\n";
                    let _ = up.write_all(req.as_bytes());
                    let _ = up.write_all(&body);
                    let _ = std::io::copy(&mut up, &mut c);
                }
            });
        }
    });
    port
}

#[test]
fn managed_key_places_and_silent_activation_through_a_proxy() {
    // Where IT can put it: the environment, then the file next to the saved state.
    let dir = std::env::temp_dir().join(format!("purple-rs-biz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::remove_var("PURPLE_LICENSE_KEY");
    let places = ManagedKeyPlaces { product_id: "prod_b", state_dir: Some(&dir), ..Default::default() };
    assert_eq!(managed_license_key(&places), None);
    std::fs::write(dir.join("prod_b.license-key"), "  GOOD-FILE-1234\n").unwrap();
    assert_eq!(managed_license_key(&places).as_deref(), Some("GOOD-FILE-1234"));
    std::env::set_var("PURPLE_LICENSE_KEY", "GOOD-AAAA-1111");
    assert_eq!(managed_license_key(&places).as_deref(), Some("GOOD-AAAA-1111"));
    let _ = std::fs::remove_dir_all(&dir);

    let key = SigningKey::from_bytes(&[7u8; 32]);
    let public = STANDARD.encode(key.verifying_key().to_bytes());
    let api = fake_purple(key);
    let count = Arc::new(AtomicUsize::new(0));
    let px = proxy(count.clone());
    let mk = |machine: &str, managed: bool| {
        Purple::new(Config::new("prod_b", [public.clone()], "1.0.0").api_base(format!("http://127.0.0.1:{api}")).machine_id(machine)
            .store(Shared(Arc::new(MemoryStore::new()))).proxy(Proxy::Url(format!("http://127.0.0.1:{px}"))).managed_key(managed)).unwrap()
    };
    let p = mk("pc-1", true);
    assert_eq!(p.status().reason, Some(Reason::NoLicense));
    let s = p.check();
    assert!(s.valid, "{:?} {:?}", s.reason, s.message);
    assert_eq!(s.license_key.as_deref(), Some("GOOD-AAAA-1111"));
    assert!(count.load(Ordering::SeqCst) >= 1, "it went through the proxy");
    std::env::set_var("PURPLE_LICENSE_KEY", "NOPE-BBBB-2222");
    let s = p.check();
    assert!(s.valid && s.license_key.as_deref() == Some("GOOD-AAAA-1111"), "the key the app has carries on");
    assert_eq!(p.status().license_key.as_deref(), Some("GOOD-AAAA-1111"), "a wrong managed key doesn't sign anyone out");
    std::env::set_var("PURPLE_LICENSE_KEY", "GOOD-CCCC-3333");
    assert_eq!(mk("pc-2", false).check().reason, Some(Reason::NoLicense), "managed_key(false) turns it off");
    std::env::remove_var("PURPLE_LICENSE_KEY");
}

#[test]
fn the_installed_version_is_never_offered() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let latest = Arc::new(Mutex::new(String::new()));
    let shared = latest.clone();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut r = BufReader::new(c.try_clone().unwrap());
            if read_request(&mut r).is_none() { continue; }
            let v = shared.lock().unwrap().clone();
            let text = serde_json::json!({ "update_available": true, "channel": "stable", "beta_allowed": false,
                "latest": { "version": v, "channel": "stable", "install": "in_app", "file": null },
                "blocked": { "version": v, "reason": "renew", "message": "Renew to get it." } }).to_string();
            let mut c = c;
            let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        }
    });
    let key = SigningKey::from_bytes(&[7; 32]);
    let public = STANDARD.encode(key.verifying_key().to_bytes());
    let p = Purple::new(Config::new("prod_b", [public], "1.0.0").api_base(format!("http://127.0.0.1:{port}")).machine_id("abc-123").store(MemoryStore::new())).unwrap();
    for (v, offered) in [("1.0.0", false), ("1.0", false), ("v1.0.0", false), ("0.9.9", false), ("1.0.0-beta.1", false), ("1.0.1", true)] {
        *latest.lock().unwrap() = v.to_string();
        let u = p.check_for_updates(None, Some("linux"), Some("x64"));
        assert_eq!((u.available, u.update.is_some(), u.blocked.is_some()), (offered, offered, offered), "{v}");
    }
}

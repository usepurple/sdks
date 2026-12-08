//! Against a purple test workspace, when PURPLE_FIXTURE names a fixture file describing it (see testdata/README.md).
use serde_json::Value;
use std::sync::Arc;
use usepurple::{Config, MemoryStore, Purple, Reason, Store};

struct Shared(Arc<MemoryStore>);
impl Store for Shared {
    fn read(&self) -> Option<String> { self.0.read() }
    fn write(&self, t: &str) { self.0.write(t) }
    fn remove(&self) { self.0.remove() }
}

fn fixture() -> Option<Value> {
    let path = std::env::var("PURPLE_FIXTURE").ok()?;
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}
fn mk(f: &Value, machine: &str, store: Arc<MemoryStore>) -> Purple {
    Purple::new(Config::new(f["productId"].as_str().unwrap(), [f["publicKey"].as_str().unwrap()], "1.0.0")
        .api_base(f["api"].as_str().unwrap()).machine_id(machine).device_name("Test Mac").store(Shared(store))).unwrap()
}

#[test]
fn live() {
    let Some(f) = fixture() else { eprintln!("live: set PURPLE_FIXTURE to run"); return };
    let key = |i: usize| f["keys"][i].as_str().unwrap().to_string();
    let store = Arc::new(MemoryStore::new());
    let p = mk(&f, "rs-a", store.clone());
    assert_eq!(p.status().reason, Some(Reason::NoLicense));
    let r = p.activate("PRPL-NOPE-NOPE-NOPE");
    assert_eq!((r.valid, r.reason, r.error_code.as_deref()), (false, Some(Reason::NoLicense), Some("key_not_found")));
    assert_eq!(p.activate(f["otherKey"].as_str().unwrap()).reason, Some(Reason::NoLicense), "another product's key");
    let r = p.activate(&key(0));
    assert!(r.valid && !r.offline, "{:?} {:?}", r.reason, r.message);
    let lic = r.license.clone().unwrap();
    assert_eq!(lic.device.as_deref(), Some(p.device_id().as_str()));
    assert!(p.status().valid && p.status().offline);
    assert!(p.check().valid && !p.check().offline);
    // A reinstall on the same computer takes the same seat; a second takes the second; a third is refused.
    let again = mk(&f, "rs-a", Arc::new(MemoryStore::new())).activate(&key(0));
    assert_eq!(again.license.unwrap().instance_id, lic.instance_id);
    assert!(mk(&f, "rs-b", Arc::new(MemoryStore::new())).activate(&key(0)).valid);
    let c = mk(&f, "rs-c", Arc::new(MemoryStore::new())).activate(&key(0));
    assert_eq!((c.valid, c.reason, c.error_code.as_deref()), (false, Some(Reason::ActivationLimit), Some("activation_limit")));
    // A wrong key typed later doesn't sign the person out.
    p.activate("PRPL-NOPE-NOPE-NOPE");
    assert!(p.status().valid);

    // No network: the saved reply.
    let down = Purple::new(Config::new(f["productId"].as_str().unwrap(), [f["publicKey"].as_str().unwrap()], "1.0.0")
        .api_base("http://127.0.0.1:9").machine_id("rs-a").store(Shared(store.clone()))).unwrap();
    let r = down.check();
    assert!(r.valid && r.offline);

    // This computer's activation disappears: instance_not_found, and nothing to fall back on.
    let s2 = Arc::new(MemoryStore::new());
    let q = mk(&f, "rs-d", s2.clone());
    assert!(q.activate(&key(1)).valid);
    let mut saved: Value = serde_json::from_str(&s2.read().unwrap()).unwrap();
    saved["instance_id"] = "gone".into();
    s2.write(&saved.to_string());
    let r = q.check();
    assert_eq!((r.valid, r.reason, r.error_code.as_deref()), (false, Some(Reason::NotActivated), Some("instance_not_found")));
    assert!(!q.status().valid);

    // Deactivate frees the seat and forgets the key.
    let s3 = Arc::new(MemoryStore::new());
    let d = mk(&f, "rs-e", s3);
    assert!(d.activate(&key(2)).valid);
    assert!(d.deactivate().ok);
    assert_eq!(d.status().reason, Some(Reason::NoLicense));

    // Updates.
    let u = p.check_for_updates(Some(false), Some("linux"), Some("x64"));
    assert!(u.error.is_none(), "{:?}", u.error);
    assert_eq!(u.update.as_ref().map(|x| x.version.as_str()), Some("2.0.0"));
    assert_eq!(p.beta_allowed(), Some(u.beta_allowed));

    // Trials: the same trial again on the same computer.
    let t1 = mk(&f, "rs-trial", Arc::new(MemoryStore::new())).start_trial();
    assert!(t1.valid && t1.license.as_ref().unwrap().trial, "{:?} {:?}", t1.reason, t1.message);
    let t2 = mk(&f, "rs-trial", Arc::new(MemoryStore::new())).start_trial();
    assert_eq!(t1.license.unwrap().expires_at, t2.license.unwrap().expires_at);
}

#[tokio::test(flavor = "current_thread")]
async fn live_async() {
    let Some(f) = fixture() else { return };
    let p = mk(&f, "rs-async", Arc::new(MemoryStore::new()));
    let _ = &p;
    #[cfg(feature = "tokio")]
    {
        let r = p.activate_async("PRPL-NOPE-NOPE-NOPE".to_string()).await;
        assert_eq!(r.reason, Some(Reason::NoLicense));
        let r = p.check_async().await;
        assert_eq!(r.reason, Some(Reason::NoLicense));
    }
}

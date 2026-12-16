import XCTest
import CryptoKit
@testable import Purple

/// Run with `swift test`. The shared vectors always run; set PURPLE_FIXTURE to a fixture file (made against a local
/// purple) to run the live tests too.
final class PurpleTests: XCTestCase {
    var v: [String: Any] = [:]
    var sig: [String: String] { v["signature"] as! [String: String] }

    override func setUpWithError() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "vectors", withExtension: "json"))
        v = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    }

    func testProtectedContent() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "protected", withExtension: "json"))
        let p = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let sealed = p["sealed"] as! [String: Any]
        XCTAssertEqual(Purple.openSealed(deviceSecret: p["device_secret"] as! String, instanceId: p["instance_id"] as! String, sealed: sealed), p["plaintext"] as? String)
        XCTAssertNil(Purple.openSealed(deviceSecret: p["device_secret"] as! String, instanceId: "another-instance", sealed: sealed))
    }

    func testIntegrityReport() throws {
        let r = try XCTUnwrap(Purple.integrityReport())
        let o = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(r.utf8)) as? [String: Any])
        XCTAssertEqual(o["os"] as? String, "darwin")
        XCTAssertNotNil(o["signed"])
        XCTAssertEqual((o["sha256"] as? String)?.count, 64)
    }

    func testDeviceId() {
        let d = v["device"] as! [String: String]
        XCTAssertEqual(Purple.deviceId(productId: d["product_id"]!, machineId: d["machine_id"]!), d["expected"])
    }

    func testSignatures() {
        XCTAssertTrue(Purple.verifySignature(payload: sig["payload"]!, signature: sig["signature"]!, publicKeys: [sig["public_key"]!]))
        XCTAssertTrue(Purple.verifySignature(payload: sig["payload"]!, signature: sig["signature"]!, publicKeys: [sig["other_public_key"]!, sig["public_key"]!]))
        XCTAssertFalse(Purple.verifySignature(payload: sig["tampered_payload"]!, signature: sig["signature"]!, publicKeys: [sig["public_key"]!]))
        XCTAssertFalse(Purple.verifySignature(payload: sig["payload"]!, signature: sig["signature"]!, publicKeys: [sig["other_public_key"]!]))
    }

    func testFeatures() throws {
        let f = v["features"] as! [String: Any]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"] as! String, "signature": f["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        func mk(_ product: String) throws -> Purple {
            try Purple(productId: product, publicKeys: [f["public_key"] as! String], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                       store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123")
        }
        let p = try mk("prod_test")
        XCTAssertEqual(p.features(), f["has"] as! [String])
        for c in f["has"] as! [String] { XCTAssertTrue(p.hasFeature(c)) }
        for c in f["has_not"] as! [String] { XCTAssertFalse(p.hasFeature(c)) }
        XCTAssertFalse(try mk("prod_other").hasFeature("export_pdf"))
    }

    func testSelfCheck() async throws {
        XCTAssertEqual(Purple.checkSignature(teamId: "nope").problem, .wrongTeam)
        let mine = Purple.checkSignature(teamId: " abcde12345 ")
        XCTAssertFalse(mine.ok)
        XCTAssertNotNil(mine.problem)
        let f = v["features"] as! [String: Any]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"] as! String, "signature": f["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        func mk(_ check: SelfCheck?) throws -> Purple {
            try Purple(productId: "prod_test", publicKeys: [f["public_key"] as! String], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                       store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123", selfCheck: check)
        }
        XCTAssertThrowsError(try mk(SelfCheck(teamId: "TEAM")))
        XCTAssertTrue(try mk(nil).status().valid)
        XCTAssertNil(try mk(nil).signatureCheck())
        let p = try mk(SelfCheck(teamId: "ABCDE12345"))
        XCTAssertEqual(p.signatureCheck()?.ok, false)
        let st = p.status()
        XCTAssertFalse(st.valid)
        XCTAssertEqual(st.reason, .tampered)
        XCTAssertTrue(st.offline)
        XCTAssertEqual(st.licenseKey, "K")
        XCTAssertTrue(p.features().isEmpty)
        XCTAssertTrue(p.protectedValues().isEmpty)
        let checked = await p.check()
        XCTAssertEqual(checked.reason, .tampered)
        let activated = await p.activate("OTHER")
        XCTAssertEqual(activated.reason, .tampered)
        let used = await p.recordUsage()
        XCTAssertEqual(used.errorCode, "tampered")
        XCTAssertTrue(try mk(nil).status().valid)
    }

    func testVmClassify() throws {
        let cases = (v["vm"] as! [String: Any])["cases"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            XCTAssertEqual(Purple.vmClassify(vendor: c["vendor"] as! String, product: c["product"] as! String, hypervisor: c["hypervisor"] as! Bool), c["vm"] as! String, "\(c)")
        }
        XCTAssertEqual(LicenseReason(rawValue: "vm_limit"), .vmLimit)
    }

    func testVersions() throws {
        let cases = (v["versions"] as! [String: Any])["cases"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            XCTAssertEqual(Purple.compareVersions(c["a"] as! String, c["b"] as! String), c["result"] as! Int, "\(c)")
        }
    }

    func testCheckFeatureNeedsItsNonce() async throws {
        let n = v["nonce"] as! [String: Any]
        let key = Curve25519.Signing.PrivateKey()
        FakeLicense.key = key
        FakeLicense.license = n["license"] as! [String: Any]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": n["payload"] as! String, "signature": n["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [FakeLicense.self]
        let keys = [key.publicKey.rawRepresentation.base64EncodedString(), n["public_key"] as! String]
        let p = try Purple(productId: "prod_test", publicKeys: keys, appVersion: "1.0.0", apiBase: URL(string: "https://api.example.test")!,
                           store: store, session: URLSession(configuration: config), now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123",
                           integrityCheck: false, vmCheck: false)
        FakeLicense.mode = "echo"
        let ok = await p.checkFeature(n["feature"] as! String)
        XCTAssertTrue(ok)
        let body = FakeLicense.lastBody
        XCTAssertEqual(body["feature"] as? String, n["feature"] as? String)
        XCTAssertEqual(body["count_launch"] as? String, "false")
        XCTAssertEqual((body["nonce"] as? String)?.count, 24)
        let missing = await p.checkFeature(n["missing_feature"] as! String)
        XCTAssertFalse(missing)
        FakeLicense.mode = "replay"
        let replayed = await p.checkFeature(n["feature"] as! String)
        XCTAssertFalse(replayed)
        FakeLicense.mode = "gone"
        let gone = await p.checkFeature(n["feature"] as! String)
        XCTAssertFalse(gone)
    }

    func testCheckFeatureOfflineAndVerify() async throws {
        let n = v["nonce"] as! [String: Any]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": n["payload"] as! String, "signature": n["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        let p = try Purple(productId: "prod_test", publicKeys: [n["public_key"] as! String], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                           store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123")
        let offline = await p.checkFeature(n["feature"] as! String)
        XCTAssertTrue(offline)
        XCTAssertTrue(p.verify())
        XCTAssertTrue(p.verify(n["feature"] as? String))
        XCTAssertFalse(p.verify(n["missing_feature"] as? String))
    }

    func testHiddenText() {
        XCTAssertEqual(Table.api, "https://api.usepurple.dev")
        XCTAssertEqual(Table.licenses, "/v1/licenses/")
        XCTAssertEqual(Table.trials, "/v1/trials/start")
        XCTAssertEqual(Table.updates, "/v1/updates")
    }

    func testCheckpoints() throws {
        let c = v["checkpoints"] as! [String: Any]
        let product = c["productId"] as! String
        for k in c["cases"] as! [[String: Any]] {
            XCTAssertEqual(Purple.isStrictCheckpoint(productId: product, appVersion: k["version"] as! String, seed: k["seed"] as! String, name: k["name"] as! String), k["strict"] as? Bool)
        }
        let n = v["nonce"] as! [String: Any]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": n["payload"] as! String, "signature": n["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        let p = try Purple(productId: "prod_test", publicKeys: [n["public_key"] as! String], appVersion: "2.4.1", apiBase: URL(string: "http://127.0.0.1:9")!,
                           store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123", integrityCheck: false, vmCheck: false)
        for k in (c["cases"] as! [[String: Any]]) where k["version"] as? String == "2.4.1" && (k["seed"] as? String ?? "").isEmpty {
            let name = k["name"] as! String
            XCTAssertTrue(p.checkpoint(name))
        }
        XCTAssertFalse(p.checkpoint(""))
        XCTAssertFalse(p.checkpoint("export", feature: n["missing_feature"] as? String))
        let empty = try Purple(productId: "prod_test", publicKeys: [n["public_key"] as! String], appVersion: "2.4.1", apiBase: URL(string: "http://127.0.0.1:9")!,
                               store: MemoryStore(), machineId: "abc-123", integrityCheck: false, vmCheck: false)
        XCTAssertFalse(empty.checkpoint("export"))
        _ = Purple.debuggerAttached()
    }

    func testVerifyRefreshesQuietlyWhenStale() async throws {
        let n = v["nonce"] as! [String: Any]
        let key = Curve25519.Signing.PrivateKey()
        FakeLicense.key = key
        FakeLicense.license = n["license"] as! [String: Any]
        FakeLicense.mode = "echo"
        FakeLicense.lastBody = [:]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": n["payload"] as! String, "signature": n["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [FakeLicense.self]
        let keys = [key.publicKey.rawRepresentation.base64EncodedString(), n["public_key"] as! String]
        let p = try Purple(productId: "prod_test", publicKeys: keys, appVersion: "1.0.0", apiBase: URL(string: "https://api.example.test")!,
                           store: store, session: URLSession(configuration: config), now: { Purple.date("2026-12-06T00:00:00Z")! }, machineId: "abc-123",
                           integrityCheck: false, vmCheck: false)
        XCTAssertTrue(p.verify(n["feature"] as? String))
        for _ in 0..<50 where FakeLicense.lastBody.isEmpty { try await Task.sleep(nanoseconds: 100_000_000) }
        XCTAssertEqual(FakeLicense.lastBody["count_launch"] as? String, "false")
        XCTAssertNil(FakeLicense.lastBody["nonce"])
    }

    func testInstalledVersionIsNeverOffered() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [FakeUpdates.self]
        let p = try Purple(productId: "prod_test", publicKeys: [sig["public_key"]!], appVersion: "1.0.0", apiBase: URL(string: "https://api.example.test")!,
                           store: MemoryStore(), session: URLSession(configuration: config), machineId: "abc-123")
        for (version, offered) in [("1.0.0", false), ("1.0", false), ("v1.0.0", false), ("0.9.9", false), ("1.0.0-beta.1", false), ("1.0.1", true)] {
            FakeUpdates.latest = version
            let u = await p.checkForUpdates(platform: "mac", arch: "arm64")
            XCTAssertEqual(u.available, offered, version)
            XCTAssertEqual(u.update != nil, offered, version)
            XCTAssertEqual(u.blockedVersion != nil, offered, version)
        }
    }

    func testBundle() throws {
        func make(_ x: [String: Any]) throws -> Purple {
            let store = MemoryStore()
            let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": x["payload"] as! String, "signature": x["signature"] as! String,
                                        "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
            store.write(try JSONSerialization.data(withJSONObject: saved))
            return try Purple(productId: "prod_test", publicKeys: [x["public_key"] as! String], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                              store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123")
        }
        let b = v["bundle"] as! [String: Any]
        let p = try make(b)
        XCTAssertTrue(p.status().valid)
        XCTAssertEqual(p.bundle(), LicenseBundle(id: b["id"] as! String, name: b["name"] as! String, tierId: b["tier_id"] as! String, tier: b["tier"] as! String))
        XCTAssertNil(try make(v["usage"] as! [String: Any]).bundle())
    }

    func testUsage() async throws {
        let u = v["usage"] as! [String: Any]
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": u["payload"] as! String, "signature": u["signature"] as! String,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        let p = try Purple(productId: "prod_test", publicKeys: [u["public_key"] as! String], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                           store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123")
        let got = p.usage()
        XCTAssertEqual(got.limit, u["limit"] as? Int)
        XCTAssertEqual(got.used, u["used"] as? Int)
        XCTAssertEqual(got.left, u["left"] as? Int)
        XCTAssertEqual(got.resetsAt, Purple.date(u["resets_at"] as? String))
        let r = await p.recordUsage(2)
        XCTAssertFalse(r.ok)
        XCTAssertEqual(r.errorCode, "unreachable")
    }

    func testOfflineDecisions() throws {
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": sig["payload"]!, "signature": sig["signature"]!,
                                    "latest_seen": NSNull(), "beta": false, "beta_allowed": NSNull()]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        func mk(_ when: String, machine: String = "abc-123", product: String = "prod_test", key: String? = nil) throws -> Purple {
            try Purple(productId: product, publicKeys: [key ?? sig["public_key"]!], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                       store: store, now: { Purple.date(when)! }, machineId: machine)
        }
        let ok = try mk("2026-12-05T00:00:00Z").status()
        XCTAssertTrue(ok.valid); XCTAssertTrue(ok.offline); XCTAssertEqual(ok.license?.tier, "Standard"); XCTAssertEqual(ok.license?.activationLimit, 2)
        XCTAssertEqual(try mk("2026-12-16T00:00:00Z").status().reason, .offlineTooLong)
        XCTAssertEqual(try mk("2026-12-05T00:00:00Z").status().reason, .clockChanged)
        XCTAssertEqual(try mk("2026-12-20T00:00:00Z", machine: "other").status().reason, .wrongDevice)
        XCTAssertEqual(try mk("2026-12-20T00:00:00Z", product: "prod_x").status().reason, .wrongProduct)
        XCTAssertEqual(try mk("2026-12-20T00:00:00Z", key: sig["other_public_key"]!).status().reason, .badSignature)
        XCTAssertThrowsError(try Purple(productId: "p", publicKeys: [], appVersion: "1"))
        let key = sig["public_key"]!
        for bad in [["not-a-key"], [key + "AAAA"], [key, "not-a-key"]] {
            XCTAssertThrowsError(try Purple(productId: "p", publicKeys: bad, appVersion: "1", store: MemoryStore()))
        }
        for base in ["https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com"] {
            let p = try Purple(productId: "p", publicKeys: [key], appVersion: "1", apiBase: URL(string: base)!, store: MemoryStore())
            XCTAssertEqual(p.apiBase.absoluteString, "https://example.com")
        }
    }

    func testOfflineActivation() throws {
        let store = MemoryStore()
        func mk(_ machine: String = "abc-123") throws -> Purple {
            try Purple(productId: "prod_test", publicKeys: [sig["public_key"]!], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                       deviceName: "Lab PC", store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: machine)
        }
        let req = try JSONSerialization.jsonObject(with: try mk().offlineRequest()) as! [String: Any]
        XCTAssertEqual(req["format"] as? String, "purple-activation-request")
        XCTAssertEqual(req["fingerprint"] as? String, try mk().deviceId)
        XCTAssertEqual(req["instance_name"] as? String, "Lab PC")
        XCTAssertEqual(req["created_at"] as? String, "2026-12-05T00:00:00Z")
        XCTAssertEqual(try mk().importLicenseFile(Data("hello".utf8)).reason, .badSignature)
        func file(_ payload: String) throws -> Data {
            let o: [String: Any] = ["format": "purple-license", "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": payload, "signature": sig["signature"]!]
            return try JSONSerialization.data(withJSONObject: o)
        }
        XCTAssertEqual(try mk().importLicenseFile(try file(sig["tampered_payload"]!)).reason, .badSignature)
        XCTAssertEqual(try mk().status().reason, .noLicense)
        XCTAssertEqual(try mk("other-mac").importLicenseFile(try file(sig["payload"]!)).reason, .wrongDevice)
        XCTAssertTrue(try mk().importLicenseFile(try file(sig["payload"]!)).valid)
        XCTAssertTrue(try mk().status().valid)
    }

    func testNoNetworkUsesSavedReply() async throws {
        let store = MemoryStore()
        let saved: [String: Any] = ["v": 1, "license_key": "K", "instance_id": "inst-1", "payload": sig["payload"]!, "signature": sig["signature"]!, "beta": true]
        store.write(try JSONSerialization.data(withJSONObject: saved))
        let p = try Purple(productId: "prod_test", publicKeys: [sig["public_key"]!], appVersion: "1.0.0", apiBase: URL(string: "http://127.0.0.1:9")!,
                           store: store, now: { Purple.date("2026-12-05T00:00:00Z")! }, machineId: "abc-123")
        let r = await p.check()
        XCTAssertTrue(r.valid); XCTAssertTrue(r.offline)
        XCTAssertEqual(p.sparkleAllowedChannels, ["beta"])
        XCTAssertTrue(p.sparkleFeedURL.absoluteString.hasSuffix("/v1/updates/prod_test/appcast.xml?license_key=K"))
    }

    func testManagedKeyAndProxy() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("purple-sw-biz-\(getpid())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir); unsetenv("PURPLE_LICENSE_KEY") }
        unsetenv("PURPLE_LICENSE_KEY")
        XCTAssertNil(Purple.managedLicenseKey(productId: "prod_b", bundleId: nil, stateFolder: dir))
        try "  GOOD-FILE-1234\n".write(to: dir.appendingPathComponent("prod_b.license-key"), atomically: true, encoding: .utf8)
        XCTAssertEqual(Purple.managedLicenseKey(productId: "prod_b", bundleId: nil, stateFolder: dir), "GOOD-FILE-1234")
        setenv("PURPLE_LICENSE_KEY", "GOOD-ENVV-5678", 1)
        XCTAssertEqual(Purple.managedLicenseKey(productId: "prod_b", bundleId: nil, stateFolder: dir), "GOOD-ENVV-5678")
        setenv("PURPLE_LICENSE_KEY", "has a space", 1)
        XCTAssertEqual(Purple.managedLicenseKey(productId: "prod_b", bundleId: nil, stateFolder: dir), "GOOD-FILE-1234")

        XCTAssertNil(Purple.proxyDictionary(.system, environment: [:]), "the Mac's own setting")
        XCTAssertEqual(Purple.proxyDictionary(.none, environment: ["HTTPS_PROXY": "http://p:1"])?.count, 0)
        let d = Purple.proxyDictionary(.system, environment: ["HTTPS_PROXY": "proxy.corp:3128", "NO_PROXY": ".internal.corp, *"])
        XCTAssertEqual(d?.count, 0, "NO_PROXY=* goes direct")
        let e = Purple.proxyDictionary(.system, environment: ["https_proxy": "http://proxy.corp:3128", "no_proxy": "internal.corp:443"])
        XCTAssertEqual(e?["HTTPSProxy"] as? String, "proxy.corp")
        XCTAssertEqual(e?["HTTPSPort"] as? Int, 3128)
        XCTAssertEqual(e?["ExceptionsList"] as? [String], ["localhost", "127.0.0.1", "::1", "internal.corp", "*.internal.corp"])
        let x = Purple.proxyDictionary(.url(URL(string: "http://10.0.0.1:8080")!))
        XCTAssertEqual(x?["HTTPProxy"] as? String, "10.0.0.1")
        XCTAssertEqual(x?["HTTPPort"] as? Int, 8080)
    }

    func testLive() async throws {
        guard let path = ProcessInfo.processInfo.environment["PURPLE_FIXTURE"] else { throw XCTSkip("Set PURPLE_FIXTURE to run against a local purple.") }
        let f = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
        let keys = f["keys"] as! [String]
        func mk(_ machine: String, store: PurpleStore = MemoryStore(), api: String? = nil) throws -> Purple {
            try Purple(productId: f["productId"] as! String, publicKeys: [f["publicKey"] as! String], appVersion: "1.0.0",
                       apiBase: URL(string: api ?? f["api"] as! String)!, deviceName: "Swift Test Mac", store: store, machineId: machine)
        }
        let store = MemoryStore()
        let p = try mk("sw-a", store: store)
        XCTAssertEqual(p.status().reason, .noLicense)
        var r = await p.activate("PRPL-NOPE-NOPE-NOPE"); XCTAssertEqual(r.reason, .noLicense)
        r = await p.activate(keys[0]); XCTAssertTrue(r.valid, "\(String(describing: r.reason)) \(r.message ?? "")")
        XCTAssertEqual(r.license?.device, p.deviceId)
        let inst = r.license?.instanceId
        XCTAssertTrue(p.status().valid)
        r = await p.check(); XCTAssertTrue(r.valid); XCTAssertFalse(r.offline)
        r = try await mk("sw-a").activate(keys[0]); XCTAssertEqual(r.license?.instanceId, inst)
        r = try await mk("sw-b").activate(keys[0]); XCTAssertEqual(r.license?.activationUsage, 2)
        r = try await mk("sw-c").activate(keys[0]); XCTAssertFalse(r.valid); XCTAssertTrue(r.message?.contains("activation limit") ?? false)
        var u = await p.checkForUpdates(platform: "linux", arch: "x64")
        XCTAssertNil(u.error); XCTAssertTrue(u.available); XCTAssertEqual(u.update?.version, "2.0.0"); XCTAssertTrue(u.betaAllowed)
        p.beta = true
        u = await p.checkForUpdates(platform: "linux", arch: "x64"); XCTAssertEqual(u.update?.version, "2.1.0-beta.1")
        let d = await p.deactivate(); XCTAssertTrue(d.ok); XCTAssertEqual(p.status().reason, .noLicense); XCTAssertTrue(p.beta)
        // Free trial
        let ts = MemoryStore()
        let t1 = try await mk("sw-trial", store: ts).startTrial(); XCTAssertTrue(t1.valid); XCTAssertEqual(t1.license?.isTrial, true)
        XCTAssertTrue(try mk("sw-trial", store: ts).status().valid)
        let t2 = try await mk("sw-trial").startTrial(); XCTAssertEqual(t2.license?.instanceId, t1.license?.instanceId)
        let t3 = try await mk("sw-trial", store: ts).activate(keys[2]); XCTAssertTrue(t3.valid); XCTAssertEqual(t3.license?.isTrial, false)
        // A key set by IT is activated silently; a wrong one signs no one out.
        setenv("PURPLE_LICENSE_KEY", keys[1], 1)
        defer { unsetenv("PURPLE_LICENSE_KEY") }
        let biz = try mk("sw-biz")
        let b1 = await biz.check(); XCTAssertTrue(b1.valid); XCTAssertEqual(b1.licenseKey, keys[1])
        setenv("PURPLE_LICENSE_KEY", "PRPL-NOPE-NOPE-NOPE", 1)
        let b2 = await biz.check(); XCTAssertTrue(b2.valid); XCTAssertEqual(b2.licenseKey, keys[1])
    }
}

final class FakeUpdates: URLProtocol {
    static var latest = ""
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let body: [String: Any] = ["update_available": true, "channel": "stable", "beta_allowed": false,
                                   "latest": ["version": FakeUpdates.latest, "channel": "stable", "install": "in_app"],
                                   "blocked": ["version": FakeUpdates.latest, "reason": "renew", "message": "Renew to get it."]]
        let data = try! JSONSerialization.data(withJSONObject: body)
        let res = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class FakeLicense: URLProtocol {
    static var key = Curve25519.Signing.PrivateKey()
    static var license: [String: Any] = [:]
    static var mode = "echo"
    static var lastBody: [String: Any] = [:]
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    static func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    override func startLoading() {
        var data = request.httpBody ?? Data()
        if data.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable { let k = stream.read(&buf, maxLength: buf.count); if k <= 0 { break }; data.append(buf, count: k) }
            stream.close()
        }
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        FakeLicense.lastBody = body
        var status = 200
        var reply: [String: Any]
        if FakeLicense.mode == "gone" {
            status = 404
            reply = ["valid": false, "error": "License not found.", "error_code": "license_not_found"]
        } else {
            var lic = FakeLicense.license
            if FakeLicense.mode == "echo" { lic["nonce"] = body["nonce"] ?? NSNull() }
            let payload = FakeLicense.b64url(try! JSONSerialization.data(withJSONObject: lic))
            let signature = FakeLicense.b64url(try! FakeLicense.key.signature(for: Data(payload.utf8)))
            reply = ["valid": true, "purple": ["payload": payload, "signature": signature]]
        }
        let out = try! JSONSerialization.data(withJSONObject: reply)
        let res = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: out)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

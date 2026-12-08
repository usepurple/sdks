import XCTest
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
    }
}

// purple for Mac apps. See ../../README.md for how every purple SDK behaves.
//
//     let purple = try Purple(productId: "prod_...", publicKeys: ["YOUR_PUBLIC_KEY"], appVersion: "2.4.1")
//     let state = await purple.check()            // at launch
//     if !state.valid { showLicenseWindow(state.message) }
//
// Sparkle: in your SPUUpdaterDelegate,
//     func feedURLString(for updater: SPUUpdater) -> String? { purple.sparkleFeedURL.absoluteString }
//     func allowedChannels(for updater: SPUUpdater) -> Set<String> { purple.sparkleAllowedChannels }
// and bind your Beta checkbox to `purple.beta` (call updater.checkForUpdates() after changing it).

import CryptoKit
import Foundation
import IOKit
import Security

public enum LicenseReason: String, Sendable {
    case noLicense = "no_license", notActivated = "not_activated", expired, disabled, wrongProduct = "wrong_product",
         wrongDevice = "wrong_device", offlineTooLong = "offline_too_long", clockChanged = "clock_changed",
         badSignature = "bad_signature", server, noSeats = "no_seats", wrongVersion = "wrong_version",
         noLaunches = "no_launches", activationLimit = "activation_limit", tampered, vmLimit = "vm_limit"

    /// The reason for a refusal purple explained with a stable error code.
    static func from(code: String?, fallback: LicenseReason) -> LicenseReason {
        guard let code = code else { return fallback }
        switch code {
        case "key_not_found": return .noLicense
        case "instance_not_found": return .notActivated
        case "disabled", "expired", "wrong_version", "no_launches", "activation_limit", "no_seats", "tampered", "vm_limit": return LicenseReason(rawValue: code) ?? fallback
        default: return fallback
        }
    }
}

/// What purple signed about the license.
public struct SignedLicense: @unchecked Sendable {
    /// Every field, including ones this version of the SDK doesn't know yet (JSON values).
    public let raw: [String: Any]
    public var licenseId: String? { raw["license_id"] as? String }
    public var productId: String? { raw["product_id"] as? String }
    public var tierId: String? { raw["tier_id"] as? String }
    public var tier: String? { raw["tier"] as? String }
    public var features: [String] { (raw["features"] as? [Any])?.compactMap { $0 as? String } ?? [] }
    /// active, inactive, expired or disabled.
    public var status: String? { raw["status"] as? String }
    public var isValid: Bool { raw["valid"] as? Bool ?? false }
    public var instanceId: String? { raw["instance_id"] as? String }
    public var device: String? { raw["device"] as? String }
    public var activationLimit: Int? { (raw["activation_limit"] as? NSNumber)?.intValue }
    public var activationUsage: Int { (raw["activation_usage"] as? NSNumber)?.intValue ?? 0 }
    public var expiresAt: Date? { Purple.date(raw["expires_at"] as? String) }
    public var launchLimit: Int? { (raw["launch_limit"] as? NSNumber)?.intValue }
    public var launchesLeft: Int? { (raw["launches_left"] as? NSNumber)?.intValue }
    public var usageLimit: Int? { (raw["usage_limit"] as? NSNumber)?.intValue }
    public var usageUsed: Int { (raw["usage_used"] as? NSNumber)?.intValue ?? 0 }
    public var usageLeft: Int? { (raw["usage_left"] as? NSNumber)?.intValue }
    public var usagePeriod: String? { raw["usage_period"] as? String }
    public var usageResetsAt: Date? { Purple.date(raw["usage_resets_at"] as? String) }
    public var checkedAt: Date? { Purple.date(raw["checked_at"] as? String) }
    public var validUntil: Date? { Purple.date(raw["valid_until"] as? String) }
    public var testMode: Bool { raw["test_mode"] as? Bool ?? false }
    /// A floating key: this reply holds a seat until `leaseExpiresAt`. Purple checks in every `heartbeatSeconds` while the app runs.
    public var isFloating: Bool { raw["floating"] as? Bool ?? false }
    /// Set when purple refused the request this reply answers. Such a reply never grants anything: `isValid` is false.
    public var errorCode: String? { raw["error_code"] as? String }
    public var leaseExpiresAt: Date? { Purple.date(raw["lease_expires_at"] as? String) }
    public var heartbeatSeconds: Int? { (raw["heartbeat_seconds"] as? NSNumber)?.intValue }
    /// A free trial (startTrial), not a bought key. It ends at expiresAt.
    public var isTrial: Bool { raw["trial"] as? Bool ?? false }
}

public struct LicenseState: Sendable {
    /// Use the paid features.
    public let valid: Bool
    /// Why not, when `valid` is false.
    public let reason: LicenseReason?
    /// purple's own words, to show the person.
    public let message: String?
    /// Decided from the saved reply, not from purple just now.
    public let offline: Bool
    public let license: SignedLicense?
    public let licenseKey: String?
    /// Where to send the person if their key must be registered first.
    public let registrationURL: URL?
    /// When the saved reply stops working without going online.
    public var validUntil: Date? { license?.validUntil }
    /// purple's stable code when it refused this request just now (key_not_found, instance_not_found, expired, wrong_version, no_seats, ...).
    /// The `message` text may change; these don't.
    public internal(set) var errorCode: String? = nil
}

public struct Usage: Sendable, Equatable {
    public let limit: Int?
    public let used: Int
    public let left: Int?
    public let resetsAt: Date?
}

public struct LicenseBundle: Sendable, Equatable {
    public let id: String
    public let name: String
    public let tierId: String
    public let tier: String
}

public struct UsageResult: Sendable {
    public let ok: Bool
    public let errorCode: String?
    public let message: String?
    public let usage: Usage
}

public struct UpdateFile: Sendable {
    public let url: URL
    public let filename: String
    public let size: Int64
    public let sha256: String
    /// Sparkle's EdDSA signature, if the release has one.
    public let edSignature: String?
}

public struct Update: Sendable {
    public let version: String
    public let build: String?
    public let channel: String
    public let notes: String
    public let notesHTML: String
    /// "in_app": download and install it. "manual": open `pageURL` (or the file) for the person.
    public let install: String
    public let pageURL: URL?
    /// The person must update before using the app again.
    public let critical: Bool
    public let file: UpdateFile?
}

public struct UpdateCheck: Sendable {
    public let available: Bool
    public let update: Update?
    public let channel: String
    /// Show the Beta toggle only when this is true.
    public let betaAllowed: Bool
    public let blockedVersion: String?
    public let blockedMessage: String?
    public let error: String?
}

/// Where the SDK keeps its state. The default keeps the key in the Keychain and the rest in Application Support.
public protocol PurpleStore: AnyObject {
    func read() -> Data?
    func write(_ data: Data)
    func remove()
}

public final class MemoryStore: PurpleStore {
    private var data: Data?
    public init() {}
    public func read() -> Data? { data }
    public func write(_ d: Data) { data = d }
    public func remove() { data = nil }
}

/// The license key in the Keychain; everything else (signed reply, beta choice) in a file only this user can read.
public final class DefaultStore: PurpleStore {
    let file: URL
    let service: String
    public init(productId: String, folder: URL? = nil) {
        let base = folder ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("purple", isDirectory: true)
        let safe = productId.unicodeScalars.map { CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0) ? String($0) : "_" }.joined()
        file = base.appendingPathComponent("\(safe).json")
        service = "dev.usepurple.\(productId)"
    }
    private var keyQuery: [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: "license_key"] }
    private func readKey() -> String? {
        var q = keyQuery
        q[kSecReturnData as String] = true
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
    private func writeKey(_ key: String?) {
        SecItemDelete(keyQuery as CFDictionary)
        guard let key, !key.isEmpty else { return }
        var q = keyQuery
        q[kSecValueData as String] = Data(key.utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }
    public func read() -> Data? {
        guard let d = try? Data(contentsOf: file), var obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] else { return nil }
        obj["license_key"] = readKey() ?? NSNull()
        return try? JSONSerialization.data(withJSONObject: obj)
    }
    public func write(_ data: Data) {
        guard var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        writeKey(obj["license_key"] as? String)
        obj["license_key"] = NSNull()
        guard let out = try? JSONSerialization.data(withJSONObject: obj) else { return }
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? out.write(to: file, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
    public func remove() { writeKey(nil); try? FileManager.default.removeItem(at: file) }
}

enum Table {
    static let api = reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f")
    static let licenses = reveal("74b8c8abec5036a287bf9e06df")
    static let trials = reveal("74b8c8abf44b3ca685bfd40684387ea0")
    static let updates = reveal("74b8c8abf54931a69da988")
    static let device = reveal("2bbb8bf4ec5c78a38cba921695747ae591")
    static let checkpoint = reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa")

    static func reveal(_ hex: String) -> String {
        let k: [UInt8] = [0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15]
        var out: [UInt8] = []
        var i = 0
        var at = hex.startIndex
        while at < hex.endIndex, let next = hex.index(at, offsetBy: 2, limitedBy: hex.endIndex) {
            let b = UInt8(hex[at..<next], radix: 16) ?? 0
            out.append(b ^ k[i % k.count] ^ UInt8((i * 47) & 0xff))
            i += 1
            at = next
        }
        return String(decoding: out, as: UTF8.self)
    }
}

public enum SignatureProblem: String, Sendable {
    case unsigned
    case adHoc = "ad_hoc"
    case wrongTeam = "wrong_team"
    case invalid
    case unreadable
}

public struct SignatureCheck: Sendable, Equatable {
    public let ok: Bool
    public let problem: SignatureProblem?
    public let teamId: String?
}

public struct SelfCheck: Sendable, Equatable {
    public let teamId: String
    public let thorough: Bool
    public init(teamId: String, thorough: Bool = false) {
        self.teamId = teamId
        self.thorough = thorough
    }
}

/// How purple reaches the internet.
public enum PurpleProxy: Sendable {
    /// HTTPS_PROXY and NO_PROXY when they're set, otherwise the Mac's own setting (System Settings, Network). The default.
    case system
    /// Always direct.
    case none
    /// This proxy, like http://proxy.corp:3128. A proxy that asks for a sign-in uses the Mac's saved one.
    case url(URL)
}

public final class Purple: @unchecked Sendable {
    public static let sdkVersion = "1.3.0"
    public let productId: String
    public let publicKeys: [String]
    public let appVersion: String
    public let appReleasedAt: String?
    public let apiBase: URL
    public let deviceName: String
    private let store: PurpleStore
    private let session: URLSession
    private let now: () -> Date
    private let machineId: String?
    private let readsManagedKey: Bool
    private let integrityCheck: Bool
    private let vmCheck: Bool
    private let antiDebug: Bool
    private let bundleId: String?
    public let selfCheck: SelfCheck?
    private var selfCheckResult: SignatureCheck?
    private let lock = NSRecursiveLock()  // recursive: status() and judge() read deviceId, which locks too
    /// Runs `body` holding the lock. A plain function, so async methods can use it (NSLock can't be taken directly there).
    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock(); defer { lock.unlock() }
        return try body()
    }
    private var cachedDevice: String?
    private var heartbeatTask: Task<Void, Never>?
    private var refreshing = false
    private var lastRefresh: Date?
    private var lastValid: Bool?

    /// Floating keys: check in automatically while the app runs. Default true. Turn it off to call check() yourself.
    public var heartbeat = true
    /// Floating keys: called after an automatic check-in whose answer changed (the seat was lost or taken back), on a
    /// background task. Show the license window when `valid` turns false, for example with reason `.noSeats`.
    public var onStateChange: (@Sendable (LicenseState) -> Void)?

    /// - Parameters:
    ///   - publicKeys: Settings, Developers, Signing keys (base64). More than one while rotating.
    ///   - apiBase: your own domain if you connected one in Settings, Domain.
    public init(productId: String, publicKeys: [String], appVersion: String, appReleasedAt: String? = nil,
                apiBase: URL? = nil, deviceName: String? = nil,
                store: PurpleStore? = nil, timeout: TimeInterval = 10, session: URLSession? = nil,
                now: @escaping () -> Date = Date.init, machineId: String? = nil,
                managedKey: Bool = true, bundleId: String? = nil, proxy: PurpleProxy = .system, integrityCheck: Bool = true, vmCheck: Bool = true,
                selfCheck: SelfCheck? = nil, antiDebug: Bool = false) throws {
        guard !productId.isEmpty else { throw PurpleError.misconfigured("purple: productId is required.") }
        guard !publicKeys.isEmpty else { throw PurpleError.misconfigured("purple: add your public signing key (Settings, Developers) to publicKeys.") }
        guard !appVersion.isEmpty else { throw PurpleError.misconfigured("purple: appVersion is required.") }
        guard publicKeys.allSatisfy({ Purple.b64($0)?.count == 32 }) else {
            throw PurpleError.misconfigured("purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys.")
        }
        if let wanted = selfCheck, Purple.teamId(wanted.teamId) == nil {
            throw PurpleError.misconfigured("purple: selfCheck needs your 10-character Apple Team ID, like A1B2C3D4E5 (Apple Developer, Membership details).")
        }
        self.productId = productId
        self.publicKeys = publicKeys
        self.appVersion = appVersion
        self.appReleasedAt = appReleasedAt
        let given = apiBase ?? URL(string: Table.api)!
        var base = given.absoluteString
        while base.hasSuffix("/") { base.removeLast() }
        if base.hasSuffix("/v1") {
            base.removeLast(3)
            while base.hasSuffix("/") { base.removeLast() }
        }
        self.apiBase = URL(string: base) ?? given
        self.deviceName = deviceName ?? Host.current().localizedName ?? "Mac"
        self.store = store ?? DefaultStore(productId: productId)
        if let session { self.session = session } else {
            let c = URLSessionConfiguration.ephemeral
            c.timeoutIntervalForRequest = timeout
            c.httpAdditionalHeaders = ["User-Agent": "purple-swift/\(Purple.sdkVersion)"]
            if let d = Purple.proxyDictionary(proxy) { c.connectionProxyDictionary = d }
            self.session = URLSession(configuration: c)
        }
        self.now = now
        self.machineId = machineId
        self.readsManagedKey = managedKey
        self.integrityCheck = integrityCheck
        self.vmCheck = vmCheck
        self.antiDebug = antiDebug
        self.bundleId = bundleId
        self.selfCheck = selfCheck
    }

    // MARK: Business deployment

    /// The license key IT set for this app on this Mac, or nil. The first of: a configuration profile (managed
    /// preferences) for `bundleId`, key LicenseKey; the PURPLE_LICENSE_KEY environment variable; a
    /// `<productId>.license-key` file in `stateFolder`, then in /etc/purple.
    public static func managedLicenseKey(productId: String, bundleId: String? = Bundle.main.bundleIdentifier, stateFolder: URL? = nil) -> String? {
        if let bundle = bundleId, CFPreferencesAppValueIsForced("LicenseKey" as CFString, bundle as CFString),
           let k = cleanKey(CFPreferencesCopyAppValue("LicenseKey" as CFString, bundle as CFString) as? String) { return k }
        if let v = getenv("PURPLE_LICENSE_KEY"), let k = cleanKey(String(cString: v)) { return k }
        let safe = productId.unicodeScalars.map { CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0) ? String($0) : "_" }.joined()
        for dir in [stateFolder, URL(fileURLWithPath: "/etc/purple", isDirectory: true)].compactMap({ $0 }) {
            if let s = try? String(contentsOf: dir.appendingPathComponent("\(safe).license-key"), encoding: .utf8), let k = cleanKey(s) { return k }
        }
        return nil
    }

    /// The license key IT set for this app on this Mac, or nil. `check()` activates it silently.
    public func managedKey() -> String? {
        guard readsManagedKey else { return nil }
        let folder = (store as? DefaultStore)?.file.deletingLastPathComponent()
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("purple", isDirectory: true)
        return Purple.managedLicenseKey(productId: productId, bundleId: bundleId ?? Bundle.main.bundleIdentifier, stateFolder: folder)
    }

    /// A key: 4 to 200 characters, no spaces, after trimming.
    static func cleanKey(_ s: String?) -> String? {
        guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), (4...200).contains(t.count), !t.contains(where: { $0.isWhitespace }) else { return nil }
        return t
    }

    /// The session's proxy settings, or nil to leave the Mac's own.
    static func proxyDictionary(_ proxy: PurpleProxy, environment env: [String: String] = ProcessInfo.processInfo.environment) -> [AnyHashable: Any]? {
        let url: URL
        var exceptions: [String] = []
        switch proxy {
        case .none:
            return [:]
        case .url(let u):
            url = u
        case .system:
            guard let raw = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"].compactMap({ env[$0] }).first(where: { !$0.isEmpty }),
                  let u = URL(string: raw.contains("://") ? raw : "http://" + raw) else { return nil }
            url = u
            // This Mac itself is never reached through a proxy; NO_PROXY hosts and their subdomains go direct, like curl.
            exceptions = ["localhost", "127.0.0.1", "::1"]
            for item in (env["NO_PROXY"] ?? env["no_proxy"] ?? "").split(separator: ",") {
                var h = item.trimmingCharacters(in: .whitespaces).lowercased()
                if h == "*" { return [:] }
                if h.hasPrefix(".") { h.removeFirst() }
                if let colon = h.lastIndex(of: ":"), !h.contains("]"), h.filter({ $0 == ":" }).count == 1 { h = String(h[..<colon]) }
                if !h.isEmpty { exceptions += [h, "*." + h] }
            }
        }
        guard let host = url.host, !host.isEmpty else { return nil }
        let port = url.port ?? (url.scheme == "https" ? 443 : 80)
        return ["HTTPEnable": 1, "HTTPProxy": host, "HTTPPort": port,
                "HTTPSEnable": 1, "HTTPSProxy": host, "HTTPSPort": port, "ExceptionsList": exceptions]
    }

    // MARK: Signatures and the device

    static func b64(_ s: String) -> Data? {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    static let keptRefusals: Set<String> = ["disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit"]

    /// True if `signature` (base64url) is a valid Ed25519 signature of `payload` by one of `publicKeys` (base64).
    public static func verifySignature(payload: String, signature: String, publicKeys: [String]) -> Bool {
        guard let sig = b64(signature), sig.count == 64 else { return false }
        let msg = Data(payload.utf8)
        for k in publicKeys {
            if let raw = b64(k), raw.count == 32, let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw), key.isValidSignature(sig, for: msg) { return true }
        }
        return false
    }

    /// The same in every purple SDK: hex SHA-256 of "purple-device-v1:{productId}:{machine id}".
    public static func deviceId(productId: String, machineId: String) -> String {
        let s = "\(Table.device)\(productId):\(machineId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
        return SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// The Mac's IOPlatformUUID.
    public static func rawMachineId() -> String {
        let svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        defer { if svc != 0 { IOObjectRelease(svc) } }
        if svc != 0, let v = IORegistryEntryCreateCFProperty(svc, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String { return v }
        return "host:\(Host.current().localizedName ?? "mac")"
    }

    /// This Mac's fingerprint.
    public var deviceId: String {
        lock.lock(); defer { lock.unlock() }
        if let d = cachedDevice { return d }
        let d = Purple.deviceId(productId: productId, machineId: machineId ?? Purple.rawMachineId())
        cachedDevice = d
        return d
    }

    static let iso: ISO8601DateFormatter = { let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]; return f }()
    static let isoPlain = ISO8601DateFormatter()
    static func date(_ s: String?) -> Date? { guard let s else { return nil }; return iso.date(from: s) ?? isoPlain.date(from: s) }

    // MARK: Saved state

    private struct Saved {
        var licenseKey: String?, instanceId: String?, payload: String?, signature: String?
        var latestSeen: Date?
        var beta = false
        var betaAllowed: Bool?
        var trial = false
        /// The key is floating: with no seat held (after release(), or when all were taken), check() takes one.
        var floating = false
        /// This copy's own secret (32 bytes, base64url), sent with each activation and check. Protected content is sealed with it.
        var deviceSecret: String?
    }

    private func load() -> Saved {
        var s = Saved()
        guard let d = store.read(), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], (o["v"] as? NSNumber)?.intValue == 1 else { return s }
        s.licenseKey = o["license_key"] as? String; s.instanceId = o["instance_id"] as? String
        s.payload = o["payload"] as? String; s.signature = o["signature"] as? String
        s.latestSeen = Purple.date(o["latest_seen"] as? String)
        s.beta = o["beta"] as? Bool ?? false; s.betaAllowed = o["beta_allowed"] as? Bool; s.trial = o["trial"] as? Bool ?? false
        s.floating = o["floating"] as? Bool ?? false
        s.deviceSecret = o["device_secret"] as? String
        return s
    }

    private func save(_ s: Saved) {
        func v(_ x: Any?) -> Any { x ?? NSNull() }
        let o: [String: Any] = ["v": 1, "license_key": v(s.licenseKey), "instance_id": v(s.instanceId), "payload": v(s.payload), "signature": v(s.signature),
                                "latest_seen": v(s.latestSeen.map { Purple.iso.string(from: $0) }), "beta": s.beta, "beta_allowed": v(s.betaAllowed), "trial": s.trial, "floating": s.floating]
        var all = o
        // The copy's secret outlives every other change to the saved state (a fresh Saved keeps the stored one).
        if let secret = s.deviceSecret ?? load().deviceSecret { all["device_secret"] = secret }
        if let d = try? JSONSerialization.data(withJSONObject: all) { store.write(d) }
    }

    // MARK: Licensing

    private static func decode(_ payload: String) -> SignedLicense? {
        guard let d = b64(payload), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] else { return nil }
        return SignedLicense(raw: o)
    }

    private func no(_ s: Saved, _ why: LicenseReason, offline: Bool, message: String? = nil, license: SignedLicense? = nil, registration: URL? = nil) -> LicenseState {
        LicenseState(valid: false, reason: why, message: message, offline: offline, license: license, licenseKey: s.licenseKey, registrationURL: registration)
    }

    private func judge(_ s: inout Saved, payload: String, signature: String, offline: Bool, message: String?) -> LicenseState {
        if let refused = refusedCopy() { return refused }
        guard Purple.verifySignature(payload: payload, signature: signature, publicKeys: publicKeys), let lic = Purple.decode(payload) else {
            return no(s, .badSignature, offline: offline, message: message)
        }
        func out(_ why: LicenseReason?) -> LicenseState {
            LicenseState(valid: why == nil, reason: why, message: message, offline: offline, license: lic, licenseKey: s.licenseKey, registrationURL: nil)
        }
        if lic.productId != productId { return out(.wrongProduct) }
        // A "no" from purple (suspended, expired) comes without an instance, so it's decided first.
        if lic.status == "disabled" { return out(.disabled) }
        if !lic.isValid { return out(LicenseReason.from(code: lic.errorCode, fallback: lic.status == "expired" ? .expired : .server)) }
        guard let inst = lic.instanceId, inst == s.instanceId else { return out(.notActivated) }
        if let dev = lic.device, dev != deviceId { return out(.wrongDevice) }
        let t = now()
        var latest = s.latestSeen ?? .distantPast
        if let c = lic.checkedAt, c > latest { latest = c }
        if offline && t < latest.addingTimeInterval(-86_400) { return out(.clockChanged) }
        if t > latest { s.latestSeen = t; save(s) }
        if offline, lic.validUntil.map({ t > $0 }) ?? true { return out(lic.launchLimit != nil ? .notActivated : .offlineTooLong) }
        return out(nil)
    }

    private static let integrityMemo: String? = {
        var signed: Bool? = nil, signer: String? = nil, sha: String? = nil
        // The app as it is on disk (code and sealed resources), checked strictly: a patched file fails here.
        var me: SecCode?, staticCode: SecStaticCode?
        if SecCodeCopySelf([], &me) == errSecSuccess, let me, SecCodeCopyStaticCode(me, [], &staticCode) == errSecSuccess, let staticCode {
            let status = SecStaticCodeCheckValidity(staticCode, SecCSFlags(rawValue: kSecCSStrictValidate), nil)
            let broken: [OSStatus] = [errSecCSUnsigned, errSecCSSignatureFailed, errSecCSSignatureInvalid, errSecCSBadResource,
                                      errSecCSResourcesNotSealed, errSecCSResourcesInvalid, errSecCSResourcesNotFound, errSecCSReqFailed]
            signed = status == errSecSuccess ? true : broken.contains(status) ? false : nil
            var info: CFDictionary?
            if signed == true, SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
               let d = info as? [String: Any], let team = d[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty { signer = team }
        }
        if let url = Bundle.main.executableURL, let data = try? Data(contentsOf: url, options: .mappedIfSafe) {
            sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
        let o: [String: Any] = ["v": 1, "os": "darwin", "signed": signed.map { $0 as Any } ?? NSNull(), "signer": signer.map { $0 as Any } ?? NSNull(), "sha256": sha.map { $0 as Any } ?? NSNull()]
        return (try? JSONSerialization.data(withJSONObject: o)).flatMap { String(data: $0, encoding: .utf8) }
    }()

    /// Tamper checks: this app's own code signature as one short JSON string, worked out once per run.
    /// {"os","signed","signer","sha256"}: whether the signature is intact (strict, resources included), and the Team ID.
    public static func integrityReport() -> String? { integrityMemo }

    static func teamId(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard t.count == 10, t.unicodeScalars.allSatisfy({ ($0.value >= 65 && $0.value <= 90) || ($0.value >= 48 && $0.value <= 57) }) else { return nil }
        return t
    }

    public static func checkSignature(teamId: String, thorough: Bool = false) -> SignatureCheck {
        func fail(_ problem: SignatureProblem, _ found: String? = nil) -> SignatureCheck { SignatureCheck(ok: false, problem: problem, teamId: found) }
        guard let team = Purple.teamId(teamId) else { return fail(.wrongTeam) }
        var me: SecCode?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me else { return fail(.unreadable) }
        var onDisk: SecStaticCode?
        guard SecCodeCopyStaticCode(me, [], &onDisk) == errSecSuccess, let onDisk else { return fail(.unreadable) }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(onDisk, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return fail(.unreadable) }
        guard d[kSecCodeInfoIdentifier as String] != nil else { return fail(.unsigned) }
        let flags = (d[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        if flags & SecCodeSignatureFlags.adhoc.rawValue != 0 { return fail(.adHoc) }
        let found = (d[kSecCodeInfoTeamIdentifier as String] as? String).flatMap { $0.isEmpty ? nil : $0 }
        guard found == team else { return fail(.wrongTeam, found) }
        var requirement: SecRequirement?
        let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else { return fail(.unreadable, found) }
        guard SecCodeCheckValidity(me, [], requirement) == errSecSuccess else { return fail(.invalid, found) }
        if thorough {
            let strict = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSCheckAllArchitectures)
            guard SecStaticCodeCheckValidity(onDisk, strict, requirement) == errSecSuccess else { return fail(.invalid, found) }
        }
        return SignatureCheck(ok: true, problem: nil, teamId: found)
    }

    public static func requireSignature(teamId: String, thorough: Bool = false) {
        if !checkSignature(teamId: teamId, thorough: thorough).ok { exit(EXIT_FAILURE) }
    }

    public func signatureCheck() -> SignatureCheck? {
        guard let wanted = selfCheck else { return nil }
        return locked {
            if let done = selfCheckResult { return done }
            let result = Purple.checkSignature(teamId: wanted.teamId, thorough: wanted.thorough)
            selfCheckResult = result
            return result
        }
    }

    private static let tamperedMessage = "This copy of the app has been modified, so the license can't be used with it. Download the app again from its official site."

    private func refusedCopy() -> LicenseState? {
        guard let result = signatureCheck(), !result.ok else { return nil }
        return no(load(), .tampered, offline: true, message: Purple.tamperedMessage)
    }

    private static let vmPatterns: [(String, [String])] = [
        ("vmware", [" vmware"]),
        ("virtualbox", [" virtualbox", " innotek"]),
        ("parallels", [" parallels"]),
        ("qemu", [" qemu"]),
        ("kvm", [" kvm "]),
        ("xen", [" xen ", " hvm domu "]),
        ("bochs", [" bochs"]),
        ("bhyve", [" bhyve"]),
        ("apple", [" virtualmac"]),
        ("hyperv", [" microsoft corporation virtual machine "]),
        ("amazon", [" amazon ec2 "]),
        ("google", [" google compute engine "]),
        ("digitalocean", [" digitalocean"]),
        ("openstack", [" openstack"]),
        ("android_emulator", [" goldfish ", " ranchu ", " sdk gphone"]),
    ]

    public static func compareVersions(_ a: String, _ b: String) -> Int {
        func split(_ v: String) -> ([String], [String]?) {
            var t = v.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.hasPrefix("v") || t.hasPrefix("V") { t.removeFirst() }
            let main: Substring
            var pre = ""
            if let dash = t.firstIndex(of: "-") {
                main = t[..<dash]
                pre = String(t[t.index(after: dash)...])
            } else {
                main = Substring(t)
            }
            let parts = main.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "." || $0 == "+" || $0 == "_" })
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            return (parts, pre.isEmpty ? nil : pre.split(separator: ".", omittingEmptySubsequences: false).map(String.init))
        }
        func part(_ x: String, _ y: String) -> Int {
            let digits: (String) -> Bool = { !$0.isEmpty && $0.unicodeScalars.allSatisfy { $0.value >= 48 && $0.value <= 57 } }
            let xn = digits(x), yn = digits(y)
            if xn && yn {
                let xt = String(x.drop(while: { $0 == "0" })), yt = String(y.drop(while: { $0 == "0" }))
                if xt.count != yt.count { return xt.count < yt.count ? -1 : 1 }
                return xt == yt ? 0 : (Array(xt.utf8).lexicographicallyPrecedes(Array(yt.utf8)) ? -1 : 1)
            }
            if xn != yn { return xn ? 1 : -1 }
            return x == y ? 0 : (Array(x.utf16).lexicographicallyPrecedes(Array(y.utf16)) ? -1 : 1)
        }
        let (am, ap) = split(a), (bm, bp) = split(b)
        for i in 0..<max(am.count, bm.count) {
            let d = part(i < am.count ? am[i] : "0", i < bm.count ? bm[i] : "0")
            if d != 0 { return d }
        }
        guard let ap = ap else { return bp == nil ? 0 : 1 }
        guard let bp = bp else { return -1 }
        for i in 0..<max(ap.count, bp.count) {
            if i >= ap.count { return -1 }
            if i >= bp.count { return 1 }
            let d = part(ap[i], bp[i])
            if d != 0 { return d }
        }
        return 0
    }

    public static func vmClassify(vendor: String, product: String, hypervisor: Bool) -> String {
        let lower = "\(vendor) \(product)".lowercased()
        let cleaned = String(lower.map { $0.isASCII && ($0.isLetter || $0.isNumber) ? $0 : Character(" ") })
        let text = " " + cleaned.split(separator: " ").joined(separator: " ") + " "
        for (name, needles) in vmPatterns where needles.contains(where: { text.contains($0) }) { return name }
        return hypervisor ? "other" : ""
    }

    private static func sysctlString(_ name: String) -> String {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "" }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return "" }
        return String(cString: buf)
    }

    private static func sysctlInt(_ name: String) -> Int32 {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname(name, &value, &size, nil, 0) == 0 ? value : 0
    }

    private static let vmMemo: String? = {
        let name = vmClassify(vendor: "", product: sysctlString("hw.model"), hypervisor: sysctlInt("kern.hv_vmm_present") == 1)
        return name.isEmpty ? nil : name
    }()

    public static func vmReport() -> String? { vmMemo }

    /// This copy's secret, made once and kept with the saved state.
    private func deviceSecret() -> String {
        lock.lock(); defer { lock.unlock() }
        var s = load()
        if let secret = s.deviceSecret { return secret }
        let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        s.deviceSecret = secret
        save(s)
        return secret
    }

    /// Opens protected content: ChaCha20-Poly1305 with the copy's secret, bound to its instance ID. Nil if it doesn't open.
    public static func openSealed(deviceSecret: String, instanceId: String, sealed: [String: Any]) -> String? {
        guard sealed["alg"] as? String == "chacha20-poly1305", let key = b64(deviceSecret), key.count == 32,
              let n = sealed["nonce"] as? String, let nonceData = b64(n), let d = sealed["data"] as? String, let data = b64(d), data.count >= 16,
              let nonce = try? ChaChaPoly.Nonce(data: nonceData),
              let box = try? ChaChaPoly.SealedBox(nonce: nonce, ciphertext: data.prefix(data.count - 16), tag: data.suffix(16)),
              let plain = try? ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: Data(instanceId.utf8)) else { return nil }
        return String(data: plain, encoding: .utf8)
    }

    /// Protected content: values the seller set in purple, sent only to activated copies and sealed for this Mac.
    /// Empty when the license isn't valid right now (offline checks included), or nothing is protected.
    public func protectedValues() -> [String: String] {
        let st = status()
        guard st.valid, let sealed = st.license?.raw["protected"] as? [String: Any] else { return [:] }
        lock.lock(); let s = load(); lock.unlock()
        guard let secret = s.deviceSecret, let inst = s.instanceId, let text = Purple.openSealed(deviceSecret: secret, instanceId: inst, sealed: sealed),
              let o = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else { return [:] }
        return o.compactMapValues { $0 as? String }
    }

    /// One protected value by name, or nil.
    public func protectedValue(_ name: String) -> String? { protectedValues()[name] }

    public func features() -> [String] {
        let st = status()
        return st.valid ? st.license?.features ?? [] : []
    }

    public func hasFeature(_ code: String) -> Bool { features().contains(code) }

    private static func hasCode(_ st: LicenseState, _ code: String) -> Bool {
        st.valid && (st.license?.features.contains(code) ?? false)
    }

    public func checkFeature(_ code: String) async -> Bool {
        guard !code.isEmpty else { return false }
        var bytes = [UInt8](repeating: 0, count: 18)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return false }
        let nonce = Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let st = await checkOnce(extra: ["feature": code, "nonce": nonce, "count_launch": "false"])
        guard Purple.hasCode(st, code) else { return false }
        return st.offline || st.license?.raw["nonce"] as? String == nonce
    }

    public func verify(_ feature: String? = nil) -> Bool {
        let st = status()
        refreshIfStale(st)
        guard st.valid else { return false }
        guard let feature else { return true }
        return Purple.hasCode(st, feature)
    }

    public static func isStrictCheckpoint(productId: String, appVersion: String, seed: String, name: String) -> Bool {
        let digest = SHA256.hash(data: Data("\(Table.checkpoint)\(productId):\(appVersion):\(seed):\(name)".utf8))
        return Array(digest)[0] < 128
    }

    public static func debuggerAttached() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    static let signatureBroken: Bool = {
        guard let text = integrityMemo, let o = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else { return false }
        return o["signed"] as? Bool == false
    }()

    public func checkpoint(_ name: String, feature: String? = nil) -> Bool {
        guard !name.isEmpty, verify(feature) else { return false }
        let seed = status().license?.raw["check_seed"] as? String ?? ""
        guard Purple.isStrictCheckpoint(productId: productId, appVersion: appVersion, seed: seed, name: name) else { return true }
        if integrityCheck && Purple.signatureBroken { return false }
        if antiDebug && Purple.debuggerAttached() { return false }
        return true
    }

    private func refreshIfStale(_ st: LicenseState) {
        guard st.licenseKey != nil || st.license?.isTrial == true else { return }
        let t = now()
        if let c = st.license?.checkedAt, t.timeIntervalSince(c) < 24 * 3600 { return }
        lock.lock()
        if refreshing || (lastRefresh.map { t.timeIntervalSince($0) < 3600 } ?? false) { lock.unlock(); return }
        refreshing = true
        lastRefresh = t
        lock.unlock()
        Task.detached { [weak self] in
            guard let self else { return }
            _ = await self.checkOnce(extra: ["count_launch": "false"])
            self.refreshDone()
        }
    }

    private func refreshDone() {
        lock.lock(); refreshing = false; lock.unlock()
    }

    public func usage() -> Usage {
        let l = status().license
        return Usage(limit: l?.usageLimit, used: l?.usageUsed ?? 0, left: l?.usageLeft, resetsAt: l?.usageResetsAt)
    }

    public func bundle() -> LicenseBundle? {
        guard let b = status().license?.raw["bundle"] as? [String: Any], let id = b["id"] as? String else { return nil }
        return LicenseBundle(id: id, name: b["name"] as? String ?? "", tierId: b["tier_id"] as? String ?? "", tier: b["tier"] as? String ?? "")
    }

    public func recordUsage(_ amount: Int = 1) async -> UsageResult {
        guard amount != 0, abs(amount) <= 1_000_000 else {
            return UsageResult(ok: false, errorCode: "invalid_request", message: "The amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000.", usage: usage())
        }
        if let refused = refusedCopy() { return UsageResult(ok: false, errorCode: "tampered", message: refused.message, usage: usage()) }
        let s = load()
        guard s.licenseKey != nil, s.instanceId != nil else { return UsageResult(ok: false, errorCode: "not_activated", message: nil, usage: usage()) }
        guard let reply = await call("use", s, extra: ["amount": String(amount)]), reply.0 < 500 else {
            return UsageResult(ok: false, errorCode: "unreachable", message: nil, usage: usage())
        }
        let j = reply.1
        let block = j["purple"] as? [String: Any]
        if let payload = block?["payload"] as? String, let sig = block?["signature"] as? String,
           Purple.verifySignature(payload: payload, signature: sig, publicKeys: publicKeys),
           let signed = Purple.decode(payload), signed.isValid, signed.instanceId == s.instanceId {
            locked { var now = load(); now.payload = payload; now.signature = sig; save(now) }
        }
        let ok = j["used"] as? Bool == true
        return UsageResult(ok: ok, errorCode: ok ? nil : (j["error_code"] as? String ?? "server"), message: ok ? nil : j["error"] as? String, usage: usage())
    }

    /// Decide from the saved reply only, without the network.
    public func status() -> LicenseState {
        if let refused = refusedCopy() { return refused }
        lock.lock(); defer { lock.unlock() }
        var s = load()
        guard s.licenseKey != nil || (s.trial && s.payload != nil) else { return no(s, .noLicense, offline: true) }
        guard let p = s.payload, let sig = s.signature, s.instanceId != nil else { return no(s, .notActivated, offline: true) }
        return judge(&s, payload: p, signature: sig, offline: true, message: nil)
    }

    /// Offline activation, step 1: this Mac's activation request, as file contents to save (for example with an
    /// NSSavePanel). The person uploads it on their customer page from any computer that's online, and gets a license file back.
    public func offlineRequest() -> Data {
        let o: [String: Any] = ["format": "purple-activation-request", "v": 1, "product_id": productId, "fingerprint": deviceId,
                                "instance_name": deviceName, "app_version": appVersion, "created_at": ISO8601DateFormatter().string(from: now())]
        return (try? JSONSerialization.data(withJSONObject: o, options: [.prettyPrinted, .sortedKeys])) ?? Data()
    }

    /// Offline activation, step 2: the contents of the license file from the customer page. It's checked (signature,
    /// product, this Mac) and, if it's good, saved like an online activation.
    public func importLicenseFile(_ data: Data) -> LicenseState {
        if let refused = refusedCopy() { return refused }
        lock.lock(); defer { lock.unlock() }
        let bad = LicenseState(valid: false, reason: .badSignature, message: "That isn't a purple license file.", offline: true, license: nil, licenseKey: nil, registrationURL: nil)
        guard let f = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], f["format"] as? String == "purple-license",
              (f["v"] as? NSNumber)?.intValue == 1, let key = f["license_key"] as? String, let inst = f["instance_id"] as? String,
              let payload = f["payload"] as? String, let sig = f["signature"] as? String else { return bad }
        let prev = load()
        var s = Saved(licenseKey: key, instanceId: inst, payload: payload, signature: sig, latestSeen: prev.latestSeen, beta: prev.beta, betaAllowed: prev.betaAllowed)
        let r = judge(&s, payload: payload, signature: sig, offline: true, message: nil)
        save(r.valid ? s : prev)
        return r
    }

    /// Start the free trial on this Mac, or pick up the one it already has: a reinstall gets the same trial and end date.
    /// Check `license?.isTrial` and `license?.expiresAt`. check() refreshes a saved trial; activate(_:) with a key replaces it.
    public func startTrial() async -> LicenseState { await startTrialOnce(extra: nil) }

    private func startTrialOnce(extra: [String: String]?) async -> LicenseState {
        if let refused = refusedCopy() { return refused }
        let s = load()
        if s.licenseKey != nil {
            if let extra { return await checkOnce(extra: extra) }
            return await check()
        }
        var req = URLRequest(url: apiBase.appendingPathComponent(String(Table.trials.dropFirst())))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        var trialBody: [String: String] = ["product_id": productId, "fingerprint": deviceId, "instance_name": deviceName, "app_version": appVersion]
        if vmCheck, let vm = Purple.vmReport() { trialBody["vm"] = vm }
        for k in ["nonce", "feature"] { if let v = extra?[k] { trialBody[k] = v } }
        req.httpBody = try? JSONSerialization.data(withJSONObject: trialBody)
        var status = 0
        var j: [String: Any] = [:]
        if let reply = try? await session.data(for: req), let http = reply.1 as? HTTPURLResponse, let json = (try? JSONSerialization.jsonObject(with: reply.0)) as? [String: Any] {
            status = http.statusCode; j = json
        }
        let block = j["purple"] as? [String: Any]
        let msg = j["error"] as? String
        guard let payload = block?["payload"] as? String, let sig = block?["signature"] as? String else {
            if s.trial && s.payload != nil && (status == 0 || status >= 500) { return self.status() }
            return LicenseState(valid: false, reason: LicenseReason.from(code: j["error_code"] as? String, fallback: .server), message: status == 0 ? Purple.unreachable : msg, offline: status == 0, license: nil, licenseKey: nil, registrationURL: nil)
        }
        return locked {
            var t = Saved(licenseKey: nil, instanceId: Purple.decode(payload)?.instanceId, payload: payload, signature: sig, latestSeen: s.latestSeen, beta: s.beta, betaAllowed: s.betaAllowed, trial: true)
            let r = judge(&t, payload: payload, signature: sig, offline: false, message: msg)
            if r.license?.isTrial == true { save(t) }
            return r
        }
    }

    private func call(_ kind: String, _ s: Saved, extra: [String: String] = [:]) async -> (Int, [String: Any])? {
        var body: [String: String] = ["license_key": s.licenseKey ?? "", "product_id": productId, "app_version": appVersion]
        if let r = appReleasedAt { body["app_released_at"] = r }
        if kind == "activate" { body["instance_name"] = deviceName; body["fingerprint"] = deviceId } else { body["instance_id"] = s.instanceId ?? "" }
        if kind != "deactivate" { body["device_secret"] = deviceSecret() }
        if kind != "deactivate", integrityCheck, let rep = Purple.integrityReport() { body["integrity"] = rep }
        if kind != "deactivate", vmCheck, let vm = Purple.vmReport() { body["vm"] = vm }
        body.merge(extra) { _, new in new }
        var req = URLRequest(url: apiBase.appendingPathComponent(String(Table.licenses.dropFirst()) + kind))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        guard let reply = try? await session.data(for: req), let http = reply.1 as? HTTPURLResponse,
              let json = (try? JSONSerialization.jsonObject(with: reply.0)) as? [String: Any] else { return nil }
        return (http.statusCode, json)
    }

    private static let unreachable = "Couldn't reach the license server. Check your internet connection and try again."

    /// Activate a key on this Mac (when the person enters it).
    public func activate(_ licenseKey: String) async -> LicenseState {
        let state = await activateOnce(licenseKey)
        return afterCheck(state, automatic: false)
    }

    private func activateOnce(_ licenseKey: String, extra: [String: String] = [:]) async -> LicenseState {
        if let refused = refusedCopy() { return refused }
        let prev = load()
        var s = Saved(licenseKey: licenseKey.trimmingCharacters(in: .whitespacesAndNewlines), latestSeen: prev.latestSeen, beta: prev.beta, betaAllowed: prev.betaAllowed)
        guard let reply = await call("activate", s, extra: extra) else { return no(s, .server, offline: true, message: Purple.unreachable) }
        let (status, j) = reply
        let block = j["purple"] as? [String: Any]
        let msg = j["error"] as? String
        guard j["activated"] as? Bool == true, let payload = block?["payload"] as? String, let sig = block?["signature"] as? String else {
            let lic = (block?["payload"] as? String).flatMap(Purple.decode)
            let code = j["error_code"] as? String
            let noSeats = code == "no_seats"
            let why = LicenseReason.from(code: code, fallback: status == 404 ? .noLicense : lic?.status == "expired" ? .expired : lic?.status == "disabled" ? .disabled : .server)
            // Floating, all seats taken: keep the key, so the next check tries for a seat again.
            if noSeats { locked { var k = s; k.floating = true; save(k) } }
            // Otherwise keep whatever worked before: a wrong key typed later shouldn't sign anyone out.
            var refused = no(s, why, offline: false, message: msg, license: lic, registration: ((j["registration"] as? [String: Any])?["url"] as? String).flatMap(URL.init(string:)))
            refused.errorCode = code
            return refused
        }
        return locked {
            s.instanceId = (j["instance"] as? [String: Any])?["id"] as? String ?? Purple.decode(payload)?.instanceId
            s.payload = payload; s.signature = sig
            s.floating = Purple.decode(payload)?.isFloating ?? false
            save(s)
            return judge(&s, payload: payload, signature: sig, offline: false, message: msg)
        }
    }

    /// Check with purple, or from the saved reply when purple can't be reached (at launch).
    public func check() async -> LicenseState {
        let state = await checkOnce()
        return afterCheck(state, automatic: false)
    }

    private func checkOnce(extra: [String: String] = [:]) async -> LicenseState {
        if let refused = refusedCopy() { return refused }
        var s = load()
        // Business deployment: a key IT set wins, and is activated silently the first time it's seen. If it doesn't
        // work, the key the app already has carries on.
        if let managed = managedKey(), managed != s.licenseKey {
            let r = await activateOnce(managed, extra: extra)
            if r.valid || s.licenseKey == nil { return r }
            s = load()
        }
        if s.licenseKey == nil && s.trial { return await startTrialOnce(extra: extra) }
        if let key = s.licenseKey, s.instanceId == nil, s.floating { return await activateOnce(key, extra: extra) }
        guard s.licenseKey != nil, s.instanceId != nil else { return status() }
        guard let reply = await call("validate", s, extra: extra), reply.0 < 500 else { return self.status() }
        let (status, j) = reply
        let block = j["purple"] as? [String: Any]
        let msg = j["error"] as? String
        // Floating: this copy's seat was freed (by the buyer, or after it stopped checking in). Take one again.
        let wasFloating = s.floating || (s.payload.flatMap(Purple.decode)?.isFloating ?? false)
        let code = j["error_code"] as? String
        let instanceGone = code == "instance_not_found" || (code == nil && msg?.contains("instance") == true)
        if wasFloating, status == 404, instanceGone, let key = s.licenseKey { return await activateOnce(key, extra: extra) }
        if code == "no_seats" {
            var busy = no(s, .noSeats, offline: false, message: msg, license: (block?["payload"] as? String).flatMap(Purple.decode))
            busy.errorCode = code
            return busy
        }
        guard status == 404 || (block?["payload"] is String && block?["signature"] is String) else { return self.status() }
        return locked {
            if status == 404 {
                // The key or this Mac's activation no longer exists (deleted, or deactivated from the dashboard).
                s.payload = nil; s.signature = nil
                if instanceGone { s.instanceId = nil }
                save(s)
                var gone = no(s, instanceGone ? .notActivated : .noLicense, offline: false, message: msg)
                gone.errorCode = code
                return gone
            }
            let payload = block!["payload"] as! String, sig = block!["signature"] as! String
            s.payload = payload; s.signature = sig
            if Purple.verifySignature(payload: payload, signature: sig, publicKeys: publicKeys), let signed = Purple.decode(payload),
               signed.isValid || Purple.keptRefusals.contains(code ?? signed.errorCode ?? "") { save(s) }
            var state = judge(&s, payload: payload, signature: sig, offline: false, message: msg)
            state.errorCode = code
            return state
        }
    }

    /// Floating keys: keep checking in while the seat is held, and call onStateChange when the answer changes.
    private func afterCheck(_ state: LicenseState, automatic: Bool) -> LicenseState {
        stop()
        lock.lock()
        let changed = lastValid != nil && lastValid != state.valid
        lastValid = state.valid
        let floating = state.license?.isFloating == true || load().floating
        lock.unlock()
        if automatic && changed { onStateChange?(state) }
        if floating, state.licenseKey != nil, heartbeat, state.valid || state.reason == .noSeats || state.offline {
            // Check in on purple's schedule. While all seats are taken, or purple can't be reached, try again every minute.
            let every = state.valid && !state.offline ? max(60, state.license?.heartbeatSeconds ?? 600) : 60
            let task = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(every) * 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                let state = await self.checkOnce()
                _ = self.afterCheck(state, automatic: true)
            }
            lock.lock(); heartbeatTask = task; lock.unlock()
        }
        return state
    }

    /// Stop automatic check-ins without giving the seat back.
    public func stop() {
        lock.lock(); let t = heartbeatTask; heartbeatTask = nil; lock.unlock()
        t?.cancel()
    }

    /// Floating keys: give this Mac's seat back now, keeping the key, so another computer can use it. Call it when the app
    /// quits (in `applicationShouldTerminate`, replying later once it's done). The next check() takes a seat again.
    /// Does nothing for other keys.
    @discardableResult
    public func release() async -> (ok: Bool, message: String?) {
        stop()
        var s = load()
        guard s.payload.flatMap(Purple.decode)?.isFloating == true, s.licenseKey != nil, s.instanceId != nil else { return (true, nil) }
        guard let reply = await call("deactivate", s) else { return (false, "Couldn't reach the license server. The seat comes back on its own in a few minutes.") }
        let (status, j) = reply
        let ok = j["deactivated"] as? Bool == true || status == 404
        if ok { locked { s.instanceId = nil; s.payload = nil; s.signature = nil; s.floating = true; save(s) } }
        return (ok, ok ? nil : j["error"] as? String)
    }

    /// Free this Mac's seat and forget the key.
    @discardableResult
    public func deactivate() async -> (ok: Bool, message: String?) {
        stop()
        let s = load()
        guard s.licenseKey != nil, s.instanceId != nil else { forget(); return (true, nil) }
        guard let reply = await call("deactivate", s) else { return (false, Purple.unreachable) }
        let (status, j) = reply
        let ok = j["deactivated"] as? Bool == true || status == 404
        if ok { forget() }
        return (ok, ok ? nil : j["error"] as? String)
    }

    /// Forget the key on this Mac without telling purple.
    public func forget() {
        lock.lock(); defer { lock.unlock() }
        let s = load()
        save(Saved(beta: s.beta, betaAllowed: s.betaAllowed))
    }

    // MARK: Updates

    /// The app's Beta toggle. Saved on this Mac.
    public var beta: Bool {
        get { load().beta }
        set { lock.lock(); defer { lock.unlock() }; var s = load(); s.beta = newValue; save(s) }
    }
    /// From the last update check: whether to show the Beta toggle. nil before the first check.
    public var betaAllowed: Bool? { load().betaAllowed }

    /// The Sparkle feed for this app, with the key when there is one (for products that only update licensed copies).
    public var sparkleFeedURL: URL {
        var c = URLComponents(url: apiBase.appendingPathComponent(String(Table.updates.dropFirst()) + "/\(productId)/appcast.xml"), resolvingAgainstBaseURL: false)!
        if let k = load().licenseKey { c.queryItems = [URLQueryItem(name: "license_key", value: k)] }
        return c.url!
    }
    /// For Sparkle's allowedChannels(for:): the beta channel when the Beta toggle is on.
    public var sparkleAllowedChannels: Set<String> { beta ? ["beta"] : [] }

    public func checkForUpdates(beta: Bool? = nil, platform: String = "mac", arch: String? = nil) async -> UpdateCheck {
        let s = load()
        #if arch(arm64)
        let thisArch = "arm64"
        #else
        let thisArch = "x64"
        #endif
        let v = ProcessInfo.processInfo.operatingSystemVersion
        var q: [String: String] = ["product_id": productId, "version": appVersion, "platform": platform, "arch": arch ?? thisArch,
                                   "channel": (beta ?? s.beta) ? "beta" : "stable",
                                   "os_version": "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"]
        if let k = s.licenseKey { q["license_key"] = k }
        if let i = s.instanceId { q["instance_id"] = i }
        func none(_ e: String) -> UpdateCheck { UpdateCheck(available: false, update: nil, channel: "stable", betaAllowed: s.betaAllowed ?? false, blockedVersion: nil, blockedMessage: nil, error: e) }
        var req = URLRequest(url: apiBase.appendingPathComponent(String(Table.updates.dropFirst())))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: q)
        guard let reply = try? await session.data(for: req), let http = reply.1 as? HTTPURLResponse else { return none("Couldn't reach the update server.") }
        let data = reply.0
        guard let j = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return none("The update server answered with HTTP \(http.statusCode).") }
        guard http.statusCode == 200 else { return none(j["error"] as? String ?? "HTTP \(http.statusCode)") }
        let allowed = j["beta_allowed"] as? Bool ?? false
        if s.betaAllowed != allowed { locked { var t = load(); t.betaAllowed = allowed; save(t) } }
        var update: Update?
        if let l = j["latest"] as? [String: Any] {
            var file: UpdateFile?
            if let f = l["file"] as? [String: Any], let u = (f["url"] as? String).flatMap(URL.init(string:)) {
                file = UpdateFile(url: u, filename: f["filename"] as? String ?? "", size: (f["size"] as? NSNumber)?.int64Value ?? 0,
                                  sha256: f["sha256"] as? String ?? "", edSignature: f["ed_signature"] as? String)
            }
            update = Update(version: l["version"] as? String ?? "", build: l["build"] as? String, channel: l["channel"] as? String ?? "stable",
                            notes: l["notes"] as? String ?? "", notesHTML: l["notes_html"] as? String ?? "", install: l["install"] as? String ?? "in_app",
                            pageURL: (l["page_url"] as? String).flatMap(URL.init(string:)), critical: l["critical"] as? Bool ?? false, file: file)
        }
        if let u = update, Purple.compareVersions(u.version, appVersion) <= 0 { update = nil }
        var b = j["blocked"] as? [String: Any]
        if Purple.compareVersions(b?["version"] as? String ?? "", appVersion) <= 0 { b = nil }
        return UpdateCheck(available: (j["update_available"] as? Bool ?? false) && update != nil, update: update, channel: j["channel"] as? String ?? "stable",
                           betaAllowed: allowed, blockedVersion: b?["version"] as? String, blockedMessage: b?["message"] as? String, error: nil)
    }

    /// Downloads the update's file and checks its SHA-256. Throws (and removes the file) if it doesn't match.
    public func downloadUpdate(_ update: Update, to destination: URL) async throws -> URL {
        guard let f = update.file else { throw PurpleError.download("This update has no file to download; open its pageURL instead.") }
        let (tmp, res) = try await session.download(from: f.url)
        guard let http = res as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { throw PurpleError.download("The download failed.") }
        let data = try Data(contentsOf: tmp, options: .mappedIfSafe)
        let got = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard got == f.sha256.lowercased() else {
            try? FileManager.default.removeItem(at: tmp)
            throw PurpleError.download("The downloaded file doesn't match its checksum, so it was deleted. Try again.")
        }
        try? FileManager.default.removeItem(at: destination)
        try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.moveItem(at: tmp, to: destination)
        return destination
    }
}

public enum PurpleError: Error, LocalizedError {
    case misconfigured(String)
    case download(String)
    public var errorDescription: String? { switch self { case .misconfigured(let m), .download(let m): return m } }
}

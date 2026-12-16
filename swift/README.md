# Purple (Swift)

purple licensing and updates for Mac apps (macOS 12+). Swift Package; uses only Apple frameworks (CryptoKit, Security,
IOKit). The license key is kept in the Keychain.

In Xcode: File, Add Package Dependencies, and enter `https://github.com/usepurple/sdks`. In a `Package.swift`:
`.package(url: "https://github.com/usepurple/sdks", from: "1.0.0")`, then the `Purple` product.

```swift
import Purple

let purple = try Purple(productId: "prod_...", publicKeys: ["YOUR_PUBLIC_KEY"],   // Settings, Developers, Signing keys
                        appVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0")

let state = await purple.check()                // at launch: online, or the signed saved reply
if !state.valid { showLicenseWindow(state.reason, state.message) }

let result = await purple.activate(keyField.stringValue)   // when the person enters their key
```

## Sparkle

```swift
extension AppDelegate: SPUUpdaterDelegate {
    func feedURLString(for updater: SPUUpdater) -> String? { purple.sparkleFeedURL.absoluteString }
    func allowedChannels(for updater: SPUUpdater) -> Set<String> { purple.sparkleAllowedChannels }
}
// Beta checkbox: purple.beta = sender.state == .on; updaterController.updater.checkForUpdates()
// Hide it when (await purple.checkForUpdates()).betaAllowed is false.
```

Business deployment: IT can set the key in a configuration profile for the app's bundle ID (key `LicenseKey`), and
`check()` activates it silently (see `../README.md` for the other places). `managedKey: false` turns this off, and
`purple.managedKey()` returns the key IT set. `proxy: .url(...)` uses that proxy and `proxy: .none` none; by default the
SDK uses `HTTPS_PROXY` and `NO_PROXY`, then the Mac's own setting.

Tests: `swift test` (the shared vectors), or `PURPLE_FIXTURE=fixture.json swift test` against a local purple.
See `../README.md` for how every purple SDK behaves.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```swift
let presetsKey = purple.protectedValue("presets_key") // nil until a key is active
let all = purple.protectedValues()
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```swift
if purple.hasFeature("export_pdf") { showExportButton() }
let codes = purple.features()
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `checkFeature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `hasFeature`.

```swift
if await purple.checkFeature("export_pdf") { exportPDF() }
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast. When the saved reply is more than a day old, it also starts one
quiet check with purple in the background (at most one an hour), without using up a launch.

```swift
func save() {
    guard purple.verify() else { return showLicenseWindow() }
    writeDocument()
}

if purple.verify("export_pdf") { showExportButton() }
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`antiDebug: true` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `Purple.debuggerAttached()` asks directly.

```swift
let purple = try Purple(productId: "prod_...", publicKeys: ["YOUR_PUBLIC_KEY"], appVersion: "2.4.1", antiDebug: true)

func export() {
    guard purple.checkpoint("export", feature: "export_pdf") else { return showLicenseWindow() }
    writePDF()
}
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

```swift
let r = await purple.recordUsage(1)
if r.ok { exportVideo() }
else if r.errorCode == "usage_limit" { showOutOfUnits(r.message) }
let left = purple.usage().left
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```swift
if let b = purple.bundle() {
    label.stringValue = "Part of \(b.name)"
}
```

## Tamper and virtual machine checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. For a Mac app that's the app's main executable, which `builds add` finds inside the .app bundle, so nothing else is needed.
Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/Your App.app" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default; `vmCheck: false` turns it off.

## Signature self-check

The self-check refuses a modified copy offline, at launch: an unsigned or ad hoc signed app, one signed by another
team, or one whose signature no longer holds up. Give it your Apple Team ID (Apple Developer, Membership details). It's
off until you do.

```swift
#if !DEBUG
let check = SelfCheck(teamId: "A1B2C3D4E5")
#else
let check: SelfCheck? = nil
#endif
let purple = try Purple(productId: "prod_...", publicKeys: ["YOUR_PUBLIC_KEY"], appVersion: "2.4.1", selfCheck: check)
let state = await purple.check()
```

With it on, every license call answers `valid: false` with reason `.tampered` without going online, and
`purple.signatureCheck()` says what was wrong. `SelfCheck(teamId:thorough: true)` also checks every file in the
bundle, nested frameworks included, which takes longer on a large app.

The same check works with no license at all, for a build that doesn't use purple licensing, like a Setapp build:

```swift
let result = Purple.checkSignature(teamId: "A1B2C3D4E5")
if !result.ok { showDamagedCopyAlert(result.problem) }

Purple.requireSignature(teamId: "A1B2C3D4E5")
```

`result.problem` is `.unsigned`, `.adHoc`, `.wrongTeam`, `.invalid` or `.unreadable`, and `result.teamId` is the Team ID
the app is signed with. `requireSignature` quits the app at once when the check fails. Nothing is sent and nothing on
the Mac is changed. Build and run a signed release copy to see it pass: debug builds signed to run locally are ad hoc,
so they fail it.

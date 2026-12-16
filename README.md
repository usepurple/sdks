# purple SDKs

The official SDKs for [purple](https://usepurple.dev): license keys that activate on your customers' computers and
keep working offline with signed replies, plus free trials, floating seats and app updates. MIT licensed.

| SDK | For | Install |
| --- | --- | --- |
| [Swift](swift/) | Mac apps, with Sparkle helpers. Swift 5.9+, macOS 12+ | Swift Package Manager: `https://github.com/usepurple/sdks` |
| [.NET](dotnet/) | Windows and cross-platform apps. .NET Standard 2.0 and .NET 8 | `dotnet add package UsePurple.Sdk` |
| [Node](node/) | Electron and Node apps. Node 18+ | `npm install @usepurple/sdk` |
| [CLI](cli/) | Uploading builds and publishing updates from CI, with a GitHub Action | `npx @usepurple/cli` or `uses: usepurple/sdks/cli@1.0.0` |
| [C](c/) | Native apps and plugins, and anything with a C FFI. C99 and libcurl | Source in `c/` |
| [C++](cpp/) | C++17 apps and plugins (Qt, JUCE, wxWidgets...) | CMake `find_package(purple)`, Conan or vcpkg |
| [Rust](rust/) | Rust apps, Tauri apps and command-line tools | `cargo add usepurple` |
| [Python](python/) | Python 3.9+ apps and tools | `pip install usepurple` |
| [Java and Kotlin](java/) | Java 11+ and Kotlin apps and tools on Mac, Windows and Linux | Gradle or Maven: `dev.usepurple:purple` |
| [Android](android/) | Android 8.0+ apps sold outside Google Play, in Java or Kotlin | Gradle: `dev.usepurple:purple-android` |
| [Go](go/) | Go 1.21+ apps and command-line tools | `go get github.com/usepurple/sdks/go` |
| [Unity](unity/) | Unity 2021.3+ games and apps, Mono and IL2CPP | Package Manager: `https://github.com/usepurple/sdks.git?path=unity` |
| [Unreal Engine](unreal/) | Unreal Engine 5.3+ games and apps, C++ and Blueprints | The zip on the [latest release](https://github.com/usepurple/sdks/releases/latest), or copy `unreal/Purple`, into your project's `Plugins/` |
| [WordPress](wordpress/) | Premium WordPress plugins and themes: a license page in wp-admin and updates on the Updates screen. PHP 7.4+, WordPress 5.6+ | `composer require usepurple/wordpress`, or copy `wordpress/purple` into your plugin or theme |

Docs: [usepurple.dev/docs](https://usepurple.dev/docs/). Every SDK works the same way, described below, so an app can
move between them, and they all pass the same test vectors in [`testdata/`](testdata/). Security reports:
see [SECURITY.md](SECURITY.md).

## What they do

- **Activate** a key on this device: `POST /v1/licenses/activate` with the key, a device name, and the device's
  fingerprint (so a reinstall reuses its seat instead of taking a new one).
- **Check** it: `POST /v1/licenses/validate`. If purple can't be reached, the last saved reply is used instead.
- **Deactivate**: `POST /v1/licenses/deactivate`, which frees the seat.
- **Work offline.** Every reply carries a `purple` block: a base64url JSON `payload` and an Ed25519 `signature` over
  that exact string. The SDK saves the last reply and, with no network, trusts it only if:
  1. the signature checks out with one of the public keys built into the app (Settings, Developers, Signing keys);
  2. the payload is for this app's `product_id`;
  3. its `device` is this device's fingerprint, so a saved reply copied to another computer doesn't work;
  4. `valid_until` hasn't passed (the license's offline grace, set on its tier);
  5. the clock hasn't been turned back: if the time is more than a day before the latest time the SDK has seen, it's
     refused until the app is back online.
- **Free trials.** `startTrial` (C: `purple_start_trial`) asks `POST /v1/trials/start` with the product and the device
  fingerprint, for products with a trial turned on. Each computer gets one trial per product: asking again, even after a
  reinstall, returns the same trial and end date. It's saved and checked offline like an activation (`license.trial` is
  true, it ends at `license.expires_at`); `check` refreshes it, and activating a key replaces it.
- **Activate a computer that never goes online.** `offlineRequest` (C: `purple_offline_request`) makes a small
  activation request file naming the app, the computer and its fingerprint. The person takes it to any computer that's
  online, uploads it on their customer page under the key they want to use, and gets a license file back (a
  `.purplelicense` file). `importLicenseFile` (C: `purple_import_license_file`) opens it on the offline computer, checks
  it like any saved reply (signature, product, this device) and saves it. It counts as one of the key's devices and is
  good until the key expires, or for 10 years for a key that never does. Keys that count launches need the internet,
  so they can't be activated this way.
- **Floating seats.** On a floating tier, a key's seats are shared: each open copy of the app holds one. Replies say
  `floating`, `lease_expires_at` and `heartbeat_seconds`. While the app runs, the SDK checks in every
  `heartbeat_seconds` (Swift, .NET, Node, Java, Android and Go do it on their own; with C, call `purple_check` from a timer), and tells
  the app when the answer changes (`onStateChange`, `StateChanged`). `release` (C: `purple_release`) gives the seat
  back when the app quits and keeps the key; the next `check` takes a seat again. When every seat is in use the
  reason is `no_seats` (with purple's message), the key is kept, and the SDK tries again every minute. A saved floating
  reply is only good until its lease runs out, so these keys need a connection while the app is open; a computer that
  never goes online uses a license file, which holds one seat until it's released.
- **Know the device**: `deviceId` = lowercase hex SHA-256 of `purple-device-v1:{product_id}:{machine id}`, where the
  machine id is the Mac's `IOPlatformUUID`, Windows' `MachineGuid`, or Linux's `/etc/machine-id`, lowercased and
  trimmed (on Android, `android:` and the device's `ANDROID_ID`). Every SDK gives the same value on the same machine.
- **Check for updates**: `POST /v1/updates` with the app's version, platform, architecture, channel and (when there is
  one) the license key, all in a JSON body so the key never appears in an address that might be logged. Downloads are
  checked against the SHA-256 purple sends.
- **Beta toggle**: the app's own Beta switch picks the channel. Replies say `beta_allowed`, so the app can hide the
  switch when the product doesn't offer betas (or only offers them to licensed copies). The choice is saved.

## The state an app reads

| Field | Meaning |
| --- | --- |
| `valid` | Use the paid features. |
| `reason` | Why not, when `valid` is false: `no_license`, `not_activated`, `expired`, `disabled`, `wrong_product`, `wrong_device`, `offline_too_long`, `clock_changed`, `bad_signature`, `no_seats` (a floating key with every seat in use), `wrong_version` (the key is for other major versions), `no_launches`, `activation_limit` (every device the key allows is in use), `tampered` (a modified copy of the app), `vm_limit` (a virtual machine the key doesn't allow), `server` (purple said no; see `message`). |
| `message` | purple's own words, to show the person (for example "This license key has reached the activation limit."). |
| `offline` | This answer came from the saved reply, not from purple just now. |
| `license` | The signed payload: tier, status, expiry, devices used and allowed, launches, and so on. |
| `validUntil` | When the saved reply stops working without going online. |
| `errorCode` | purple's stable code when it refused the request just now (`key_not_found`, `instance_not_found`, `expired`, `wrong_version`, `no_seats` and so on; see Error codes in the API reference). The `message` text may change; codes don't. |

A refused reply never grants anything: its signed `valid` is false and it's good for that moment only. When purple says
the key is suspended, expired, for another version or out of launches, the SDK saves that answer over the old one, so the
app can't keep running offline on an earlier yes.

## Where things are saved

One small JSON file per product: the key, the instance, the last reply and the latest time seen. On a Mac (Swift) the
key is kept in the Keychain instead. Default folders: `~/Library/Application Support/purple/`, `%APPDATA%\purple\`,
`$XDG_CONFIG_HOME/purple/` (or `~/.config/purple/`), and the app's no-backup folder on Android. Every SDK lets the app choose its own folder.

## Business deployment

When a company buys your app for its staff, IT can set the license key for every computer, and the app activates on its
first launch with nothing to type. At each `check`, every SDK looks for a key IT set, in this order:

1. Mac: a configuration profile (managed preferences) for the app's bundle ID, key `LicenseKey`.
2. Windows: `HKLM\SOFTWARE\Policies\<vendor>\<app name>`, value `LicenseKey`, then the same under HKCU. Set the vendor
   and app name in the SDK's options (Unity and Unreal use the company and product names from the project settings).
3. The `PURPLE_LICENSE_KEY` environment variable.
4. A file named `<product ID>.license-key` in the folder where the SDK saves its state, then in `/etc/purple/` (Mac and
   Linux) or `%ProgramData%\purple\` (Windows).

A key from IT that differs from the saved one is activated silently. If purple refuses it, the key the app already has
carries on, so a mistake by IT signs no one out. Each SDK has an option to turn this off. On Android it's always off.

Proxies: an app can name a proxy, or turn proxies off to always go direct. Otherwise the SDKs use `HTTPS_PROXY` (or `ALL_PROXY`)
unless `NO_PROXY` covers the address, then the computer's own proxy setting on Windows and Mac. This computer itself
(`localhost`) is never reached through a proxy. Every request goes to one address for IT to allow: `api.usepurple.dev`,
or your own domain, over HTTPS on port 443.

## Protected content

Values your app needs to work fully, kept in purple (Products, Protected content) instead of inside the app: a settings
blob, feature switches, the key to a premium file. purple sends them only to an activated copy, sealed for that one
computer, so a copy patched to say it's activated has nothing to open, and a saved reply copied to another computer
can't be opened there. Every SDK handles the sealing and keeps working offline with the last reply.

| SDK | Read one value |
| --- | --- |
| Node / Electron | `purple.protectedValue("presets_key")` |
| Python | `purple.protected_value("presets_key")` |
| Rust | `purple.protected_value("presets_key")` |
| Swift | `purple.protectedValue("presets_key")` |
| Java / Android | `purple.protectedValue("presets_key")` |
| Go | `client.ProtectedValue("presets_key")` |
| .NET / Unity | `client.ProtectedValue("presets_key")` |
| C / C++ | `purple_protected_value(p, "presets_key", buf, sizeof buf)` / `client.protected_value("presets_key")` |
| Unreal | `ProtectedValue("presets_key")` on the purple subsystem |

The value is empty (null, None, nil) until a key is activated, and again whenever the license stops being valid. Use it
for something the app genuinely needs, not just as a yes/no, so a patched copy is missing real parts rather than one
check. Lilac plan and up.

## Features per tier

Each product lists the features your app can unlock (Products, Features), each tier includes some of them, and a single
license can get extras. Every signed reply carries the key's codes in `license.features`, so the check works offline.
It's true only while the license is valid and includes the code; a refused reply has no features.

| SDK | Check one feature |
| --- | --- |
| Node / Electron | `purple.hasFeature("export_pdf")` |
| Python | `purple.has_feature("export_pdf")` |
| Rust | `purple.has_feature("export_pdf")` |
| Swift | `purple.hasFeature("export_pdf")` |
| Java / Android | `purple.hasFeature("export_pdf")` |
| Go | `client.HasFeature("export_pdf")` |
| .NET / Unity | `client.HasFeature("export_pdf")` |
| C / C++ | `purple_has_feature(p, "export_pdf")` / `state.has_feature("export_pdf")` |
| Unreal | `HasFeature(State, "export_pdf")` on the purple subsystem |

### Checks at the moment of use

A check done once at launch is one place for a crack to patch. Check a premium feature when it's used instead. The
feature check asks purple right then and sends a fresh one-time code, which purple signs back into its reply, so an old
reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved signed reply
decides, as it does offline at launch.

The second call checks the saved signed reply again from scratch, offline, so it's fast enough to call wherever it
matters: opening a document, saving, exporting. Call it from several places so there's no single check to patch. When
the saved reply is more than a day old, the Node, Python, Rust, Swift, Java, Go and .NET SDKs also start one quiet
check with purple in the background, at most one an hour, without using up a launch. The C, C++ and Unreal SDKs and
the WordPress library check offline only, so keep calling the check at launch or on a timer there.

| SDK | Check with purple now | Check the saved reply |
| --- | --- | --- |
| Node / Electron | `await purple.checkFeature("export_pdf")` | `purple.verify("export_pdf")` |
| Python | `purple.check_feature("export_pdf")` | `purple.verify("export_pdf")` |
| Rust | `purple.check_feature("export_pdf")` | `purple.verify(Some("export_pdf"))` |
| Swift | `await purple.checkFeature("export_pdf")` | `purple.verify("export_pdf")` |
| Java / Android | `purple.checkFeature("export_pdf")` | `purple.verify("export_pdf")` |
| Go | `client.CheckFeature(ctx, "export_pdf")` | `client.Verify("export_pdf")` |
| .NET / Unity | `await client.CheckFeatureAsync("export_pdf")` | `client.Verify("export_pdf")` |
| C / C++ | `purple_check_feature(p, "export_pdf")` / `client.check_feature("export_pdf")` | `purple_verify(p, "export_pdf")` / `client.verify("export_pdf")` |
| Unreal | `CheckFeature("export_pdf", Done)` or the Check Feature node | `Verify("export_pdf")` |
| WordPress | `$license->check_feature( 'export_pdf' )` | `$license->verify( 'export_pdf' )` |

Leave out the feature code to check only that the license is valid. Each feature check is counted on the product's
Features page in purple, so you can see which features people use.

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

| SDK | Record one unit |
| --- | --- |
| Node / Electron | `await purple.recordUsage(1)` |
| Python | `purple.record_usage(1)` |
| Rust | `purple.record_usage(1)` |
| Swift | `await purple.recordUsage(1)` |
| Java / Android | `purple.recordUsage(1)` |
| Go | `client.RecordUsage(ctx, 1)` |
| .NET / Unity | `await client.RecordUsageAsync(1)` |
| C / C++ | `purple_record_usage(p, 1)` / `client.record_usage(1)` |
| Unreal | `RecordUsage(1, Done)` or the Record Usage node |

Each SDK also reads the count offline (`usage()`, `Usage()`, `purple_usage_of`). Your own server can record units too, with `POST /licenses/{id}/usage` on the management API.

## Bundles

A bundle key unlocks several of your apps with one key. Each app activates it with its own product ID, as it does with its own keys, so apps built with any version of these SDKs work with bundle keys. purple counts each app's devices on their own, and each app sees its own tier and features. Apps that call the License API directly must send `product_id` when they activate a bundle key.

| SDK | The bundle a key came from |
| --- | --- |
| Node / Electron | `purple.bundle()` |
| Python | `purple.bundle()` |
| Rust | `purple.bundle()` |
| Swift | `purple.bundle()` |
| Java / Android | `purple.bundle()` |
| Go | `client.Bundle()` |
| .NET / Unity | `client.Bundle()` |
| C / C++ | `purple_bundle_of(&state)` / `client.bundle()` |
| Unreal | `Bundle()` or the Bundle node |
| WordPress | `$license->bundle()` |

Each gives the bundle's ID, name and tier, or nothing for a key made for one app.

## Tamper checks

With each activation and check, every SDK tells purple whether the running app's code signature is intact and who
signed it (macOS code signing, Windows Authenticode), with the SHA-256 of the app's file. Patching an app breaks its
signature, or makes whoever patched it sign it as someone else. In purple, set your Apple Team ID and Windows publisher
on the product and choose what happens to a modified copy: record it (the default), stop sending it protected content,
or refuse the key (reason `tampered`). Nothing is sent about the person, and on Linux only the hash is sent. Turn it off
with the SDK's integrity-check option (`integrityCheck: false`, `integrity_check=False`, and so on).

### Only official builds

A copy that was patched and then signed again with another certificate can still pass a signature check that
doesn't know your Team ID. To catch it, turn on "Only official builds" in the product's tamper settings, and register
each release once it's signed:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/Your App.app" --product prd_...
```

The CLI finds the file to hash: a Mac app's main executable, an Electron app's app.asar, a Windows .exe or .dll, an
Android APK, or the file you give it. You can also add a build's SHA-256 by hand in the dashboard. A copy of that
version whose hash matches none of its official builds counts as modified, and gets what you chose for modified copies.
A version with no official builds listed is never flagged, so forgetting to register a release locks nobody out. The
dashboard also lists the builds it has seen in the last 90 days, so you can mark one as official from there.

For apps whose code isn't the program itself, the SDK hashes the code file: Electron's app.asar, a Java jar, a .NET
entry assembly, a Python script's main file, and for Node and Unity the file you name with the SDK's code-file option.

## Signature self-check (macOS)

Tamper checks tell purple about a modified copy when it goes online. The self-check stops one on the spot, offline,
before any license is read. At launch, the Swift, C and C++ SDKs read the running app's own code signature with
Apple's Security framework and refuse to go on when:

- the app isn't signed, or is signed ad hoc (with no Team ID), as cracked copies usually are after a patch;
- it was signed by another team, or the Team ID doesn't match yours;
- its signature doesn't hold up: the code changed after signing, or the certificate wasn't issued by Apple.

Turn it on by giving the SDK your Apple Team ID (Apple Developer, Membership details). It's off until you do. With it
on, every license call (activate, check, status, trials, license files, usage, features and protected content) answers
`valid: false` with reason `tampered` and never reaches the network, and the saved key is left as it is. The
thorough option also checks every file in the app bundle, nested frameworks included, which takes longer on a large app.

| SDK | Turn it on | On its own, with no license |
| --- | --- | --- |
| Swift | `selfCheck: SelfCheck(teamId: "A1B2C3D4E5")` | `Purple.checkSignature(teamId:)`, `Purple.requireSignature(teamId:)` |
| C | `self_check_team_id = "A1B2C3D4E5"` | `purple_check_signature()`, `purple_require_signature()` |
| C++ | `config.self_check_team_id = "A1B2C3D4E5"` | `purple::check_signature()`, `purple::require_signature()` |

The standalone check needs no product, key or network, so it also fits builds that don't use purple licensing at all,
like a Setapp or App Store build. The require form quits the app at once when the check fails. Each answer says what
was wrong: `unsigned`, `ad_hoc`, `wrong_team`, `invalid` or `unreadable`, with the Team ID it found. On Windows and
Linux the C and C++ check isn't run and passes with `not_checked`, so the same code can ship everywhere.

The check is local. It sends nothing, collects nothing and changes nothing on the computer: it only decides whether
your app keeps running. Debug builds signed to run locally are ad hoc, so turn the self-check on for release builds
only, or sign your debug builds with your Apple Development certificate.

## Rotating checkpoints

A crack patches the places where an app checks its license. Checkpoints make those places move with every release.
Put a checkpoint in many parts of your app, each with its own name: opening a document, saving, exporting, syncing.
Every checkpoint needs a valid license, offline, from the saved signed reply (and the feature you name, when you name
one). On top of that, each version of your app picks about half of the names to also run the strict checks:

- the app's own code signature must be intact (on macOS and Windows, where the SDK can tell; WordPress plugins have no
  signature, so there only the debugger check applies);
- with the anti-debug option on, no debugger may be attached.

Which names are strict comes from the product, the app version and the product's seed, so the set changes with every
release on its own. A crack made for one version patches the checkpoints that were strict there, and the next version
checks in other places. On the product's Tamper checks page in purple, Move the checkpoints now picks a new seed, so
every copy changes its set at its next check without a new release. The choice is the same in every SDK, and a
checkpoint never needs the network.

| SDK | Place a checkpoint |
| --- | --- |
| Node / Electron | `purple.checkpoint("export", "export_pdf")` |
| Python | `purple.checkpoint("export", "export_pdf")` |
| Rust | `purple.checkpoint("export", Some("export_pdf"))` |
| Swift | `purple.checkpoint("export", feature: "export_pdf")` |
| Java / Android | `purple.checkpoint("export", "export_pdf")` |
| Go | `client.Checkpoint("export", "export_pdf")` |
| .NET / Unity | `client.Checkpoint("export", "export_pdf")` |
| C / C++ | `purple_checkpoint(p, "export", "export_pdf")` / `client.checkpoint("export", "export_pdf")` |
| Unreal | `Checkpoint("export", "export_pdf")` or the Checkpoint node |
| WordPress | `$license->checkpoint( 'export', 'export_pdf' )` |

The feature is optional. To see which names are strict in a version before you ship it, run
`npx @usepurple/cli checkpoints 2.4.1 export save print sync --product prd_...`. Use at least six checkpoints so every
version has a few strict ones, and keep a checkpoint's name the same from release to release.

## Debugger detection

Every SDK can tell when a debugger is attached to the app. The C, C++, Unreal, .NET, Unity, Go, Python, Rust, Node and
Java SDKs notice a native debugger on Windows, macOS and Linux (Java on Android too), and Swift on macOS. Each also
notices the language's own debugger where it has one: the Node inspector, Python debuggers, Java's JDWP, Android's
debugger, the .NET debugger, and for WordPress Xdebug's step debugger and phpdbg. On Windows, Node and Java ask the
system through PowerShell, at most once a minute. Turn on the anti-debug option and strict checkpoints fail while one is attached, so a crack can't step
through the strict checks to see what they look at. Or ask the SDK yourself and decide what your app does.

| SDK | Turn it on | Ask directly |
| --- | --- | --- |
| Node / Electron | `antiDebug: true` | `debuggerAttached()` |
| Python | `anti_debug=True` | `usepurple.debugger_attached()` |
| Rust | `Config::anti_debug(true)` | `usepurple::debugger_attached()` |
| Swift | `antiDebug: true` | `Purple.debuggerAttached()` |
| Java / Android | `PurpleOptions.antiDebug(true)` | `PurpleClient.debuggerAttached()` |
| Go | `Options.AntiDebug` | `purple.DebuggerAttached()` |
| .NET / Unity | `PurpleOptions.AntiDebug` | `PurpleClient.DebuggerAttached()` |
| C / C++ | `anti_debug = 1` / `config.anti_debug = true` | `purple_debugger_attached()` / `purple::debugger_attached()` |
| Unreal | `Configure(..., bAntiDebug = true)` | `DebuggerAttached()` |
| WordPress | `'anti_debug' => true` | `License::debugger_attached()` |

It's off by default, because you debug your own app. Turn it on for release builds only. Like the self-check, it sends
nothing and changes nothing on the computer: a strict checkpoint just answers false.

## Hiding the licensing code

The fewer clues a crack has, the longer it takes to find the checks. A few steps for every release:

- **C and C++:** `npx @usepurple/cli names` writes a header that gives every function in the C SDK a random name.
  Build the SDK and your app with it (`-include purple_names.h`, or `/FI` with MSVC), and make a new one each release,
  so the names change too. Strip the symbols from release builds as well.
- **Every SDK** keeps purple's address, its endpoints and its device and checkpoint tags scrambled inside, and only
  unscrambles them while the app runs, so searching an app's files for them finds nothing.
- **Node, Electron, .NET, Java and Python:** `npx @usepurple/cli protect <build>` runs a proven obfuscator on the
  finished build with settings that keep purple working (javascript-obfuscator, Obfuscar, ProGuard or Nuitka), then says
  whether any telltale licensing text is still readable. Run it before signing.
- **Swift:** build releases with symbols stripped (Strip Linked Product and Dead Code Stripping, both on by default for
  Release).
- **Android:** R8 runs in every release build, and the library brings its own keep rules, so nothing else is needed.
- **Unity:** IL2CPP builds are already compiled to native code; for Mono builds, use `purple protect` on the game's
  assembly.

None of this changes how the SDK talks to purple, so it works with every feature above.

## Virtual machines

With each activation, check and trial, every SDK tells purple whether the app is running in a virtual machine, and
which one: VMware, VirtualBox, Parallels, Hyper-V, QEMU, KVM, Xen, Apple Virtualization, the Android emulator, or a
cloud server on Amazon, Google, DigitalOcean or OpenStack. WSL 2 counts as one, and so does a container inside one. A
physical computer sends nothing. In purple, each tier allows any number of virtual machines, a set number, or none,
and a single key can follow its tier, allow none, allow a set number or allow any. A refused activation or check has
the reason `vm_limit`, and a trial can't start in a virtual machine when the trial tier allows none. Turn the check
off with the SDK's vm-check option (`vmCheck: false`, `vm_check=False`, and so on).

## Minimum version

On a product's Updates page you can set a minimum version, for example after a cracked build of an old version starts
going around. Copies older than it keep their license and keep opening, but until they update, every feature check is
false and protected content isn't sent. The license itself stays valid, so nothing is locked or removed. Every SDK
already sends the app's version, so no SDK update is needed. Apps that read the signed license directly see
`update_required: true` and `min_version` in it, and update checks from an older copy answer with `update_required:
true` and the newest release marked critical, so people can still update. With no minimum set, nothing changes.

## Merged products

If you merge products in purple (for example one product per paid tier, merged into one product with tiers), apps
built with an old product ID keep working with every SDK: purple answers to the old ID, and signed replies carry back the
ID the app sent. No app update is needed. New builds can use the merged product's ID.

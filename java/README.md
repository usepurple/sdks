# purple for Java and Kotlin

purple licensing for Java and Kotlin apps on Mac, Windows and Linux: activate license keys, check them offline with
replies signed by your workspace's Ed25519 key, run free trials, share floating seats, activate computers that never go
online, and find updates. Java 11 and later, with no dependencies, and it behaves exactly like every other purple SDK.
For Android apps, add [purple for Android](../android/) instead, which is built on this library.

```kotlin
// build.gradle.kts
dependencies { implementation("dev.usepurple:purple:1.0.0") }
```

```xml
<dependency>
  <groupId>dev.usepurple</groupId>
  <artifactId>purple</artifactId>
  <version>1.0.0</version>
</dependency>
```

```java
import dev.usepurple.*;

PurpleClient purple = new PurpleClient(new PurpleOptions()
    .productId("prod_...")
    .publicKeys("YOUR_PUBLIC_KEY")
    .appVersion("2.4.0"));
LicenseState state = purple.check();
if (!state.isValid()) showLicenseWindow(state.getReason().code(), state.getMessage());

state = purple.activate(key);
if ("activation_limit".equals(state.getErrorCode())) showDevicesInUse();

UpdateCheck updates = purple.checkForUpdates();
if (updates.isAvailable()) purple.downloadUpdate(updates.getUpdate(), new File("update.zip"), got -> showProgress(got));
```

The same in Kotlin:

```kotlin
import dev.usepurple.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

val purple = PurpleClient(PurpleOptions()
    .productId("prod_...")
    .publicKeys("YOUR_PUBLIC_KEY")
    .appVersion("2.4.0"))

suspend fun checkLicense(): LicenseState = withContext(Dispatchers.IO) { purple.check() }

val state = checkLicense()
if (!state.isValid) showLicenseWindow(state.reason.code(), state.message)
```

Every call returns a `LicenseState`: `isValid()`, `getReason()` (`LicenseReason.NO_LICENSE`,
`LicenseReason.OFFLINE_TOO_LONG`...; `code()` gives the name every SDK uses), purple's `getMessage()` to show,
`isOffline()`, the signed `getLicense()`, `getValidUntil()` and `getErrorCode()`. Nothing throws for an ordinary "no"
(a wrong key, no network, an expired license); the constructor throws only for options it can't use.

- Calls block, so run them off your UI thread: a background thread, an `ExecutorService`, or `Dispatchers.IO` in Kotlin.
- One `PurpleClient` is safe to share between threads. Call `close()` when the app quits.
- The key and the last signed reply are saved in the user's app-data folder (`~/Library/Application Support/purple/`,
  `%APPDATA%\purple\`, `$XDG_CONFIG_HOME/purple/`), readable only by that user. Change it with `.store(new FileStore(file))`
  or your own `Store`.
- Floating keys: the client checks in every `heartbeat_seconds` on its own while the app runs and calls the listener you
  set with `setStateListener` when the answer changes. Call `release()` when the app quits.
- Offline activation: `offlineRequest()` gives the request file's text; `importLicenseFile(text)` opens the license file
  from the customer page.

## Business deployment

IT can set the key for every computer (see `../README.md`), and `check()` activates it silently. On Windows, set
`.vendor("Sleepy Panda").appName("Nap Planner")` (the registry path IT uses:
`HKLM\SOFTWARE\Policies\Sleepy Panda\Nap Planner`); on a Mac, `.bundleId("com.sleepypanda.napplanner")`.
`.managedKey(false)` turns this off, and `purple.managedKey()` returns the key IT set. `.proxy("http://proxy:8080")`
uses that proxy and `.proxy("none")` none; by default the SDK uses `HTTPS_PROXY` and `NO_PROXY`, then Java's own setting.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```java
String presetsKey = purple.protectedValue("presets_key"); // null until a key is active
Map<String, String> all = purple.protectedValues();
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```java
if (purple.hasFeature("export_pdf")) showExportButton();
List<String> codes = purple.features();
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `checkFeature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `hasFeature`.

```java
if (purple.checkFeature("export_pdf")) exportPdf();
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast. When the saved reply is more than a day old, it also starts one
quiet check with purple in the background (at most one an hour), without using up a launch.

```java
void save() {
    if (!purple.verify()) { showLicenseScreen(); return; }
}
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`antiDebug(true)` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `PurpleClient.debuggerAttached()` asks directly.

```java
PurpleClient purple = new PurpleClient(new PurpleOptions().productId("prod_...").publicKeys("YOUR_PUBLIC_KEY").appVersion("2.4.1").antiDebug(true));

if (!purple.checkpoint("export", "export_pdf")) { showLicenseWindow(); return; }
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before
the app does the work, it records the units with purple. purple counts them only while the key works and units are
left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the
count from the last signed reply is there offline too.

```java
UsageResult r = purple.recordUsage(1);
if (r.isOk()) exportVideo();
else if ("usage_limit".equals(r.getErrorCode())) showOutOfUnits(r.getMessage());
Long left = purple.usage().getLeft();
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```java
Bundle b = purple.bundle();
if (b != null) label.setText("Part of " + b.getName());
```

## Tamper and virtual machine checks

Each activation and check also sends a hash of the running app, so purple can spot patched copies. Choose on the
product in purple what happens to a modified copy: record it, stop sending it protected content, or refuse it (reason
`tampered`). On by default; `.integrityCheck(false)` turns it off.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. When the app runs with `java -jar`, that's the jar; otherwise pass yours with `.codeFile("/path/to/app.jar")`.
Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/app.jar" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default; `.vmCheck(false)` turns it off.

## Test

```sh
gradle check                                         # the shared vectors in ../testdata
PURPLE_FIXTURE=fixture.json gradle check             # plus the live tests against a local purple
```

See `../README.md` for how every purple SDK behaves. MIT License. Copyright (c) 2026 Fuse Labs.

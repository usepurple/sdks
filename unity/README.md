# purple for Unity

purple licensing for Unity games and apps sold outside the big stores: activate a key once, then let players play
offline with a signed reply the game checks itself. Trials, floating seats, launch-limited demos and update checks
too. Unity 2021.3 and later, Mono and IL2CPP, on Mac, Windows and Linux builds.

It's the same code as purple's .NET SDK (`UsePurple`), so a key behaves exactly as it does in every purple SDK.

## Install

In Unity, open Window, Package Manager, choose + and Add package from git URL, and paste:

```
https://github.com/usepurple/sdks.git?path=unity
```

Add `#1.0.0` to the end to stay on one version. Or add `"dev.usepurple.sdk"` with that URL to `Packages/manifest.json`.

## Use it

```csharp
using UsePurple;

var purple = new PurpleClient(new PurpleOptions {
    ProductId = "prod_...", PublicKeys = new[] { "YOUR_PUBLIC_KEY" },   // Settings, Developers, Signing keys
    AppVersion = Application.version });
var state = await purple.CheckAsync();       // at launch: online if possible, the saved signed reply if not
if (!state.Valid) licenseScreen.Show(state.Reason, state.Message);
```

`PurpleUnity.Options(productId, publicKey)` fills in the app version, the computer's name and a save file in
`Application.persistentDataPath`. The License check sample (Package Manager, Samples) shows a whole launch check.

- `await` in a MonoBehaviour comes back on the main thread, so you can update the UI right after.
- Floating keys check in on their own while the game runs. The `StateChanged` event comes from a background thread:
  store the state and act on it in `Update()`, rather than calling Unity from the event. Call `ReleaseAsync()` when the
  game quits.
- Copies sold on Steam or another store with its own licensing can skip purple's check there.
- Business deployment: IT can set the key for every computer (see `../README.md`), and `CheckAsync` activates it
  silently. On Windows the registry path is `HKLM\SOFTWARE\Policies\<Company Name>\<Product Name>`, from Player
  Settings; on a Mac, a configuration profile for the app's bundle identifier.

See `../README.md` for how every purple SDK behaves, and `../dotnet/README.md` for the whole API. MIT License.
Copyright (c) 2026 Fuse Labs.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```csharp
var presetsKey = client.ProtectedValue("presets_key"); // null until a key is active
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```csharp
if (client.HasFeature("export_pdf")) ShowExportButton();
var codes = client.Features();
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `CheckFeatureAsync` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `HasFeature`.

```csharp
if (await client.CheckFeatureAsync("export_pdf")) ExportPdf();
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `Verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast. When the saved reply is more than a day old, it also starts one
quiet check with purple in the background (at most one an hour), without using up a launch.

```csharp
void Save()
{
    if (!client.Verify()) { ShowLicenseWindow(); return; }
}
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`AntiDebug = true` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `PurpleClient.DebuggerAttached()` asks directly.

```csharp
if (!client.Checkpoint("export", "export_pdf")) { ShowLicenseWindow(); return; }
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

```csharp
var r = await client.RecordUsageAsync(1);
if (r.Ok) ExportVideo();
else if (r.ErrorCode == "usage_limit") ShowOutOfUnits(r.Message);
var left = client.Usage().Left;
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```csharp
var b = client.Bundle();
if (b != null) label.text = $"Part of {b.Name}";
```

## Tamper and virtual machine checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. Set `CodeFile` to your build's game code: `Path.Combine(Application.dataPath, "Managed", "Assembly-CSharp.dll")` for a Mono build, or `GameAssembly.dll` next to the game for an IL2CPP build on Windows.
Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/Assembly-CSharp.dll" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default; `VmCheck = false` turns it off.

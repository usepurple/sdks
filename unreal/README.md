# purple for Unreal Engine

purple licensing for Unreal Engine 5.3+ games and apps, in C++ or Blueprints: activation, offline play with signed
replies, free trials, floating seats and launch-limited demos. It's built on purple's C library, so a key gives the same
answers as in every purple SDK. Windows, Mac and Linux.

## Install

Copy the `Purple` folder into your project's `Plugins/` folder, then enable purple in Edit, Plugins (or add
`{ "Name": "Purple", "Enabled": true }` to your `.uproject`). Rebuild the project. To use it from C++, add `"Purple"` to
your module's `PublicDependencyModuleNames`.

## C++

```cpp
#include "PurpleSubsystem.h"

UPurpleSubsystem* Purple = GetGameInstance()->GetSubsystem<UPurpleSubsystem>();
Purple->Configure(TEXT("prod_..."), { TEXT("YOUR_PUBLIC_KEY") }, TEXT("2.4.0"));   // Settings, Developers, Signing keys
Purple->Check(FOnPurpleChecked::CreateUObject(this, &AMyGameMode::OnLicense));

void AMyGameMode::OnLicense(const FPurpleState& State)
{
    if (!State.bValid) ShowLicenseScreen(State.ReasonName, State.Message);
}
```

`Activate(Key, Done)`, `StartTrial(Done)`, `Release(Done)` and `Deactivate(Done)` work the same way; `Status()` answers
straight away from the saved reply. `Forget()` drops the key on this computer without telling purple.

## Blueprints

Call **Configure** (on the purple subsystem) once, then use the **Check License**, **Activate License**, **Start
Trial**, **Release Seat**, **Deactivate License** and **Check For Updates** nodes: each has a Done pin with the answer. Bind **On License
Changed** to hear about every change, including automatic check-ins.

## How it behaves

- Network calls run on a background thread; Done and On License Changed fire on the game thread.
- The saved reply lives in `Saved/purple-license.json`, so a player keeps playing offline until the reply's
  `ValidUntil`.
- Floating keys check in on their own while the game runs and give their seat back when the game quits.
- Copies sold on Steam or another store with its own licensing can skip purple's check there.
- Business deployment: IT can set the key for every computer (see `../README.md`), and Check activates it silently.
  On Windows the registry path is `HKLM\SOFTWARE\Policies\<Company Name>\<Project Name>`, from Project Settings,
  Description. Configure's Proxy input names a proxy, or `none` for none.

The C library inside (`Source/Purple/Private/purple_c`) is a copy of `../c`, refreshed for each release. See
`../README.md` for how every purple SDK behaves. MIT License. Copyright (c) 2026 Fuse Labs.

## Updates

```cpp
Purple->CheckForUpdates(FOnPurpleUpdateChecked::CreateUObject(this, &AMyGameMode::OnUpdate));

void AMyGameMode::OnUpdate(const FPurpleUpdate& Update)
{
    if (Update.bAvailable) ShowUpdateNotice(Update.Version, Update.PageUrl, Update.bCritical);
}
```

`SetBeta(true)` switches to the beta channel, saved on this computer; show that toggle only when `BetaAllowed()` is 1.
For an in-app download, `Url` is the file and `Sha256` its checksum to compare before installing it.

## Computers that never go online

`OfflineRequest()` gives this computer's activation request as text to save to a file. The player uploads it on their
customer page from any computer that's online and gets a license file back; pass its text to `ImportLicenseFile(Text)`,
which checks it and saves it like an online activation.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```cpp
const FString PresetsKey = GetGameInstance()->GetSubsystem<UPurpleSubsystem>()->ProtectedValue(TEXT("presets_key"));
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```cpp
if (UPurpleSubsystem::HasFeature(State, TEXT("export_pdf"))) ShowExportButton();
```

In Blueprints, use **Has Feature** with the state from Check. `State.Features` lists every code.

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `CheckFeature` (the **Check Feature** node in Blueprints) asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `HasFeature`.

```cpp
Purple->CheckFeature(TEXT("export_pdf"), FOnPurpleDone::CreateLambda([](bool bOk, const FString&) { if (bOk) ExportPdf(); }));
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `Verify` (the **Verify** node) from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's instant, and never touches the network. Check at launch, and from a
timer in long sessions, keeps the saved reply fresh.

```cpp
if (!Purple->Verify()) { ShowLicenseScreen(); return; }
```


## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the game picks about half of the names to also check that the game's signature is intact. A crack made for
one version misses the strict checks of the next, and Move the checkpoints now, on the product's Tamper checks page,
changes the set without a release. Pass `true` as Configure's last setting (`bAntiDebug`) and strict checkpoints also
fail while a debugger is attached. `DebuggerAttached()` asks directly, and both are Blueprint nodes.

```cpp
if (!Purple->Checkpoint(TEXT("export"), TEXT("export_pdf"))) { ShowLicenseWindow(); return; }
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

```cpp
Purple->RecordUsage(1, FOnPurpleUsage::CreateLambda([](const FPurpleUsage& U)
{
    if (U.bOk) ExportVideo();
}));
```

In Blueprints, use **Record Usage** and branch on Ok, or **Usage** for the count from the last reply.

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone. In Blueprints, use the Bundle node on the purple subsystem.

```cpp
const FPurpleBundle B = Purple->Bundle();
if (B.bFound) UE_LOG(LogTemp, Log, TEXT("Part of %s"), *B.Name);
```

## Tamper and virtual machine checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. It's a native binary, so the executable is the code and nothing extra is needed.
Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/your app" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default.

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
straight away from the saved reply.

## Blueprints

Call **Configure** (on the purple subsystem) once, then use the **Check License**, **Activate License**, **Start
Trial**, **Release Seat** and **Deactivate License** nodes: each has a Done pin with the answer. Bind **On License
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

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```cpp
const FString PresetsKey = GetGameInstance()->GetSubsystem<UPurpleSubsystem>()->ProtectedValue(TEXT("presets_key"));
```

## Tamper checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

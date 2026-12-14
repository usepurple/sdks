# UsePurple.Sdk (.NET)

purple licensing and updates for .NET apps: WinForms, WPF, Avalonia, MAUI and console. .NET Standard 2.0 and .NET 8,
no package dependencies (Ed25519 checking is built in).

```csharp
using UsePurple;

var purple = new PurpleClient(new PurpleOptions
{
    ProductId = "prod_...",                  // the product's page in the dashboard
    PublicKeys = new[] { "YOUR_PUBLIC_KEY" },        // Settings, Developers, Signing keys
    AppVersion = "2.4.1",
});

var s = await purple.CheckAsync();           // at launch: online, or the signed saved reply
if (!s.Valid) ShowLicenseWindow(s.Reason, s.Message);

var state = await purple.ActivateAsync(keyTextBox.Text);   // when the person enters their key

var u = await purple.CheckForUpdatesAsync();
betaCheckBox.Visible = u.BetaAllowed;
if (u.Available && u.Update!.Install == "in_app") await purple.DownloadUpdateAsync(u.Update, Path.Combine(Path.GetTempPath(), u.Update.File!.Filename));
```

Business deployment: IT can set the key for every computer (see `../README.md`), and `CheckAsync` activates it
silently. On Windows, set `Vendor` and `AppName` (the registry path IT uses: `HKLM\SOFTWARE\Policies\<Vendor>\<AppName>`);
on a Mac, `BundleId` if it isn't the app's own. `ManagedKey = false` turns this off, and `purple.ManagedKey()` returns
the key IT set. `Proxy = "http://proxy.corp:3128"` uses that proxy and `Proxy = "none"` none; by default .NET uses
`HTTPS_PROXY` and `NO_PROXY`, then the computer's own setting.

Tests: `cd tests/Purple.Tests && dotnet run -- ../../../testdata [fixture.json]`. See `../README.md`.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```csharp
var presetsKey = client.ProtectedValue("presets_key"); // null until a key is active
var all = client.ProtectedValues();
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```csharp
if (client.HasFeature("export_pdf")) ShowExportButton();
var codes = client.Features();
```

## Tamper checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

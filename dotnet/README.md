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

Tests: `cd tests/Purple.Tests && dotnet run -- ../../../testdata [fixture.json]`. See `../README.md`.

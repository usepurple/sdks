# purple for Go

purple licensing for Go apps and command-line tools on Mac, Windows and Linux: activate license keys, check them offline
with replies signed by your workspace's Ed25519 key, run free trials, share floating seats, activate computers that
never go online, and find updates. Go 1.21 and later, standard library only, and it behaves exactly like every other
purple SDK.

```sh
go get github.com/usepurple/sdks/go
```

```go
import purple "github.com/usepurple/sdks/go"

client, err := purple.New(purple.Options{
	ProductID:  "prod_...",
	PublicKeys: []string{"YOUR_PUBLIC_KEY"},
	AppVersion: "2.4.0",
})
if err != nil {
	log.Fatal(err)
}
defer client.Close()

state := client.Check(ctx)
if !state.Valid {
	showLicenseWindow(string(state.Reason), state.Message)
}

state = client.Activate(ctx, key)
if state.ErrorCode == "activation_limit" {
	showDevicesInUse()
}

check := client.CheckForUpdates(ctx, purple.UpdateOptions{})
if check.Available {
	err = client.DownloadUpdate(ctx, check.Update, "update.zip", func(got int64) { showProgress(got) })
}
```

Every call returns a `LicenseState`: `Valid`, `Reason` (`purple.ReasonNoLicense`, `purple.ReasonOfflineTooLong`...; the
string is the name every SDK uses), purple's `Message` to show, `Offline`, the signed `License`, `ValidUntil()` and
`ErrorCode`. An ordinary "no" (a wrong key, no network, an expired license) is a state, not an error; `New` returns an
error only for options it can't use.

- Every call that talks to purple takes a `context.Context`, so you can cancel it or give it a deadline.
- One `Client` is safe to use from many goroutines.
- The key and the last signed reply are saved in the user's app-data folder (`~/Library/Application Support/purple/`,
  `%APPDATA%\purple\`, `$XDG_CONFIG_HOME/purple/`), readable only by that user. Change it with
  `Store: purple.FileStore{Path: "..."}` or your own `Store`.
- Floating keys: the client checks in every `heartbeat_seconds` on its own while the app runs and calls
  `OnStateChange` when the answer changes. Call `Release(ctx)` when the app quits.
- Offline activation: `OfflineRequest()` gives the request file's text; `ImportLicenseFile(text)` opens the license
  file from the customer page.

## Business deployment

IT can set the key for every computer (see `../README.md`), and `Check` activates it silently. On Windows, set
`Vendor: "Sleepy Panda", AppName: "Nap Planner"` (the registry path IT uses:
`HKLM\SOFTWARE\Policies\Sleepy Panda\Nap Planner`); on a Mac, `BundleID: "com.sleepypanda.napplanner"`.
`DisableManagedKey: true` turns this off, and `client.ManagedKey()` returns the key IT set. `Proxy: "http://proxy:8080"`
uses that proxy and `Proxy: "none"` none; by default the SDK uses `HTTPS_PROXY` and `NO_PROXY`.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```go
presetsKey, ok := client.ProtectedValue("presets_key") // ok is false until a key is active
all := client.ProtectedValues()
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```go
if client.HasFeature("export_pdf") {
	showExportButton()
}
codes := client.Features()
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `CheckFeature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `HasFeature`.

```go
func exportPDF(ctx context.Context) {
	if !client.CheckFeature(ctx, "export_pdf") {
		showUpgrade()
		return
	}
	renderPDF()
}
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `Verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast. When the saved reply is more than a day old, it also starts one
quiet check with purple in the background (at most one an hour), without using up a launch.

```go
if !client.Verify() {
	showLicenseWindow()
	return
}
if !client.Verify("export_pdf") {
	showUpgrade()
	return
}
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`AntiDebug: true` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `purple.DebuggerAttached()` asks directly.

```go
client, _ := purple.New(purple.Options{ProductID: "prod_...", PublicKeys: []string{"YOUR_PUBLIC_KEY"}, AppVersion: "2.4.1", AntiDebug: true})

if !client.Checkpoint("export", "export_pdf") {
	showLicenseWindow()
	return
}
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before
the app does the work, it records the units with purple. purple counts them only while the key works and units are
left, so do the work only when the result is OK. A negative amount gives units back. Recording needs the internet; the
count from the last signed reply is there offline too.

```go
r, err := client.RecordUsage(ctx, 1)
if err == nil && r.OK {
	exportVideo()
} else if r.ErrorCode == "usage_limit" {
	showOutOfUnits(r.Message)
}
left := client.Usage().Left
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```go
if b := client.Bundle(); b != nil {
	fmt.Println("Part of", b.Name)
}
```

## Tamper and virtual machine checks

Each activation and check also sends a hash of the running program, so purple can spot patched copies. Choose on the
product in purple what happens to a modified copy: record it, stop sending it protected content, or refuse it (reason
`tampered`). On by default; `DisableIntegrityCheck: true` turns it off.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. For a Go program that's the program itself, so nothing else is needed.
Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/your app" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default; `DisableVMCheck: true` turns it off.

## Test

```sh
go test ./...                                   # the shared vectors in ../testdata
PURPLE_FIXTURE=fixture.json go test ./...       # plus the live tests against a local purple
```

See `../README.md` for how every purple SDK behaves. MIT License. Copyright (c) 2026 Fuse Labs.

# @usepurple/sdk

purple licensing and updates for Electron and Node apps. No dependencies; Node 18 or later.

```js
import { Purple, FileStore } from "@usepurple/sdk";

const purple = new Purple({
  productId: "prod_...",              // the product's page in the dashboard
  publicKeys: ["YOUR_PUBLIC_KEY"],            // Settings, Developers, Signing keys
  appVersion: app.getVersion(),
  store: new FileStore(join(app.getPath("userData"), "license.json")), // Electron: keep it with the app's data
});

// When the person enters their key:
const s = await purple.activate(key);
if (!s.valid) showError(s.message);

// At launch: online when possible, the signed saved reply when not.
const now = await purple.check();
if (!now.valid) openLicenseWindow(now.reason, now.message);

// Updates, with the app's own Beta toggle:
betaCheckbox.hidden = !(await purple.checkForUpdates()).betaAllowed;
purple.beta = betaCheckbox.checked;
const u = await purple.checkForUpdates();
if (u.available && u.update.install === "in_app") await purple.downloadUpdate(u.update, join(tmp, u.update.file.filename));
else if (u.available) shell.openExternal(u.update.pageUrl);
```

## Business deployment

IT can set the key for every computer (see `../README.md`), and `check()` activates it silently. On Windows, pass
`vendor` and `appName` (the registry path IT uses: `HKLM\SOFTWARE\Policies\<vendor>\<appName>`); on a Mac, `bundleId`
if it isn't the app's own. `managedKey: false` turns this off, and `purple.managedKey()` returns the key IT set.
`proxy: "http://proxy.corp:3128"` uses that proxy and `proxy: false` none; by default the SDK uses `HTTPS_PROXY` and
`NO_PROXY`, then the computer's own setting.

Run the main process side (`check`, `activate`) in Electron's main process, not a renderer. `npm test` runs the tests;
see `../README.md` for how every purple SDK behaves.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```js
const presetsKey = purple.protectedValue("presets_key"); // null until a key is active
const all = purple.protectedValues();
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```js
if (purple.hasFeature("export_pdf")) showExportButton();
const codes = purple.features();
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `checkFeature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `hasFeature`.

```js
async function exportPdf() {
  if (!(await purple.checkFeature("export_pdf"))) return showUpgrade();
  renderPdf();
}
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast. When the saved reply is more than a day old, it also starts one
quiet check with purple in the background (at most one an hour), without using up a launch.

```js
if (!purple.verify()) return showLicenseWindow();
if (!purple.verify("export_pdf")) return showUpgrade();
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`antiDebug: true` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `debuggerAttached()` asks directly.

```js
const purple = new Purple({ productId: "prod_...", publicKeys: ["YOUR_PUBLIC_KEY"], appVersion: "2.4.1", antiDebug: true });

if (!purple.checkpoint("export", "export_pdf")) return showLicenseWindow();
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

```ts
const r = await purple.recordUsage(1);
if (r.ok) exportVideo();
else if (r.errorCode === "usage_limit") showOutOfUnits(r.message);
const { used, left, resetsAt } = purple.usage();
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```ts
const b = purple.bundle();
if (b) label.textContent = `Part of ${b.name}`;
```

## Tamper and virtual machine checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. In an
Electron app that's `resources/app.asar`, found on its own; for anything else, point `codeFile` at the file that holds
your code. Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "dist/mac/My App.app" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default; `vmCheck: false` turns it off.

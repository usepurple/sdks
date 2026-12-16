# usepurple

purple licensing for Python apps and tools (Qt, Tk, wxPython and command-line tools, including ones you ship with
PyInstaller, Briefcase or Nuitka): activate license keys, check them offline with replies signed by your workspace's
Ed25519 key, run free trials, share floating seats, activate computers that never go online, and find updates. Python
3.9 and later, typed, with no required dependencies. It behaves exactly like every other purple SDK.

```sh
pip install usepurple            # or usepurple[fast] to check signatures with the cryptography package
```

```python
from usepurple import Purple

purple = Purple(product_id="prod_...", public_keys=["YOUR_PUBLIC_KEY"],   # Settings, Developers, Signing keys
                app_version="2.4.0")
state = purple.check()                       # at launch: online if possible, the saved reply if not
if not state.valid:
    show_license_window(state.reason, state.message)

# When the person enters a key:
state = purple.activate(key)
if state.error_code == "activation_limit":
    ...                                      # every device is in use

# Updates:
check = purple.check_for_updates()
if check.available and check.update and check.update.file:
    purple.download_update(check.update, "/tmp/update.zip")
```

Every call returns a `LicenseState`: `valid`, `reason` (a `Reason`, which is also a string like `"no_license"`),
purple's `message` to show, `offline`, the signed `license`, `valid_until` and `error_code`. Nothing raises for an
ordinary "no" (a wrong key, no network, an expired license); the constructor raises only for a config it can't use.

- Calls block, so run them off your UI thread (a `QThread`, `threading.Thread` or `asyncio.to_thread`).
- The key and the last signed reply are saved in the user's app-data folder (`~/Library/Application Support/purple/`,
  `%APPDATA%\purple\`, `$XDG_CONFIG_HOME/purple/`). Pass `store_path=` or your own `store=` to change it.
- Floating keys: call `check()` every `state.license.heartbeat_seconds` while the app runs, and `release()` when it quits.
- Offline activation: `offline_request()` gives the request file's text; `import_license_file(text)` opens the license
  file from the customer page.

## Business deployment

IT can set the key for every computer (see `../README.md`), and `check()` activates it silently. On Windows, pass
`vendor=` and `app_name=` (the registry path IT uses: `HKLM\SOFTWARE\Policies\<vendor>\<app_name>`); on a Mac,
`bundle_id=`. `managed_key=False` turns this off, and `purple.managed_key()` returns the key IT set.
`proxy="http://proxy.corp:3128"` uses that proxy and `proxy=False` none; by default the SDK uses `HTTPS_PROXY` and
`NO_PROXY`, then the computer's own setting.

## Test

```sh
python -m unittest discover -s tests                                   # the shared vectors in ../testdata
PURPLE_FIXTURE=fixture.json python -m unittest discover -s tests       # plus the live tests against a local purple
```

See `../README.md` for how every purple SDK behaves. MIT License. Copyright (c) 2026 Fuse Labs.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```python
presets_key = purple.protected_value("presets_key")  # None until a key is active
all_values = purple.protected_values()
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```python
if purple.has_feature("export_pdf"):
    show_export_button()
codes = purple.features()
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `check_feature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `has_feature`.

```python
def export_pdf():
    if not purple.check_feature("export_pdf"):
        return show_upgrade()
    render_pdf()
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast. When the saved reply is more than a day old, it also starts one
quiet check with purple in the background (at most one an hour), without using up a launch.

```python
if not purple.verify():
    return show_license_window()
if not purple.verify("export_pdf"):
    return show_upgrade()
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`anti_debug=True` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `usepurple.debugger_attached()` asks directly.

```python
purple = Purple("prod_...", ["YOUR_PUBLIC_KEY"], "2.4.1", anti_debug=True)

if not purple.checkpoint("export", "export_pdf"):
    show_license_window()
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

```python
r = purple.record_usage(1)
if r.ok:
    export_video()
elif r.error_code == "usage_limit":
    show_out_of_units(r.message)
left = purple.usage().left
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```python
b = purple.bundle()
if b:
    print(f"Part of {b.name}")
```

## Tamper and virtual machine checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

The report also carries the SHA-256 of the app's code, so a copy that was changed and signed again is caught too. For a frozen app (PyInstaller and the like) that's the executable; for a script, the main script. If your code lives in another file, pass it as `code_file`.
Turn on "Only official builds" on the product in purple, then register each release after you sign it:

```sh
npx @usepurple/cli builds add 2.4.1 "path/to/your app" --product prd_...
```

A copy whose code matches none of that version's official builds counts as modified. A version with no official builds
listed is never flagged this way, so forgetting a release locks nobody out.

Each activation and check also says whether the app is running in a virtual machine (VMware, VirtualBox, Parallels,
Hyper-V, QEMU and others). In purple, a tier or a single key can allow any number of virtual machines, a set number,
or none (reason `vm_limit`). Nothing is sent from a physical computer, and WSL 2 counts as a virtual machine.
On by default; `vm_check=False` turns it off.

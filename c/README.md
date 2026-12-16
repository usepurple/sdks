# libpurple (C)

purple licensing and updates for C, C++ and anything with a C FFI. C99; needs libcurl. Ed25519 checking comes from
Monocypher (vendored, public domain / BSD), SHA-2 and JSON are built in.

```sh
make            # libpurple.a  (or: cmake -B build && cmake --build build)
make test       # the shared vectors; PURPLE_FIXTURE=fixture.json also runs the live tests
```

```c
#include "purple.h"
const char *keys[] = { "YOUR_PUBLIC_KEY" };    /* Settings, Developers, Signing keys */
purple_config cfg = { .product_id = "prod_...", .public_keys = keys, .public_key_count = 1, .app_version = "2.4.1" };
char err[256];
purple_t *p = purple_new(&cfg, err, sizeof err);

purple_state s = purple_check(p);      /* at launch: online, or the signed saved reply */
if (!s.valid) printf("%s: %s\n", purple_reason_name(s.reason), s.message);

purple_update u = purple_check_for_updates(p, -1, NULL, NULL);
if (u.available && u.url[0]) purple_download_update(p, &u, "/tmp/update.bin", err, sizeof err);
purple_update_free(&u);
purple_free(p);
```

Business deployment: IT can set the key for every computer (see `../README.md`), and `purple_check` activates it
silently. On Windows, set `cfg.vendor` and `cfg.app_name` (the registry path IT uses:
`HKLM\SOFTWARE\Policies\<vendor>\<app_name>`); on a Mac, `cfg.bundle_id` if it isn't the app's own.
`cfg.managed_key_off = 1` turns this off, and `purple_managed_key` returns the key IT set. `cfg.proxy` names a proxy, or
`"none"` for none; by default libcurl uses `HTTPS_PROXY` and `NO_PROXY`, then the SDK uses the computer's own setting.

Link with `-lcurl`; on macOS also `-framework IOKit -framework CoreFoundation -framework CFNetwork -framework Security`; on Windows `advapi32`.
A `purple_t` is not thread-safe. See `../README.md` for how every purple SDK behaves.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```c
char value[1024];
if (purple_protected_value(p, "presets_key", value, sizeof value) > 0) { /* use it */ }
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly. `purple_features` writes every code, one per line, and returns -1 if the
buffer is too small.

```c
purple_state s = purple_status(p);
if (purple_has_feature(&s, "export_pdf")) show_export_button();
char codes[1024];
long n = purple_features(&s, codes, sizeof codes);
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `purple_check_feature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `purple_has_feature`.

```c
if (purple_check_feature(p, "export_pdf")) export_pdf();
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `purple_verify` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast, and never touches the network. Calling `purple_check` at launch,
and from a timer in long sessions, keeps the saved reply fresh.

```c
void on_save(void) {
    if (!purple_verify(p, NULL)) { show_license_window(NULL); return; }
}
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`anti_debug = 1` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `purple_debugger_attached()` asks directly.

```c
cfg.anti_debug = 1;

void on_export(void) {
    if (!purple_checkpoint(p, "export", "export_pdf")) { show_license_window(NULL); return; }
}
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too. `left` is -1 when there's no limit, and `purple_usage_of(&state)` reads the count without the network.

```c
purple_usage u = purple_record_usage(p, 1);
if (u.ok) export_video();
else if (strcmp(u.error_code, "usage_limit") == 0) show_out_of_units(u.message);
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```c
purple_state s = purple_status(p);
purple_bundle b = purple_bundle_of(&s);
if (b.found) printf("Part of %s\n", b.name);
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
On by default; `vm_check_off = 1` turns it off.

## Signature self-check (macOS)

The self-check refuses a modified copy offline, at launch: an unsigned or ad hoc signed app, one signed by another
team, or one whose signature no longer holds up. Give it your Apple Team ID (Apple Developer, Membership details). It's
off until you do. It uses Apple's Security framework, so link `-framework Security` on macOS.

```c
purple_config cfg = { .product_id = "prod_...", .public_keys = keys, .public_key_count = 1, .app_version = "2.4.1",
                      .self_check_team_id = "A1B2C3D4E5" };
```

With it on, every license call answers `valid = 0` with reason `PURPLE_TAMPERED` without going online, and
`purple_record_usage` answers with the error code `tampered`. Set `self_check_thorough = 1` to also check every file in
the bundle, nested frameworks included, which takes longer on a large app.

The same check works with no license at all, for a build that doesn't use purple licensing, like a Setapp build:

```c
purple_signature sig = purple_check_signature("A1B2C3D4E5", 0);
if (!sig.ok) show_damaged_copy_alert(purple_signature_problem_name(sig.problem));

purple_require_signature("A1B2C3D4E5", 0);
```

`sig.problem` is `PURPLE_SIGNATURE_UNSIGNED`, `AD_HOC`, `WRONG_TEAM`, `INVALID` or `UNREADABLE`, and `sig.team_id` is the
Team ID the app is signed with. `purple_require_signature` quits the app at once when the check fails. On Windows and
Linux the check isn't run: it passes with `PURPLE_SIGNATURE_NOT_CHECKED`. Nothing is sent and nothing on the computer is
changed. Debug builds signed to run locally are ad hoc, so turn it on for release builds only.

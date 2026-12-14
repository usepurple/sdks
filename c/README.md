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

Link with `-lcurl`; on macOS also `-framework IOKit -framework CoreFoundation -framework CFNetwork`; on Windows `advapi32`.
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
if (purple_has_feature(p, "export_pdf")) show_export_button();
char codes[1024];
long n = purple_features(p, codes, sizeof codes);
```

## Tamper checks

Each activation and check also says whether this app's code signature is intact and who signed it, so purple can spot
patched copies. Set your Apple Team ID and Windows publisher on the product in purple, and choose what happens to a
modified copy: record it, stop sending it protected content, or refuse it (reason `tampered`). On by default.

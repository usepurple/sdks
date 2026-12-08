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

Link with `-lcurl`; on macOS also `-framework IOKit -framework CoreFoundation`; on Windows `advapi32`.
A `purple_t` is not thread-safe. See `../README.md` for how every purple SDK behaves.

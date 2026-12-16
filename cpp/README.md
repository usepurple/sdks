# purple for C++

purple licensing and updates for C++17 apps and plugins (Qt, JUCE, wxWidgets or your own framework): activation,
signed offline checks, trials, floating seats, offline activation and update checks. It's a header-only layer over
purple's C library (`../c`), so a key behaves exactly as it does in every purple SDK.

- RAII: a `purple::Client` frees itself, and moves but doesn't copy.
- `std::string` and `std::optional` instead of buffers.
- No exceptions: every call returns a value you check, so it fits code built with `-fno-exceptions`.

## Add it

**CMake, from source:**

```cmake
add_subdirectory(path/to/sdks/cpp)   # from github.com/usepurple/sdks
target_link_libraries(my_app PRIVATE purple::purple)
```

**Installed, or through Conan or vcpkg:**

```cmake
find_package(purple CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE purple::purple)
```

- Install: `cmake -S cpp -B build && cmake --build build && cmake --install build --prefix /your/prefix`
- Conan 2: `conan create cpp`, then `requires = "purple/1.0.0"`
- vcpkg: `vcpkg install purple --overlay-ports=cpp/vcpkg`

It needs libcurl (the package finds it; on Linux install `libcurl4-openssl-dev` or your distribution's equivalent).

## Use it

```cpp
#include <purple/purple.hpp>

purple::Config config;
config.product_id = "prod_...";
config.public_keys = { "YOUR_PUBLIC_KEY" };   // Settings, Developers, Signing keys
config.app_version = "2.4.0";
purple::Client client(config);

auto state = client.check();                   // at launch: online, or the signed saved reply
if (!state.valid) showLicenseWindow(state.reason, state.message);

// When the person enters a key:
state = client.activate(key);
if (!state.valid && state.error_code == "activation_limit") { /* every device is in use */ }

// Updates:
auto u = client.check_for_updates();
if (u.ok && u.update && u.update->url) client.download_update(*u.update, "/tmp/update.zip");
```

`purple::reason_name(state.reason)` gives the reason as every SDK writes it (`"no_license"`, `"offline_too_long"`, ...).
If the config isn't usable (no public key, say), `client.ok()` is false, `client.error()` says why, and every call
answers `valid == false` with that message.

Floating keys: while the app runs, call `client.check()` every `*state.heartbeat_seconds` from a timer (off the UI or
audio thread), and `client.release()` when it quits.

A `Client` is not thread-safe: use it from one thread, or lock around calls. For plugins, check when the plugin loads,
off the audio thread, and keep the answer for the session.

## Business deployment

IT can set the key for every computer (see `../README.md`), and `check()` activates it silently. On Windows, set
`config.vendor` and `config.app_name` (the registry path IT uses: `HKLM\SOFTWARE\Policies\<vendor>\<app_name>`); on a
Mac, `config.bundle_id` if it isn't the app's own. `config.managed_key = false` turns this off, and
`client.managed_key()` returns the key IT set. `config.proxy` names a proxy, or `"none"` for none; by default the SDK
uses `HTTPS_PROXY` and `NO_PROXY`, then the computer's own setting.

## Test

```sh
cmake -S . -B build && cmake --build build && ./build/purple_cpp_test ../testdata
```

`PURPLE_FIXTURE=fixture.json` also runs the live tests against a local purple. See `../README.md` for how every purple
SDK behaves.

## Protected content

Values you keep in purple (Products, Protected content) instead of inside the app, sent only to activated copies and
sealed for that computer. A copy patched to say it's activated gets nothing to open. Lilac plan and up.

```cpp
if (auto presets_key = client.protected_value("presets_key")) { /* use *presets_key */ }
```

## Features per tier

Features a key unlocks, set per tier in purple (each product's Features) plus any extras on a license. True only
while the license is valid and includes the code, offline too. Codes are matched exactly.

```cpp
if (state.has_feature("export_pdf")) show_export_button();
for (const auto& code : state.features) log_feature(code);
```

For a premium feature, check at the moment it's used rather than once at launch, so skipping the launch check unlocks
nothing. `check_feature` asks purple right then with a fresh one-time code that purple signs back into its reply, so an
old reply played back doesn't count. It doesn't use up a launch. When purple can't be reached, the saved reply decides,
just like `has_feature`.

```cpp
if (client.check_feature("export_pdf")) export_pdf();
```

## Checks in many places

A crack that patches one launch check unlocks an app that checks only once. Call `verify()` from several places that
matter (opening a document, saving, exporting), with a feature code where one applies. Each call checks the saved
signed reply again from scratch, offline, so it's fast, and never touches the network. Calling `check()` at launch,
and from a timer in long sessions, keeps the saved reply fresh.

```cpp
void on_save() {
    if (!client.verify()) return show_license_window();
}
```

## Checkpoints and debuggers

A checkpoint is a check like the one above that also moves with every release. Give each one its own name. Each
version of the app picks about half of the names to also check that the app's signature is intact and, with
`config.anti_debug = true` on, that no debugger is attached. A crack made for one version misses the strict checks of the next, and
Move the checkpoints now, on the product's Tamper checks page, changes the set without a release. `purple::debugger_attached()` asks directly.

```cpp
config.anti_debug = true;

void on_export() {
    if (!client.checkpoint("export", "export_pdf")) return show_license_window();
}
```

## Usage-based licenses

A tier can give each key a number of units, such as exports, minutes or credits, per month, per year or in total. Before the app does the work, it records the units with purple. purple counts them only while the key works and units are left, so do the work only when the result is ok. A negative amount gives units back. Recording needs the internet; the count from the last signed reply is there offline too.

```cpp
auto u = client.record_usage(1);
if (u) export_video();
else if (u.error_code == "usage_limit") show_out_of_units(u.message);
auto left = client.usage().left;
```

## Bundles

A bundle key unlocks several of your apps with one key. Nothing changes in your app: it activates the key with its own product ID, and purple counts its devices apart from the other apps in the bundle. The tier, features and device count your app sees are its own. To show which bundle the key came from, read the bundle; it's empty for a key made for this app alone.

```cpp
if (auto b = client.bundle()) std::cout << "Part of " << b->name << "\n";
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
On by default; `vm_check = false` turns it off.

## Signature self-check (macOS)

The self-check refuses a modified copy offline, at launch: an unsigned or ad hoc signed app, one signed by another
team, or one whose signature no longer holds up. Give it your Apple Team ID (Apple Developer, Membership details). It's
off until you do.

```cpp
config.self_check_team_id = "A1B2C3D4E5";
config.self_check_thorough = false;
```

With it on, every license call answers `valid == false` with `Reason::Tampered` without going online. `self_check_thorough`
also checks every file in the bundle, nested frameworks included, which takes longer on a large app.

The same check works with no license at all, for a build that doesn't use purple licensing, like a Setapp build:

```cpp
auto sig = purple::check_signature("A1B2C3D4E5");
if (!sig.ok) showDamagedCopyAlert(sig.problem);

purple::require_signature("A1B2C3D4E5");
```

`sig.problem` is `unsigned`, `ad_hoc`, `wrong_team`, `invalid` or `unreadable`, and `sig.team_id` is the Team ID the app is
signed with. `require_signature` quits the app at once when the check fails. On Windows and Linux the check isn't run
and passes with `not_checked`. Nothing is sent and nothing on the computer is changed. Debug builds signed to run
locally are ad hoc, so turn it on for release builds only.

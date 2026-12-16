# purple CLI and GitHub Action

Upload your app's builds to [purple](https://usepurple.dev) and publish the update from CI, so every release reaches
your customers' apps without a trip to the dashboard. Node 18.17+, no dependencies. MIT licensed.

## GitHub Actions

```yaml
- uses: usepurple/sdks/cli@1.0.0
  with:
    api-key: ${{ secrets.PURPLE_API_KEY }}
    product: prd_...
    version: ${{ github.ref_name }}
    files: |
      dist/MyApp-*.dmg
      dist/MyApp-*.exe
    notes-file: CHANGELOG.md
    publish: true
```

Inputs: `api-key`, `product`, `version`, `channel` (stable or beta), `build`, `notes`, `notes-file`, `files` and
`links` (one a line), `replace`, `publish`, `rollout` (1 to 100) and `api-base`. Outputs: `release-id` and `status`.

## Anywhere else

```sh
export PURPLE_API_KEY=pk_live_...
npx @usepurple/cli release 2.4.1 --product prd_... --file "dist/MyApp-*.dmg" --file dist/MyApp-2.4.1.exe --publish
```

Run `npx @usepurple/cli --help` for every option. Each one can also come from an environment variable, like
`PURPLE_PRODUCT` or `PURPLE_FILES`.

## What it does

1. Finds the release with that version and channel, or makes it as a draft.
2. Uploads each `--file` to purple's storage in parts and checks its SHA-256 (Lilac and up), and adds each `--link`
   to a build you host yourself (every plan).
3. With `--publish`, publishes it, to every device or to a `--rollout` share first.

Running it again for the same version adds to that release, so each platform's job in a build matrix can upload its
own file. A file already on the release for the same platform and architecture stops the run, unless you pass
`--replace`.

The platform and architecture come from the file name: `.dmg`, `.pkg` and `mac` mean Mac; `.exe`, `.msi` and `win`
mean Windows; `.AppImage`, `.deb`, `.rpm` and `linux` mean Linux; `arm64`, `x64`, `x86` and `universal` name the
architecture. Name them yourself when a file name doesn't say:

```sh
--file "dist/MyApp.zip, platform=mac, arch=arm64, min_os=13.0"
--link "https://cdn.example.com/MyApp.AppImage, platform=linux, arch=x64, sha256=..."
```

For Sparkle, add `ed_signature=...` to a Mac file's spec.

Use an API key from purple: open Developers and press Create API key.

## Checkpoints and random names

`purple checkpoints` shows which of your checkpoint names run the strict checks in a version, so you can make sure each
release has a few. It reads the product's seed with your API key, or takes it with `--seed`:

```sh
npx @usepurple/cli checkpoints 2.4.1 export save print sync --product prd_...
```

`purple names` writes a C header that renames every function in the C SDK to a random name, so a cracker can't find the
licensing code by its symbols. Make a new one for each release and build the SDK and your app with it:

```sh
cd sdks/c
npx @usepurple/cli names include/purple.h src/purple_internal.h src/purple.c src/purple_util.c \
  vendor/monocypher/monocypher.h --out purple_names.h
cc -include purple_names.h ...
```

With MSVC, use `/FI purple_names.h` instead of `-include`.

## Protect a build

`purple protect` runs a proven, free obfuscator on your finished build, with settings that keep purple working, then
tells you if any telltale licensing text is still readable in it. Run it before you sign, and sign the protected build.

```sh
npx @usepurple/cli protect dist --for electron
npx @usepurple/cli protect bin/Release/net8.0/MyApp.dll
npx @usepurple/cli protect build/libs/myapp.jar --main com.example.Main
npx @usepurple/cli protect main.py
```

| Build | Tool | Install once |
| --- | --- | --- |
| Node and Electron (`--for node` or `electron`): a `.js`, `.cjs` or `.mjs` file, or a folder | javascript-obfuscator | Nothing, it's fetched with npx |
| .NET and Unity (Mono builds) (`--for dotnet`): a `.dll` or `.exe` | Obfuscar | `dotnet tool install --global Obfuscar.GlobalTool` |
| Java (`--for java`): a `.jar` | ProGuard | From its GitHub releases, or `brew install proguard` |
| Python (`--for python`): the main `.py` file | Nuitka | `python -m pip install nuitka` (on Linux, also `patchelf`) |

The protected build goes beside the original with `-protected` in its name, or where `--out` says. Each tool leaves
purple's own names alone (the `UsePurple` namespace, `dev.usepurple` classes, JSON field names), so licensing keeps
working. Android apps don't need this: R8 runs in every release build, and purple's library brings its own rules. For
Swift, C and C++, strip symbols and use `purple names`.

Guide: [usepurple.dev/docs/guides/ci-uploads](https://usepurple.dev/docs/guides/ci-uploads/).

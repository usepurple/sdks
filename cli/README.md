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

Guide: [usepurple.dev/docs/guides/ci-uploads](https://usepurple.dev/docs/guides/ci-uploads/).

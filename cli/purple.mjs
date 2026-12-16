import { createHash, randomBytes } from "node:crypto";
import { open, readdir, readFile, stat, appendFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { protect } from "./protect.mjs";

export const VERSION = "1.3.0";
export const DEFAULT_BASE = "https://api.usepurple.dev";

const HELP = `purple ${VERSION}

Upload builds to purple and publish the release, from CI or your own computer.

Usage:
  purple release <version> --product <id> [options]
  purple builds add <version> <app> [<app>...] --product <id> [--os <system>] [--label <text>]
  purple checkpoints <version> <name> [<name>...] --product <id> [--seed <seed>]
  purple names <file> [<file>...] [--out <file>]
  purple protect <build> --for <kind> [--out <path>] [--main <class>]

Options:
  --product <id>        The product's ID, from its page in the dashboard.
  --channel <name>      stable (the default) or beta.
  --build <number>      Your build number, if you use one.
  --notes <text>        Release notes in Markdown.
  --notes-file <path>   Read the release notes from a file.
  --file <spec>         A build to upload to purple's storage (Lilac and up). Repeat for each file.
  --link <spec>         A build you host yourself, by its https address (every plan). Repeat for each.
  --replace             Replace a file already on the release for the same platform and architecture.
  --publish             Publish the release once the files are up.
  --rollout <percent>   With --publish: offer it to this share of devices first, 1 to 100.
  --api <address>       The API address. Defaults to ${DEFAULT_BASE}.
  --help, --version

builds add registers signed builds as official, for the product's "Only official builds" tamper
check. Give the finished app: a Mac .app bundle, a Windows .exe, an Electron app's folder or
app.asar, or any file that holds your code. Run it after signing, since signing changes the bytes.
  --os <system>         mac, windows, linux, android or any. Guessed from the app when left out.
  --label <text>        A note shown with the build, like "Apple silicon".

checkpoints shows which of your checkpoint names run the strict checks in a version. Without
--seed, the product's current seed is read with PURPLE_API_KEY, or none is used.

names writes a C header that gives every purple function in the files you name a random name, so
a cracker can't find the licensing code by its symbols. Give it the C SDK's headers and sources
(include/purple.h, src/purple_internal.h, src/purple.c, src/purple_util.c and
vendor/monocypher/monocypher.h), then compile the SDK and your app with it: -include purple_names.h
(GCC and Clang) or /FI purple_names.h (MSVC). Make a new one each release.
  --out <file>          Where to write it. Defaults to the screen.

protect runs a proven obfuscator on your finished build, with settings that keep purple working:
  --for <kind>          node or electron (a .js file or a folder, with javascript-obfuscator), dotnet
                        (a .dll or .exe, with Obfuscar), java (a .jar, with ProGuard) or python (the
                        main .py file, compiled with Nuitka). Guessed from the file when left out.
  --out <path>          Where the protected build goes. Defaults to a -protected copy beside it.
  --main <class>        java: your main class, so it keeps its name.
It protects before signing: sign and notarize the protected build, not the original.

A spec is a path or address, then optional settings, separated by commas:
  dist/MyApp-2.4.1.dmg
  "dist/MyApp-*.exe, arch=x64"
  "https://cdn.example.com/MyApp.AppImage, platform=linux, arch=x64, sha256=..."
Settings: platform (mac, windows, linux, wordpress or any), arch (universal, arm64, x64, x86 or any),
min_os, ed_signature (Sparkle), and for links size and sha256. Platform and architecture are
guessed from the file name when you leave them out.

Your API key goes in PURPLE_API_KEY. Every option can also come from the environment:
PURPLE_PRODUCT, PURPLE_VERSION, PURPLE_CHANNEL, PURPLE_BUILD, PURPLE_NOTES, PURPLE_NOTES_FILE,
PURPLE_FILES and PURPLE_LINKS (one spec a line), PURPLE_REPLACE, PURPLE_PUBLISH, PURPLE_ROLLOUT
and PURPLE_API_BASE.`;

const truthy = (v) => /^(1|true|yes|on)$/i.test(String(v ?? "").trim());
const lines = (v) => String(v ?? "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

const KNOWN = ["product", "channel", "build", "notes", "notes-file", "file", "link", "rollout", "api", "publish", "replace", "help", "version", "os", "label", "seed", "out", "for", "main"];

export function parseArgs(argv, env = {}) {
  const o = { files: [], links: [] };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    const name = eq > 0 ? a.slice(2, eq) : a.startsWith("--") ? a.slice(2) : null;
    if (name === null) { rest.push(a); continue; }
    if (!KNOWN.includes(name)) throw new Error(`Unknown option --${name}. Run purple --help.`);
    const flag = ["publish", "replace", "help", "version"].includes(name);
    const value = flag ? (eq > 0 ? a.slice(eq + 1) : "true") : eq > 0 ? a.slice(eq + 1) : argv[++i];
    if (!flag && value === undefined) throw new Error(`--${name} needs a value.`);
    switch (name) {
      case "product": o.product = value; break;
      case "channel": o.channel = value; break;
      case "build": o.build = value; break;
      case "notes": o.notes = value; break;
      case "notes-file": o.notesFile = value; break;
      case "file": o.files.push(value); break;
      case "link": o.links.push(value); break;
      case "rollout": o.rollout = value; break;
      case "api": o.api = value; break;
      case "publish": o.publish = truthy(value); break;
      case "replace": o.replace = truthy(value); break;
      case "help": o.help = true; break;
      case "version": o.showVersion = true; break;
      case "os": o.os = value; break;
      case "label": o.label = value; break;
      case "seed": o.seed = value; break;
      case "out": o.out = value; break;
      case "for": o.kind = value; break;
      case "main": o.main = value; break;
      default: throw new Error(`Unknown option --${name}. Run purple --help.`);
    }
  }
  o.command = rest[0];
  if (o.command === "builds") {
    o.sub = rest[1];
    o.version = rest[2] ?? env.PURPLE_VERSION;
    o.paths = rest.slice(3);
  } else if (o.command === "checkpoints") {
    o.version = rest[1] ?? env.PURPLE_VERSION;
    o.names = rest.slice(2);
  } else if (o.command === "names" || o.command === "protect") {
    o.paths = rest.slice(1);
  } else {
    o.version = rest[1] ?? env.PURPLE_VERSION;
    if (rest.length > 2) throw new Error(`Unexpected ${rest.slice(2).join(" ")}. Put each file after --file.`);
  }
  o.product ??= env.PURPLE_PRODUCT;
  o.channel ??= env.PURPLE_CHANNEL || "stable";
  o.build ??= env.PURPLE_BUILD || undefined;
  o.notes ??= env.PURPLE_NOTES || undefined;
  o.notesFile ??= env.PURPLE_NOTES_FILE || undefined;
  o.rollout ??= env.PURPLE_ROLLOUT || undefined;
  o.api ??= env.PURPLE_API_BASE || DEFAULT_BASE;
  o.publish ??= truthy(env.PURPLE_PUBLISH);
  o.replace ??= truthy(env.PURPLE_REPLACE);
  o.files.push(...lines(env.PURPLE_FILES));
  o.links.push(...lines(env.PURPLE_LINKS));
  o.apiKey = env.PURPLE_API_KEY;
  return o;
}

export function parseSpec(spec) {
  const parts = String(spec).split(",").map((s) => s.trim());
  const target = parts.shift();
  if (!target) throw new Error(`"${spec}" has no file.`);
  const opts = {};
  for (const p of parts.filter(Boolean)) {
    const i = p.indexOf("=");
    if (i < 1) throw new Error(`"${p}" in "${spec}" should look like name=value.`);
    const k = p.slice(0, i).trim().toLowerCase().replace(/-/g, "_");
    if (!["platform", "arch", "min_os", "ed_signature", "size", "sha256", "filename"].includes(k)) throw new Error(`Unknown setting "${k}" in "${spec}".`);
    opts[k] = p.slice(i + 1).trim();
  }
  return { target, ...opts };
}

export function guessPlatform(name) {
  const n = name.toLowerCase();
  if (/\.(dmg|pkg|app\.zip)$/.test(n) || /(^|[-_. ])(mac|macos|osx|darwin)([-_. ]|$)/.test(n)) return "mac";
  if (/\.(exe|msi|msix|msixbundle|appx|appinstaller)$/.test(n) || /(^|[-_. ])(win|windows|win32|win64)([-_. ]|$)/.test(n)) return "windows";
  if (/\.(appimage|deb|rpm|flatpak|snap|tar\.gz|tar\.xz|tgz)$/.test(n) || /(^|[-_. ])linux([-_. ]|$)/.test(n)) return "linux";
  return null;
}

export function guessArch(name, platform) {
  const n = name.toLowerCase();
  if (/universal/.test(n)) return "universal";
  if (/(arm64|aarch64|apple[-_ ]?silicon)/.test(n)) return "arm64";
  if (/(x86_64|x64|amd64|intel)/.test(n)) return "x64";
  if (/(^|[-_. ])(x86|i386|i686|ia32|win32)([-_. ]|$)/.test(n)) return "x86";
  if (platform === "mac") return "universal";
  if (platform === "windows" || platform === "linux") return "x64";
  return "any";
}

const globRe = (s) => new RegExp(`^${s.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")}$`);

export async function expandFiles(target) {
  if (!/[*?]/.test(target)) return [target];
  const dir = path.dirname(target);
  if (/[*?]/.test(dir)) throw new Error(`Wildcards work in file names only, not folders: ${target}`);
  const re = globRe(path.basename(target));
  const names = (await readdir(dir).catch(() => [])).filter((n) => re.test(n)).sort();
  if (!names.length) throw new Error(`No file matches ${target}.`);
  return names.map((n) => path.join(dir, n));
}

export function describe(meta) {
  const p = { mac: "Mac", windows: "Windows", linux: "Linux", wordpress: "WordPress", any: "every platform" }[meta.platform] ?? meta.platform;
  return meta.arch && meta.arch !== "any" ? `${p} ${meta.arch}` : p;
}

export class Api {
  constructor(base, key, fetchImpl = globalThis.fetch) {
    this.base = String(base).replace(/\/+$/, "");
    this.key = key;
    this.fetch = fetchImpl;
  }

  async call(method, p, body, raw) {
    for (let attempt = 1; ; attempt++) {
      let res;
      try {
        res = await this.fetch(`${this.base}/v1${p}`, {
          method,
          headers: { Authorization: `Bearer ${this.key}`, "User-Agent": `purple-cli/${VERSION}`, ...(raw ? { "Content-Type": "application/octet-stream" } : body !== undefined ? { "Content-Type": "application/json" } : {}) },
          body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined),
        });
      } catch (e) {
        if (attempt < 4) { await wait(attempt * 2000); continue; }
        throw new Error(`Couldn't reach ${this.base}: ${e.message}`);
      }
      if ((res.status === 429 || res.status >= 500) && attempt < 4) {
        await wait((Number(res.headers.get("retry-after")) || attempt * 2) * 1000);
        continue;
      }
      const text = await res.text();
      let data = {};
      try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text.slice(0, 200) }; }
      if (!res.ok) {
        const err = new Error(data.error || `purple answered with status ${res.status}.`);
        err.status = res.status;
        throw err;
      }
      return data;
    }
  }
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function sha256File(file) {
  const h = createHash("sha256");
  const fh = await open(file, "r");
  try {
    for await (const chunk of fh.createReadStream()) h.update(chunk);
  } finally {
    await fh.close().catch(() => {});
  }
  return h.digest("hex");
}

async function uploadFile(api, release, spec, file, log) {
  const info = await stat(file).catch(() => null);
  if (!info || !info.isFile()) throw new Error(`${file} isn't a file.`);
  const filename = spec.filename || path.basename(file);
  const platform = spec.platform || guessPlatform(filename);
  if (!platform) throw new Error(`Can't tell which platform ${filename} is for. Add platform=mac, windows, linux or wordpress to its spec.`);
  const meta = { platform, arch: spec.arch || guessArch(filename, platform), min_os: spec.min_os || null, ed_signature: spec.ed_signature || null };
  const started = await api.call("POST", `/releases/${release.id}/uploads`, { ...meta, filename, size: info.size });
  const fh = await open(file, "r");
  const parts = [];
  try {
    for (let n = 1; n <= started.parts; n++) {
      const start = (n - 1) * started.part_bytes;
      const length = Math.min(started.part_bytes, info.size - start);
      const buf = Buffer.alloc(length);
      await fh.read(buf, 0, length, start);
      parts.push(await api.call("PUT", `/release-files/${started.file_id}/parts/${n}`, undefined, buf));
      log(`  ${filename}: ${Math.round((n / started.parts) * 100)}%`);
    }
  } finally {
    await fh.close().catch(() => {});
  }
  const done = await api.call("POST", `/release-files/${started.file_id}/complete`, { parts });
  const local = await sha256File(file);
  const stored = (done.files || []).find((f) => f.id === started.file_id);
  if (stored && stored.sha256 && stored.sha256 !== local) throw new Error(`${filename} arrived different from the file here. Upload it again.`);
  log(`Uploaded ${filename} for ${describe(meta)}.`);
  return done;
}

async function addLink(api, release, spec, log) {
  let url;
  try { url = new URL(spec.target); } catch { throw new Error(`${spec.target} isn't an address. Use --file for files on this computer.`); }
  if (url.protocol !== "https:") throw new Error(`${spec.target} should start with https://.`);
  const filename = spec.filename || decodeURIComponent(url.pathname.split("/").pop() || "");
  const platform = spec.platform || guessPlatform(filename);
  if (!platform) throw new Error(`Can't tell which platform ${filename || spec.target} is for. Add platform=mac, windows, linux or wordpress to its spec.`);
  const meta = { platform, arch: spec.arch || guessArch(filename, platform) };
  const body = { ...meta, url: url.href, filename: filename || undefined, size: spec.size ? Number(spec.size) : undefined, sha256: spec.sha256 || undefined, min_os: spec.min_os || undefined, ed_signature: spec.ed_signature || undefined };
  const done = await api.call("POST", `/releases/${release.id}/links`, body);
  log(`Linked ${filename || url.href} for ${describe(meta)}.`);
  return done;
}

async function clearSlot(api, release, platform, arch, replace, log) {
  const existing = (release.files || []).find((f) => f.platform === platform && f.arch === arch);
  if (!existing) return release;
  if (!replace) throw new Error(`This release already has a file for ${describe({ platform, arch })}. Run with --replace to swap it.`);
  await api.call("DELETE", `/release-files/${existing.id}`);
  log(`Removed the old file for ${describe({ platform, arch })}.`);
  return { ...release, files: release.files.filter((f) => f.id !== existing.id) };
}

export async function release(o, { log = console.log, fetchImpl } = {}) {
  if (!o.apiKey) throw new Error("Set PURPLE_API_KEY to an API key. Make one in purple: open Developers and press Create API key.");
  if (!o.product) throw new Error("Say which product with --product (its ID is on the product's page).");
  if (!o.version) throw new Error("Give the version, like: purple release 2.4.1 --product prd_...");
  if (!["stable", "beta"].includes(o.channel)) throw new Error("The channel is stable or beta.");
  if (o.rollout !== undefined && !(Number.isInteger(Number(o.rollout)) && Number(o.rollout) >= 1 && Number(o.rollout) <= 100)) throw new Error("The rollout is a whole percent from 1 to 100.");
  const notes = o.notesFile ? await readFile(o.notesFile, "utf8") : o.notes;
  const api = new Api(o.api, o.apiKey, fetchImpl);

  const files = [];
  for (const raw of o.files) {
    const spec = parseSpec(raw);
    for (const f of await expandFiles(spec.target)) files.push({ spec, file: f });
  }
  const links = o.links.map(parseSpec);

  const list = await api.call("GET", `/products/${encodeURIComponent(o.product)}/releases`);
  let rel = (list.releases || []).find((r) => r.version === o.version && r.channel === o.channel && r.status !== "withdrawn");
  if (rel) {
    rel = await api.call("GET", `/releases/${rel.id}`);
    log(`Using ${o.channel} release ${o.version} (${rel.status}).`);
  } else {
    rel = await api.call("POST", `/products/${encodeURIComponent(o.product)}/releases`, { version: o.version, channel: o.channel, build: o.build ?? null, notes: notes ?? "" });
    log(`Made ${o.channel} release ${o.version} as a draft.`);
  }

  for (const { spec, file } of files) {
    const name = spec.filename || path.basename(file);
    const platform = spec.platform || guessPlatform(name);
    if (platform) rel = await clearSlot(api, rel, platform, spec.arch || guessArch(name, platform), o.replace, log);
    rel = await uploadFile(api, rel, spec, file, log);
  }
  for (const spec of links) {
    const name = spec.filename || decodeURIComponent((() => { try { return new URL(spec.target).pathname.split("/").pop() || ""; } catch { return ""; } })());
    const platform = spec.platform || guessPlatform(name);
    if (platform) rel = await clearSlot(api, rel, platform, spec.arch || guessArch(name, platform), o.replace, log);
    rel = await addLink(api, rel, spec, log);
  }

  if (o.publish) {
    if (rel.status === "draft") {
      rel = await api.call("PATCH", `/releases/${rel.id}`, { action: "publish", ...(o.rollout ? { rollout: Number(o.rollout) } : {}), ...(notes !== undefined ? { notes } : {}) });
      log(`Published ${o.version}${o.rollout && Number(o.rollout) < 100 ? ` to ${o.rollout}% of devices` : ""}.`);
    } else {
      log(`${o.version} was already ${rel.status}, so it was left as it is.`);
    }
  } else if (rel.status === "draft") {
    log("It's a draft. Publish it in the dashboard, or run again with --publish.");
  }
  return rel;
}

const exists = (p) => stat(p).then((i) => i, () => null);

export async function codeFile(target) {
  const info = await exists(target);
  if (!info) throw new Error(`${target} doesn't exist.`);
  if (info.isFile()) {
    const n = target.toLowerCase();
    return { file: target, os: n.endsWith(".exe") || n.endsWith(".dll") ? "windows" : n.endsWith(".apk") || n.endsWith(".aab") ? "android" : "any" };
  }
  if (target.replace(/\/+$/, "").toLowerCase().endsWith(".app")) {
    const asar = path.join(target, "Contents", "Resources", "app.asar");
    if (await exists(asar)) return { file: asar, os: "mac" };
    const plist = await readFile(path.join(target, "Contents", "Info.plist"), "utf8").catch(() => "");
    const named = /<key>CFBundleExecutable<\/key>\s*<string>([^<]+)<\/string>/.exec(plist)?.[1];
    const macos = path.join(target, "Contents", "MacOS");
    if (named && (await exists(path.join(macos, named)))?.isFile()) return { file: path.join(macos, named), os: "mac" };
    const base = path.basename(target.replace(/\/+$/, ""), ".app");
    if ((await exists(path.join(macos, base)))?.isFile()) return { file: path.join(macos, base), os: "mac" };
    const files = [];
    for (const n of await readdir(macos).catch(() => [])) if ((await exists(path.join(macos, n)))?.isFile()) files.push(n);
    if (files.length === 1) return { file: path.join(macos, files[0]), os: "mac" };
    throw new Error(`Can't tell which file in ${target} is the app's executable. Give its path inside Contents/MacOS instead.`);
  }
  const asar = path.join(target, "resources", "app.asar");
  if (await exists(asar)) return { file: asar, os: "any" };
  throw new Error(`${target} is a folder. Give the app's executable, its .app bundle, or an Electron app's folder with resources/app.asar.`);
}

export async function addBuilds(o, { log = console.log, fetchImpl } = {}) {
  if (o.sub !== "add") throw new Error("Use purple builds add <version> <app>. Run purple --help.");
  if (!o.apiKey) throw new Error("Set PURPLE_API_KEY to an API key. Make one in purple: open Developers and press Create API key.");
  if (!o.product) throw new Error("Say which product with --product (its ID is on the product's page).");
  if (!o.version) throw new Error("Give the version, like: purple builds add 2.4.1 \"dist/My App.app\" --product prd_...");
  if (!o.paths?.length) throw new Error("Give the app to register after the version.");
  if (o.os && !["mac", "windows", "linux", "android", "any"].includes(o.os)) throw new Error("The system is mac, windows, linux, android or any.");
  const builds = [];
  for (const target of o.paths) {
    const found = await codeFile(target);
    const sha256 = await sha256File(found.file);
    builds.push({ app_version: o.version, os: o.os || found.os, sha256, ...(o.label ? { label: o.label } : {}) });
    log(`${path.basename(found.file)}: ${sha256}`);
  }
  const api = new Api(o.api, o.apiKey, fetchImpl);
  const done = await api.call("POST", `/products/${encodeURIComponent(o.product)}/builds`, { builds });
  log(`Registered ${builds.length} official ${builds.length === 1 ? "build" : "builds"} for ${o.version}.${done.checksum === false ? " Turn on Only official builds on the product to check copies against them." : ""}`);
  return done;
}

export function isStrictCheckpoint(productId, appVersion, seed, name) {
  return createHash("sha256").update(`purple-checkpoint-v1:${productId}:${appVersion}:${seed}:${name}`, "utf8").digest()[0] < 128;
}

export async function checkpoints(o, { log = console.log, fetchImpl } = {}) {
  if (!o.product) throw new Error("Say which product with --product (its ID is on the product's page).");
  if (!o.version) throw new Error("Give the version, like: purple checkpoints 2.4.1 export save print --product prd_...");
  if (!o.names?.length) throw new Error("Give the checkpoint names after the version.");
  let seed = o.seed;
  if (seed === undefined && o.apiKey) seed = (await new Api(o.api, o.apiKey, fetchImpl).call("GET", `/products/${encodeURIComponent(o.product)}/tamper`))?.settings?.seed ?? "";
  seed ??= "";
  const out = o.names.map((name) => ({ name, strict: isStrictCheckpoint(o.product, o.version, seed, name) }));
  for (const c of out) log(`${c.strict ? "strict" : "light "}  ${c.name}`);
  const strict = out.filter((c) => c.strict).length;
  log(`${strict} of ${out.length} run the strict checks in ${o.version}${seed ? "" : " (no seed)"}.`);
  if (!strict) log("None of these are strict in this version. Add more checkpoints, or move them in the dashboard.");
  return out;
}

export function namesHeader(sources, random = (n) => randomBytes(n)) {
  const found = new Set();
  for (const text of sources) {
    for (const line of text.split(/\r?\n/)) {
      if (/^\s*#/.test(line)) continue;
      for (const m of line.matchAll(/\b((?:purple|pp|crypto)_\w+)\s*\(/g)) found.add(m[1]);
    }
  }
  const list = [...found].sort();
  if (!list.length) throw new Error("No purple functions found. Give the C SDK's purple.h, purple_internal.h, purple.c, purple_util.c and monocypher.h.");
  const tag = "_" + random(4).toString("hex");
  const used = new Set();
  const lines = list.map((name) => {
    let alias;
    do { alias = "f" + random(5).toString("hex"); } while (used.has(alias));
    used.add(alias);
    return `#define ${name} ${alias}`;
  });
  return `#ifndef PURPLE_NAMES${tag}\n#define PURPLE_NAMES${tag}\n${lines.join("\n")}\n#endif\n`;
}

export async function names(o, { log = console.log } = {}) {
  if (!o.paths?.length) throw new Error("Give the C SDK's files, like: purple names include/purple.h src/purple_internal.h src/purple.c src/purple_util.c vendor/monocypher/monocypher.h --out purple_names.h");
  const header = namesHeader(await Promise.all(o.paths.map((p) => readFile(p, "utf8"))));
  if (o.out) {
    await writeFile(o.out, header);
    log(`Wrote ${header.split("\n").filter((l) => l.startsWith("#define ") && l.split(" ").length === 3).length} names to ${o.out}.`);
  } else {
    process.stdout.write(header);
  }
  return header;
}

export async function main(argv, env = process.env) {
  const o = parseArgs(argv, env);
  if (o.showVersion) { console.log(VERSION); return 0; }
  if (o.help || !o.command) { console.log(HELP); return o.help ? 0 : 1; }
  if (o.command === "builds") { await addBuilds(o); return 0; }
  if (o.command === "checkpoints") { await checkpoints(o); return 0; }
  if (o.command === "names") { await names(o); return 0; }
  if (o.command === "protect") { await protect(o); return 0; }
  if (o.command !== "release") throw new Error(`Unknown command "${o.command}". Run purple --help.`);
  const rel = await release(o);
  if (env.GITHUB_OUTPUT) await appendFile(env.GITHUB_OUTPUT, `release-id=${rel.id}\nstatus=${rel.status}\n`);
  return 0;
}

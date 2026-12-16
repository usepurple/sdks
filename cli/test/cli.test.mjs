import { test } from "node:test";
import assert from "node:assert";
import { mkdtemp, writeFile, rm, mkdir } from "node:fs/promises";
import { createHash } from "node:crypto";
import os from "node:os";
import path from "node:path";
import { parseArgs, parseSpec, guessPlatform, guessArch, expandFiles, release, codeFile, addBuilds } from "../purple.mjs";

test("options come from flags first, then the environment", () => {
  const o = parseArgs(["release", "2.4.1", "--product", "prd_a", "--file", "a.dmg", "--publish", "--rollout=25"], { PURPLE_FILES: "b.exe\n\nc.AppImage", PURPLE_CHANNEL: "beta", PURPLE_API_KEY: "pk_test_x" });
  assert.strictEqual(o.command, "release");
  assert.strictEqual(o.version, "2.4.1");
  assert.strictEqual(o.product, "prd_a");
  assert.strictEqual(o.channel, "beta");
  assert.deepStrictEqual(o.files, ["a.dmg", "b.exe", "c.AppImage"]);
  assert.strictEqual(o.publish, true);
  assert.strictEqual(o.rollout, "25");
  assert.strictEqual(o.apiKey, "pk_test_x");
  assert.strictEqual(o.api, "https://api.usepurple.dev");
  const env = parseArgs(["release"], { PURPLE_VERSION: "3.0.0", PURPLE_PUBLISH: "false", PURPLE_REPLACE: "true" });
  assert.strictEqual(env.version, "3.0.0");
  assert.strictEqual(env.publish, false);
  assert.strictEqual(env.replace, true);
  assert.throws(() => parseArgs(["release", "1.0", "--nope"]), /Unknown option/);
  assert.throws(() => parseArgs(["release", "1.0", "a.dmg"]), /--file/);
});

test("specs and guesses", () => {
  assert.deepStrictEqual(parseSpec("dist/My App.exe, arch=x86, min-os=10.0"), { target: "dist/My App.exe", arch: "x86", min_os: "10.0" });
  assert.throws(() => parseSpec("a.dmg, colour=red"), /Unknown setting/);
  assert.strictEqual(guessPlatform("MyApp-2.4.1.dmg"), "mac");
  assert.strictEqual(guessPlatform("MyApp-2.4.1-mac.zip"), "mac");
  assert.strictEqual(guessPlatform("MyApp Setup 2.4.1.exe"), "windows");
  assert.strictEqual(guessPlatform("myapp_2.4.1_amd64.deb"), "linux");
  assert.strictEqual(guessPlatform("MyApp.zip"), null);
  assert.strictEqual(guessArch("MyApp-2.4.1.dmg", "mac"), "universal");
  assert.strictEqual(guessArch("MyApp-2.4.1-arm64.dmg", "mac"), "arm64");
  assert.strictEqual(guessArch("myapp_2.4.1_amd64.deb", "linux"), "x64");
  assert.strictEqual(guessArch("MyApp-ia32.exe", "windows"), "x86");
  assert.strictEqual(guessArch("MyApp.exe", "windows"), "x64");
});

test("wildcards match file names", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "purple-cli-"));
  try {
    await writeFile(path.join(dir, "MyApp-2.4.1-arm64.dmg"), "a");
    await writeFile(path.join(dir, "MyApp-2.4.1-x64.dmg"), "b");
    await writeFile(path.join(dir, "notes.txt"), "c");
    assert.deepStrictEqual((await expandFiles(path.join(dir, "MyApp-*.dmg"))).map((f) => path.basename(f)), ["MyApp-2.4.1-arm64.dmg", "MyApp-2.4.1-x64.dmg"]);
    await assert.rejects(expandFiles(path.join(dir, "*.exe")), /No file matches/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

function fakeApi() {
  const calls = [];
  const state = { releases: [], files: new Map(), parts: new Map() };
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const relOut = (r) => ({ ...r, files: [...state.files.values()].filter((f) => f.release_id === r.id && f.state === "ready") });
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    const p = u.pathname.replace(/^\/v1/, "");
    calls.push(`${init.method} ${p}`);
    let m;
    if (init.method === "GET" && (m = p.match(/^\/products\/([^/]+)\/releases$/))) return json(200, { releases: state.releases.map(relOut) });
    if (init.method === "POST" && (m = p.match(/^\/products\/([^/]+)\/releases$/))) {
      const b = JSON.parse(init.body);
      const r = { id: `rel_${state.releases.length + 1}`, product_id: m[1], version: b.version, channel: b.channel, status: "draft", notes: b.notes };
      state.releases.push(r);
      return json(201, relOut(r));
    }
    if (init.method === "GET" && (m = p.match(/^\/releases\/([^/]+)$/))) return json(200, relOut(state.releases.find((r) => r.id === m[1])));
    if (init.method === "POST" && (m = p.match(/^\/releases\/([^/]+)\/uploads$/))) {
      const b = JSON.parse(init.body);
      const id = `rf_${state.files.size + 1}`;
      state.files.set(id, { id, release_id: m[1], platform: b.platform, arch: b.arch, filename: b.filename, size: b.size, state: "uploading" });
      state.parts.set(id, []);
      return json(201, { file_id: id, part_bytes: 4, parts: Math.ceil(b.size / 4) });
    }
    if (init.method === "PUT" && (m = p.match(/^\/release-files\/([^/]+)\/parts\/(\d+)$/))) {
      state.parts.get(m[1])[Number(m[2]) - 1] = Buffer.from(init.body);
      return json(200, { part: Number(m[2]), etag: `e${m[2]}` });
    }
    if (init.method === "POST" && (m = p.match(/^\/release-files\/([^/]+)\/complete$/))) {
      const f = state.files.get(m[1]);
      f.state = "ready";
      f.sha256 = createHash("sha256").update(Buffer.concat(state.parts.get(m[1]))).digest("hex");
      return json(200, relOut(state.releases.find((r) => r.id === f.release_id)));
    }
    if (init.method === "DELETE" && (m = p.match(/^\/release-files\/([^/]+)$/))) { state.files.delete(m[1]); return json(200, { deleted: true }); }
    if (init.method === "POST" && (m = p.match(/^\/releases\/([^/]+)\/links$/))) {
      const b = JSON.parse(init.body);
      const id = `rf_${state.files.size + 1}`;
      state.files.set(id, { id, release_id: m[1], platform: b.platform, arch: b.arch, url: b.url, state: "ready" });
      return json(201, relOut(state.releases.find((r) => r.id === m[1])));
    }
    if (init.method === "PATCH" && (m = p.match(/^\/releases\/([^/]+)$/))) {
      const r = state.releases.find((x) => x.id === m[1]);
      const b = JSON.parse(init.body);
      if (b.action === "publish") { r.status = "live"; r.rollout = b.rollout ?? 100; }
      return json(200, relOut(r));
    }
    return json(404, { error: `No route ${init.method} ${p}` });
  };
  return { fetchImpl, calls, state };
}

test("uploads in parts, links, publishes, and reuses the release on a second run", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "purple-cli-"));
  try {
    await writeFile(path.join(dir, "MyApp-2.4.1.dmg"), "0123456789");
    const api = fakeApi();
    const quiet = () => {};
    const base = { apiKey: "pk_test_x", api: "https://example.test", product: "prd_a", version: "2.4.1", channel: "stable", links: [], replace: false };
    const rel = await release({ ...base, files: [path.join(dir, "MyApp-*.dmg")], links: ["https://cdn.example.com/MyApp-2.4.1-x64.exe"], publish: true, rollout: "20" }, { log: quiet, fetchImpl: api.fetchImpl });
    assert.strictEqual(rel.status, "live");
    assert.strictEqual(rel.rollout, 20);
    assert.deepStrictEqual(rel.files.map((f) => `${f.platform}/${f.arch}`).sort(), ["mac/universal", "windows/x64"]);
    assert.strictEqual(api.calls.filter((c) => c.startsWith("PUT")).length, 3);
    await assert.rejects(release({ ...base, files: [path.join(dir, "MyApp-2.4.1.dmg")] }, { log: quiet, fetchImpl: api.fetchImpl }), /--replace/);
    const again = await release({ ...base, files: [path.join(dir, "MyApp-2.4.1.dmg")], replace: true, publish: true }, { log: quiet, fetchImpl: api.fetchImpl });
    assert.strictEqual(api.state.releases.length, 1);
    assert.strictEqual(again.files.filter((f) => f.platform === "mac").length, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("clear errors before anything is sent", async () => {
  await assert.rejects(release({ files: [], links: [] }), /PURPLE_API_KEY/);
  await assert.rejects(release({ apiKey: "k", product: "p", version: "1", channel: "nightly", files: [], links: [] }), /stable or beta/);
  await assert.rejects(release({ apiKey: "k", product: "p", version: "1", channel: "stable", rollout: "0", files: [], links: [] }), /1 to 100/);
});

const live = process.env.PURPLE_API_KEY && process.env.PURPLE_API_BASE && process.env.PURPLE_TEST_PRODUCT;

test("builds add hashes the app's code and registers it", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "purple-cli-"));
  try {
    const app = path.join(dir, "My App.app");
    await mkdir(path.join(app, "Contents", "MacOS"), { recursive: true });
    await writeFile(path.join(app, "Contents", "Info.plist"), "<plist><dict><key>CFBundleExecutable</key>\n<string>MyApp</string></dict></plist>");
    await writeFile(path.join(app, "Contents", "MacOS", "MyApp"), "mac code");
    await writeFile(path.join(app, "Contents", "MacOS", "helper"), "other");
    const electron = path.join(dir, "win-unpacked");
    await mkdir(path.join(electron, "resources"), { recursive: true });
    await writeFile(path.join(electron, "resources", "app.asar"), "asar code");
    assert.deepStrictEqual(await codeFile(app), { file: path.join(app, "Contents", "MacOS", "MyApp"), os: "mac" });
    assert.deepStrictEqual(await codeFile(electron), { file: path.join(electron, "resources", "app.asar"), os: "any" });
    await assert.rejects(codeFile(dir), /is a folder/);
    const o = parseArgs(["builds", "add", "2.4.1", app, electron, "--product", "prd_a", "--label", "Release"], { PURPLE_API_KEY: "pk_test_x" });
    assert.strictEqual(o.sub, "add");
    assert.strictEqual(o.version, "2.4.1");
    assert.deepStrictEqual(o.paths, [app, electron]);
    const sent = [];
    const fetchImpl = async (url, init) => {
      sent.push({ url, init, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ added: 2, checksum: false, official_builds: [], seen_builds: [] }), { status: 201, headers: { "content-type": "application/json" } });
    };
    const out = [];
    await addBuilds(o, { log: (m) => out.push(m), fetchImpl });
    assert.strictEqual(sent[0].url, "https://api.usepurple.dev/v1/products/prd_a/builds");
    assert.strictEqual(sent[0].init.method, "POST");
    assert.match(sent[0].init.headers["User-Agent"], /^purple-cli\//);
    const sha = (t) => createHash("sha256").update(t).digest("hex");
    assert.deepStrictEqual(sent[0].body.builds, [
      { app_version: "2.4.1", os: "mac", sha256: sha("mac code"), label: "Release" },
      { app_version: "2.4.1", os: "any", sha256: sha("asar code"), label: "Release" },
    ]);
    assert.match(out.at(-1), /Only official builds/);
    await assert.rejects(addBuilds({ ...o, os: "beos" }, { fetchImpl }), /mac, windows/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("against a real purple API", { skip: !live }, async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "purple-cli-"));
  try {
    const big = Buffer.alloc(10 * 1024 * 1024 + 123, 7);
    await writeFile(path.join(dir, "MyApp-9.9.9-arm64.dmg"), big);
    const version = `9.9.${Date.now() % 100000}`;
    const o = parseArgs(["release", version, "--product", process.env.PURPLE_TEST_PRODUCT, "--channel", "beta", "--file", path.join(dir, "MyApp-*.dmg"), "--link", "https://cdn.example.com/MyApp-9.9.9-x64.exe, size=1000", "--notes", "Fixes.", "--publish", "--rollout", "50"], process.env);
    const rel = await release(o, { log: () => {} });
    assert.strictEqual(rel.status, "live");
    assert.strictEqual(rel.rollout, 50);
    const mac = rel.files.find((f) => f.platform === "mac");
    assert.strictEqual(mac.arch, "arm64");
    assert.strictEqual(mac.size, big.length);
    assert.strictEqual(mac.sha256, createHash("sha256").update(big).digest("hex"));
    assert.ok(rel.files.find((f) => f.platform === "windows" && f.arch === "x64"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("checkpoints match the shared vector", async () => {
  const { isStrictCheckpoint, checkpoints, parseArgs } = await import("../purple.mjs");
  const { readFileSync } = await import("node:fs");
  const v = JSON.parse(readFileSync(new URL("../../testdata/vectors.json", import.meta.url), "utf8")).checkpoints;
  for (const k of v.cases) assert.strictEqual(isStrictCheckpoint(v.productId, k.version, k.seed, k.name), k.strict, JSON.stringify(k));
  const o = parseArgs(["checkpoints", "2.4.1", "save", "export", "--product", v.productId, "--seed", ""], {});
  const logged = [];
  const out = await checkpoints(o, { log: (s) => logged.push(s) });
  assert.deepStrictEqual(out, [{ name: "save", strict: true }, { name: "export", strict: false }]);
  assert.match(logged.at(-1), /1 of 2 run the strict checks in 2\.4\.1/);
  let asked = null;
  const fetchImpl = async (url) => { asked = url; return new Response(JSON.stringify({ settings: { seed: "Wq3vT8mZ1pXc6bYh0dLr" } }), { status: 200, headers: { "content-type": "application/json" } }); };
  const seeded = await checkpoints(parseArgs(["checkpoints", "2.4.1", "sync", "--product", v.productId], { PURPLE_API_KEY: "pk_test_x" }), { log: () => {}, fetchImpl });
  assert.match(asked, /\/v1\/products\/prod_test\/tamper$/);
  assert.deepStrictEqual(seeded, [{ name: "sync", strict: false }]);
});

test("names gives every purple function a random name", async () => {
  const { namesHeader } = await import("../purple.mjs");
  const { readFileSync } = await import("node:fs");
  const h = namesHeader([readFileSync(new URL("../../c/include/purple.h", import.meta.url), "utf8"), readFileSync(new URL("../../c/src/purple_internal.h", import.meta.url), "utf8")]);
  assert.match(h, /^#define purple_checkpoint f[0-9a-f]{10}$/m);
  assert.match(h, /^#define purple_new f[0-9a-f]{10}$/m);
  assert.match(h, /^#define pp_sha256_init f[0-9a-f]{10}$/m);
  assert.doesNotMatch(h, /#define PURPLE_SDK_VERSION/);
  const other = namesHeader([readFileSync(new URL("../../c/include/purple.h", import.meta.url), "utf8")]);
  assert.notStrictEqual(h.match(/purple_new (\w+)/)[1], other.match(/purple_new (\w+)/)[1]);
  assert.throws(() => namesHeader(["int main(void);"]), /No purple functions/);
});

test("protect runs each obfuscator with purple's settings", async () => {
  const { protect, obfuscarConfig, proguardConfig, nuitkaArgs, guessKind, obfuscatorConfig } = await import("../protect.mjs");
  const { cpSync } = await import("node:fs");
  const dir = await mkdtemp(path.join(os.tmpdir(), "purple-protect-test-"));
  await mkdir(path.join(dir, "app", "lib"), { recursive: true });
  await writeFile(path.join(dir, "app", "main.js"), "const api = 'https://api.usepurple.dev';");
  await writeFile(path.join(dir, "app", "lib", "a.cjs"), "module.exports = 1;");
  await mkdir(path.join(dir, "app", "node_modules", "x"), { recursive: true });
  await writeFile(path.join(dir, "app", "node_modules", "x", "i.js"), "module.exports = 2;");
  const calls = [];
  const run = (cmd, args) => {
    calls.push([cmd, args]);
    cpSync(args[2], args[4], { recursive: true });
    return { status: 0 };
  };
  const logs = [];
  await assert.rejects(() => protect({ paths: [path.join(dir, "app")], kind: "swift" }, { log: () => {}, run }), /--for/);
  const res = await protect({ paths: [path.join(dir, "app")], kind: "electron", out: path.join(dir, "out") }, { log: (s) => logs.push(s), run });
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(calls[0][0], "npx");
  assert.match(calls[0][1][1], /^javascript-obfuscator@/);
  assert.strictEqual(res.out, path.join(dir, "out"));
  assert.deepStrictEqual(res.left.map((l) => l.split(" in ")[0]), ["usepurple.dev"]);
  assert.match(logs.join("\n"), /Protecting 2 files/);
  assert.strictEqual(obfuscatorConfig("node").transformObjectKeys, false);
  assert.strictEqual(obfuscatorConfig("node").renameGlobals, false);
  const xml = obfuscarConfig({ assembly: "bin/Release/net8.0/MyApp.dll", out: "protected" });
  assert.match(xml, /<SkipNamespace name="UsePurple" \/>/);
  assert.match(xml, /MyApp\.dll/);
  assert.match(xml, /HideStrings" value="true"/);
  const pro = proguardConfig({ jar: "app.jar", out: "app-protected.jar", main: "com.example.Main" });
  assert.match(pro, /-keep class dev\.usepurple\.\*\* \{ public \*; \}/);
  assert.match(pro, /-keep public class com\.example\.Main/);
  assert.ok(nuitkaArgs({ script: "app.py", out: "protected" }).includes("--python-flag=no_docstrings"));
  assert.strictEqual(guessKind("MyApp.dll"), "dotnet");
  assert.strictEqual(guessKind("app.jar"), "java");
  assert.strictEqual(guessKind("main.py"), "python");
  const missing = (cmd) => ({ status: cmd === "obfuscar.console" || cmd === "proguard" || /python/.test(cmd) ? 1 : 0 });
  for (const f of ["MyApp.dll", "app.jar", "main.py"]) await writeFile(path.join(dir, f), "x");
  await assert.rejects(() => protect({ paths: [path.join(dir, "MyApp.dll")] }, { log: () => {}, run: missing }), /Obfuscar.GlobalTool/);
  await assert.rejects(() => protect({ paths: [path.join(dir, "app.jar")] }, { log: () => {}, run: missing }), /ProGuard isn't installed/);
  await assert.rejects(() => protect({ paths: [path.join(dir, "main.py")] }, { log: () => {}, run: missing }), /pip install nuitka/);
  await rm(dir, { recursive: true, force: true });
});

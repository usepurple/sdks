// The offline tests (shared vectors) always run. The live tests run against a purple test workspace when
// test/.fixture.json describes it (see testdata/README.md); without it they're skipped.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Purple, MemoryStore, FileStore, verifySignature, deviceIdFor, decodePayload, vmClassify, compareVersions, integrityReport, isStrictCheckpoint, debuggerAttached, windowsDebuggerScript } from "../dist/index.js";

const V = JSON.parse(readFileSync(new URL("../../testdata/vectors.json", import.meta.url), "utf8"));
const fixPath = new URL("./.fixture.json", import.meta.url);
const F = existsSync(fixPath) ? JSON.parse(readFileSync(fixPath, "utf8")) : null;

test("shared vector: device id", () => {
  assert.equal(deviceIdFor(V.device.product_id, V.device.machine_id), V.device.expected);
});
test("shared vector: signatures", () => {
  const s = V.signature;
  assert.equal(verifySignature(s.payload, s.signature, [s.public_key]), true);
  assert.equal(verifySignature(s.payload, s.signature, [s.other_public_key, s.public_key]), true, "any of several keys");
  assert.equal(verifySignature(s.tampered_payload, s.signature, [s.public_key]), false, "changed payload");
  assert.equal(verifySignature(s.payload, s.signature, [s.other_public_key]), false, "wrong key");
  assert.equal(verifySignature(s.payload, "AAAA", [s.public_key]), false, "short signature");
  assert.deepEqual(decodePayload(s.payload), V.license);
});
test("shared vector: offline decisions", () => {
  const store = new MemoryStore();
  const mk = (now, machine = "abc-123") => new Purple({ productId: "prod_test", publicKeys: [V.signature.public_key], appVersion: "1.0.0", store, machineId: machine, now: () => new Date(now) });
  store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload: V.signature.payload, signature: V.signature.signature, latest_seen: null, beta: false, beta_allowed: null }));
  assert.equal(mk("2026-12-05T00:00:00Z").status().valid, true);
  assert.equal(mk("2026-12-16T00:00:00Z").status().reason, "offline_too_long");
  assert.equal(mk("2026-12-05T00:00:00Z", "other-mac").status().reason, "wrong_device");
  // The latest time seen is now Dec 16, so going back to Dec 5 looks like a clock turned back.
  assert.equal(mk("2026-12-05T00:00:00Z").status().reason, "clock_changed");
  const wrongProduct = new Purple({ productId: "prod_other", publicKeys: [V.signature.public_key], appVersion: "1", store, machineId: "abc-123", now: () => new Date("2026-12-17T00:00:00Z") });
  assert.equal(wrongProduct.status().reason, "wrong_product");
  const s = JSON.parse(store.read()); s.payload = V.signature.tampered_payload; store.write(JSON.stringify(s));
  assert.equal(mk("2026-12-17T00:00:00Z").status().reason, "bad_signature");
});
test("shared vector: features", () => {
  const f = V.features;
  assert.equal(verifySignature(f.payload, f.signature, [f.public_key]), true);
  const store = new MemoryStore();
  store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload: f.payload, signature: f.signature, latest_seen: null, beta: false, beta_allowed: null }));
  const mk = (productId) => new Purple({ productId, publicKeys: [f.public_key], appVersion: "1.0.0", store, machineId: "abc-123", now: () => new Date("2026-12-05T00:00:00Z") });
  const p = mk("prod_test");
  assert.deepEqual(p.features(), f.has);
  for (const c of f.has) assert.equal(p.hasFeature(c), true);
  for (const c of f.has_not) assert.equal(p.hasFeature(c), false);
  assert.equal(mk("prod_other").hasFeature(f.has[0]), false, "no features when the license isn't valid");
});
test("shared vector: feature checks need the nonce they sent", async () => {
  const v = V.nonce;
  assert.equal(verifySignature(v.payload, v.signature, [v.public_key]), true);
  assert.equal(decodePayload(v.payload).nonce, v.nonce);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("base64");
  const echo = (body) => {
    const payload = Buffer.from(JSON.stringify({ ...v.license, nonce: body.nonce })).toString("base64url");
    return { valid: true, purple: { payload, signature: sign(null, Buffer.from(payload, "utf8"), privateKey).toString("base64url") } };
  };
  const mk = (reply) => {
    const store = new MemoryStore();
    store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload: V.features.payload, signature: V.features.signature, latest_seen: null, beta: false, beta_allowed: null }));
    const calls = [];
    const fetchFn = async (url, init) => {
      const body = JSON.parse(init.body);
      calls.push({ url, body });
      if (reply === "down") throw new Error("offline");
      const out = reply(body);
      return new Response(JSON.stringify(out), { status: out.error_code === "not_found" ? 404 : 200, headers: { "Content-Type": "application/json" } });
    };
    return { calls, p: new Purple({ productId: "prod_test", publicKeys: [v.public_key, V.features.public_key, pub], appVersion: "1.0.0", store, machineId: "abc-123", now: () => new Date("2026-12-05T00:00:00Z"), fetch: fetchFn, integrityCheck: false, vmCheck: false }) };
  };
  const live = mk(echo);
  assert.equal(await live.p.checkFeature(v.feature), true);
  assert.equal(await live.p.checkFeature(v.missing_feature), false);
  assert.equal(live.calls[0].url.endsWith("/v1/licenses/validate"), true);
  assert.equal(live.calls[0].body.feature, v.feature);
  assert.equal(live.calls[0].body.count_launch, "false");
  assert.match(live.calls[0].body.nonce, /^[A-Za-z0-9_-]{16,64}$/);
  assert.notEqual(live.calls[0].body.nonce, live.calls[1].body.nonce, "a fresh nonce every time");
  const replayed = mk(() => ({ valid: true, purple: { payload: v.payload, signature: v.signature } }));
  assert.equal(await replayed.p.checkFeature(v.feature), false, "a reply with another nonce never counts");
  const down = mk("down");
  assert.equal(await down.p.checkFeature(v.feature), true, "offline, the saved reply decides");
  assert.equal(await down.p.checkFeature(v.missing_feature), false);
  const gone = mk(() => ({ valid: false, error: "Key not found.", error_code: "not_found" }));
  assert.equal(await gone.p.checkFeature(v.feature), false);
});
test("the tamper report carries a hash of the app's code file", () => {
  const dir = mkdtempSync(join(tmpdir(), "purple-code-"));
  const file = join(dir, "app.asar");
  writeFileSync(file, "the app's code");
  const r = JSON.parse(integrityReport(process.execPath, file));
  assert.equal(r.code, createHash("sha256").update("the app's code").digest("hex"));
  assert.equal(r.sha256.length, 64);
  assert.equal(JSON.parse(integrityReport(process.execPath, undefined)).code, undefined);
  rmSync(dir, { recursive: true, force: true });
});
test("verify re-checks offline every time and refreshes a stale reply quietly", async () => {
  const f = V.features;
  const store = new MemoryStore();
  store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload: f.payload, signature: f.signature, latest_seen: null, beta: false, beta_allowed: null }));
  const calls = [];
  const fetchFn = async (url, init) => { calls.push({ url, body: JSON.parse(init.body) }); throw new Error("offline"); };
  let now = "2026-12-01T13:00:00Z";
  const p = new Purple({ productId: "prod_test", publicKeys: [f.public_key], appVersion: "1.0.0", store, machineId: "abc-123", now: () => new Date(now), fetch: fetchFn, integrityCheck: false, vmCheck: false });
  assert.equal(p.verify(), true);
  assert.equal(p.verify(f.has[0]), true);
  assert.equal(p.verify(f.has_not[0]), false);
  assert.equal(calls.length, 0, "a fresh reply needs no network");
  now = "2026-12-05T00:00:00Z";
  assert.equal(p.verify(), true);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(calls.length, 1, "a reply older than a day starts one quiet check");
  assert.equal(calls[0].body.count_launch, "false");
  p.verify();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(calls.length, 1, "at most one quiet check an hour");
  const s = JSON.parse(store.read()); s.payload = V.signature.tampered_payload; store.write(JSON.stringify(s));
  assert.equal(p.verify(), false, "a changed saved reply fails at once");
});
test("shared vector: rotating checkpoints", () => {
  const c = V.checkpoints;
  for (const k of c.cases) assert.equal(isStrictCheckpoint(c.productId, k.version, k.seed, k.name), k.strict, JSON.stringify(k));
  const f = V.features;
  const store = new MemoryStore();
  store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload: f.payload, signature: f.signature, latest_seen: null, beta: false, beta_allowed: null }));
  const fetchFn = async () => { throw new Error("offline"); };
  const p = new Purple({ productId: "prod_test", publicKeys: [f.public_key], appVersion: "2.4.1", store, machineId: "abc-123", now: () => new Date("2026-12-01T13:00:00Z"), fetch: fetchFn, vmCheck: false, antiDebug: true });
  assert.equal(p.checkpoint("save"), true);
  assert.equal(p.checkpoint("render", f.has[0]), true);
  assert.equal(p.checkpoint("render", f.has_not[0]), false);
  assert.equal(p.checkpoint(""), false);
  const empty = new Purple({ productId: "prod_test", publicKeys: [f.public_key], appVersion: "2.4.1", store: new MemoryStore(), machineId: "abc-123", fetch: fetchFn, vmCheck: false });
  assert.equal(empty.checkpoint("save"), false);
  assert.equal(debuggerAttached(), false);
  assert.match(windowsDebuggerScript(4242), /CheckRemoteDebuggerPresent\(\[System\.Diagnostics\.Process\]::GetProcessById\(4242\)\.Handle, \[ref\]\$on\)/);
});
test("shared vector: virtual machines", () => {
  for (const c of V.vm.cases) assert.equal(vmClassify(c.vendor, c.product, c.hypervisor), c.vm, JSON.stringify(c));
});

test("shared vector: usage", async () => {
  const u = V.usage;
  assert.equal(verifySignature(u.payload, u.signature, [u.public_key]), true);
  const store = new MemoryStore();
  store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload: u.payload, signature: u.signature, latest_seen: null, beta: false, beta_allowed: null }));
  const calls = [];
  const fetchFn = async (url, init) => { calls.push({ url, body: JSON.parse(init.body) }); return new Response(JSON.stringify({ valid: true, used: false, error: "No units left.", error_code: "usage_limit" }), { status: 200, headers: { "Content-Type": "application/json" } }); };
  const p = new Purple({ productId: "prod_test", publicKeys: [u.public_key], appVersion: "1.0.0", store, machineId: "abc-123", now: () => new Date("2026-12-05T00:00:00Z"), fetch: fetchFn, integrityCheck: false });
  const got = p.usage();
  assert.deepEqual([got.limit, got.used, got.left, got.resetsAt?.toISOString()], [u.limit, u.used, u.left, u.resets_at]);
  const r = await p.recordUsage(3);
  assert.equal(r.ok, false);
  assert.equal(r.errorCode, "usage_limit");
  assert.equal(calls[0].url.endsWith("/v1/licenses/use"), true);
  assert.equal(calls[0].body.amount, "3");
  assert.equal(calls[0].body.instance_id, "inst-1");
  await assert.rejects(() => p.recordUsage(0));
});
test("shared vector: bundle", () => {
  const b = V.bundle;
  assert.equal(verifySignature(b.payload, b.signature, [b.public_key]), true);
  const mk = (payload, signature) => {
    const store = new MemoryStore();
    store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload, signature, latest_seen: null, beta: false, beta_allowed: null }));
    return new Purple({ productId: "prod_test", publicKeys: [b.public_key, V.usage.public_key], appVersion: "1.0.0", store, machineId: "abc-123", now: () => new Date("2026-12-05T00:00:00Z"), integrityCheck: false });
  };
  const p = mk(b.payload, b.signature);
  assert.equal(p.status().valid, true);
  assert.equal(p.status().license.tier, b.license.tier);
  assert.deepEqual(p.bundle(), { id: b.id, name: b.name, tierId: b.tier_id, tier: b.tier });
  assert.equal(mk(V.usage.payload, V.usage.signature).bundle(), null);
});
test("offline checks refuse a reply without a usable valid_until", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("base64");
  const run = (changes) => {
    const lic = { ...V.license, ...changes };
    for (const k of Object.keys(lic)) if (lic[k] === undefined) delete lic[k];
    const payload = Buffer.from(JSON.stringify(lic)).toString("base64url");
    const signature = sign(null, Buffer.from(payload, "utf8"), privateKey).toString("base64url");
    const store = new MemoryStore();
    store.write(JSON.stringify({ v: 1, license_key: "K", instance_id: "inst-1", payload, signature, latest_seen: null, beta: false, beta_allowed: null }));
    return new Purple({ productId: "prod_test", publicKeys: [pub], appVersion: "1.0.0", store, machineId: "abc-123", now: () => new Date("2026-12-05T00:00:00Z") }).status();
  };
  assert.equal(run({}).valid, true);
  assert.equal(run({ valid_until: undefined }).reason, "offline_too_long");
  assert.equal(run({ valid_until: "soon" }).reason, "offline_too_long");
  assert.equal(run({ valid_until: null }).reason, "offline_too_long");
  assert.equal(run({ valid_until: undefined, launch_limit: undefined }).reason, "offline_too_long");
  assert.equal(run({ valid_until: undefined, launch_limit: 5 }).reason, "not_activated");
  assert.equal(run({ valid_until: "soon" }).validUntil, null);
});
test("only lasting refusals replace the saved reply, and the update check keeps the key out of the address", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("base64");
  const signed = (changes) => {
    const payload = Buffer.from(JSON.stringify({ ...V.license, ...changes })).toString("base64url");
    return { payload, signature: sign(null, Buffer.from(payload, "utf8"), privateKey).toString("base64url") };
  };
  const good = signed({});
  const calls = [];
  let reply = null;
  const fetchFn = async (url, init) => { calls.push({ url, init }); return new Response(JSON.stringify(reply), { status: 400, headers: { "Content-Type": "application/json" } }); };
  const setup = () => {
    const store = new MemoryStore();
    store.write(JSON.stringify({ v: 1, license_key: "K-SECRET", instance_id: "inst-1", payload: good.payload, signature: good.signature, latest_seen: null, beta: false, beta_allowed: null }));
    const p = new Purple({ productId: "prod_test", publicKeys: [pub], appVersion: "1.0.0", store, machineId: "abc-123", fetch: fetchFn, now: () => new Date("2026-12-05T00:00:00Z") });
    return { p, store };
  };
  for (const [code, kept] of [["unavailable", false], ["tampered", true], ["expired", true], ["disabled", true], ["wrong_version", true], ["no_launches", true], ["vm_limit", true]]) {
    const { p, store } = setup();
    reply = { valid: false, error: "No.", error_code: code, purple: signed({ valid: false, error_code: code, instance_id: null, valid_until: "2026-12-05T00:00:00.000Z" }) };
    const r = await p.check();
    assert.equal(r.valid, false, code);
    assert.equal(JSON.parse(store.read()).payload === good.payload, !kept, `${code} ${kept ? "replaces" : "keeps"} the saved reply`);
    assert.equal(p.status().valid, !kept, code);
  }
  const { p } = setup();
  reply = { update_available: false, latest: null, channel: "stable", beta_allowed: false };
  calls.length = 0;
  await p.checkForUpdates();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.method, "POST");
  assert.ok(!String(calls[0].url).includes("K-SECRET") && !String(calls[0].url).includes("?"), String(calls[0].url));
  assert.equal(JSON.parse(calls[0].init.body).license_key, "K-SECRET");
});
test("versions compare like the server, and the installed version is never offered", async () => {
  for (const c of V.versions.cases) assert.equal(compareVersions(c.a, c.b), c.result, `${c.a} vs ${c.b}`);
  let latest = "1.0.0";
  const fetchFn = async () => new Response(JSON.stringify({
    update_available: true, channel: "stable", beta_allowed: false,
    latest: { version: latest, channel: "stable", released_at: "2026-12-01T00:00:00Z", notes: "", notes_html: "", install: "in_app", page_url: null, critical: false, file: null },
    blocked: { version: latest, reason: "renew", message: "Renew to get it." },
  }), { status: 200, headers: { "Content-Type": "application/json" } });
  const p = new Purple({ productId: "prod_test", publicKeys: [V.signature.public_key], appVersion: "1.0.0", store: new MemoryStore(), machineId: "abc-123", fetch: fetchFn });
  for (const v of ["1.0.0", "1.0", "v1.0.0", "0.9.9", "1.0.0-beta.1"]) {
    latest = v;
    const u = await p.checkForUpdates({ platform: "linux", arch: "x64" });
    assert.equal(u.available, false, v); assert.equal(u.update, null, v); assert.equal(u.blocked, null, v);
  }
  latest = "1.0.1";
  const u = await p.checkForUpdates({ platform: "linux", arch: "x64" });
  assert.equal(u.available, true); assert.equal(u.update.version, "1.0.1"); assert.equal(u.blocked.version, "1.0.1");
});
test("offline activation: request file and license file", () => {
  const store = new MemoryStore();
  const mk = (machine = "abc-123") => new Purple({ productId: "prod_test", publicKeys: [V.signature.public_key], appVersion: "1.0.0", store, machineId: machine, deviceName: "Lab PC", now: () => new Date("2026-12-05T00:00:00Z") });
  const req = JSON.parse(mk().offlineRequest());
  assert.equal(req.format, "purple-activation-request");
  assert.equal(req.fingerprint, mk().deviceId());
  assert.equal(req.instance_name, "Lab PC");
  assert.equal(mk().importLicenseFile("hello").reason, "bad_signature");
  const file = (payload) => JSON.stringify({ format: "purple-license", v: 1, license_key: "K", instance_id: "inst-1", payload, signature: V.signature.signature });
  assert.equal(mk().importLicenseFile(file(V.signature.tampered_payload)).reason, "bad_signature");
  assert.equal(mk().status().reason, "no_license", "nothing saved after a bad file");
  assert.equal(mk("other-mac").importLicenseFile(file(V.signature.payload)).reason, "wrong_device");
  const ok = mk().importLicenseFile(file(V.signature.payload));
  assert.equal(ok.valid, true);
  assert.equal(mk().status().valid, true, "and saved");
});
test("options are checked", () => {
  assert.throws(() => new Purple({ productId: "p", publicKeys: [], appVersion: "1" }), /public signing key/);
  assert.throws(() => new Purple({ productId: "", publicKeys: ["x"], appVersion: "1" }), /productId/);
  const key = V.signature.public_key;
  for (const bad of [["not-a-key"], [key + "AAAA"], [key, "not-a-key"], [""]]) {
    assert.throws(() => new Purple({ productId: "p", publicKeys: bad, appVersion: "1", store: new MemoryStore() }), /isn't a purple signing key/);
  }
  for (const base of ["https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com"]) {
    assert.equal(new Purple({ productId: "p", publicKeys: [key], appVersion: "1", apiBase: base, store: new MemoryStore() }).options.apiBase, "https://example.com");
  }
});
test("CommonJS build", () => {
  const require = createRequire(import.meta.url);
  const cjs = require("../dist/index.cjs");
  assert.equal(typeof cjs.Purple, "function");
  assert.equal(cjs.deviceIdFor(V.device.product_id, V.device.machine_id), V.device.expected);
});
test("FileStore writes a private file", () => {
  const dir = mkdtempSync(join(tmpdir(), "purple-"));
  const fs = new FileStore(join(dir, "a", "lic.json"));
  fs.write("{}");
  assert.equal(fs.read(), "{}");
  if (process.platform !== "win32") assert.equal(statSync(join(dir, "a", "lic.json")).mode & 0o777, 0o600);
  fs.remove();
  assert.equal(fs.read(), null);
  rmSync(dir, { recursive: true });
});

// ---------------------------------------------------------------------------------------------------------------------

const live = F ? test : test.skip;
const mk = (o = {}) => new Purple({ productId: F.productId, publicKeys: [F.publicKey], appVersion: "1.0.0", apiBase: F.api, store: o.store ?? new MemoryStore(), machineId: o.machine ?? "mac-a", deviceName: o.name ?? "Test Mac", ...o });
const dash = (method, path, body) => fetch(`${F.app}/api/licensing${path}`, { method, headers: { ...F.headers, Cookie: F.cookie, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });

live("activate, check online and offline, reinstall, seats", async () => {
  const p = mk();
  assert.equal(p.status().reason, "no_license");
  let r = await p.activate("PRPL-NOPE-NOPE-NOPE");
  assert.equal(r.valid, false); assert.equal(r.reason, "no_license"); assert.match(r.message, /not found/);
  r = await p.activate(F.otherKey);
  assert.equal(r.reason, "no_license", "another product's key doesn't work here");
  r = await p.activate(F.keys[0]);
  assert.equal(r.valid, true, JSON.stringify(r)); assert.equal(r.offline, false);
  assert.equal(r.license.device, p.deviceId()); assert.equal(r.license.activation_usage, 1);
  assert.ok(r.validUntil > new Date(Date.now() + 13 * 86400_000), "14-day offline grace from the tier");
  const off = p.status(); assert.equal(off.valid, true); assert.equal(off.offline, true);
  const on = await p.check(); assert.equal(on.valid, true); assert.equal(on.offline, false);
  // A reinstall on the same Mac takes the same seat.
  const again = await mk({ store: new MemoryStore() }).activate(F.keys[0]);
  assert.equal(again.license.instance_id, r.license.instance_id); assert.equal(again.license.activation_usage, 1);
  // A second Mac takes the second seat; a third is refused with purple's message.
  const b = await mk({ machine: "mac-b" }).activate(F.keys[0]); assert.equal(b.valid, true); assert.equal(b.license.activation_usage, 2);
  const c = await mk({ machine: "mac-c" }).activate(F.keys[0]); assert.equal(c.valid, false); assert.match(c.message, /activation limit/);
  assert.equal(c.reason, "activation_limit"); assert.equal(c.errorCode, "activation_limit");
  // A wrong key typed later doesn't sign the person out.
  await p.activate("PRPL-NOPE-NOPE-NOPE"); assert.equal(p.status().valid, true);
});

live("refusals: stable codes, and a refused reply never grants", async () => {
  const k = await (await dash("POST", "/licenses", { tier_id: F.tierId })).json();
  const store = new MemoryStore();
  const p = mk({ store, machine: "mac-r" });
  assert.equal((await p.activate(k.key)).valid, true);
  // This computer's activation disappears (the seat was removed): purple says instance_not_found, the saved yes is dropped.
  const saved = JSON.parse(store.read()); saved.instance_id = "gone"; store.write(JSON.stringify(saved));
  const r = await p.check();
  assert.equal(r.valid, false); assert.equal(r.reason, "not_activated"); assert.equal(r.errorCode, "instance_not_found");
  assert.equal(p.status().valid, false, "nothing to fall back on offline");
});

live("no network: the saved reply is used", async () => {
  const store = new MemoryStore();
  await mk({ store }).activate(F.keys[1]);
  const down = mk({ store, apiBase: "http://127.0.0.1:9" });
  const r = await down.check(); assert.equal(r.valid, true); assert.equal(r.offline, true);
  const late = mk({ store, apiBase: "http://127.0.0.1:9", now: () => new Date(Date.now() + 20 * 86400_000) });
  assert.equal((await late.check()).reason, "offline_too_long");
  // Copied to another computer: refused.
  assert.equal(mk({ store, machine: "mac-z", apiBase: "http://127.0.0.1:9" }).status().reason, "wrong_device");
});

live("disabled in the dashboard, then deactivated", async () => {
  const store = new MemoryStore();
  const p = mk({ store, machine: "mac-d" });
  assert.equal((await p.activate(F.keys[2])).valid, true);
  await dash("PATCH", `/licenses/${F.licenseIds[2]}`, { action: "suspend" });
  let r = await p.check(); assert.equal(r.valid, false); assert.equal(r.reason, "disabled");
  await dash("PATCH", `/licenses/${F.licenseIds[2]}`, { action: "restore" });
  r = await p.check(); assert.equal(r.valid, true);
  const d = await p.deactivate(); assert.equal(d.ok, true);
  assert.equal(p.status().reason, "no_license");
  const lic = await (await dash("GET", `/licenses/${F.licenseIds[2]}`)).json();
  assert.equal(lic.activation_usage ?? lic.license?.activation_usage ?? 0, 0);
});

live("updates: stable, beta toggle, download check", async () => {
  const p = mk({ appVersion: "1.0.0" });
  const u = await p.checkForUpdates({ platform: "linux", arch: "x64" });
  assert.equal(u.error, null); assert.equal(u.available, true); assert.equal(u.update.version, "2.0.0");
  assert.equal(u.update.install, "in_app"); assert.equal(u.update.file.sha256, "b".repeat(64)); assert.match(u.update.notesHtml, /<li>Faster<\/li>/);
  assert.equal(u.betaAllowed, true); assert.equal(p.betaAllowed, true);
  p.beta = true; assert.equal(p.beta, true);
  const b = await p.checkForUpdates({ platform: "linux", arch: "x64" });
  assert.equal(b.channel, "beta"); assert.equal(b.update.version, "2.1.0-beta.1");
  const none = await mk({ appVersion: "9.0.0" }).checkForUpdates({ platform: "linux", arch: "x64" });
  assert.equal(none.available, false);
  const missing = await mk({ productId: "prod_nope" }).checkForUpdates();
  assert.match(missing.error, /No product/);
  // Downloads are checked against their SHA-256.
  const body = Buffer.from("purple update file");
  const srv = createServer((_, res) => res.end(body)).listen(0);
  await new Promise((r) => srv.once("listening", r));
  const url = `http://127.0.0.1:${srv.address().port}/f`;
  const dir = mkdtempSync(join(tmpdir(), "purple-dl-"));
  const good = { ...u.update, file: { ...u.update.file, url, size: body.length, sha256: createHash("sha256").update(body).digest("hex") } };
  let seen = 0;
  assert.equal(await p.downloadUpdate(good, join(dir, "ok.bin"), (n) => { seen = n; }), join(dir, "ok.bin"));
  assert.equal(seen, body.length);
  await assert.rejects(p.downloadUpdate({ ...good, file: { ...good.file, sha256: "0".repeat(64) } }, join(dir, "bad.bin")), /checksum/);
  assert.equal(existsSync(join(dir, "bad.bin")), false);
  srv.close(); rmSync(dir, { recursive: true });
});
live("free trial: starts, works offline, same one after a reinstall, replaced by a key", async () => {
  const store = new MemoryStore();
  const t1 = await mk({ store, machine: "node-trial" }).startTrial();
  assert.equal(t1.valid, true); assert.equal(t1.license.trial, true); assert.equal(t1.licenseKey, null);
  assert.equal(mk({ store, machine: "node-trial" }).status().valid, true);
  const again = await mk({ store, machine: "node-trial" }).check();
  assert.equal(again.license.instance_id, t1.license.instance_id);
  const reinstall = await mk({ machine: "node-trial" }).startTrial();
  assert.equal(reinstall.license.instance_id, t1.license.instance_id);
  assert.equal(reinstall.license.expires_at, t1.license.expires_at);
  const k = await mk({ store, machine: "node-trial" }).activate(F.keys[2]);
  assert.equal(k.valid, true); assert.equal(Boolean(k.license.trial), false);
});

// Floating keys, against a fake purple: seats, the automatic check-in, release and taking a seat back.
test("floating keys: seats, check-ins and release", async (t) => {
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" }).x.replace(/-/g, "+").replace(/_/g, "/") + "=";
  let clock = Date.parse("2026-12-08T12:00:00Z");
  const seats = 1;
  const held = new Map(); // instance -> device
  let n = 0;
  const calls = [];
  const block = (lic) => { const payload = Buffer.from(JSON.stringify(lic)).toString("base64url"); return { payload, signature: sign(null, Buffer.from(payload), privateKey).toString("base64url") }; };
  const lic = (inst, device, ok = true) => ({ license_id: "lic_f", product_id: "prod_f", tier_id: "t", tier: "Studio", status: "active", valid: true, instance_id: ok ? inst : null, device: ok ? device : null,
    activation_limit: seats, activation_usage: held.size, launch_limit: null, launches_used: 0, launches_left: null, expires_at: null, checked_at: new Date(clock).toISOString(),
    valid_until: new Date(clock + (ok ? 300_000 : 0)).toISOString(), floating: true, lease_expires_at: ok ? new Date(clock + 300_000).toISOString() : null, heartbeat_seconds: 100, test_mode: false });
  const full = { error: "This license key's seat is in use.", error_code: "no_seats" };
  const fetchFake = async (url, init) => {
    const kind = url.split("/").pop(); const b = JSON.parse(init.body); calls.push(kind);
    const reply = (status, body) => ({ status, json: async () => body });
    if (kind === "activate") {
      const mine = [...held].find(([, d]) => d === b.fingerprint)?.[0];
      if (mine) return reply(200, { activated: true, instance: { id: mine }, purple: block(lic(mine, b.fingerprint)) });
      if (held.size >= seats) return reply(400, { activated: false, ...full, instance: null, purple: block(lic(null, null, false)) });
      const id = `i${++n}`; held.set(id, b.fingerprint);
      return reply(200, { activated: true, instance: { id }, purple: block(lic(id, b.fingerprint)) });
    }
    if (kind === "validate") {
      if (!held.has(b.instance_id)) return reply(404, { valid: false, error: "license_key instance not found.", purple: block(lic(null, null, false)) });
      return reply(200, { valid: true, instance: { id: b.instance_id }, purple: block(lic(b.instance_id, held.get(b.instance_id))) });
    }
    held.delete(b.instance_id); return reply(200, { deactivated: true });
  };
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const changes = [];
  const mk = (m) => new Purple({ productId: "prod_f", publicKeys: [pub], appVersion: "1", store: new MemoryStore(), machineId: m, fetch: fetchFake, now: () => new Date(clock), onStateChange: (s) => changes.push([m, s.valid, s.reason]) });
  const a = mk("a"), b = mk("b");
  assert.equal((await a.activate("K")).valid, true);
  const bs = await b.activate("K");
  assert.equal(bs.reason, "no_seats", "the only seat is taken");
  assert.equal(b.status().licenseKey, "K", "the key is kept to try again");
  // A checks in automatically every heartbeat.
  const before = calls.filter((c) => c === "validate").length;
  t.mock.timers.tick(100_000); await new Promise((r) => setImmediate(r));
  assert.equal(calls.filter((c) => c === "validate").length, before + 1, "A checked in");
  // A quits: the seat comes back, and B's next try (every minute while full) takes it.
  assert.equal((await a.release()).ok, true);
  t.mock.timers.tick(60_000); for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
  assert.deepEqual(changes.at(-1), ["b", true, null], "B was told it has a seat");
  // A opens again: all taken. B's seat is freed by the buyer: B's next check-in takes a seat back.
  assert.equal((await a.check()).reason, "no_seats");
  held.clear();
  assert.equal((await b.check()).valid, true, "B took a seat again");
  // Offline: a floating reply is only good until its lease runs out.
  clock += 301_000;
  const offline = new Purple({ productId: "prod_f", publicKeys: [pub], appVersion: "1", store: { read: () => JSON.stringify({ v: 1, license_key: "K", instance_id: [...held.keys()][0], payload: null, signature: null }), write() {}, remove() {} }, machineId: "b", now: () => new Date(clock) });
  assert.equal(offline.status().valid, false);
  a.stop(); b.stop();
});

test("protected content: opens the shared vector, refuses tampering", async () => {
  const { openSealed } = await import("../dist/index.js");
  const v = JSON.parse((await import("node:fs")).readFileSync(new URL("../../testdata/protected.json", import.meta.url), "utf8"));
  assert.equal(openSealed(v.device_secret, v.instance_id, v.sealed), v.plaintext);
  assert.throws(() => openSealed(v.device_secret, "another-instance", v.sealed));
  const bad = { ...v.sealed, data: v.sealed.data.slice(0, -2) + (v.sealed.data.endsWith("AA") ? "BA" : "AA") };
  assert.throws(() => openSealed(v.device_secret, v.instance_id, bad));
});

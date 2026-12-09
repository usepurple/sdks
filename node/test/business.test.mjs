// Business deployment: the key IT sets, and the proxy. Offline: a fake purple and a local proxy.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Purple, FileStore, MemoryStore, managedLicenseKey, proxyFor } from "../dist/index.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pub = publicKey.export({ format: "jwk" }).x.replace(/-/g, "+").replace(/_/g, "/") + "=";
const block = (lic) => { const payload = Buffer.from(JSON.stringify(lic)).toString("base64url"); return { payload, signature: sign(null, Buffer.from(payload), privateKey).toString("base64url") }; };

/** A fake purple that activates any key starting with GOOD-. */
function fakePurple() {
  const seen = [];
  const srv = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const b = JSON.parse(body || "{}");
      seen.push({ path: req.url, key: b.license_key, via: req.headers["x-via-proxy"] ?? null });
      const now = new Date();
      const good = String(b.license_key).startsWith("GOOD-");
      const lic = { license_id: "lic_1", product_id: "prod_b", tier: "Business", status: "active", valid: good, instance_id: good ? "inst_1" : null, device: good ? b.fingerprint : null,
        activation_limit: 10, activation_usage: 1, launch_limit: null, checked_at: now.toISOString(), valid_until: new Date(+now + 14 * 864e5).toISOString(), test_mode: true };
      res.setHeader("content-type", "application/json");
      if (!good) { res.statusCode = 404; return res.end(JSON.stringify({ activated: false, error: "license_key not found.", error_code: "key_not_found" })); }
      res.end(JSON.stringify({ activated: true, valid: true, instance: { id: "inst_1" }, purple: block(lic) }));
    });
  }).listen(0);
  return { srv, seen, url: () => `http://127.0.0.1:${srv.address().port}` };
}

const env = (vars, fn) => async () => {
  const old = {};
  for (const [k, v] of Object.entries(vars)) { old[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  try { await fn(); } finally { for (const [k, v] of Object.entries(old)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } }
};

test("managed key: environment variable, then the file next to the saved state", env({ PURPLE_LICENSE_KEY: undefined }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "purple-biz-"));
  try {
    assert.equal(managedLicenseKey({ productId: "prod_b", stateDir: dir }), null);
    writeFileSync(join(dir, "prod_b.license-key"), "  GOOD-FILE-1234\n");
    assert.equal(managedLicenseKey({ productId: "prod_b", stateDir: dir }), "GOOD-FILE-1234");
    process.env.PURPLE_LICENSE_KEY = "GOOD-ENV-5678";
    assert.equal(managedLicenseKey({ productId: "prod_b", stateDir: dir }), "GOOD-ENV-5678", "the environment comes first");
    process.env.PURPLE_LICENSE_KEY = "not a key";
    assert.equal(managedLicenseKey({ productId: "prod_b", stateDir: dir }), "GOOD-FILE-1234", "junk is ignored");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}));

test("managed key: activated silently on check, and IT can change it", env({ PURPLE_LICENSE_KEY: "GOOD-AAAA-1111", HTTPS_PROXY: undefined, https_proxy: undefined }, async () => {
  const f = fakePurple();
  try {
    const p = new Purple({ productId: "prod_b", publicKeys: [pub], appVersion: "1.0.0", apiBase: f.url(), store: new MemoryStore(), machineId: "pc-1", heartbeat: false });
    assert.equal(p.status().reason, "no_license");
    const s = await p.check();
    assert.equal(s.valid, true, `${s.reason} ${s.message}`);
    assert.equal(s.licenseKey, "GOOD-AAAA-1111");
    assert.equal(f.seen[0].path, "/v1/licenses/activate");
    await p.check();
    assert.equal(f.seen[1].path, "/v1/licenses/validate", "then it validates as usual");
    process.env.PURPLE_LICENSE_KEY = "GOOD-BBBB-2222";
    assert.equal((await p.check()).licenseKey, "GOOD-BBBB-2222", "a new key from IT is activated");
    process.env.PURPLE_LICENSE_KEY = "NOPE-CCCC-3333";
    const bad = await p.check();
    assert.equal(bad.valid, true, "the key the app has carries on");
    assert.equal(bad.licenseKey, "GOOD-BBBB-2222");
    assert.equal(p.status().licenseKey, "GOOD-BBBB-2222", "a wrong managed key doesn't sign anyone out");
    process.env.PURPLE_LICENSE_KEY = "GOOD-DDDD-4444";
    const off = new Purple({ productId: "prod_b", publicKeys: [pub], appVersion: "1.0.0", apiBase: f.url(), store: new MemoryStore(), machineId: "pc-2", managedKey: false, heartbeat: false });
    assert.equal((await off.check()).reason, "no_license", "managedKey: false turns it off");
  } finally { f.srv.close(); }
}));

test("proxy: HTTPS_PROXY and NO_PROXY", env({ HTTPS_PROXY: "http://proxy.corp:3128", NO_PROXY: "internal.corp,.svc.local" }, async () => {
  assert.equal(proxyFor("https://api.usepurple.dev/v1/x"), "http://proxy.corp:3128");
  assert.equal(proxyFor("https://licensing.internal.corp/v1/x"), null, "a NO_PROXY domain covers its subdomains, like curl");
  assert.equal(proxyFor("https://notinternal.corp/v1/x"), "http://proxy.corp:3128");
  assert.equal(proxyFor("https://internal.corp/v1/x"), null);
  assert.equal(proxyFor("https://a.svc.local/v1/x"), null);
  assert.equal(proxyFor("http://127.0.0.1:8803/v1/x"), null, "never for this computer");
}));

test("proxy: requests go through it (CONNECT for https, forwarding for http)", async () => {
  const f = fakePurple();
  let connects = 0, forwards = 0, auth = null;
  // A small proxy: forwards plain HTTP, tunnels CONNECT.
  const proxy = createServer((req, res) => {
    forwards++; auth = req.headers["proxy-authorization"] ?? null;
    const u = new URL(req.url);
    const up = request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method: req.method, headers: { ...req.headers, "x-via-proxy": "1" } }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    req.pipe(up);
  });
  proxy.on("connect", (req, sock) => {
    connects++;
    const [h, port] = req.url.split(":");
    const up = connect(Number(port), h, () => { sock.write("HTTP/1.1 200 Connection Established\r\n\r\n"); up.pipe(sock); sock.pipe(up); });
    up.on("error", () => sock.destroy());
  });
  proxy.listen(0);
  try {
    const px = `http://user:p%40ss@127.0.0.1:${proxy.address().port}`;
    // http to purple (a local test server) goes through the proxy when one is set explicitly.
    const p = new Purple({ productId: "prod_b", publicKeys: [pub], appVersion: "1.0.0", apiBase: f.url(), store: new MemoryStore(), machineId: "pc-9", proxy: px, managedKey: false, heartbeat: false });
    const s = await p.activate("GOOD-PROXY-0001");
    assert.equal(s.valid, true, `${s.reason} ${s.message}`);
    assert.equal(forwards, 1);
    assert.equal(f.seen.at(-1).via, "1");
    assert.equal(auth, `Basic ${Buffer.from("user:p@ss").toString("base64")}`);
    // https uses a CONNECT tunnel: an https address through the same proxy reaches the CONNECT handler.
    const { proxyFetch } = await import("../dist/business.js");
    await assert.rejects(proxyFetch(px)(`https://127.0.0.1:${f.srv.address().port}/v1/x`), "TLS to a plain server fails, but only after the tunnel opened");
    assert.equal(connects, 1);
  } finally { proxy.close(); f.srv.close(); }
});

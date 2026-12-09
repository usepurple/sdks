// Business deployment: a license key set by IT, and the computer's proxy. The same rules in every purple SDK:
//
// The managed key is the first of:
//   1. Mac: the app's managed preferences (a configuration profile for the app's bundle ID), key "LicenseKey".
//   2. Windows: HKLM\SOFTWARE\Policies\<vendor>\<appName>, value "LicenseKey", then the same under HKCU.
//   3. The PURPLE_LICENSE_KEY environment variable.
//   4. A file named <product ID>.license-key next to the saved state (the user's app-data purple folder), then
//      /etc/purple/<product ID>.license-key (Mac and Linux) or %ProgramData%\purple\<product ID>.license-key (Windows).
//
// The proxy is HTTPS_PROXY (or https_proxy, ALL_PROXY), unless NO_PROXY matches purple's address; otherwise, the
// system's proxy setting on Windows (Internet Options) and Mac (Network settings).
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as tlsConnect } from "node:tls";
import { userInfo } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";

export interface ManagedKeyPlaces {
  productId: string;
  /** Mac: the app's bundle ID, whose managed preferences can hold LicenseKey. */
  bundleId?: string;
  /** Windows: the folders under HKLM\SOFTWARE\Policies, like "Sleepy Panda" and "Nap Planner". */
  vendor?: string;
  appName?: string;
  /** The folder the saved state is in. */
  stateDir?: string;
}

const clean = (v: string | null | undefined) => {
  const t = (v ?? "").trim();
  return t.length >= 4 && t.length <= 200 && !/\s/.test(t) ? t : null;
};

function run(cmd: string, args: string[]): string | null {
  try { return execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 }); } catch { return null; }
}

function macManaged(bundleId: string): string | null {
  let user = "";
  try { user = userInfo().username; } catch { /* no user */ }
  for (const p of [user && `/Library/Managed Preferences/${user}/${bundleId}.plist`, `/Library/Managed Preferences/${bundleId}.plist`]) {
    if (!p || !existsSync(p)) continue;
    const v = clean(run("/usr/bin/plutil", ["-extract", "LicenseKey", "raw", "-o", "-", p]));
    if (v) return v;
  }
  return null;
}

function windowsPolicy(vendor: string, appName: string): string | null {
  for (const hive of ["HKLM", "HKCU"]) {
    const out = run("reg", ["query", `${hive}\\SOFTWARE\\Policies\\${vendor}\\${appName}`, "/v", "LicenseKey"]);
    const m = out?.match(/LicenseKey\s+REG_(?:EXPAND_)?SZ\s+(\S+)/);
    if (m) return clean(m[1]);
  }
  return null;
}

/** The license key IT set for this app on this computer, or null. */
export function managedLicenseKey(p: ManagedKeyPlaces): string | null {
  if (process.platform === "darwin" && p.bundleId) { const v = macManaged(p.bundleId); if (v) return v; }
  if (process.platform === "win32" && p.vendor && p.appName) { const v = windowsPolicy(p.vendor, p.appName); if (v) return v; }
  const env = clean(process.env.PURPLE_LICENSE_KEY);
  if (env) return env;
  const name = `${p.productId.replace(/[^\w.-]/g, "_")}.license-key`;
  const system = process.platform === "win32" ? join(process.env.ProgramData ?? "C:\\ProgramData", "purple") : "/etc/purple";
  for (const dir of [p.stateDir, system]) {
    if (!dir) continue;
    try { const v = clean(readFileSync(join(dir, name), "utf8")); if (v) return v; } catch { /* no file */ }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------
// Proxy

function bypassed(host: string, noProxy: string | undefined): boolean {
  if (!noProxy) return false;
  return noProxy.split(/[,\s]+/).filter(Boolean).some((e) => {
    if (e === "*") return true;
    const d = e.replace(/^\*?\./, "").replace(/:\d+$/, "").toLowerCase();
    return host === d || host.endsWith(`.${d}`);
  });
}

function systemProxy(): { url: string; bypass: string } | null {
  if (process.platform === "win32") {
    const out = run("reg", ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"]);
    if (!out || !/ProxyEnable\s+REG_DWORD\s+0x1/.test(out)) return null;
    const server = out.match(/ProxyServer\s+REG_SZ\s+(\S+)/)?.[1];
    if (!server) return null;
    // "host:port", or "http=host:port;https=host:port".
    const https = server.includes("=") ? server.split(";").find((x) => x.startsWith("https="))?.slice(6) : server;
    if (!https) return null;
    const bypass = (out.match(/ProxyOverride\s+REG_SZ\s+(\S+)/)?.[1] ?? "").replace(/;/g, ",").replace(/<local>/g, "");
    return { url: /^\w+:\/\//.test(https) ? https : `http://${https}`, bypass };
  }
  if (process.platform === "darwin") {
    const out = run("/usr/sbin/scutil", ["--proxy"]);
    if (!out || !/HTTPSEnable\s*:\s*1/.test(out)) return null;
    const host = out.match(/HTTPSProxy\s*:\s*(\S+)/)?.[1];
    const port = out.match(/HTTPSPort\s*:\s*(\d+)/)?.[1] ?? "8080";
    if (!host) return null;
    const ex = out.match(/ExceptionsList\s*:\s*<array>\s*\{([^}]*)\}/)?.[1] ?? "";
    const bypass = [...ex.matchAll(/:\s*(\S+)/g)].map((m) => m[1]).join(",");
    return { url: `http://${host}:${port}`, bypass };
  }
  return null;
}

let cachedSystem: { url: string; bypass: string } | null | undefined;

/** The proxy to reach `target` through, or null to go direct. */
export function proxyFor(target: string): string | null {
  const u = new URL(target);
  const host = u.hostname.toLowerCase();
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") return null;
  const env = process.env.HTTPS_PROXY ?? process.env.https_proxy ?? process.env.ALL_PROXY ?? process.env.all_proxy;
  if (env) return bypassed(host, process.env.NO_PROXY ?? process.env.no_proxy) ? null : env;
  if (cachedSystem === undefined) cachedSystem = systemProxy();
  if (!cachedSystem) return null;
  return bypassed(host, cachedSystem.bypass) ? null : cachedSystem.url;
}

/**
 * A fetch that tunnels HTTPS through `proxy` (HTTP CONNECT, with user:password in the proxy address if it has one).
 * Node's own fetch doesn't use proxies, so the SDK uses this when one applies.
 */
export function proxyFetch(proxy: string): typeof fetch {
  const p = new URL(proxy);
  const auth = p.username ? `Basic ${Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString("base64")}` : undefined;
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => { headers[k] = v; });
    const body = typeof init?.body === "string" ? init.body : undefined;
    if (body !== undefined) headers["content-length"] = String(Buffer.byteLength(body));
    const signal = init?.signal ?? undefined;
    return await new Promise<Response>((resolve, reject) => {
      if (signal?.aborted) return reject(signal.reason);
      const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
      const fail = (e: unknown) => reject(e instanceof Error ? e : new Error(String(e)));
      const done = (res: import("node:http").IncomingMessage) => {
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : v);
        const status = res.statusCode ?? 502;
        const stream = status === 204 || status === 304 ? null : (Readable.toWeb(res) as unknown as ReadableStream);
        resolve(new Response(stream, { status, headers: h }));
      };
      if (url.protocol !== "https:") {
        // Plain HTTP goes to the proxy with the full address.
        const req = httpRequest({ host: p.hostname, port: Number(p.port || 80), method: init?.method ?? "GET", path: url.href, headers: { ...headers, host: url.host, ...(auth ? { "proxy-authorization": auth } : {}) }, signal }, done);
        req.on("error", fail);
        req.end(body);
        return;
      }
      const tunnel = httpRequest({ host: p.hostname, port: Number(p.port || (p.protocol === "https:" ? 443 : 80)), method: "CONNECT", path: `${url.hostname}:${port}`, headers: { host: `${url.hostname}:${port}`, ...(auth ? { "proxy-authorization": auth } : {}) }, signal });
      tunnel.on("error", fail);
      tunnel.on("connect", (res, socket) => {
        if (res.statusCode !== 200) { socket.destroy(); return fail(new Error(`The proxy refused the connection (HTTP ${res.statusCode}).`)); }
        const tls = tlsConnect({ socket, servername: url.hostname });
        tls.on("error", fail);
        const req = httpsRequest({ host: url.hostname, port, method: init?.method ?? "GET", path: `${url.pathname}${url.search}`, headers: { ...headers, host: url.host }, createConnection: () => tls, signal }, done);
        req.on("error", fail);
        req.end(body);
      });
      tunnel.end();
    });
  }) as typeof fetch;
}

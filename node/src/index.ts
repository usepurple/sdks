/**
 * purple for Electron and Node apps: licensing that works offline, and updates with a Beta toggle.
 *
 *   const purple = new Purple({ productId: "prod_...", publicKeys: ["YOUR_PUBLIC_KEY"], appVersion: "2.4.1" });
 *   const state = await purple.activate(key);   // once, when the person enters their key
 *   const now = await purple.check();           // at launch: online if possible, the saved reply if not
 *   if (!now.valid) showLicenseWindow(now.message);
 *
 * Everything an app needs to know is in the returned state; nothing throws for an ordinary "no" (a wrong key, no
 * network, an expired license). See ../README.md for how all the purple SDKs behave.
 */
import { createDecipheriv, createHash, createPublicKey, randomBytes, verify as edVerify } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, createWriteStream, rmSync } from "node:fs";
import { hostname, homedir, platform as osPlatform, arch as osArch, release as osRelease } from "node:os";
import { dirname, join } from "node:path";
import { url as inspectorUrl } from "node:inspector";
import { managedLicenseKey, proxyFetch, proxyFor } from "./business.js";

export { managedLicenseKey, proxyFor } from "./business.js";

export const VERSION = "1.3.0";
const BAD_KEY = "purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys.";
export function reveal(hex: string): string {
  const k = [0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15];
  const b = Buffer.from(hex, "hex");
  for (let i = 0; i < b.length; i++) b[i] = b[i]! ^ k[i % k.length]! ^ ((i * 47) & 0xff);
  return b.toString("utf8");
}
const T = {
  api: reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f"),
  licenses: reveal("74b8c8abec5036a287bf9e06df"),
  trials: reveal("74b8c8abf44b3ca685bfd40684387ea0"),
  updates: reveal("74b8c8abf54931a69da988"),
  device: reveal("2bbb8bf4ec5c78a38cba921695747ae591"),
  checkpoint: reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa"),
};
const DEFAULT_API = T.api;
const DAY = 86_400_000;

export type Reason = "no_license" | "not_activated" | "expired" | "disabled" | "wrong_product" | "wrong_device" | "offline_too_long" | "clock_changed" | "bad_signature" | "no_seats"
  | "wrong_version" | "no_launches" | "activation_limit" | "tampered" | "vm_limit" | "server";

/** purple's stable reason for refusing a request. The `message` text is for people and may change; these don't. */
export type ErrorCode = "invalid_request" | "rate_limited" | "key_not_found" | "instance_not_found" | "disabled" | "expired" | "wrong_version"
  | "no_launches" | "activation_limit" | "no_seats" | "registration_required" | "unavailable" | "tampered" | "usage_limit" | "vm_limit";

/** The Reason for a refusal purple explained with an error code. */
function reasonFor(code: unknown, fallback: Reason): Reason {
  switch (code) {
    case "key_not_found": return "no_license";
    case "instance_not_found": return "not_activated";
    case "disabled": case "expired": case "wrong_version": case "no_launches": case "activation_limit": case "no_seats": case "tampered": case "vm_limit": return code;
    default: return fallback;
  }
}

/** What purple signed about the license. */
/** Protected content as purple sends it: sealed with this computer's own secret. Read it with protectedValue(). */
export interface SealedValues { alg: "chacha20-poly1305"; nonce: string; data: string }

export interface SignedLicense {
  /** Present when the product has protected content and this copy is activated. */
  protected?: SealedValues;
  license_id: string;
  product_id: string;
  tier_id: string;
  tier: string;
  features?: string[];
  status: "active" | "inactive" | "expired" | "disabled";
  valid: boolean;
  instance_id: string | null;
  device: string | null;
  activation_limit: number | null;
  activation_usage: number;
  registered: boolean;
  registration_required: boolean;
  expires_at: string | null;
  subscription_status: string | null;
  paid_through: string | null;
  version_major: number | null;
  /** The last major version the key works with (the same as version_major for one version). */
  version_major_max?: number | null;
  keep_versions_released_before: string | null;
  launch_limit: number | null;
  launches_used: number;
  launches_left: number | null;
  usage_limit?: number | null;
  usage_used?: number;
  usage_left?: number | null;
  usage_period?: "month" | "year" | null;
  usage_resets_at?: string | null;
  checked_at: string;
  valid_until: string;
  test_mode: boolean;
  /** A free trial (from startTrial), not a bought key. Its end date is expires_at. */
  trial?: boolean;
  /** A license file from offline activation. */
  offline_activation?: boolean;
  /** A floating key: this reply holds a seat until lease_expires_at. The SDK checks in every heartbeat_seconds while the app runs. */
  floating?: boolean;
  /** Set when purple refused the request this reply answers. Such a reply never grants anything: valid is false. */
  error_code?: ErrorCode | null;
  lease_expires_at?: string | null;
  heartbeat_seconds?: number | null;
  bundle?: { id: string; name: string; tier_id: string; tier: string } | null;
  nonce?: string;
  check_seed?: string;
  [extra: string]: unknown;
}

export interface LicenseState {
  /** Use the paid features. */
  valid: boolean;
  /** Why not, when `valid` is false. */
  reason: Reason | null;
  /** purple's own words, to show the person. */
  message: string | null;
  /** This answer came from the saved reply, not from purple just now. */
  offline: boolean;
  license: SignedLicense | null;
  /** When the saved reply stops working without going online. */
  validUntil: Date | null;
  /** The key on this device, if one was entered. */
  licenseKey: string | null;
  /** Where to send the person if their key has to be registered first. */
  registrationUrl: string | null;
  /** purple's stable code when it refused this request just now (see ErrorCode). */
  errorCode?: ErrorCode | null;
}

export interface Usage {
  limit: number | null;
  used: number;
  left: number | null;
  resetsAt: Date | null;
}

export interface Bundle {
  id: string;
  name: string;
  tierId: string;
  tier: string;
}

export interface UsageResult {
  ok: boolean;
  errorCode: ErrorCode | "unreachable" | "not_activated" | "server" | null;
  message: string | null;
  usage: Usage;
}

export interface Update {
  version: string;
  build: string | null;
  channel: "stable" | "beta";
  releasedAt: string;
  notes: string;
  notesHtml: string;
  /** in_app: download and install it. manual: open `pageUrl` or the file for the person to install themselves. */
  install: "in_app" | "manual";
  pageUrl: string | null;
  /** The person must update before using the app again. */
  critical: boolean;
  file: { url: string; filename: string; size: number; sha256: string; edSignature: string | null; platform: string | null; arch: string | null; minOs: string | null } | null;
}

export interface UpdateCheck {
  available: boolean;
  update: Update | null;
  channel: "stable" | "beta";
  /** Show the Beta toggle only when this is true. */
  betaAllowed: boolean;
  /** A newer version the key doesn't cover, with a message to show (for example, to renew). */
  blocked: { version: string; reason: string; message: string } | null;
  error: string | null;
}

export interface Store {
  read(): string | null;
  write(text: string): void;
  remove(): void;
}

/** Saves to one JSON file, readable only by this user. */
export class FileStore implements Store {
  constructor(readonly path: string) {}
  read() { try { return readFileSync(this.path, "utf8"); } catch { return null; } }
  write(text: string) {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, text, { mode: 0o600 });
    renameSync(tmp, this.path);
    try { chmodSync(this.path, 0o600); } catch { /* Windows */ }
  }
  remove() { rmSync(this.path, { force: true }); }
}

/** Keeps everything in memory (tests, or apps that save state themselves). */
export class MemoryStore implements Store {
  private text: string | null = null;
  read() { return this.text; }
  write(t: string) { this.text = t; }
  remove() { this.text = null; }
}

export interface PurpleOptions {
  /** From the product's page in the dashboard. */
  productId: string;
  /** Settings, Developers, Signing keys. Built into the app, so a reply can't be forged. More than one while rotating. */
  publicKeys: string[];
  /** This build's version, like "2.4.1". */
  appVersion: string;
  /** This build's release date (ISO). Lets keys that kept "versions released before" their expiry keep working. */
  appReleasedAt?: string;
  /** Your purple address, or your own domain connected in Settings, Domain. */
  apiBase?: string;
  /** Shown in the dashboard and the customer page. Defaults to the computer's name. */
  deviceName?: string;
  /** Where to save the key and the last reply. Defaults to a file in the user's app-data folder. In Electron, try
   *  `new FileStore(join(app.getPath("userData"), "license.json"))`. */
  store?: Store;
  /** For tests, or to send requests your own way. When set, the proxy settings below aren't used. */
  fetch?: typeof fetch;
  /**
   * Business deployment: a key IT sets is used when the app has none (or a different one). Default true. Set the
   * places it can come from with bundleId (Mac) and vendor and appName (Windows); the PURPLE_LICENSE_KEY environment
   * variable and the <productId>.license-key file always work.
   */
  managedKey?: boolean;
  /**
   * Tamper checks: with each activation and check, tell purple whether this app's code signature is intact and who
   * signed it (macOS code signing, Windows Authenticode), with the SHA-256 of the app's file. Default true.
   */
  integrityCheck?: boolean;
  codeFile?: string;
  vmCheck?: boolean;
  antiDebug?: boolean;
  /** Mac: the app's bundle ID, whose managed preferences (a configuration profile) can set LicenseKey. */
  bundleId?: string;
  /** Windows: the policy folders, HKLM\SOFTWARE\Policies\<vendor>\<appName>, whose LicenseKey value IT can set. */
  vendor?: string;
  appName?: string;
  /** A proxy address like "http://proxy:8080", or false to never use one. Default: HTTPS_PROXY and NO_PROXY, then the
   *  computer's own proxy setting (Windows and Mac). */
  proxy?: string | false;
  /** For tests: the current time. */
  now?: () => Date;
  /** For tests: the raw machine id. */
  machineId?: string;
  /** Seconds to wait for purple before using the saved reply. Default 10. */
  timeoutSeconds?: number;
  /**
   * Floating keys: called after each automatic check-in whose answer changed (the seat was lost or taken back). Show the
   * license window when `state.valid` turns false, for example with reason "no_seats".
   */
  onStateChange?: (state: LicenseState) => void;
  /** Floating keys: check in automatically while the app runs. Default true. Turn it off to call check() yourself. */
  heartbeat?: boolean;
}

interface Saved {
  v: 1;
  /** A free trial is saved (no key). */
  trial?: boolean;
  license_key: string | null;
  instance_id: string | null;
  payload: string | null;
  signature: string | null;
  latest_seen: string | null;
  beta: boolean;
  beta_allowed: boolean | null;
  /** The key is floating: with no seat held (after release(), or when all were taken), check() takes one. */
  floating?: boolean;
  /** This copy's own secret (32 bytes, base64url), sent with each activation and check. Protected content is sealed with it. */
  device_secret?: string;
}

const empty = (): Saved => ({ v: 1, license_key: null, instance_id: null, payload: null, signature: null, latest_seen: null, beta: false, beta_allowed: null });

// ---------------------------------------------------------------------------------------------------------------------
// Signatures and the device

const b64urlToBuf = (s: string) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");

const KEPT_REFUSALS: string[] = ["disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit"];

/** True if `signature` (base64url) is a valid Ed25519 signature of `payload` by one of `publicKeys` (base64, raw 32 bytes). */
export function compareVersions(a: string, b: string): number {
  const split = (v: string) => {
    const t = String(v).trim().replace(/^v/i, "");
    const at = t.indexOf("-");
    const main = at < 0 ? t : t.slice(0, at);
    const pre = at < 0 ? "" : t.slice(at + 1);
    return { main: main.split(/[.+_]/).map((x) => x.trim()), pre: pre ? pre.split(".") : null };
  };
  const part = (x: string | undefined, y: string | undefined) => {
    const xs = x ?? "0", ys = y ?? "0";
    const xn = /^\d+$/.test(xs), yn = /^\d+$/.test(ys);
    if (xn && yn) {
      const xt = xs.replace(/^0+/, ""), yt = ys.replace(/^0+/, "");
      if (xt.length !== yt.length) return xt.length < yt.length ? -1 : 1;
      return xt < yt ? -1 : xt > yt ? 1 : 0;
    }
    if (xn !== yn) return xn ? 1 : -1;
    return xs < ys ? -1 : xs > ys ? 1 : 0;
  };
  const pa = split(a), pb = split(b);
  for (let i = 0; i < Math.max(pa.main.length, pb.main.length); i++) { const d = part(pa.main[i], pb.main[i]); if (d) return d; }
  if (!pa.pre && !pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
    if (pa.pre[i] === undefined) return -1;
    if (pb.pre[i] === undefined) return 1;
    const d = part(pa.pre[i], pb.pre[i]); if (d) return d;
  }
  return 0;
}

export function verifySignature(payload: string, signature: string, publicKeys: string[]): boolean {
  const sig = b64urlToBuf(signature);
  if (sig.length !== 64) return false;
  for (const k of publicKeys) {
    try {
      const raw = Buffer.from(k.trim().replace(/-/g, "+").replace(/_/g, "/"), "base64");
      if (raw.length !== 32) continue;
      const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") }, format: "jwk" });
      if (edVerify(null, Buffer.from(payload, "utf8"), key, sig)) return true;
    } catch { /* try the next key */ }
  }
  return false;
}

let integrityMemo: string | null | undefined;
let integrityMemoCode: string | undefined;

function sha256File(path: string): string | null {
  try { return createHash("sha256").update(readFileSync(path)).digest("hex"); } catch { return null; }
}

export function defaultCodeFile(): string | undefined {
  const res = (process as { resourcesPath?: string }).resourcesPath;
  if (!process.versions.electron || !res) return undefined;
  const asar = join(res, "app.asar");
  return existsSync(asar) ? asar : undefined;
}

export function isStrictCheckpoint(productId: string, appVersion: string, seed: string, name: string): boolean {
  return createHash("sha256").update(`${T.checkpoint}${productId}:${appVersion}:${seed}:${name}`, "utf8").digest()[0]! < 128;
}

let windowsDebugger: { at: number; on: boolean } | null = null;

export function windowsDebuggerScript(pid: number): string {
  return `$t = Add-Type -PassThru -Name PurpleDbg -Namespace PurpleDbg -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool CheckRemoteDebuggerPresent(IntPtr h, ref bool p);'; $on = $false; [void]$t::CheckRemoteDebuggerPresent([System.Diagnostics.Process]::GetProcessById(${Math.trunc(pid)}).Handle, [ref]$on); Write-Output $on`;
}

export function debuggerAttached(): boolean {
  try { if (inspectorUrl()) return true; } catch { }
  if (process.execArgv.some((a) => /^--inspect(-brk|-port)?(=|$)/.test(a))) return true;
  try {
    if (osPlatform() === "darwin") {
      const r = spawnSync("/bin/ps", ["-o", "stat=", "-p", String(process.pid)], { timeout: 5000, encoding: "utf8" });
      return typeof r.stdout === "string" && r.stdout.includes("X");
    }
    if (osPlatform() === "linux") {
      const m = readFileSync("/proc/self/status", "utf8").match(/^TracerPid:\s*(\d+)/m);
      return Boolean(m && m[1] !== "0");
    }
    if (osPlatform() === "win32") {
      const now = Date.now();
      if (windowsDebugger && now - windowsDebugger.at < 60_000) return windowsDebugger.on;
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(windowsDebuggerScript(process.pid), "utf16le").toString("base64")], { timeout: 15000, encoding: "utf8", windowsHide: true });
      windowsDebugger = { at: now, on: typeof r.stdout === "string" && /true/i.test(r.stdout) };
      return windowsDebugger.on;
    }
  } catch { }
  return false;
}

/**
 * Tamper checks: this app's own code signature, as one short JSON string (worked out once per run).
 * {"os","signed","signer","sha256"}: signed is null when it can't be told (Linux, or the system tool is missing).
 */
export function integrityReport(exePath: string = process.execPath, codeFile: string | undefined = defaultCodeFile()): string | null {
  if (integrityMemo !== undefined && exePath === process.execPath && integrityMemoCode === codeFile) return integrityMemo;
  let signed: boolean | null = null, signer: string | null = null, sha256: string | null = null;
  const os = osPlatform();
  try {
    if (os === "darwin") {
      // The whole .app when there is one (its resources are sealed too), otherwise the file itself.
      const target = exePath.match(/^(.*?\.app)\//)?.[1] ?? exePath;
      const v = spawnSync("/usr/bin/codesign", ["--verify", "--strict", target], { timeout: 30000, encoding: "utf8" });
      signed = v.status === 0 ? true : v.status === 1 || v.status === 3 ? false : null;
      if (signed) {
        const d = spawnSync("/usr/bin/codesign", ["-dv", "--verbose=2", target], { timeout: 30000, encoding: "utf8" });
        const team = /^TeamIdentifier=(.+)$/m.exec(`${d.stderr ?? ""}${d.stdout ?? ""}`)?.[1]?.trim();
        signer = team && team !== "not set" ? team : null;
      }
    } else if (os === "win32") {
      const q = exePath.replace(/'/g, "''");
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", `$s = Get-AuthenticodeSignature -LiteralPath '${q}'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject`], { timeout: 30000, encoding: "utf8", windowsHide: true });
      const [status, subject] = (r.stdout ?? "").split(/\r?\n/).map((x) => x.trim());
      signed = status === "Valid" || status === "NotTrusted" ? true : status === "NotSigned" || status === "HashMismatch" ? false : null;
      signer = signed && subject ? (/CN=("[^"]+"|[^,]+)/.exec(subject)?.[1]?.replace(/^"|"$/g, "").trim() ?? null) : null;
    }
  } catch { signed = null; signer = null; }
  sha256 = sha256File(exePath);
  const code = codeFile ? sha256File(codeFile) : null;
  const out = JSON.stringify(code ? { v: 1, os, signed, signer, sha256, code } : { v: 1, os, signed, signer, sha256 });
  if (exePath === process.execPath) { integrityMemo = out; integrityMemoCode = codeFile; }
  return out;
}

const VM_PATTERNS: [string[], string][] = [
  [[" vmware"], "vmware"],
  [[" virtualbox", " innotek"], "virtualbox"],
  [[" parallels"], "parallels"],
  [[" qemu"], "qemu"],
  [[" kvm "], "kvm"],
  [[" xen ", " hvm domu "], "xen"],
  [[" bochs"], "bochs"],
  [[" bhyve"], "bhyve"],
  [[" virtualmac"], "apple"],
  [[" microsoft corporation virtual machine "], "hyperv"],
  [[" amazon ec2 "], "amazon"],
  [[" google compute engine "], "google"],
  [[" digitalocean"], "digitalocean"],
  [[" openstack"], "openstack"],
  [[" goldfish ", " ranchu ", " sdk gphone"], "android_emulator"],
];

export function vmClassify(vendor: string, product: string, hypervisor: boolean): string {
  const text = ` ${`${vendor ?? ""} ${product ?? ""}`.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().replace(/ +/g, " ")} `;
  for (const [needles, name] of VM_PATTERNS) if (needles.some((n) => text.includes(n))) return name;
  return hypervisor ? "other" : "";
}

const readText = (path: string) => { try { return readFileSync(path, "utf8").trim(); } catch { return ""; } };

function vmInputs(): [string, string, boolean] {
  const os = osPlatform();
  if (os === "darwin") {
    const sysctl = (name: string) => { try { return (spawnSync("/usr/sbin/sysctl", ["-n", name], { timeout: 5000, encoding: "utf8" }).stdout ?? "").trim(); } catch { return ""; } };
    return ["", sysctl("hw.model"), sysctl("kern.hv_vmm_present") === "1"];
  }
  if (os === "win32") {
    const r = spawnSync("reg.exe", ["query", "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS"], { timeout: 10000, encoding: "utf8", windowsHide: true });
    const value = (name: string) => new RegExp(`^\\s*${name}\\s+REG_SZ\\s+(.*)$`, "m").exec(r.stdout ?? "")?.[1]?.trim() ?? "";
    return [value("SystemManufacturer"), value("SystemProductName"), false];
  }
  const dmi = "/sys/class/dmi/id/";
  const vendor = [readText(`${dmi}sys_vendor`), readText(`${dmi}board_vendor`), readText("/sys/hypervisor/type")].filter(Boolean).join(" ");
  const flags = readText("/proc/cpuinfo").split("\n").find((l) => l.startsWith("flags")) ?? "";
  return [vendor, readText(`${dmi}product_name`), ` ${flags} `.includes(" hypervisor ")];
}

let vmMemo: string | null | undefined;

export function vmReport(): string | null {
  if (vmMemo === undefined) {
    try { const [vendor, product, hypervisor] = vmInputs(); vmMemo = vmClassify(vendor, product, hypervisor) || null; }
    catch { vmMemo = null; }
  }
  return vmMemo;
}

/** Opens protected content: ChaCha20-Poly1305 with the copy's secret, bound to its instance ID. */
export function openSealed(secret: string, instanceId: string, sealed: SealedValues): string {
  const key = b64urlToBuf(secret), nonce = b64urlToBuf(sealed.nonce), data = b64urlToBuf(sealed.data);
  if (sealed.alg !== "chacha20-poly1305" || key.length !== 32 || nonce.length !== 12 || data.length < 16) throw new Error("bad sealed values");
  const d = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  d.setAAD(Buffer.from(instanceId, "utf8"), { plaintextLength: data.length - 16 });
  d.setAuthTag(data.subarray(data.length - 16));
  return Buffer.concat([d.update(data.subarray(0, data.length - 16)), d.final()]).toString("utf8");
}

export function decodePayload(payload: string): SignedLicense | null {
  try { return JSON.parse(b64urlToBuf(payload).toString("utf8")) as SignedLicense; } catch { return null; }
}

/** The machine's own id: the Mac's IOPlatformUUID, Windows' MachineGuid, or Linux's /etc/machine-id. */
export function rawMachineId(): string {
  try {
    if (process.platform === "darwin") {
      const out = execFileSync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], { encoding: "utf8", timeout: 5000 });
      const m = out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/);
      if (m) return m[1]!;
    } else if (process.platform === "win32") {
      const out = execFileSync("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"], { encoding: "utf8", timeout: 5000, windowsHide: true });
      const m = out.match(/MachineGuid\s+REG_SZ\s+(\S+)/i);
      if (m) return m[1]!;
    } else {
      for (const p of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) if (existsSync(p)) { const v = readFileSync(p, "utf8").trim(); if (v) return v; }
    }
  } catch { /* fall through */ }
  return `host:${hostname()}`;
}

/** The same on every purple SDK. */
export function deviceIdFor(productId: string, machineId: string): string {
  return createHash("sha256").update(`${T.device}${productId}:${machineId.trim().toLowerCase()}`).digest("hex");
}

function defaultStore(productId: string): Store {
  const base = process.platform === "darwin" ? join(homedir(), "Library", "Application Support")
    : process.platform === "win32" ? (process.env.APPDATA ?? join(homedir(), "AppData", "Roaming"))
    : (process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"));
  return new FileStore(join(base, "purple", `${productId.replace(/[^\w.-]/g, "_")}.json`));
}

// ---------------------------------------------------------------------------------------------------------------------

export class Purple {
  readonly options: Required<Pick<PurpleOptions, "productId" | "publicKeys" | "appVersion" | "apiBase" | "deviceName">> & PurpleOptions;
  private store: Store;
  private fetchFn: typeof fetch;
  private now: () => Date;
  private device: string | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private lastValid: boolean | null = null;

  constructor(o: PurpleOptions) {
    if (!o.productId) throw new Error("purple: productId is required.");
    if (!o.publicKeys?.length) throw new Error("purple: add your public signing key (Settings, Developers) to publicKeys.");
    if (!o.appVersion) throw new Error("purple: appVersion is required.");
    for (const k of o.publicKeys) {
      const t = typeof k === "string" ? k.trim().replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "") : "";
      const raw = Buffer.from(t, "base64");
      if (raw.length !== 32 || raw.toString("base64").replace(/=+$/, "") !== t) throw new Error(BAD_KEY);
    }
    this.options = { apiBase: DEFAULT_API, deviceName: hostname(), ...o };
    this.options.apiBase = this.options.apiBase.replace(/\/+$/, "").replace(/\/v1$/, "").replace(/\/+$/, "");
    this.store = o.store ?? defaultStore(o.productId);
    this.fetchFn = o.fetch ?? ((input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const px = o.proxy === false ? null : o.proxy ?? proxyFor(url);
      return px ? proxyFetch(px)(input, init) : fetch(input, init);
    });
    this.now = o.now ?? (() => new Date());
  }

  /** The license key IT set for this app on this computer (business deployment), or null. */
  managedKey(): string | null {
    if (this.options.managedKey === false) return null;
    const stateDir = this.store instanceof FileStore ? dirname(this.store.path) : undefined;
    return managedLicenseKey({ productId: this.options.productId, bundleId: this.options.bundleId, vendor: this.options.vendor, appName: this.options.appName, stateDir });
  }

  /** This device's fingerprint (the same in every purple SDK). */
  deviceId(): string {
    return (this.device ??= deviceIdFor(this.options.productId, this.options.machineId ?? rawMachineId()));
  }

  private load(): Saved {
    const t = this.store.read();
    if (!t) return empty();
    try { const s = JSON.parse(t) as Saved; return s && s.v === 1 ? { ...empty(), ...s } : empty(); } catch { return empty(); }
  }
  private save(s: Saved) { this.store.write(JSON.stringify(s)); }

  private async post(path: string, body: Record<string, string>) {
    const res = await this.fetchFn(`${this.options.apiBase}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": `purple-node/${VERSION}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout((this.options.timeoutSeconds ?? 10) * 1000),
    });
    let json: Record<string, unknown> = {};
    try { json = (await res.json()) as Record<string, unknown>; } catch { /* not JSON: treated as unreachable */ throw new Error(`HTTP ${res.status}`); }
    return { status: res.status, json };
  }

  /** This copy's secret, made once and kept with the saved state. */
  private deviceSecret(s: Saved): string {
    if (!s.device_secret) {
      const stored = this.load().device_secret;
      s.device_secret = stored ?? randomBytes(32).toString("base64url");
      if (!stored) this.save({ ...this.load(), device_secret: s.device_secret });
    }
    return s.device_secret;
  }

  /**
   * Protected content: values the seller set in purple, sent only to activated copies and sealed for this computer.
   * Empty when the license isn't valid right now (offline checks included), or there's nothing protected.
   */
  protectedValues(): Record<string, string> {
    const st = this.status();
    const sealed = st.valid ? st.license?.protected : undefined;
    const s = this.load();
    if (!sealed || !s.device_secret || !s.instance_id) return {};
    try { return JSON.parse(openSealed(s.device_secret, s.instance_id, sealed)) as Record<string, string>; } catch { return {}; }
  }

  /** One protected value by name, or null. */
  protectedValue(name: string): string | null {
    return this.protectedValues()[name] ?? null;
  }

  features(): string[] {
    const st = this.status();
    return st.valid && Array.isArray(st.license?.features) ? st.license!.features!.filter((f) => typeof f === "string") : [];
  }

  hasFeature(code: string): boolean {
    return this.features().includes(code);
  }

  usage(): Usage {
    const lic = this.status().license;
    const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
    const at = typeof lic?.usage_resets_at === "string" ? new Date(lic.usage_resets_at) : null;
    return { limit: n(lic?.usage_limit), used: n(lic?.usage_used) ?? 0, left: n(lic?.usage_left), resetsAt: at && !Number.isNaN(at.getTime()) ? at : null };
  }

  bundle(): Bundle | null {
    const b = this.status().license?.bundle;
    if (!b || typeof b !== "object" || typeof b.id !== "string") return null;
    return { id: b.id, name: String(b.name ?? ""), tierId: String(b.tier_id ?? ""), tier: String(b.tier ?? "") };
  }

  async recordUsage(amount = 1): Promise<UsageResult> {
    if (!Number.isInteger(amount) || amount === 0 || Math.abs(amount) > 1000000) throw new Error("amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000");
    const s = this.load();
    if (!s.license_key || !s.instance_id) return { ok: false, errorCode: "not_activated", message: null, usage: this.usage() };
    const r = await this.call("use", s, { amount: String(amount) });
    if (r.unreachable || (r.status !== undefined && r.status >= 500)) return { ok: false, errorCode: "unreachable", message: null, usage: this.usage() };
    const j = r.json!;
    const block = j.purple as { payload?: string; signature?: string } | undefined;
    if (block?.payload && block.signature && verifySignature(block.payload, block.signature, this.options.publicKeys)) {
      const lic = decodePayload(block.payload);
      if (lic?.valid === true && lic.instance_id === s.instance_id) this.save({ ...this.load(), payload: block.payload, signature: block.signature });
    }
    const ok = j.used === true;
    const code = (j.error_code as ErrorCode | undefined) ?? null;
    return { ok, errorCode: ok ? null : (code ?? "server"), message: ok ? null : ((j.error as string | null) ?? null), usage: this.usage() };
  }

  /** Read the saved reply and decide, without the network. */
  status(): LicenseState {
    const s = this.load();
    const base = { offline: true, licenseKey: s.license_key, registrationUrl: null };
    if (!s.license_key && !(s.trial && s.payload)) return { ...base, valid: false, reason: "no_license", message: null, license: null, validUntil: null };
    if (!s.payload || !s.signature || !s.instance_id) return { ...base, valid: false, reason: "not_activated", message: null, license: null, validUntil: null };
    return this.judge(s, s.payload, s.signature, true);
  }

  /** Decide from a signed payload. Also records the latest time seen (to notice a clock turned back). */
  private judge(s: Saved, payload: string, signature: string, offline: boolean, serverMessage: string | null = null): LicenseState {
    const base = { offline, licenseKey: s.license_key, registrationUrl: null, message: serverMessage };
    if (!verifySignature(payload, signature, this.options.publicKeys)) return { ...base, valid: false, reason: "bad_signature", license: null, validUntil: null };
    const lic = decodePayload(payload);
    if (!lic) return { ...base, valid: false, reason: "bad_signature", license: null, validUntil: null };
    const parsedUntil = new Date(lic.valid_until);
    const validUntil = Number.isNaN(parsedUntil.getTime()) ? null : parsedUntil;
    const out = (valid: boolean, reason: Reason | null): LicenseState => ({ ...base, valid, reason, license: lic, validUntil });
    if (lic.product_id !== this.options.productId) return out(false, "wrong_product");
    // A "no" from purple (suspended, expired) comes without an instance, so it's decided before the device checks.
    if (lic.status === "disabled") return out(false, "disabled");
    if (!lic.valid) return out(false, reasonFor(lic.error_code, lic.status === "expired" ? "expired" : "server"));
    if (!lic.instance_id || lic.instance_id !== s.instance_id) return out(false, "not_activated");
    if (lic.device && lic.device !== this.deviceId()) return out(false, "wrong_device");
    const now = this.now();
    const latest = Math.max(Date.parse(s.latest_seen ?? "") || 0, Date.parse(lic.checked_at) || 0);
    if (offline && now.getTime() < latest - DAY) return out(false, "clock_changed");
    if (now.getTime() > latest) { s.latest_seen = now.toISOString(); this.save(s); }
    if (offline && (!validUntil || now > validUntil)) return out(false, lic.launch_limit != null ? "not_activated" : "offline_too_long");
    return out(true, null);
  }

  private async call(kind: "activate" | "validate" | "deactivate" | "use", s: Saved, extra: Record<string, string> = {}): Promise<{ state?: LicenseState; unreachable?: boolean; json?: Record<string, unknown>; status?: number }> {
    const body: Record<string, string> = { license_key: s.license_key ?? "", product_id: this.options.productId, app_version: this.options.appVersion };
    if (this.options.appReleasedAt) body.app_released_at = this.options.appReleasedAt;
    if (kind === "activate") { body.instance_name = this.options.deviceName; body.fingerprint = this.deviceId(); }
    else body.instance_id = s.instance_id ?? "";
    if (kind !== "deactivate") body.device_secret = this.deviceSecret(s);
    if (kind !== "deactivate" && this.options.integrityCheck !== false) { const r = integrityReport(process.execPath, this.options.codeFile ?? defaultCodeFile()); if (r) body.integrity = r; }
    if (kind !== "deactivate" && this.options.vmCheck !== false) { const vm = vmReport(); if (vm) body.vm = vm; }
    Object.assign(body, extra);
    try { return { ...(await this.post(`${T.licenses}${kind}`, body)) }; }
    catch { return { unreachable: true }; }
  }

  /** Activate a key on this device. Call it when the person enters their key. */
  async activate(licenseKey: string): Promise<LicenseState> {
    return this.afterCheck(await this.activateOnce(licenseKey));
  }

  private async activateOnce(licenseKey: string, extra: Record<string, string> = {}): Promise<LicenseState> {
    const key = licenseKey.trim();
    const s = this.load();
    const prev = { ...s };
    s.license_key = key;
    const r = await this.call("activate", s, extra);
    if (r.unreachable) return { valid: false, reason: "server", message: "Couldn't reach the license server. Check your internet connection and try again.", offline: true, license: null, validUntil: null, licenseKey: key, registrationUrl: null };
    const j = r.json!;
    const block = j.purple as { payload?: string; signature?: string } | undefined;
    const message = (j.error as string | null) ?? null;
    const registrationUrl = ((j.registration as { url?: string } | undefined)?.url) ?? null;
    if (j.activated !== true || !block?.payload || !block.signature) {
      // Floating, all seats taken: keep the key, so the next check() tries for a seat again.
      if (j.error_code === "no_seats") this.save({ ...s, instance_id: null, payload: null, signature: null, floating: true, trial: false });
      // Keep whatever worked before (a wrong key typed later shouldn't sign anyone out).
      else if (prev.license_key && prev.payload) this.save(prev);
      const lic = block?.payload ? decodePayload(block.payload) : null;
      const reason = reasonFor(j.error_code, r.status === 404 ? "no_license" : lic?.status === "expired" ? "expired" : lic?.status === "disabled" ? "disabled" : "server");
      return { valid: false, reason, message, offline: false, license: lic, validUntil: null, licenseKey: key, registrationUrl, errorCode: (j.error_code as ErrorCode | undefined) ?? null };
    }
    const inst = (j.instance as { id?: string } | null)?.id ?? decodePayload(block.payload)?.instance_id ?? null;
    s.instance_id = inst;
    s.trial = false;
    s.payload = block.payload;
    s.signature = block.signature;
    s.floating = decodePayload(block.payload)?.floating === true;
    this.save(s);
    return this.judge(s, block.payload, block.signature, false, message);
  }

  /**
   * Offline activation, step 1: the activation request for this computer, as text to save to a file
   * (for example "activation-request.json"). The person uploads it on their customer page from any computer that's online.
   */
  offlineRequest(): string {
    return JSON.stringify({ format: "purple-activation-request", v: 1, product_id: this.options.productId, fingerprint: this.deviceId(), instance_name: this.options.deviceName, app_version: this.options.appVersion, created_at: this.now().toISOString() }, null, 2) + "\n";
  }

  /**
   * Offline activation, step 2: open the license file the customer page gave back (its text). It's checked (signature,
   * product, this computer) and, if it's good, saved like an online activation.
   */
  importLicenseFile(text: string): LicenseState {
    let f: Record<string, unknown> | null = null;
    try { f = JSON.parse(text) as Record<string, unknown>; } catch { /* not JSON */ }
    const bad: LicenseState = { valid: false, reason: "bad_signature", message: "That isn't a purple license file.", offline: true, license: null, validUntil: null, licenseKey: null, registrationUrl: null };
    if (!f || f.format !== "purple-license" || f.v !== 1 || typeof f.payload !== "string" || typeof f.signature !== "string" || typeof f.license_key !== "string" || typeof f.instance_id !== "string") return bad;
    const prev = this.load();
    const s: Saved = { ...prev, trial: false, license_key: f.license_key, instance_id: f.instance_id, payload: f.payload, signature: f.signature };
    const state = this.judge(s, f.payload, f.signature, true);
    if (state.valid) this.save(s);
    else this.save(prev);
    return state;
  }

  /**
   * Start the free trial on this computer, or pick up the one it already has. A trial belongs to the computer: asking
   * again (after a reinstall, say) gives back the same trial with the same end date. Check `license.trial` and
   * `license.expires_at`. When the person enters a key, activate() replaces the trial. check() refreshes a trial too.
   */
  async startTrial(): Promise<LicenseState> {
    return this.trialOnce();
  }

  private async trialOnce(extra: Record<string, string> = {}): Promise<LicenseState> {
    const s = this.load();
    if (s.license_key) return extra.nonce ? this.checkOnce(extra) : this.check();
    let r: { status: number; json: Record<string, unknown> };
    const trialBody: Record<string, string> = { product_id: this.options.productId, fingerprint: this.deviceId(), instance_name: this.options.deviceName, app_version: this.options.appVersion };
    const vm = this.options.vmCheck !== false ? vmReport() : null;
    if (vm) trialBody.vm = vm;
    if (extra.nonce) trialBody.nonce = extra.nonce;
    if (extra.feature) trialBody.feature = extra.feature;
    try { r = await this.post(T.trials, trialBody); }
    catch { return s.trial ? this.status() : { valid: false, reason: "server", message: "Couldn't reach the license server. Check your internet connection and try again.", offline: true, license: null, validUntil: null, licenseKey: null, registrationUrl: null }; }
    const block = r.json.purple as { payload?: string; signature?: string } | undefined;
    const message = (r.json.error as string | null) ?? null;
    if (!block?.payload || !block.signature) {
      if (r.status >= 500 && s.trial) return this.status();
      return { valid: false, reason: reasonFor(r.json.error_code, "server"), message, offline: false, license: null, validUntil: null, licenseKey: null, registrationUrl: null };
    }
    const lic = decodePayload(block.payload);
    const t: Saved = { ...s, trial: true, license_key: null, instance_id: lic?.instance_id ?? null, payload: block.payload, signature: block.signature };
    const state = this.judge(t, block.payload, block.signature, false, message);
    if (state.license?.trial) this.save(t);
    return state;
  }

  /** Check the license: with purple when it can be reached, from the saved reply when it can't. Call it at launch. */
  async check(): Promise<LicenseState> {
    return this.afterCheck(await this.checkOnce());
  }

  private async checkOnce(extra: Record<string, string> = {}): Promise<LicenseState> {
    let s = this.load();
    // Business deployment: a key IT set wins, and is activated silently the first time it's seen. If it doesn't work,
    // the key the app already has carries on.
    const managed = this.managedKey();
    if (managed && managed !== s.license_key) {
      const r = await this.activateOnce(managed, extra);
      if (r.valid || !s.license_key) return r;
      s = this.load();
    }
    if (!s.license_key && s.trial) return this.trialOnce(extra);
    if (!s.license_key) return this.status();
    if (!s.instance_id) return s.floating ? this.activateOnce(s.license_key, extra) : this.status();
    const r = await this.call("validate", s, extra);
    if (r.unreachable || (r.status !== undefined && r.status >= 500)) return this.status();
    const j = r.json!;
    const block = j.purple as { payload?: string; signature?: string } | undefined;
    const message = (j.error as string | null) ?? null;
    const wasFloating = s.floating === true || (s.payload ? decodePayload(s.payload)?.floating === true : false);
    // Floating: this copy's seat was freed (by the buyer, or after it stopped checking in and another copy took it). Take one again.
    if (wasFloating && r.status === 404 && (j.error_code === "instance_not_found" || (!j.error_code && message?.includes("instance")))) return this.activateOnce(s.license_key, extra);
    const code = (j.error_code as ErrorCode | undefined) ?? null;
    if (r.status === 404) {
      // The key or this device's activation no longer exists (deleted, or deactivated from the dashboard).
      const gone = code === "instance_not_found" || (!code && Boolean(message?.includes("instance")));
      s.payload = null; s.signature = null;
      if (gone) s.instance_id = null;
      this.save(s);
      return { valid: false, reason: gone ? "not_activated" : "no_license", message, offline: false, license: null, validUntil: null, licenseKey: s.license_key, registrationUrl: null, errorCode: code };
    }
    if (!block?.payload || !block.signature) return this.status();
    if (code === "no_seats") return { valid: false, reason: "no_seats", message, offline: false, license: decodePayload(block.payload), validUntil: null, licenseKey: s.license_key, registrationUrl: null, errorCode: code };
    const next: Saved = { ...s, payload: block.payload, signature: block.signature };
    const lic = verifySignature(block.payload, block.signature, this.options.publicKeys) ? decodePayload(block.payload) : null;
    if (lic && (lic.valid === true || KEPT_REFUSALS.includes(code ?? lic.error_code ?? ""))) this.save(next);
    return { ...this.judge(next, block.payload, block.signature, false, message), errorCode: code };
  }

  async checkFeature(code: string): Promise<boolean> {
    if (!code) return false;
    const nonce = randomBytes(18).toString("base64url");
    const st = await this.checkOnce({ feature: code, nonce, count_launch: "false" });
    const has = st.valid && Array.isArray(st.license?.features) && st.license!.features!.includes(code);
    if (st.offline) return has;
    return has && st.license?.nonce === nonce;
  }

  verify(feature?: string): boolean {
    const st = this.status();
    this.refreshIfStale(st);
    if (!st.valid) return false;
    return feature ? Array.isArray(st.license?.features) && st.license!.features!.includes(feature) : true;
  }

  checkpoint(name: string, feature?: string): boolean {
    if (!name || !this.verify(feature)) return false;
    const seed = this.status().license?.check_seed ?? "";
    if (!isStrictCheckpoint(this.options.productId, this.options.appVersion, seed, name)) return true;
    if (this.options.integrityCheck !== false && integrityReport(process.execPath, this.options.codeFile ?? defaultCodeFile())?.includes('"signed":false')) return false;
    if (this.options.antiDebug && debuggerAttached()) return false;
    return true;
  }

  private refreshing = false;
  private lastRefresh = 0;

  private refreshIfStale(st: LicenseState) {
    if (this.refreshing || (!st.licenseKey && !st.license?.trial)) return;
    const now = this.now().getTime();
    const checked = Date.parse(st.license?.checked_at ?? "") || 0;
    if (now - checked < DAY || now - this.lastRefresh < DAY / 24) return;
    this.refreshing = true;
    this.lastRefresh = now;
    void this.checkOnce({ count_launch: "false" }).catch(() => undefined).finally(() => { this.refreshing = false; });
  }

  /** Floating keys: keep checking in while the seat is held, and tell the app when the answer changes. */
  private afterCheck(state: LicenseState, automatic = false): LicenseState {
    this.stop();
    const changed = this.lastValid !== null && this.lastValid !== state.valid;
    this.lastValid = state.valid;
    if (automatic && changed) { try { this.options.onStateChange?.(state); } catch { /* the app's own error */ } }
    const lic = state.license;
    const floating = lic?.floating === true || this.load().floating === true;
    if (floating && state.licenseKey && this.options.heartbeat !== false && (state.valid || state.reason === "no_seats" || state.offline)) {
      // Check in on purple's schedule. While all seats are taken, or purple can't be reached, try again every minute.
      const every = state.valid && !state.offline ? Math.max(60, lic?.heartbeat_seconds ?? 600) : 60;
      this.timer = setTimeout(() => { void this.checkOnce().then((st) => this.afterCheck(st, true), () => {}); }, every * 1000);
      // Never keep a Node process alive just to check in.
      (this.timer as { unref?: () => void }).unref?.();
    }
    return state;
  }

  /**
   * Floating keys: give this copy's seat back now, keeping the key, so another computer can use it. Call it when the
   * app quits (in Electron, on "before-quit"). The next check() takes a seat again. Does nothing for other keys.
   */
  async release(): Promise<{ ok: boolean; message: string | null }> {
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    const s = this.load();
    const lic = s.payload ? decodePayload(s.payload) : null;
    if (!lic?.floating || !s.license_key || !s.instance_id) return { ok: true, message: null };
    const r = await this.call("deactivate", s);
    if (r.unreachable) return { ok: false, message: "Couldn't reach the license server. The seat comes back on its own in a few minutes." };
    const ok = r.json!.deactivated === true || r.status === 404;
    if (ok) { s.instance_id = null; s.payload = null; s.signature = null; s.floating = true; this.save(s); }
    return { ok, message: ok ? null : ((r.json!.error as string) ?? null) };
  }

  /** Stop automatic check-ins without giving the seat back. */
  stop() { if (this.timer) { clearTimeout(this.timer); this.timer = null; } }

  /** Free this device's seat and forget the key here. */
  async deactivate(): Promise<{ ok: boolean; message: string | null }> {
    this.stop();
    const s = this.load();
    if (!s.license_key || !s.instance_id) { this.forget(); return { ok: true, message: null }; }
    const r = await this.call("deactivate", s);
    if (r.unreachable) return { ok: false, message: "Couldn't reach the license server. Check your internet connection and try again." };
    const ok = r.json!.deactivated === true || r.status === 404;
    if (ok) this.forget();
    return { ok, message: ok ? null : ((r.json!.error as string) ?? null) };
  }

  /** Remove the key and saved reply from this device without telling purple. */
  forget() {
    const s = this.load();
    this.save({ ...empty(), beta: s.beta, beta_allowed: s.beta_allowed });
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Updates

  /** The app's Beta toggle. Saved on this device. */
  get beta(): boolean { return this.load().beta; }
  set beta(on: boolean) { const s = this.load(); s.beta = on; this.save(s); }
  /** From the last update check: whether to show the Beta toggle. null until the first check. */
  get betaAllowed(): boolean | null { return this.load().beta_allowed; }

  async checkForUpdates(o: { beta?: boolean; platform?: string; arch?: string } = {}): Promise<UpdateCheck> {
    const s = this.load();
    const q = new URLSearchParams({
      product_id: this.options.productId, version: this.options.appVersion,
      platform: o.platform ?? ({ darwin: "mac", win32: "windows", linux: "linux" } as Record<string, string>)[osPlatform()] ?? osPlatform(),
      arch: o.arch ?? osArch(), channel: (o.beta ?? s.beta) ? "beta" : "stable",
    });
    const osv = osPlatform() === "darwin" ? (() => { try { return execFileSync("/usr/bin/sw_vers", ["-productVersion"], { encoding: "utf8", timeout: 3000 }).trim(); } catch { return ""; } })() : osRelease();
    if (/^\d+(\.\d+){0,3}$/.test(osv)) q.set("os_version", osv);
    if (s.license_key) q.set("license_key", s.license_key);
    if (s.instance_id) q.set("instance_id", s.instance_id);
    const none = (error: string | null): UpdateCheck => ({ available: false, update: null, channel: "stable", betaAllowed: s.beta_allowed ?? false, blocked: null, error });
    let res: Response;
    try {
      res = await this.fetchFn(`${this.options.apiBase}${T.updates}`, { method: "POST", headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": `purple-node/${VERSION}` }, body: JSON.stringify(Object.fromEntries(q)), signal: AbortSignal.timeout((this.options.timeoutSeconds ?? 10) * 1000) });
    } catch { return none("Couldn't reach the update server."); }
    let j: Record<string, unknown>;
    try { j = (await res.json()) as Record<string, unknown>; } catch { return none(`The update server answered with HTTP ${res.status}.`); }
    if (!res.ok) return none((j.error as string) ?? `HTTP ${res.status}`);
    const allowed = j.beta_allowed === true;
    if (s.beta_allowed !== allowed) { const t = this.load(); t.beta_allowed = allowed; this.save(t); }
    const l = j.latest as Record<string, unknown> | null;
    const f = l?.file as Record<string, unknown> | null | undefined;
    const parsed: Update | null = l ? {
      version: String(l.version), build: (l.build as string) ?? null, channel: l.channel === "beta" ? "beta" : "stable", releasedAt: String(l.released_at),
      notes: String(l.notes ?? ""), notesHtml: String(l.notes_html ?? ""), install: l.install === "manual" ? "manual" : "in_app", pageUrl: (l.page_url as string) ?? null,
      critical: l.critical === true,
      file: f ? { url: String(f.url), filename: String(f.filename), size: Number(f.size), sha256: String(f.sha256), edSignature: (f.ed_signature as string) ?? null, platform: (f.platform as string) ?? null, arch: (f.arch as string) ?? null, minOs: (f.min_os as string) ?? null } : null,
    } : null;
    const update = parsed && compareVersions(parsed.version, this.options.appVersion) > 0 ? parsed : null;
    const shut = (j.blocked as UpdateCheck["blocked"]) ?? null;
    const blocked = shut && compareVersions(String(shut.version), this.options.appVersion) > 0 ? shut : null;
    return { available: j.update_available === true && update !== null, update, channel: j.channel === "beta" ? "beta" : "stable", betaAllowed: allowed, blocked, error: null };
  }

  /** Download an update's file to `path`, checking its SHA-256. Throws if it doesn't match (the file is removed). */
  async downloadUpdate(update: Update, path: string, onProgress?: (received: number, total: number) => void): Promise<string> {
    if (!update.file) throw new Error("purple: this update has no file to download; open its pageUrl instead.");
    const res = await this.fetchFn(update.file.url, { headers: { "User-Agent": `purple-node/${VERSION}` } });
    if (!res.ok || !res.body) throw new Error(`purple: the download failed (HTTP ${res.status}).`);
    mkdirSync(dirname(path), { recursive: true });
    const hash = createHash("sha256");
    const out = createWriteStream(path);
    let got = 0;
    const reader = res.body.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        hash.update(value);
        got += value.length;
        if (!out.write(value)) await new Promise<void>((r) => out.once("drain", () => r()));
        onProgress?.(got, update.file.size);
      }
    } finally {
      await new Promise<void>((r) => out.end(() => r()));
    }
    if (hash.digest("hex") !== update.file.sha256.toLowerCase()) {
      rmSync(path, { force: true });
      throw new Error("purple: the downloaded file doesn't match its checksum, so it was deleted. Try again.");
    }
    return path;
  }
}

export default Purple;

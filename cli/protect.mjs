import { spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readdir, readFile, stat, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export const KINDS = ["node", "electron", "dotnet", "java", "python"];
export const TOOLS = {
  node: { name: "javascript-obfuscator", version: "4.1.1" },
  dotnet: { name: "Obfuscar", install: "dotnet tool install --global Obfuscar.GlobalTool" },
  java: { name: "ProGuard", install: "Download it from https://github.com/Guardsquare/proguard/releases, or brew install proguard on a Mac" },
  python: { name: "Nuitka", install: "python -m pip install nuitka" },
};
const TELLTALES = ["usepurple.dev", "/v1/licenses", "purple-device-v1", "purple-checkpoint-v1", "isLicensed", "checkLicense"];

export function obfuscatorConfig(kind) {
  return {
    compact: true,
    target: "node",
    sourceMap: false,
    selfDefending: false,
    renameGlobals: false,
    identifierNamesGenerator: "hexadecimal",
    stringArray: true,
    stringArrayEncoding: ["base64"],
    stringArrayThreshold: 1,
    stringArrayRotate: true,
    stringArrayShuffle: true,
    stringArrayWrappersCount: 2,
    stringArrayWrappersType: "function",
    splitStrings: true,
    splitStringsChunkLength: 8,
    controlFlowFlattening: true,
    controlFlowFlatteningThreshold: kind === "electron" ? 0.4 : 0.6,
    deadCodeInjection: false,
    numbersToExpressions: true,
    transformObjectKeys: false,
    unicodeEscapeSequence: false,
    ignoreImports: true,
    exclude: ["**/node_modules/**"],
  };
}

export function obfuscarConfig({ assembly, out }) {
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  return `<?xml version="1.0" encoding="utf-8"?>
<Obfuscator>
  <Var name="InPath" value="${esc(path.dirname(path.resolve(assembly)))}" />
  <Var name="OutPath" value="${esc(path.resolve(out))}" />
  <Var name="KeepPublicApi" value="false" />
  <Var name="HidePrivateApi" value="true" />
  <Var name="RenameProperties" value="true" />
  <Var name="RenameEvents" value="true" />
  <Var name="RenameFields" value="true" />
  <Var name="HideStrings" value="true" />
  <Var name="OptimizeMethods" value="true" />
  <Var name="SuppressIldasm" value="true" />
  <Module file="$(InPath)${path.sep}${esc(path.basename(assembly))}">
    <SkipNamespace name="UsePurple" />
  </Module>
</Obfuscator>
`;
}

export function proguardConfig({ jar, out, main }) {
  const javaHome = process.env.JAVA_HOME || "";
  const lib = javaHome ? `-libraryjars '${path.join(javaHome, "jmods", "java.base.jmod")}'(!**.jar;!module-info.class)` : "";
  return [
    `-injars '${path.resolve(jar)}'`,
    `-outjars '${path.resolve(out)}'`,
    lib,
    "-dontwarn",
    "-dontnote",
    "-ignorewarnings",
    "-keepattributes Signature,InnerClasses,EnclosingMethod",
    "-keep class dev.usepurple.** { public *; }",
    main ? `-keep public class ${main} { public static void main(java.lang.String[]); }` : "",
    "-repackageclasses ''",
    "-allowaccessmodification",
    "-overloadaggressively",
    "",
  ].filter((l) => l !== "").join("\n") + "\n";
}

export function nuitkaArgs({ script, out }) {
  return ["-m", "nuitka", "--standalone", "--onefile", "--python-flag=no_docstrings", "--python-flag=no_asserts", "--remove-output", "--assume-yes-for-downloads", `--output-dir=${path.resolve(out)}`, path.resolve(script)];
}

export function guessKind(target) {
  const t = target.toLowerCase();
  if (t.endsWith(".dll") || t.endsWith(".exe")) return "dotnet";
  if (t.endsWith(".jar")) return "java";
  if (t.endsWith(".py")) return "python";
  if (t.endsWith(".js") || t.endsWith(".mjs") || t.endsWith(".cjs")) return "node";
  return null;
}

async function walk(dir, out = []) {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) await walk(p, out);
    else if (e.isFile()) out.push(p);
  }
  return out;
}

export async function telltales(target) {
  const s = await stat(target).catch(() => null);
  if (!s) return [];
  const files = s.isDirectory() ? await walk(target) : [target];
  const found = new Set();
  for (const f of files) {
    if (f.includes(`${path.sep}node_modules${path.sep}`)) continue;
    const st = await stat(f);
    if (st.size > 200 * 1024 * 1024) continue;
    const text = (await readFile(f)).toString("latin1");
    for (const t of TELLTALES) if (text.includes(t)) found.add(`${t} in ${path.relative(process.cwd(), f) || f}`);
  }
  return [...found];
}

const quote = (a) => (/[\s"&|<>^]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a);
const defaultRun = (cmd, args, opts = {}) => process.platform === "win32"
  ? spawnSync(cmd, args.map(quote), { stdio: "inherit", shell: true, ...opts })
  : spawnSync(cmd, args, { stdio: "inherit", ...opts });
const has = (cmd, args, run) => {
  const r = run(cmd, args, { stdio: "ignore" });
  return r && r.status === 0;
};

export async function protect(o, { log = console.log, run = defaultRun } = {}) {
  const target = o.paths?.[0];
  if (!target) throw new Error("Give the build to protect, like: purple protect dist --for electron");
  const kind = o.kind || guessKind(target);
  if (!kind || !KINDS.includes(kind)) throw new Error(`Say what it is with --for: ${KINDS.join(", ")}. For Swift, C and C++, see purple names and the hardening guide.`);
  const exists = await stat(target).catch(() => null);
  if (!exists) throw new Error(`${target} doesn't exist.`);
  const base = target.replace(/[\\/]+$/, "");
  const ext = path.extname(base);
  const out = o.out || (kind === "python" ? `${path.dirname(path.resolve(base))}${path.sep}protected` : exists.isDirectory() ? `${base}-protected` : `${base.slice(0, base.length - ext.length)}-protected${ext}`);
  let status;
  if (kind === "node" || kind === "electron") {
    const dir = await mkdtemp(path.join(os.tmpdir(), "purple-protect-"));
    const config = path.join(dir, "obfuscator.json");
    await writeFile(config, JSON.stringify(obfuscatorConfig(kind), null, 2));
    if (path.resolve(out) !== path.resolve(target)) await cp(target, out, { recursive: true });
    const scripts = exists.isDirectory()
      ? (await walk(out)).filter((f) => /\.(c|m)?js$/.test(f) && !f.includes(`${path.sep}node_modules${path.sep}`)).map((f) => path.relative(out, f))
      : [""];
    const inDir = path.join(dir, "in"), outDir = path.join(dir, "out");
    for (const [i, rel] of scripts.entries()) {
      const name = path.join(inDir, `${i}.js`);
      await mkdir(path.dirname(name), { recursive: true });
      await cp(rel ? path.join(out, rel) : out, name);
    }
    log(`Protecting ${scripts.length} ${scripts.length === 1 ? "file" : "files"} in ${target} with ${TOOLS.node.name} ${TOOLS.node.version}...`);
    status = scripts.length ? run("npx", ["--yes", `${TOOLS.node.name}@${TOOLS.node.version}`, inDir, "--output", outDir, "--config", config]).status : 0;
    if (status === 0) for (const [i, rel] of scripts.entries()) await cp(path.join(outDir, `${i}.js`), rel ? path.join(out, rel) : out);
    await rm(dir, { recursive: true, force: true });
  } else if (kind === "dotnet") {
    if (!has("obfuscar.console", ["--help"], run)) throw new Error(`Obfuscar isn't installed. Install it once with: ${TOOLS.dotnet.install}`);
    const dir = await mkdtemp(path.join(os.tmpdir(), "purple-protect-"));
    const config = path.join(dir, "obfuscar.xml");
    await writeFile(config, obfuscarConfig({ assembly: target, out }));
    log(`Protecting ${target} with Obfuscar...`);
    status = run("obfuscar.console", [config]).status;
    await rm(dir, { recursive: true, force: true });
  } else if (kind === "java") {
    if (!has("proguard", ["-version"], run)) throw new Error(`ProGuard isn't installed. ${TOOLS.java.install}.`);
    const dir = await mkdtemp(path.join(os.tmpdir(), "purple-protect-"));
    const config = path.join(dir, "proguard.pro");
    await writeFile(config, proguardConfig({ jar: target, out, main: o.main }));
    log(`Protecting ${target} with ProGuard...`);
    status = run("proguard", [`@${config}`]).status;
    await rm(dir, { recursive: true, force: true });
  } else {
    const py = process.platform === "win32" ? "python" : "python3";
    if (!has(py, ["-m", "nuitka", "--version"], run)) throw new Error(`Nuitka isn't installed. Install it once with: ${TOOLS.python.install}`);
    log(`Compiling ${target} with Nuitka. This takes a few minutes...`);
    status = run(py, nuitkaArgs({ script: target, out })).status;
  }
  if (status !== 0) throw new Error(`The protect step failed (exit ${status}). Its output is above.`);
  const left = await telltales(out);
  log(`Protected build: ${out}`);
  if (left.length) log(`Still readable in it: ${left.join("; ")}. Rename these in your own code.`);
  else log("No telltale licensing text left in it.");
  if (kind === "electron") log("Pack the protected folder into your app.asar, then sign and notarize as usual.");
  return { kind, out, left };
}

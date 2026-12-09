// Makes CommonJS copies (dist/*.cjs) of the ES modules, so `require("@usepurple/sdk")` works too (Electron apps often
// use CommonJS).
import { readFileSync, writeFileSync } from "node:fs";

function convert(name, isMain) {
  let s = readFileSync(new URL(`./dist/${name}.js`, import.meta.url), "utf8");
  const names = [];
  const imported = new Set();
  s = s.replace(/^import \{([^}]+)\} from "([^"]+)";$/gm, (_, n, m) => {
    n.split(",").map((x) => x.trim().split(/\s+as\s+/).pop()).filter(Boolean).forEach((x) => imported.add(x));
    return `const {${n.replace(/\s+as\s+/g, ": ")}} = require("${m.replace(/\.js$/, ".cjs")}");`;
  });
  // Re-exports of names this module already imported.
  s = s.replace(/^export \{([^}]+)\} from "([^"]+)";$/gm, (_, n, m) => {
    const list = n.split(",").map((x) => x.trim()).filter(Boolean);
    list.forEach((x) => names.push(x));
    const missing = list.filter((x) => !imported.has(x));
    return missing.length ? `const {${missing.join(", ")}} = require("${m.replace(/\.js$/, ".cjs")}");` : "";
  });
  s = s.replace(/^export (class|function|const|async function) (\w+)/gm, (_, kind, n) => { names.push(n); return `${kind} ${n}`; });
  s = s.replace(/^export default (\w+);$/m, "");
  s = `"use strict";\n${s}\nmodule.exports = { ${names.join(", ")}${isMain ? ", default: Purple" : ""} };\n`;
  writeFileSync(new URL(`./dist/${name}.cjs`, import.meta.url), s);
}
convert("business", false);
convert("index", true);

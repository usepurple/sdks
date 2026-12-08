// Makes dist/index.cjs from dist/index.js, so `require("@usepurple/sdk")` works too (Electron apps often use CommonJS).
import { readFileSync, writeFileSync } from "node:fs";
let s = readFileSync(new URL("./dist/index.js", import.meta.url), "utf8");
const names = [];
s = s.replace(/^import \{([^}]+)\} from "([^"]+)";$/gm, (_, n, m) => `const {${n.replace(/\s+as\s+/g, ": ")}} = require("${m}");`);
s = s.replace(/^export (class|function|const|async function) (\w+)/gm, (_, kind, name) => { names.push(name); return `${kind} ${name}`; });
s = s.replace(/^export default (\w+);$/m, "");
s = `"use strict";\n${s}\nmodule.exports = { ${names.join(", ")}, default: Purple };\n`;
writeFileSync(new URL("./dist/index.cjs", import.meta.url), s);

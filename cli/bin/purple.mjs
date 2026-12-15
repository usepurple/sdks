#!/usr/bin/env node
import { main } from "../purple.mjs";

main(process.argv.slice(2), process.env).then((code) => { process.exitCode = code; }, (e) => {
  console.error(`purple: ${e && e.message ? e.message : e}`);
  process.exitCode = 1;
});

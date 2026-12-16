// Copies the PQAccount creation bytecode from the Foundry artifact into front/artifacts/PQAccount.json,
// so that a build without Foundry (Netlify) can still deploy dedicated 8141 accounts. Commit the result.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const src = fileURLToPath(new URL("../../contracts/out/PQAccount.sol/PQAccount.json", import.meta.url));
const dst = fileURLToPath(new URL("../artifacts/PQAccount.json", import.meta.url));
const object = JSON.parse(readFileSync(src, "utf8"))?.bytecode?.object;
if (typeof object !== "string" || !/^0x[0-9a-fA-F]+$/.test(object)) throw new Error(`no bytecode in ${src} (run forge build in contracts/)`);
mkdirSync(fileURLToPath(new URL("../artifacts/", import.meta.url)), { recursive: true });
writeFileSync(dst, JSON.stringify({ contractName: "PQAccount", bytecode: { object } }) + "\n");
console.log(`wrote ${dst} (${(object.length - 2) / 2} bytes)`);

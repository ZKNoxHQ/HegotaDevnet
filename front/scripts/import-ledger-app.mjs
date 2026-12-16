// Copies Ledger app builds into public/apps/<id>/<device>/ and registers them in public/apps/catalog.json,
// so the static front (Netlify) can sideload them with one click.
//
//   npm run import-ledger-app -w front -- <app repo dir> <id: falcon1024|ecml|shrincs|hss> [appName]
//
// For each build/<target>/ found (nanos2, nanox, stax, flex, apex_p): bin/app.hex (required), dbg/app.map, and
// app_load_params.json (appFlags, apiLevel, dataSize, installparamsSize...; check it against bin/app.apdu, the
// SDK's own load script) and bin/app.sha256 (the hash the device shows: the front checks it before installing).
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const [repo, id, appNameArg] = process.argv.slice(2);
if (!repo || !id) {
  console.error("usage: import-ledger-app <app repo dir> <id> [appName]");
  process.exit(1);
}
const TARGETS = { nanos2: "nanosp", nanox: "nanox", stax: "stax", flex: "flex", apex_p: "apexp" };
const pub = fileURLToPath(new URL("../public/apps/", import.meta.url));
const catalogFile = join(pub, "catalog.json");
const catalog = existsSync(catalogFile) ? JSON.parse(readFileSync(catalogFile, "utf8")) : { apps: [] };
let entry = catalog.apps.find((a) => a.id === id);
if (!entry) catalog.apps.push((entry = { id, label: id, description: "", appName: appNameArg ?? id, builds: {} }));
if (appNameArg) entry.appName = appNameArg;

function find(dir, name, depth = 3) {
  if (!existsSync(dir) || depth < 0) return undefined;
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (f === name) return p;
    if (statSync(p).isDirectory()) {
      const r = find(p, name, depth - 1);
      if (r) return r;
    }
  }
  return undefined;
}

let n = 0;
for (const [target, device] of Object.entries(TARGETS)) {
  const dir = join(repo, "build", target);
  const hex = join(dir, "bin", "app.hex");
  if (!existsSync(hex)) continue;
  const out = join(pub, id, device);
  mkdirSync(out, { recursive: true });
  copyFileSync(hex, join(out, "app.hex"));
  const build = { hex: `apps/${id}/${device}/app.hex` };
  const map = find(dir, "app.map");
  if (map) {
    copyFileSync(map, join(out, "app.map"));
    build.map = `apps/${id}/${device}/app.map`;
  }
  const params = find(dir, "app_load_params.json");
  if (params) {
    copyFileSync(params, join(out, "app_load_params.json"));
    build.params = `apps/${id}/${device}/app_load_params.json`;
  }
  const sha = join(dir, "bin", "app.sha256");
  if (existsSync(sha)) {
    copyFileSync(sha, join(out, "app.sha256"));
    build.sha256 = readFileSync(sha, "utf8").trim();
  }
  entry.builds[device] = build;
  console.log(`${id} ${device}: hex${map ? " + map" : ""}${params ? " + app_load_params.json" : " (no app_load_params.json: set flags/API level in the UI)"}`);
  n++;
}
if (!n) {
  console.error(`no build/<target>/bin/app.hex under ${repo} (run make TARGET=nanos2|stax|flex|nanox first)`);
  process.exit(1);
}
writeFileSync(catalogFile, JSON.stringify(catalog, null, 2) + "\n");
console.log(`updated ${catalogFile}`);

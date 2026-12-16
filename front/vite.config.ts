import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vitest/config";
import react from "@vitejs/plugin-react";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

/** Is a workspace package installed and resolvable to a file that exists (e.g. a built dist/)? */
function resolvable(name: string): boolean {
  try {
    const url = import.meta.resolve(name);
    return url.startsWith("file:") && existsSync(fileURLToPath(url));
  } catch {
    return false;
  }
}

/**
 * @pqh/sdk and @pqh/frametx: the package entry if it resolves, otherwise the workspace sources
 * (../sdk/src/index.ts: Vite compiles TS), otherwise a stub that makes the app fall back to mock mode.
 */
function workspacePackage(name: string, dir: string) {
  if (resolvable(name)) return { available: true, alias: undefined as string | undefined };
  const src = here(`../${dir}/src/index.ts`);
  if (existsSync(src)) return { available: true, alias: src };
  return { available: false, alias: here("./src/lib/missing.ts") };
}

const sdk = workspacePackage("@pqh/sdk", "sdk");
const frametx = workspacePackage("@pqh/frametx", "frametx");
const alias: Record<string, string> = {};
if (sdk.alias) alias["@pqh/sdk"] = sdk.alias;
if (frametx.alias) alias["@pqh/frametx"] = frametx.alias;

/**
 * virtual:pqaccount-artifact : creation bytecode of PQAccount, taken from the Foundry artifact at build time
 * (PQH_PQACCOUNT_ARTIFACT, default ../contracts/out/PQAccount.sol/PQAccount.json). null if absent.
 */
function pqAccountArtifact(): Plugin {
  const id = "virtual:pqaccount-artifact";
  // Netlify has no Foundry: fall back to the snapshot written by `npm run snapshot-artifact -w front` (artifacts/PQAccount.json)
  const forgeOut = here("../contracts/out/PQAccount.sol/PQAccount.json");
  const snapshot = here("./artifacts/PQAccount.json");
  const file = process.env.PQH_PQACCOUNT_ARTIFACT ?? (existsSync(forgeOut) || !existsSync(snapshot) ? forgeOut : snapshot);
  return {
    name: "pqh-pqaccount-artifact",
    resolveId: (s) => (s === id ? `\0${id}` : undefined),
    load(s) {
      if (s !== `\0${id}`) return;
      let bytecode: string | null = null;
      if (existsSync(file)) {
        this.addWatchFile(file);
        const obj = JSON.parse(readFileSync(file, "utf8"))?.bytecode?.object;
        if (typeof obj === "string" && /^0x[0-9a-fA-F]+$/.test(obj)) bytecode = obj;
      }
      return `export const pqAccountBytecode = ${JSON.stringify(bytecode)};\nexport const pqAccountArtifactPath = ${JSON.stringify(file)};`;
    },
  };
}

/**
 * virtual:pqh-deployments : the addresses written by contracts/script/Deploy.s.sol, read at build time from every
 * `<chainid>.json` of PQH_DEPLOYMENTS_DIR (default ../contracts/deployments). `{}` if the folder is absent.
 * The app picks the entry of the chain id read by eth_chainId (src/lib/deployments.ts).
 */
function pqhDeployments(): Plugin {
  const id = "virtual:pqh-deployments";
  const dir = process.env.PQH_DEPLOYMENTS_DIR ?? here("../contracts/deployments");
  return {
    name: "pqh-deployments",
    resolveId: (s) => (s === id ? `\0${id}` : undefined),
    load(s) {
      if (s !== `\0${id}`) return;
      const all: Record<string, unknown> = {};
      if (existsSync(dir)) {
        for (const f of readdirSync(dir)) {
          const m = /^(\d+)\.json$/.exec(f);
          if (!m) continue;
          const file = `${dir}/${f}`;
          this.addWatchFile(file);
          try {
            all[m[1]] = JSON.parse(readFileSync(file, "utf8"));
          } catch {
            // a malformed file is skipped, the fields stay editable by hand
          }
        }
      }
      return `export const deployments = ${JSON.stringify(all)};\nexport const deploymentsDir = ${JSON.stringify(dir)};`;
    },
  };
}

/**
 * Same-origin RPC proxy (/rpc -> PQH_RPC_TARGET) for `vite` and `vite preview`: the public devnet RPC sends no CORS
 * headers, so the browser cannot call it directly. netlify.toml does the same rewrite in production.
 */
const rpcTarget = process.env.PQH_RPC_TARGET ?? "https://rpc.hegota-devnet-0.ethpandaops.io";
const rpcProxy = {
  "/rpc": { target: rpcTarget, changeOrigin: true, secure: true, rewrite: (p: string) => p.replace(/^\/rpc/, "") },
};

export default defineConfig({
  plugins: [react(), pqAccountArtifact(), pqhDeployments()],
  server: { proxy: rpcProxy },
  preview: { proxy: rpcProxy },
  resolve: { alias },
  define: {
    __PQH_SDK_AVAILABLE__: JSON.stringify(sdk.available),
    __PQH_FRAMETX_AVAILABLE__: JSON.stringify(frametx.available),
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
  },
});

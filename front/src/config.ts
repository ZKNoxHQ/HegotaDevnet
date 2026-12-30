/**
 * Configuration réseau et adresses déployées. Valeurs par défaut ci-dessous ; l'UI les modifie et les
 * persiste dans localStorage (clé STORAGE_KEY). Le chain id n'est pas configuré : il est lu par eth_chainId.
 */
import { isAddress, type Address } from "viem";
import { SCHEMES } from "./lib/sizes";
import type { Mldsa65pLayout, Scheme } from "./lib/types";

export const STORAGE_KEY = "pqh.config.v1";

export interface SchemeAddresses {
  /** Vérifieur ERC-7913 (route relayer, isValidSignature). Vide : celui de deployments/<chainid>.json. */
  relayVerifier: Address | "";
  /** Vérifieur de frame PROOF 8141 (ZKNOX_dilithium65_proof / ZKNOX_falcon1024_proof). Vide : celui de deployments/<chainid>.json. */
  proofVerifier: Address | "";
}

export type ConfigMode = "default" | "custom";

export interface AppConfig {
  /**
   * "default": public devnet RPC (same-origin proxy), default explorer and the addresses of deployments/<chainid>.json
   * bundled in the build; the custom fields below are kept but ignored. "custom": the fields below apply (an empty
   * address still falls back to the deployment).
   */
  mode: ConfigMode;
  rpcUrl: string;
  explorerUrl: string;
  /** Implémentation PQAccount (compte 8141 et délégué 7702). */
  pqAccountImpl: Address | "";
  verifiers: Record<Scheme, SchemeAddresses>;
  /**
   * Valeur uint8 `scheme` passée à initialize() / au constructeur. Non fixée par la spec ;
   * PQAccount.sol (SCHEME_MLDSA65 = 1, SCHEME_FALCON1024 = 2) et @pqh/frametx (SCHEME_ID) utilisent 1 et 2.
   */
  schemeIds: Record<Scheme, number>;
  /** ML-DSA-65p: layout of the compiled key, fixed by the implementation behind the verifier. Vide : celui de deployments/<chainid>.json. */
  mldsa65pLayout: Mldsa65pLayout | "";
  /** ML-DSA-65p: contract that creates the key contracts, from deployments/<chainid>.json only (empty: the verifier). */
  mldsa65pKeyFactory: Address | "";
}

/** Name shown in the UI and given to wallets. */
export const NETWORK_NAME = "hegota-devnet-1";

/** Public hegota-devnet-1 RPC. Browsers cannot call it directly (no CORS headers), hence the same-origin proxy below. */
export const UPSTREAM_RPC_URL = "https://rpc.hegota-devnet-1.ethpandaops.io";
/**
 * Same-origin RPC path, proxied to UPSTREAM_RPC_URL: by Vite in dev/preview (vite.config.ts, PQH_RPC_TARGET)
 * and by a Netlify rewrite in production (netlify.toml). Keeps the front 100 % static.
 */
export const PROXY_RPC_PATH = "/rpc";

/** hegota-devnet-1 faucet (ethpandaops naming: faucet.<devnet>.ethpandaops.io). */
export const FAUCET_URL = "https://faucet.hegota-devnet-1.ethpandaops.io";

/** hegota-devnet-0 URLs that an earlier version stored as defaults: replaced by the devnet-1 ones on load. */
const OLD_NETWORK_URLS = ["https://rpc.hegota-devnet-0.ethpandaops.io", "https://dora.hegota-devnet-0.ethpandaops.io"];

export const DEFAULT_CONFIG: AppConfig = {
  mode: "default",
  rpcUrl: PROXY_RPC_PATH,
  explorerUrl: "https://dora.hegota-devnet-1.ethpandaops.io",
  pqAccountImpl: "",
  verifiers: {
    mldsa65: { relayVerifier: "", proofVerifier: "" },
    falcon1024: { relayVerifier: "", proofVerifier: "" },
    shrincs: { relayVerifier: "", proofVerifier: "" },
    hss: { relayVerifier: "", proofVerifier: "" },
    mldsa65p: { relayVerifier: "", proofVerifier: "" },
    ethshrincs: { relayVerifier: "", proofVerifier: "" },
  },
  schemeIds: { mldsa65: 1, falcon1024: 2, shrincs: 3, hss: 4, mldsa65p: 5, ethshrincs: 6 },
  mldsa65pLayout: "",
  mldsa65pKeyFactory: "",
};

/** VITE_MOCK=1 : SDK, frame tx et chaîne simulés. */
export const ENV_MOCK = import.meta.env.VITE_MOCK === "1" || import.meta.env.VITE_MOCK === "true";

function addr(v: unknown): Address | "" {
  return typeof v === "string" && isAddress(v) ? v : "";
}

/** Fusionne une valeur stockée (éventuellement partielle ou ancienne) avec les défauts. */
export function normalizeConfig(raw: unknown): AppConfig {
  const r = (raw && typeof raw === "object" ? raw : {}) as Partial<AppConfig>;
  let v = (r.verifiers ?? {}) as Partial<Record<Scheme, Partial<SchemeAddresses>>>;
  let ids = (r.schemeIds ?? {}) as Partial<Record<Scheme, number>>;
  // before v17, SHRINCS (SHA-256, scheme 3) was stored as "ethshrincs": move it to "shrincs"
  if (!("shrincs" in v) && !("shrincs" in ids) && ("ethshrincs" in v || "ethshrincs" in ids)) {
    const { ethshrincs: oldV, ...restV } = v;
    const { ethshrincs: oldId, ...restIds } = ids;
    v = { ...restV, shrincs: oldV };
    ids = { ...restIds, shrincs: oldId };
  }
  const num = (x: unknown, d: number) => (Number.isInteger(x) && (x as number) >= 0 && (x as number) < 256 ? (x as number) : d);
  const out: AppConfig = {
    mode: "default",
    // the old default (direct upstream URL) fails in browsers (CORS): migrate it to the proxy
    rpcUrl: typeof r.rpcUrl === "string" && r.rpcUrl && ![UPSTREAM_RPC_URL, ...OLD_NETWORK_URLS].includes(r.rpcUrl.replace(/\/$/, "")) ? r.rpcUrl : DEFAULT_CONFIG.rpcUrl,
    explorerUrl: typeof r.explorerUrl === "string" && r.explorerUrl && !OLD_NETWORK_URLS.includes(r.explorerUrl.replace(/\/$/, "")) ? r.explorerUrl : DEFAULT_CONFIG.explorerUrl,
    pqAccountImpl: addr(r.pqAccountImpl),
    verifiers: Object.fromEntries(
      SCHEMES.map((s) => [s, { relayVerifier: addr(v[s]?.relayVerifier), proofVerifier: addr(v[s]?.proofVerifier) }]),
    ) as Record<Scheme, SchemeAddresses>,
    schemeIds: Object.fromEntries(SCHEMES.map((s) => [s, num(ids[s], DEFAULT_CONFIG.schemeIds[s])])) as Record<Scheme, number>,
    mldsa65pLayout: r.mldsa65pLayout === "G3" || r.mldsa65pLayout === "X2" ? r.mldsa65pLayout : "",
    mldsa65pKeyFactory: "",
  };
  // no stored mode (config saved before v18): custom only if something differs from the defaults
  out.mode = r.mode === "default" || r.mode === "custom" ? r.mode : isDefaultSettings(out) ? "default" : "custom";
  return out;
}

/** True when RPC, explorer, addresses and scheme ids are the defaults (the mode is not compared). */
export function isDefaultSettings(c: AppConfig): boolean {
  const d = DEFAULT_CONFIG;
  return (
    c.rpcUrl === d.rpcUrl &&
    c.explorerUrl === d.explorerUrl &&
    c.pqAccountImpl === "" &&
    c.mldsa65pLayout === "" &&
    SCHEMES.every((s) => c.verifiers[s].relayVerifier === "" && c.verifiers[s].proofVerifier === "" && c.schemeIds[s] === d.schemeIds[s])
  );
}

/** The settings in force: the defaults in default mode, the stored values in custom mode. */
export function activeConfig(c: AppConfig): AppConfig {
  return c.mode === "default" ? DEFAULT_CONFIG : c;
}

export function loadConfig(storage: Storage | undefined = globalThis.localStorage): AppConfig {
  try {
    const s = storage?.getItem(STORAGE_KEY);
    return normalizeConfig(s ? JSON.parse(s) : {});
  } catch {
    return normalizeConfig({});
  }
}

export function saveConfig(cfg: AppConfig, storage: Storage | undefined = globalThis.localStorage): void {
  storage?.setItem(STORAGE_KEY, JSON.stringify(cfg));
}

export function explorerTx(cfg: AppConfig, hash: string): string {
  return `${cfg.explorerUrl.replace(/\/$/, "")}/tx/${hash}`;
}
export function explorerAddress(cfg: AppConfig, address: string): string {
  return `${cfg.explorerUrl.replace(/\/$/, "")}/address/${address}`;
}

/** A path such as "/rpc" is resolved against the page origin (viem needs an absolute URL). */
export function resolveRpcUrl(url: string, origin: string | undefined = globalThis.location?.origin): string {
  return url.startsWith("/") && origin ? `${origin}${url}` : url;
}

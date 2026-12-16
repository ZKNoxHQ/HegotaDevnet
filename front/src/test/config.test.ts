import { describe, expect, it } from "vitest";
import { DEFAULT_CONFIG, loadConfig, normalizeConfig, resolveRpcUrl, saveConfig, STORAGE_KEY } from "../config";

class MemStorage {
  m = new Map<string, string>();
  getItem(k: string) { return this.m.get(k) ?? null; }
  setItem(k: string, v: string) { this.m.set(k, v); }
  removeItem(k: string) { this.m.delete(k); }
}

describe("config", () => {
  it("valeurs par défaut : RPC et explorateur du devnet, schemes 1/2", () => {
    const c = normalizeConfig(undefined);
    expect(c.rpcUrl).toBe("/rpc");
    expect(normalizeConfig({ rpcUrl: "https://rpc.hegota-devnet-0.ethpandaops.io/" }).rpcUrl).toBe("/rpc");
    expect(normalizeConfig({ rpcUrl: "http://localhost:8545" }).rpcUrl).toBe("http://localhost:8545");
    expect(resolveRpcUrl("/rpc", "https://x.netlify.app")).toBe("https://x.netlify.app/rpc");
    expect(resolveRpcUrl("http://localhost:8545", "https://x.netlify.app")).toBe("http://localhost:8545");
    expect(c.explorerUrl).toBe("https://dora.hegota-devnet-0.ethpandaops.io");
    expect(c.schemeIds).toEqual({ mldsa65: 1, falcon1024: 2, shrincs: 3, hss: 4, mldsa65p: 5, ethshrincs: 6 });
  });

  it("rejette les adresses invalides et garde les valides", () => {
    const c = normalizeConfig({
      pqAccountImpl: "0x1234",
      verifiers: { mldsa65: { relayVerifier: "0x00000000000000000000000000000000000000a1" } },
    });
    expect(c.pqAccountImpl).toBe("");
    expect(c.verifiers.mldsa65.relayVerifier).toBe("0x00000000000000000000000000000000000000a1");
    expect(c.verifiers.falcon1024).toEqual({ relayVerifier: "", proofVerifier: "" });
  });

  it("aller-retour localStorage, JSON corrompu → défauts", () => {
    const s = new MemStorage() as unknown as Storage;
    const c = { ...DEFAULT_CONFIG, pqAccountImpl: "0x00000000000000000000000000000000000000b2" as const };
    saveConfig(c, s);
    expect(loadConfig(s)).toEqual(c);
    s.setItem(STORAGE_KEY, "{pas du json");
    expect(loadConfig(s)).toEqual(DEFAULT_CONFIG);
  });
});

describe("v18 mode", () => {
  it("a config saved before v18 is custom only if it differs from the defaults; default mode ignores the custom values", async () => {
    const { normalizeConfig, activeConfig } = await import("../config");
    const { mode: _m, ...old } = DEFAULT_CONFIG;
    expect(normalizeConfig(old).mode).toBe("default");
    const custom = normalizeConfig({ ...old, rpcUrl: "http://127.0.0.1:8545" });
    expect(custom.mode).toBe("custom");
    expect(activeConfig(custom).rpcUrl).toBe("http://127.0.0.1:8545");
    const back = { ...custom, mode: "default" as const };
    expect(activeConfig(back)).toEqual(DEFAULT_CONFIG);
    expect(normalizeConfig(back).rpcUrl).toBe("http://127.0.0.1:8545"); // kept for a later switch back
  });
});

describe("v17 migration", () => {
  it("a v16 config (SHRINCS stored as ethshrincs) becomes shrincs, ETHSHRINCS starts empty", async () => {
    const { normalizeConfig } = await import("../config");
    const a = "0x00000000000000000000000000000000000000c1";
    const c = normalizeConfig({ verifiers: { ethshrincs: { relayVerifier: a, proofVerifier: "" } }, schemeIds: { ethshrincs: 3 } });
    expect(c.verifiers.shrincs.relayVerifier).toBe(a);
    expect(c.schemeIds.shrincs).toBe(3);
    expect(c.verifiers.ethshrincs.relayVerifier).toBe("");
    expect(c.schemeIds.ethshrincs).toBe(6);
  });
});

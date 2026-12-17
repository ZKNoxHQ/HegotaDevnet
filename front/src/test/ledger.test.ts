import { describe, expect, it } from "vitest";
import { describeSigner, signForVerifier } from "../lib/flows";
import { ledgerConfirmHint, ledgerErrorMessage } from "../lib/ledger";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";
import type { Backend, PQSigner, Step } from "../lib/types";

const backend: Backend = { mock: true, sdk: mockSdk, frametx: mockFrametx };
const HASH = `0x${"11".repeat(32)}` as const;

/** Ledger Falcon factice dont signHash échoue avec le status word donné (comme LedgerStatusError du SDK). */
function failingLedger(statusCode: number): PQSigner {
  const base = mockSdk.ledgerFalconSigner(null);
  return { ...base, signHash: async () => Promise.reject(Object.assign(new Error(`device status ${statusCode.toString(16)}`), { statusCode })) };
}

describe("messages Ledger", () => {
  it("« Confirm on the device » pendant l'attente, puis la signature", async () => {
    const info = await describeSigner(backend, mockSdk.ledgerFalconSigner(null));
    const steps: Step[] = [];
    await signForVerifier(backend, info, HASH, (s) => steps.push(s));
    expect(steps[1]).toEqual({ label: "Ledger", value: ledgerConfirmHint("falcon1024"), kind: "info" });
    expect(steps[1].value).toMatch(/^Confirm on the device/);
    expect(steps[1].value).toMatch(/Falcon-1024/);
    expect(steps[2].label).toBe("Signature");
  });

  it("refus sur l'appareil (0x6985) et Blind signing désactivé (0xB00A) en clair", async () => {
    for (const [sw, re] of [
      [0x6985, /rejected on the Ledger/],
      [0xb00a, /Blind signing.*disabled.*settings/],
    ] as const) {
      const info = await describeSigner(backend, failingLedger(sw));
      const steps: Step[] = [];
      const err = await signForVerifier(backend, info, HASH, (s) => steps.push(s)).catch((e) => e);
      expect(err.message).toMatch(re);
      expect(steps.at(-1)).toMatchObject({ label: "Ledger", kind: "error" });
    }
    expect(ledgerErrorMessage(new Error("autre"))).toBeUndefined();
    expect(ledgerErrorMessage({ statusCode: 0x6a80 })).toBeUndefined();
  });

  it("les autres erreurs passent telles quelles", async () => {
    const info = await describeSigner(backend, failingLedger(0x6a80));
    await expect(signForVerifier(backend, info, HASH, () => {})).rejects.toThrow(/device status 6a80/);
  });
});

describe("HybridSigner : une seule app Ledger pour tous les schémas", () => {
  it("connectLedger passe par ledgerHybridSigner, avec le chemin du slot SHRINCS", async () => {
    const { connectLedger, shrincsSlotPath, LEDGER_APPS } = await import("../lib/ledger");
    const seen: { scheme: string; path?: string; depth?: number }[] = [];
    const sdk = { ...mockSdk, ledgerHybridSigner: (t: unknown, scheme: any, o: any = {}) => (seen.push({ scheme, path: o.path, depth: o.depth }), mockSdk.ledgerHybridSigner!(t, scheme, o)) };
    const b: Backend = { ...backend, sdk };
    for (const s of ["mldsa65", "mldsa65p", "falcon1024", "shrincs", "hss", "ethshrincs"] as const) {
      const { signer } = await connectLedger(b, s, { slot: 2, path: s === "shrincs" || s === "ethshrincs" ? undefined : "m/44'/60'/1'/0/0" });
      expect(signer.scheme).toBe(s);
      expect(LEDGER_APPS[s]).toMatch(/^HybridSigner/);
    }
    expect(seen.map((x) => x.scheme)).toEqual(["mldsa65", "mldsa65p", "falcon1024", "shrincs", "hss", "ethshrincs"]);
    expect(seen[5]).toEqual({ scheme: "ethshrincs", path: shrincsSlotPath(2), depth: 32 }); // ETHSHRINCS: same slots, another key
    expect(seen[3]).toEqual({ scheme: "shrincs", path: shrincsSlotPath(2), depth: 32 });
    expect(seen[3].path).toBe("m/44'/9005'/0'/0'/2'");
    expect(seen[4].path).toBeUndefined(); // HSS: clé de l'appareil, chemin ignoré
    expect(seen[0].path).toBe("m/44'/60'/1'/0/0");
    // defaults = HybridSigner app paths; an explicit path (advanced) overrides the SHRINCS slot
    seen.length = 0;
    await connectLedger(b, "falcon1024");
    await connectLedger(b, "mldsa65");
    await connectLedger(b, "shrincs", { slot: 1, path: "m/44'/9005'/0'/0'/7'" });
    expect(seen.map((x) => x.path)).toEqual(["m/44'/9004'/0'/0/0", "m/44'/60'/0'/0/0", "m/44'/9005'/0'/0'/7'"]);
  });

  it("chemins : validation et chemin effectif", async () => {
    const { pathError, effectivePath } = await import("../lib/ledger");
    expect(pathError("")).toBeUndefined();
    expect(pathError("m/44'/60'/0'/0/0")).toBeUndefined();
    expect(pathError("m/44h/60h/0h")).toBeUndefined();
    expect(pathError("44'/60'")).toBeTruthy();
    expect(pathError("m/44'/x")).toBeTruthy();
    expect(pathError("m/2147483648")).toBeTruthy();
    expect(effectivePath("hss", "m/1'")).toBeUndefined();
    expect(effectivePath("ethshrincs", "", 3)).toBe("m/44'/9005'/0'/0'/3'");
  });

  it("messages des status words propres à HybridSigner", () => {
    expect(ledgerErrorMessage({ statusCode: 0xb00b })).toMatch(/exhausted/);
    expect(ledgerErrorMessage({ statusCode: 0xb00c })).toMatch(/does not contain/);
    expect(ledgerErrorMessage({ statusCode: 0x6a88 })).toMatch(/No key/);
  });
});

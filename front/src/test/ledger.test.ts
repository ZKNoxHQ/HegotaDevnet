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

import { describe, expect, it } from "vitest";
import { big, checkAccountSigner, describeSigner } from "../lib/flows";
import { mockSdk } from "../lib/mock/sdk";
import { mockFrametx } from "../lib/mock/frametx";
import { DEFAULT_CONFIG } from "../config";
import type { Chain } from "../lib/chain";

describe("receipts of the hegota devnet", () => {
  it("frame gasUsed as [execution, state] (\"Cannot convert 0xfa0,0x0 to a BigInt\")", () => {
    expect(big(["0xfa0", "0x0"])).toBe(4000n);
    expect(big({ execution: "0x10", state: "0x1" })).toBe(17n);
    expect(big("0x1")).toBe(1n);
    expect(big(7)).toBe(7n);
    expect(big(undefined)).toBeUndefined();
    expect(big("nope")).toBeUndefined();
  });
});

describe("account / signer check before sending", () => {
  const backend = { mock: true, mockReason: "t", sdk: mockSdk, frametx: mockFrametx } as const;
  const account = { address: "0xd9F822332F278038BF692D1f555Db219a270C5D3", route: "8141" } as const;
  const chainWith = (scheme: number, pkHash: string) => ({ readAccountState: async () => ({ code: "0x", scheme, pkHash, relayNonce: 0n, balance: 0n }) }) as unknown as Chain;

  it("refuses a Falcon signer on an HSS account, accepts the matching one", async () => {
    const info = await describeSigner(backend, mockSdk.nobleSigner("falcon1024", new Uint8Array(48).fill(1)));
    await expect(checkAccountSigner(chainWith(4, "0x664623dce96a797278dfd0e28ce4de048da6263fe92f9b1ea3f7a1c7b9b5618d"), DEFAULT_CONFIG, account, info, () => {})).rejects.toThrow(
      /another key \(HSS.*Falcon-1024.*Nothing sent/,
    );
    await expect(checkAccountSigner(chainWith(DEFAULT_CONFIG.schemeIds.falcon1024, info.pkHash), DEFAULT_CONFIG, account, info, () => {})).resolves.toBeUndefined();
  });
});

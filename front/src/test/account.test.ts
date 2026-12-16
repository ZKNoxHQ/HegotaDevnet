import * as frametx from "@pqh/frametx";
import { describe, expect, it } from "vitest";
import { callsHash, delegationOf, encodeInitialize, relayedDigest } from "../lib/account";
import type { Call } from "../lib/types";

const calls: Call[] = [
  { to: "0x00000000000000000000000000000000000000c3", value: 10n ** 15n, data: "0x" },
  { to: "0x00000000000000000000000000000000000000d4", value: 0n, data: "0xdeadbeef" },
];
const account = "0x00000000000000000000000000000000000000e5" as const;
const f = frametx as unknown as Record<string, ((...a: unknown[]) => unknown) | undefined>;

describe("encodages PQAccount", () => {
  it("delegationOf reconnaît 0xef0100‖adresse", () => {
    expect(delegationOf(`0xef0100${account.slice(2)}`)).toBe(account);
    expect(delegationOf("0x6080")).toBeNull();
  });

  it.skipIf(typeof f.callsHash !== "function")("callsHash identique à @pqh/frametx", () => {
    expect(callsHash(calls)).toBe(f.callsHash!(calls));
  });

  it.skipIf(typeof f.relayedExecutionDigest !== "function")("digest EIP-712 identique à @pqh/frametx", () => {
    const p = { chainId: 7, account, calls, nonce: 3n, deadline: 1_900_000_000n };
    expect(relayedDigest(p)).toBe(f.relayedExecutionDigest!(p));
  });

  it.skipIf(typeof f.encodeInitialize !== "function")("initialize identique à @pqh/frametx (scheme 1 = ML-DSA-65)", () => {
    const pkHash = `0x${"11".repeat(32)}` as const;
    const rv = "0x00000000000000000000000000000000000000a1" as const;
    const pv = "0x00000000000000000000000000000000000000a2" as const;
    expect(encodeInitialize({ schemeId: 1, pkHash, relayVerifier: rv, proofVerifier: pv })).toBe(
      f.encodeInitialize!("mldsa65", pkHash, rv, pv),
    );
  });
});

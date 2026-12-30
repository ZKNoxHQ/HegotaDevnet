/** mldsa65p = ML-DSA-65 with the expanded key stored on chain (scheme 5): same keys as mldsa65; signature || 600-byte hint. */
export type Scheme = "mldsa65" | "falcon1024" | "shrincs" | "hss" | "mldsa65p" | "ethshrincs";

export interface PQSigner {
  scheme: Scheme;
  kind: "noble" | "ledger" | "software" | "keycard";
  /**
   * Raw public key (SPEC §1): ML-DSA-65 1952 B; Falcon-1024 1793 B (noble) or 2048 B uint16 LE (Ledger);
   * SHRINCS 48 B (pk_seed || sl_root || sf_root).
   */
  getPublicKey(): Promise<Uint8Array>;
  /**
   * Raw signature of a 32-byte hash. ML-DSA-65: 3309 B FIPS 204 (pure, empty context); mldsa65p: 3909 B, the same
   * followed by the hint of the hinted verifier (mldsa65hint.ts).
   * Falcon-1024: Round 3 detached compressed signature 0x3A || salt(40) || comp(s2), both signers.
   * SHRINCS: 548 + 16 (p - 1) B stateful (leaf depth p) or 5777 B stateless; STATEFUL signers consume a
   * counter at every call.
   */
  signHash(hash: Uint8Array): Promise<Uint8Array>;
}

/**
 * Structural subset of `@ledgerhq/hw-transport` `Transport` used by the Ledger signers
 * (WebHID, node-hid, Speculos...). `send` resolves with `data || SW` and rejects on a status
 * word outside `statusList`.
 */
export interface LedgerTransport {
  send(
    cla: number,
    ins: number,
    p1: number,
    p2: number,
    data?: any,
    statusList?: number[],
  ): Promise<Uint8Array>;
}

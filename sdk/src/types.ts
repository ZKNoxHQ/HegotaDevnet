export type Scheme = "mldsa65" | "falcon1024";

export interface PQSigner {
  scheme: Scheme;
  kind: "noble" | "ledger";
  /** Raw public key (SPEC §1): ML-DSA-65 1952 B; Falcon-1024 1793 B (noble) or 2048 B uint16 LE (Ledger). */
  getPublicKey(): Promise<Uint8Array>;
  /**
   * Raw signature of a 32-byte hash. ML-DSA-65: 3309 B FIPS 204 (pure, empty context).
   * Falcon-1024: Round 3 detached compressed signature 0x3A || salt(40) || comp(s2), both signers.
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

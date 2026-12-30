// EIP-8141 @ 19ca3abf transaction-hash vectors, as shipped in ethrex hegota-devnet-1
// (crates/common/types/testdata/eip8141_transaction_hash_vectors.json).
import { readFileSync } from 'node:fs';
import { type Hex } from 'viem';
import { describe, expect, test } from 'vitest';
import {
  Mode,
  computePayloadHash,
  computeSigHash,
  computeSigHash40,
  computeTxHash,
  deserialize,
  proofOf,
  serialize,
  signingPreimage,
  validateStatic,
} from '../src/index.ts';

type Vector = {
  name: string;
  validTransaction?: boolean;
  rawTransaction: Hex;
  signingPreimage?: Hex;
  sigHash: Hex;
  wideSigHash: Hex;
  txHash: Hex;
  payloadHash?: Hex;
  proofs?: { elidedData: Hex }[];
};

const vectors: Vector[] = JSON.parse(
  readFileSync(new URL('./vectors/eip8141-tx-hash-19ca3abf.json', import.meta.url), 'utf8'),
);

describe('EIP-8141 transaction-hash vectors', () => {
  test('there are 13 vectors', () => expect(vectors.length).toBe(13));

  for (const v of vectors) {
    test(v.name, () => {
      const tx = deserialize(v.rawTransaction);
      expect(serialize(tx)).toBe(v.rawTransaction);
      if (v.validTransaction === false) expect(() => validateStatic(tx)).toThrow();
      else validateStatic(tx);
      if (v.payloadHash) expect(computePayloadHash(tx)).toBe(v.payloadHash);
      if (!v.signingPreimage) return; // elided-flag-set: an invalid transaction, no hash defined
      expect(signingPreimage(tx)).toBe(v.signingPreimage);
      expect(computeSigHash(tx)).toBe(v.sigHash);
      expect(computeSigHash40(tx)).toBe(v.wideSigHash);
      expect(computeTxHash(tx)).toBe(v.txHash);
      for (const p of v.proofs ?? []) expect(v.signingPreimage).toContain(p.elidedData.slice(2));
    });
  }

  test('same-length proof: same hashes, other payload hash; longer proof: new sig hash', () => {
    const tx = deserialize(vectors.find((v) => v.name === 'mixed')!.rawTransaction);
    const i = tx.frames.findIndex((f) => f.mode === Mode.PROOF);
    const d = tx.frames[i].data;
    const same = structuredClone(tx);
    same.frames[i].data = `${d.slice(0, -2)}${d.endsWith('ff') ? '00' : 'ff'}` as Hex;
    expect(computeSigHash(same)).toBe(computeSigHash(tx));
    expect(computeTxHash(same)).toBe(computeTxHash(tx));
    expect(computePayloadHash(same)).not.toBe(computePayloadHash(tx));
    const longer = structuredClone(tx);
    longer.frames[i].data = `${d}00`;
    expect(computeSigHash(longer)).not.toBe(computeSigHash(tx));
    expect(proofOf(longer.frames[i]).length).toBe(proofOf(tx.frames[i]).length + 2);
  });

  test('rejects non-canonical and malformed encodings', () => {
    const raw = vectors[0].rawTransaction;
    expect(() => deserialize(`0x04${raw.slice(4)}`)).toThrow(/type 0x06/);
    // nonce 0x07 re-encoded with a leading zero byte: 0x07 -> 0x820007 (list length +2)
    const bad = raw.replace('0x06f85b01c007', '0x06f85d01c0820007') as Hex;
    expect(() => deserialize(bad)).toThrow();
  });
});

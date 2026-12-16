// EIP-8141 @ 2a8d5a46 assets/eip-8141/transaction-hash-vectors.json (identical at 4ac9c0fd and on master).
import { readFileSync } from 'node:fs';
import { concat, keccak256, toRlp, type Hex } from 'viem';
import { describe, expect, test } from 'vitest';
import {
  Mode,
  computeSigHash,
  computeTxHash,
  computeWitnessHash,
  deserialize,
  proofDigests,
  proofOf,
  serialize,
  signingPreimage,
} from '../src/index.ts';

type Vector = {
  name: string;
  rawTransaction: Hex;
  sigHash: Hex;
  proofDigests: Hex[];
  witnessHash: Hex;
  txHash: Hex;
  partial?: { signingPreimage: Hex; proofInputs: ({ digest: Hex } | { proof: Hex })[] };
};

const vectors: Vector[] = JSON.parse(
  readFileSync(new URL('./vectors/eip8141-tx-hash-2a8d5a46.json', import.meta.url), 'utf8'),
);

describe('EIP-8141 transaction-hash vectors', () => {
  test('there are 5 vectors', () => expect(vectors.length).toBe(5));

  for (const v of vectors) {
    test(v.name, () => {
      const tx = deserialize(v.rawTransaction);
      expect(serialize(tx)).toBe(v.rawTransaction);
      expect(computeSigHash(tx)).toBe(v.sigHash);
      expect(proofDigests(tx)).toEqual(v.proofDigests);
      expect(computeWitnessHash(tx)).toBe(v.witnessHash);
      expect(computeTxHash(tx)).toBe(v.txHash);
      if (v.partial) {
        expect(signingPreimage(tx)).toBe(v.partial.signingPreimage);
        expect(keccak256(v.partial.signingPreimage)).toBe(v.sigHash);
        // Rebuild the tx hash with one proof known only by its digest.
        const digests = v.partial.proofInputs.map((p) => ('digest' in p ? p.digest : keccak256(p.proof)));
        const witness = keccak256(concat(digests));
        expect(witness).toBe(v.witnessHash);
        expect(keccak256(concat(['0x06', toRlp([v.sigHash, witness])]))).toBe(v.txHash);
      }
    });
  }

  test('same-length proof: same sig hash, new tx hash; longer proof: new sig hash', () => {
    const tx = deserialize(vectors.find((v) => v.name === 'mixed')!.rawTransaction);
    const i = tx.frames.findIndex((f) => f.mode === Mode.PROOF);
    const d = tx.frames[i].data;
    const same = structuredClone(tx);
    same.frames[i].data = `${d.slice(0, -2)}${d.endsWith('ff') ? '00' : 'ff'}` as Hex;
    expect(computeSigHash(same)).toBe(computeSigHash(tx));
    expect(computeTxHash(same)).not.toBe(computeTxHash(tx));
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

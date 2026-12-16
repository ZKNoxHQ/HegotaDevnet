// Writes test/vectors/sponsored-secp256k1.json: a sponsored PQ frame tx (Falcon-1024 relay vector of
// contracts/test/vectors/relay_vectors.json, sponsor key 0x…8141 as in besu's ProtocolVerifiersTest), used by
// test/sponsored.test.ts and by the geth cross-check (test/gen/geth_sponsored_test.go).
//   node test/gen/sponsored-vector.ts
import { readFileSync, writeFileSync } from 'node:fs';
import { privateKeyToAddress } from 'viem/accounts';
import { getAddress, type Address, type Hex } from 'viem';
import {
  buildSponsoredPqFrameTx,
  computeSigHash,
  computeTxHash,
  serialize,
  signSponsoredFrameTx,
} from '../../src/index.ts';

export const SPONSOR_KEY: Hex = `0x${'0'.repeat(60)}8141`;

export async function sponsoredVector() {
  const rv = JSON.parse(readFileSync(new URL('../../../contracts/test/vectors/relay_vectors.json', import.meta.url), 'utf8'));
  const calls = rv.calls.map((c: { to: Address; value: string; data: Hex }) => ({ to: getAddress(c.to), value: BigInt(c.value), data: c.data }));
  const sponsor = privateKeyToAddress(SPONSOR_KEY);
  const unsigned = buildSponsoredPqFrameTx({
    chainId: BigInt(rv.chainId),
    sender: rv.account,
    nonce: 1n,
    sponsor,
    fees: { maxPriorityFeePerGas: 1_000_000_000n, maxFee: 10n ** 16n },
    calls,
    relayNonce: BigInt(rv.nonce),
    deadline: BigInt(rv.deadline),
    verifierPk: rv.falcon1024.verifierPk,
    verifierSig: rv.falcon1024.verifierSig,
  });
  const { tx, sigHash } = await signSponsoredFrameTx(unsigned, SPONSOR_KEY);
  return {
    sponsorKey: SPONSOR_KEY,
    sponsor,
    sender: rv.account as Address,
    chainId: rv.chainId,
    sigHash,
    sigHashUnsigned: computeSigHash(unsigned),
    txHash: computeTxHash(tx),
    proofFrameData: tx.frames[0].data,
    rawTransaction: serialize(tx),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const v = await sponsoredVector();
  writeFileSync(new URL('../vectors/sponsored-secp256k1.json', import.meta.url), `${JSON.stringify(v, null, 2)}\n`);
  console.log(v.sigHash, v.txHash, (v.rawTransaction.length - 2) / 2, 'bytes');
}

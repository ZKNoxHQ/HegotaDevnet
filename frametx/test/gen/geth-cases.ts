// Writes the input of geth_devnet1_test.go: real transactions of the accounts created by `npm run e2e:8141` on a local
// node, unsent, with the state they need (code of every deployed contract, the account's storage). For each scheme:
// gas key (public mempool), sponsored and direct with a contract PROOF verifier (both valid in blocks only).
//   RPC_URL=http://127.0.0.1:18545 PRIVATE_KEYS=<falcon1024 gas key>,<mldsa65 one>,... npx tsx frametx/test/gen/geth-cases.ts out.json
import { readFileSync, writeFileSync } from 'node:fs';
import { bytesToHex, encodeAbiParameters, hexToBytes, keccak256, type Address, type Hex } from 'viem';
import { privateKeyToAddress } from 'viem/accounts';
import { nobleSigner, toVerifierPk, toVerifierSig } from '../../../sdk/src/index.ts';
import { mldsa65RelayPk } from '../../../scripts/lib/mldsa65p-e2e.ts';
import {
  buildGasKeyFrameTx, buildPqFrameTx, buildSponsoredPqFrameTx, computeTxHash, publicMempoolRejection, relayedExecutionDigest, rpc, serialize,
  signGasKeyFrameTx, signPqFrameTx, signSponsoredFrameTx, type FrameTx, type Scheme,
} from '../../src/index.ts';

const url = process.env.RPC_URL!;
const call = <T>(m: string, p: unknown[]) => rpc<T>(url, m, p);
const chainId = BigInt(await call<Hex>('eth_chainId', []));
const dep = JSON.parse(readFileSync(`contracts/deployments/${chainId}.json`, 'utf8')) as Record<string, string>;
const code: Record<string, Hex> = {};
for (const v of Object.values(dep)) if (/^0x[0-9a-fA-F]{40}$/.test(v)) code[v.toLowerCase()] ??= await call<Hex>('eth_getCode', [v, 'latest']);
// contracts created by the constructors above are immutables of their code (PUSH32 left-padded address), not in the file
for (const c of Object.values(code))
  for (const [, a] of c.matchAll(/7f0{24}([0-9a-f]{40})/g)) {
    const at = `0x${a}`;
    if (code[at]) continue;
    const x = await call<Hex>('eth_getCode', [at, 'latest']);
    if (x !== '0x') code[at] = x;
  }
const slotOf = (ns: string) => {
  const inner = BigInt(keccak256(new TextEncoder().encode(ns))) - 1n;
  return BigInt(keccak256(encodeAbiParameters([{ type: 'uint256' }], [inner]))) & ~0xffn;
};
const slots = [...[0n, 1n, 2n, 3n, 4n].map((i) => slotOf('pqh.storage.PQAccount') + i), slotOf('pqh.storage.GasKey')];
const hex32 = (x: bigint) => `0x${x.toString(16).padStart(64, '0')}` as Hex;
const out: unknown[] = [];
const keysByScheme = process.env.PRIVATE_KEYS!.split(',') as Hex[];
for (const [i, scheme] of (['falcon1024', 'mldsa65'] as Scheme[]).entries()) {
  const key = keysByScheme[i];
  const signerAddress = privateKeyToAddress(key);
  const { A, B } = JSON.parse(readFileSync(`e2e-out/8141-${scheme}-keys.json`, 'utf8'));
  const sender = A.account as Address;
  const signer = nobleSigner(scheme, hexToBytes(A.seed));
  const pk = toVerifierPk(scheme, await signer.getPublicKey());
  const relayPk = scheme === 'mldsa65' ? await mldsa65RelayPk(signer) : bytesToHex(pk);
  const nonce = BigInt(await call<Hex>('eth_getTransactionCount', [sender, 'latest']));
  const storage = Object.fromEntries(await Promise.all(slots.map(async (s) => [hex32(s), await call<Hex>('eth_getStorageAt', [sender, hex32(s), 'latest'])])));
  const calls = [{ to: B.account as Address, value: 10n ** 15n, data: '0x' as Hex }];
  const relayNonce = BigInt(storage[hex32(slots[4])]);
  const deadline = 2n ** 40n;
  const verifierSig = bytesToHex(toVerifierSig(scheme, await signer.signHash(hexToBytes(relayedExecutionDigest({ chainId, account: sender, calls, nonce: relayNonce, deadline })))));
  const base = { chainId, sender, nonce, calls, fees: { maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 7n } };
  const relayed = { ...base, relayNonce, deadline, verifierPk: relayPk, verifierSig };
  const txs: [string, FrameTx][] = [
    ['gaskey', (await signGasKeyFrameTx(buildGasKeyFrameTx({ ...relayed, gasKey: signerAddress }), key)).tx],
    ['sponsored', (await signSponsoredFrameTx(buildSponsoredPqFrameTx({ ...relayed, sponsor: signerAddress }), key)).tx],
  ];
  const direct = buildPqFrameTx({ ...base, proofVerifier: dep[`${scheme}Proof`] as Address, verifierPk: bytesToHex(pk), sigLength: scheme === 'mldsa65' ? 3309 : 2088 });
  txs.push(['direct', (await signPqFrameTx(direct, signer, bytesToHex(pk), toVerifierSig)).tx]);
  const accountCode = await call<Hex>('eth_getCode', [sender, 'latest']);
  for (const [route, tx] of txs)
    out.push({ name: `${route}-${scheme}`, raw: serialize(tx), hash: computeTxHash(tx), public: !publicMempoolRejection(tx), sender, payer: route === 'sponsored' ? signerAddress : sender, recipient: B.account, nonce: Number(nonce), accountCode, storage });
}
writeFileSync(process.argv[2], JSON.stringify({ chainId: Number(chainId), code, cases: out }));
console.log(`${out.length} cases`);

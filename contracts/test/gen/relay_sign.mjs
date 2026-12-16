// Relay vectors for test/PQAccount.t.sol: an EIP-712 RelayedExecution digest computed by ethers (independent of the
// contract), signed with @noble/post-quantum 0.8.0 ML-DSA-65 (pure, empty context) and Falcon-1024.
// Run from a directory holding ETHDILITHIUM js/{mldsa65,ntt_mldsa,utils_mldsa}.js and node_modules with
// @noble/post-quantum@0.8.0, @noble/hashes, ethers 6:
//   node relay_sign.mjs > relay_raw.json   (then falcon7913_vectors.py-like conversion: relay_vectors.py)
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { falcon1024 } from '@noble/post-quantum/falcon.js';
import { publicKeyToBlob65 } from './mldsa65.js';
import { createHash } from 'node:crypto';

const sha = (s) => new Uint8Array(createHash('sha256').update(s).digest());
const hex = (u) => ethers.hexlify(u);

const CHAIN_ID = 31337n; // forge default
const EOA_KEY = '0x' + (0xa11cen).toString(16).padStart(64, '0'); // test EOA (vm.addr(0xA11CE))
const account = ethers.computeAddress(EOA_KEY);
const target = '0x00000000000000000000000000000000C0FFEE00';
const iface = new ethers.Interface(['function ping(uint256)']);
const calls = [
  { to: '0x000000000000000000000000000000000000bEEF', value: 10n ** 15n, data: '0x' },
  { to: target, value: 0n, data: iface.encodeFunctionData('ping', [42n]) },
];
const callsHash = ethers.keccak256(
  ethers.AbiCoder.defaultAbiCoder().encode(['tuple(address to,uint256 value,bytes data)[]'], [calls]),
);
const nonce = 0n;
const deadline = 1n << 40n;
const domain = { name: 'PQAccount', version: '1', chainId: CHAIN_ID, verifyingContract: account };
const types = { RelayedExecution: [{ name: 'callsHash', type: 'bytes32' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] };
const digest = ethers.TypedDataEncoder.hash(domain, types, { callsHash, nonce, deadline });
const dg = ethers.getBytes(digest);

const ml = ml_dsa65.keygen(sha('pqh relay mldsa65').slice(0, 32));
const mlSig = ml_dsa65.sign(dg, ml.secretKey, { extraEntropy: false });
if (!ml_dsa65.verify(mlSig, dg, ml.publicKey)) throw new Error('mldsa');
const fseed = new Uint8Array(48);
fseed.set(sha('pqh relay falcon1024'));
const fa = falcon1024.keygen(fseed);
const faSig = falcon1024.sign(dg, fa.secretKey);
if (!falcon1024.verify(faSig, dg, fa.publicKey)) throw new Error('falcon');

console.log(JSON.stringify({
  chainId: Number(CHAIN_ID), account, callsHash, nonce: Number(nonce), deadline: Number(deadline), digest,
  calls: calls.map((c) => ({ to: c.to, value: c.value.toString(), data: c.data })),
  mldsa65: { pk: hex(ml.publicKey), verifierPk: publicKeyToBlob65(ml.publicKey), sig: hex(mlSig), verifierSig: hex(mlSig) },
  falcon1024: { pk: hex(fa.publicKey), sig: hex(faSig) },
}, null, 1));

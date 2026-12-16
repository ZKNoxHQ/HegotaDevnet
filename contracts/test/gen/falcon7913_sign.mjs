// Signs 32-byte hashes with @noble/post-quantum falcon1024 (Round 3: c = HashToPoint(SHAKE256(salt || hash)))
// and prints {seed, pk (NIST 1793 B), hash, sig (detached 0x3a || salt || compressed s2)} as JSON.
// Usage: NODE_PATH=<dir with @noble/post-quantum@0.8.0> node falcon7913_sign.mjs > raw.json
import { falcon1024 } from '@noble/post-quantum/falcon.js';
import { createHash } from 'node:crypto';

const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const sha = (s) => new Uint8Array(createHash('sha256').update(s).digest());
const out = [];
for (let k = 0; k < 3; k++) {
  const seed = new Uint8Array(48);
  seed.set(sha(`pqh falcon1024 seed ${k}`), 0);
  const { publicKey, secretKey } = falcon1024.keygen(seed);
  for (let j = 0; j < 2; j++) {
    const hash = sha(`pqh hash ${k} ${j}`);
    const sig = falcon1024.sign(hash, secretKey);
    if (!falcon1024.verify(sig, hash, publicKey)) throw new Error('noble rejects its own signature');
    out.push({ key: k, seed: hex(seed), pk: hex(publicKey), hash: hex(hash), sig: hex(sig) });
  }
}
console.log(JSON.stringify(out, null, 1));

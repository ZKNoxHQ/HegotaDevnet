/**
 * SHRINCS (scheme 3, shrincs, SHA-256) and ETHSHRINCS (scheme 6, ethshrincs, Keccak-256) in the e2e scripts: deployment keys and signer.
 *
 * SHRINCS is STATEFUL: each stateful signature uses a new leaf of the key's tree, and a leaf used twice allows
 * forgeries. The software signer keeps its counter in a JSON file next to the keys (committed before signing);
 * the Ledger app keeps it in the device's NVM.
 *
 *   SIGNER=software (default)  seed in the keys file, counter in <stateFile>
 *   SIGNER=speculos | ledger   HybridSigner app (scripts/lib/hybrid-device.ts), slot SHRINCS_SLOT (0) =
 *                              path m/44'/9005'/0'/0'/slot'
 *   SHRINCS_DEPTH              tree of a NEW key (unbalanced, default 32 = 33 stateful signatures)
 */
import { existsSync, readFileSync, renameSync, writeFileSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { bytesToHex, hexToBytes, type Hex } from 'viem';
import {
  shrincsSigner,
  ethshrincsSigner,
  shrincsLeafDepth,
  pkHash,
  type PQSigner,
  type ShrincsStateStore,
} from '../../sdk/src/index.ts';
import { deviceKind, hybridDevice } from './hybrid-device.ts';

export const SHRINCS_DEPLOYMENT_KEYS = {
  relayVerifier: 'shrincs_7913',
  proofVerifier: 'shrincsProof',
  implementation: 'pqAccountImplementationV3',
} as const;

/** ETHSHRINCS (scheme 6, SHRINCS with Keccak-256): contracts/script/DeployEthShrincs.s.sol */
export const ETHSHRINCS_DEPLOYMENT_KEYS = {
  relayVerifier: 'ethshrincs_7913',
  proofVerifier: 'ethshrincsProof',
  implementation: 'pqAccountImplementationV6',
} as const;

export type ShrincsFamily = 'shrincs' | 'ethshrincs';
export const isShrincsFamily = (s: string | undefined): s is ShrincsFamily => s === 'shrincs' || s === 'ethshrincs';
export const shrincsKeys = (s: ShrincsFamily) => (s === 'ethshrincs' ? ETHSHRINCS_DEPLOYMENT_KEYS : SHRINCS_DEPLOYMENT_KEYS);
export const shrincsName = (s: ShrincsFamily) => (s === 'ethshrincs' ? 'ETHSHRINCS' : 'SHRINCS');
export const shrincsDeployScript = (s: ShrincsFamily) => (s === 'ethshrincs' ? 'DeployEthShrincs' : 'DeployShrincs');

/** Counter file: {"next": n}; written to a temp file, fsynced, then renamed over the old one. */
export function fileShrincsState(path: string): ShrincsStateStore {
  return {
    load() {
      if (!existsSync(path)) return 0;
      const j = JSON.parse(readFileSync(path, 'utf8')) as { next?: number; lost?: boolean };
      return j.lost ? undefined : (j.next ?? 0);
    },
    save(next: number) {
      const tmp = `${path}.tmp`;
      writeFileSync(tmp, `${JSON.stringify({ next, updated: new Date().toISOString() })}\n`);
      const fd = openSync(tmp, 'r');
      fsyncSync(fd);
      closeSync(fd);
      renameSync(tmp, path);
    },
  };
}

export type ShrincsMaterial = { signer: PQSigner; verifierPk: Hex; pkHash: Hex; label: string; close(): Promise<void> };

/** Software signer (seed 48 B) with its counter file. */
export async function shrincsSoftware(
  seed: Hex,
  stateFile: string,
  depth = Number(process.env.SHRINCS_DEPTH ?? 32),
  scheme: ShrincsFamily = 'shrincs',
): Promise<ShrincsMaterial> {
  const state = fileShrincsState(stateFile);
  const name = shrincsName(scheme);
  const opts = {
    depth,
    state,
    onSign: (ctr: number | undefined) =>
      console.log(ctr === undefined ? `  ${name} : signature sans état (5 777 o)` : `  ${name} : signature avec état n° ${ctr + 1}/${depth + 1}`),
  };
  // ETHSHRINCS : signer logiciel du fork noble (sdk/src/vendor/noble-ethshrincs)
  const signer = scheme === 'ethshrincs' ? ethshrincsSigner(hexToBytes(seed), opts) : shrincsSigner(hexToBytes(seed), opts);
  const pk = await signer.getPublicKey();
  const label = `logiciel${scheme === 'ethshrincs' ? ' (fork noble, Keccak)' : ''}, compteur ${stateFile}`;
  return { signer, verifierPk: bytesToHex(pk), pkHash: pkHash(pk) as Hex, label, close: async () => {} };
}

/**
 * SIGNER=speculos | ledger: a SHRINCS slot of the HybridSigner app (path m/44'/9005'/0'/0'/SHRINCS_SLOT', the
 * ledger-shrincs derivation: same key for the same seed); undefined for SIGNER=software. `signer.info()` keeps the
 * former shape {shape, depth, exhausted, nextCounter, capacity}.
 */
export async function shrincsDevice(scheme: ShrincsFamily = 'shrincs'): Promise<ShrincsMaterial | undefined> {
  if (!deviceKind()) return undefined;
  if (scheme === 'ethshrincs') {
    console.warn('⚠ ETHSHRINCS : pas encore de signer matériel (HybridSigner ne connaît que SHRINCS SHA-256) : signer logiciel');
    return undefined;
  }
  const slot = Number(process.env.SHRINCS_SLOT ?? 0);
  const depth = Number(process.env.SHRINCS_DEPTH ?? 32);
  const path = `m/44'/9005'/0'/0'/${slot}'`;
  const d = await hybridDevice('shrincs', { path, depth });
  const hybridInfo = d.signer.info.bind(d.signer);
  const info = async () => {
    const i = await hybridInfo();
    return { shape: 0, depth, exhausted: i.exhausted || i.capacity === 0, nextCounter: i.next, capacity: i.capacity };
  };
  const signer = Object.assign(d.signer, { info });
  const pk = await signer.getPublicKey();
  const i = await info();
  return {
    signer,
    verifierPk: bytesToHex(pk),
    pkHash: pkHash(pk) as Hex,
    label: `${d.label}, slot ${slot}, prochain compteur ${i.nextCounter}/${i.capacity}`,
    close: d.close,
  };
}

/** "stateful, leaf depth p" / "stateless" */
export const describeShrincsSig = (sig: Hex): string => {
  const p = shrincsLeafDepth(hexToBytes(sig));
  return p === undefined ? 'sans état' : `avec état, feuille de profondeur ${p}`;
};

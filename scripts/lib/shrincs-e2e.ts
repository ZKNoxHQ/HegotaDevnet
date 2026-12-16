/**
 * SHRINCS (scheme 3, ethshrincs) in the e2e scripts: deployment keys and signer.
 *
 * SHRINCS is STATEFUL: each stateful signature uses a new leaf of the key's tree, and a leaf used twice allows
 * forgeries. The software signer keeps its counter in a JSON file next to the keys (committed before signing);
 * the Ledger app keeps it in the device's NVM.
 *
 *   SIGNER=software (default)  seed in the keys file, counter in <stateFile>
 *   SIGNER=speculos            ZKNOX SHRINCS app under Speculos: SPECULOS_APDU_PORT (9999), SPECULOS_API
 *                              (http://127.0.0.1:5055, used to approve the reviews automatically), SHRINCS_SLOT (0)
 *   SIGNER=ledger              real device over USB (npm i -w sdk @ledgerhq/hw-transport-node-hid): approve on the
 *                              device; Blind signing must be ON in the app settings; SHRINCS_SLOT (0)
 *   SHRINCS_DEPTH              tree of a NEW key (unbalanced, default 32 = 33 stateful signatures)
 */
import { existsSync, readFileSync, renameSync, writeFileSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { bytesToHex, hexToBytes, type Hex } from 'viem';
import {
  shrincsSigner,
  ledgerShrincsSigner,
  shrincsLeafDepth,
  pkHash,
  type PQSigner,
  type ShrincsStateStore,
} from '../../sdk/src/index.ts';

export const SHRINCS_DEPLOYMENT_KEYS = {
  relayVerifier: 'shrincs_7913',
  proofVerifier: 'shrincsProof',
  implementation: 'pqAccountImplementationV3',
} as const;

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
export async function shrincsSoftware(seed: Hex, stateFile: string, depth = Number(process.env.SHRINCS_DEPTH ?? 32)): Promise<ShrincsMaterial> {
  const state = fileShrincsState(stateFile);
  const signer = shrincsSigner(hexToBytes(seed), {
    depth,
    state,
    onSign: (ctr) =>
      console.log(ctr === undefined ? '  SHRINCS : signature sans état (5 777 o)' : `  SHRINCS : signature avec état n° ${ctr + 1}/${depth + 1}`),
  });
  const pk = await signer.getPublicKey();
  return { signer, verifierPk: bytesToHex(pk), pkHash: pkHash(pk) as Hex, label: `logiciel, compteur ${stateFile}`, close: async () => {} };
}

/** SIGNER=speculos | ledger: the ZKNOX SHRINCS app; undefined for SIGNER=software. */
export async function shrincsDevice(): Promise<ShrincsMaterial | undefined> {
  const kind = process.env.SIGNER ?? 'software';
  if (kind === 'software') return undefined;
  const slot = Number(process.env.SHRINCS_SLOT ?? 0);
  const depth = Number(process.env.SHRINCS_DEPTH ?? 32);
  let transport: any;
  let approveLoop: (() => void) | undefined;
  if (kind === 'speculos') {
    const lib = await import('../../sdk/scripts/speculos-lib.ts');
    transport = await lib.SpeculosTransport.connect(Number(process.env.SPECULOS_APDU_PORT ?? 9999));
    await transport.send(0xe0, 0x0d, 0x00, 0x01, Buffer.alloc(0), [0x9000, 0x6d00]); // Blind signing ON (TEST_INS build)
    // approves every review as it appears (Nano S+ / X screens)
    let stop = false;
    approveLoop = () => (stop = true);
    (async () => {
      while (!stop) {
        const s = await lib.screen().catch(() => '');
        if (/accept risk|^(Sign hash with|Create this)/i.test(s)) await lib.press('both');
        else if (/Review|Key|Signature|Hash|Tree|Stateful|Fingerprint|Slot/i.test(s) && !/app is ready/i.test(s)) await lib.press('right');
        await new Promise((r) => setTimeout(r, 300));
      }
    })();
  } else if (kind === 'ledger') {
    const mod = 'hw-transport-node-hid';
    const { default: TransportNodeHid } = await import(`@ledgerhq/${mod}`);
    transport = await TransportNodeHid.create();
  } else {
    throw new Error(`SIGNER inconnu : ${kind} (software | speculos | ledger)`);
  }
  const signer = ledgerShrincsSigner(transport, {
    slot,
    depth,
    onConfirmationRequest: (what, d) =>
      console.log(
        what === 'keygen'
          ? `  Ledger : validez la création de la clé SHRINCS (slot ${slot}, ${depth + 1} signatures avec état) sur l'appareil`
          : `  Ledger : validez la signature sur l'appareil (${d.info.exhausted ? 'sans état' : `avec état n° ${d.info.nextCounter + 1}/${d.info.capacity}`}, hash ${bytesToHex(d.hash!)})`,
      ),
  });
  const pk = await signer.getPublicKey();
  const info = await signer.info();
  return {
    signer,
    verifierPk: bytesToHex(pk),
    pkHash: pkHash(pk) as Hex,
    label: `Ledger ZKNOX SHRINCS (${kind}), slot ${slot}, empreinte ${info.fingerprint}, prochain compteur ${info.nextCounter}/${info.capacity}`,
    close: async () => {
      approveLoop?.();
      await transport.close?.();
    },
  };
}

/** "stateful, leaf depth p" / "stateless" */
export const describeShrincsSig = (sig: Hex): string => {
  const p = shrincsLeafDepth(hexToBytes(sig));
  return p === undefined ? 'sans état' : `avec état, feuille de profondeur ${p}`;
};

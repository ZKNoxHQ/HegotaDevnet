/**
 * HybridSigner (github.com/ZKNoxHQ/HybridSigner) in the e2e scripts: ONE Ledger app for every scheme.
 *
 *   SIGNER=speculos   Speculos with the HybridSigner TEST_INS build: SPECULOS_APDU_PORT (9999), SPECULOS_API
 *                     (http://127.0.0.1:5055, used to approve every review automatically, Nano S+ / X screens)
 *   SIGNER=ledger     real device over USB (`npm i -D @ledgerhq/hw-transport-node-hid` at the root): approve on the
 *                     device; Blind signing must be ON in the app settings
 *
 * Keys: ML-DSA-65 / Falcon-1024 / SHRINCS derived from the seed phrase (SLIP-10, same paths as the former apps),
 * HSS = random device key. The account signed by the device is A; B stays a software signer.
 */
import { ledgerHybridSigner, hybridAppName, type HybridDeviceSigner, type Scheme } from '../../sdk/src/index.ts';

export type DeviceKind = 'speculos' | 'ledger';

/** SIGNER=speculos | ledger, or undefined (software). */
export function deviceKind(): DeviceKind | undefined {
  const k = process.env.SIGNER ?? 'software';
  if (k === 'software' || k === 'soft' || k === 'noble') return undefined;
  if (k !== 'speculos' && k !== 'ledger') throw new Error(`SIGNER inconnu : ${k} (software | speculos | ledger)`);
  return k;
}

let shared: Promise<{ transport: any; kind: DeviceKind; stop(): void }> | undefined;

/** One transport per process (Speculos accepts one APDU client), with the auto-approver on Speculos. */
async function open(kind: DeviceKind) {
  shared ??= (async () => {
    if (kind === 'speculos') {
      const lib = await import('../../sdk/scripts/speculos-lib.ts');
      const transport = await lib.SpeculosTransport.connect(Number(process.env.SPECULOS_APDU_PORT ?? 9999));
      await transport.send(0xe0, 0x0d, 0x00, 0x01, Buffer.alloc(0), [0x9000, 0x6d00]); // Blind signing ON (TEST_INS)
      let stop = false;
      (async () => {
        while (!stop) {
          const s = (await lib.screen().catch(() => '')).toLowerCase();
          if (s.startsWith('allow one-time sigs from')) await lib.press('right'); // the choice: answers on the next pages
          else if (s.startsWith('allow, key is new') || /accept risk/.test(s)) await lib.press('both');
          else if (/^(sign with|create key|hold to sign|sign transaction)/.test(s)) await lib.press('both');
          else if (s && !/app is ready|^signing|processing|loading|computing|^key approved|^transaction signed|^key creation/.test(s)) await lib.press('right');
          await new Promise((r) => setTimeout(r, 250));
        }
      })();
      return { transport, kind, stop: () => (stop = true) };
    }
    const mod = await import('@ledgerhq/hw-transport-node-hid' as string).catch(() => {
      throw new Error('SIGNER=ledger : installe @ledgerhq/hw-transport-node-hid à la racine (npm i -D @ledgerhq/hw-transport-node-hid)');
    });
    return { transport: await mod.default.create(), kind, stop: () => {} };
  })();
  return shared;
}

export async function closeDevice(): Promise<void> {
  if (!shared) return;
  const s = await shared;
  shared = undefined;
  s.stop();
  await s.transport.close?.();
}

/** HybridSigner signer of `scheme` (key created on the device when needed: HSS, SHRINCS slot). */
export async function hybridDevice(
  scheme: Scheme,
  opts: { path?: string; depth?: number; kind?: DeviceKind } = {},
): Promise<{ signer: HybridDeviceSigner; label: string; close(): Promise<void> }> {
  const kind = opts.kind ?? deviceKind();
  if (!kind) throw new Error('hybridDevice : SIGNER=speculos ou SIGNER=ledger');
  const { transport } = await open(kind);
  const app = await hybridAppName(transport);
  if (app !== 'HybridSigner') throw new Error(`app Ledger ouverte : ${app}, attendu HybridSigner`);
  const signer = ledgerHybridSigner(transport, scheme, {
    path: opts.path,
    depth: opts.depth,
    onConfirmationRequest: (what, hash) =>
      console.log(
        what === 'keygen'
          ? `  Ledger : si l'appareil demande la création de la clé ${scheme}, valide-la`
          : `  Ledger : valide la signature ${scheme} sur l'appareil (hash ${Buffer.from(hash!).toString('hex')})`,
      ),
    onStep: (d, t, job) => {
      if (d === t || d % 16 === 0) console.log(`  ${job === 'keygen' ? 'génération de clé' : 'arbre suivant'} ${d}/${t}`);
    },
  });
  await signer.getPublicKey();
  const left = await signer.remaining();
  return {
    signer,
    label: `HybridSigner (${kind === 'speculos' ? 'Speculos' : 'Ledger USB'})${opts.path ? `, ${opts.path}` : ''}${Number.isFinite(left) ? `, ${left} signatures à usage unique restantes` : ''}`,
    close: closeDevice,
  };
}

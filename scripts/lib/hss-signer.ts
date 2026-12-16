/**
 * Signer HSS des scripts e2e (SCHEME=hss), choisi par HSS_SIGNER :
 *   soft (défaut)  keystore logiciel `e2e-out/hss/<nom>.json` (graine + compteur dans un seul fichier, verrou,
 *                  écriture atomique ; le compteur avance AVANT la signature) ;
 *   ledger         app ZKNOX-HSS (ledger-hss/) : Speculos si SPECULOS_APDU_PORT est défini, sinon Ledger USB
 *                  (`npm i -D @ledgerhq/hw-transport-node-hid` à la racine) ; une clé est générée si l'app n'en a pas ;
 *   keycard        applet keycard-hss via le pont TCP sdk/tools/keycard-jcardsim (KEYCARD_APDU_PORT, défaut 9998) :
 *                  `java … ApduServer 9998` (carte simulée) ou `java … ApduServer 9998 pcsc` (vraie carte en lecteur
 *                  PC/SC) ; une clé est générée si la carte n'en a pas (≈ 80 s sur une vraie carte).
 * Le compte B de e2e:8141 (qui ne signe pas) prend toujours un keystore logiciel.
 */
import { resolve } from 'node:path';
import { ledgerHssSigner, keycardHssSigner, type HssSigner, type HssDeviceSigner } from '../../sdk/src/index.ts';
import { openHssKeystore } from '../../sdk/src/node/hss-keystore.ts';
import { SpeculosTransport } from '../../sdk/scripts/speculos-lib.ts';

export type HssSource = 'soft' | 'ledger' | 'keycard';

export async function hssSigner(root: string, name: string, source = (process.env.HSS_SIGNER ?? 'soft') as HssSource): Promise<{ signer: HssSigner; where: string }> {
  if (source === 'soft') {
    const path = resolve(root, `e2e-out/hss/${name}.json`);
    const ks = openHssKeystore(path, { create: true });
    const left = await ks.signer.remaining();
    return { signer: ks.signer, where: `keystore ${path} (${left} signatures restantes)` };
  }
  let dev: HssDeviceSigner;
  let where: string;
  const progress = (d: number, t: number, job: string) => {
    if (d === t || d % 16 === 0) console.log(`  ${job === 'keygen' ? 'génération de clé' : 'arbre suivant'} ${d}/${t}`);
  };
  if (source === 'ledger') {
    const onConfirmationRequest = (h: Uint8Array) =>
      console.log(`  >>> valide la signature HSS sur le Ledger (hash ${Buffer.from(h).toString('hex')})`);
    if (process.env.SPECULOS_APDU_PORT) {
      const t = await SpeculosTransport.connect(Number(process.env.SPECULOS_APDU_PORT));
      dev = ledgerHssSigner(t as never, { onConfirmationRequest, onStep: progress });
      where = `Speculos (port APDU ${process.env.SPECULOS_APDU_PORT})`;
    } else {
      const mod = await import('@ledgerhq/hw-transport-node-hid' as string).catch(() => {
        throw new Error('HSS_SIGNER=ledger sans SPECULOS_APDU_PORT : installe @ledgerhq/hw-transport-node-hid à la racine');
      });
      const t = await mod.default.create();
      dev = ledgerHssSigner(t, { onConfirmationRequest, onStep: progress });
      where = 'Ledger USB';
    }
  } else if (source === 'keycard') {
    const port = Number(process.env.KEYCARD_APDU_PORT ?? 9998);
    const t = await SpeculosTransport.connect(port);
    dev = keycardHssSigner(t as never, { onStep: progress });
    where = `Keycard (pont APDU port ${port})`;
  } else throw new Error(`HSS_SIGNER inconnu : ${source} (soft | ledger | keycard)`);
  const s = await dev.status();
  if (s.stateName === 'EMPTY') {
    console.log(`  ${where} : pas de clé HSS, génération…`);
    await dev.keygen();
  }
  const left = await dev.remaining();
  if (left === 0) throw new Error(`${where} : clé HSS épuisée (1024 signatures)`);
  return { signer: dev, where: `${where}, ${left} signatures restantes${s.testKey ? ', CLÉ DE TEST' : ''}` };
}

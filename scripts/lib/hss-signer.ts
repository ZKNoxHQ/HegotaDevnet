/**
 * Signer HSS des scripts e2e (SCHEME=hss), choisi par HSS_SIGNER :
 *   soft (défaut)  keystore logiciel `e2e-out/hss/<nom>.json` (graine + compteur dans un seul fichier, verrou,
 *                  écriture atomique ; le compteur avance AVANT la signature) ;
 *   ledger         app HybridSigner (scripts/lib/hybrid-device.ts) : Speculos si SPECULOS_APDU_PORT est défini (ou
 *                  SIGNER=speculos), sinon Ledger USB ; une clé (aléatoire, propre à l'appareil) est créée si l'app n'en a
 *                  pas, après validation sur l'appareil ;
 *   keycard        applet keycard-hss via le pont TCP sdk/tools/keycard-jcardsim (KEYCARD_APDU_PORT, défaut 9998) :
 *                  `java … ApduServer 9998` (carte simulée) ou `java … ApduServer 9998 pcsc` (vraie carte en lecteur
 *                  PC/SC) ; une clé est générée si la carte n'en a pas (≈ 80 s sur une vraie carte).
 * Le compte B de e2e:8141 (qui ne signe pas) prend toujours un keystore logiciel.
 */
import { resolve } from 'node:path';
import { keycardHssSigner, type HssSigner, type HssDeviceSigner } from '../../sdk/src/index.ts';
import { openHssKeystore } from '../../sdk/src/node/hss-keystore.ts';
import { SpeculosTransport } from '../../sdk/scripts/speculos-lib.ts';
import { hybridDevice } from './hybrid-device.ts';

export type HssSource = 'soft' | 'ledger' | 'keycard';

export async function hssSigner(root: string, name: string, source = (process.env.HSS_SIGNER ?? (process.env.SIGNER === 'speculos' || process.env.SIGNER === 'ledger' ? 'ledger' : 'soft')) as HssSource): Promise<{ signer: HssSigner; where: string }> {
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
    const kind = process.env.SIGNER === 'ledger' ? 'ledger' : process.env.SPECULOS_APDU_PORT || process.env.SIGNER === 'speculos' ? 'speculos' : 'ledger';
    const d = await hybridDevice('hss', { kind });
    const left = await d.signer.remaining();
    if (left === 0) throw new Error(`${d.label} : clé HSS épuisée ou retirée (mise à jour de l'app) : nouvelle clé = PQ_KEYGEN A5`);
    return { signer: d.signer as unknown as HssSigner, where: d.label };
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

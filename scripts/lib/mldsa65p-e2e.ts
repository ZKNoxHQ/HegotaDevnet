/**
 * ML-DSA-65 (scheme 1) et ML-DSA-65p (scheme 5) dans les e2e (DeployMldsaMain.s.sol) :
 *   - mldsa65  : la tx porte une clé « wire » (ZKNOX_mldsa_wire4x) ; le compte s'engage sur la clé étendue (38 112 o),
 *     que le vérifieur PROOF prend toujours telle quelle. WIRE4X=<polynômes>x<blocs>[+<blocs>] (ex. 7x3+3, 0x3)
 *     choisit les polynômes de la matrice recalculés on-chain et leurs blocs SHAKE128 ;
 *   - mldsa65p : la clé publique est compilée en contrats DFQ65 (2 pour G3, 4 pour X2) installés une fois par clé
 *     par mldsa65pKeyFactory (CREATE2 : une clé déjà installée est retrouvée et ne coûte rien), puis enregistrée dans
 *     mldsa65pHinted_7913 ; verifierPk = adresse du contrat racine, 20 octets. La signature est suivie d'un hint de
 *     600 octets (vérifieurs « hinted » d'ETHDILITHIUM), ajouté par le signer du SDK à partir de données publiques.
 */
import { bytesToHex, type Address, type Hex } from 'viem';
import { mldsa65Wire4xPk, mldsa65pCompile, mldsa65pRoot, MLDSA65_WIRE4X_DEFAULT, type Mldsa65pLayout, type PQSigner } from '../../sdk/src/index.ts';
import { installSlabKey, pkHashOf, planSlabKey } from '../../frametx/src/index.ts';
import type { GasReport } from './gas-report.ts';

export const MLDSA_MAIN_SCRIPT = 'DeployMldsaMain';
export const MLDSA65_DEPLOYMENT_KEYS = { relayVerifier: 'mldsaWire4x', implementation: 'pqAccountImplementationV7' } as const;
export const MLDSA65P_DEPLOYMENT_KEYS = { relayVerifier: 'mldsa65pHinted_7913', layout: 'mldsa65pLayout', factory: 'mldsa65pKeyFactory' } as const;

/** Clé envoyée dans la calldata par un compte dont le relayVerifier est `mldsaWire4x`. */
export async function mldsa65RelayPk(signer: PQSigner): Promise<Hex> {
  const m = process.env.WIRE4X ? /^(\d+)x(\d+)(?:\+(\d+))?$/.exec(process.env.WIRE4X) : null;
  if (process.env.WIRE4X && !m) throw new Error(`WIRE4X=${process.env.WIRE4X} : attendu <polynômes>x<blocs>[+<blocs>], par exemple 7x3+3`);
  const t = m ? { count: Number(m[1]), per: Number(m[2]), extra: Number(m[3] ?? 0) } : MLDSA65_WIRE4X_DEFAULT;
  const pk = mldsa65Wire4xPk(await signer.getPublicKey(), t);
  console.log(`  clé wire ML-DSA-65 : ${pk.length} o au lieu de 38 112 (${t.count + (t.extra ? 1 : 0)} polynômes de la matrice recalculés on-chain)`);
  return bytesToHex(pk);
}

export function mldsa65pLayoutOf(dep: Record<string, string>): Mldsa65pLayout {
  const l = dep[MLDSA65P_DEPLOYMENT_KEYS.layout];
  if (l !== 'G3' && l !== 'X2') throw new Error(`${MLDSA65P_DEPLOYMENT_KEYS.layout} absent ou inconnu (${l}) : lance contracts/script/${MLDSA_MAIN_SCRIPT}.s.sol`);
  return l;
}

/** Contrat qui crée les contrats de clé : celui de la v28 si la chaîne en a un du même layout, sinon le vérifieur. */
export function mldsa65pFactoryOf(dep: Record<string, string>): Address {
  const f = dep[MLDSA65P_DEPLOYMENT_KEYS.factory];
  if (!f) throw new Error(`${MLDSA65P_DEPLOYMENT_KEYS.factory} absent : lance contracts/script/${MLDSA_MAIN_SCRIPT}.s.sol`);
  return f as Address;
}

export async function depositMldsa65pKey(p: {
  pub: unknown;
  wallet: unknown;
  registry: Address;
  factory: Address;
  layout: Mldsa65pLayout;
  signer: PQSigner;
  gas?: GasReport;
  name: string;
}): Promise<{ verifierPk: Hex; pkHash: Hex; deposited: number; gasUsed: bigint }> {
  const compiled = await mldsa65pCompile(await p.signer.getPublicKey(), p.layout);
  const plan = planSlabKey(p.factory, compiled.programs.map((x) => bytesToHex(x)), (children) => bytesToHex(mldsa65pRoot(compiled, children)));
  let gasUsed = 0n;
  let deposited = 0;
  await installSlabKey(p.pub as never, p.wallet as never, {
    registry: p.registry,
    factory: p.factory,
    plan,
    onTx: async (t) => {
      const what = t.kind === 'register' ? 'enregistrement' : `contrat ${t.step} (${t.bytes} o)`;
      if (t.reused) {
        console.log(`  clé ${p.name}, ${what} : déjà en place en ${t.address}`);
        return;
      }
      deposited++;
      gasUsed += t.gasUsed ?? 0n;
      console.log(`  clé ${p.name}, ${what} créé en ${t.address} : tx ${t.hash}, gas ${t.gasUsed}`);
      await p.gas?.classic(`dépôt clé on-chain ${p.name} (morceau ${t.step}, ${t.bytes} o)`, t.hash!, { role: 'clé on-chain' });
    },
  });
  console.log(`  verifierPk ML-DSA-65p de ${p.name} : ${plan.verifierPk} (clé compilée DFQ65${p.layout}, ${plan.codes.length} contrats)${deposited ? `, installation ${gasUsed} gas` : ''}`);
  return { verifierPk: plan.verifierPk, pkHash: pkHashOf(plan.verifierPk), deposited, gasUsed };
}

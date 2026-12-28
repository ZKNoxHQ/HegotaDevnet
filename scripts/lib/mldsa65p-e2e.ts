/**
 * ML-DSA-65 (scheme 1) et ML-DSA-65p (scheme 5) dans les e2e, sur ETHDILITHIUM main (DeployMldsaMain.s.sol) :
 *   - mldsa65  : la tx porte une clé « wire » (ZKNOX_mldsa_wire) ; le compte s'engage sur la clé étendue (38 112 o),
 *     que le vérifieur PROOF prend toujours telle quelle. WIRE_BLOCKS=n (0 à 120) force le nombre de blocs SHAKE128
 *     recalculés on-chain ;
 *   - mldsa65p : la clé publique est compilée en contrats DFQ65 (2 pour G3, 4 pour X2) installés une fois par clé
 *     dans mldsa65pSlab_7913 (CREATE2 : une clé déjà installée est retrouvée et ne coûte rien) ; verifierPk = adresse
 *     du contrat racine, 20 octets.
 */
import { bytesToHex, type Address, type Hex } from 'viem';
import { mldsa65WirePk, mldsa65pCompile, mldsa65pRoot, MLDSA65_WIRE_DEFAULT_BLOCKS, type Mldsa65pLayout, type PQSigner } from '../../sdk/src/index.ts';
import { installSlabKey, pkHashOf, planSlabKey } from '../../frametx/src/index.ts';
import type { GasReport } from './gas-report.ts';

export const MLDSA_MAIN_SCRIPT = 'DeployMldsaMain';
export const MLDSA65_DEPLOYMENT_KEYS = { relayVerifier: 'mldsaWire', implementation: 'pqAccountImplementationV7' } as const;
export const MLDSA65P_DEPLOYMENT_KEYS = { relayVerifier: 'mldsa65pSlab_7913', layout: 'mldsa65pLayout' } as const;

/** Clé envoyée dans la calldata par un compte dont le relayVerifier est `mldsaWire`. */
export async function mldsa65RelayPk(signer: PQSigner): Promise<Hex> {
  const blocks = process.env.WIRE_BLOCKS ? Number(process.env.WIRE_BLOCKS) : MLDSA65_WIRE_DEFAULT_BLOCKS;
  const pk = mldsa65WirePk(await signer.getPublicKey(), blocks);
  console.log(`  clé wire ML-DSA-65 : ${pk.length} o au lieu de 38 112 (${blocks} blocs SHAKE128 recalculés on-chain)`);
  return bytesToHex(pk);
}

export function mldsa65pLayoutOf(dep: Record<string, string>): Mldsa65pLayout {
  const l = dep[MLDSA65P_DEPLOYMENT_KEYS.layout];
  if (l !== 'G3' && l !== 'X2') throw new Error(`${MLDSA65P_DEPLOYMENT_KEYS.layout} absent ou inconnu (${l}) : lance contracts/script/${MLDSA_MAIN_SCRIPT}.s.sol`);
  return l;
}

export async function depositMldsa65pKey(p: {
  pub: unknown;
  wallet: unknown;
  registry: Address;
  layout: Mldsa65pLayout;
  signer: PQSigner;
  gas?: GasReport;
  name: string;
}): Promise<{ verifierPk: Hex; pkHash: Hex; deposited: number; gasUsed: bigint }> {
  const compiled = await mldsa65pCompile(await p.signer.getPublicKey(), p.layout);
  const plan = planSlabKey(p.registry, compiled.programs.map((x) => bytesToHex(x)), (children) => bytesToHex(mldsa65pRoot(compiled, children)));
  let gasUsed = 0n;
  let deposited = 0;
  await installSlabKey(p.pub as never, p.wallet as never, {
    registry: p.registry,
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

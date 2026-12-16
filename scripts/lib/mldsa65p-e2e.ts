/**
 * ML-DSA-65p (scheme 5) in the e2e: deposit of the expanded key on chain (KeyDataFactory, CREATE2: a key already
 * deposited is found again and costs nothing), then verifierPk = addresses of the key-data contracts.
 * KEY_CHUNKS=n forces the split (1 to 8; default: 2, more if the block gas limit asks for it).
 */
import { bytesToHex, type Address, type Hex } from 'viem';
import { mldsa65pKeyData, type PQSigner } from '../../sdk/src/index.ts';
import { depositKeyData, pkHashOf } from '../../frametx/src/index.ts';
import type { GasReport } from './gas-report.ts';

export const MLDSA65P_DEPLOYMENT_KEYS = {
  relayVerifier: 'mldsa65p_7913',
  factory: 'keyDataFactory',
  implementation: 'pqAccountImplementationV4',
} as const;

export async function depositMldsa65pKey(p: {
  pub: unknown;
  wallet: unknown;
  factory: Address;
  signer: PQSigner;
  gas?: GasReport;
  name: string;
}): Promise<{ verifierPk: Hex; pkHash: Hex; pointers: Address[]; deposited: number; gasUsed: bigint }> {
  const keyData = bytesToHex(mldsa65pKeyData(await p.signer.getPublicKey()));
  const chunks = process.env.KEY_CHUNKS ? Number(process.env.KEY_CHUNKS) : undefined;
  let gasUsed = 0n;
  let deposited = 0;
  const r = await depositKeyData(p.pub as never, p.wallet as never, {
    factory: p.factory,
    keyData,
    chunks,
    onTx: async (t) => {
      if (t.reused) {
        console.log(`  clé ${p.name}, morceau ${t.chunk} (${t.bytes} o) : déjà déposé en ${t.address}`);
        return;
      }
      deposited++;
      gasUsed += t.gasUsed ?? 0n;
      console.log(`  clé ${p.name}, morceau ${t.chunk} (${t.bytes} o) déposé en ${t.address} : tx ${t.hash}, gas ${t.gasUsed}`);
      await p.gas?.classic(`dépôt clé on-chain ${p.name} (morceau ${t.chunk}, ${t.bytes} o)`, t.hash!, { role: 'clé on-chain' });
    },
  });
  console.log(`  verifierPk ML-DSA-65p de ${p.name} : ${r.pointers.length} adresse(s) (${(r.verifierPk.length - 2) / 2} o au lieu de 38 112)${deposited ? `, dépôt ${gasUsed} gas` : ''}`);
  return { verifierPk: r.verifierPk, pkHash: pkHashOf(r.verifierPk), pointers: r.pointers, deposited, gasUsed };
}

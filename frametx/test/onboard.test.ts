import { describe, expect, test } from 'vitest';
import { generatePrivateKey, privateKeyToAddress } from 'viem/accounts';
import { keccak256, type Hex } from 'viem';
import {
  buildOnboardFrameTx,
  signOnboardFrameTx,
  encodeSetDelegate,
  ecdsaDisabledDelegation,
  SET_DELEGATE_DATA_LENGTH,
  checkSecp256k1Claim,
  validationPrefixGas,
  Mode,
  Scope,
  byteLength,
  serialize,
  deserialize,
  encodeInitialize,
} from '../src/index.ts';

const impl = '0x6ECc2923E8B7d3008b9a3a65A5209EAaE8839E69';
const relay = '0xCF63e5aDF992D464c2723a8F56975eDAF69C51ec';
const proof = '0x1fe445F0E37976E1528B15929d0B584799db16c5';

describe('delegated 8141 onboarding (default code: VERIFY + set-delegate)', () => {
  test('set-delegate data = selector (0x00) || address, 21 bytes; zero delegate refused', () => {
    const d = encodeSetDelegate(impl);
    expect(byteLength(d)).toBe(SET_DELEGATE_DATA_LENGTH);
    expect(byteLength(d)).toBe(21);
    expect(d).toBe(`0x00${impl.slice(2).toLowerCase()}`);
    expect(() => encodeSetDelegate('0x0000000000000000000000000000000000000000')).toThrow(/zero/);
    expect(ecdsaDisabledDelegation(impl)).toBe(`0xef0101${impl.slice(2).toLowerCase()}`);
  });

  test('4 frames, prefix ends at the VERIFY frame, signed by the EOA itself', async () => {
    const key = generatePrivateKey();
    const account = privateKeyToAddress(key);
    const pkHash = keccak256('0x1234') as Hex;
    const tx = buildOnboardFrameTx({
      chainId: 1337,
      account,
      nonce: 0,
      implementation: impl,
      scheme: 'falcon1024',
      pkHash,
      relayVerifier: relay,
      proofVerifier: proof,
      fees: { maxPriorityFeePerGas: 1_000_000_000n, baseFeePerGas: 7n },
    });
    expect(tx.frames.map((f) => f.mode)).toEqual([Mode.PROOF, Mode.VERIFY, Mode.SENDER, Mode.SENDER]);
    expect(tx.frames[1]).toMatchObject({ flags: Scope.EXECUTION_AND_PAYMENT, target: null, data: '0x' });
    expect(tx.frames[2].data).toBe(encodeSetDelegate(impl));
    expect(tx.frames[3].data).toBe(encodeInitialize('falcon1024', pkHash, relay, proof));
    const prefix = validationPrefixGas(tx);
    expect(prefix.endIndex).toBe(1);
    expect(prefix.execution).toBeLessThanOrEqual(100_000n);
    const { tx: signed } = await signOnboardFrameTx(tx, key);
    const c = await checkSecp256k1Claim(signed);
    expect(c).toMatchObject({ ok: true });
    expect(c.signer!.toLowerCase()).toBe(account.toLowerCase());
    expect(serialize(deserialize(serialize(signed)))).toBe(serialize(signed));
    // another key cannot onboard this account
    await expect(signOnboardFrameTx(tx, generatePrivateKey())).rejects.toThrow(/does not prove the claim/);
  });
});

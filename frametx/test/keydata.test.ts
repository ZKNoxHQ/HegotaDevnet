import { describe, expect, it } from 'vitest';
import { concat, keccak256, size, toHex, getContractAddress } from 'viem';
import { keyDataAddress, keyDataChunkCount, keyDataInitcode, mldsa65pVerifierPk, splitKeyData, MLDSA65P_KEY_BYTES } from '../src/keydata.ts';
import { schemeOfVerifierPk } from '../src/account.ts';

const key = toHex(Uint8Array.from({ length: MLDSA65P_KEY_BYTES }, (_, i) => (i * 7) & 0xff));

describe('keydata', () => {
  it('splits in order, chunks concatenate back', () => {
    for (const n of [1, 2, 3, 4, 8]) {
      const parts = splitKeyData(key, n);
      expect(parts.length).toBe(n);
      expect(concat(parts)).toBe(key);
    }
  });
  it('initcode = KeyDataFactory.initcode', () => {
    expect(keyDataInitcode('0x0102030405')).toBe('0x610006' + '80600a3d393df300' + '0102030405');
  });
  it('CREATE2 address, salt 0', () => {
    const f = '0x1234567890123456789012345678901234567890';
    expect(keyDataAddress(f, '0xab')).toBe(getContractAddress({ opcode: 'CREATE2', from: f, salt: toHex(0, { size: 32 }), bytecodeHash: keccak256(keyDataInitcode('0xab')) }));
  });
  it('chunk count follows the block gas limit, min 2', () => {
    expect(keyDataChunkCount(1_000_000_000n)).toBe(2);
    expect(keyDataChunkCount(1_000_000_000n, { min: 1 })).toBe(1);
    expect(keyDataChunkCount(60_000_000n)).toBe(3);
    expect(keyDataChunkCount(36_000_000n)).toBeGreaterThanOrEqual(4);
  });
  it('verifierPk = addresses; schemeOfVerifierPk', () => {
    const pk = mldsa65pVerifierPk(['0x' + '11'.repeat(20), '0x' + '22'.repeat(20)] as never);
    expect(size(pk)).toBe(40);
    expect(schemeOfVerifierPk(pk)).toBe('mldsa65p');
  });
});

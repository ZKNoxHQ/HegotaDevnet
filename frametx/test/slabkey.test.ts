import { describe, expect, it } from 'vitest';
import { concat, getContractAddress, keccak256, size, toHex, type Address, type Hex } from 'viem';
import { planSlabKey, slabAddress, slabDeployGas, slabInitcode, slabInstanceAddress, slabInstanceCode } from '../src/slabkey.ts';
import { isMldsa65WireKey, schemeOfVerifierPk } from '../src/account.ts';

const registry = '0x1234567890123456789012345678901234567890' as Address;
const impl = `0x${'ab'.repeat(20)}` as Address;
const c2 = (init: Hex) => getContractAddress({ opcode: 'CREATE2', from: registry, salt: toHex(0, { size: 32 }), bytecodeHash: keccak256(init) });

describe('slabkey (ZKNOX_mldsa65p_slab_7913)', () => {
  it('init codes and CREATE2 addresses', () => {
    expect(slabInitcode('0x0102030405')).toBe('0x610005' + '80600a3d393df3' + '0102030405');
    expect(slabAddress(registry, '0xab')).toBe(c2('0x61000180600a3d393df3ab'));
    expect(size(slabInstanceCode(impl))).toBe(45);
    const root = `0x${'cd'.repeat(20)}` as Address;
    expect(slabInstanceAddress(registry, impl, root)).toBe(c2(concat(['0x73', root, '0x5f55602d8060205f395ff3', slabInstanceCode(impl)])));
  });
  it('plan: children first, the root embeds their addresses, verifierPk = root', () => {
    const plan = planSlabKey(registry, ['0xaa', '0xbb', '0xcc'], (ch) => concat(['0xaa', ...ch]));
    expect(plan.codes.slice(0, 2)).toEqual(['0xbb', '0xcc']);
    const root = concat(['0xaa', slabAddress(registry, '0xbb'), slabAddress(registry, '0xcc')]);
    expect(plan.codes[2]).toBe(root);
    expect(plan.root).toBe(slabAddress(registry, root));
    expect(plan.verifierPk).toBe(plan.root.toLowerCase());
    expect(schemeOfVerifierPk(plan.verifierPk)).toBe('mldsa65p');
  });
  it('gas limit of a G3 contract (44,026 B) covers its state gas and stays under the G3 block', () => {
    expect(slabDeployGas(44_026)).toBeGreaterThan(44_146n * 1_530n);
    expect(slabDeployGas(44_026)).toBeLessThan(75_000_000n);
  });
  it('wire keys are ML-DSA-65 keys, whatever their length', () => {
    const wire = (first: string, n: number) => `0x${first}${'11'.repeat(n - 1)}` as Hex;
    expect(schemeOfVerifierPk(wire('81', 14_000))).toBe('mldsa65');
    expect(isMldsa65WireKey(wire('81', 24_069))).toBe(true);
    expect(isMldsa65WireKey(wire('81', 2_048))).toBe(false); // Falcon-1024 length
    expect(isMldsa65WireKey(wire('81', 38_112))).toBe(false); // expanded key
    expect(isMldsa65WireKey(wire('00', 14_000))).toBe(false);
  });
});

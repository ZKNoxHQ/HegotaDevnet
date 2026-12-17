# Patches for upstream repositories

Three patches to push from this repo, made with `git format-patch` (apply with `git am`).

| Patch | Repository | Base | Content |
|:--|:--|:--|:--|
| `ethshrincs-keccak.patch` | [ZKNoxHQ/ethshrincs](https://github.com/ZKNoxHQ/ethshrincs) | `f545882` (0.2.2) | 0.3.0: `src/ZKNOX_ethshrincs.sol` (SHRINCS with Keccak-256), tests, vectors, README, ADR-010 |
| `hybridsigner-ethshrincs.patch` | [ZKNoxHQ/HybridSigner](https://github.com/ZKNoxHQ/HybridSigner) | `ccdac19` | 0.2.0: ETHSHRINCS (PQ id 0x31), Keccak-256 in the SHRINCS core, docs |
| `noble-post-quantum-ethshrincs.patch` | [paulmillr/noble-post-quantum](https://github.com/paulmillr/noble-post-quantum) or a fork | branch `1208-shrincs` @ `666468b` | `src/ethshrincs.ts` (export `ethshrincs`), test, package export |

```bash
# ethshrincs
cd ethshrincs && git checkout -b ethshrincs-keccak f545882
git am ../HegotaDevnet/patches/ethshrincs-keccak.patch
forge test                                  # 45 tests

# HybridSigner
cd HybridSigner && git checkout -b ethshrincs ccdac19
git am ../HegotaDevnet/patches/hybridsigner-ethshrincs.patch
make BOLOS_SDK=$NANOSP_SDK TARGET=nanos2          # TEST_INS=1 for the Speculos tests

# noble-post-quantum
cd noble-post-quantum && git checkout -b ethshrincs 666468b
git am ../HegotaDevnet/patches/noble-post-quantum-ethshrincs.patch
```

At 666468b, `src/_hashes.ts` imports `_keccakP1600BI`, which the published `@noble/hashes` 2.5.0 does not
export (an upstream issue, independent of this patch). To run the tests, stub it as the ethshrincs README says:
`sed -i "s|^import { _keccakP1600BI as keccakP1600BI } from '@noble/hashes/sha3.js';|const keccakP1600BI = (..._a: unknown[]): void => { throw new Error('stub'); };|" src/_hashes.ts`
then `node --experimental-strip-types test/ethshrincs.test.ts` (5 tests).

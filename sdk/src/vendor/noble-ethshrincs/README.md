# noble-ethshrincs (vendored)

Fork of [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum), branch `1208-shrincs`
(commit 666468b): `src/shrincs.ts` (Draft BIP `shrincs`) with every SHA-256 replaced by Keccak-256, exported as
`ethshrincs`. `utils.ts` is noble's file of the same commit, unchanged.

The patch against noble is `patches/noble-post-quantum-ethshrincs.patch` (repo root, `git am`). Same
algorithms as `sdk/src/shrincs.ts` with `SHRINCS_KECCAK`: keys and signatures are byte-for-byte equal
(sdk/test/ethshrincs.test.ts), and `ZKNOX_ethshrincs.sol` accepts them (contracts/test/EthShrincs.t.sol).

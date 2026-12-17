// Software HybridSigner derivation: same keys as the Ledger app for a given seed phrase.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import {
  hybridSoftSigner,
  hybridSoftSeed,
  hybridFalconKeygen,
  hybridFalconSign,
  mnemonicToBip39Seed,
  shrincsLedgerSeed,
  toVerifierPk,
  hexToBytes,
  memoryShrincsState,
  shrincsVerify,
  ethshrincsVerify,
} from "../src/index.js";

const YELLOW = Array(12).fill("yellow").join(" ");
const bip39 = mnemonicToBip39Seed(YELLOW);
const vectors = JSON.parse(readFileSync(new URL("../vectors/cross_vectors.json", import.meta.url), "utf8"));

describe("HybridSigner software derivation", () => {
  it("BIP-39 seed (standard test vector)", () => {
    // trezor/python-mnemonic vectors: "abandon x11 about", passphrase "TREZOR"
    const s = mnemonicToBip39Seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "TREZOR");
    expect(Buffer.from(s).toString("hex")).toBe(
      "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
    );
  });

  it("Falcon-1024: the WebAssembly keygen gives the ZKNOX-HW-FALCON / HybridSigner key of the yellow x 12 phrase", async () => {
    const dev = vectors.falcon1024.find((v: { signer: string }) => v.signer === "ledger-falcon-hostsim");
    const { ledgerPk, publicKey, fgF } = await hybridFalconKeygen(hybridSoftSeed(bip39, "falcon1024"));
    expect("0x" + Buffer.from(ledgerPk).toString("hex")).toBe(dev.rawPk);
    expect(toVerifierPk("falcon1024", publicKey)).toEqual(hexToBytes(dev.verifierPk));
    const h = new Uint8Array(32).fill(7);
    expect(falcon1024.verify(await hybridFalconSign(fgF, h), h, publicKey)).toBe(true);
    const fg = Array.from(fgF.subarray(0, 2048), (x) => (x << 24) >> 24);
    expect(Math.max(...fg.map(Math.abs))).toBeLessThan(16);
    const s = await hybridSoftSigner(bip39, "falcon1024");
    const sig = await s.signHash(h);
    expect(sig[0]).toBe(0x3a);
    expect(falcon1024.verify(sig, h, await s.getPublicKey())).toBe(true);
  });

  it("ML-DSA-65: ecml-signer / HybridSigner derivation, also on another path", async () => {
    const s = await hybridSoftSigner(bip39, "mldsa65");
    const pk = await s.getPublicKey();
    expect(pk).toEqual(ml_dsa65.keygen(hybridSoftSeed(bip39, "mldsa65", "m/44h/60h/0h/0h/0h")).publicKey);
    const other = await hybridSoftSigner(bip39, "mldsa65", { path: "m/44'/60'/0'/0/1" });
    expect(await other.getPublicKey()).not.toEqual(pk);
    const h = new Uint8Array(32).fill(1);
    expect(ml_dsa65.verify(await s.signHash(h), h, pk, { context: new Uint8Array(0) })).toBe(true);
  });

  it("SHRINCS / ETHSHRINCS: same seed as shrincsLedgerSeed (checked against the device under Speculos)", async () => {
    for (const slot of [0, 1, 3]) {
      const p = `m/44'/9005'/0'/0'/${slot}'`;
      expect(hybridSoftSeed(bip39, "shrincs", p)).toEqual(shrincsLedgerSeed(bip39, slot));
      expect(hybridSoftSeed(bip39, "ethshrincs", p)).toEqual(shrincsLedgerSeed(bip39, slot, "ethshrincs"));
    }
  });

  it("SHRINCS / ETHSHRINCS signers sign and verify", { timeout: 120_000 }, async () => {
    const h = new Uint8Array(32).fill(9);
    const sh = await hybridSoftSigner(bip39, "shrincs", { state: memoryShrincsState() });
    expect(shrincsVerify(await sh.getPublicKey(), h, await sh.signHash(h))).toBe(true);
    const ek = await hybridSoftSigner(bip39, "ethshrincs", { state: memoryShrincsState() });
    expect(ethshrincsVerify(await ek.getPublicKey(), h, await ek.signHash(h))).toBe(true);
  });

  it("rejects bad paths", () => {
    expect(() => hybridSoftSeed(bip39, "mldsa65", "m/44'/x")).toThrow();
  });
});

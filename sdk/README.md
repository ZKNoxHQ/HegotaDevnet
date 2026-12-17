# @pqh/sdk

Signers post-quantiques (noble, Ledger ecml-signer, Ledger ZKNOX-HW-FALCON) et encodeurs vers les
vérifieurs on-chain ZKNOX, pour ML-DSA-65 et Falcon-1024. Formats : `docs/SPEC.md` §1, API : §3.
TypeScript ESM, aucune dépendance Node dans `src/` (utilisable dans le navigateur avec WebHID).

```ts
import { nobleSigner, ledgerEcmlSigner, ledgerFalconSigner, toVerifierPk, toVerifierSig, pkHash } from "@pqh/sdk";

const signer = nobleSigner("falcon1024");          // ou ledgerFalconSigner(await TransportWebHID.create())
const verifierPk = toVerifierPk(signer.scheme, await signer.getPublicKey());
const key = pkHash(verifierPk);                     // keccak256(verifierPk)
const verifierSig = toVerifierSig(signer.scheme, await signer.signHash(hash32));
```

## API

| | |
|---|---|
| `nobleSigner(scheme, seed?, opts?)` | `@noble/post-quantum` 0.8.0. `seed` : 32 o (ML-DSA-65, ξ FIPS 204) ou 48 o (Falcon-1024, seed keygen noble), aléatoire sinon. `opts.deterministic` (extension, défaut `false`) : ML-DSA rnd = 0³², Falcon « Deterministic Falcon » de noble ; sert aux vecteurs. |
| `ledgerHybridSigner(transport, scheme, { path?, depth?, stateless?, verify?, onConfirmationRequest?, onStep? })` | **Recommandé (v16).** App HybridSigner (ZKNoxHQ/HybridSigner), tous les schémas : `mldsa65`, `mldsa65p`, `falcon1024`, `shrincs`, `hss` (pas `ethshrincs`, logiciel seulement). Mêmes clés que les anciennes apps aux chemins par défaut (`HS_DEFAULT_PATH`). Expose aussi `info()` et `remaining()`. Les deux signers ci-dessous sont obsolètes. |
| `ledgerEcmlSigner(transport, { path?, verify? })` | ecml-signer, ML-DSA-65 (P2 = 0x01). |
| `ledgerFalconSigner(transport, { verify?, maxAttempts?, onConfirmationRequest? })` | ZKNOX-HW-FALCON ≥ 2.4.0, Falcon-1024 (P2 = 10). `onConfirmationRequest(hash)` est appelé juste avant SIGN_ALL, quand l'appareil affiche la revue et attend l'utilisateur. |
| `toVerifierPk(scheme, rawPk)` / `toVerifierSig(scheme, rawSig)` / `pkHash(verifierPk)` | §1. |

Exportés aussi : `LedgerStatusError` (`statusCode`) et ses sous-classes `LedgerUserRejectedError` (0x6985, refus sur
l'appareil) et `LedgerBlindSigningDisabledError` (0xB00A, « Blind signing » désactivé dans les réglages de l'app),
`SW_USER_REJECTED`, `SW_BLIND_SIGNING_DISABLED`, `packDerivationPath`, les codecs Falcon
(`falconDecodeNistPk`, `falconEncodeNistPk`, `falconDecodeLedgerPk`, `falconDecodeSig`, `falconEncodeSig`,
`falconSubringKey`, `falconPackKey`, `falconCompact`), `mldsa65VerifierPk`, `hexToBytes`/`bytesToHex`,
`VERIFIER_PK_BYTES`, `VERIFIER_SIG_BYTES`.

`transport` : tout objet ayant le `send(cla, ins, p1, p2, data, statusList)` de `@ledgerhq/hw-transport`
(WebHID, node-hid, Speculos). Le SDK ne dépend pas de `@ledgerhq/*` à l'exécution ; il passe `data`
en `Buffer` si `globalThis.Buffer` existe (hw-transport fait `Buffer.concat`), en `Uint8Array` sinon.
Les séquences d'APDU d'un même signer sont sérialisées. Le SDK ne pose aucun timeout : un APDU qui attend la
validation sur l'appareil reste en attente jusqu'à la réponse de l'utilisateur (ne pas passer d'`abortTimeoutMs`
court au transport). Par défaut (`verify: true`) chaque signature
rendue par un Ledger est vérifiée avec noble avant d'être retournée.

### Dérivation logicielle HybridSigner (`hybrid-soft.ts`)

`mnemonicToBip39Seed(phrase)`, `hybridSoftSeed(bip39, scheme, path?)`, `hybridSoftSigner(bip39, scheme, { path, state })`
: la clé que l'app Ledger HybridSigner dérive de la même phrase sur le même chemin (défauts `HS_DEFAULT_PATH`).
Falcon-1024 : `hybridFalconKeygen` / `hybridFalconSign` exécutent en WebAssembly le code de l'app
(`tools/falcon-wasm/`, `./build.sh` régénère `src/vendor/falcon-wasm.ts`). Test : `test/hybrid-soft.test.ts`
(clé Falcon de « yellow ×12 » = vecteur Ledger, graines SHRINCS = `shrincsLedgerSeed`, vérifiées sous Speculos).

## Formats (conformes aux vérifieurs, vérifiés octet par octet)

| | ML-DSA-65 | Falcon-1024 |
|---|---|---|
| `getPublicKey()` | 1952 o FIPS 204 | noble : 1793 o NIST (0x0A ‖ h en 14 bits BE) ; Ledger : 2048 o, h en uint16 **little-endian** (ordre hôte du Nano S+ ARM ; confirmé par `js/falcon1024-verify.js` `readUInt16LE` et par le SHA-256 de la clé du README de l'app) |
| `signHash(hash32)` | 3309 o, FIPS 204 pur, contexte vide (M' = 0x00‖0x00‖hash) | **signature Round 3 détachée compressée** `0x3A ‖ salt(40) ‖ comp(s2)` pour les deux signers (voir écarts) |
| `toVerifierPk` | 38 112 o, port de `publicKeyToBlob65` | `pack_key(subring_key(h))`, 64 mots BE = 2048 o ; accepte 1793 o ou 2048 o |
| `toVerifierSig` | 3309 o inchangés | `salt ‖ compact(s2 mod q)` = 2088 o ; accepte la forme compressée non paddée et la forme paddée 1280 o (`falcon1024padded`) ; rejette tout encodage non canonique |

Appel des vérifieurs : `ZKNOX_dilithium65.verify(verifierPk, hash, verifierSig)` → `0x024ad318` ;
`ZKNOX_falcon1024.verify(abi.encodePacked(hash), sig[0:40], uint256[64](sig[40:]), uint256[64](verifierPk))` → `true`.

## Ledger

**ecml-signer** (`APP_SPECIFICATION.md`, `js/lib/mldsa.js`)
- `getPublicKey` : `KEYGEN_DILITHIUM` (0x11, P2 = 0x01, data = chemin BIP32) puis `GET_PK_CHUNK` (0x13, P1 = index,
  P2 = longueur : 7×255 + 167). Pas d'approbation sur l'appareil.
- `signHash` : `HYBRID_SIGN_HASH` (0x16, data = chemin ‖ hash) — une approbation à l'écran, **le « Blind signing » doit
  être activé dans les réglages de l'app** (sinon SW 0xB00A) — puis `GET_PK_CHUNK` et `GET_SIG_CHUNK` (0x12, 12×255 + 249).
  La moitié ECDSA de la réponse 0x16 est ignorée. Le signer vérifie que la clé de signature est celle de `getPublicKey`.
- Chemin par défaut `m/44'/60'/0'/0/0`. L'app force tous les indices durcis pour ML-DSA (SLIP-10 ed25519), donc c'est
  la même clé que `m/44'/60'/0'/0'/0'`. Attention : le défaut des scripts JS de l'app est `m/44'/1'/0'/0'/0'` (autre clé).

**ZKNOX-HW-FALCON** (README « APDU specification », `src/handler/handler_falcon_lowram.c`)
- `getPublicKey` : `KEYGEN` (0x50, idempotent : ms si la clé est déjà en NVM) puis `GET_PK` (0x51, P1 = index,
  9 chunks : 8×255 + 8). Le signer vérifie que la réponse de KEYGEN est le premier chunk.
- `signHash` : KEYGEN si la clé n'a pas encore été lue (la clé doit exister en NVM, sinon SW 0x6A80), puis `SIGN` (0x53)
  INIT, FEED_MSG (hash 32 o), GEN_SEED, SIGN_ALL, GET_NONCE (salt 40 o), `GET_SIG` (0x54, s2 int16 LE, 9 chunks).
  **SIGN_ALL demande une validation sur l'appareil** (app ≥ 2.4.0) : refus immédiat `LedgerBlindSigningDisabledError`
  (0xB00A) tant que « Blind signing » est désactivé dans les réglages de l'app (désactivé par défaut) ; sinon l'appareil
  affiche le schéma (Falcon-1024), le hash en hex et l'origine de la graine, et la réponse n'arrive qu'après
  « Accept risk and sign » (0x9000) ou « Reject » (`LedgerUserRejectedError`, 0x6985). La signature est calculée
  pendant le GET_NONCE qui suit (quelques secondes sur l'appareil).
  L'hôte encode s2 au format compressé Round 3 ; si s2 ne tient pas (improbable), nouvelle signature (`maxAttempts`),
  donc nouvelle validation sur l'appareil.
- Chemin fixé par l'app : `m/44'/9004'/0'/0'/0'`, non paramétrable.
- **Sécurité** : jusqu'à la 2.3.x, l'app signait sans aucune confirmation ; à partir de la 2.4.0 chaque signature est
  validée sur l'appareil (revue en signature aveugle : seul le hash est affiché, à comparer avec celui de l'hôte).

## Écarts / choix par rapport à SPEC.md

1. **Signature brute Falcon** : la spec ne fixe pas la « signature brute du signer » Falcon. Les deux signers rendent la
   signature Round 3 standard `0x3A ‖ salt ‖ comp(s2)` (celle de noble), le Ledger étant ré-encodé côté hôte. Ainsi
   `toVerifierSig` n'a qu'une entrée, vérifiable par `falcon1024.verify` de noble. La forme native du Ledger
   (salt + s2 int16 LE, 2088 o) n'est volontairement pas acceptée : même longueur que `verifierSig`, donc ambiguë.
2. **Clé Falcon de 2048 o** : `toVerifierPk("falcon1024", x)` interprète 2048 o comme la clé brute Ledger (uint16 LE),
   jamais comme un `verifierPk` déjà encodé (même longueur). Ne pas repasser un `verifierPk` dans `toVerifierPk`.
3. `nobleSigner` a un troisième paramètre optionnel (`{ deterministic }`) et les signers Ledger des options
   (`verify`, `maxAttempts`) ; compatibles avec la signature de la spec.
4. Le selector de succès `0x024ad318` de §2 est confirmé : `ZKNOX_dilithium65.verify` le renvoie sur les vecteurs croisés.

## Tests

```
npm test -w sdk                                   # 23 tests, sans matériel
SPECULOS_APDU_PORT=9999 npm test -w sdk           # + test live ecml-signer sous Speculos
FALCON_SIM_DIR=/chemin/apdu_server npm test -w sdk  # + test live des handlers Falcon compilés sur l'hôte (revue simulée)
SPECULOS_FALCON_APDU_PORT=9999 SPECULOS_API=http://127.0.0.1:5000 npm test -w sdk  # + ZKNOX-HW-FALCON sous Speculos
```

- `test/noble.test.ts` : aller-retour sign/verify noble des deux schémas, reproductibilité, rejets.
- `test/encoders.test.ts` :
  - ML-DSA-65 : `toVerifierPk` = blob de `publicKeyToBlob65` pour les 3 vecteurs `ecml_device_vectors.json` et les
    26 clés distinctes de `mldsa65_vectors.json` / `mldsa65_kat0.json` (ETHDILITHIUM `perf/dot-kernels` 3c8a728).
  - Falcon-1024 : les 100 KAT NIST de `test/falcon1024_vectors.json` (ETHFALCON `exp/pq-verifier-gas` 78e591f) :
    clé → `ntth`, signature → `salt ‖ s2` ; sortie du Python de référence (`pythonref` : `subring_key`, `pack_key`,
    `decode_pk`, `decompress`, `compact`, `norm`) sur les vecteurs noble et Ledger, normes ≤ 70 265 242.
  - cohérence et reproductibilité de `vectors/cross_vectors.json`.
- `test/ledger.test.ts` : un vrai `Transport` de `@ledgerhq/hw-transport` rejoue des traces APDU enregistrées
  (APDU comparés octet par octet) : `ecml_speculos_trace.json` (ELF release ecml-signer v2.4.0 nanos2 sous Speculos,
  seed par défaut : même clé que les vecteurs device d'ETHDILITHIUM) et `falcon_sim_trace.json` (handlers
  ZKNOX-HW-FALCON non modifiés compilés sur l'hôte avec le shim BOLOS de l'app, mnémonique yellow×12 : SHA-256 de h
  = valeur du README de l'app ; app 2.4.0, Blind signing activé, revue approuvée par l'utilisateur simulé : les APDU
  sont identiques à ceux de la 2.3.1). Signature altérée et status words (0xB00A, 0x6985, 0x6A80) testés ; SIGN_ALL
  en attente de l'utilisateur (le hook est appelé avant, rien n'expire), refus non rejoué.
- `test/falcon-sim.test.ts` (live, `FALCON_SIM_DIR`) : serveur en `FALCON_SIM_UI=ask`, le test joue l'utilisateur :
  0xB00A tant que Blind signing est désactivé, puis approbations (signatures vérifiées, hash affiché = hash signé) et refus.
- `test/speculos-falcon.test.ts` (live, `SPECULOS_FALCON_APDU_PORT`) : ELF ZKNOX-HW-FALCON 2.4.0 (build `TEST_INS=1`)
  sous Speculos, approbation puis refus par l'API boutons.

Régénération : `scripts/record-speculos-ecml.ts` (Speculos lancé, blind signing activé, approbation automatique
par l'API boutons), `tools/falcon-sim/build.sh <clone ZKNOX-HW-FALCON ≥ 2.4.0> <dir>` puis
`scripts/record-falcon-sim.ts` (lance le serveur avec `FALCON_SIM_BLIND=1 FALCON_SIM_UI=approve`), `python3 -I tools/pyref/falcon_pyref.py <ETHFALCON/pythonref> vectors/cross_vectors.json test/fixtures/falcon_pyref.json`, `npm run vectors -w sdk`.

`tools/forge-check/Cross.t.sol` : test Foundry (hors du dépôt `contracts`) qui a fait passer tous les vecteurs croisés
dans `ZKNOX_dilithium65` et `ZKNOX_falcon1024` d'origine (et rejeter un hash modifié).

## Vecteurs croisés

`vectors/cross_vectors.json` : par schéma, 2 clés noble (seeds déterministes, signatures déterministes) et 1 clé
Ledger (trace Speculos / simulation hôte), chacune avec `rawPk`, `verifierPk`, `pkHash` et des signatures
`{ hash, rawSig, verifierSig }`. À rejouer en Solidity.

## HSS (scheme `hss`, compatible Keycard)

`src/hss.ts` : `hssVerify` / `lmsVerify` (RFC 8554 / 9858, tous types SHA-256 et SHA-256/192), `HssKey(seed32)` = la clé
de l'applet `keycard-hss` en mode test (mêmes octets que la carte), `hssSignatureIndex`, `HSS` (constantes).
`src/hss-signer.ts` : `softHssSigner(seed, store)` (le compteur est écrit AVANT de signer ; `memoryHssStore` pour les
tests), `keycardHssSigner(transport)` (CLA 0x80, applet sélectionnée par l'appelant) et `ledgerHssSigner(transport)`
(app `ledger-hss/`, CLA 0xE0) : même driver, `status()`, `keygen({ replace?, testSeed? })`, `finishJob()` (arbre suivant
tous les 32 signatures), `remaining()` ; chaque signature d'un appareil est vérifiée contre sa clé publique.
`src/node/hss-keystore.ts` (Node seulement, hors de l'index) : `openHssKeystore(path, { create })`, graine et compteur
dans un seul fichier, verrou `<fichier>.lock`, écriture atomique + fsync, refus d'un compteur qui recule.

Tests : `test/hss.test.ts` (vecteurs RFC/NIST, KAT complet de la Keycard, compteur, keystore),
`test/hss-keycard.test.ts` (vraie applet sous jCardSim : `tools/keycard-jcardsim/build.sh` d'abord),
`test/hss-ledger-speculos.test.ts` (`SPECULOS_HSS_APDU_PORT=9999 SPECULOS_HSS_API=http://127.0.0.1:5055`, build de test).
Vecteurs du contrat : `npx tsx scripts/gen-hss-vectors.ts` → `contracts/test/vectors/hss_vectors.json`.

## SHRINCS (`shrincs`, SHA-256) et ETHSHRINCS (`ethshrincs`, Keccak-256)

`src/shrincs.ts` : SHRINCS (draft BIP-363, même version que le dépôt `ZKNoxHQ/ethshrincs` f545882) en TypeScript, `shrincsSigner(seed48, store)`
(signature avec état tant que l'arbre le permet, puis sans état ; le compteur est écrit dans le `ShrincsStateStore`
AVANT de signer), `verify`. `src/ledger/shrincs.ts` : `ledgerShrincsSigner(transport, slot)` pour l'app
`ledger-shrincs/` (keygen et compteur sur l'appareil), `shrincsLedgerSeed` (même graine depuis la mnémonique, pour les
tests). Clé 48 o et signature passées telles quelles aux vérifieurs (`toVerifierPk/Sig` = identité).
Tests : `test/shrincs.test.ts` (vecteurs de la référence python dans `vectors/shrincs_vectors.json`),
`test/speculos-shrincs.test.ts` (`SPECULOS_SHRINCS_APDU_PORT=9999 SPECULOS_API=http://127.0.0.1:5000`).

ETHSHRINCS (scheme 6) : le même code paramétré par le hash (`ShrincsHash` : `SHRINCS_SHA256` par défaut,
`SHRINCS_KECCAK`), passé en dernier argument de `shrincsKeygen/SignStateful/SignStateless/Verify`.
`src/ethshrincs.ts` : `ethshrincsSigner(seed48, { store, depth, structure })` (même logique de compteur que
`shrincsSigner`), `ethshrincsVerify`, `ethshrincsKeygen`. `src/vendor/noble-ethshrincs/` : fork de noble-post-quantum
(branche `1208-shrincs` @666468b, export `ethshrincs`, patch dans `patches/`), exposé comme `nobleEthshrincs`.
Ledger : `ledgerHybridSigner(transport, "ethshrincs", { path, depth })` (HybridSigner 0.2.0, PQ id 0x31, mêmes slots que
SHRINCS, label de graine `ZKNOX-ETHSHRINCS` : `shrincsLedgerSeed(bip39, slot, "ethshrincs")`).
Tests : `test/ethshrincs.test.ts` (fork noble = `SHRINCS_KECCAK` octet pour octet, différent de SHRINCS, vecteurs du
contrat, tailles des signatures).

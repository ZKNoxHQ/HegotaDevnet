# pq-hegota — spec d'interfaces (v0, 2026-12-15)

Objectif : un compte PQ (ML-DSA-65 ou Falcon-1024) signé par noble-post-quantum ou un Ledger ZKNOX,
sur hegota-devnet-0 (v1 à v32 ; écarts de hegota-devnet-1 : README, « v33 »), utilisable (1) en transaction de frames EIP-8141 et (2) comme compte EIP-7702
dont l'ECDSA est désactivé par EIP-7851, piloté par un relayer.

Monorepo : `/home/claude/pqh` (npm workspaces `sdk`, `frametx`, `front` ; `contracts` = Foundry).
Sources de référence clonées dans `/tmp/audit/` (lecture seule) :
ETHDILITHIUM (branche `perf/dot-kernels`), ETHFALCON (`exp/pq-verifier-gas`), ecml-signer,
ZKNOX-HW-FALCON, noble-post-quantum (0.8.0), eips (EIP-8141, 7851), pq-frames, pq-contracts.
Outils : `~/.foundry/bin/forge` 1.5.1 ; solc 0.8.30 statique `~/solc/solc-0.8.30`
(binaries.soliditylang.org est bloqué : `forge build --use ~/solc/solc-0.8.30 --offline`).
La RPC du devnet est inaccessible depuis ce conteneur : Renaud lance lui-même les scripts réseau.

## 1. Schémas et encodages (source de vérité pour SDK et contrats)

`Scheme = "mldsa65" | "falcon1024"`

| | ML-DSA-65 | Falcon-1024 |
|---|---|---|
| clé brute (signer) | 1952 octets FIPS 204 | `h` 1024 coeffs mod q (noble : clé NIST 1793 o ; Ledger : 2048 o uint16 host order) |
| `verifierPk` (on-chain) | blob étendu 38 112 o (`publicKeyToBlob65`, ETHDILITHIUM `js/mldsa65.js`) | `ntth` en forme subring, 64 mots uint256 BE concaténés = 2048 o (port JS de `pythonref/replay.py::subring_key` + `pack_key`) |
| message signé | hash 32 o, pur, contexte vide (`M' = 0x00‖0x00‖hash`) | hash 32 o : `c = HashToPoint(SHAKE256(salt‖hash))` (Round 3) |
| `verifierSig` | 3309 o bruts | `salt(40) ‖ s2` avec s2 = 1024 coeffs mod q compactés en 64 mots uint256 BE (16 coeffs de 16 bits par mot, même compaction que les tests `ZKNOX_falcon1024`) = 2088 o |
| `pkHash` | `keccak256(verifierPk)` | `keccak256(verifierPk)` |

Toutes les tailles sont fixes (exigence 8141 : la longueur des preuves est signée).

**ML-DSA-65p** (`scheme` 5, v31) : `verifierPk` = adresse du contrat racine de la clé compilée (20 o) ; `verifierSig` =
signature FIPS 204 (3 309 o) ‖ hint (600 o) = 3 909 o. Le hint est calculé par l'hôte à partir de données publiques.

**HSS** (`scheme` 4, ajout 2026-12-16) : jeu de la Keycard ZKNOX (`keycard-hss` 0.1.0) : HSS L = 2,
LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2 aux deux niveaux. Clé brute = `verifierPk` = clé publique HSS RFC 8554
(`u32(2) ‖ u32(0x0A) ‖ u32(0x06) ‖ I ‖ racine`, 52 o) ; message signé = le hash de 32 o, tel quel ; signature brute =
`verifierSig` = signature HSS RFC 8554 (5212 o). Vérifieur `ZKNOX_hss_7913` (ERC-7913, générique : tout HSS SHA-256 et
SHA-256/192). Schéma à état : 1024 signatures par clé, compteur tenu par le signer.

## 2. Contrats (Foundry, `contracts/`)

- `IERC7913Verifier.verify(bytes pk, bytes32 hash, bytes sig) returns (bytes4)` ; succès = selector `0x024ad318`
  (vérifier la valeur exacte de `ISigVerifier.verify.selector` dans ETHDILITHIUM).
  - ML-DSA-65 : `ZKNOX_dilithium65` tel quel (+ helper F1600 codehash 0xc81c…).
  - Falcon-1024 : `ZKNOX_falcon1024_7913`, wrapper autour de `ZKNOX_falcon1024` (+ helper 0x00f4…) qui découpe
    `pk` en 64 mots, `sig` en salt‖s2 et appelle `verify(abi.encodePacked(hash), salt, s2, ntth)`.
- Vérifieurs PROOF frame (`src/proof/`, validés par Renaud le 2026-12-15) : contrats purs, entrée
  `key(32) ‖ msg(32) ‖ proof` avec `key = pkHash`, `proof = verifierPk ‖ verifierSig` ; revert si invalide.
- `PQAccount` (un seul code, sert de compte déployé 8141 ET de délégué 7702) :
  - storage namespacé ERC-7201 : `scheme`, `pkHash`, `relayVerifier` (ERC-7913), `proofVerifier` (8141), `relayNonce`.
  - v28 : pour le scheme 1, le vérifieur peut renvoyer un second mot (hash de la clé étendue), comparé à `pkHash`.
  - `initialize(uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)` : une fois,
    `msg.sender == address(this)` (7702 : l'EOA s'appelle elle-même dans sa tx type 4) ou via factory/constructeur.
  - `verify()` (frame VERIFY) : `HASCLAIM(proofVerifier, pkHash, TXPARAM(sig hash))` sinon revert ; `APPROVE(scope)`.
  - `execute(Call[] calls)` : seulement `msg.sender == address(this)` (frame SENDER).
  - `executeRelayed(Call[] calls, uint256 nonce, uint256 deadline, bytes pk, bytes sig)` : n'importe quel relayer ;
    digest EIP-712 `RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)`, domaine
    `("PQAccount","1",chainid,address(this))` ; `keccak256(pk)==pkHash` ; `relayVerifier.verify(pk,digest,sig)`.
  - `disableEcdsa()` : `msg.sender == address(this)` ; `SETSELFDELEGATE(0xA7)` vers l'implémentation courante
    (adresse immuable du contrat logique).
  - `isValidSignature(bytes32, bytes)` ERC-1271 avec `abi.encode(pk, sig)`.
  - `Call = (address to, uint256 value, bytes data)`.
- Opcodes 8141/7851 (`APPROVE 0xaa`, `TXPARAM 0xb0`, `FRAMEPARAM 0xb3`, `HASCLAIM 0xb4`, `SETSELFDELEGATE 0xa7`) :
  solc officiel ne les émet pas. Références : pq-frames/solc (fork chiranjeev13 + hegota.patch), pq-contracts
  (bytecode compilé dans `build/`, et sources Solidity/Fe), pq-frames/contracts/lib/Frame.sol.
- Scripts : `script/Deploy.s.sol` (helpers, vérifieurs, wrapper, implémentation PQAccount), lancés par Renaud
  avec `RPC_URL` et `PRIVATE_KEY`.

## 3. SDK signers (`sdk/`, package `@pqh/sdk`, TypeScript ESM)

```ts
export type Scheme = "mldsa65" | "falcon1024";
export interface PQSigner {
  scheme: Scheme;
  kind: "noble" | "ledger";
  getPublicKey(): Promise<Uint8Array>;      // clé brute du tableau §1
  signHash(hash: Uint8Array): Promise<Uint8Array>; // signature brute du signer
}
export function nobleSigner(scheme: Scheme, seed?: Uint8Array): PQSigner;
export function ledgerEcmlSigner(transport, opts?: { path?: string }): PQSigner;   // ML-DSA-65, P2=0x01, HYBRID_SIGN_HASH
export function ledgerFalconSigner(transport): PQSigner;                           // INS 0x50..0x54, P2=10
export function toVerifierPk(scheme: Scheme, rawPk: Uint8Array): Uint8Array;      // §1
export function toVerifierSig(scheme: Scheme, rawSig: Uint8Array): Uint8Array;    // §1
export function pkHash(verifierPk: Uint8Array): `0x${string}`;
```
Transport : interface `@ledgerhq/hw-transport` (WebHID dans le front, node-hid ou Speculos en test).

## 4. Frame tx (`frametx/`, package `@pqh/frametx`)

Encodage type `0x06` conforme à EIP-8141 `2a8d5a46` (git show dans le clone eips si dispo, sinon
`https://raw.githubusercontent.com/ethereum/EIPs/2a8d5a46622e01fe04eb602965c33fdd1cc6d57f/EIPS/eip-8141.md`) :
`computeSigHash`, `computeTxHash`, `serialize`, builders :
`buildPqFrameTx({ chainId, sender, nonce, fees, proofVerifier, verifierPk, sigLength, calls })`
→ frames `[PROOF(proofVerifier, key=pkHash, msg=0, proof=placeholder), VERIFY(sender, data=verify()), SENDER(sender, execute(calls))]`,
puis `attachProof(tx, verifierPk ‖ verifierSig)`. Envoi par `eth_sendRawTransaction`. Plus : helpers viem pour
la route 7702 (authorization type 4 + `initialize`, `disableEcdsa`, `executeRelayed`).

## 5. Front (`front/`, Vite + React + viem)

Écrans : 1) choix schéma + signer (noble seed locale / Ledger WebHID) ; 2) création du compte : déploiement
(8141) ou délégation 7702 de l'EOA connectée + `initialize` ; bouton « désactiver l'ECDSA » (7851) avec
double confirmation ; 3) envoi : route 8141 ou route relayer ; affichage du hash, du reçu, du gas.
Config réseau (RPC, chain id, adresses déployées) dans `front/src/config.ts`, éditable.

## 6. Règles communes

- Travailler dans `/home/claude/pqh/<partie>` ; ne pas toucher aux autres parties sans le signaler.
- Pas de réseau devnet : tests locaux uniquement (forge, vitest, Speculos si possible).
- Livraison : à la fin, copier la partie (sans `node_modules`, `out`, `cache`, `dist`) vers
  `/mnt/project-files/pq-hegota/<partie>/` (point de montage réseau : slash final, relire 10 s après écriture,
  ne jamais faire de recherche sur tout `/mnt/project-files/`).

# pq-hegota / contracts

Foundry. Vérifieurs post-quantiques ERC-7913 et `PQAccount` (compte EIP-8141 et délégué EIP-7702 / EIP-7851),
selon `docs/SPEC.md` §1-2. Les écarts et précisions par rapport à la spec sont listés à la fin.

## Contenu

| Chemin | Rôle |
|---|---|
| `src/vendor/ethfalcon/` | `ZKNOX_falcon1024` et ses dépendances, copie à l'identique d'ETHFALCON `exp/pq-verifier-gas` @ `78e591fd` |
| `src/vendor/ethdilithium/` | `ZKNOX_dilithium65` et ses dépendances, copie à l'identique d'ETHDILITHIUM `perf/dot-kernels` @ `3c8a728c` (vérifieur PROOF dérivé et comptes d'avant v28) |
| `src/vendor/ethdilithium-main/` | `ZKNOX_dilithium65` V22, `ZKNOX_mldsa_wire` V25, `ZKNOX_mldsa_wire4x` et leurs dépendances, copie à l'identique d'ETHDILITHIUM `main` @ `eb194b8a` ; `bin/` : DFQ65G3, DFQ65X2, helper Keccak-f V20, helpers Keccak-f à quatre voies |
| `src/vendor/ethdilithium-hinted/` | DFQ65G3H, DFQ65X2H et leurs helpers (artefacts seuls), copie à l'identique d'ETHDILITHIUM `main` @ `eb194b8a` ; `verify` prouvé en Lean, pas d'audit |
| `src/ZKNOX_falcon1024_7913.sol` | Enveloppe ERC-7913 autour d'un `ZKNOX_falcon1024` déployé |
| `src/PQAccount.sol` | Le compte |
| `src/proof/ZKNOX_falcon1024_proof.sol`, `src/proof/ZKNOX_dilithium65_proof.sol` | Vérifieurs de frame PROOF EIP-8141 (contexte pur), sans helper : voir « Vérifieurs PROOF » |
| `src/proof/KeccakF1600.sol` | Keccak-f[1600] en Yul inline (généré par `test/gen/gen_keccakf.py`) |
| `src/proof/ethfalcon/`, `src/proof/ethdilithium/` | Copies **dérivées** (en-tête « DERIVED FILE ») de 3 fichiers vendored : seul l'appel au helper change |
| `src/frame/PQFrameOpsCode.sol` | Runtime (V2 : 350 octets) du module qui contient les instructions 8141/7851, avec son codehash |
| `yul/PQFrameOps.yul` | Source de ce module (Yul `verbatim`, solc officiel) ; `yul/PQFrameOps.native.yul` : la même chose avec les builtins du fork solc ; `yul/check.sh` |
| `script/Deploy.s.sol` | Déploie les 2 helpers Keccak-f, les 2 vérifieurs ERC-7913, l'enveloppe, PQFrameOps, l'implémentation PQAccount et les 2 vérifieurs PROOF (déploiement complet, V2) |
| `script/DeploySponsored.s.sol` | Déploiement **incrémental** : seulement PQFrameOps V2 et l'implémentation PQAccount V2 ; réutilise le reste de `deployments/<chainid>.json` |
| `script/DeployAccount.s.sol` | Optionnel : un PQAccount déployé comme contrat (sender 8141), initialisé par son constructeur |
| `test/vectors/` | Helpers (`f1600_zknox.hex` 0x00f4…, `f1600_170.hex` 0xc81c…), vecteurs KAT Falcon-1024 d'ETHFALCON, vecteurs Ledger ECML d'ETHDILITHIUM, vecteurs générés (voir `test/gen/`) |
| `test/gen/` | Générateurs des vecteurs noble (Falcon-1024 sur des hash de 32 o, digest EIP-712 du relais signé en ML-DSA-65 et Falcon-1024), et de `src/proof/KeccakF1600.sol` |

Dépendances (`lib/`, clonées) : forge-std @ `8ba9031f`, ZKNOXHQ/InterfaceVerifier @ `5ec0596c`, les révisions
épinglées dans ETHDILITHIUM. Réglages repris des deux dépôts : solc 0.8.30, via-IR, `optimizer_runs = 1000000`,
`evm_version = osaka` (aucune source n'émet d'instruction plus récente que cancun).

## Build et tests

```sh
forge build --use ~/solc/solc-0.8.30 --offline      # ou simplement `forge build` si solc 0.8.30 est téléchargeable
forge test  --use ~/solc/solc-0.8.30 --offline -vv  # -vv affiche le gas
SOLC=~/solc/solc-0.8.30 FORK_SOLC=<fork>/solc yul/check.sh  # recompile PQFrameOps et compare
```

67 tests : `Falcon1024.t.sol` (100 KAT NIST du vérifieur importé, enveloppe ERC-7913 sur 6 signatures noble de
hash de 32 o, altérations, longueurs, liaison du helper), `Dilithium65.t.sol` (`ecml_signer_compat.t.sol`
d'ETHDILITHIUM : 3 signatures réelles d'un Ledger ECML-Signer sous speculos, altérations), `PQAccount.t.sol` (dont la
route sponsorisée, voir « Route 8141 sponsorisée »),
`FrameOps.t.sol`, `KeccakF1600.t.sol` (permutation inline contre les 2 helpers, fuzz, Keccak-256(""), gas) et
`ProofVerifiers.t.sol` (vérifieurs PROOF, voir plus bas). `ProofVerifiers.t.sol` lit aussi
`../sdk/vectors/cross_vectors.json` (`fs_permissions` de `foundry.toml`).

## Déploiement (Renaud)

```sh
export RPC_URL=https://rpc.hegota-devnet-1.ethpandaops.io PRIVATE_KEY=0x…
forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
  --skip-simulation --use ~/solc/solc-0.8.30 --offline
```

`--skip-simulation` est obligatoire sur hegota-devnet-0 : sans lui, forge fixe le gas limit de chaque tx à 1,3 × le gas
mesuré dans son EVM locale (règles osaka, dépôt de code à 200 gas/octet), alors que le devnet applique EIP-8037
(dépôt de code à `CPSB` = 1 530 gas/octet, soit ≈ 36 M de gas pour un helper de 23 Ko) : la première création tombe
à court de gas. Avec `--skip-simulation`, forge demande `eth_estimateGas` au nœud (vérifié : le gas limit devient
1,3 × l'estimation du nœud). Compter environ 250 M de gas au total, ≈ 0,5 ETH à 2 gwei, et un gas limit de bloc
d'au moins ≈ 50 M (`cast block latest gasLimit --rpc-url $RPC_URL`).

Les adresses sont écrites dans `deployments/<chainid>.json` (clés `f1600HelperFalcon`, `falcon1024`,
`falcon1024_7913`, `f1600HelperDilithium`, `mldsa65`, `frameOps`, `pqAccountImplementation`, `falcon1024Proof`,
`mldsa65Proof`, et les codehash `falcon1024ProofCodehash`, `mldsa65ProofCodehash`) et affichées. Le front les lit au
build (champ vide = adresse du fichier) ; `frametx` prend `PROOF_VERIFIER` = `falcon1024Proof` / `mldsa65Proof`. Le
script vérifie le codehash des 2 helpers et de PQFrameOps. 9 transactions, 30,9 M de gas au total sur anvil
(`--hardfork osaka --code-size-limit 24576`, reçus réels), dont 4,92 M / 4,80 M pour les deux vérifieurs PROOF ; le plus gros code
fait 22 758 o (`ZKNOX_falcon1024_proof`). Sur anvil, `eth_call` des deux vérifieurs PROOF avec un vecteur de
`sdk/vectors/cross_vectors.json` : succès, et revert sur un `msg` modifié. Pas exécuté sur le devnet : sous EIP-8037 le
dépôt de code y est facturé en state gas (`CPSB` par octet), non mesuré ici.

## Déploiement incrémental (route sponsorisée, sur une chaîne qui a déjà la V1)

```sh
forge script script/DeploySponsored.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
  --skip-simulation --use ~/solc/solc-0.8.30 --offline
```

Déploie PQFrameOps V2 et l'implémentation PQAccount V2, vérifie que `mldsa65`, `falcon1024_7913`, `mldsa65Proof`,
`falcon1024Proof` de `deployments/<chainid>.json` ont du code, et **ajoute** `frameOpsV2`, `frameOpsV2Codehash`,
`pqAccountImplementationV2` sans toucher aux clés existantes (`frameOps` / `pqAccountImplementation` restent la V1).
Refuse de tourner si les clés V2 existent déjà (`FORCE=1` pour redéployer). 2 transactions ; mesuré sur ethrex
local (EIP-8037) : 748 828 gas (PQFrameOps V2) + 10 411 292 gas (PQAccount V2). Un `Deploy.s.sol` complet écrit aussi
les clés V2 (mêmes adresses que `frameOps` / `pqAccountImplementation`).

Déploiement complet mesuré sur ethrex `hegota-devnet-0` local (`--dev`, EIP-8037 actif, `--skip-simulation`) :
9 transactions, **222 764 893 gas** au total (helpers 36,99 M / 36,16 M, vérifieurs ERC-7913 32,37 M / 33,46 M,
vérifieurs PROOF 35,34 M / 34,60 M, PQAccount 10,41 M, enveloppe 2,69 M, PQFrameOps 0,75 M). Un compte PQAccount
déployé (constructeur) : 10,85 M. Prévoir un gas limit de bloc ≥ 40 M.

## Comptes 8141 délégués (v16)

Les comptes 8141 ne déploient plus de PQAccount : une EOA neuve se délègue à `pqAccountImplementationV5` par le
« set delegate » du code par défaut EIP-8141 (code `0xef0101 ‖ impl`, ECDSA désactivé), puis appelle `initialize`
dans la même tx 0x06 (≈ 512 k gas au lieu de ≈ 12,2 M). Aucun changement de contrat : `frametx` (`buildOnboardFrameTx`)
et `scripts/lib/delegated-8141.ts`. Voir le README racine.

## Interface de PQAccount

- Stockage ERC-7201, espace `pqh.storage.PQAccount`, slot `0x8262e130f365101acfd968434b06f1fdc59fd099f549196b1ed085efeeec8000` :
  `uint8 scheme` (1 = ML-DSA-65, 2 = Falcon-1024), `bytes32 pkHash`, `address relayVerifier`, `address proofVerifier`, `uint256 relayNonce`.
- `constructor(address frameOps, uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)` :
  `pkHash = 0` pour l'implémentation partagée (délégué 7702) ; `pkHash ≠ 0` initialise un compte déployé.
- `initialize(uint8,bytes32,address,address)` : une fois, `msg.sender == address(this)` (en 7702 : l'EOA s'appelle
  elle-même, dans la tx de type 4 ou après). Au moins un des deux vérifieurs doit être non nul.
- `verify()` (frame VERIFY) : `HASCLAIM(proofVerifier, pkHash, TXPARAM(0x08))` sinon revert `NotSignedByOwner(sigHash)`,
  puis `APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a), 0x06))` (le scope que les flags du frame autorisent : 3 pour le sender, 1 pour un sponsor).
- `verifySponsored()` (V2, frame VERIFY `only_verify` de la route sponsorisée) : voir « Route 8141 sponsorisée ».
  Revert `SponsoredRejected(uint256 reason, uint256 frameIndex)`.
- `execute((address,uint256,bytes)[])` : `msg.sender == address(this)` (frame SENDER, ou tx de l'EOA elle-même). Tout ou rien.
- `executeRelayed(calls, nonce, deadline, pk, sig)` : `block.timestamp <= deadline`, `nonce == relayNonce`,
  `keccak256(pk) == pkHash`, `relayVerifier.verify(pk, digest, sig) == 0x024ad318` ; incrémente le nonce, exécute (tout ou rien).
  - `callsHash = keccak256(abi.encode(calls))`, `calls` encodé comme le type ABI `(address,uint256,bytes)[]`
    (viem : `keccak256(encodeAbiParameters([{type:'tuple[]',components:[{type:'address'},{type:'uint256'},{type:'bytes'}]}],[calls]))`).
  - `digest` = EIP-712, domaine `{name:"PQAccount", version:"1", chainId, verifyingContract: le compte}`, type
    `RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)`. Vues `hashCalls`, `relayDigest`, `domainSeparator`.
    Le test `test_relay_digest_matches_ethers` compare au calcul d'ethers (`TypedDataEncoder`).
- `disableEcdsa()` : `msg.sender == address(this)` ; `SETSELFDELEGATE(implementation)` (adresse immuable du code logique).
  N'a de sens que pour une EOA déléguée : sur un compte déployé, SETSELFDELEGATE s'arrête en erreur (EIP-7851).
- `isValidSignature(bytes32 hash, bytes signature)` ERC-1271, `signature = abi.encode(bytes verifierPk, bytes verifierSig)`,
  vérifiée par `relayVerifier` sur `messageDigest(hash)` (audit 2026-12-16) : EIP-712, même domaine que les relayed,
  type `PQAccountMessage(bytes32 hash)`. Liée au compte et à la chaîne, et jamais égale à un digest `RelayedExecution`.
  SDK : `messageDigest(chainId, account, hash)` (frametx/src/relay.ts).
- `rotateKey(uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)` (audit 2026-12-16) :
  `msg.sender == address(this)`, donc autorisée par la clé courante (appel du compte à lui-même dans `execute` /
  `executeRelayed`, frame SENDER, ou tx de l'EOA avant 7851). Mêmes contrôles qu'`initialize`. Événement `KeyRotated`.
  Pour HSS / SHRINCS : faire tourner la clé avant l'épuisement des feuilles. SDK : `encodeRotateKey(...)`.
- Vues : `scheme()`, `pkHash()`, `relayVerifier()`, `proofVerifier()`, `relayNonce()`, `implementation()`, `frameOps()`.

## Instructions EIP-8141 / EIP-7851 : solution retenue

solc officiel n'émet ni `APPROVE 0xaa`, ni `TXPARAM 0xb0`, ni `FRAMEDATALOAD 0xb1`, ni `FRAMEPARAM 0xb3`, ni
`HASCLAIM 0xb4`, ni `SETSELFDELEGATE 0xa7`. Elles sont isolées dans **PQFrameOps**, un module (V2 : 350 octets ; V1 :
113 octets, sans `approveSponsoredExecution`) écrit en Yul avec `verbatim`
et compilé par solc 0.8.30 officiel, que le compte appelle **uniquement par DELEGATECALL** :

| Fonction du module | Instructions |
|---|---|
| `verifyAndApprove(address verifier, bytes32 key)` `0x39780073` | `h = TXPARAM(0x08)` ; `HASCLAIM(verifier, key, h)` sinon `revert NotSignedByOwner(h)` ; `APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a), 0x06))` |
| `setSelfDelegate(address)` `0xaa120081` | `SETSELFDELEGATE(delegate)` |
| `approveSponsoredExecution(bytes4 selector)` `0xa1b730e4` (V2) | `FRAMEPARAM(TXPARAM(0x0a), 0x06) == 2` sinon `SponsoredRejected(1, i)` ; pour chaque frame `i < TXPARAM(0x09)` de mode SENDER (`FRAMEPARAM(i, 0x02) == 2`) : `FRAMEPARAM(i, 0x00) == ADDRESS` sinon `(2, i)`, `FRAMEDATALOAD(i, 0) >> 224 == selector` sinon `(3, i)` ; au moins une sinon `(4, n)` ; puis `APPROVE(0, 0, 2)` |

- Pourquoi c'est valide : EIP-8141, APPROVE : « If `ADDRESS != resolved_target`, revert » et Rationale « Because
  `DELEGATECALL` preserves `ADDRESS`, code executed via `DELEGATECALL` from the resolved target may also execute
  `APPROVE` successfully ». APPROVE termine le sous-frame du DELEGATECALL comme RETURN ; l'approbation est au niveau
  de la transaction et n'est annulée que si le frame VERIFY échoue. EIP-7851 : « Define `authority` as the current
  execution-context address » ; SETSELFDELEGATE termine le sous-frame comme `RETURN(0,0)` et l'indicateur en attente
  survit sauf revert d'un frame englobant ; il s'arrête en erreur en contexte statique (pas le cas de `disableEcdsa`).
  La règle mempool de 8141 autorise `DELEGATECALL` vers des bibliothèques pendant la validation, et `GAS` seulement
  juste avant un `*CALL` : le compte fait `GAS DELEGATECALL` (vérifié au désassemblage). Sections APPROVE, HASCLAIM,
  TXPARAM, FRAMEPARAM identiques dans EIP-8141 `2a8d5a46` (spec) et `4ac9c0fd` (devnet, d'après pq-frames).
  C'est aussi le montage du paymaster canonique de l'EIP (`assets/eip-8141/CanonicalPaymasterPay.yul`, `verbatim` + DELEGATECALL).
- Ordre des opérandes : avec `verbatim_<n>i`, le premier argument est au sommet de la pile (vérifié au désassemblage),
  ce qui est l'ordre des tableaux de l'EIP et celui du paymaster de référence (`verbatim_3i_1o(hex"b4", verifier, key, msg)`).
- Contre-vérification : le fork solc (chiranjeev13 `v0.8.38-eip7906.0` + `pq-frames/solc/hegota.patch`) a été
  compilé ici (≈ 8 min, 4 cœurs, Boost installé par apt). `yul/PQFrameOps.native.yul` (builtins `txparam`, `hasclaim`,
  `frameparam`, `approve`, `setselfdelegate`) donne exactement la même suite d'instructions et d'opérandes ; la seule
  différence est l'`INVALID` (code mort) que la version `verbatim` laisse après APPROVE et SETSELFDELEGATE.
  V2 : `yul/check.sh` fait la comparaison automatiquement (flux d'opcodes, cibles de saut masquées) ; seules
  différences : le code mort après les deux `APPROVE` et après `SETSELFDELEGATE` (le fork y met `PUSH0 DUP1 REVERT`).
  Ordre des opérandes : `FRAMEDATALOAD` offset au sommet, `frameIndex` ensuite ; `FRAMEPARAM` `frameIndex` au sommet.
- Liaison : `PQAccount` reçoit l'adresse du module au constructeur (immutable) et vérifie son codehash
  (V2 : `0x1a774c4f1a5c16fbfafc6fdfc4b9fb606004f8e62dd5a1aec5a80f4d70aabe3d` ; V1 :
  `0xe1b651ca3469edab5529f41c3ba15f763b4354df3a98c19d50bea670edc749a8`). Le module n'écrit rien, n'appelle rien.
- Le reste du compte est du Solidity 0.8.30 normal : aucun compilateur spécial n'est nécessaire pour déployer.

## Route 8141 sponsorisée (`verifySponsored`)

Le mempool public plafonne le préfixe de validation, frames PROOF comprises, à `MAX_VERIFY_GAS` = 100 000 gas
déclarés ; une vérification PQ coûte 0,65 à 1,1 M. Route retenue : PROOF secp256k1 du sponsor (0x81a1) · VERIFY
`only_verify` du compte (`verifySponsored()`) · VERIFY `pay` du sponsor (EOA sans code, code par défaut) · SENDER
`executeRelayed(…)`, qui vérifie la signature PQ hors préfixe. Détails, limites et gas réels :
`frametx/SUBMISSION.md` §0.

- **Conception** : une fonction séparée de `verify()`, plutôt qu'un repli dans `verify()` quand la claim PQ manque.
  Raisons : `verify()` garde exactement son comportement (pas de claim = `NotSignedByOwner`, jamais de bascule
  silencieuse vers un mode plus faible) ; la route sponsorisée ne lit **aucun** stockage (pas de dépendance mempool) ;
  c'est le constructeur de la tx qui choisit la data de la frame VERIFY, donc chaque fonction doit être sûre seule,
  et deux chemins courts s'auditent mieux qu'un chemin à branches.
- **Règles** (dans PQFrameOps V2, `approveSponsoredExecution(executeRelayed.selector)`) : scope de la frame =
  EXECUTION exactement (pas de paiement par le compte) ; toutes les frames SENDER visent le compte et appellent
  `executeRelayed` ; au moins une. Les frames DEFAULT (caller = ENTRY_POINT) ne sont pas concernées : `execute` y
  est refusé par `onlySelf`. La valeur d'une frame SENDER vers le compte lui-même ne déplace rien.
- **Pourquoi** : une fois EXECUTION approuvée, chaque frame SENDER s'exécute avec caller = le compte : `execute()`
  passerait sans aucune signature (`test_sponsored_why_restrictions_sender_frame_needs_no_signature`).
- **Tests forge** (sous `MockFrameOps`, enrichi : liste de frames, `FRAMEPARAM`, `FRAMEDATALOAD`, contrôle
  `ADDRESS == resolved_target` d'APPROVE) : approbation EXECUTION seule puis `executeRelayed` réel (vecteur ML-DSA-65),
  aucune lecture de stockage du compte (`vm.accesses`), rejeu refusé (nonce de relais), signature PQ altérée →
  rien ne bouge ; rejets : SENDER vers une autre cible (raison 2), autre sélecteur (`initialize`, `disableEcdsa`,
  3 octets, data vide : raison 3), `execute` (raison 3), plusieurs SENDER dont une mauvaise (raisons 3 et 2 à
  l'index fautif ; une DEFAULT `execute` est tolérée), scope 3 / 1 / 0 au lieu de 2 (raison 1), aucune SENDER
  (raison 4) ; `verify()` exige toujours la claim ; le vrai module s'arrête sous revm ; scan du runtime de PQAccount
  (`GAS` seulement devant un `*CALL`, pas d'opcode banni hors `TIMESTAMP` d'`executeRelayed`).
- **Test réel** (ethrex `hegota-devnet-0` local) : `npm run e2e:8141` (ML-DSA-65 et Falcon-1024) passe, mempool
  réel compris ; `verifySponsored` consomme 4 318 gas (compte déployé) / 7 318 (EOA 7702 à ECDSA désactivé) ; les
  rejets ci-dessus sont refusés par la simulation du préfixe du nœud (`scripts/e2e-8141-rejects.ts`).
- **Risques résiduels** : un tiers qui paie peut faire avancer le **nonce protocolaire** du compte avec une frame
  SENDER qui revert (signature fausse ou rejouée) ; aucun risque sur les fonds (`executeRelayed` exige la
  signature PQ sur le digest EIP-712 et le nonce de relais courant, comme la route relayer que tout le monde peut
  déjà appeler).

## Ce que les tests couvrent, et ce qu'ils ne couvrent pas

revm (forge, anvil) ne connaît pas ces instructions. `verify()` et `disableEcdsa()` sont testés avec le vrai code de
PQAccount (y compris le DELEGATECALL et la remontée des erreurs) contre `MockFrameOps` (même ABI et même déroulé que
PQFrameOps, chaque instruction remplacée par un appel à `MockFrameEnv` qui note ce que l'instruction ferait pour
`ADDRESS`) ; seule la vérification du codehash du module est surchargée (`PQAccountMockFrames._frameOpsCodehash`). Le
vrai module est vérifié octet par octet (`FrameOps.t.sol`, `yul/check.sh`) et le test
`test_real_frame_ops_halt_in_revm` montre qu'il s'arrête sous revm. Sous forge, le chemin VERIFY réel
(HASCLAIM/APPROVE/FRAMEPARAM/FRAMEDATALOAD) et SETSELFDELEGATE réel ne sont pas exécutés ; ils l'ont été sur un nœud
ethrex `hegota-devnet-0` local : `verifySponsored` (route sponsorisée, `e2e:8141`) et `disableEcdsa` /
SETSELFDELEGATE (`e2e:7702`, code `0xef0101 || implémentation`, puis tx ECDSA refusée « Transaction sender is a
contract account (EIP-3607) »). Le chemin `verify()` avec une claim PQ réelle (PROOF contrat) n'a pas été exécuté :
le mempool le refuse (`proof frames exceed MAX_VERIFY_GAS`).

Testé de bout en bout sur anvil (osaka, sans les opcodes 8141) : `Deploy.s.sol`, délégation 7702 réelle
(`cast send --auth`) + `initialize` en tx de type 4, `executeRelayed` réel en ML-DSA-65 et en Falcon-1024.

## Gas mesuré

| Mesure | Gas |
|---|---|
| `ZKNOX_dilithium65.verify(pk, bytes32, sig)`, signatures Ledger | 883 293 – 887 583 (exécution) |
| `ZKNOX_falcon1024_7913.verify`, 6 signatures noble | 642 789 – 650 419 (exécution) |
| `PQAccount.isValidSignature`, ML-DSA-65 (Ledger) / Falcon-1024 | ≈ 926 000 – 932 000 / ≈ 632 000 (exécution) |
| `executeRelayed`, 2 appels, ML-DSA-65 : exécution / tx réelle anvil (42 084 o de calldata) | 1 059 228 / **1 573 517** |
| `executeRelayed`, 2 appels, Falcon-1024 : exécution / tx réelle anvil (4 804 o de calldata) | 741 233 / **783 209** |

Réel, ethrex `hegota-devnet-0` local (Amsterdam + Hegota, EIP-8037/7976/8038 actifs), 1 appel : `executeRelayed`
en tx type 2 : **2 694 040** (ML-DSA-65, le plancher de calldata domine) ; Falcon-1024 **1 050 994** (1er envoi :
slot de nonce neuf et destinataire neuf, state gas) puis **771 380**. Tx 0x06 sponsorisée : **2 803 488** (ML-DSA-65)
/ **852 055** (Falcon-1024), payés par le sponsor (détail : `frametx/SUBMISSION.md` §0). `disableEcdsa()` : 28 955 ;
délégation 7702 + `initialize` (type 4) : ≈ 502 500.

Mesure détaillée et réconciliée avec les reçus (tous les e2e, et les déploiements via
`npm run gas:report -- contracts/broadcast/<script>/<chainid>/run-latest.json`) : README racine, « Mesure du gas ».
Déploiements mesurés sur ethrex local (`Deploy.s.sol`, chaque tx = intrinsèque + exécution + state gas, réconciliée) :
le state gas EIP-8037 domine, 1 530 gas par octet de code déposé plus 183 600 par compte créé, par exemple
`ZKNOX_dilithium65_proof` 34 597 176 (state 34 275 060, intrinsèque 312 736, exécution 9 380), `ZKNOX_falcon1024_7913`
2 686 114 (state 2 633 130), `PQAccount` 10 624 746 (state 10 488 150) ; un compte `PQAccount` créé par un e2e
(constructeur avec 4 slots) 11 068 440 (state 10 879 830, exécution 57 412 dont hachage du code 1 266).

Chemin 8141 : voir « Vérifieurs PROOF » (≈ 0,99 M Falcon-1024, ≈ 1,11 M ML-DSA-65). Le docstring de
`ZKNOX_dilithium65` (« about 1.55M ») est antérieur aux noyaux `dot` : on mesure ≈ 0,89 M.

## Vérifieurs PROOF (EIP-8141, contexte pur)

`ZKNOX_falcon1024_proof` et `ZKNOX_dilithium65_proof` (`src/proof/`) : la cible de la frame PROOF que `PQAccount.verify()`
interroge par `HASCLAIM(proofVerifier, pkHash, sigHash)`.

- **Entrée** : toute la calldata, sans sélecteur (tout appel arrive au `fallback`) :
  `key(32) ‖ msg(32) ‖ verifierPk ‖ verifierSig`, formats de SPEC §1, longueur exacte 4 200 o (Falcon-1024 :
  2 048 + 2 088) ou 41 485 o (ML-DSA-65 : 38 112 + 3 309). `msg` est le hash signé (le protocole y met le sig hash
  canonique). ML-DSA-65 : ML-DSA pur, contexte vide, `M' = 0x00 ‖ 0x00 ‖ msg` (comme `verify(pk, bytes32, sig)`).
- **Résultat** : l'appel réussit (STOP, aucun retour) si la signature est valide ; sinon revert, avec
  `BadProofLength()` (longueur), `KeyMismatch()` (`keccak256(verifierPk) != key`), `BadPubKeyBlob()` (ML-DSA, clé
  étendue mal formée) ou `InvalidSignature()`. La claim 8141 tient si et seulement si l'appel réussit.
- **Dérivation** : même chemin que les vérifieurs vendored (`falcon1024_core` ; `verifyInternal` calldata de
  `ZKNOX_dilithium65`, recopié tel quel), seul le Keccak-f[1600] change : il est calculé dans le contrat au lieu
  d'un `STATICCALL` au helper (interdit en contexte pur, comme l'`EXTCODEHASH` de liaison). Les fichiers vendored ne
  sont pas modifiés ; trois copies dérivées (`src/proof/ethfalcon/ZKNOX_falcon_core8.sol`,
  `ZKNOX_falcon1024_core.sol`, `src/proof/ethdilithium/ZKNOX_shake_compact.sol`) ne changent que l'appel au helper
  et les imports (paramètres `address helper` conservés mais ignorés, pour garder le reste du texte identique).
  `shake256Batch` (le sponge en un appel du helper) devient l'éponge compacte du même fichier, tronquée.
- **Keccak-f[1600]** (`src/proof/KeccakF1600.sol`, généré par `test/gen/gen_keccakf.py`, notes de conception dans le
  générateur) : état en mémoire à adresses fixes (deux tampons de 800 o dans une zone réservée par
  `keccakF1600Reserve()` au début du `fallback`, qui revert si la mémoire est déjà allouée au-delà de `0x400`), deux
  tours écrits par itération de boucle (12 itérations), rotation `shr(64 - r, x * (2^64 + 1))`. Une boucle plutôt qu'un
  déroulé complet : le corps (2 tours) fait ≈ 2,4 ko ; dérouler les 24 tours ajouterait ≈ 26 ko pour un gain < 1 % (le
  coût est dans les accès mémoire, pas dans la boucle). Mesuré : **42 670 gas par permutation** contre 24 420 pour un
  `STATICCALL` au helper (accès froid compris ; ≈ 21 800 à chaud). Le helper garde les 25 lanes sur la pile (code
  brut généré) ; en Yul, 16 emplacements de pile accessibles imposent la mémoire. Un appel récursif jamais pris
  empêche solc de recopier les 2,4 ko à chaque site d'appel (7 copies sans lui pour ML-DSA-65).
- **Contexte pur** (`test_pure_context_opcodes`) : le runtime déployé est désassemblé (données de PUSH sautées,
  métadonnées CBOR exclues) et chaque instruction doit appartenir à une liste blanche : arithmétique, `KECCAK256`,
  `CALLVALUE`, `CALLDATA*`, `CODESIZE`/`CODECOPY`, `RETURNDATA*`, mémoire, `JUMP*`, `PC`, `MSIZE`, `GAS`, `MCOPY`,
  `PUSH`/`DUP`/`SWAP`, `RETURN`/`REVERT`/`INVALID`. Donc ni `ADDRESS`…`CALLER`, ni `GASPRICE`…`EXTCODECOPY`,
  `EXTCODEHASH`, `BLOCKHASH`…`SLOTNUM`, `SLOAD`/`SSTORE`/`TLOAD`/`TSTORE`, `LOG*`, `CREATE*`, `CALL`, `CALLCODE`,
  `DELEGATECALL`, ni aucun `STATICCALL` (aucun précompilé n'est nécessaire), ni `0xa7`/`0xaa`/`0xb0`-`0xb4`. Le test
  `test_scanner_catches_helper_verifiers` vérifie que le scanner trouve bien `STATICCALL`/`EXTCODEHASH` dans les
  vérifieurs à helper. Pas de constructeur ni d'immutable : runtime fixe, codehash reproductible
  (`test_runtime_is_fixed`). Contrats ordinaires déployés par `CREATE` (pas de délégation 7702). `CODECOPY`/`CODESIZE`
  et `GAS` sont permis par l'EIP (contexte pur : « its own code » ; mempool : `GAS` permis en frame PROOF) mais ne sont
  pas nécessaires ici (les constantes sont des `PUSH`).
- **Taille de code** (`test_code_size`) : 22 758 o (Falcon-1024) et 22 282 o (ML-DSA-65), sous 24 576 (EIP-170).
  hegota-devnet-0 suit Amsterdam, qui inclut EIP-7954 (65 536 o) : ethrex `hegota-devnet-0` (`docs/hegota-devnet-0.md` :
  « Hegota follows Amsterdam », `amsterdamTime 0` ; `AMSTERDAM_MAX_CODE_SIZE`, commentaire « EIP-7954 (Amsterdam):
  increase max bytecode size to 64 KiB » appliqué dès `Fork::Amsterdam`), geth `hegota-devnet-0`
  (`params.MaxCodeSizeAmsterdam = 65536`), EIP-7773 (Glamsterdam) liste EIP-7954. La page ethpandaops du devnet n'était
  pas accessible d'ici. Les contrats tiennent de toute façon sous 24 576, ce qui les garde déployables sur anvil/osaka
  et sur un réseau sans EIP-7954 ; la limite relevée n'apporterait rien en gas (voir ci-dessus).
- **Tests** (`test/ProofVerifiers.t.sol`, calldata brute `key ‖ msg ‖ proof` envoyée par `call`) : 6 signatures noble
  Falcon-1024 (`falcon7913_vectors.json`), 3 signatures Ledger ECML (ML-DSA-65), le vecteur relais de chaque schéma
  (`relay_vectors.json`), les 2 × 6 signatures de `sdk/vectors/cross_vectors.json`. Les 100 KAT Falcon-1024 ont des
  messages de 33 à 3 300 o, que la frame PROOF ne peut pas porter (`msg` fait 32 o) : elles passent par le chemin
  dérivé (`falcon1024_core` + Keccak-f inline, harnais `FalconProofCoreHarness`) avec message altéré rejeté, et 5
  d'entre elles par l'interface PROOF avec `msg = keccak256(message)`, qui doit les **rejeter**. Rejets : `key` altérée
  (1er et dernier octet, clé d'une autre `verifierPk`), `verifierPk` altérée avec `key` recalculée, autre clé valide,
  `msg` autre / nul / d'un autre vecteur, signature altérée (salt, s2 bas et haut ; c~, z, h), champ ≥ q dans s2 ou la
  clé, signature nulle, longueurs (−1, +1, vide, claim seule, preuve de l'autre schéma), `msg.value` non nul.
- **Gas d'exécution par vérification** (forge, `vm.lastCallGas`, exécution de l'appelé ; une frame PROOF paie en plus
  l'accès froid au vérifieur, 2 600, et est facturée à sa limite complète) :

| | PROOF (Keccak-f inline) | Avec helper | Écart |
|---|---:|---:|---:|
| Falcon-1024, 13 signatures | 982 398 – 990 372 | 627 686 – 633 688 (`ZKNOX_falcon1024.verify`) ; 641 624 – 647 626 via l'enveloppe ERC-7913 | +355 k (+56 %) |
| ML-DSA-65, 10 signatures | 1 105 259 – 1 109 561 | 878 591 – 882 881 (`ZKNOX_dilithium65.verify(pk, bytes32, sig)`) | +227 k (+26 %) |

  L'écart vient des ≈ 17 permutations de Falcon (hash-to-point) et ≈ 10 de ML-DSA (SampleInBall, µ, c~), à ≈ +20 k
  chacune, plus le `keccak256(verifierPk)` (38 ko copiés en mémoire pour ML-DSA). `frametx` en tire ses limites PROOF
  par défaut : `proofGasFromMeasured(max)` = 1 099 409 (Falcon-1024) et 1 230 517 (ML-DSA-65).
- **Non testé ici** : l'exécution dans une vraie frame PROOF d'un client Hegota (revm ne connaît pas les frames ; le
  test vérifie l'interface, les opcodes et le gas) ; le coût de déploiement sous EIP-8037.

## Précisions et écarts par rapport à SPEC.md

- Vérifieurs PROOF : SPEC §2 les marque « en attente » ; ils sont écrits (section précédente), avec l'interface de la spec.
- Selector ERC-7913 `0x024ad318` : **correct** (`verify(bytes,bytes32,bytes)`, = `ISigVerifier.verify.selector`).
- `callsHash` n'était pas défini : `keccak256(abi.encode(calls))` (voir plus haut). À reprendre tel quel dans sdk/frametx.
- Valeurs de `scheme` non définies : 1 = ML-DSA-65, 2 = Falcon-1024 (informatif, le vérifieur fixe le schéma).
- Constructeur : prend en plus l'adresse de PQFrameOps (1er argument).
- Falcon-1024 : la signature noble détachée est `0x3a ‖ salt(40) ‖ s2 compressé` ; `verifierSig = salt ‖ s2 (64 mots)`.
  `test/vectors/falcon7913_vectors.json` et `relay_vectors.json` donnent, pour chaque cas, la clé et la signature noble
  brutes et leurs formes `verifierPk` / `verifierSig` : utilisables pour tester `toVerifierPk` / `toVerifierSig` du SDK.
- ERC-1271 : depuis l'audit, la signature porte sur `messageDigest(hash)` et non plus sur `hash` (voir « Audit externe »).
- `verify()` lit le stockage du compte : conforme aux règles mempool pour un sender ; pour un compte qui sponsorise
  un autre sender (scope 1), la lecture du stockage d'un non-sender sort des règles mempool publiques.

## SHRINCS (scheme 3)

- `src/vendor/ethshrincs/` : `ZKNOX_shrincs.sol` de `ZKNoxHQ/ethshrincs` (commit f545882, inchangé) ; compilé avec le
  pipeline legacy (`compilation_restrictions` dans `foundry.toml`).
- `src/proof/ZKNOX_shrincs_proof.sol` : vérifieur de frame PROOF pur (2,5 Ko). Données : `key(32) = keccak256(pk)`,
  `msg(32)`, `pk(48) ‖ sig`. Gas : 67 343 (feuille de profondeur 1) à 78 503 (profondeur 32), sans état 408 446.
- `PQAccount` : `SCHEME_ETHSHRINCS = 3`, `SCHEME_HSS = 4` acceptés par `initialize` (implémentation V3).
- `script/DeployShrincs.s.sol` : `shrincs_7913`, `shrincsProof`, `pqAccountImplementationV3` si absent (`FORCE=1`).
- `src/vendor/ethshrincs/ZKNOX_ethshrincs.sol` : ETHSHRINCS, même vérifieur avec Keccak-256 (opcode, aucun appel
  externe ; patch amont `patches/ethshrincs-keccak.patch`). `src/proof/ZKNOX_ethshrincs_proof.sol` : vérifieur PROOF
  (26 560 gas à profondeur 1, 32 735 à 32, 169 237 sans état ; SHRINCS : 67 343 / 78 503 / 408 446).
- `script/DeployEthShrincs.s.sol` : `ethshrincs_7913`, `ethshrincsProof`, `pqAccountImplementationV6` (PQAccount qui
  accepte les schemes 1 à 6 ; `SCHEME_SHRINCS` = 3, `SCHEME_ETHSHRINCS` = 6 ; `FORCE=1`). Nécessite `frameOpsV2`.
- `test/EthShrincs.t.sol` : vecteurs `test/vectors/ethshrincs_vectors.json` (`test/gen/ethshrincs_vectors.ts`),
  contexte pur du vérifieur PROOF (aucun opcode d'appel), formule de gas 35 000 + 250p.
- `test/Shrincs.t.sol` : 7 tests (vecteurs `test/vectors/shrincs_vectors.json`, régénérables par `test/gen/shrincs_vectors.ts`).

## HSS (scheme 4)

`src/hss/ZKNOX_hss_7913.sol` : vérifieur ERC-7913 HSS / LMS (RFC 8554, RFC 9858), 1 à 8 niveaux, tous les types SHA-256
et SHA-256/192, précompilé SHA-256 (0x02), ne revert jamais sur une entrée mal formée (fuzz). Clé et signature RFC brutes
(52 o / 5212 o pour le jeu de la Keycard). `test/Hss.t.sol` : RFC 8554 cas 1 et 2, RFC 9858 cas 1, NIST ACVP LMS
(SHA-256/192), KAT de la Keycard, signatures de hash 32 o, entrées tronquées et types inconnus, fuzz, et
`PQAccount.executeRelayed` avec le scheme 4 (327 389 gas d'exécution, 2 appels). Vérification seule : ≈ 217 k gas.
Pas de vérifieur PROOF (appel au précompilé : pas de contexte pur). Déploiement incrémental : `script/DeployHss.s.sol`
(clé `hss_7913`, et `pqAccountImplementationV3` si absente).


## ML-DSA-65p (scheme 5) : clé ML-DSA-65 stockée on-chain
- `src/mldsa65p/KeyDataFactory.sol` : `deposit(bytes)` crée un contrat de données (runtime `0x00 ‖ data`) par CREATE2 avec
  le sel 0, et `addressOf(bytes)` en donne l'adresse. L'adresse ne dépend que des données : un morceau déjà déposé est
  renvoyé tel quel, sans nouveau dépôt.
- `src/mldsa65p/ZKNOX_dilithium65_stored_7913.sol` : vérifieur ERC-7913.
  - Sa `key` est la liste des adresses des morceaux, 20 octets chacune, de 1 à 8 morceaux.
  - Il recopie la clé étendue (38 112 o) par EXTCODECOPY directement dans le calldata de `ZKNOX_dilithium65.verify`
    (bytes, bytes32, bytes), puis appelle ce vérifieur inchangé, qui contrôle aussi la forme de la clé.
  - Il renvoie `0xffffffff` si un morceau manque, si un morceau a la mauvaise taille, si la longueur n'est pas un
    multiple de 20, ou si la signature est mauvaise.
- `PQAccount` : `SCHEME_MLDSA65P = 5`, accepté par `initialize` et par le constructeur (implémentation V4).
- `script/DeployMldsa65p.s.sol` : déploie `mldsa65p_7913` (sur le `mldsa65` existant) et `keyDataFactory`, plus
  `pqAccountImplementationV4` si cette clé est absente. `FORCE=1` redéploie les deux premiers.
- `test/Mldsa65p.t.sol` (vecteurs du Ledger ECML) :
  - le vérifieur accepte 1, 2, 4 et 8 morceaux ;
  - gas : 894 à 903 k, contre 886 k pour le vérifieur calldata ;
  - refus : mauvais ordre des morceaux, morceau manquant ou en trop, longueur incorrecte, autre clé, signature ou
    digest modifiés ;
  - ERC-1271 sur un compte de scheme 5.
- Coût de dépôt (EIP-8037) : 19 057 o de code + 1 compte, soit 29,34 M de state gas par morceau de 19 056 o,
  29,64 M de gasUsed. Total : 59,28 M par clé.

## ML-DSA-65 et 65p sur ETHDILITHIUM main (v28)
- `PQAccount` V7 : `_checkRelay` accepte, pour le scheme 1 seulement, un vérifieur qui renvoie un second mot, le
  keccak256 de la clé étendue qu'il a reconstruite. Ce mot est comparé au `pkHash` du compte. Sans second mot, la
  règle reste `keccak256(pk) == pkHash`. Le vérifieur est choisi par le propriétaire du compte et fait donc foi.
- `src/mldsa65p/ZKNOX_mldsa65p_hinted_7913.sol` (v31) : le même registre devant un runtime « hinted » ; `sig` = signature ‖ hint,
  3 909 o. `test/MldsaHinted.t.sol` : vecteurs, hint altéré, clés partagées avec le registre v28.
- `src/mldsa65p/ZKNOX_mldsa65p_slab_7913.sol` : registre et vérifieur ERC-7913 des clés compilées. `deployCode` crée un
  contrat (CREATE2, sel 0), `register(root)` crée l'instance de la clé (proxy EIP-1167 dont le slot 0 est la racine).
  Le registre ne vérifie pas qu'une racine compile bien une clé publique : celui qui fixe le `pkHash` compile la clé et
  compare les adresses (`frametx/src/slabkey.ts` et le front le font).
- `script/DeployMldsaMain.s.sol` : déploiement incrémental, choix automatique de G3 ou X2.
- `test/MldsaMain.t.sol` : 9 tests (clé wire, clé étendue, mauvaise clé, ERC-1271, clé compilée X2, instance absente).
  G3 utilise EIP-8024, que forge n'exécute pas : il est testé par les e2e sur ethrex.

## Audit externe (2026-12-16)

Les PoC et fuzz de l'audit sont dans `test/audit/`. Constat et correctif :

| Constat | Correctif | Test |
|---|---|---|
| ERC-1271 rejouable d'un compte à l'autre et d'une chaîne à l'autre (signature sur `hash` brut) | `isValidSignature` vérifie `messageDigest(hash)` (EIP-712, domaine du compte) | `AuditPoC.test_fix_erc1271_bound_to_account_and_chain` |
| Une « signature de message » sur un hash opaque = autorisation `executeRelayed` (vol de fonds) | type EIP-712 distinct `PQAccountMessage(bytes32 hash)` | `AuditPoC.test_fix_erc1271_and_relay_are_separated` |
| Pas de rotation de clé (clés à états HSS / SHRINCS épuisables, clé compromise) | `rotateKey`, onlySelf | `AuditPoC.test_fix_key_rotation*` |
| Signature SHRINCS forgée (3 signatures sur une feuille réutilisée) acceptée on-chain | inhérent aux signatures à usage unique : corrigé côté SDK, `shrincsSigner` sans magasin d'état persistant signe en stateless | `AuditForgery` (documente la limite), `sdk/test/shrincs.test.ts` |
| Fuzz HSS / SHRINCS (bit flips, longueurs, octets en trop) | rien à corriger | `AuditFuzzHss`, `AuditFuzzShrincs` (2 000 runs OK) |

Vecteurs ERC-1271 : `test/vectors/erc1271_vectors.json` (`sdk/scripts/gen-erc1271-vectors.ts`).
Déploiement : `script/DeployAccountV5.s.sol` -> `pqAccountImplementationV5`, préférée par les e2e et le front. Les
comptes existants gardent l'ancien code : re-déléguer (7702) ou créer un nouveau compte (8141).

# pq-hegota / contracts

Foundry. Vérifieurs post-quantiques ERC-7913 et `PQAccount` (compte EIP-8141 et délégué EIP-7702 / EIP-7851),
selon `docs/SPEC.md` §1-2. Les écarts et précisions par rapport à la spec sont listés à la fin.

## Contenu

| Chemin | Rôle |
|---|---|
| `src/vendor/ethfalcon/` | `ZKNOX_falcon1024` et ses dépendances, copie à l'identique d'ETHFALCON `exp/pq-verifier-gas` @ `78e591fd` |
| `src/vendor/ethdilithium/` | `ZKNOX_dilithium65` et ses dépendances, copie à l'identique d'ETHDILITHIUM `perf/dot-kernels` @ `3c8a728c` |
| `src/ZKNOX_falcon1024_7913.sol` | Enveloppe ERC-7913 autour d'un `ZKNOX_falcon1024` déployé |
| `src/PQAccount.sol` | Le compte |
| `src/proof/ZKNOX_falcon1024_proof.sol`, `src/proof/ZKNOX_dilithium65_proof.sol` | Vérifieurs de frame PROOF EIP-8141 (contexte pur), sans helper : voir « Vérifieurs PROOF » |
| `src/proof/KeccakF1600.sol` | Keccak-f[1600] en Yul inline (généré par `test/gen/gen_keccakf.py`) |
| `src/proof/ethfalcon/`, `src/proof/ethdilithium/` | Copies **dérivées** (en-tête « DERIVED FILE ») de 3 fichiers vendored : seul l'appel au helper change |
| `src/frame/PQFrameOpsCode.sol` | Runtime (113 octets) du module qui contient les instructions 8141/7851, avec son codehash |
| `yul/PQFrameOps.yul` | Source de ce module (Yul `verbatim`, solc officiel) ; `yul/PQFrameOps.native.yul` : la même chose avec les builtins du fork solc ; `yul/check.sh` |
| `script/Deploy.s.sol` | Déploie les 2 helpers Keccak-f, les 2 vérifieurs ERC-7913, l'enveloppe, PQFrameOps, l'implémentation PQAccount et les 2 vérifieurs PROOF |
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

55 tests : `Falcon1024.t.sol` (100 KAT NIST du vérifieur importé, enveloppe ERC-7913 sur 6 signatures noble de
hash de 32 o, altérations, longueurs, liaison du helper), `Dilithium65.t.sol` (`ecml_signer_compat.t.sol`
d'ETHDILITHIUM : 3 signatures réelles d'un Ledger ECML-Signer sous speculos, altérations), `PQAccount.t.sol`,
`FrameOps.t.sol`, `KeccakF1600.t.sol` (permutation inline contre les 2 helpers, fuzz, Keccak-256(""), gas) et
`ProofVerifiers.t.sol` (vérifieurs PROOF, voir plus bas). `ProofVerifiers.t.sol` lit aussi
`../sdk/vectors/cross_vectors.json` (`fs_permissions` de `foundry.toml`).

## Déploiement (Renaud)

```sh
export RPC_URL=https://rpc.hegota-devnet-0.ethpandaops.io PRIVATE_KEY=0x…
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

## Interface de PQAccount

- Stockage ERC-7201, espace `pqh.storage.PQAccount`, slot `0x8262e130f365101acfd968434b06f1fdc59fd099f549196b1ed085efeeec8000` :
  `uint8 scheme` (1 = ML-DSA-65, 2 = Falcon-1024), `bytes32 pkHash`, `address relayVerifier`, `address proofVerifier`, `uint256 relayNonce`.
- `constructor(address frameOps, uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)` :
  `pkHash = 0` pour l'implémentation partagée (délégué 7702) ; `pkHash ≠ 0` initialise un compte déployé.
- `initialize(uint8,bytes32,address,address)` : une fois, `msg.sender == address(this)` (en 7702 : l'EOA s'appelle
  elle-même, dans la tx de type 4 ou après). Au moins un des deux vérifieurs doit être non nul.
- `verify()` (frame VERIFY) : `HASCLAIM(proofVerifier, pkHash, TXPARAM(0x08))` sinon revert `NotSignedByOwner(sigHash)`,
  puis `APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a), 0x06))` (le scope que les flags du frame autorisent : 3 pour le sender, 1 pour un sponsor).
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
  vérifié par `relayVerifier` directement sur `hash`.
- Vues : `scheme()`, `pkHash()`, `relayVerifier()`, `proofVerifier()`, `relayNonce()`, `implementation()`, `frameOps()`.

## Instructions EIP-8141 / EIP-7851 : solution retenue

solc officiel n'émet ni `APPROVE 0xaa`, ni `TXPARAM 0xb0`, ni `FRAMEPARAM 0xb3`, ni `HASCLAIM 0xb4`, ni
`SETSELFDELEGATE 0xa7`. Elles sont isolées dans **PQFrameOps**, un module de 113 octets écrit en Yul avec `verbatim`
et compilé par solc 0.8.30 officiel, que le compte appelle **uniquement par DELEGATECALL** :

| Fonction du module | Instructions |
|---|---|
| `verifyAndApprove(address verifier, bytes32 key)` `0x39780073` | `h = TXPARAM(0x08)` ; `HASCLAIM(verifier, key, h)` sinon `revert NotSignedByOwner(h)` ; `APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a), 0x06))` |
| `setSelfDelegate(address)` `0xaa120081` | `SETSELFDELEGATE(delegate)` |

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
- Liaison : `PQAccount` reçoit l'adresse du module au constructeur (immutable) et vérifie son codehash
  (`0xe1b651ca3469edab5529f41c3ba15f763b4354df3a98c19d50bea670edc749a8`). Le module n'écrit rien, n'appelle rien.
- Le reste du compte est du Solidity 0.8.30 normal : aucun compilateur spécial n'est nécessaire pour déployer.

## Ce que les tests couvrent, et ce qu'ils ne couvrent pas

revm (forge, anvil) ne connaît pas ces instructions. `verify()` et `disableEcdsa()` sont testés avec le vrai code de
PQAccount (y compris le DELEGATECALL et la remontée des erreurs) contre `MockFrameOps` (même ABI et même déroulé que
PQFrameOps, chaque instruction remplacée par un appel à `MockFrameEnv` qui note ce que l'instruction ferait pour
`ADDRESS`) ; seule la vérification du codehash du module est surchargée (`PQAccountMockFrames._frameOpsCodehash`). Le
vrai module est vérifié octet par octet (`FrameOps.t.sol`, `yul/check.sh`) et le test
`test_real_frame_ops_halt_in_revm` montre qu'il s'arrête sous revm. Le chemin VERIFY réel (HASCLAIM/APPROVE) et
SETSELFDELEGATE réel ne sont exécutés que sur un client Hegotá : **non testés ici**.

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
- ERC-1271 vérifie la signature sur `hash` tel quel : deux comptes de même clé acceptent la même signature
  (pas d'enveloppe ERC-7739). Conforme à la spec, à garder en tête.
- `verify()` lit le stockage du compte : conforme aux règles mempool pour un sender ; pour un compte qui sponsorise
  un autre sender (scope 1), la lecture du stockage d'un non-sender sort des règles mempool publiques.

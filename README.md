# pq-hegota

Compte PQ (ML-DSA-65, Falcon-1024, SHRINCS, ETHSHRINCS, HSS, ML-DSA-65p) signé par noble ou un Ledger ZKNOX, sur
hegota-devnet-1 (v33 ; la v32 est la dernière version pour hegota-devnet-0).
Spec : `SPEC.md`. Détails dans le README de chaque dossier.

## Ordre de lancement (depuis ta machine, qui a accès à la RPC du devnet)

1. `npm install` à la racine.
2. Contrats, chaîne neuve : `npm run deploy:all` (voir « v33 »). Script par script : `cd contracts && forge build` puis
   `forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation`
   (`--skip-simulation` obligatoire : le gas limit vient alors du nœud, qui applique EIP-8037 ; voir `contracts/README.md`)
   (solc 0.8.30 ; les adresses sont écrites dans `contracts/deployments/<chainid>.json`).
   **Chaîne qui a déjà la V1** (route sponsorisée) : déploiement incrémental, seulement PQFrameOps V2 et
   l'implémentation PQAccount V2, le reste est réutilisé et les clés existantes sont gardées :
   `forge script script/DeploySponsored.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation`
   (ajoute `frameOpsV2`, `frameOpsV2Codehash`, `pqAccountImplementationV2` à `deployments/<chainid>.json`).
   **Correctifs d'audit (2026-12-16)** : `forge script script/DeployAccountV5.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation`
   (ajoute `pqAccountImplementationV5` : ERC-1271 lié au compte et à la chaîne, `rotateKey`). Les e2e 7702 et le
   front la préfèrent ; les comptes 8141 créés par les e2e utilisent le code compilé. Les comptes existants gardent
   l'ancien code. Détails : `contracts/README.md`, section « Audit externe ».
   **ML-DSA-65 et ML-DSA-65p** : `script/DeployMldsaMain.s.sol` en plus, voir « v28 ».
3. Route 7702 + relayer (CLI) : `frametx/SUBMISSION.md` §6, commandes `setup-7702`, `send-relayed`,
   `disable-ecdsa --yes-irreversible` (toutes ont `--dry-run`).
4. Front : `npm run dev -w front`, puis saisir les adresses déployées dans l'écran Réseau.

## v33 : hegota-devnet-1 (branche `devnet-1`)

La v32 reste la version de hegota-devnet-0. La v33 ne parle que devnet-1 (EIP-8141 @ `19ca3abf`, EIP-7851 @ `70b153fe`) :
sig hash et tx hash SHAKE256, claims de 66 o (`0x2020 ‖ clé ‖ message`), `TXPARAM(0x08)` retiré. Tous les contrats sont à
redéployer (`npm run deploy:all`), et les comptes de devnet-0 n'existent pas sur devnet-1.

**Ce que le mempool public n'accepte plus** : les frames PROOF doivent viser un vérifieur protocolaire (secp256k1, P-256) et le
compte doit approuver exécution et paiement dans une seule frame VERIFY. Les routes « sponsorisée » et « directe » de devnet-0
restent valides dans un bloc, mais les nœuds publics ne les propagent pas.

**Route « clé de gas »** (`e2e:8141`, front, tous les schémas) :

```
frame 0  PROOF   cible 0x81a1      signature secp256k1 de la clé de gas sur le sig hash
frame 1  VERIFY  flags 3, compte   verifyGasKey() : clé enregistrée, max_fee <= plafond, la suite = executeRelayed sur le compte
frame 2  SENDER  compte            executeRelayed(calls, nonce, deadline, pk, signature PQ) : la signature PQ est vérifiée ici
```

- Le compte paie son gas. La clé de gas ne peut rien exécuter : sans signature PQ valide, `executeRelayed` revert.
- **Risque résiduel** : son détenteur peut faire payer au compte des transactions en échec, jusqu'au plafond (0,05 ETH par défaut)
  à chaque fois et autant de fois qu'il veut. `setGasKey(clé, plafond)`, appel signé PQ, la remplace ; `setGasKey(0, 0)` la retire.
- Le compte délègue à `PQGasGate` (`contracts/yul/PQGasGate.yul`, clé `pqGasGate`), qui répond à `verifyGasKey`, `setGasKey`,
  `gasKey`, `disableEcdsa` et transmet le reste à PQAccount. **Pas d'audit** : ce contrat est nouveau.

```
npm install && (cd contracts && forge build)
npm run deploy:all                    # chaîne neuve ; relançable, saute les étapes déjà faites
SCHEME=falcon1024 npm run e2e:8141    # clé de gas ; ROUTE=sponsored pour l'ancienne forme (nœud privé)
SCHEME=falcon1024 npm run e2e:8141:rejects
SCHEME=falcon1024 npm run e2e:7702
```

Mesuré sur ethrex `hegota-devnet-1` local (`4ee3793b`, 30 déc.), premier envoi d'un compte (97 920 de state gas compris) :

| schéma | 0x06 clé de gas | relayed (type 2) |
|---|---:|---:|
| ML-DSA-65 | 1 716 880 | 1 710 950 |
| ML-DSA-65p | 638 256 | 631 439 |
| Falcon-1024 | 854 168 | 871 119 |
| SHRINCS | 244 244 | 237 341 |
| ETHSHRINCS | 203 521 | 196 582 |
| HSS | 486 352 | 464 861 |

Vérifié aussi avec go-ethereum `hegota-devnet-1` (`137e737`) : la forme est admise par les règles de son mempool, et les
transactions s'exécutent dans un bloc (Falcon-1024 et ML-DSA-65, `frametx/test/gen/geth_devnet1_test.go`). Pas encore essayé sur
le devnet public. Les sections plus bas décrivent les versions précédentes, sur devnet-0.

## v29 : reçus 0x06 incomplets de la RPC publique

La RPC publique peut renvoyer, pour une tx 0x06 bien incluse, un reçu sans `payer` ni `frameReceipts`. Les e2e, `bench:all`
et le front redemandent alors le reçu (60 s, 45 s dans le front). S'il reste incomplet, les e2e contrôlent les soldes exacts, le
code et les nonces au lieu des frames, et le rapport de gas signale un écart faute du détail par frame. Aucun contrat ne change.

## v30 : comptes réutilisés rechargés avant l'envoi

`e2e:8141` réutilisait un compte A déjà activé sans regarder son solde. Après un lancement interrompu avant l'étape 5 (ou avec
`GAS_COMPARE=0`), A n'avait plus 0,5 ETH et la frame 3 échouait. A est maintenant rechargé si besoin, aussi dans
`e2e:8141:direct`. Ne concerne pas `e2e:mldsa` (recharge toujours) ni `e2e:7702` (EOA neuve). Aucun contrat ne change.

## v32 : ML-DSA sur ETHDILITHIUM main (eb194b8)

Le main contient maintenant `mldsa-shake4x`, `mldsa-shake4xhinted` et leurs preuves Lean.

- **`mldsa65`** (scheme 1) : nouveau vérifieur `mldsaWire4x` (`ZKNOX_mldsa_wire4x`) devant le même V22. Il recalcule les
  polynômes de la matrice quatre par quatre, avec le helper Keccak-f à quatre voies `mldsaKeccak4x`. La clé wire passe de
  21 851 à 20 245 o ; les nombres de blocs y sont regroupés devant la matrice. Le pkHash ne change pas.
- **`mldsa65p`** (scheme 5) : contrats identiques, octet pour octet, à ceux de la v31. Rien à redéployer, les comptes v31
  restent utilisables.
- **Comptes `mldsa65` existants** : ils gardent leur vérifieur. Le front reconnaît le vérifieur du compte et envoie la clé au
  bon format. Les e2e créent de nouveaux comptes.
- **Preuves** : d'après le README du main, `verify` est prouvé en Lean pour ces deux vérifieurs, leurs helpers et V22. Les constructeurs
  de `ZKNOX_mldsa_wire4x` et des vérifieurs « hinted », ainsi que l'enregistrement des clés hinted, ne le sont pas. Pas d'audit.
  Le bytecode de `ZKNOX_mldsa_wire4x` compilé ici est celui de la preuve, au hash de métadonnées près (32 o).
  Une réserve : la preuve de `ZKNOX_mldsa_wire4x` suppose le helper `f1600_170.hex` dans V22, alors que nous déployons V22 avec
  `f1600_65.hex` (V20). Cette combinaison n'est prouvée que pour l'ancien `ZKNOX_mldsa_wire`.

Mise à jour d'une chaîne en v31 (≈ 71 M gas), puis les e2e :

```
npm install && (cd contracts && forge build)
(cd contracts && forge script script/DeployMldsaMain.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY \
  --broadcast --slow --skip-simulation --disable-code-size-limit)

npm run e2e:mldsa                      # ML-DSA-65, comptes déployés, relayed
SCHEME=mldsa65  npm run e2e:7702
SCHEME=mldsa65  npm run e2e:8141
SCHEME=mldsa65p npm run e2e:7702       # une clé neuve à chaque lancement : ≈ 137 M gas
SCHEME=mldsa65p npm run e2e:8141       # comptes et clés de la v31 réutilisés
# ou tout d'un coup, avec rapport :
npm run bench:all -- --schemes mldsa65,mldsa65p
```

Mesuré sur ethrex `hegota-devnet-0` local (29 déc.) :

| tx ML-DSA-65 | v28 à v31 | v32 |
|:--|--:|--:|
| relayed (sans slot neuf) | 1 653 656 | 1 603 577 |
| 0x06 sponsorisée (slot de nonce neuf) | 1 763 104 | 1 713 898 |
| 0x06 sponsorisée (ensuite) | 1 665 184 | 1 615 933 |

- `KECCAK4X=osaka` déploie le petit helper (12,2 M gas au lieu de 35,4 M, mais ≈ 36 000 gas de plus par tx). Par défaut, la version
  EIP-8024 est prise si le nœud l'exécute.
- `WIRE4X=<polynômes>x<blocs>[+<blocs>]` change le découpage (défaut `7x3+3`). Relayed mesuré : 7x3+2 1 605 251,
  6x3+3 1 607 280, 12x2 1 608 498, 8x4 1 678 878. `WIRE_BLOCKS` n'est plus lu.
- ML-DSA-65p est rentable face à ML-DSA-65 après ≈ 127 tx.

## v31 : ML-DSA-65p avec hints (ETHDILITHIUM `mldsa-shake4xhinted`)

- **Vérifieur** : `mldsa65pHinted_7913` appelle DFQ65G3H (ou DFQ65X2H), artefacts non modifiés de la branche
  `mldsa-shake4xhinted` @ `da58850`. Le `src/` de cette branche est celui du main `9ddb195` : **ML-DSA-65 ne change pas**.
- **Signature** : `signature FIPS 204 (3 309 o) ‖ hint (600 o)`, soit 3 909 o. Le hint contient 3 états du dernier sponge
  SHAKE256. Il se calcule à partir de données publiques (clé, hash, signature) : les signers `mldsa65p` du SDK, logiciels et
  Ledger, l'ajoutent côté hôte après la signature. L'app Ledger ne change pas. Un hint faux fait rejeter la signature.
- **Clés** : mêmes contrats de clé qu'en v28. Celles déjà installées sont reprises, seul un enregistrement
  dans le nouveau vérifieur est payé (≈ 0,4 M gas).
- **Comptes existants** : ils gardent le vérifieur v28 sans hint, et le front leur envoie la signature de 3 309 o. Les e2e
  créent de nouveaux comptes.
- **Statut** : pas d'audit ; preuves Lean arrivées depuis sur le main (voir « v32 »).

Mise à jour d'une chaîne en v28 à v30 (≈ 142 M gas en G3), puis les e2e :

```
npm install && (cd contracts && forge build)
(cd contracts && forge script script/DeployMldsaMain.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY \
  --broadcast --slow --skip-simulation --disable-code-size-limit)

SCHEME=mldsa65p npm run e2e:7702       # une clé neuve à chaque lancement : ≈ 137 M gas
SCHEME=mldsa65p npm run e2e:8141       # clés A et B retrouvées si déjà installées (e2e-out/), sinon ≈ 274 M gas
# ou avec rapport :
npm run bench:all -- --schemes mldsa65p
```

Le script ajoute `mldsa65pHintHelper`, `mldsa65pHintedImpl`, `mldsa65pHinted_7913` et `mldsa65pKeyFactory`. Il garde le layout
installé (`MLDSA65P_LAYOUT=G3|X2` pour en changer) et toutes les clés existantes.

Mesuré sur ethrex `hegota-devnet-0` local (29 déc.) :

| tx ML-DSA-65p | v28 (G3) | v31 (G3) | v28 (X2) | v31 (X2) |
|:--|--:|--:|--:|--:|
| relayed (sans slot neuf) | 594 288 | 530 171 | 610 195 | 555 463 |
| 0x06 sponsorisée (slot de nonce neuf) | 704 262 | 639 565 | | 664 740 |

Rentable face à ML-DSA-65 après ≈ 122 tx.

## v28 : ML-DSA-65 et ML-DSA-65p sur ETHDILITHIUM main (9ddb195)

- **`mldsa65`** (scheme 1) : vérifieur V22 derrière `ZKNOX_mldsa_wire` (V25). La calldata porte une clé « wire »
  (≈ 21,9 Ko au lieu de 38 112 o), étendue on-chain ; le compte s'engage toujours sur la clé étendue (même pkHash).
- **`mldsa65p`** (scheme 5) : la clé publique est compilée en contrats (layouts DFQ65 du main), installés une fois par clé
  dans `ZKNOX_mldsa65p_slab_7913`. DFQ65G3 (2 contrats de 44 Ko) si le nœud exécute EIP-8024 et accepte 110 M gas par
  bloc, sinon DFQ65X2 (4 contrats de 22 Ko). Le verifierPk est l'adresse du contrat racine (20 o).
- **PQAccount V7** : accepte le hash de clé renvoyé par le vérifieur wire. Le reste est identique à V6.

Mise à jour d'une chaîne déjà déployée (≈ 243 M gas en G3, ≈ 216 M en X2), puis les e2e :

```
npm install && (cd contracts && forge build)
(cd contracts && forge script script/DeployMldsaMain.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY \
  --broadcast --slow --skip-simulation --disable-code-size-limit)

npm run e2e:mldsa                      # ML-DSA-65, comptes déployés, relayed
SCHEME=mldsa65  npm run e2e:7702
SCHEME=mldsa65  npm run e2e:8141
SCHEME=mldsa65p npm run e2e:7702       # une clé neuve à chaque lancement : ≈ 137 M gas
SCHEME=mldsa65p npm run e2e:8141       # deux clés au premier lancement : ≈ 274 M gas, retrouvées ensuite
# ou tout d'un coup, avec rapport :
npm run bench:all -- --schemes mldsa65,mldsa65p --dry-run
npm run bench:all -- --schemes mldsa65,mldsa65p
```

> Depuis la v32, il installe `mldsaKeccak4x` et `mldsaWire4x` au lieu de `mldsaWire`.
> Depuis la v31, le script installe le vérifieur ML-DSA-65p avec hint à la place de `mldsa65pSlabImpl` / `mldsa65pSlab_7913`.

Le script ajoute `f1600HelperMldsaV20`, `mldsa65V22`, `mldsaWire`, `mldsa65pSlabImpl`, `mldsa65pLayout`,
`mldsa65pSlab_7913` et `pqAccountImplementationV7`, et garde toutes les clés existantes. `MLDSA65P_LAYOUT=G3|X2` force le
layout, `FORCE=1` redéploie tout. Les plus grosses créations portent un gas limit explicite (contrat `BigCreate`,
`script/Tagged.sol`), car beaucoup de nœuds plafonnent `eth_estimateGas` à 50 M gas.

Mesuré sur ethrex `hegota-devnet-0` local (28 déc.) :

| tx | ML-DSA-65 v27 | ML-DSA-65 v28 | ML-DSA-65p v27 | ML-DSA-65p v28 (G3) | v28 (X2) |
|:--|--:|--:|--:|--:|--:|
| installation de la clé (une fois) | 0 | 0 | 59 284 146 | 136 894 702 | 137 793 412 |
| relayed (sans slot neuf) | 2 694 040 | 1 653 656 | 1 017 324 | 594 288 | 610 195 |
| 0x06 sponsorisée (slot de nonce neuf) | 2 803 488 | 1 763 104 | 1 125 343 | 704 262 | |

ML-DSA-65p est rentable face à ML-DSA-65 après ≈ 130 tx (36 en v27) : la clé compilée coûte plus cher à installer et
l'écart par tx s'est réduit.

- Clé wire (jusqu'à la v31) : `WIRE_BLOCKS=n` choisit le nombre de blocs SHAKE128 recalculés on-chain (défaut 14). Relayed mesuré à 13,
  14 et 15 blocs : 1 663 896, 1 653 656 et 1 660 132 gas.
- **Comptes existants** : ils gardent leur ancien vérifieur et leur coût. Une délégation 0xef0101 est figée, donc un
  compte 8141 délégué d'avant v28 ne peut pas prendre la V7 : les e2e créent de nouveaux comptes. Le front lit le
  vérifieur du compte et envoie la clé étendue aux anciens comptes ML-DSA-65. Il ne pilote plus les anciens comptes
  ML-DSA-65p (autre pkHash).
- Le vérifieur PROOF ML-DSA-65 est inchangé (V22 appelle d'autres contrats, interdit en contexte pur).
- `DeployMldsa65p.s.sol`, `KeyDataFactory` et `ZKNOX_dilithium65_stored_7913` restent pour les comptes existants.

## v27 : sponsor = EOA de déploiement par défaut

Front : le sponsor de la route 8141 sponsorisée est par défaut le wallet de session, la même EOA qui finance et
déploie le compte (comme les e2e, où `PRIVATE_KEY` sert aux deux). Rien à saisir quand ce wallet est une clé locale
(wallet de test ou clé importée). Une EOA sponsor distincte se règle dans « Advanced: distinct sponsor EOA », replié
sous la route (mémoire seulement, le wallet de session reste financeur et relayer). Un wallet injecté (Rabby,
MetaMask) ne peut toujours pas sponsoriser, car il ne signe pas un hash brut. Fichiers : `front/src/components/Wallet.tsx`
(`SponsorPicker`), `common.tsx` (`useSponsor`), `SendPanel.tsx`, `App.tsx`. Mise à jour : copier `front/src` (aucun
fichier supprimé).

## v26 : Quick start retiré du front

Le bloc « Quick start » (clé + compte 8141 en un clic) est retiré (demande de Renaud) : le parcours est l'étape par
étape (signer, compte, envoi). `front/src/components/QuickStart.tsx` et son test sont supprimés ; le test du payeur de
gas passe dans `front/src/test/payer.test.tsx`.

## v25 : tag « ZKNOXHegotaPocv24 » sur les déploiements, tests complets

- Toutes les créations de contrat des scripts forge (`Deploy*.s.sol`, via `script/Tagged.sol`) finissent leur
  initcode par le texte `ZKNOXHegotaPocv24` (lisible dans l'input de la tx sur dora). Autre tag :
  `DEPLOY_TAG=MonTag forge script …` ; aucun : `DEPLOY_TAG= forge script …`. Sans risque : les constructeurs
  Solidity acceptent des octets en trop après leurs arguments, les chargeurs de code brut (helpers Keccak-f,
  PQFrameOps) copient une longueur fixe. Vérifié sur anvil (osaka) : les 22 contrats ont exactement les mêmes
  codehash et les mêmes adresses avec et sans tag, chaque tx de création finit par le tag, forge test 109/109.
- Les tx déjà passées ne peuvent pas être modifiées : pour avoir des déploiements taggés, il faut redéployer (voir
  ci-dessous). Les comptes existants restent liés aux anciennes implémentations : `bench:all --fresh`.
- Non tagués : les tx qui ne créent pas de contrat par script (onboarding 8141 délégué, dépôts de clé ML-DSA-65p par
  la factory CREATE2, envois).
- Tests complets, depuis la racine (`.env` réglé) :

```
npm install
(cd contracts && forge build && forge test)            # 109 tests Solidity
npm test -w sdk && npm test -w front && npm test -w frametx && npm run test:bench
# déploiement complet taggé : Deploy.s.sol REDÉPLOIE tout et réécrit deployments/<chainid>.json, les autres ajoutent
# leurs clés (≈ 185 Ko de code, soit ≈ 285 M gas de dépôt à 1 530 gas/o, plus l'exécution)
cd contracts && for s in Deploy DeployShrincs DeployEthShrincs DeployMldsa65p DeployAccountV5; do
  forge script script/$s.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation || break; done; cd ..
# puis committer contracts/deployments/<chainid>.json (le front l'embarque au build)
npm run bench:all -- --dry-run                         # plan, coût, solde, déploiements manquants
npm run bench:all -- --yes --with-rejects --fresh      # 15 cas + 4 rejets, comptes neufs ; archive dans e2e-out/
```

## v24 : correctif envoi (reçus du devnet)

- Le devnet renvoie maintenant `gasUsed` d'une frame sous forme de tableau `[execution, state]` : le front plantait
  (« Cannot convert 0xfa0,0x0 to a BigInt ») après inclusion. Lecture tolérante (`big()` dans `front/src/lib/flows.ts`),
  succès jugé sur les statuts des frames.
- Avant tout envoi PQ, le front vérifie que le compte est initialisé pour le signer de l'étape 1 (même scheme et
  pkHash) et refuse sinon, sans rien envoyer.

## v23 : Ledger en Bluetooth, clés logicielles = clés de l'app Ledger

- **Bluetooth** : le front parle au Ledger en USB (WebHID) ou en Bluetooth (Web Bluetooth,
  `@ledgerhq/hw-transport-web-ble`), au choix, pour le signer HybridSigner (étape 1) comme pour le sideload (onglet
  Ledger apps). Chrome / Edge (desktop ou Android), https ou localhost ; Nano X, Nano Gen5 (Apex P), Stax, Flex (pas
  le Nano S Plus). Le mode recovery (custom CA) reste en USB. Sur Linux, Chrome peut demander
  `chrome://flags/#enable-experimental-web-platform-features`. Non testé ici sur un vrai appareil (pas de Bluetooth
  dans le conteneur).
- **Même dérivation que l'app** : les signers logiciels partent d'une seed phrase BIP-39 et dérivent comme
  HybridSigner (`sdk/src/hybrid-soft.ts`, `hybridSoftSeed` / `hybridSoftSigner`) : SLIP-10 ed25519 durci, labels
  `ML-DSA-65 seed`, `Falcon-1024 seed`, `SHRINCS seed` (+ `ZKNOX-SHRINCS` / `ZKNOX-ETHSHRINCS`). Même phrase et même
  chemin => même clé, même pkHash, même compte que le Ledger. Falcon : le keygen et le signer de l'app (c-fn-dsa-alt)
  compilés en WebAssembly (`sdk/tools/falcon-wasm/`, 110 KB), car le keygen de noble étend la graine autrement ;
  vérifié : la phrase « yellow ×12 » donne le pkHash du vecteur Ledger `0xa107b6f6…` (test SDK + Chrome).
  HSS reste aléatoire (clé tirée par l'appareil, non dérivable).
- **Chemins** : par défaut ceux de l'app (ML-DSA `m/44'/60'/0'/0/0`, Falcon `m/44'/9004'/0'/0/0`, SHRINCS/ETHSHRINCS
  `m/44'/9005'/0'/0'/slot'`), modifiables seulement dans « Advanced » (replié).
- **Phrase** : celle des clés PQ (`pqh.secret.pqMnemonic`), sinon celle du wallet de test (une phrase pour l'adresse
  ECDSA et les clés PQ, comme un Ledger). Quick start ML-DSA-65 dérive de cette phrase (plus de seed hex). L'ancienne
  seed hex reste dans « Advanced » pour retrouver les clés v22 et avant.
- **SHRINCS / ETHSHRINCS dérivés** : une seule entrée par clé dans le keystore ; supprimer une clé dérivée garde son
  compteur (masqué) et la re-dériver le reprend ; une clé inconnue démarre en stateless sauf si l'on coche « never
  signed ». Ne jamais signer avec la même clé à la fois sur le Ledger et dans le navigateur.

## v21 : ETHSHRINCS sur Ledger (HybridSigner 0.2.0)

- App : `patches/hybridsigner-ethshrincs.patch` pour ZKNoxHQ/HybridSigner (base ccdac19, `git am`). ETHSHRINCS = PQ id
  `0x31`, même cœur que SHRINCS avec le hash choisi par clé (Keccak-256 portable), mêmes chemins
  `m/44'/9005'/0'/0'/slot'`, mêmes 4 slots et mêmes écrans ; graine dérivée avec le label `ZKNOX-ETHSHRINCS`, donc
  une clé différente de SHRINCS sur le même chemin. Un slot enregistre son hash dans un ancien octet de padding (0 =
  SHA-256) : layout du stockage inchangé, les clés SHRINCS existantes sont gardées. Version 0.2.0.
- Vérifié : clés et signatures (avec et sans état, SHA-256 et Keccak) identiques octet pour octet au SDK ;
  `sdk/test/speculos-hybrid.test.ts` sous Speculos (Nano S+) ; `SIGNER=speculos SCHEME=ethshrincs npm run
  e2e:8141:direct` sur ethrex local (PROOF 29 554 gas, tx 269 387).
- Front : Ledger dégrisé pour ETHSHRINCS ; builds 0.2.0 signés des 5 modèles dans `front/public/apps/hybridsigner`
  (à installer depuis l'onglet Ledger apps : une mise à jour d'app retire les clés à état, voir v16).
- SDK : `ledgerHybridSigner(transport, "ethshrincs", …)`, `shrincsLedgerSeed(bip39, slot, "ethshrincs")`.

## v19 : front, Quick start

Quick start (clé logicielle + compte 8141 en un clic), clé ECDSA payeuse saisie une fois pour la session, route d'envoi
automatique, plus de déploiement PQAccount 12 M gas ni de scheme ids éditables dans le front (`front/README.md`).

## v18 : front simplifié, réutilisation des comptes 8141

- Front : onglets Wallet / Network & contracts / Ledger apps, mode Default (adresses du déploiement embarqué) ou
  Custom ; détails dans `front/README.md`. Pour Netlify : `forge build` + déploiements à jour dans
  `contracts/deployments/705632405.json`, puis `npm run build -w front` et glisser `front/dist`.
- e2e 8141 délégués : un compte déjà délégué (0xef0101, gelé) à V5 ou V6 avec le même pkHash est réutilisé ; sinon une
  nouvelle EOA est générée (et enregistrée avant financement) au lieu d'échouer.

## v17 : ETHSHRINCS (SHRINCS avec Keccak-256, scheme 6)

**Renommage** : `shrincs` désigne maintenant SHRINCS avec SHA-256 (scheme 3, ce qui s'appelait `ethshrincs` jusqu'à
v16) ; `ethshrincs` est la nouvelle variante Keccak-256 (scheme 6). Donc `SCHEME=shrincs` remplace l'ancien
`SCHEME=ethshrincs`. Les fichiers `e2e-out/*ethshrincs*` d'avant v17 contiennent des clés SHA-256 : les renommer en
`*shrincs*` (ou les supprimer) avant de lancer `SCHEME=ethshrincs`. Le keystore du navigateur et la config du front
sont migrés automatiquement.

ETHSHRINCS = SHRINCS (draft BIP v0.2.0) dont chaque SHA-256 est remplacé par Keccak-256 : mêmes tailles (clé 48 o,
signature 548 + 16(p−1) o, sans état 5 777 o), opcode `KECCAK256` au lieu du précompilé, aucun appel externe.

| gas (forge, vérifieur PROOF) | SHRINCS (SHA-256) | ETHSHRINCS (Keccak) |
|---|--:|--:|
| avec état, profondeur 1 | 67 343 | 26 560 |
| avec état, profondeur 32 | 78 503 | 32 735 |
| sans état | 408 446 | 169 237 |

Mesuré sur ethrex local (gasUsed de la tx) : 8141 directe 269 387 (SHRINCS 304 537), 8141 sponsorisée 205 377,
7702 relayed (2e envoi) 95 539 (SHRINCS 136 425), init 7702 502 760.

- Contrats : `contracts/src/vendor/ethshrincs/ZKNOX_ethshrincs.sol`, `src/proof/ZKNOX_ethshrincs_proof.sol`,
  PQAccount accepte 1..6 → nouvelle implémentation **V6** (`script/DeployEthShrincs.s.sol` : clés `ethshrincs_7913`,
  `ethshrincsProof`, `pqAccountImplementationV6`). Les scripts et le front préfèrent V6, puis V5.
- Signer logiciel : fork de noble-post-quantum (`sdk/src/vendor/noble-ethshrincs/`), `ethshrincsSigner(seed, opts)`.
  Ledger : HybridSigner 0.2.0 (v21, voir plus haut).
- Tests : `SCHEME=ethshrincs npm run e2e:8141:direct` / `e2e:8141` / `e2e:7702` ; `bench:all` passe à 15 cas.
- Patchs pour les dépôts amont : `patches/` (`ZKNoxHQ/ethshrincs` 0.3.0 et `noble-post-quantum`, voir `patches/README.md`).

## v16 : comptes 8141 délégués et signer Ledger unique HybridSigner

### Comptes 8141 délégués (`ACCOUNT=delegated`, défaut)

Un compte 8141 n'est plus un PQAccount déployé (≈ 12,2 M gas de code par utilisateur) : c'est une EOA neuve dont le
code devient `0xef0101 ‖ pqAccountImplementationV5` (délégation EIP-7851, ECDSA désactivé), activée par **une seule**
tx 0x06, payée par le compte lui-même (≈ 512 k gas sur ethrex) :

```
frame 0  PROOF   0x81a1 (secp256k1)   claim de l'EOA sur le sig hash (une seule signature ECDSA, la dernière)
frame 1  VERIFY  flags 3, data vide   code par défaut : APPROVE(EXECUTION | PAYMENT)
frame 2  SENDER  0xca5eb5e1 ‖ impl    « set delegate » du code par défaut -> 0xef0101 ‖ impl à la fin de la frame
frame 3  SENDER  initialize(...)      tourne déjà sur le code de l'implémentation : scheme, pkHash, vérifieurs
```

Les frames VERIFY et SENDER suivent les délégations 0xef0100 / 0xef0101 (vérifié dans ethrex et en réel). Limites :
une frame PROOF (contexte pur) ne peut pas appeler un autre contrat, et un vérifieur PROOF ne peut pas être lui-même
une délégation ; dans le préfixe de validation, le mempool refuse les appels vers d'autres comptes délégués.
`ACCOUNT=deployed` garde l'ancienne méthode. Les e2e 8141, 8141 directe et le bench utilisent le mode délégué ; le
front propose « Create & onboard » (l'ancienne méthode reste dans « Former method »).
Prérequis : `DeployAccountV5.s.sol` (clé `pqAccountImplementationV5`).

### Ledger : HybridSigner (github.com/ZKNoxHQ/HybridSigner)

Une seule app Ledger pour ML-DSA-65, Falcon-1024, HSS et SHRINCS (remplace ecml-signer, ZKNOX-HW-FALCON, l'app SHRINCS
et l'app HSS ; ancien code `sdk/src/ledger/*` gardé mais obsolète). SDK : `ledgerHybridSigner(transport, scheme, opts)`.
Chemins par défaut, qui redonnent **les mêmes clés que les anciennes apps** (vérifié sous Speculos) :

| schéma | chemin | remarque |
|---|---|---|
| ML-DSA-65 / 65p | `m/44'/60'/0'/0/0` | |
| Falcon-1024 | `m/44'/9004'/0'/0/0` | pas sur Nano X (taille) |
| SHRINCS | `m/44'/9005'/0'/0'/<slot>'` | depth 32 ; choix « Stateless only » / « Allow, key is new » à la création |
| HSS | - | clé aléatoire de l'appareil, non portable |

Après une mise à jour de l'app, les clés à état sont retirées (HSS épuisée, SHRINCS stateless seulement). Builds
signés pour nanos2, nanox, stax, flex, apex_p dans `front/public/apps/hybridsigner/` (sideloader du front).

Speculos (build de test, `TEST_INS=1` active le blind signing par APDU) :

```
cd HybridSigner && make BOLOS_SDK=$NANOSP_SDK TARGET=nanos2 TEST_INS=1
speculos --model nanosp --display headless --apdu-port 9999 --api-port 5055 \
  --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" build/nanos2/bin/app.elf
cd sdk && SPECULOS_HYBRID_APDU_PORT=9999 npx vitest run test/speculos-hybrid.test.ts
```

Les e2e prennent `SIGNER=software|speculos|ledger` (défaut software). Avec `speculos`, le script valide lui-même
les écrans (API 5055, `SPECULOS_API` pour changer) ; avec `ledger`, il faut confirmer sur l'appareil.

### Séquence de redéploiement complète

```
cd contracts && forge build
for s in Deploy DeployShrincs DeployAccountV5 DeployEthShrincs DeployMldsaMain; do
  forge script script/$s.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation \
    --disable-code-size-limit || break
done
cd .. && npm run bench:all -- --dry-run && npm run bench:all
# signers matériels émulés
SIGNER=speculos SCHEME=falcon1024 npm run e2e:8141
SIGNER=speculos SCHEME=mldsa65 npm run e2e:7702
SIGNER=speculos SCHEME=shrincs npm run e2e:8141:direct
SIGNER=speculos SCHEME=ethshrincs npm run e2e:8141:direct   # HybridSigner 0.2.0 (patch)
SIGNER=speculos SCHEME=hss npm run e2e:8141
```

## Test post-déploiement : 8141 sponsorisée (`e2e:8141`)

La route qui passe le mempool public : la tx 0x06 a un préfixe de validation de 50 000 gas déclarés (sous
`MAX_VERIFY_GAS` = 100 000) et la signature PQ est vérifiée dans la frame SENDER par `executeRelayed`.

```
frame 0  PROOF   0x81a1 (secp256k1)       clé = sponsor paddé, msg = 0 (sig hash), preuve = v ‖ r ‖ s du sponsor
frame 1  VERIFY  only_verify (flags 2)    le compte PQ : verifySponsored() -> APPROVE(EXECUTION) seulement si toutes
                                          les frames SENDER sont executeRelayed sur le compte
frame 2  VERIFY  pay (flags 1)            le sponsor (EOA sans code) : code par défaut -> APPROVE(PAYMENT)
frame 3  SENDER                           le compte PQ : executeRelayed(calls, nonce, deadline, pk, sig PQ)
```

Prérequis : `.env` (`RPC_URL`, `PRIVATE_KEY` = le sponsor, EOA sans code, `ADDRESS`), `forge build`, puis
`Deploy.s.sol` ou `DeploySponsored.s.sol` (clés `frameOpsV2` et `pqAccountImplementationV2`), ≈ 2,1 ETH sur le sponsor.

```
npm run e2e:8141                      # ML-DSA-65
SCHEME=falcon1024 npm run e2e:8141    # Falcon-1024
npm run e2e:8141:rejects              # facultatif : les formes interdites doivent être refusées par le mempool
```

Le script vérifie que le code existe aux adresses de déploiement, crée deux comptes PQAccount V2 A et B (clés noble,
seeds dans `e2e-out/8141-<scheme>-keys.json`), envoie 1 ETH du sponsor à chacun, puis 0,5 ETH de A vers B en tx 0x06
sponsorisée ; il affiche le reçu par frame, le payer et les soldes, et vérifie que B a reçu exactement 0,5 ETH, que le
payer est le sponsor et que A n'a pas payé de gas.

**Testé en réel** sur un nœud ethrex `hegota-devnet-0` local (`--dev`, Amsterdam + Hegota dès la genèse, mempool réel) :
OK pour les deux schémas. Gas de la tx 0x06 : 2 803 488 (ML-DSA-65, plancher de calldata EIP-7976) et 852 055
(Falcon-1024), payés par le sponsor ; frames 0/1/2 : 4 000 / 4 318 / 3 000. Aussi OK pour une EOA 7702 dont l'ECDSA
est désactivé (7851). Détails, risques résiduels (un tiers qui paie peut faire avancer le nonce protocolaire du compte ;
aucun risque sur les fonds) : `frametx/SUBMISSION.md` §0. Dans le front : route « 8141 sponsored » de l'étape Send.
**Pas encore testé sur le devnet public** (RPC nimbus-eth1).

## Test post-déploiement : deux comptes ML-DSA-65

Prérequis : `.env` à la racine (copier `.env.example` : `RPC_URL`, `PRIVATE_KEY`, `ADDRESS` ; fichier ignoré par git),
`forge build`, `Deploy.s.sol` et `DeployMldsaMain.s.sol` déjà lancés (adresses dans `contracts/deployments/<chainid>.json`), environ 2,1 ETH sur l'EOA.

```
npm install
npm run e2e:mldsa
```

Le script `scripts/e2e-mldsa.ts` :
1. crée deux comptes `PQAccount` ML-DSA-65, A et B (clés noble, seeds gardées dans `e2e-out/mldsa-keys.json` ;
   relancer réutilise les mêmes comptes, supprimer le fichier en crée deux nouveaux) ;
2. envoie 1 ETH de l'EOA de déploiement vers A et vers B ;
3. envoie 0,5 ETH de A vers B, signé par la clé ML-DSA-65 de A :
   `ROUTE=frame` en transaction de frames 8141 envoyée par A (A paie le gas),
   `ROUTE=relayed` via `A.executeRelayed` soumis par l'EOA (l'EOA paie le gas),
   `ROUTE=auto` (défaut) tente 8141 puis se replie sur relayed si la RPC refuse la tx
   (plafond `MAX_VERIFY_GAS` de 100k du mempool public, voir `frametx/SUBMISSION.md`) ;
4. affiche les soldes de A et B après financement et à la fin, et vérifie que B a reçu exactement 0,5 ETH.

Validé en local sur anvil (osaka) : la tx 8141 y est refusée (anvil ne connaît pas le type 0x06), le repli relayed
passe (≈ 1,54M gas), soldes finaux A 0,5 ETH et B 1,5 ETH.

Les vérifieurs PROOF frame autonomes sont dans `contracts/src/proof/` et déployés par `Deploy.s.sol`.
Une tx 8141 PQ dépasse le plafond de 100k gas du mempool public : voir `frametx/SUBMISSION.md`.

## SHRINCS (scheme 3, `shrincs`) : 8141 directe PQ, sans sponsor

SHRINCS (draft BIP-363, vérifieur `ZKNoxHQ/ethshrincs` f545882, vendu dans `contracts/src/vendor/ethshrincs/`) :
clé publique 48 o, signature avec état 548 o (+16 o par niveau), vérifiée en ~67 000 gas (précompilé SHA-256, permis en
contexte pur). Elle tient donc dans le préfixe de validation d'une tx 8141 sous `MAX_VERIFY_GAS` = 100 000 :
**première tx 8141 entièrement PQ, auto-vérifiée et payée par le compte, acceptée par le mempool**. Repli sans état
(5 777 o, ~408 000 gas) quand l'arbre est épuisé : route sponsorisée ou 7702.

Déploiement (après `Deploy.s.sol`, chaîne qui a `frameOpsV2`) :
```
cd contracts && forge script script/DeployShrincs.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation
```
Ajoute `shrincs_7913` (vérifieur ERC-7913), `shrincsProof` (vérifieur de frame PROOF pur, 2,5 Ko) et
`pqAccountImplementationV3` (PQAccount qui accepte les schemes 3 et 4) s'il manque. `FORCE=1` redéploie.

Tests :
```
npm run e2e:8141:direct                        # (SCHEME=shrincs par défaut) tx 0x06 : PROOF SHRINCS + VERIFY + SENDER, payée par le compte PQ
SCHEME=shrincs npm run e2e:8141                # route sponsorisée
SCHEME=shrincs npm run e2e:7702                # 7702 + executeRelayed + disableEcdsa (7851)
```
Signer : `SIGNER=software` (défaut ; graine et compteur dans `e2e-out/`, écrits avant chaque signature),
`SIGNER=speculos` (app `ledger-shrincs/` sous Speculos, `SPECULOS_APDU_PORT` 9999), `SIGNER=ledger`
(`npm i -w sdk @ledgerhq/hw-transport-node-hid`, app SHRINCS installée, blind signing activé). `SHRINCS_SLOT` (0 à 3),
`SHRINCS_DEPTH` (32 par défaut : 33 signatures avec état). Relancer réutilise le compte et son compteur.

Validé sur ethrex `hegota-devnet-0` local (signer logiciel et app Ledger sous Speculos) :
- 8141 directe : préfixe déclaré 84 400 à 96 800 gas selon la feuille, frames PROOF 70 400 / VERIFY 8 299 / SENDER
  14 021, gasUsed ≈ 301 300, payer = le compte PQ ; une fois l'arbre épuisé, le script s'arrête avant de signer ;
- 8141 sponsorisée : gasUsed 242 770 (`executeRelayed` 106 092) ;
- 7702 : init 502 554, envoi relayed 417 305 puis 136 361, `disableEcdsa` 28 999, tx ECDSA refusée.

Le précompilé leanSPHINCS du devnet n'est pas utilisé : c'est un autre schéma, a priori incompatible avec les signatures
SHRINCS (paramètres et hachage différents ; pas vérifié en détail). La partie avec état n'en a pas besoin.

## HSS (scheme 4, `hss`) : compatible avec la Keycard ZKNOX

HSS (RFC 8554, RFC 9858, NIST SP 800-208) avec le jeu de paramètres de l'applet Keycard `keycard-hss` 0.1.0
(copie inchangée dans `keycard-hss/`) : deux niveaux LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2, SHA-256/192,
1024 signatures par clé, clé publique 52 o, signature 5212 o. Trois signers, mêmes formats, même vérifieur :

| signer | où | clé et compteur |
|---|---|---|
| logiciel `softHssSigner` / `openHssKeystore` | `sdk/src/hss*.ts`, `sdk/src/node/hss-keystore.ts` | graine 32 o + compteur dans UN fichier (verrou, écriture atomique) |
| Keycard `keycardHssSigner` | applet `keycard-hss/` (CLA 0x80) | sur la carte |
| Ledger `ledgerHssSigner` | app `ledger-hss/` (mêmes INS que la carte, CLA 0xE0, revue à l'écran) | NVM de l'app |

Les trois donnent **les mêmes octets** pour une même graine de test : la dérivation de test de la Keycard
(`SHA-256(graine ‖ label ‖ index)`) est celle du signer logiciel ; vérifié sur les 1024 signatures du KAT de la carte
(`sdk/vectors/hss/card_kat.txt`), contre la vraie applet sous jCardSim et contre l'app Ledger sous Speculos.
HSS est **à état** : chaque signer avance son compteur de façon durable AVANT que la signature existe (règle ADR-006 de
la Keycard) ; une panne peut brûler une feuille, jamais la réutiliser.

Contrat : `contracts/src/hss/ZKNOX_hss_7913.sol`, vérifieur ERC-7913 générique (1 à 8 niveaux, tous les types SHA-256
et SHA-256/192), précompilé SHA-256 ; ≈ 217 k gas par vérification, `executeRelayed` HSS ≈ 327 k gas (forge, 2 appels).
Pas de vérifieur de frame PROOF (il appelle le précompilé) : HSS passe par 7702 + relayer et par la 8141 sponsorisée.

Déploiement sur une chaîne qui a déjà la V2 (clé partagée `pqAccountImplementationV3` réutilisée si
`DeployShrincs.s.sol` l'a déjà écrite, sinon déployée) :
```
forge script script/DeployHss.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation
```
(ajoute `hss_7913`, et `pqAccountImplementationV3` si absente ; `Deploy.s.sol` déploie aussi `hss_7913` sur une chaîne neuve).

```
SCHEME=hss npm run e2e:7702                            # signer logiciel (keystore e2e-out/hss/…)
SCHEME=hss npm run e2e:8141                            # route sponsorisée (A signe, B garde un keystore logiciel)
SCHEME=hss HSS_SIGNER=ledger npm run e2e:7702          # app ZKNOX-HSS : Speculos si SPECULOS_APDU_PORT, sinon USB
SCHEME=hss HSS_SIGNER=keycard npm run e2e:7702         # Keycard via sdk/tools/keycard-jcardsim (port 9998)
```
Keycard : `sdk/tools/keycard-jcardsim/build.sh` puis `java -cp jcardsim-3.0.5.11.jar:build ApduServer 9998` (carte simulée)
ou `… ApduServer 9998 pcsc` (vraie carte dans un lecteur PC/SC, applet installée : voir `keycard-hss/README.md`).
Ledger : `ledger-hss/README.md` (build, Speculos, « Blind signing » à activer dans les réglages de l'app).

Validé ici sur anvil (osaka) jusqu'aux étapes qu'anvil ne connaît pas (7851 et le type 0x06) : `e2e:7702` étapes 1 à 3
avec les trois signers (envoi relayed ≈ 380 k à 392 k gas), `e2e:8141` jusqu'à l'envoi de la tx 0x06 (comptes, financement,
signature HSS, construction et signature sponsor). **Lancé en entier sur ethrex `hegota-devnet-0` local** (16 déc.,
signer logiciel) : `e2e:7702` (type 4 394 382, relayed 637 247 puis 379 800 = plancher, `disableEcdsa` 28 999) et
`e2e:8141` (0x06 sponsorisée 489 248, plancher contraignant) passent. Pas encore lancé sur le devnet.

## ML-DSA-65p (scheme 5, `mldsa65p`) : clé ML-DSA-65 stockée on-chain (layout d'avant v28)

> Depuis la v28, les e2e et le front installent une clé compilée (voir « v28 » et « v31 ») : cette section décrit les comptes créés avant.

Même clé, mêmes signers (noble, Ledger ECML) et mêmes signatures que ML-DSA-65. Seul change l'endroit où se trouve
la clé étendue de 38 112 octets :
- **ML-DSA-65** : la clé est dans le calldata de chaque tx. Le plancher EIP-7976 (≈ 64 gas par octet) fixe alors la tx
  à 2,69 M gas.
- **ML-DSA-65p** : la clé est déposée une fois, en 2 contrats de données (layout SSTORE2, CREATE2 par `KeyDataFactory`,
  ≈ 59,3 M gas de state gas EIP-8037). Le compte n'engage que leurs adresses : son verifierPk fait 40 octets.

Le vérifieur `ZKNOX_dilithium65_stored_7913` relit la clé par EXTCODECOPY, directement dans le calldata qu'il passe au
`ZKNOX_dilithium65` inchangé (perf/dot-kernels).

ETHDILITHIUM n'a pas de variante « p65 » : le chemin SSTORE2 de ML-DSA-65 y a été retiré (commit 6a1b37a,
ADR-007), d'où ce vérifieur, écrit ici.

Mesuré sur ethrex `hegota-devnet-0` local (16 déc.) :

| tx | ML-DSA-65 | ML-DSA-65p |
|:--|--:|--:|
| dépôt de la clé (une fois par clé) | 0 | 59 284 146 (2 × 29,64 M) |
| relayed (sans slot neuf) | 2 694 040 | 1 017 324 |
| 0x06 sponsorisée (slot de nonce neuf) | 2 803 488 | 1 125 343 |
| type 4 (délégation + initialize) | 502 554 | 394 394 |

Le dépôt est **rentable après ≈ 36 tx**. Le vérifieur seul coûte ≈ 894 à 903 k, contre 886 k pour le vérifieur
calldata (forge, `test/Mldsa65p.t.sol`).

ML-DSA-65p n'a **pas de vérifieur PROOF**, car EXTCODECOPY est interdit en contexte pur. Seules les routes relayed et
0x06 sponsorisée sont possibles.

Déploiement, sur une chaîne qui a déjà `mldsa65` et `frameOpsV2` :
```
cd contracts && forge script script/DeployMldsa65p.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation
```
Le script ajoute `mldsa65p_7913`, `keyDataFactory` et `pqAccountImplementationV4` (implémentation qui accepte les schemes
1 à 5). Ensuite :
- e2e : `SCHEME=mldsa65p npm run e2e:7702`, `SCHEME=mldsa65p npm run e2e:8141`. `KEY_CHUNKS=n` force le découpage
  (1 à 8) ; par défaut c'est 2, davantage si le gas limit du bloc l'impose.
- front : schéma « ML-DSA-65p ». La clé est déposée à la création du compte, payée par l'EOA (7702) ou par le funder
  (8141). Une clé déjà déposée est retrouvée et ne coûte rien.

## Conventions communes
- `scheme` : 1 = ML-DSA-65, 2 = Falcon-1024, 3 = SHRINCS SHA-256 (`shrincs`), 4 = HSS (Keycard), 5 = ML-DSA-65p (clé on-chain),
  6 = ETHSHRINCS Keccak-256 (`ethshrincs`).
- `callsHash = keccak256(abi.encode(calls))`, `calls : (address,uint256,bytes)[]`.
- Opcodes 8141/7851 isolés dans le module `PQFrameOps` (113 octets, Yul `verbatim`), appelé en DELEGATECALL :
  pas de compilateur spécial nécessaire.

## Test post-déploiement : compte 7702 + désactivation ECDSA (7851)

```
npm run e2e:7702                    # ML-DSA-65
SCHEME=falcon1024 npm run e2e:7702  # Falcon-1024
```

Chaque lancement : nouvelle EOA financée de 0,2 ETH par l'EOA de déploiement, tx type 4 (délégation vers PQAccount
+ `initialize`), envoi relayed n°1 signé PQ, `disableEcdsa()` (code attendu `0xef0101 || implémentation`),
vérification qu'une tx ECDSA de l'EOA est refusée, envoi relayed n°2, soldes. Clés dans `e2e-out/7702-*.json`.
Validé sur anvil jusqu'à l'envoi n°1 pour les deux schémas (≈ 1,57M gas en ML-DSA-65, 803k en Falcon-1024) ;
anvil ne connaît pas `SETSELFDELEGATE` (7851). **Testé en entier en réel** sur ethrex `hegota-devnet-0` local, les deux
schémas : `disableEcdsa()` 28 955 gas, code `0xef0101 || implémentation`, tx ECDSA refusée (« Transaction sender is a
contract account (EIP-3607) »), envoi relayed n°2 OK (ML-DSA-65 2 694 040 gas par envoi ; Falcon-1024 1 050 994 puis
771 380). `e2e:mldsa` aussi : la tx 8141 PQ est refusée (`Frame transaction proof frames exceed MAX_VERIFY_GAS`), le
repli relayed passe (2 694 040 gas).

## Mesure du gas (tous les e2e)

Chaque e2e (`e2e:mldsa`, `e2e:7702`, `e2e:8141`, `e2e:8141:direct`, `e2e:8141:rejects`, pour chaque `SCHEME` qu'il
accepte) se termine par un tableau récapitulatif (une ligne par tx) et écrit
`e2e-out/gas-<e2e>-<schéma>-<horodatage>.json` (ou dans `GAS_REPORT_DIR` si défini ; bigint en chaîne décimale, constantes, méthode de chaque mesure,
chain id, `web3_clientVersion`, disponibilité du namespace debug). Calculs purs : `frametx/src/gas-report.ts`
(testés, `frametx/test/gas-report.test.ts`) ; collecte RPC : `scripts/lib/gas-report.ts`. Pour des tx déjà incluses
(déploiements forge, n'importe quel hash) : `npm run gas:report -- contracts/broadcast/Deploy.s.sol/<chainid>/run-latest.json`
ou `npm run gas:report -- 0x<hash> …`. Variable `GAS_COMPARE=0` : pas de tx de comparaison (voir plus bas).

**Composantes et méthode** (le JSON indique la méthode de chaque chiffre) :

| composante | tx classique (type 2 / 4) | frame tx 0x06 |
|---|---|---|
| intrinsèque | formule : 12 000 + destinataire froid 3 000 (ou `CREATE_ACCESS` 12 000) + valeur 6 000 + calldata 4/16 par octet + mots d'initcode + access list (+ 64/o EIP-7981) + 7 816 par autorisation 7702 (EIP-2780) | formule EIP-8141 : 12 000 + 475 par frame + 6 000 par frame à valeur vers un tiers + data pondérée (4 × tokens) + preuves PROOF au tarif uniforme (16/o) |
| plancher EIP-7976 | base EIP-2780 + 64 × octets (calldata + access list), comparé au **total** (state compris) | 12 000 + 64 × Σ len(rlp(frame)), comparé à la **seule exécution** ; le state gas s'ajoute par-dessus |
| exécution | `eth_call` d'un compteur GAS (initcode qui mesure le même CALL vers le compte et vers une adresse vide, au bloc N−1) moins le state gas ; sinon déduite du reçu (le statut le dit) | `frameReceipts[i].executionGasUsed` : **facturé** ; **consommé** : identique hors PROOF ; PROOF secp256k1 = 100 + 3 000 (table), PROOF contrat = 3 000 (accès froid, supposé) + vérifieur mesuré |
| state gas EIP-8037 | `debug_traceTransaction` `prestateTracer` diffMode : (64 × slots neufs + 120 × comptes neufs + octets de code déposé + 23 × délégations neuves) × CPSB 1 530 ; recoupé avec `stateGasUsed` du `callTracer` d'ethrex. Sans debug : non mesuré (création : partiel via `eth_getCode`) | `frameReceipts[i].stateGasUsed` |
| refund EIP-3529 | `gasRefund` du `callTracer` d'ethrex, sinon supposé nul (dit) | supposé nul (un écart négatif est signalé comme refund possible) |
| vérification de signature | `callTracer` : `gasUsed` du sous-appel au vérifieur dans la tx réelle, et `eth_call` du compteur avec les mêmes octets au bloc N−1 (l'overhead du CALL s'annule par calibration) | idem (ERC-7913 dans la frame SENDER) ; frame PROOF : compteur sur `key ‖ sigHash ‖ proof` |
| réservé | `gas` de la tx | `max_gas` contre consommé |

Réconciliation : `exacte` = composantes mesurées indépendamment, Σ = `gasUsed` du reçu ; `écart` = affiché avec sa
valeur, jamais absorbé ; `déduite` = l'exécution est le reste du reçu (pas de mesure indépendante : dépôts, transferts,
type 4, `disableEcdsa`) ; `plancher` = le reçu égale le plancher calculé.

**Surcoût 8141 contre une tx classique équivalente** : `e2e:8141` envoie après la tx 0x06 la même opération en
route relayed (type 2 `executeRelayed`), de B vers A : même vérifieur, même forme d'appel, nonce de relais de B dans le
même état que celui de A (même state gas). `e2e:8141:direct` fait de même vers une adresse neuve. Le rapport donne
l'écart par composante, l'écart « à vérification PQ égale », et l'écart en wei au prix effectif de la 8141.

**Validé en réel** sur ethrex `hegota-devnet-0` local (`--dev`, debug activé puis désactivé), 16 déc. 2026 :
**toutes les tx des e2e réconciliées sans écart**, pour les 4 schémas (comptes, financements, type 4, `disableEcdsa`,
relayed, 0x06 sponsorisées, directe et rejouée), plus les 10 déploiements de `Deploy.s.sol` (avec traces) et les 2 de
`DeployShrincs.s.sol` (bloc trop ancien pour les traces : state gas partiel via `eth_getCode`).
Pour chaque tx relayed et 0x06 la réconciliation est `exacte` (mesures indépendantes) ; trace et `eth_call` donnent
le même coût de vérification au gas près. Sans namespace debug (cas de la RPC publique), les relayed restent `exacte`
(le compteur inclut le state gas), seule la séparation exécution / state des tx classiques manque.

8141 sponsorisée contre relayed (1 appel, 0,5 ETH vers un PQAccount existant, 1er envoi : slot de nonce neuf des deux
côtés) :

| schéma | 0x06 : intrinsèque / plancher / exécution (préfixe + SENDER) / state | gasUsed 0x06 | relayed : intrinsèque / exécution / state | gasUsed relayed | vérif. PQ (A / B) | écart |
|---|---|---:|---|---:|---|---:|
| ML-DSA-65 | 554 268 / **2 705 568** / 989 333 / 97 920 | 2 803 488 | 553 516 / 977 591 / 97 920 (plancher 2 694 040) | 2 694 040 | 881 383 / 881 103 | +109 448 |
| Falcon-1024 | 78 244 / 319 648 / 699 797 / 97 920 | 875 961 | 77 264 / 664 339 / 97 920 | 839 523 | 647 554 / 623 558 | +36 438 (+12 442 à vérif. égale) |
| SHRINCS | 27 384 / 94 368 / 117 454 / 97 920 | 242 758 | 26 908 / 105 992 / 97 920 | 230 820 | 67 517 / 67 517 | +11 938 |
| HSS | 101 372 / **391 328** / 263 444 / 97 920 | 489 248 | 100 728 / 249 147 / 97 920 | 447 795 | 211 514 / 208 679 | +41 453 (+38 618) |

(en gras : plancher contraignant.) Lecture :
- hors plancher, la route sponsorisée coûte **≈ 12 000 à 12 500 gas de plus** à vérification égale : préfixe de
  validation 11 362 (PROOF secp256k1 facturée 4 000 pour 3 100 consommés, VERIFY du compte 4 362, `pay` 3 000) plus
  500 à 1 000 d'intrinsèque (4 × 475 par frame, claim et preuve de la frame PROOF, moins les 3 000 du destinataire
  d'une tx classique ; le reste dépend des octets nuls de la signature) ;
- quand le plancher contraint, le plancher 0x06 est plus haut (≈ 227 o d'encodage des frames : +11 528) et surtout
  **le state gas s'ajoute au plancher** (EIP-8141), alors qu'une tx classique l'absorbe (EIP-8037 compare le plancher au
  total) : ML-DSA-65 paie 97 920 de plus au premier envoi ; au 2e envoi (nonce déjà écrit, state 0) l'écart retombe à
  11 528 (ML-DSA-65 et HSS) ;
- 8141 directe SHRINCS (PROOF 70 400 facturés, 70 343 consommés, marge 57 gas ; VERIFY 8 299 ; SENDER 14 021 ;
  state 183 600 = destinataire neuf) : **301 305** contre **414 881** en relayed vers une adresse neuve, soit
  −113 576 (pas de slot de nonce de relais : −97 920 ; exécution −13 565 ; intrinsèque −2 091) ;
- déploiement d'un PQAccount : 11 068 440 = intrinsèque 131 198 + exécution 57 412 (dont hachage du code 1 266) +
  state 10 879 830 (code 6 735 o + compte + 4 slots = 7 111 o × 1 530) ; `Deploy.s.sol` : ≈ 98 % de state gas
  (dépôt de code à 1 530 gas/o).

Reçu reth du devnet fourni (8141 sponsorisée Falcon-1024 : frames 4 000 / 4 318 / 3 000 / 690 937, state 0) : rejoué
dans les tests, `max_gas` annoncé 1 657 672 = intrinsèque 78 232 + limites ; `gasUsed` attendu **780 487** (plancher
319 648 non contraignant). State 0 dans la frame SENDER : le nonce de relais de ce compte était déjà non nul (log
`nonce = 1`), donc pas de slot neuf, comme notre 3e envoi sur ethrex. **À vérifier sur le devnet** : le `gasUsed` de ce
reçu (non fourni), et le reste des e2e contre reth / nimbus (sans namespace debug probablement : state gas classique
non séparé, le rapport le signale).

## Bench complet (`bench:all`) : tous les algos, une archive à renvoyer

Un seul script lance tous les e2e, pour les 6 schémas (signers logiciels uniquement, un `.env` réglé pour un Ledger ou
une Keycard est ignoré), garde journaux et mesures de gas, et produit une archive sans clé privée.

```
npm run bench:all -- --dry-run                 # plan + coût estimé + solde du sponsor, aucune tx
npm run bench:all                              # idem, confirmation, puis les 15 cas
npm run bench:all -- --yes --with-rejects      # + e2e:8141:rejects (un par schéma), sans confirmation
```

Matrice : `e2e:mldsa`, `e2e:7702` × 6, `e2e:8141` × 6, `e2e:8141:direct` × 2 (SHRINCS, ETHSHRINCS), et `e2e:8141:rejects` × 4 avec
`--with-rejects`. Prérequis : ceux des e2e (`.env` à la racine, `forge build`, `Deploy.s.sol`, `DeployShrincs.s.sol`,
`DeployAccountV5.s.sol`, `DeployEthShrincs.s.sol`, `DeployMldsaMain.s.sol`). summary.md contient une section **Coûts de déploiement** :
- les contrats partagés, avec le gas des reçus de `contracts/broadcast/<script>/<chainid>/run-latest.json` ;
- le coût par compte et par tx de chaque schéma ;
- la rentabilité de ML-DSA-65p face à ML-DSA-65.

Les cas ML-DSA-65p déposent une clé neuve à chaque e2e:7702 (≈ 137 M gas). e2e:8141 réutilise ses comptes, et donc
ses clés.

| option | effet |
|---|---|
| `--dry-run` | plan, coût estimé par cas et total, ETH immobilisés, contrôle du solde du sponsor et des déploiements requis par chaque cas (clé + code), avec les commandes forge à lancer ; rien n'est envoyé |
| `--only id,id` | seulement ces cas (identifiants du plan : `7702-shrincs`, `8141-direct-ethshrincs`, …) |
| `--skip-missing` | saute les cas dont un déploiement manque au lieu de tout refuser (par défaut, rien n'est lancé) |
| `--yes` | pas de confirmation |
| `--schemes a,b` / `--routes x,y` | restreint la matrice (`mldsa65,falcon1024,shrincs,ethshrincs,hss,mldsa65p` ; `mldsa,7702,8141,8141-direct,rejects`) |
| `--with-rejects` | ajoute `e2e:8141:rejects` |
| `--timeout <min>` | timeout par cas (défaut 20 ; le cas est tué, les suivants continuent) |
| `--gas-price <gwei>` | prix de l'estimation (défaut : `eth_gasPrice` / base fee du nœud ; tx 0x06 : base fee + 1 gwei de tip) |
| `--ref-gwei <gwei>` | prix de la colonne « ETH à N gwei » du `summary.md` (défaut 2) |
| `--margin <x>` | marge sur le gas estimé (défaut 0.25) |
| `--fresh` | nouveaux comptes PQ (clés dans `e2e-out/bench-keys-<date>/`) au lieu de réutiliser ceux de `e2e-out/` |
| `--fund <eth>` / `--send <eth>` | `FUND_WEI` / `SEND_WEI` des e2e (avec `--fund` seul, `--send` = un dixième) |
| `--env [cas:]CLE=valeur` | variable pour tous les cas ou pour un cas (`7702-hss:DEPLOYMENTS=…`) |
| `--verbose` | recopie la sortie des e2e |

Estimation : gas mesurés en v10 (table `GAS_V10` de `scripts/lib/bench.ts` : déploiement d'un PQAccount 11,07 M ;
0x06 sponsorisée ML-DSA-65 2,80 M, Falcon-1024 0,88 M, SHRINCS 0,24 M, HSS 0,49 M ; relayed ML-DSA-65 2,69 M, …),
+25 %, au prix courant ; les comptes déjà déployés sur la chaîne (fichiers de clés de `e2e-out/`) ne sont pas recomptés.
Matrice complète avec comptes neufs, à 2 gwei : ≈ 0,36 ETH de frais (dont ≈ 85 % pour les 11 déploiements de
PQAccount) et 11,8 ETH envoyés aux comptes de test (1 ETH par compte A / B, 0,2 ETH par EOA 7702) ; avec `--fund 0.1`,
≈ 1,2 ETH. Relance avec comptes réutilisés : ≈ 0,06 ETH de frais. Le script refuse de partir si le solde ne suffit pas.

Chaque cas tourne dans un sous-processus (même `.env`), journal dans `logs/<cas>.log`, GasReport dans
`gas/<cas>/` (variable `GAS_REPORT_DIR`, reconnue par `scripts/lib/gas-report.ts`) ; un échec n'arrête pas les
suivants. Résultat dans `e2e-out/bench-<date>/` : `summary.json` (chain id, `web3_clientVersion`, blocs de début et
de fin, sponsor, version et empreinte des sources, durées, solde avant / après, ETH dépensés ; par cas : statut,
durée, erreur, chiffres clés de chaque tx), `summary.md` (tableau consolidé schéma × route : gasUsed, intrinsèque,
plancher, exécution, state, vérification PQ, surcoût 8141 contre relayed, coût en ETH ; liste des échecs),
`plan.json`, `deployments.json`. Puis l'archive **`e2e-out/bench-<date>.tar.gz`** : les fichiers de clés
(`*keys*.json`, `7702-*.json`, `*-state.json`, keystores HSS, `.env`) n'y sont jamais, `PRIVATE_KEY` et toutes les
graines connues sont expurgées des journaux, et l'archive est relue (grep) avant d'être gardée. Code de sortie 1 s'il
y a au moins un échec (une fois l'archive écrite), 2 si rien n'a été lancé.

**À renvoyer** : le fichier `e2e-out/bench-<date>.tar.gz` affiché à la fin (à joindre dans le chat), et la sortie
console si le script s'est arrêté avant l'archive.

Validé sur ethrex `hegota-devnet-0` local (16 déc.) : 10/10 cas OK en 4,3 min (53 tx réconciliées sans écart),
`--dry-run`, un cas en échec simulé (déploiement HSS absent) qui n'arrête pas les autres, un timeout, `--fresh`,
`--with-rejects`. Tests : `npm run test:bench`.

## Nœud local pour tester (ethrex)

```
cd ethrex && git checkout hegota-devnet-0 && cargo build --profile release-fast --bin ethrex   # ≈ 16 min, 4 cœurs
# genèse : fixtures/genesis/l1-hegota.json avec un compte financé (et gasLimit relevé, ex. 300 M)
target/release-fast/ethrex --dev --network genesis.json --http.addr 127.0.0.1 --http.port 8545 --datadir /tmp/ethrex-data \
  --http.api eth,net,web3,debug   # debug : traces pour la mesure du gas (state gas, vérification)
```
Puis `Deploy.s.sol` (`--skip-simulation`, ≈ 223 M gas au total sous EIP-8037) et les scripts `e2e:*` avec
`RPC_URL=http://127.0.0.1:8545`.

# front : ZKNOX Hegota Bunker, compte post-quantique sur hegota-devnet-1

Habillage « ZKNOX Hegota Bunker » (thème sombre, barre du haut avec état du réseau, étapes 1 à 4 cliquables, sélecteurs segmentés) :
`src/styles.css` et `src/components/Brand.tsx`. Aucune dépendance ni police externe.

App web Vite + React + TypeScript + viem (spec : `docs/SPEC.md` §5). Quatre écrans sur une page :

1. **Réseau et compte** : RPC, explorateur, adresses déployées (implémentation PQAccount, vérifieurs ERC-7913 et PROOF par
   schéma), valeurs `scheme` de `initialize`. Le chain id est lu par `eth_chainId` au démarrage.
2. **Signer** : ML-DSA-65 ou Falcon-1024 ; noble (seed générée ou importée, devnet seulement) ou Ledger WebHID
   (ECML pour ML-DSA-65, ZKNOX-HW-FALCON pour Falcon-1024). Affiche la clé brute, le `verifierPk`, le `pkHash` et les tailles.
3. **Création du compte** :
   - (a) compte 8141 dédié : `new PQAccount(frameOps, scheme, pkHash, relayVerifier, proofVerifier)` (le constructeur initialise ;
     `frameOps` est lu sur l'implémentation), payé par une clé ECDSA ou un wallet injecté ; ou saisie d'un compte déjà déployé ;
   - (b) EOA déléguée en 7702 vers PQAccount avec `initialize` dans la même tx type 4 (clé ECDSA saisie ; wallet injecté tenté
     mais en général refusé, voir plus bas), puis « Désactiver l'ECDSA (7851, irréversible) » avec double confirmation
     (case à cocher, puis phrase `DESACTIVER`).
   - L'état on-chain du compte actif est affiché : code (délégation `0xef0100`, délégation figée `0xef0101`), solde,
     `scheme`/`pkHash`, `relayNonce`.
4. **Envoi** : transfert ETH ou appel arbitraire (to, value, data), route « frame tx 8141 » (PROOF + VERIFY + SENDER,
   `eth_sendRawTransaction`) ou « relayer » (`executeRelayed`, clé du relayer saisie). Étapes affichées : hash à signer,
   signature (tailles), preuve, tx encodée, hash calculé et hash renvoyé, reçu par frame, gas, lien vers l'explorateur.
   La route 8141 rappelle que la vérification PQ dépasse le plafond `MAX_VERIFY_GAS` = 100 000 du mempool public : la RPC peut
   refuser la transaction.
   Route **« 8141 with gas key »** (par défaut, tous les schémas, la seule que les nœuds publics de devnet-1 acceptent) : le
   compte paie son gas, autorisé par une clé secp256k1 (le wallet de session, enregistré à la création du compte, plafond
   0,05 ETH par tx) ; la signature PQ est vérifiée dans la frame SENDER. Bouton « register it in this account » pour changer de clé
   ou en donner une à un compte 7702 (appel signé PQ, envoyé par le relayer).
   Route **« 8141 sponsored »** (nœud privé seulement sur devnet-1) : tx 0x06 payée par un sponsor (clé ECDSA locale, EOA sans code) :
   PROOF secp256k1 du sponsor · VERIFY `verifySponsored()` du compte · VERIFY pay du sponsor · SENDER `executeRelayed`.
   La signature PQ (digest EIP-712) est vérifiée dans la frame SENDER ; le préfixe de validation déclare 50 000 gas, sous
   `MAX_VERIFY_GAS`. Le compte doit utiliser PQFrameOps V2 (implémentation `pqAccountImplementationV2`, vérifié par codehash
   avant l'envoi). Voir `frametx/SUBMISSION.md` §0.

## Lancement

```sh
npm install                 # à la racine du monorepo (workspaces sdk, frametx, front)
npm run dev -w front        # http://localhost:5173
npm run dev:mock -w front   # même chose en mode mock
npm run build -w front      # typecheck + build de production dans front/dist
npm test -w front           # vitest
```

Ledger : Chrome ou Edge, page servie en `https` ou sur `localhost` (WebHID), app ECML ou ZKNOX-HW-FALCON ouverte sur l'appareil.
Chaque signature se valide sur l'appareil (« Validez sur l'appareil » s'affiche pendant l'attente) et demande
« Blind signing » activé dans les réglages de l'app (ZKNOX-HW-FALCON ≥ 2.4.0, comme ECML) ; un refus (0x6985) ou le
réglage désactivé (0xB00A) sont affichés en clair.

Pour la route (a), le bytecode de PQAccount est pris au build dans l'artefact Foundry
`contracts/out/PQAccount.sol/PQAccount.json` (variable `PQH_PQACCOUNT_ARTIFACT` pour un autre chemin) : lancer
`forge build` dans `contracts/` avant `npm run dev`/`build`. Sans artefact, seule la saisie d'un compte déjà déployé reste possible.

## Netlify (100 % statique) et RPC

L'UI est en anglais. Le build (`npm run build -w front` → `front/dist`) est purement statique : pas de serveur, pas de fonction.

- **RPC** : la RPC publique `https://rpc.hegota-devnet-1.ethpandaops.io` n'envoie pas d'en-têtes CORS, donc un navigateur ne peut
  pas l'appeler depuis une autre origine (« HTTP request failed »). Le front appelle par défaut `/rpc` sur sa propre origine :
  proxy Vite en `npm run dev` / `npm run preview` (cible `PQH_RPC_TARGET`, défaut la RPC publique), rewrite Netlify (statut 200)
  en production, défini dans `netlify.toml` à la racine. Une ancienne config enregistrée avec l'URL directe est migrée vers `/rpc`.
- **Netlify** : `netlify.toml` à la racine du repo (build `npm run build -w front`, publish `front/dist`, Node 22). Aucun réglage à
  saisir dans l'UI Netlify : importer le repo suffit.
- **Adresses** : committer `contracts/deployments/<chainid>.json` (embarqué au build).
- **Bytecode PQAccount** (route compte 8141 dédié) : Netlify n'a pas Foundry. Après `forge build`, lancer
  `npm run snapshot-artifact -w front` et committer `front/artifacts/PQAccount.json` (utilisé quand `contracts/out` est absent).

## Sideload des apps Ledger (section « Ledger apps »)

Installe ZKNOX-HW-FALCON, ECML-Signer, ZKNOX SHRINCS et ZKNOX HSS depuis le navigateur, sans Ledger Live, comme https://zknox.com/sideloader.html (même
paramètres : .hex, app.map pour Data Size / Install Params Size, flags, API level, CA de test « clé privée = 1 »).
`src/lib/sideload.ts` est un portage TypeScript de ledgerblue 0.1.58 (`loadApp --tlv`, SCP v2/v3, `setupCustomCA`) ;
`src/test/sideload.test.ts` vérifie que le flux d'APDU chiffrés est identique octet pour octet à celui de ledgerblue
(vecteurs régénérables : `src/test/gen/sideload_fixture.mjs` puis `sideload_ref.py` dans un venv avec `pip install ledgerblue`).

- Appareil déverrouillé, sur le dashboard ; USB (WebHID) ou Bluetooth (Web Bluetooth, Nano X / Gen5 / Stax / Flex,
  plus lent) au choix, Chrome/Edge (`src/lib/transport.ts`, choix mémorisé). Mode recovery (custom CA) : USB seulement. L'appareil demande d'autoriser le manager inconnu et
  marque l'app comme non authentique (normal pour un sideload), sauf avec une custom CA enrôlée.
- Binaires : `npm run import-ledger-app -w front -- <repo de l'app> falcon1024` (ou `ecml`, `shrincs`, `hss`) après `make TARGET=nanos2|stax|flex`,
  copie `build/<target>/bin/app.hex`, `app.map` et `app_load_params.json` s'il existe dans `public/apps/<id>/<appareil>/` et met
  à jour `public/apps/catalog.json`. Committer `front/public/apps/` : Netlify les sert tels quels. Sans
  `app_load_params.json`, l'API level et les flags se saisissent dans « Custom app ».
- Builds fournis : les 4 apps compilées avec le Ledger secure SDK **v27.5.2 (API level 27)** pour Nano S Plus, Nano X,
  Stax, Flex et Apex P (sauf ZKNOX-HW-FALCON sur Nano X : dépassement .bss connu, ne linke pas). L'OS de l'appareil doit
  accepter l'API level 27 (firmware récent), sinon recompiler avec le SDK correspondant. Chaque build porte
  `app.sha256` : le front recalcule le hash avant d'installer et refuse s'il diffère (c'est aussi le hash affiché par
  l'appareil). `src/test/catalog.test.ts` vérifie map / params / hash des 19 builds ; les params ont été recoupés avec
  `bin/app.apdu` du SDK.
- Custom CA (mode recovery) : « Enroll test CA » enrôle la clé publique G (clé privée 1, publique : devnet seulement) ;
  cocher ensuite « use the ZKNOX test custom CA » pour charger et signer avec elle.

## Clés logicielles = clés de l'app Ledger (v23)

Étape 1, signer logiciel : une seed phrase (12 à 24 mots, affichée : devnet) au lieu d'une seed hex ; la clé dérive
comme dans HybridSigner (`src/lib/pqphrase.ts` -> SDK `hybridSoftSigner` / `hybridSoftSeed`), sur le chemin par défaut
de l'app. « Advanced » (replié) : chemin, slot SHRINCS, et l'ancienne seed hex (clés v22 et avant, keygen noble). La
même phrase dans un Ledger donne la même clé (même compte). SHRINCS/ETHSHRINCS : « Derive from the seed phrase »
crée l'entrée du keystore (une seule par clé, compteur conservé après suppression, voir `deriveKey` dans
`src/lib/keystore.ts`). Ledger : USB ou Bluetooth (`components/LedgerLink.tsx`).

## Ergonomie (v18)

Trois onglets : **Wallet** (signer → compte → envoi), **Network & contracts**, **Ledger apps** (liens `#wallet`,
`#contracts`, `#ledger` ; un ancien lien `#sideload` ouvre Ledger apps). Mode **Default** par défaut : RPC `/rpc`
(proxy), explorer dora et adresses de `contracts/deployments/<chainid>.json` embarqué au build, rien à saisir. Mode
**Custom** : RPC, explorer et adresses saisis (gardés dans localStorage même en repassant en Default). Une config
enregistrée avant v18 passe en Custom seulement si elle diffère des valeurs par défaut. Le compte 8141 délégué est
proposé par défaut ; les explications longues sont repliées.

v19 : **Quick start** (ML-DSA-65 avec graine mémorisée en clair dans localStorage, refusé si une graine y est déjà ; ETHSHRINCS ou HSS dans le keystore du navigateur + compte 8141 délégué,
un clic) ; **gas payer de session** : une clé ECDSA saisie une fois (ou wallet injecté) sert de funder, sponsor et
relayer, en mémoire seulement ; **route d'envoi automatique** (depuis v33 : 8141 avec clé de gas pour tous les schémas), les autres sous « Other routes » ; retirés : le déploiement d'un PQAccount par utilisateur (12 M gas) et
les scheme ids éditables (valeurs fixes 1 à 6).

v22 : **wallet Ethereum de session** en tête de l'onglet Wallet (carte « Ethereum wallet », `components/Wallet.tsx`,
`lib/wallet.ts`). « Connect wallet » d'abord : wallets injectés découverts par EIP-6963 (icône fournie par le wallet),
Rabby et MetaMask toujours listés (lien d'installation s'ils sont absents, icônes `src/assets/wallets/`, MIT,
@web3icons/core), repli sur `window.ethereum`. Bouton « Switch / add the network » (EIP-3085) si le wallet est sur une
autre chaîne. Sinon **wallet de test** : mnemonic BIP-39 de 12 mots, adresse `m/44'/60'/0'/0/0`, **affichée à l'écran**
et mémorisée en clair dans localStorage (`pqh.secret.mnemonic`, devnet seulement), restaurée au rechargement, « forget »
en deux clics. Clé privée ou mnemonic importés à la main : en mémoire seulement. L'adresse connectée est affichée dans
la barre du haut et dans la carte (solde, lien explorer). Lien **« Need Hegota ETH? »** vers
`https://faucet.hegota-devnet-1.ethpandaops.io` (`FAUCET_URL` dans `config.ts`). L'EOA jetable de l'onboarding 8141
délégué vient aussi d'une mnemonic fraîche, affichée dans les étapes (sa clé ECDSA est désactivée ensuite).

## SHRINCS, ETHSHRINCS et HSS (schémas 3, 6 et 4, signatures à état)

- ETHSHRINCS (6, `ethshrincs`, Keccak-256) : signer logiciel ou Ledger (HybridSigner 0.2.0, slot 0 à 3), implémentation
  `pqAccountImplementationV6` et vérifieurs `ethshrincs_7913` / `ethshrincsProof`, 8141 direct à ~27 000 gas (PROOF).
  Une config ou des clés SHRINCS enregistrées avant v17 sous `ethshrincs` sont migrées vers `shrincs`.
- Choix du schéma : ML-DSA-65 (1), Falcon-1024 (2), SHRINCS (3, `shrincs`), HSS (4). Il faut l'implémentation
  `pqAccountImplementationV3` (lue dans le JSON de déploiement, prioritaire sur V2/V1) et les vérifieurs `shrincs_7913`,
  `shrincsProof`, `hss_7913`. HSS n'a pas de vérifieur PROOF : route sponsorisée 8141 ou relayer uniquement.
- SHRINCS : clé 48 o ; les 33 premières signatures (arbre déséquilibré, profondeur 32) font 548 + 16(p−1) o et tiennent
  sous MAX_VERIFY_GAS (8141 direct, nœud privé seulement sur devnet-1). Ensuite (ou clé restaurée sans compteur) signatures sans état de
  5 777 o : le front refuse le 8141 direct avant de signer et propose sponsor / relayer.
- HSS : clé 52 o, signature 5 212 o, 1 024 signatures ; le compteur est écrit avant chaque signature.
- Signers : logiciel (« software », clé dans le keystore du navigateur), Ledger (apps SHRINCS : 4 slots, compteur dans
  l'appareil ; ZKNOX HSS : clé générée sur l'appareil, génération lancée automatiquement si vide, renouvellement de
  l'arbre du bas tous les 32).
- Keystore navigateur (`src/lib/keystore.ts`) : IndexedDB `pqh-keystore`, écritures `durability: "strict"`, verrou Web
  Locks par clé (deux onglets ne signent pas en même temps), compteur strictement croissant (une régression est refusée),
  doublon de seed refusé, `navigator.storage.persist()` demandé. Ne pas copier une seed dans un autre navigateur ou
  profil : deux copies = réutilisation d'index = clé compromise. Import d'une seed : HSS exige le compteur ; SHRINCS sans
  compteur = sans état uniquement.
- Keycard (HSS) : pas accessible depuis un navigateur (pas de PC/SC, WebUSB bloque la classe smart card, Web NFC ne fait
  que du NDEF). Utiliser le SDK Node (`keycardHssSigner`) ou le Ledger.

## Mode mock

`VITE_MOCK=1` (ou `npm run dev:mock -w front`) remplace le SDK, le module frame tx et la chaîne par des implémentations
factices (`src/lib/mock/`) : mêmes interfaces et mêmes tailles que la spec, signatures non vérifiables, chaîne en mémoire
(nonces, délégations 7702/7851, reçus avec `frameReceipts`). Rien n'est envoyé au réseau. Une bannière rouge le signale.

Le mode mock est aussi forcé automatiquement, avec la raison affichée, si `@pqh/sdk` ou `@pqh/frametx` est introuvable
ou n'exporte pas les fonctions de la spec.

Branchement sur les vrais packages (`src/lib/real.ts`, chargé par `src/lib/backend.ts`) : `vite.config.ts` utilise l'entrée du
package si elle existe (par ex. `sdk/dist` après `npm run build -w @pqh/sdk`), sinon directement les sources
`../sdk/src/index.ts` / `../frametx/src/index.ts`. `real.ts` adapte deux écarts de `@pqh/frametx` à la spec :
`verifierPk` et la preuve en hex, et des frais `{ maxPriorityFeePerGas, baseFeePerGas }` (le builder calcule son budget `maxFee`).

## Configuration

Valeurs par défaut dans `src/config.ts` ; l'écran 1 les modifie et les enregistre dans `localStorage` (clé `pqh.config.v1`).

| Champ | Défaut |
|---|---|
| RPC | `https://rpc.hegota-devnet-1.ethpandaops.io` |
| Explorateur | `https://dora.hegota-devnet-1.ethpandaops.io` |
| Implémentation PQAccount | `contracts/deployments/<chainid>.json` si présent au build (`pqAccountImplementationV2` en priorité, sinon `pqAccountImplementation`), sinon à saisir |
| Vérifieurs ERC-7913 (relayer) et PROOF (8141), par schéma | idem : clés `mldsa65` / `falcon1024_7913` (ERC-7913) et `mldsa65Proof` / `falcon1024Proof` (PROOF) |
| `scheme` passé à `initialize` | ML-DSA-65 = 1, Falcon-1024 = 2 (comme `PQAccount.sol` et `@pqh/frametx`) |

Adresses déployées : au build, `vite.config.ts` embarque tous les `contracts/deployments/<chainid>.json` écrits par
`script/Deploy.s.sol` (module `virtual:pqh-deployments`, autre dossier : `PQH_DEPLOYMENTS_DIR`). Pour le chain id lu par
`eth_chainId`, un champ laissé vide prend l'adresse du fichier (affichée en grisé dans le champ) ; une adresse saisie
l'emporte. Le vérifieur PROOF est `ZKNOX_dilithium65_proof` / `ZKNOX_falcon1024_proof` : les vérifieurs ERC-7913 appellent
un helper Keccak-f et échouent en frame PROOF (contexte pur). Après un nouveau déploiement, relancer `npm run build`/`dev`.

Secrets : les clés ECDSA (EOA, financeur, relayer) restent en mémoire seulement. La seed noble aussi, sauf si l'on coche
« mémoriser » : elle est alors stockée **en clair** dans `localStorage` (devnet seulement). Aucune clé n'est écrite dans le code.

## Limites connues

- Wallet injecté et 7702 : l'API EIP-1193 standard n'offre pas de signature d'autorisation 7702 ; viem refuse et l'UI
  conseille la clé saisie. Le wallet injecté sert pour le déploiement (a), `disableEcdsa` et le relayer.
- Hypothèses à confirmer sur le réseau : digest EIP-712 `RelayedExecution` avec `callsHash = keccak256(abi.encode(Call[]))`
  (identique à `@pqh/frametx`, testé), champs `payer`/`frameReceipts` du reçu 8141 (format de pq-frames), getter `relayNonce()`.
- Rien n'a été testé contre la RPC du devnet (inaccessible depuis l'environnement de développement).

## Structure

```
src/config.ts            config réseau + persistance
src/lib/types.ts         interfaces de la spec (§3, §4)
src/lib/backend.ts       choix vrais packages / mock
src/lib/real.ts          adaptateur vers @pqh/sdk et @pqh/frametx
src/lib/mock/            sdk, frametx et chaîne factices
src/lib/chain.ts         accès RPC (viem), tx ECDSA et type 4
src/lib/account.ts       ABI PQAccount, digest relayer, déploiement
src/lib/flows.ts         parcours : déploiement, 7702, 7851, frame tx, 8141 sponsorisée, relayer
src/lib/deployments.ts   adresses de contracts/deployments/<chainid>.json (valeurs par défaut)
src/components/          écrans
src/test/                vitest + testing-library
```

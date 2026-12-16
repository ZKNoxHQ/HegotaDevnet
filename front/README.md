# front : compte post-quantique sur hegota-devnet-0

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

## Lancement

```sh
npm install                 # à la racine du monorepo (workspaces sdk, frametx, front)
npm run dev -w front        # http://localhost:5173
npm run dev:mock -w front   # même chose en mode mock
npm run build -w front      # typecheck + build de production dans front/dist
npm test -w front           # vitest
```

Ledger : Chrome ou Edge, page servie en `https` ou sur `localhost` (WebHID), app ECML ou ZKNOX-HW-FALCON ouverte sur l'appareil.

Pour la route (a), le bytecode de PQAccount est pris au build dans l'artefact Foundry
`contracts/out/PQAccount.sol/PQAccount.json` (variable `PQH_PQACCOUNT_ARTIFACT` pour un autre chemin) : lancer
`forge build` dans `contracts/` avant `npm run dev`/`build`. Sans artefact, seule la saisie d'un compte déjà déployé reste possible.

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
| RPC | `https://rpc.hegota-devnet-0.ethpandaops.io` |
| Explorateur | `https://dora.hegota-devnet-0.ethpandaops.io` |
| Implémentation PQAccount | `contracts/deployments/<chainid>.json` si présent au build, sinon à saisir |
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
src/lib/flows.ts         parcours : déploiement, 7702, 7851, frame tx, relayer
src/lib/deployments.ts   adresses de contracts/deployments/<chainid>.json (valeurs par défaut)
src/components/          écrans
src/test/                vitest + testing-library
```

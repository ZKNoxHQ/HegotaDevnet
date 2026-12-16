# pq-hegota

Compte PQ (ML-DSA-65 ou Falcon-1024) signé par noble ou un Ledger ZKNOX, sur hegota-devnet-0.
Spec : `SPEC.md`. Détails dans le README de chaque dossier.

## Ordre de lancement (depuis ta machine, qui a accès à la RPC du devnet)

1. `npm install` à la racine.
2. Contrats : `cd contracts && forge build` puis
   `forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation`
   (`--skip-simulation` obligatoire : le gas limit vient alors du nœud, qui applique EIP-8037 ; voir `contracts/README.md`)
   (solc 0.8.30 ; les adresses sont écrites dans `contracts/deployments/<chainid>.json`).
3. Route 7702 + relayer (CLI) : `frametx/SUBMISSION.md` §6, commandes `setup-7702`, `send-relayed`,
   `disable-ecdsa --yes-irreversible` (toutes ont `--dry-run`).
4. Front : `npm run dev -w front`, puis saisir les adresses déployées dans l'écran Réseau.

## Test post-déploiement : deux comptes ML-DSA-65

Prérequis : `.env` à la racine (copier `.env.example` : `RPC_URL`, `PRIVATE_KEY`, `ADDRESS` ; fichier ignoré par git),
`forge build` et `Deploy.s.sol` déjà lancés (adresses dans `contracts/deployments/<chainid>.json`), environ 2,1 ETH sur l'EOA.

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

## Conventions communes
- `scheme` : 1 = ML-DSA-65, 2 = Falcon-1024.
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
anvil ne connaît pas `SETSELFDELEGATE` (7851), les étapes 4 à 6 n'ont tourné que sur le devnet.

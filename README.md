# pq-hegota

Compte PQ (ML-DSA-65 ou Falcon-1024) signé par noble ou un Ledger ZKNOX, sur hegota-devnet-0.
Spec : `SPEC.md`. Détails dans le README de chaque dossier.

## Ordre de lancement (depuis ta machine, qui a accès à la RPC du devnet)

1. `npm install` à la racine.
2. Contrats : `cd contracts && forge build` puis
   `forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow`
   (solc 0.8.30 ; les adresses sont écrites dans `contracts/deployments/<chainid>.json`).
3. Route 7702 + relayer (CLI) : `frametx/SUBMISSION.md` §6, commandes `setup-7702`, `send-relayed`,
   `disable-ecdsa --yes-irreversible` (toutes ont `--dry-run`).
4. Front : `npm run dev -w front`, puis saisir les adresses déployées dans l'écran Réseau.

Les vérifieurs PROOF frame autonomes sont dans `contracts/src/proof/` et déployés par `Deploy.s.sol`.
Une tx 8141 PQ dépasse le plafond de 100k gas du mempool public : voir `frametx/SUBMISSION.md`.

## Conventions communes
- `scheme` : 1 = ML-DSA-65, 2 = Falcon-1024.
- `callsHash = keccak256(abi.encode(calls))`, `calls : (address,uint256,bytes)[]`.
- Opcodes 8141/7851 isolés dans le module `PQFrameOps` (113 octets, Yul `verbatim`), appelé en DELEGATECALL :
  pas de compilateur spécial nécessaire.

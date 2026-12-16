# Envoyer une transaction de frames PQ sur hegota-devnet-0

Résumé : une frame tx `PROOF / VERIFY / SENDER` signée ML-DSA-65 ou Falcon-1024 avec un vérifieur contrat
est **valide en consensus**, mais **les mempools publics la refusent** : la frame PROOF déclare à elle seule
1,10 M (Falcon-1024) ou 1,23 M (ML-DSA-65) de gas, alors que la politique de mempool d'EIP-8141 plafonne le préfixe de validation à
`MAX_VERIFY_GAS = 100 000`. Via `eth_sendRawTransaction` sur la RPC publique, il faut s'attendre à un rejet
immédiat. Pour une démo sur le devnet, la route qui passe est la **route 7702 avec relayer** (`send-relayed`),
qui envoie une tx type 2 ordinaire.

Versions lues : EIP-8141 @ `2a8d5a46` (pin du devnet d'après `ethrex/docs/hegota-devnet-0.md`), branches
`hegota-devnet-0` de go-ethereum (`7ef65509`), ethrex (`0972f6ab`) et besu (`4c75a0de`), clonées le 2026-12-15.

## 1. La règle

EIP-8141, §Mempool, règle structurelle 6 : la somme des `limits.execution` du préfixe de validation (frames
PROOF comprises, jusqu'à la frame VERIFY qui approuve le paiement incluse) doit être `<= MAX_VERIFY_GAS = 100_000`.
Ce sont les **limites déclarées** qui comptent, pas le gas réellement consommé. Une frame PROOF est de toute
façon facturée à sa `limits.execution` complète, et une PROOF sous-dimensionnée rend la tx invalide. Il n'y a
donc pas de moyen de passer sous le plafond avec une vérif PQ en Solidity : les vérifieurs PROOF autonomes
(`contracts/src/proof/`, Keccak-f[1600] dans le contrat) consomment 982k–990k (Falcon-1024) et 1,105M–1,110M
(ML-DSA-65) d'exécution (forge, `contracts/test/ProofVerifiers.t.sol`).

Il s'agit d'une règle de **politique** (mempool), pas de consensus. Une tx qui la viole reste valide dans un
bloc ; elle ne se propage simplement pas en P2P.

Chiffres de nos tx (limites par défaut, `buildPqFrameTx`, un appel ; `send-frame --dry-run` sur le premier vecteur
de `sdk/vectors/cross_vectors.json`) :

| | Falcon-1024 | ML-DSA-65 |
|---|---:|---:|
| taille de la preuve (`verifierPk ‖ verifierSig`) | 4 136 o | 41 421 o |
| tx encodée | ≈ 4,5 Ko | ≈ 41,8 Ko (< 128 Ko, limite de taille geth/ethrex) |
| gas mesuré du vérifieur PROOF (max sur tous les vecteurs) | 990 372 | 1 109 561 |
| limites PROOF / VERIFY / SENDER | 1 099 409 / 60 000 / 150 000 | 1 230 517 / 60 000 / 150 000 |
| préfixe de validation (PROOF + VERIFY) | **1 159 409** > 100 000 | **1 290 517** > 100 000 |
| intrinsic (EIP-8141, preuve à 16 gas/o) | 81 361 | 677 921 |
| plancher EIP-7976 (`12000 + 64 × octets des frames`) | 299 744 | **2 685 984** |
| `max_gas` (avec 379 440 de state gas SENDER) | 1 770 210 | 3 065 424 (le plancher domine) |

Pour ML-DSA-65, le plancher de calldata domine : la tx paiera au moins ≈ 2,69 M de gas quoi qu'il arrive.
La marge sur la frame PROOF ne coûte alors rien de plus, puisque `max(utilisé, plancher)` = plancher.

## 2. Ce que répondent les clients (messages exacts)

Le code JSON-RPC est `-32000` dans les trois clients. Le `message` permet de savoir lequel répond. Pour
savoir quel client se trouve derrière la RPC : `curl -s $RPC_URL -H 'content-type: application/json'
-d '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}'`.

### geth (`core/txpool/framepool`)
| message | cause |
|---|---|
| `frame validation prefix exceeds gas limit` | **notre cas** : Σ limits.execution du préfixe > 100 000 (ou Σ state > 500 000) |
| `unrecognized frame validation prefix: <raison>` | forme du préfixe non reconnue (par ex. `missing payment verification`, `VERIFY after validation prefix`, `atomic batch in validation prefix`) |
| `frame validation trace violation: <raison>` | opcode interdit ou accès d'état interdit pendant la simulation du préfixe |
| `invalid frame execution: proof frame N claim does not hold` / `... cannot cover its verifier` | vérifieur protocolaire (0x81a1/0x81a3) seulement |
| `oversized data: transaction size X, limit 131072` | tx > 128 Kio |
| `sender already has a pending frame transaction` | une seule frame tx en attente par sender (remplacement : même nonce, +10 % sur max_fee **et** sur le tip) |
| `nonce too low` / `nonce too high` | nonce |

### ethrex (`crates/blockchain/error.rs`, `MempoolError`)
| message | cause |
|---|---|
| `Frame transaction proof frames exceed MAX_VERIFY_GAS` | **notre cas** : pré-filtre sur la somme des limites des seules frames PROOF, appliqué avant toute vérification |
| `Frame transaction prefix gas budget (frames + sig cost) exceeds MAX_VERIFY_GAS` | Σ du préfixe > 100 000 |
| `Frame transaction prefix structure is invalid: ...` / `... does not match any recognized shape` | structure |
| `Frame transaction validation-prefix simulation failed: ...` | `verify()` a revert, pas d'APPROVE, règle de trace violée |
| `Invalid frame transaction: ...` | contrainte statique (§Constraints) |
| `Frame transaction paymaster has insufficient balance to cover the reserved max cost` | solde du payer (= le compte) < `max_fee` |
| `A pending frame transaction from this sender is already in the pool` | une seule en attente par sender |

### besu (`FrameTransactionPoolPolicy`)
`Frame transaction violates the transaction pool policy`, suivi du détail :
- `the verifier of proof frame 0 is not a protocol verifier` : **besu n'admet en mempool que les vérifieurs
  protocolaires** (0x81a1, 0x81a3). Notre vérifieur contrat est donc refusé avant même la règle de gas.
- `the validation prefix's execution limits exceed 100000`
- `frame transactions need the layered transaction pool`

Nethermind a aussi une branche `hegota-devnet-0`, que je n'ai pas lue.

## 3. Que faire

1. **Démo sur le devnet : route 7702 + relayer** (`setup-7702`, puis `send-relayed`). C'est une tx type 2
   ordinaire, avec ≈ 41 Ko de calldata pour ML-DSA-65 (plancher EIP-7976 élevé, mais le `eth_estimateGas` du
   nœud en tient compte). Le relayer paie le gas. `disable-ecdsa` (EIP-7851) n'empêche pas cette route.
2. **Route 8141 réelle** : il faut un producteur de blocs qui accepte la tx hors mempool public :
   - un nœud local (ethrex `--dev`, ou un réseau kurtosis) avec la constante relevée : geth `MaxVerifyGas`
     (`core/txpool/framepool/prefix.go`), ethrex `FRAME_TX_MAX_VERIFY_GAS`
     (`crates/common/types/transaction.rs`, deux appels dans `crates/blockchain/blockchain.rs`), besu
     `MAX_VERIFY_GAS` (avec en plus le filtre « protocol verifier ») ;
   - ou demander à ethPandaOps une inclusion directe par un builder/validateur du devnet. Soumettre à un seul
     nœud patché du devnet ne suffit pas : ses pairs refuseront le gossip, et la tx n'est incluse que si ce
     nœud produit lui-même un bloc.
3. Tester d'abord en `--dry-run` : le CLI affiche `validation prefix limits.execution ... (MAX_VERIFY_GAS
   100000)` et un `WARNING` quand la tx sera refusée.

## 4. Contexte pur : vérifieurs PROOF (côté contrats, résolu)

Un vérifieur de frame PROOF s'exécute en **contexte pur** (EIP-8141 §Pure Context). Dans ce contexte,
`ADDRESS`…`CALLER`, `EXTCODE*`, `BLOCKHASH`…, `SLOAD`, `TLOAD`, `CALL`, `DELEGATECALL` et `STATICCALL` vers
autre chose qu'un précompilé (et vers `ecrecover` sous EIP-8151) provoquent un **halt**. Un vérifieur dont le
code est une délégation 7702 est aussi interdit.

Les vérifieurs ZKNOX ERC-7913 (`ZKNOX_dilithium65`, `ZKNOX_falcon1024`) appellent un contrat helper
Keccak-f1600 lié par code hash : un `STATICCALL` vers ce helper, ou l'`EXTCODEHASH` qui vérifie son code hash,
fait halt une frame PROOF, la claim ne tient pas et la tx est **invalide**. Ils restent valables pour la route
relayer (ERC-7913), **pas** comme `PROOF_VERIFIER`.

Pour la frame PROOF, `contracts/src/proof/` fournit `ZKNOX_falcon1024_proof` et `ZKNOX_dilithium65_proof` :
même chemin de vérification, Keccak-f1600 calculé dans le contrat, entrée `key ‖ msg ‖ verifierPk ‖ verifierSig`
en calldata brute (sans sélecteur), revert si la longueur n'est pas exactement 4 200 / 41 485 o, si
`keccak256(verifierPk) != key` ou si la signature est invalide. Aucun opcode interdit en contexte pur
(désassemblage testé), pas de storage ni d'immutable, contrat ordinaire (pas de délégation 7702). Adresses :
`deployments/<chainid>.json`, clés `falcon1024Proof` et `mldsa65Proof` (`script/Deploy.s.sol`). Ce qui reste non
testé : l'exécution sur un client Hegota (revm ne connaît pas les frames).

Côté VERIFY, `verify()` lit le storage du sender (permis en mempool), utilise `HASCLAIM` (3 gas) et
`TXPARAM(0x08)`, puis `APPROVE(3)`. Il ne doit pas utiliser `GAS` hors d'un `*CALL` immédiat, ni `BALANCE`,
`TIMESTAMP`, `NUMBER`, etc. (opcodes bannis du préfixe de validation).

## 5. Diagnostiquer un envoi

1. `node bin/pqh-frametx.ts send-frame --dry-run` : affiche les frames, `sigHash`, `txHash`, le détail du
   gas, et écrit `frame-tx.raw.hex`.
2. Envoi réel : le CLI compare le hash renvoyé par le nœud à `computeTxHash`. S'ils diffèrent, c'est
   l'encodage qui pose problème : rejouer `npm test`, dont les vecteurs officiels sont dans
   `test/vectors/eip8141-tx-hash-2a8d5a46.json`.
3. Rejet `-32000` : voir les tableaux du §2.
4. Acceptée mais jamais minée : `eth_getTransactionByHash <txHash>`. Une valeur `null` signifie que la tx a été
   évincée (revalidation à chaque bloc : nonce, solde du payer, `verify()` qui ne passe plus).
5. Reçu (`eth_getTransactionReceipt`) : `payer`, puis `frameReceipts[i] = {status 0x0 échec / 0x1 succès /
   0x2 sauté, gasUsed = executionGasUsed + stateGasUsed, logs}`. Le `status` de premier niveau est **dérivé**
   (à 1 seulement si toutes les frames ont réussi). Une frame SENDER en échec n'annule pas la tx, qui reste
   payée. `executionGasUsed` de la PROOF est toujours égal à sa limite.
6. Valeurs par défaut des limites : PROOF 1 230 517 (ML-DSA-65) / 1 099 409 (Falcon-1024), VERIFY 60 000,
   SENDER 50 000 + 100 000 par appel, avec un state gas SENDER de 379 440 (2 slots neufs + 1 compte neuf à
   `CPSB = 1530`). Les limites PROOF valent `proofGasFromMeasured(mesure)` = mesure × 1,1 + 10 000, avec la
   mesure forge des vérifieurs PROOF (`PROOF_VERIFIER_GAS_MEASURED` : 1 109 561 / 990 372, maximum sur tous les
   vecteurs ; les 10 000 couvrent l'accès froid au vérifieur, 2 600, facturé à l'entrée de la frame). Une PROOF
   est facturée à sa limite complète, même si le vérifieur consomme moins. Le gas non utilisé des autres
   frames est remboursé ; seul `max_fee` est réservé sur le solde du payer.

## 6. CLI

`node bin/pqh-frametx.ts <commande> [--dry-run]` (Node ≥ 22.18 exécute le `.ts` directement). En
`--dry-run`, le CLI ne fait aucun accès réseau : `CHAIN_ID` est obligatoire, `NONCE` vaut 0 et `BASE_FEE`
1 gwei par défaut.

| variable | usage |
|---|---|
| `RPC_URL` | RPC du devnet (envoi réel ; `eth_chainId` lu sur le nœud) |
| `CHAIN_ID` | obligatoire en dry-run ; sinon vérifié contre le nœud |
| `PQ_SCHEME` | `mldsa65` (défaut) ou `falcon1024` |
| `PQ_SEED` | seed hex du signer noble (passe par `@pqh/sdk`, à construire d'abord : `npm run build -w sdk`) |
| `VERIFIER_PK_FILE`, `VERIFIER_SIG_FILE` | alternative : `verifierPk` / `verifierSig` en hex (signature produite ailleurs, par ex. sur Ledger, à partir du hash affiché) |
| `PQ_ACCOUNT` | le compte PQ (sender 8141, ou l'EOA déléguée 7702) |
| `PROOF_VERIFIER` | vérifieur de frame PROOF (`send-frame`, `setup-7702`) : `falcon1024Proof` / `mldsa65Proof` de `contracts/deployments/<chainid>.json`, **pas** les vérifieurs ERC-7913 |
| `CALLS` ou `TO`/`VALUE`/`DATA` | `CALLS='[{"to":"0x…","value":"1000","data":"0x"}]'` |
| `NONCE`, `BASE_FEE`, `PRIORITY_FEE` (1 gwei), `MAX_FEE` | `send-frame` ; `MAX_FEE` fixe le budget total (utile en deux étapes avec une signature externe, puisque `max_fee` est dans le sig hash) |
| `GAS_PROOF`, `GAS_VERIFY`, `GAS_SENDER`, `STATE_GAS_SENDER`, `EXPLICIT_TARGETS=1` | limites des frames |
| `WAIT=0` | ne pas attendre le reçu |
| `RELAYER_KEY`, `RELAY_NONCE`, `DEADLINE`, `GAS` | `send-relayed` (nonce lu via `relayNonce()` sinon ; deadline = maintenant + 1 h) |
| `EOA_KEY`, `PQ_IMPL`, `RELAY_VERIFIER`, `PK_HASH` | `setup-7702` et `disable-ecdsa --yes-irreversible` |
| `OUT_DIR` | où écrire `frame-tx.raw.hex` / `relayed.calldata.hex` |

Signature en deux étapes (Ledger) : lancer `send-frame --dry-run` avec `NONCE` et `MAX_FEE` fixés et
`VERIFIER_PK_FILE` seul, signer le `sigHash` affiché, puis relancer sans `--dry-run` avec
`VERIFIER_SIG_FILE`.

## 7. Formules (pour l'agent contrats et le front)

Layout des frames (`buildPqFrameTx`) :
```
frame 0  PROOF   flags 0  target proofVerifier  limits [proofGas, 0]
         data = pkHash(32) ‖ 0x00×32 ‖ verifierPk ‖ verifierSig       (pkHash = keccak256(verifierPk))
frame 1  VERIFY  flags 3  target ∅ (= sender)  limits [60000, 0]      data = verify()  = 0xfc735e99
frame 2  SENDER  flags 0  target ∅ (= sender)  limits [50000+100000·n, 379440]  data = execute((address,uint256,bytes)[])
```
Le contrat appelle `HASCLAIM(proofVerifier, pkHash, TXPARAM(0x08))` : msg = 0 dans la frame vaut « sig hash
canonique ».
Le vérifieur PROOF reçoit en calldata `pkHash ‖ sigHash ‖ verifierPk ‖ verifierSig` (msg = 0 remplacé par le
sig hash) et doit revert si la preuve est invalide.

Hashes : `sigHash = keccak(0x06 ‖ rlp(tx où chaque data PROOF devient [claim(64 o), len(proof)]))`,
`txHash = keccak(0x06 ‖ rlp([sigHash, keccak(keccak(proof_0) ‖ …)]))`.

Digest relayé (vérifié contre solc 0.8.30, `test/solidity/RelayedDigest.t.sol`, vecteurs dans
`test/vectors/relayed-digest.json`) :
```solidity
bytes32 constant RELAYED_TYPEHASH = keccak256("RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)");
// = 0x78847e20c83a2b988bf5e1eac2560a7f0bbbfe3807cf9999458825e9f9d7f3eb
bytes32 callsHash = keccak256(abi.encode(calls));                    // Call[] calls (offset 0x20 en tête)
bytes32 domainSeparator = keccak256(abi.encode(
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
    keccak256("PQAccount"), keccak256("1"), block.chainid, address(this)));
bytes32 digest = keccak256(abi.encodePacked(hex"1901", domainSeparator,
    keccak256(abi.encode(RELAYED_TYPEHASH, callsHash, nonce, deadline))));
// puis : keccak256(pk) == pkHash && relayVerifier.verify(pk, digest, sig) == 0x024ad318
```
Hypothèses de ce package, non fixées par SPEC v0 et à aligner avec `contracts/` :
`initialize(uint8 scheme, …)` avec `mldsa65 = 1`, `falcon1024 = 2` (`SCHEME_ID`) ; un getter
`relayNonce() view returns (uint256)` ; `executeRelayed` exige `block.timestamp <= deadline` et
`nonce == relayNonce`, puis incrémente.

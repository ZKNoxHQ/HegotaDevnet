# ZKNOX SHRINCS, app Ledger

App Ledger (C SDK v27.5.2, API 27) qui garde une clé SHRINCS (draft BIP-363, `shrincs-bip` v0.2.0, commit 0870b89,
celui vérifié par `ZKNoxHQ/ethshrincs` f545882) et signe sur l'appareil, avec revue NBGL. Utilisée par
`sdk/src/ledger/shrincs.ts` (`ledgerShrincsSigner`) et les e2e `SIGNER=speculos|ledger`.

Testée sous Speculos 0.27.8 (Nano S+). Compile pour nanos2, nanox, stax, flex, apex_p. **Pas encore testée sur un
vrai appareil.**

## SHRINCS en deux mots

`pk = pk_seed ‖ sl_root ‖ sf_root` (48 o). Deux sous-arbres :
- **avec état** (UXMSS déséquilibré, WOTS+C) : 548 o pour la 1re signature, +16 o par niveau, ~67 k gas on-chain ;
- **sans état** (SLH-DSA « small ») : 5 777 o, ~408 k gas, repli quand l'arbre avec état est épuisé.

La sécurité de la partie avec état exige qu'une feuille ne serve jamais deux fois. L'app écrit le compteur en NVM
**avant** de calculer la signature : une coupure après l'écriture perd une feuille, jamais l'inverse.

## Dérivation

SLIP-10 ed25519 `m/44'/9005'/0'/0'/slot'` (`slot` 0 à 3), clé HMAC « SHRINCS seed ». Graine SHRINCS de 48 o :
`SHA256("ZKNOX-SHRINCS" ‖ 0 ‖ k ‖ c) ‖ SHA256("ZKNOX-SHRINCS" ‖ 1 ‖ k ‖ c)[0:16]` (k, c = clé et chain code du nœud).
Même graine retrouvable sur l'hôte depuis la mnémonique (`shrincsLedgerSeed` dans le SDK, `test_shrincs.py`).
Une graine restaurée ailleurs ne connaît pas le compteur : ne jamais signer avec état depuis deux endroits.

## APDU (CLA 0xE0)

| INS | Nom | Données | Réponse |
|---|---|---|---|
| 0x03 | GET_VERSION | | version |
| 0x04 | GET_APP_NAME | | « SHRINCS » |
| 0x60 | GET_INFO | P1 = slot | status, shape, depth, exhausted, next_ctr (4), capacity (4), pk (48) ; 6A88 si slot vide |
| 0x61 | KEYGEN | P1 = slot ; shape (1) ‖ depth (1) ‖ start_ctr (4 BE, 0xFFFFFFFF = sans état seul) | pk (48) après validation ; 6986 si slot déjà pris |
| 0x62 | SIGN | P1 = slot, P2 = 0 auto / 1 sans état ; hash (32) | revue « Blind signing » ; 9000 si validé |
| 0x63 | SIGN_RUN | P1 = slot | longueur sig (2) ; brûle la feuille en NVM puis calcule |
| 0x64 | GET_SIG | P1 = n° de morceau (250 o) | morceau |
| 0x0D | TEST | (build `TEST_INS=1` seulement) | |

Codes : 0x9000 OK, 0xB00A blind signing désactivé (réglage de l'app, off par défaut), 0x6985 refusé par
l'utilisateur (aucune feuille consommée), 0x6A80 état invalide (ex. SIGN_RUN sans SIGN validé), 0x6A88 slot vide,
0x6986 slot déjà utilisé.

Revue de keygen : clé n°, arbre (profondeur, nombre de signatures avec état), chemin, empreinte `SHA256(pk)[0:8]`.
Revue de signature : clé, « Stateful, n of N » ou « Stateless », hash.

## Build et test

```
# SDK Ledger v27.5.2 (ou l'image ghcr.io/ledgerhq/ledger-app-builder)
make BOLOS_SDK=$NANOSP_SDK TEST_INS=1          # build/nanos2/bin/app.elf
make BOLOS_SDK=$STAX_SDK                       # etc. (nanox, flex, apex_p)

# test de bout en bout sous Speculos (référence : clone de SHRINCS/shrincs-bip)
speculos --model nanosp --display headless --api-port 5000 --apdu-port 9999 \
  --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" \
  build/nanos2/bin/app.elf &
python3 -I tools/speculos/test_shrincs.py --ref <shrincs-bip> [--host <shrincs_host>]

# harnais hôte du cœur C (comparaison octet à octet avec la référence python)
cc -O2 -Isrc/shrincs tools/host/shrincs_host.c src/shrincs/*.c -o shrincs_host
```

Résultat Speculos : dérivation = hôte, keygen idempotente, 6986, B00A, refus 6985 sans feuille brûlée, 5 signatures
avec état identiques à la référence, SIGN_RUN rejoué → 6A80, sans état auto et forcé (~7 s émulé) : tout OK.
Taille Nano S+ : text 30,9 Ko, bss 40 Ko.

Profondeur UXMSS limitée à 32 (le HEAD de shrincs-bip passe l'index FXMSS sur 32 bits, compatible avec le contrat
jusqu'à 32). 4 slots de clés.

Licence Apache-2.0 (squelette repris de ZKNOX-HW-FALCON).

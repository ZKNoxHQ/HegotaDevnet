# ZKNOX-HSS 0.1.0 : signer HSS pour Ledger, compatible avec la Keycard ZKNOX

App Ledger (SDK C v27.5.2, NBGL sur tous les appareils) qui signe en HSS avec le jeu de paramètres de l'applet Keycard
`keycard-hss` 0.1.0 (`../keycard-hss/`) : deux niveaux LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2, SHA-256/192,
1024 signatures, clé publique 52 o, signature 5212 o. Vérifiée on-chain par `contracts/src/hss/ZKNOX_hss_7913.sol`.

## Protocole : celui de la Keycard, sous CLA 0xE0

Mêmes INS, mêmes données, mêmes réponses que la carte (voir `../keycard-hss/README.md`), pour qu'un seul driver serve les
deux (`sdk/src/hss-signer.ts` : `keycardHssSigner` / `ledgerHssSigner`).

| INS | Commande | Différence avec la carte |
|---|---|---|
| 10 | STATUS | octet 9 : bit 0 build de test, bit 1 signature ouverte, bit 2 clé de test, bit 3 *Blind signing* activé |
| 20 | KEYGEN | P1 = 1 (clé de test) seulement dans un build `TEST_INS=1` (sinon 6982) ; remplacer une clé (P2 = A5) demande une confirmation à l'écran |
| 21 | STEP | 4 feuilles par STEP (la carte : une demi-feuille) ; compte rendu en demi-feuilles comme la carte (128 / 64) |
| 22 | PUBKEY | — |
| 30 | SIGN | revue à l'écran (avertissement de signature aveugle, le hash en hex, « Signature n of 1024 », signatures restantes) ; 6985 = refusée ; B00A = *Blind signing* désactivé |
| 31 | SIGNATURE | — |
| 32 | TREE SIGNATURE | — |
| 0D | SET_SETTING | build de test seulement : P1 = 0, P2 = 0/1 écrit le réglage *Blind signing* |

Status words : 9000, 6985 (refus de l'utilisateur), 6986 (état : la carte répond 6985), B00A, 6982, 6700, 6A86, 6D00, 6E00.
Tant qu'une revue est affichée, tout autre APDU reçoit 6986 : le hash affiché est celui qui sera signé.

## Clé et sécurité de l'état

- I et SEED de chaque arbre et C de chaque signature viennent du TRNG (`cx_rng`), comme sur la carte. Avec une clé de
  test, ce sont `SHA-256(graine ‖ u8(label) ‖ u16(index))` : l'app, la Keycard en mode test et le signer logiciel
  donnent alors les mêmes octets.
- Tout est dans la NVM de l'app (5,8 Ko : 2 × 63 nœuds, la signature de l'arbre du bas, les secrets, le compteur).
  **La clé n'est pas dérivée de la phrase de récupération** : elle est perdue si l'app est supprimée ou mise à jour.
  Avant une mise à jour, faire tourner la clé du compte (ou accepter de perdre le compte).
- Compteur (règle ADR-006 de la Keycard) : SIGN écrit `q + 1` en NVM, PUIS l'enregistrement de la signature (C, hash et
  somme de contrôle), avant tout calcul de chaîne ; SIGNATURE ne répond que si le numéro enregistré est `q - 1`. Une
  coupure peut brûler une feuille, jamais en réutiliser une. Le C de la signature de l'arbre est écrit en NVM avant ses
  chaînes, les secrets de l'arbre du bas avant sa première feuille.
- Après 32 signatures, état RENEW : STEP construit l'arbre suivant (le driver le fait avant la signature suivante).

## Build et tests

```sh
export BOLOS_SDK=<ledger-secure-sdk v27.5.2>       # API 27 = Speculos 0.27.8
make TARGET=nanos2 TEST_INS=1                       # build de test (clé de test, SET_SETTING)
make TARGET=nanos2                                  # build de production
# aussi TARGET=nanox | stax | flex | apex_p
speculos --model nanosp --display headless --api-port 5055 --apdu-port 9999 build/nanos2/bin/app.elf &
cd ../sdk && SPECULOS_HSS_APDU_PORT=9999 SPECULOS_HSS_API=http://127.0.0.1:5055 npx vitest run test/hss-ledger-speculos.test.ts
```

Le test Speculos (Nano S+, boutons) : clé de test identique à la clé logicielle, 34 signatures identiques octet par octet
à celles du signer logiciel (donc de la Keycard en mode test) à travers un changement d'arbre du bas, refus à l'écran
(6985, compteur inchangé), *Blind signing* désactivé (B00A, compteur inchangé), relecture de SIGNATURE, remplacement de
clé (refusé sans P2 = A5, annulé, puis confirmé) et clé aléatoire. 5/5 ici. Aussi vérifié ici : build de production
(KEYGEN de test → 6982, SET_SETTING → 6D00), Stax (clé de test identique, la revue s'affiche ; pas de pilotage tactile
automatisé), et `SCHEME=hss HSS_SIGNER=ledger npm run e2e:7702` sur anvil avec l'app sous Speculos (envoi relayed signé
par l'app accepté on-chain). Les builds Nano X, Flex et Apex P linkent ; non lancés sous Speculos.

`tools/make_icons.py` régénère les icônes (Pillow).

## Non vérifié

Rien n'a tourné sur un vrai appareil : temps réels (une feuille ≈ 405 SHA-256 ; une génération de clé ≈ 26 000),
endurance NVM (une écriture de 4 o et une de 56 o par signature, ≈ 5,7 Ko tous les 32), rendu des écrans Stax/Flex.

# ZKNOX-HW-FALCON 2.4.0 : validation sur l'appareil avant toute signature

Patch contre `01500f0` (branche `main` de ZKNOX-HW-FALCON) :
`0001-feat-sign-require-on-device-review-and-Blind-signing.patch` (un commit, branche locale
`feat/sign-confirmation`). Captures Speculos dans `screens/`.

## Ce qui change

- **SIGN_ALL** (`INS 0x53`, `P1 0x10`) ne signe plus sans l'utilisateur :
  1. refus immédiat `0xB00A` (`SW_BLIND_SIGNING_DISABLED`, même valeur qu'ecml-signer) tant que
     **Settings > Blind signing** est désactivé (réglage en NVM, désactivé par défaut, avertissement à confirmer
     pour l'activer) ;
  2. sinon revue NBGL de signature aveugle (`nbgl_useCaseReviewBlindSigning`, Nano S+/X, Stax, Flex, Apex P) :
     avertissement « Blind signing ahead », « Review Falcon signature », **Scheme** (Falcon-512 ou Falcon-1024
     selon P2), **Hash** (les 32 octets en hex), **Signing seed** (*Device RNG* ou *Host-supplied*), puis
     approuver / rejeter ;
  3. la réponse part du callback de l'écran : `0x9000` si approuvé, `0x6985` si rejeté (message et graine
     effacés). **La signature est calculée par le GET_NONCE suivant** (en contexte APDU) : depuis le callback,
     Stax et Flex débordent la pile (2,2 Ko au total, vu sous Speculos). Tout autre APDU SIGN entre les deux
     annule l'approbation ; GET_SIG avant GET_NONCE donne `0x6A80` ;
  4. tant que la revue est ouverte, SIGN et KEYGEN sont refusés (`0x6A80`) : le hash affiché est le hash signé.
- **FEED_SEED** passe par la même revue (graine affichée *Host-supplied*) ; les tests KAT restent
  reproductibles (signature identique octet par octet entre l'hôte et Speculos).
- Le cœur legacy (`FALCON_CORE=legacy`, sans revue) n'est accepté par le Makefile qu'avec `TEST_INS=1`.
- `SET_SETTING` (`0x0D`, repris d'ecml-signer) et `TEST_INS=1` : réservés aux tests, absents en production.
- Pas de BSS en plus (paires partagées avec la revue Boilerplate, chaîne du hash dans `g_falcon_lr.out`).
- Docs : README (tableau APDU, status words), APP_SPECIFICATION, CHANGELOG 2.4.0, DECISIONS (ADR-0004),
  `js/falcon-lowram-test.js`.

Status words : `9000` approuvé, `6985` refusé, `B00A` Blind signing désactivé, `6A80` erreur d'état (dont revue
en cours), `6A86`, `6A87`, `6D00`.

## Appliquer

```sh
cd ZKNOX-HW-FALCON
git checkout -b feat/sign-confirmation 01500f0     # ou depuis main à jour
git am /chemin/0001-feat-sign-require-on-device-review-and-Blind-signing.patch
```

## Tester

```sh
# simulation hôte (handlers non modifiés + écran simulé)
cd tools/sim && ./build.sh && python3 derive_seed.py && ./sim_review && ./sim_lowram 20

# ELF (SDK C Ledger v27.5.2 = API 27 de Speculos 0.27.8, clang + gcc-arm-none-eabi)
make TARGET=nanos2 TEST_INS=1             # build de test (SET_SETTING)
speculos --model nanosp --display headless --api-port 5000 --apdu-port 9999 \
  --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" \
  build/nanos2/bin/app.elf &
python3 tools/speculos/test_sign_review.py                # Nano : boutons
python3 tools/speculos/test_sign_review.py --touch        # Stax / Flex (build TARGET=stax|flex)
python3 tools/speculos/test_sign_review.py --production   # build de release (réglage activé par l'UI)
```

Côté SDK (`pq-hegota/sdk`) : `npm test -w sdk` ; en live, `FALCON_SIM_DIR=<dir de apdu_server>` et
`SPECULOS_FALCON_APDU_PORT=9999 SPECULOS_API=http://127.0.0.1:5000` (voir `sdk/README.md`).

## Non vérifié

Rien n'a tourné sur un vrai appareil : temps de signature réel (porté par GET_NONCE), rendu des écrans,
marge de pile sur Stax/Flex hors Speculos (elle était déjà faible avant ce patch), Nano X (ne linke pas,
`.bss` trop gros, déjà le cas avant).

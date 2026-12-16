# keycard-hss

Hash-based signatures on a Keycard: an HSS signer (RFC 8554, RFC 9858, NIST SP 800-208) as a Java Card applet, with
a console tool that drives it on a simulated card or on a card in a PC/SC reader.

Status: every check passes on the simulated card (jCardSim), where the applet gives the bytes of an independent
reference for the public key and the 1024 signatures of a key, and the CAP file converts for Java Card 3.0.5. It
has not run on a card yet: the times below are estimates.

| | |
|---|---|
| Scheme | HSS, 2 levels, LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W2 at both levels |
| Hash | SHA-256/192 (SHA-256, first 24 bytes) |
| Signatures per key | 1024 (32 bottom trees of 32 leaves) |
| Public key | 52 bytes |
| Signature | 5212 bytes |
| Card memory | 5.8 KB persistent, 124 bytes of RAM and two SHA-256 contexts |
| CAP file | 4.1 KB of components |

This version talks to the card with plain APDUs: no FIDO tunnel, no secure channel and no PIN. Anyone who holds the
card can sign. The applet is its own package and does not touch the Keycard package of fido-shell.

## How it works

A card cannot send a message on its own, so the tool asks for each step and the card answers where it is.

- **Key generation.** 64 leaves (32 of the top tree, 32 of the first bottom tree), each one 101 Winternitz chains
  of 4 hash calls, then the signature of the bottom tree by leaf 0 of the top tree. It is cut in 128 steps of half
  a leaf (51 chains, then 50): `KEYGEN` opens the job, each `STEP` runs 1/128 of it and answers `k/128`. The last
  step also carries the tree signature, so it is about twice as long.
- **Signature.** `SIGN` hashes the message, moves the counter and answers the start of the signature. The 101
  chain values are then read 10 at a time (`SIGNATURE` 0 to 10); the card computes them at each read. The part of
  the signature that is the same for the 32 signatures of a bottom tree (`TREE SIGNATURE`, 2632 bytes) is read once
  per tree by the tool.
- **Next bottom tree.** After 32 signatures the card is in state RENEW: 64 `STEP` build the next bottom tree (the
  tool does it before the next signature). The last signature stays readable until the first of these steps.
- **Power loss.** Finished leaves are kept; a leaf that was cut starts again. The counter moves in the transaction
  that records what `SIGNATURE` needs, before any chain value is computed: a signature can be read again after a
  reset, and a leaf never signs two messages.

Commands (CLA 80):

| INS | Command | Data, parameters | Answer |
|---|---|---|---|
| 10 | STATUS | | version, state, q, phase, job done and total, flags, free memory (16 bytes) |
| 20 | KEYGEN | P1 = 0 random key; P1 = 1 test key, data = 32-byte seed; P2 = A5 to replace a key | status |
| 21 | STEP | P1 = 0: up to the next 1/128; P1 = n: at most n chains | job, done, total, state (6 bytes) |
| 22 | PUBKEY | | HSS public key (52 bytes) |
| 30 | SIGN | message, 1 to 240 bytes | leaf, LM-OTS type, C (32 bytes), then q (2 bytes) |
| 31 | SIGNATURE | P1 = 0 to 10; P1 = FF: the answer of SIGN again | 10 chain values (240 bytes); the last read: 1 value, LMS type, path (148 bytes) |
| 32 | TREE SIGNATURE | P1 = 0 to 10 | 240 bytes of the 2632 (232 for the last) |

HSS signature = TREE SIGNATURE (2632) || answer of SIGN without q (32) || SIGNATURE 0 to 10 (2548).

States: EMPTY, KEYGEN, READY, RENEW (next bottom tree to build), EXHAUSTED (1024 signatures made). A command that
does not fit the state answers 6985.

`applet/zknox/hss/HssApplet.java` describes the layout of the card memory; `DECISIONS.md` explains the choices.

## Build and test

Needs a built keycard-sim next to this folder (`../keycard-sim`, or `KEYCARD_SIM=<path>`) for jCardSim and the Java
Card kit, JDK 11 or later, Python 3.

```sh
./build.sh          # applet for jCardSim and the console tool
./test.sh           # reference against the RFC and NIST vectors, then 37 checks on simulated cards
./cap.sh            # CAP file for a card: build/cap/out/zknox/hss/javacard/hss.cap
```

On a simulated card (it lives as long as the command):

```sh
./hss.sh keygen sign text:hello sign 0x1234 status
./hss.sh kat
```

The random generator of jCardSim gives the same values at each run, so a simulated card always draws the same
"random" key. `./hss.sh --help` lists the commands and options.

## On a dev card

The package loads next to what the card already holds. `gpk` is GlobalPlatformPro with the key of the Keycard dev
cards, as in keycard-sim.

```sh
gpk() { java --enable-native-access=ALL-UNNAMED -jar ~/Desktop/github/tools/gp.jar --key c212e073ff8b4bbfaff4de8ab655221f "$@"; }
./cap.sh
gpk --load build/cap/out/zknox/hss/javacard/hss.cap
gpk --package F05A4B4E4F58485353 --applet F05A4B4E4F5848535301 --create F05A4B4E4F5848535301 --params 54
./hss.sh --target pcsc status
./hss.sh --target pcsc kat              # test key: the card against the reference, byte for byte
./hss.sh --target pcsc --force keygen   # random key
./hss.sh --target pcsc sign text:hello
./hss.sh --target pcsc bench 5
```

`--params 54` creates the instance in test mode: it takes test keys (`kat`, or `--test-seed <64 hex digits> keygen`)
as well as random ones. A test key is public, never use one for anything else. Without `--params` the instance
refuses test keys.

`keygen` prints one line per step:

```
keygen   1/128    0.8 %  step  0.612 s  elapsed    0.6 s  left ~  78 s
keygen   2/128    1.6 %  step  0.608 s  elapsed    1.2 s  left ~  77 s
```

To remove the applet: `gpk --delete F05A4B4E4F58485353 --force`.

Estimated times on a JCOP4, from the hash calls the applet makes and the JCAlgTest profile of the J3R180 that
keycard-sim uses (2.6 to 3.1 ms per one-block SHA-256, 6.2 to 7.6 µs per bytecode). Transport is not counted.

| | Hash calls | Estimate |
|---|---|---|
| One step of the key generation (1/128) | 204 | 0.6 to 0.7 s |
| Last step (with the tree signature) | about 460 | 1.4 to 1.6 s |
| Key generation | 26 299 | 76 to 89 s |
| Signature: SIGN and the 11 reads | 255 on average | 0.72 to 0.85 s |
| Next bottom tree, every 32 signatures | about 13 300 | 39 to 45 s |

A signature also has to cross the reader: 2580 bytes per signature, and 2632 more for the first signature of each
bottom tree. `sign` and `bench` print the time of each part.

## Reference and vectors

- `ref/hss_ref.py`: reference in Python, written from the RFC, with no code shared with the applet or the tool.
  `selftest` checks it against `vectors/`; `kat` prints the known answers of a card in test mode; `verify` checks a
  signature.
- `vectors/verify.txt`: RFC 8554 test cases 1 and 2, RFC 9858 test case 1 (SHA-256/192), NIST ACVP LMS sigVer and
  sigGen vectors for SHA-256/192.
- `vectors/keygen.txt`: NIST ACVP LMS keyGen vectors (public key from I and SEED), five of them for
  LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W2, the tree of this applet.
- `vectors/card_kat.txt`: the card in test mode: public key, six signatures in full (0, 1, 31, 32, 33, 1023) and
  the SHA-256 of all 1024.
- `src/zknox/hsstool/Lms.java`: the verifier of the tool, a third implementation checked on the same vectors. It
  verifies every signature the tool reads from a card.
- `tools/crosscheck.sh <file>`: optional, verifies a file written by `./hss.sh --out` with hsslms (PyPI), an
  implementation from outside this repository. Not run when this version was made.

## Limits

- No PIN, no secure channel, no tunnel: a dev build to measure the card.
- A message is 1 to 240 bytes. Longer data is to be hashed by the host.
- The counter is the only protection against signing twice with a leaf; it lives on the card only. A key cannot be
  exported or backed up.
- After a signature that ends a bottom tree, the card needs 64 steps before the next one.
- By steps of 1/128 an exchange is 0.6 to 0.7 s of card work. fido-shell found that Android cuts an NFC exchange
  after about 0.1 s of interpreted code: the tunnel will need `STEP` with a chain budget (P1), and `SIGNATURE` reads
  of fewer chains.

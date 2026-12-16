# Decisions

## ADR-001: an applet of its own, plain APDUs

Context. The first goal is to measure HSS on the card and to check its bytes, before the FIDO tunnel of fido-shell.
keycard-sim and fido-shell put their code in the Keycard package, whose CAP replaces the applets of the card and
erases its keys.

Decision. `HssApplet` is a package of its own (AID F05A4B4E4F58485353, the F0 "ZKNOX" prefix followed by "HSS"),
with commands under CLA 80 and no dependency on the Keycard applet. It loads next to the Keycard package and is
removed without touching it.

Consequences. No PIN and no secure channel: whoever holds the card signs. This is a dev build. For the tunnel the
signer has to move behind the PIN of the Keycard applet, or get its own.

## ADR-002: HSS 5/5 with W = 2 and SHA-256/192

Decision. Two levels of LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W2: 1024 signatures, 52-byte public key, 5212-byte
signature. The parameter sets are those of SP 800-208 and RFC 9858. SP 800-208 section 4 asks for the same hash at
every level and allows different LMS and LM-OTS sets per level; both levels are the same here.

Why. Of the SP 800-208 sets with 1024 signatures this one signs fastest on the card (101 chains of at most 3
steps): about 255 hash calls per signature against about 435 for W = 4. The price is the signature, 5212 bytes
against 2812. Two trees of 32 leaves keep the key generation at 64 leaves, where one tree of 1024 leaves would take 16
times longer.

## ADR-003: key generation in 128 steps asked by the host

Context. The key generation takes more than a minute and the console has to show its progress. A card only answers
commands; it cannot send a message while it computes.

Decision. `KEYGEN` opens a job and each `STEP` runs 1/128 of it and answers `k/128`. 64 leaves in 128 steps is half
a leaf per step; a leaf has 101 chains, so a step is 51 chains then 50, which also carry the leaf hash and its
ancestors. The signature of the bottom tree by the top tree (253 hash calls on average, about one more step of
work) is done in the last step, so that the count stays at 128. The next bottom tree uses the same job: 64 steps.

`STEP` with P1 = n runs at most n chains instead, the tree signature included. On a contact reader a step of 0.6 to
0.7 s is fine. Over NFC from Android, fido-shell measured that an exchange is cut after about 0.1 s of interpreted
code (its ADR-011): the tunnel will use the chain budget.

## ADR-004: the trees and the tree signature stay on the card

Decision. The card keeps the 63 nodes of both trees (3024 bytes) and the signature of the bottom tree by the top
tree with the bottom public key (2632 bytes). With the secrets (80 bytes) and the open signature (53 bytes) this is
5.8 KB. The host keeps nothing: a signature is read whole from the card.

Why. All of these are public and could live on the host, which would leave about 150 bytes on the card. That makes
the card depend on a host file, and it is not needed to measure the card. The tool already reads the tree signature
once per bottom tree only.

## ADR-005: random values from the card, test keys apart

Decision. I and SEED of each tree and C of each signature come from `RandomData` (ALG_SECURE_RANDOM, the generator
the Keycard applet uses). SP 800-208 section 6 asks for a separate I and SEED from a random generator for each LMS
tree, and for a random C. The one-time keys are derived from SEED as in RFC 8554 Appendix A.

An instance installed with parameter 54 also takes a test key (`KEYGEN` P1 = 1 with a 32-byte seed). For such a key
every random value is SHA-256(seed || label || index), with a label per use and the tree or signature number as
index. The card is then a function of the seed and can be compared byte for byte with `ref/hss_ref.py`. The values
do not depend on the order of the draws, so a job cut by a reset gives the same key.

Consequences. Test mode is fixed at installation; an instance without it refuses test keys (6982). STATUS shows
whether the current key is a test key.

## ADR-006: the counter moves before anything is computed

Decision. `SIGN` writes in one transaction the number of the signature, C, the hash to sign with its checksum and
the counter plus one. The chain values are computed afterwards, from this record, each time `SIGNATURE` is read;
`SIGNATURE` first checks that the counter is the recorded number plus one.

Why. The counter is what keeps a one-time key from signing two messages. Moved first, a power loss can only lose a
leaf. Recomputing the chains at each read costs nothing more than computing them once, and avoids writing 2.4 KB
per signature to flash; it also gives reads of 10 chains that the tunnel can cut smaller.

The same rule holds for the top tree. Leaf t of the top tree signs the public key of bottom tree t only: the
secrets of that tree are stored in a transaction before its first leaf, and the C of the tree signature is stored
before its first chain. A job that is cut starts again from these stored values and signs the same hash.

The record of the last signature belongs to its bottom tree: the first `STEP` of the next tree drops it, in the
transaction that replaces the secrets.

## ADR-007: a cut leaf starts again

Decision. Finished leaves and their ancestors are in persistent memory, with the number of leaves done. The chain
reached inside a leaf and the running hash of its chain ends are in RAM cleared on deselect. After a reset or a
deselection the leaf starts again at its first chain; at most one leaf of work is lost (1.2 to 1.4 s estimated).

The running hash object is reset once per selection, before the first leaf, since a cut leaf may have left it half
fed. `MessageDigest.reset` is priced 8 ms by JCAlgTest on this chip, so it is not called at each leaf: `doFinal`
already leaves the object clean.

## ADR-008: one hash call per chain step, in place

Decision. The hash input of a chain step, I (16) || q (4) || i (2) || j (1) || value (24), is 47 bytes: one SHA-256
block. It is built once per chain in RAM; a step sets j and calls `doFinal` with the output written over the
value. The 8 bytes that SHA-256/192 drops land after the value and are ignored. The secret end of a chain has the
same layout with j = FF and SEED as value.

Why. On the card a step is then one API call and a few bytecodes. `MessageDigest.doFinal` allows input and output
to overlap (Java Card API).

## ADR-009: short APDUs, 240 bytes per exchange, exact Le

Decision. Messages are 1 to 240 bytes, answers at most 240 bytes (10 chain values). The tool sends the exact
length of each answer as Le.

Why. jCardSim refuses a command of 255 data bytes with Le before it reaches the applet (6F00); 240 leaves room in
any APDU buffer. With an exact Le a card in T=0 has no reason to ask for a command again (6Cxx), which keeps one
`STEP` per line of progress whatever the protocol. `KEYGEN` for a random key has no data and receives none, so
that the command has the same shape in T=0 and T=1.

## ADR-010: three implementations and public vectors

Decision. `ref/hss_ref.py` is written from the RFC and shares no code with the applet. It is checked against RFC
8554 test cases 1 and 2, RFC 9858 test case 1 and the NIST ACVP LMS vectors for SHA-256/192, five of which are the
key generation of this applet's tree (LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W2). It then gives the known answers
of the card in test mode. The verifier of the tool (`Lms.java`) is a third implementation, checked on the same
vectors; it verifies every signature read from a card.

The RFC vectors are taken from cisco/hash-sigs (`test_testvector.c`, branch 192), the NIST ones from
usnistgov/ACVP-Server (`gen-val/json-files/LMS-*-1.0/internalProjection.json`).

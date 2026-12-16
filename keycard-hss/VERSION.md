# Versions

## 0.1.0 (2026-12-05)

First version: HSS on a Keycard without the FIDO tunnel, to measure the card.

- Applet `zknox.hss.HssApplet` (package AID F05A4B4E4F58485353, applet AID F05A4B4E4F5848535301): HSS with two
  levels of LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2 (SP 800-208, RFC 9858). 1024 signatures, public key of 52 bytes,
  signature of 5212 bytes, 5.8 KB of persistent memory. Plain APDUs, no PIN.
- Key generation in 128 steps of half a leaf: `KEYGEN` opens the job, each `STEP` answers `k/128`. The signature
  of the bottom tree by the top tree is part of the last step. `STEP` with P1 = n runs at most n chains instead.
- `SIGN` moves the counter in the transaction that records C and the hash to sign; the chain values are computed
  when `SIGNATURE` reads them, 10 per exchange, and can be read again after a reset.
- After 32 signatures, state RENEW: 64 `STEP` build the next bottom tree. After 1024, state EXHAUSTED.
- I and SEED of each tree and C of each signature come from the card's random generator. An instance installed
  with parameter 54 also takes test keys, where these values are SHA-256(seed || label || index).
- `hss.sh`: console tool on a simulated card or through PC/SC (`status`, `keygen` with one line per step, `job`,
  `pubkey`, `sign`, `bench`, `kat`, `check`). Every signature read from a card is verified by the tool. `kat` loads
  the test key of the reference and compares the public key and the first two signatures byte for byte.
- `ref/hss_ref.py`: independent reference, checked against RFC 8554, RFC 9858 and NIST ACVP vectors
  (`vectors/`), with the model of the card in test mode.
- `test.sh`: the reference against the vectors, then 37 checks on simulated cards. The applet gives the bytes of
  the reference for the public key and the 1024 signatures of a key (six compared in full, all of them by their
  SHA-256), and each one verifies; key generations cut by card resets, run by exchanges of 7 chains or replaced
  half way end on the same key.
- `cap.sh`: CAP file for Java Card 3.0.5 (4068 bytes of components, no error or warning from the converter).
- Not run on a card. Estimates for a JCOP4: key generation 76 to 89 s, a step 0.6 to 0.7 s, a signature 0.72 to
  0.85 s without transport, the next bottom tree 39 to 45 s.

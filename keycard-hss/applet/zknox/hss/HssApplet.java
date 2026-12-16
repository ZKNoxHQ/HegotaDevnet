package zknox.hss;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.MessageDigest;
import javacard.security.RandomData;

/**
 * HSS signer (RFC 8554, RFC 9858, NIST SP 800-208): two levels of LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W2.
 * 1024 signatures per key, 52-byte public key, 5212-byte signature. The hash is SHA-256/192: SHA-256, first 24
 * bytes.
 *
 * Commands (CLA 80, short APDUs, no secure channel and no PIN in this version):
 *
 *   10 STATUS          -> version, state, q, phase, job done (2), job total (2), flags, free memory (3 x 2)
 *   20 KEYGEN          P1 = 0: random key. P1 = 1: test key, data = 32-byte seed (instance installed with
 *                      parameter 54 only). P2 = A5 to replace a key. Draws the top tree secrets and opens the job.
 *   21 STEP            P1 = 0: runs the job up to the next 1/128 of a key generation (half a leaf). P1 = n: runs
 *                      at most n Winternitz chains. -> job (1: key generation, 2: next bottom tree), done (2),
 *                      total (2), state. A key generation is 128 STEP with P1 = 0, the next bottom tree 64.
 *   22 PUBKEY          -> HSS public key (52 bytes)
 *   30 SIGN            data = message (1 to 240 bytes) -> start of the bottom LMS signature (leaf, LM-OTS type, C:
 *                      32 bytes), then the number q of this signature (2)
 *   31 SIGNATURE       P1 = 0 to 10: the 101 chain values of the signature opened by SIGN, 10 per call; the last
 *                      call also brings the LMS type and the authentication path. P1 = FF: the answer of SIGN again.
 *   32 TREE SIGNATURE  P1 = 0 to 10: Nspk, the signature of the bottom tree by the top tree and the bottom public
 *                      key (2632 bytes, 240 per call). It changes every 32 signatures.
 *
 * HSS signature = TREE SIGNATURE (2632) || answer of SIGN without q (32) || SIGNATURE 0 to 10 (2548).
 *
 * The key generation computes 64 leaves (32 of the top tree, 32 of the first bottom tree), each one 101 chains of
 * 4 hash calls, then signs the bottom tree with leaf 0 of the top tree. It is cut in 128 steps of half a leaf (51
 * then 50 chains); the last step carries the signature of the bottom tree. A leaf that is cut by a reset or a
 * deselection starts again; finished leaves are kept.
 *
 * The counter q moves in the transaction that records C and the hash to sign, before any chain value is computed:
 * a leaf is never used for two messages, and SIGNATURE can be read again after a power loss. After 32 signatures
 * the bottom tree is used up: the state is RENEW and 64 STEP build the next one (the last signature stays readable
 * until the first of these STEP).
 *
 * I and SEED of every tree and C of every signature come from the card's random generator (SP 800-208 section
 * 6). In test mode they are SHA-256(seed || label || index) instead, so that the card can be compared byte for byte
 * with ref/hss_ref.py.
 */
public class HssApplet extends Applet {
  static final byte VERSION = 1;

  static final byte CLA_HSS = (byte) 0x80;
  static final byte INS_STATUS = 0x10;
  static final byte INS_KEYGEN = 0x20;
  static final byte INS_STEP = 0x21;
  static final byte INS_PUBKEY = 0x22;
  static final byte INS_SIGN = 0x30;
  static final byte INS_SIGNATURE = 0x31;
  static final byte INS_TREE_SIGNATURE = 0x32;

  static final short SW_STATE = ISO7816.SW_CONDITIONS_NOT_SATISFIED;
  static final short SW_NOT_TEST_MODE = ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED;

  static final byte ST_EMPTY = 0;
  static final byte ST_KEYGEN = 1;
  static final byte ST_READY = 2;
  static final byte ST_RENEW = 3;
  static final byte ST_EXHAUSTED = 4;

  // Phases of a job. A key generation runs 0 to 4, the next bottom tree 1 to 4.
  static final byte PH_TOP_LEAVES = 0;
  static final byte PH_BOTTOM_SECRETS = 1;
  static final byte PH_BOTTOM_LEAVES = 2;
  static final byte PH_TREE_SIG_HEADER = 3;
  static final byte PH_TREE_SIG_CHAINS = 4;

  static final short N = 24;                 // hash length
  static final short P = 101;                // Winternitz chains per one-time signature
  static final short CHAIN_STEPS = 3;        // 2^w - 1
  static final short HALF = 51;              // chains of the first half of a leaf
  static final short LEAVES = 32;            // 2^h
  static final short MAX_Q = 1024;
  static final short MAX_MESSAGE = 240;      // fits any APDU buffer with its header and Le
  static final short NODES_LEN = 1512;       // 63 nodes of one tree, node r at (r - 1) * N
  static final byte LMS_TYPE = 0x0A;         // LMS_SHA256_M24_H5
  static final byte OTS_TYPE = 0x06;         // LMOTS_SHA256_N24_W2
  static final short D_PBLC = (short) 0x8080;
  static final short D_MESG = (short) 0x8181;
  static final short D_LEAF = (short) 0x8282;
  static final short D_INTR = (short) 0x8383;

  // sec: I (16) and SEED (24) of the top tree, then of the bottom tree
  static final short SEC_TREE = 40;
  static final short SEC_SEED = 16;

  // tsig: what a signature carries before the bottom LMS signature
  static final short TS_Q = 4;
  static final short TS_OTS = 8;
  static final short TS_C = 12;
  static final short TS_Y = 36;
  static final short TS_LMS = 2460;
  static final short TS_PATH = 2464;
  static final short TS_PUB = 2584;
  static final short TS_LEN = 2632;
  static final short CHUNK = 240;

  // ctx: the signature opened by SIGN
  static final short CTX_Q = 0;
  static final short CTX_C = 2;
  static final short CTX_QC = 26;
  static final short CTX_VALID = 52;
  static final short CTX_LEN = 53;

  // ram: hash input I (16) | q or r (4) | i or D (2) | j (1) | value (24, 32 written), then scratch
  static final short W_Q = 16;
  static final short W_D = 20;
  static final short W_J = 22;
  static final short W_V = 23;
  static final short W_IN = 47;
  static final short S_C = 64;               // C (24), followed by the hash and its checksum (26, 32 written)
  static final short S_QC = 88;
  static final short RAM_LEN = 120;

  // idx: chain reached in the current leaf or tree signature, and whether mdK was reset in this selection
  static final short IDX_CHAIN = 0;
  static final short IDX_MDK = 1;

  // Labels of the random values (test mode: SHA-256(seed || label || u16 index))
  static final byte RND_TOP_I = 0;
  static final byte RND_TOP_SEED = 1;
  static final byte RND_BOTTOM_I = 2;
  static final byte RND_BOTTOM_SEED = 3;
  static final byte RND_TREE_SIG_C = 4;
  static final byte RND_SIG_C = 5;

  private byte state;
  private byte phase;
  private short jobLeaf;                     // leaves done in the tree under construction
  private short q;                           // number of the next signature, 0 to 1024
  private boolean testKey;                   // the current key comes from a test seed

  private final boolean testMode;
  private final byte[] sec;
  private final byte[] nodes;
  private final byte[] tsig;
  private final byte[] ctx;
  private final byte[] testSeed;
  private final byte[] ram;
  private final short[] idx;
  private final MessageDigest md;
  private final MessageDigest mdK;           // running hash of the chain ends of a leaf
  private final RandomData rng;

  public static void install(byte[] bArray, short bOffset, byte bLength) {
    new HssApplet(bArray, bOffset, bLength);
  }

  private HssApplet(byte[] bArray, short bOffset, byte bLength) {
    // install data: LV instance AID, LV privileges, LV applet parameters (54 = test mode)
    short end = (short) (bOffset + (short) (bLength & 0xFF));
    short aidLen = (short) (bArray[bOffset] & 0xFF);
    short off = (short) (bOffset + 1 + aidLen);
    boolean test = false;
    if (off < end) {
      off += (short) (1 + (short) (bArray[off] & 0xFF));
      if ((short) (off + 1) < end && bArray[off] != 0) {
        test = bArray[(short) (off + 1)] == (byte) 0x54;
      }
    }
    testMode = test;

    sec = new byte[(short) (2 * SEC_TREE)];
    nodes = new byte[(short) (2 * NODES_LEN)];
    tsig = new byte[TS_LEN];
    ctx = new byte[CTX_LEN];
    testSeed = new byte[32];
    ram = JCSystem.makeTransientByteArray(RAM_LEN, JCSystem.CLEAR_ON_DESELECT);
    idx = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
    md = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
    mdK = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
    rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
    state = ST_EMPTY;

    if (aidLen == 0) {
      register();
    } else {
      register(bArray, (short) (bOffset + 1), (byte) aidLen);
    }
  }

  public void process(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    if (selectingApplet()) {
      status(apdu);
      return;
    }
    if (buf[ISO7816.OFFSET_CLA] != CLA_HSS) {
      ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
    }
    switch (buf[ISO7816.OFFSET_INS]) {
      case INS_STATUS:
        status(apdu);
        break;
      case INS_KEYGEN:
        keygen(apdu);
        break;
      case INS_STEP:
        step(apdu);
        break;
      case INS_PUBKEY:
        publicKey(apdu);
        break;
      case INS_SIGN:
        sign(apdu);
        break;
      case INS_SIGNATURE:
        signature(apdu);
        break;
      case INS_TREE_SIGNATURE:
        treeSignature(apdu);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }

  // ------------------------------------------------------------------------------------------------ commands

  private void status(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    buf[0] = VERSION;
    buf[1] = state;
    Util.setShort(buf, (short) 2, q);
    buf[4] = phase;
    Util.setShort(buf, (short) 5, jobDone());
    Util.setShort(buf, (short) 7, jobTotal());
    buf[9] = (byte) ((testMode ? 1 : 0) | (ctx[CTX_VALID] == 1 ? 2 : 0) | (testKey ? 4 : 0));
    Util.setShort(buf, (short) 10, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
    Util.setShort(buf, (short) 12, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
    Util.setShort(buf, (short) 14, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
    apdu.setOutgoingAndSend((short) 0, (short) 16);
  }

  private void keygen(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte mode = buf[ISO7816.OFFSET_P1];
    byte confirm = buf[ISO7816.OFFSET_P2];
    if (mode != 0 && mode != 1) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }
    if (mode == 1 && !testMode) {
      ISOException.throwIt(SW_NOT_TEST_MODE);
    }
    // a random key is asked without data: nothing is received, so that the command is the same in T=0 and T=1
    if (mode == 1 && apdu.setIncomingAndReceive() != 32) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }
    if (state != ST_EMPTY && confirm != (byte) 0xA5) {
      ISOException.throwIt(SW_STATE);
    }
    // a leaf may be half done: its running hash is dropped at the next leaf
    idx[IDX_CHAIN] = 0;
    idx[IDX_MDK] = 0;

    // The state leaves READY before the test seed changes, so that no signature mixes two keys
    JCSystem.beginTransaction();
    state = ST_EMPTY;
    ctx[CTX_VALID] = 0;
    testKey = mode == 1;
    if (mode == 1) {
      Util.arrayCopy(buf, ISO7816.OFFSET_CDATA, testSeed, (short) 0, (short) 32);
    }
    JCSystem.commitTransaction();

    random(RND_TOP_I, (short) 0, ram, S_C, (short) 16);
    random(RND_TOP_SEED, (short) 0, ram, (short) (S_C + SEC_SEED), N);
    JCSystem.beginTransaction();
    Util.arrayCopy(ram, S_C, sec, (short) 0, SEC_TREE);
    q = 0;
    jobLeaf = 0;
    phase = PH_TOP_LEAVES;
    state = ST_KEYGEN;
    JCSystem.commitTransaction();
    status(apdu);
  }

  private void step(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    if (state != ST_KEYGEN && state != ST_RENEW) {
      ISOException.throwIt(SW_STATE);
    }
    byte job = state;
    short total = jobTotal();
    runJob((short) (buf[ISO7816.OFFSET_P1] & 0xFF));
    buf[0] = (byte) (job == ST_KEYGEN ? 1 : 2);
    Util.setShort(buf, (short) 1, state == ST_READY ? total : jobDone());
    Util.setShort(buf, (short) 3, total);
    buf[5] = state;
    apdu.setOutgoingAndSend((short) 0, (short) 6);
  }

  private void publicKey(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    if (state != ST_READY && state != ST_RENEW && state != ST_EXHAUSTED) {
      ISOException.throwIt(SW_STATE);
    }
    Util.arrayFillNonAtomic(buf, (short) 0, (short) 12, (byte) 0);
    buf[3] = 2;
    buf[7] = LMS_TYPE;
    buf[11] = OTS_TYPE;
    Util.arrayCopyNonAtomic(sec, (short) 0, buf, (short) 12, (short) 16);
    Util.arrayCopyNonAtomic(nodes, (short) 0, buf, (short) 28, N);
    apdu.setOutgoingAndSend((short) 0, (short) 52);
  }

  private void sign(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = apdu.setIncomingAndReceive();
    if (state != ST_READY) {
      ISOException.throwIt(SW_STATE);
    }
    if (len == 0 || len > MAX_MESSAGE || len != (short) (buf[ISO7816.OFFSET_LC] & 0xFF)) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }
    // Q = H(I || u32str(leaf) || D_MESG || C || message), then its checksum
    random(RND_SIG_C, q, ram, S_C, N);
    prefix(SEC_TREE, (short) (q & 31));
    Util.setShort(ram, W_D, D_MESG);
    md.update(ram, (short) 0, W_J);
    md.update(ram, S_C, N);
    md.doFinal(buf, ISO7816.OFFSET_CDATA, len, ram, S_QC);
    checksum(ram, S_QC);

    // The leaf is spent here, with what is needed to give the signature again
    JCSystem.beginTransaction();
    Util.setShort(ctx, CTX_Q, q);
    Util.arrayCopy(ram, S_C, ctx, CTX_C, (short) 50);
    ctx[CTX_VALID] = 1;
    q++;
    if ((short) (q & 31) == 0) {
      if (q == MAX_Q) {
        state = ST_EXHAUSTED;
      } else {
        state = ST_RENEW;
        phase = PH_BOTTOM_SECRETS;
        jobLeaf = 0;
      }
    }
    JCSystem.commitTransaction();
    signatureStart(apdu);
  }

  private void signature(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short k = (short) (buf[ISO7816.OFFSET_P1] & 0xFF);
    if (ctx[CTX_VALID] != 1 || !treeReadable()) {
      ISOException.throwIt(SW_STATE);
    }
    short sq = Util.getShort(ctx, CTX_Q);
    if ((short) (sq + 1) != q) {
      // the counter did not move with the context: nothing is computed
      ISOException.throwIt(SW_STATE);
    }
    if (k == 0xFF) {
      signatureStart(apdu);
      return;
    }
    if (k > 10) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }
    short leaf = (short) (sq & 31);
    prefix(SEC_TREE, leaf);
    short i = (short) (k * 10);
    short last = (short) (i + 10);
    if (last > P) {
      last = P;
    }
    short out = 0;
    for (; i < last; i++) {
      chain((short) (SEC_TREE + SEC_SEED), i, digit(ctx, CTX_QC, i));
      Util.arrayCopyNonAtomic(ram, W_V, buf, out, N);
      out += N;
    }
    if (k == 10) {
      out = typeAndPath(buf, out, NODES_LEN, leaf);
    }
    apdu.setOutgoingAndSend((short) 0, out);
  }

  private void treeSignature(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short k = (short) (buf[ISO7816.OFFSET_P1] & 0xFF);
    if (!treeReadable()) {
      ISOException.throwIt(SW_STATE);
    }
    if (k > 10) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }
    short off = (short) (k * CHUNK);
    short len = (short) (TS_LEN - off);
    if (len > CHUNK) {
      len = CHUNK;
    }
    Util.arrayCopyNonAtomic(tsig, off, buf, (short) 0, len);
    apdu.setOutgoingAndSend((short) 0, len);
  }

  /** u32str(leaf) || u32str(LM-OTS type) || C of the open signature, then its number. */
  private void signatureStart(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short sq = Util.getShort(ctx, CTX_Q);
    Util.arrayFillNonAtomic(buf, (short) 0, (short) 8, (byte) 0);
    buf[3] = (byte) (sq & 31);
    buf[7] = OTS_TYPE;
    Util.arrayCopyNonAtomic(ctx, CTX_C, buf, (short) 8, N);
    Util.setShort(buf, (short) 32, sq);
    apdu.setOutgoingAndSend((short) 0, (short) 34);
  }

  // ------------------------------------------------------------------------------------------------ the job

  /** Half leaves done, out of jobTotal(). The tree signature that ends a job is part of its last step. */
  private short jobDone() {
    if (state != ST_KEYGEN && state != ST_RENEW) {
      return 0;
    }
    short total = jobTotal();
    short done;
    if (phase == PH_TOP_LEAVES || phase == PH_BOTTOM_LEAVES) {
      done = (short) (2 * jobLeaf);
      if (idx[IDX_CHAIN] >= HALF) {
        done++;
      }
      if (phase == PH_BOTTOM_LEAVES && state == ST_KEYGEN) {
        done += (short) (2 * LEAVES);
      }
    } else if (phase == PH_BOTTOM_SECRETS) {
      done = (short) (state == ST_KEYGEN ? 2 * LEAVES : 0);
    } else {
      done = total;
    }
    return done >= total ? (short) (total - 1) : done;
  }

  private short jobTotal() {
    if (state == ST_KEYGEN) {
      return (short) (4 * LEAVES);
    }
    return state == ST_RENEW ? (short) (2 * LEAVES) : 0;
  }

  /**
   * Runs the job: at most budget chains, or with budget 0 up to the next half leaf. The tree signature follows the
   * last leaf in the same call when budget is 0.
   */
  private void runJob(short budget) {
    boolean marks = budget == 0;
    if (marks) {
      budget = 32767;
    }
    while (budget > 0 && (state == ST_KEYGEN || state == ST_RENEW)) {
      short ci = idx[IDX_CHAIN];
      switch (phase) {
        case PH_BOTTOM_SECRETS:
          bottomSecrets();
          break;
        case PH_TREE_SIG_HEADER:
          treeSigHeader();
          break;
        case PH_TREE_SIG_CHAINS:
          treeSigChain(ci);
          budget--;
          break;
        default:
          leafChain(ci);
          budget--;
          ci = idx[IDX_CHAIN];
          if (marks && (ci == HALF || (ci == 0 && phase != PH_TREE_SIG_HEADER))) {
            return;
          }
      }
    }
  }

  /** One chain of the current leaf, taken to its end; the leaf and its ancestors when it is the last one. */
  private void leafChain(short ci) {
    short tree = (short) (phase == PH_TOP_LEAVES ? 0 : SEC_TREE);
    prefix(tree, jobLeaf);
    if (ci == 0) {
      if (idx[IDX_MDK] == 0) {
        mdK.reset();
        idx[IDX_MDK] = 1;
      }
      // K = H(I || u32str(q) || D_PBLC || y[0] || ... || y[p-1])
      Util.setShort(ram, W_D, D_PBLC);
      mdK.update(ram, (short) 0, W_J);
    }
    chain((short) (tree + SEC_SEED), ci, CHAIN_STEPS);
    ci++;
    if (ci < P) {
      mdK.update(ram, W_V, N);
      idx[IDX_CHAIN] = ci;
      return;
    }
    mdK.doFinal(ram, W_V, N, ram, W_J);
    storeLeaf(phase == PH_TOP_LEAVES ? (short) 0 : NODES_LEN, jobLeaf);
    idx[IDX_CHAIN] = 0;
    if (jobLeaf == (short) (LEAVES - 1)) {
      JCSystem.beginTransaction();
      jobLeaf = 0;
      phase = phase == PH_TOP_LEAVES ? PH_BOTTOM_SECRETS : PH_TREE_SIG_HEADER;
      JCSystem.commitTransaction();
    } else {
      jobLeaf++;
    }
  }

  /** T[r] = H(I || u32str(r) || D_LEAF || K) with K at ram[W_J], then every ancestor whose two children exist. */
  private void storeLeaf(short base, short leaf) {
    short r = (short) (LEAVES + leaf);
    Util.setShort(ram, (short) (W_Q + 2), r);
    Util.setShort(ram, W_D, D_LEAF);
    md.doFinal(ram, (short) 0, (short) (W_J + N), ram, W_V);
    Util.arrayCopyNonAtomic(ram, W_V, nodes, (short) (base + (short) ((short) (r - 1) * N)), N);
    while ((short) (r & 1) != 0 && r > 1) {
      r >>= 1;
      // T[r] = H(I || u32str(r) || D_INTR || T[2r] || T[2r+1]): the two children are next to each other
      Util.setShort(ram, (short) (W_Q + 2), r);
      Util.setShort(ram, W_D, D_INTR);
      md.update(ram, (short) 0, W_J);
      md.doFinal(nodes, (short) (base + (short) ((short) ((short) (2 * r) - 1) * N)), (short) (2 * N), ram, W_V);
      Util.arrayCopyNonAtomic(ram, W_V, nodes, (short) (base + (short) ((short) (r - 1) * N)), N);
    }
  }

  /** I and SEED of the bottom tree that serves signatures q to q + 31. The previous bottom tree ends here. */
  private void bottomSecrets() {
    short t = (short) (q >> 5);
    random(RND_BOTTOM_I, t, ram, S_C, (short) 16);
    random(RND_BOTTOM_SEED, t, ram, (short) (S_C + SEC_SEED), N);
    JCSystem.beginTransaction();
    ctx[CTX_VALID] = 0;
    Util.arrayCopy(ram, S_C, sec, SEC_TREE, SEC_TREE);
    jobLeaf = 0;
    phase = PH_BOTTOM_LEAVES;
    JCSystem.commitTransaction();
    idx[IDX_CHAIN] = 0;
  }

  /** Everything of the tree signature but the chain values. C is drawn once: the phase moves after it is written. */
  private void treeSigHeader() {
    short t = (short) (q >> 5);
    Util.arrayFillNonAtomic(tsig, (short) 0, TS_C, (byte) 0);
    tsig[3] = 1;
    Util.setShort(tsig, (short) (TS_Q + 2), t);
    tsig[(short) (TS_OTS + 3)] = OTS_TYPE;
    random(RND_TREE_SIG_C, t, ram, S_C, N);
    Util.arrayCopyNonAtomic(ram, S_C, tsig, TS_C, N);
    typeAndPath(tsig, TS_LMS, (short) 0, t);
    // the public key of the bottom tree, which is the message signed by the top tree
    Util.arrayFillNonAtomic(tsig, TS_PUB, (short) 8, (byte) 0);
    tsig[(short) (TS_PUB + 3)] = LMS_TYPE;
    tsig[(short) (TS_PUB + 7)] = OTS_TYPE;
    Util.arrayCopyNonAtomic(sec, SEC_TREE, tsig, (short) (TS_PUB + 8), (short) 16);
    Util.arrayCopyNonAtomic(nodes, NODES_LEN, tsig, (short) (TS_PUB + 24), N);
    idx[IDX_CHAIN] = 0;
    phase = PH_TREE_SIG_CHAINS;
  }

  /** One chain value of the signature of the bottom public key by leaf q / 32 of the top tree. */
  private void treeSigChain(short ci) {
    short t = (short) (q >> 5);
    prefix((short) 0, t);
    if (ci == 0) {
      Util.setShort(ram, W_D, D_MESG);
      md.update(ram, (short) 0, W_J);
      md.update(tsig, TS_C, N);
      md.doFinal(tsig, TS_PUB, (short) (TS_LEN - TS_PUB), ram, S_QC);
      checksum(ram, S_QC);
    }
    chain(SEC_SEED, ci, digit(ram, S_QC, ci));
    Util.arrayCopyNonAtomic(ram, W_V, tsig, (short) (TS_Y + (short) (ci * N)), N);
    ci++;
    if (ci < P) {
      idx[IDX_CHAIN] = ci;
      return;
    }
    idx[IDX_CHAIN] = 0;
    JCSystem.beginTransaction();
    phase = PH_TOP_LEAVES;
    state = ST_READY;
    JCSystem.commitTransaction();
  }

  // ------------------------------------------------------------------------------------------------ helpers

  /** The bottom tree, its signature and the open signature belong together until the next tree is started. */
  private boolean treeReadable() {
    return state == ST_READY || state == ST_EXHAUSTED || (state == ST_RENEW && phase == PH_BOTTOM_SECRETS);
  }

  /** I of the tree and u32str(leaf) at the start of the hash input. */
  private void prefix(short tree, short leaf) {
    Util.arrayCopyNonAtomic(sec, tree, ram, (short) 0, (short) 16);
    Util.setShort(ram, W_Q, (short) 0);
    Util.setShort(ram, (short) (W_Q + 2), leaf);
  }

  /**
   * Chain i of the leaf set by prefix, after the given number of steps, at ram[W_V]. The secret end of the chain is
   * H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED) (RFC 8554 Appendix A), a step is
   * H(I || u32str(q) || u16str(i) || u8str(j) || value). The hash is written over the value: 24 bytes are kept.
   */
  private void chain(short seed, short i, short steps) {
    Util.setShort(ram, W_D, i);
    ram[W_J] = (byte) 0xFF;
    Util.arrayCopyNonAtomic(sec, seed, ram, W_V, N);
    md.doFinal(ram, (short) 0, W_IN, ram, W_V);
    for (short j = 0; j < steps; j++) {
      ram[W_J] = (byte) j;
      md.doFinal(ram, (short) 0, W_IN, ram, W_V);
    }
  }

  /** Digit i (2 bits) of the 26 bytes at s[off]. */
  private static short digit(byte[] s, short off, short i) {
    return (short) ((s[(short) (off + (short) (i >> 2))] >> (short) (6 - (short) ((short) (i & 3) << 1))) & 3);
  }

  /** Checksum of RFC 8554 section 4.4 for w = 2 and n = 24 (ls = 6), written after the 24 bytes at s[off]. */
  private static void checksum(byte[] s, short off) {
    short sum = (short) (12 * N);
    for (short k = 0; k < N; k++) {
      short b = (short) (s[(short) (off + k)] & 0xFF);
      sum -= (short) ((short) (b >> 6) + (short) ((short) (b >> 4) & 3) + (short) ((short) (b >> 2) & 3)
          + (short) (b & 3));
    }
    Util.setShort(s, (short) (off + N), (short) (sum << 6));
  }

  /** u32str(LMS type) and the authentication path of a leaf of the tree at nodes[base]; returns the next offset. */
  private short typeAndPath(byte[] out, short off, short base, short leaf) {
    Util.setShort(out, off, (short) 0);
    Util.setShort(out, (short) (off + 2), LMS_TYPE);
    off += 4;
    short r = (short) (LEAVES + leaf);
    while (r > 1) {
      Util.arrayCopyNonAtomic(nodes, (short) (base + (short) ((short) ((short) (r ^ 1) - 1) * N)), out, off, N);
      off += N;
      r >>= 1;
    }
    return off;
  }

  /** A random value, or SHA-256(test seed || label || u16str(index)) for a test key. Uses ram[W_D..W_V + 31]. */
  private void random(byte label, short index, byte[] out, short off, short len) {
    if (!testKey) {
      rng.generateData(out, off, len);
      return;
    }
    ram[W_D] = label;
    Util.setShort(ram, (short) (W_D + 1), index);
    md.update(testSeed, (short) 0, (short) 32);
    md.doFinal(ram, W_D, (short) 3, ram, W_V);
    Util.arrayCopyNonAtomic(ram, W_V, out, off, len);
  }
}

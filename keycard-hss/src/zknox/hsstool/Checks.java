package zknox.hsstool;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Checks on simulated cards: the host verifier against the RFC and NIST vectors, then the applet in test mode byte
 * for byte against the known answers of ref/hss_ref.py over the 1024 signatures of a key, interrupted jobs, refusals,
 * and a card with a random key.
 */
final class Checks {
  private Checks() {}

  private static int passed;
  private static int failed;

  private static void check(boolean ok, String text) {
    if (ok) {
      passed++;
    } else {
      failed++;
    }
    System.out.println((ok ? "ok     " : "FAILED ") + text);
  }

  private static int swOf(Runnable r) {
    try {
      r.run();
      return 0x9000;
    } catch (Card.SwException e) {
      return e.sw;
    }
  }

  static boolean run(Path vectors, Path randomOut) throws Exception {
    hostVectors(vectors);

    List<Map<String, String>> kat = Lms.records(vectors.resolve("card_kat.txt"));
    byte[] seed = Lms.unhex(kat.get(0).get("seed"));
    byte[] katPub = Lms.unhex(kat.get(0).get("public_key"));
    Map<Integer, byte[][]> cases = new HashMap<>();
    for (Map<String, String> r : kat.subList(1, kat.size())) {
      cases.put(Integer.parseInt(r.get("q")), new byte[][] {Lms.unhex(r.get("message")), Lms.unhex(r.get("signature"))});
    }

    wholeKey(seed, katPub, cases, kat.get(0).get("all_signatures_sha256"));
    interruptedJobs(seed, katPub, cases.get(0));
    randomKey(seed, randomOut);

    System.out.println(passed + " checks passed" + (failed == 0 ? "" : ", " + failed + " FAILED"));
    return failed == 0;
  }

  // ------------------------------------------------------------------------------------------ host verifier

  private static void hostVectors(Path vectors) throws Exception {
    int valid = 0;
    int rejected = 0;
    boolean all = true;
    for (Map<String, String> r : Lms.records(vectors.resolve("verify.txt"))) {
      byte[] pub = Lms.unhex(r.get("public_key"));
      byte[] msg = Lms.unhex(r.get("message"));
      byte[] sig = Lms.unhex(r.get("signature"));
      boolean hss = r.get("kind").equals("hss");
      boolean got = hss ? Lms.hssVerify(pub, msg, sig) : Lms.lmsVerify(pub, msg, sig);
      boolean want = r.get("valid").equals("true");
      if (got != want) {
        all = false;
        check(false, "host verifier: " + r.get("name"));
      }
      if (got) {
        valid++;
        byte[] bad = sig.clone();
        bad[bad.length / 2] ^= 1;
        if (hss ? Lms.hssVerify(pub, msg, bad) : Lms.lmsVerify(pub, msg, bad)) {
          all = false;
          check(false, "host verifier: a flipped bit accepted in " + r.get("name"));
        }
      } else {
        rejected++;
      }
    }
    check(all, "host verifier: RFC 8554, RFC 9858 and NIST ACVP signatures (" + valid + " valid, " + rejected
        + " to reject, one flipped bit rejected in each valid one)");
    int keys = 0;
    all = true;
    for (Map<String, String> r : Lms.records(vectors.resolve("keygen.txt"))) {
      byte[] pub = Lms.lmsPublicKey(Integer.parseInt(r.get("lms")), Integer.parseInt(r.get("ots")),
          Lms.unhex(r.get("i")), Lms.unhex(r.get("seed")));
      all &= Lms.hex(pub).equals(r.get("public_key").toLowerCase());
      keys++;
    }
    check(all, "host key generation: " + keys + " NIST ACVP public keys from I and SEED");
  }

  // ------------------------------------------------------------------------------------------ a whole key

  private static void wholeKey(byte[] seed, byte[] katPub, Map<Integer, byte[][]> cases, String allDigest)
      throws Exception {
    java.security.MessageDigest every = java.security.MessageDigest.getInstance("SHA-256");
    Card card = Card.simulator(true);
    Card.Status s = card.status();
    check(s.version == 1 && s.state == Card.ST_EMPTY && s.testMode && s.q == 0, "new card: version 1, EMPTY, test mode");
    System.out.printf("       free: persistent %s B, RAM %d B (cleared on deselect), %d B (cleared on reset)%n",
        s.freePersistent == 32767 ? ">= 32767" : String.valueOf(s.freePersistent), s.freeDeselect, s.freeReset);
    check(swOf(() -> card.step(0)) == 0x6985 && swOf(card::publicKey) == 0x6985
        && swOf(() -> card.sign(new byte[] {1})) == 0x6985 && swOf(card::readOpenSignature) == 0x6985
        && swOf(card::readTreeSignature) == 0x6985, "card without key: STEP, PUBKEY, SIGN, SIGNATURE, TREE SIGNATURE refused");
    check(swOf(() -> card.keygen(new byte[31], false)) == 0x6700, "KEYGEN with a 31-byte test seed refused");

    // key generation: 128 steps, each one answers its number
    s = card.keygen(seed, false);
    check(s.state == Card.ST_KEYGEN && s.jobDone == 0 && s.jobTotal == 128 && s.testKey, "KEYGEN: job of 128 steps opened");
    check(swOf(card::publicKey) == 0x6985 && swOf(() -> card.sign(new byte[] {1})) == 0x6985,
        "during the key generation: PUBKEY and SIGN refused");
    boolean order = true;
    int steps = 0;
    Card.Step st;
    do {
      st = card.step(0);
      steps++;
      order &= st.job == 1 && st.done == steps && st.total == 128 && (st.state == Card.ST_READY) == (steps == 128);
    } while (st.state != Card.ST_READY && steps < 200);
    check(order && steps == 128, "key generation: 128 STEP, each one answers k/128, READY at the last one");
    check(Arrays.equals(card.publicKey(), katPub), "public key = reference (52 bytes)");
    check(swOf(() -> card.keygen(seed, false)) == 0x6985, "KEYGEN on a card with a key, without P2 = A5: refused");
    check(swOf(() -> card.step(0)) == 0x6985, "STEP without job: refused");
    check(swOf(card::readOpenSignature) == 0x6985, "SIGNATURE before any SIGN: refused");
    check(swOf(() -> card.sign(new byte[241])) == 0x6700 && card.status().q == 0,
        "SIGN with a message of 241 bytes: refused, no leaf spent");

    // the 1024 signatures, with the reference bytes where the reference file has them
    boolean allValid = true;
    boolean allKat = true;
    int katSeen = 0;
    int renewals = 0;
    boolean renewOrder = true;
    for (int q = 0; q < 1024; q++) {
      s = card.status();
      if (s.state == Card.ST_RENEW) {
        if (q == 32) {
          check(s.openSignature && Arrays.equals(lastBottom(cases.get(31)[1]), card.readOpenSignature())
              && card.readTreeSignature().length == Card.TREE_SIGNATURE_LEN && swOf(() -> card.sign(new byte[] {1})) == 0x6985,
              "after signature 31: RENEW, SIGN refused, signature 31 and its tree signature still readable");
        }
        int n = 0;
        do {
          st = card.step(0);
          n++;
          renewOrder &= st.job == 2 && st.done == n && st.total == 64;
          if (q == 32 && n == 1) {
            check(swOf(card::readOpenSignature) == 0x6985 && swOf(card::readTreeSignature) == 0x6985,
                "next bottom tree started: the previous signature and tree signature are no longer served");
          }
        } while (st.state != Card.ST_READY && n < 100);
        renewOrder &= n == 64;
        renewals++;
      }
      byte[][] c = cases.get(q);
      byte[] msg = c != null ? c[0] : ("message " + q).getBytes(StandardCharsets.UTF_8);
      byte[] sig = card.sign(msg);
      boolean valid = card.lastQ == q && sig.length == Card.SIGNATURE_LEN && Lms.hssVerify(katPub, msg, sig);
      allValid &= valid;
      every.update(sig);
      if (c != null) {
        boolean same = Arrays.equals(sig, c[1]);
        allKat &= same;
        katSeen++;
        check(same && valid, "signature " + q + " = reference (5212 bytes), valid for the host verifier");
      }
      if (q == 1) {
        byte[] before = lastBottom(sig);
        card.reset();
        s = card.status();
        check(s.q == 2 && s.openSignature && Arrays.equals(card.readOpenSignature(), before),
            "card reset after SIGN: the same signature is read again, the counter did not move");
        check(swOf(() -> card.signatureChunk(11)) == 0x6A86 && swOf(() -> card.treeSignatureChunk(11)) == 0x6A86,
            "SIGNATURE and TREE SIGNATURE with P1 = 11: refused");
      }
    }
    check(allValid, "1024 signatures in order, each one valid for the host verifier");
    check(allKat && katSeen == cases.size() && Lms.hex(every.digest()).equals(allDigest),
        "the 1024 signatures = reference (SHA-256 of all of them), " + katSeen + " of them compared in full");
    check(renewOrder && renewals == 31, "31 next bottom trees, 64 STEP each, each one answers k/64");
    s = card.status();
    check(s.state == Card.ST_EXHAUSTED && s.q == 1024 && swOf(() -> card.sign(new byte[] {1})) == 0x6985,
        "after signature 1023: EXHAUSTED, SIGN refused");
    check(Arrays.equals(card.readOpenSignature(), lastBottom(cases.get(1023)[1])) && Arrays.equals(card.publicKey(), katPub),
        "exhausted key: last signature and public key still readable");
  }

  /** The bottom LMS signature (last 2580 bytes) of an HSS signature of the card. */
  private static byte[] lastBottom(byte[] sig) {
    return Arrays.copyOfRange(sig, Card.TREE_SIGNATURE_LEN, sig.length);
  }

  // ------------------------------------------------------------------------------------------ interrupted jobs

  private static void interruptedJobs(byte[] seed, byte[] katPub, byte[][] first) {
    // card resets during the key generation, in leaves of both trees and between two leaves: a cut leaf starts
    // again, the key is the same
    Card a = Card.simulator(true);
    a.keygen(seed, false);
    int steps = 0;
    int inLeaf = 0;
    int between = 0;
    boolean back = true;
    Card.Step st;
    do {
      st = a.step(0);
      steps++;
      if (steps == 1 || steps == 41 || steps == 78 || steps == 101) {
        int before = st.done;
        a.reset();
        Card.Status s = a.status();
        back &= s.state == Card.ST_KEYGEN && s.jobDone == (before & ~1);
        if ((before & 1) != 0) {
          inLeaf++;
        } else {
          between++;
        }
      }
    } while (st.state != Card.ST_READY && steps < 300);
    check(back && inLeaf == 3 && between == 1 && steps == 128 + inLeaf && Arrays.equals(a.publicKey(), katPub)
        && Arrays.equals(a.sign(first[0]), first[1]),
        "key generation with " + inLeaf + " card resets inside a leaf and " + between + " between two leaves: " + steps
        + " STEP, progress goes back to the last whole leaf, same key and signature");

    // by exchanges of 7 chains, with a reset inside the tree signature
    Card b = Card.simulator(true);
    b.keygen(seed, false);
    steps = 0;
    boolean resetDone = false;
    do {
      st = b.step(7);
      steps++;
      if (!resetDone && st.state != Card.ST_READY && b.status().phase == 4) {
        b.step(7);
        b.reset();
        resetDone = true;
      }
    } while (st.state != Card.ST_READY && steps < 2000);
    check(resetDone && Arrays.equals(b.publicKey(), katPub) && Arrays.equals(b.sign(first[0]), first[1]),
        "key generation by exchanges of 7 chains (" + steps + " STEP), reset inside the tree signature: same key and signature");

    // a key generation replaced by another one in the middle of a leaf
    Card c = Card.simulator(true);
    c.keygen(new byte[32], false);
    c.step(0);
    c.step(0);
    c.step(0);
    check(swOf(() -> c.keygen(seed, false)) == 0x6985, "KEYGEN during a key generation, without P2 = A5: refused");
    c.keygen(seed, true);
    while (c.step(0).state != Card.ST_READY) {
      // runs to the end
    }
    check(Arrays.equals(c.publicKey(), katPub) && Arrays.equals(c.sign(first[0]), first[1]),
        "key generation restarted with P2 = A5 in the middle of a leaf: key and signature of the new seed");
  }

  // ------------------------------------------------------------------------------------------ random key

  private static void randomKey(byte[] seed, Path out) throws Exception {
    Card card = Card.simulator(false);
    Card.Status s = card.status();
    check(!s.testMode && swOf(() -> card.keygen(seed, false)) == 0x6982, "instance without test mode: test key refused");
    card.keygen(null, false);
    while (card.step(0).state != Card.ST_READY) {
      // runs to the end
    }
    byte[] pub = card.publicKey();
    check(pub.length == 52 && Lms.hex(pub).startsWith("000000020000000a00000006") && !card.status().testKey,
        "random key: HSS public key, 2 levels, LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W2");
    byte[] msg = "the same message".getBytes(StandardCharsets.UTF_8);
    byte[] s0 = card.sign(msg);
    byte[] s1 = card.sign(msg);
    byte[] s2 = card.sign(msg);
    check(Lms.hssVerify(pub, msg, s0) && Lms.hssVerify(pub, msg, s1) && Lms.hssVerify(pub, msg, s2)
        && !Arrays.equals(lastBottom(s0), lastBottom(s1)) && !Arrays.equals(lastBottom(s1), lastBottom(s2)),
        "random key: 3 signatures of one message, valid and different");
    check(!Lms.hssVerify(pub, "another message".getBytes(StandardCharsets.UTF_8), s0), "random key: another message rejected");
    if (out != null) {
      Files.writeString(out, Lms.hex(pub) + "\n" + Lms.hex(msg) + "\n" + Lms.hex(s2) + "\n");
    }
    card.keygen(null, true);
    while (card.step(0).state != Card.ST_READY) {
      // runs to the end
    }
    check(!Arrays.equals(card.publicKey(), pub) && card.status().q == 0, "KEYGEN with P2 = A5: another key, counter at 0");
  }
}

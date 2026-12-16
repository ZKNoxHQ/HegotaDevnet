package zknox.hsstool;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Console tool for the HSS applet, on the simulator or on a card through PC/SC.
 *
 *   hss.sh [options] command...          commands run in order on the same card
 */
public final class HssTool {
  private HssTool() {}

  static final String USAGE = String.join("\n",
      "usage: ./hss.sh [options] command...",
      "",
      "commands, run in order on the same card:",
      "  status              state of the applet, signatures left, free memory",
      "  keygen              key generation: 128 steps, one line per step (1/128 of the work)",
      "  job                 runs the job the card is waiting for (interrupted key generation, next bottom tree)",
      "  pubkey              HSS public key (52 bytes)",
      "  sign <message>      message: 0x<hex> or text:<text>; signs, reads the 5212 bytes, verifies them here",
      "  bench <n>           n signatures of random 32-byte messages, time of each part",
      "  kat                 test key of vectors/card_kat.txt: key generation, then public key and signatures 0 and 1",
      "                      compared byte for byte with the reference (instance installed with parameter 54)",
      "  check               (simulator) every check of this repository on simulated cards",
      "",
      "options:",
      "  --target sim|pcsc   simulated card (default; it lives as long as this command) or card in a reader",
      "  --reader <text>     PC/SC reader whose name contains this text (default: the first one with a card)",
      "  --force             keygen and kat replace the key of the card",
      "  --test-seed <hex>   keygen with a test key from this 32-byte seed (instance installed with parameter 54);",
      "                      on the simulator this also installs the instance in test mode",
      "  --chains <n>        keygen and job by exchanges of at most n chains instead of 1/128 of a key generation",
      "  --out <file>        sign writes public key, message and signature (hex, one per line) to this file,",
      "                      instead of printing the signature; a relative path starts at this folder",
      "  --vectors <dir>     vectors for check and kat (default: vectors)",
      "  --check-out <file>  check writes a signature made with a random key there, for ref/hss_ref.py verify");

  static final class Options {
    String target = "sim";
    String reader;
    boolean force;
    byte[] testSeed;
    int chains;
    String out;
    String vectors = "vectors";
    String checkOut;
    final List<String> commands = new ArrayList<>();
  }

  public static void main(String[] args) throws Exception {
    Locale.setDefault(Locale.ROOT);
    Options o = new Options();
    try {
      for (int i = 0; i < args.length; i++) {
        switch (args[i]) {
          case "--target": o.target = args[++i]; break;
          case "--reader": o.reader = args[++i]; break;
          case "--force": o.force = true; break;
          case "--test-seed": o.testSeed = Lms.unhex(args[++i]); break;
          case "--chains": o.chains = Integer.parseInt(args[++i]); break;
          case "--out": o.out = args[++i]; break;
          case "--vectors": o.vectors = args[++i]; break;
          case "--check-out": o.checkOut = args[++i]; break;
          case "--help": case "-h": System.out.println(USAGE); return;
          default: o.commands.add(args[i]);
        }
      }
      if (o.commands.isEmpty() || !(o.target.equals("sim") || o.target.equals("pcsc"))
          || (o.testSeed != null && o.testSeed.length != 32) || o.chains < 0 || o.chains > 255) {
        throw new IllegalArgumentException("arguments");
      }
    } catch (RuntimeException e) {
      System.err.println(USAGE);
      System.exit(2);
    }

    if (o.commands.contains("check")) {
      System.exit(Checks.run(Path.of(o.vectors), o.checkOut == null ? null : Path.of(o.checkOut)) ? 0 : 1);
    }

    Card card;
    try {
      card = o.target.equals("sim") ? Card.simulator(o.testSeed != null || o.commands.contains("kat"))
          : Card.pcsc(o.reader);
    } catch (Exception e) {
      System.out.println("error: " + (e.getMessage() == null ? e.toString() : e.getMessage()));
      System.exit(1);
      return;
    }
    System.out.println("card: " + card.description);
    try {
      for (int i = 0; i < o.commands.size(); i++) {
        String c = o.commands.get(i);
        switch (c) {
          case "status": printStatus(card.status()); break;
          case "keygen": keygen(card, o); break;
          case "job": job(card, o.chains); break;
          case "pubkey": System.out.println("public key: " + Lms.hex(card.publicKey())); break;
          case "sign": sign(card, message(o.commands.get(++i)), o.out); break;
          case "bench": bench(card, Integer.parseInt(o.commands.get(++i)), o.chains); break;
          case "kat": kat(card, o); break;
          default:
            System.err.println("unknown command: " + c);
            System.err.println(USAGE);
            System.exit(2);
        }
      }
    } catch (Card.SwException | IllegalStateException e) {
      System.out.println("error: " + e.getMessage());
      System.exit(1);
    } finally {
      card.close();
    }
  }

  static byte[] message(String arg) {
    if (arg.startsWith("text:")) {
      return arg.substring(5).getBytes(StandardCharsets.UTF_8);
    }
    return Lms.unhex(arg);
  }

  static void printStatus(Card.Status s) {
    System.out.printf("applet version %d, state %s%s%s%n", s.version, Card.STATES[s.state],
        s.testMode ? ", instance in test mode" : "", s.testKey ? ", TEST KEY" : "");
    if (s.state == Card.ST_KEYGEN || s.state == Card.ST_RENEW) {
      System.out.printf("job: %s, %d/%d done%s%n", s.state == Card.ST_KEYGEN ? "key generation" : "next bottom tree",
          s.jobDone, s.jobTotal, s.state == Card.ST_RENEW && s.phase == 1 ? " (not started)" : "");
    }
    String last = s.openSignature ? "; last signature readable" : "";
    if (s.state == Card.ST_READY) {
      System.out.printf("signatures: %d made, %d left (bottom tree %d of 32, %d left in it)%s%n", s.q, 1024 - s.q,
          (s.q >> 5) + 1, 32 - (s.q & 31), last);
    } else if (s.state == Card.ST_RENEW) {
      System.out.printf("signatures: %d made, %d left; bottom tree %d of 32 is to build%s%n", s.q, 1024 - s.q,
          (s.q >> 5) + 1, last);
    } else if (s.state == Card.ST_EXHAUSTED) {
      System.out.printf("signatures: %d made, none left%s%n", s.q, last);
    }
    System.out.printf("free memory: persistent %s B, RAM %d B (cleared on deselect), %d B (cleared on reset)%n",
        s.freePersistent == 32767 ? ">= 32767" : String.valueOf(s.freePersistent), s.freeDeselect, s.freeReset);
  }

  static void keygen(Card card, Options o) {
    Card.Status s = card.status();
    if (s.state != Card.ST_EMPTY && !o.force) {
      throw new IllegalStateException("the card has a key (state " + Card.STATES[s.state] + ", " + s.q
          + " signatures made): add --force to replace it");
    }
    card.keygen(o.testSeed, o.force);
    System.out.println(o.testSeed == null ? "key generation: random key" : "key generation: TEST KEY from the seed");
    job(card, o.chains);
    System.out.println("public key: " + Lms.hex(card.publicKey()));
  }

  /** Runs the job of the card to its end, with one line per 1/128 of a key generation. */
  static void job(Card card, int chains) {
    Card.Status s = card.status();
    if (s.state != Card.ST_KEYGEN && s.state != Card.ST_RENEW) {
      System.out.println("no job to run (state " + Card.STATES[s.state] + ")");
      return;
    }
    String name = s.state == Card.ST_KEYGEN ? "keygen" : "next tree";
    int shown = s.jobDone;
    if (shown > 0) {
      System.out.printf("%s: resuming at %d/%d%n", name, shown, s.jobTotal);
    }
    card.mark();
    long sinceLine = 0;
    while (true) {
      Card.Step st = card.step(chains);
      sinceLine += card.lastNanos;
      if (st.done != shown || st.state == Card.ST_READY) {
        shown = st.done;
        double elapsed = card.nanos / 1e9;
        double left = st.done == 0 ? 0 : elapsed * (st.total - st.done) / st.done;
        System.out.printf("%s %3d/%d  %5.1f %%  step %6.3f s  elapsed %6.1f s  left ~%4.0f s%n", name, st.done,
            st.total, 100.0 * st.done / st.total, sinceLine / 1e9, elapsed, left);
        sinceLine = 0;
      }
      if (st.state == Card.ST_READY) {
        break;
      }
    }
    System.out.printf("%s done: %d exchanges, %.1f s%n", name, card.exchanges, card.nanos / 1e9);
  }

  static byte[] sign(Card card, byte[] message, String out) throws Exception {
    Card.Status s = card.status();
    if (s.state == Card.ST_RENEW) {
      System.out.println("the bottom tree is used up: building the next one before signing");
      job(card, 0);
    }
    card.mark();
    byte[] sig = card.sign(message);
    byte[] pub = card.publicKey();
    boolean valid = sig.length == Card.SIGNATURE_LEN && Lms.hssVerify(pub, message, sig);
    System.out.printf("signature %d: %d bytes, SIGN %.3f s, chains %.3f s, tree signature %s, total %.3f s%n",
        card.lastQ, sig.length, card.signNanos / 1e9, card.chainsNanos / 1e9,
        card.treeNanos == 0 ? "kept" : String.format("%.3f s", card.treeNanos / 1e9),
        (card.signNanos + card.chainsNanos + card.treeNanos) / 1e9);
    System.out.println("host verification (RFC 8554): " + (valid ? "valid" : "INVALID"));
    if (out != null) {
      Files.writeString(Path.of(out), Lms.hex(pub) + "\n" + Lms.hex(message) + "\n" + Lms.hex(sig) + "\n");
      System.out.println("public key, message and signature written to " + out);
    } else {
      System.out.println("signature: " + Lms.hex(sig));
    }
    if (!valid) {
      throw new IllegalStateException("the signature of the card does not verify");
    }
    if ((card.lastQ & 31) == 31 && card.lastQ != 1023) {
      System.out.println("that was the last signature of this bottom tree: the next sign builds a new one (64 steps)");
    }
    return sig;
  }

  static void bench(Card card, int n, int chains) throws Exception {
    SecureRandom rnd = new SecureRandom();
    double[] sign = new double[n];
    double[] chainsT = new double[n];
    double[] total = new double[n];
    byte[] pub = card.publicKey();
    for (int i = 0; i < n; i++) {
      if (card.status().state == Card.ST_RENEW) {
        job(card, chains);
      }
      byte[] msg = new byte[32];
      rnd.nextBytes(msg);
      byte[] sig = card.sign(msg);
      if (!Lms.hssVerify(pub, msg, sig)) {
        throw new IllegalStateException("signature " + card.lastQ + " does not verify");
      }
      sign[i] = card.signNanos / 1e6;
      chainsT[i] = card.chainsNanos / 1e6;
      total[i] = sign[i] + chainsT[i];
      System.out.printf("signature %4d: SIGN %7.1f ms, chains %7.1f ms, tree signature %s%n", card.lastQ, sign[i],
          chainsT[i], card.treeNanos == 0 ? "kept" : String.format("%.1f ms", card.treeNanos / 1e6));
    }
    System.out.printf("%d signatures, all valid. ms: SIGN %s; chains (11 reads) %s; SIGN + chains %s%n", n,
        stats(sign), stats(chainsT), stats(total));
  }

  /** The test key of the reference on this card: public key and the first two signatures, byte for byte. */
  static void kat(Card card, Options o) throws Exception {
    List<Map<String, String>> kat = Lms.records(Path.of(o.vectors, "card_kat.txt"));
    Card.Status s = card.status();
    if (!s.testMode) {
      throw new IllegalStateException("this instance takes no test key: create it with --params 54");
    }
    if (s.state != Card.ST_EMPTY && !o.force) {
      throw new IllegalStateException("the card has a key (state " + Card.STATES[s.state] + ", " + s.q
          + " signatures made): add --force to replace it with the test key");
    }
    card.keygen(Lms.unhex(kat.get(0).get("seed")), o.force);
    System.out.println("key generation: TEST KEY of vectors/card_kat.txt");
    job(card, o.chains);
    boolean all = Arrays.equals(card.publicKey(), Lms.unhex(kat.get(0).get("public_key")));
    System.out.println((all ? "ok     " : "FAILED ") + "public key = reference");
    for (Map<String, String> r : kat.subList(1, 3)) {
      byte[] msg = Lms.unhex(r.get("message"));
      card.mark();
      byte[] sig = card.sign(msg);
      boolean same = card.lastQ == Integer.parseInt(r.get("q")) && Arrays.equals(sig, Lms.unhex(r.get("signature")));
      all &= same;
      System.out.printf("%s signature %d = reference (%d bytes); SIGN %.3f s, chains %.3f s, tree signature %s%n",
          same ? "ok    " : "FAILED", card.lastQ, sig.length, card.signNanos / 1e9, card.chainsNanos / 1e9,
          card.treeNanos == 0 ? "kept" : String.format("%.3f s", card.treeNanos / 1e9));
    }
    System.out.println("the card holds a TEST KEY, whose seed is public: --force keygen replaces it with a random key");
    if (!all) {
      throw new IllegalStateException("the card does not give the bytes of the reference");
    }
  }

  private static String stats(double[] v) {
    double[] s = v.clone();
    Arrays.sort(s);
    return String.format("min %.1f, median %.1f, max %.1f", s[0], s[s.length / 2], s[s.length - 1]);
  }
}

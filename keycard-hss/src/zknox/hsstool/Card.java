package zknox.hsstool;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/** The HSS applet behind jCardSim or a PC/SC reader: one method per command, and the assembly of a signature. */
final class Card {
  static final String PACKAGE_AID = "F05A4B4E4F58485353";
  static final String APPLET_AID = "F05A4B4E4F5848535301";

  static final int INS_STATUS = 0x10;
  static final int INS_KEYGEN = 0x20;
  static final int INS_STEP = 0x21;
  static final int INS_PUBKEY = 0x22;
  static final int INS_SIGN = 0x30;
  static final int INS_SIGNATURE = 0x31;
  static final int INS_TREE_SIGNATURE = 0x32;

  static final int ST_EMPTY = 0;
  static final int ST_KEYGEN = 1;
  static final int ST_READY = 2;
  static final int ST_RENEW = 3;
  static final int ST_EXHAUSTED = 4;
  static final String[] STATES = {"EMPTY", "KEYGEN", "READY", "RENEW", "EXHAUSTED"};

  static final int TREE_SIGNATURE_LEN = 2632;
  static final int SIGNATURE_LEN = 5212;

  /** A status word other than 9000. */
  static final class SwException extends RuntimeException {
    final int sw;

    SwException(int ins, int sw) {
      super(String.format("INS %02X: SW %04X%s", ins, sw, hint(sw)));
      this.sw = sw;
    }

    private static String hint(int sw) {
      switch (sw) {
        case 0x6985: return " (not in this state)";
        case 0x6982: return " (instance not installed in test mode)";
        case 0x6A82: return " (applet not found: is the CAP loaded and the instance created?)";
        case 0x6700: return " (wrong length)";
        case 0x6A86: return " (wrong P1 or P2)";
        default: return "";
      }
    }
  }

  static final class Status {
    int version;
    int state;
    int q;
    int phase;
    int jobDone;
    int jobTotal;
    boolean testMode;
    boolean openSignature;
    boolean testKey;
    int freePersistent;
    int freeDeselect;
    int freeReset;
  }

  static final class Step {
    int job;
    int done;
    int total;
    int state;
  }

  final boolean simulated;
  final String description;
  private final CardSimulator sim;
  private final CardChannel channel;
  private final javax.smartcardio.Card pcsc;

  /** Time of the last exchange, and exchanges and time since the last call of mark(). */
  long lastNanos;
  long nanos;
  int exchanges;

  private byte[] treeSignature;
  private int treeIndex = -1;

  private Card(CardSimulator sim, javax.smartcardio.Card pcsc, String description) {
    this.sim = sim;
    this.pcsc = pcsc;
    this.channel = pcsc == null ? null : pcsc.getBasicChannel();
    this.simulated = sim != null;
    this.description = description;
  }

  /** A simulated card with one instance of the applet, in test mode or not. */
  static Card simulator(boolean testMode) {
    CardSimulator sim = new CardSimulator();
    byte[] aid = Lms.unhex(APPLET_AID);
    ByteArrayOutputStream install = new ByteArrayOutputStream();
    install.write(aid.length);
    install.writeBytes(aid);
    install.write(0);
    if (testMode) {
      install.write(1);
      install.write(0x54);
    } else {
      install.write(0);
    }
    sim.installApplet(AIDUtil.create(aid), zknox.hss.HssApplet.class, install.toByteArray(), (short) 0,
        (byte) install.size());
    Card card = new Card(sim, null, "jCardSim 3.0.5 (JVM times, not those of a card)"
        + (testMode ? ", instance in test mode" : ""));
    card.select();
    return card;
  }

  /** The first PC/SC reader with a card, or the one whose name contains the given text. */
  static Card pcsc(String reader) throws Exception {
    CardTerminal found = null;
    for (CardTerminal t : TerminalFactory.getDefault().terminals().list()) {
      if (t.isCardPresent() && (reader == null || t.getName().contains(reader))) {
        found = t;
        break;
      }
    }
    if (found == null) {
      throw new IllegalStateException("no PC/SC reader with a card" + (reader == null ? "" : " matching " + reader));
    }
    javax.smartcardio.Card c = found.connect("*");
    Card card = new Card(null, c, "PC/SC \"" + found.getName() + "\", " + c.getProtocol() + ", ATR "
        + Lms.hex(c.getATR().getBytes()));
    card.select();
    return card;
  }

  void close() throws Exception {
    if (pcsc != null) {
      pcsc.disconnect(false);
    }
  }

  /** Simulator only: a card reset (transient memory cleared), then the applet selected again. */
  void reset() {
    if (sim == null) {
      throw new IllegalStateException("reset: simulator only");
    }
    sim.reset();
    select();
  }

  void mark() {
    nanos = 0;
    exchanges = 0;
  }

  Status select() {
    byte[] aid = Lms.unhex(APPLET_AID);
    return parseStatus(exchange(new CommandAPDU(0x00, 0xA4, 0x04, 0x00, aid, 256), 0xA4));
  }

  private byte[] exchange(CommandAPDU cmd, int ins) {
    try {
      long t0 = System.nanoTime();
      ResponseAPDU r = sim != null ? new ResponseAPDU(sim.transmitCommand(cmd.getBytes())) : channel.transmit(cmd);
      lastNanos = System.nanoTime() - t0;
      nanos += lastNanos;
      exchanges++;
      if (r.getSW() != 0x9000) {
        throw new SwException(ins, r.getSW());
      }
      return r.getData();
    } catch (javax.smartcardio.CardException e) {
      throw new IllegalStateException("card exchange failed (INS " + String.format("%02X", ins) + "): " + e, e);
    }
  }

  /**
   * A command without data. le is the exact length of the answer: in T=0 a longer Le makes the card ask for the
   * command again (6Cxx), which this tool never needs.
   */
  private byte[] command(int ins, int p1, int p2, int le) {
    return exchange(new CommandAPDU(0x80, ins, p1, p2, le), ins);
  }

  private byte[] command(int ins, int p1, int p2, byte[] data, int le) {
    return exchange(new CommandAPDU(0x80, ins, p1, p2, data, le), ins);
  }

  private static int u16(byte[] b, int off) {
    return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
  }

  private static Status parseStatus(byte[] r) {
    if (r.length != 16) {
      throw new IllegalStateException("status of " + r.length + " bytes: not the HSS applet");
    }
    Status s = new Status();
    s.version = r[0] & 0xFF;
    s.state = r[1] & 0xFF;
    s.q = u16(r, 2);
    s.phase = r[4] & 0xFF;
    s.jobDone = u16(r, 5);
    s.jobTotal = u16(r, 7);
    s.testMode = (r[9] & 1) != 0;
    s.openSignature = (r[9] & 2) != 0;
    s.testKey = (r[9] & 4) != 0;
    s.freePersistent = u16(r, 10);
    s.freeDeselect = u16(r, 12);
    s.freeReset = u16(r, 14);
    return s;
  }

  Status status() {
    return parseStatus(command(INS_STATUS, 0, 0, 16));
  }

  /** Opens a key generation: random key, or test key from a 32-byte seed. force replaces a key. */
  Status keygen(byte[] testSeed, boolean force) {
    treeIndex = -1;
    int p2 = force ? 0xA5 : 0;
    return parseStatus(testSeed == null ? command(INS_KEYGEN, 0, p2, 16) : command(INS_KEYGEN, 1, p2, testSeed, 16));
  }

  /** One step of the job: up to the next 1/128 of a key generation, or at most chains chains. */
  Step step(int chains) {
    byte[] r = command(INS_STEP, chains, 0, 6);
    Step s = new Step();
    s.job = r[0] & 0xFF;
    s.done = u16(r, 1);
    s.total = u16(r, 3);
    s.state = r[5] & 0xFF;
    return s;
  }

  byte[] publicKey() {
    return command(INS_PUBKEY, 0, 0, 52);
  }

  /** 10 chain values (240 bytes); the last read is 1 chain value, the LMS type and the path (148 bytes). */
  byte[] signatureChunk(int k) {
    return command(INS_SIGNATURE, k, 0, k == 10 ? 148 : 240);
  }

  byte[] treeSignatureChunk(int k) {
    return command(INS_TREE_SIGNATURE, k, 0, k == 10 ? TREE_SIGNATURE_LEN - 2400 : 240);
  }

  /** Nspk, the signature of the bottom tree by the top tree and the bottom public key, in 11 reads. */
  byte[] readTreeSignature() {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (int k = 0; k <= 10; k++) {
      out.writeBytes(treeSignatureChunk(k));
    }
    return out.toByteArray();
  }

  /** The bottom LMS signature that SIGN opened: its start (given again by the card) and 11 reads. */
  byte[] readOpenSignature() {
    return readChains(command(INS_SIGNATURE, 0xFF, 0, 34));
  }

  private byte[] readChains(byte[] start) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(start, 0, 32);
    for (int k = 0; k <= 10; k++) {
      out.writeBytes(signatureChunk(k));
    }
    return out.toByteArray();
  }

  /** Number of the signature that SIGN last opened. */
  int lastQ = -1;
  /** Times of the last signature: SIGN, the 11 reads of the chains, the tree signature (0 when it was kept). */
  long signNanos;
  long chainsNanos;
  long treeNanos;

  /** Signs and returns the HSS signature (5212 bytes). The tree signature is read once per bottom tree. */
  byte[] sign(byte[] message) {
    byte[] start = command(INS_SIGN, 0, 0, message, 34);
    signNanos = lastNanos;
    lastQ = u16(start, 32);
    long t0 = nanos;
    byte[] bottom = readChains(start);
    chainsNanos = nanos - t0;
    treeNanos = 0;
    if (treeIndex != lastQ >> 5) {
      t0 = nanos;
      treeSignature = readTreeSignature();
      treeNanos = nanos - t0;
      treeIndex = lastQ >> 5;
    }
    byte[] sig = Arrays.copyOf(treeSignature, treeSignature.length + bottom.length);
    System.arraycopy(bottom, 0, sig, treeSignature.length, bottom.length);
    return sig;
  }
}

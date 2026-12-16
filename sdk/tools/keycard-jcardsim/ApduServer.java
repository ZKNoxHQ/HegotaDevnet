import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import javacard.framework.AID;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import java.io.*;
import java.net.*;

/**
 * keycard-hss applet (zknox.hss.HssApplet) on jCardSim behind a TCP APDU socket with the Speculos framing:
 * request = u32 BE length || APDU; response = u32 BE length of the data (without SW) || data || SW.
 * Installed in test mode (parameter 54) unless the second argument is "prod". The card lives as long as the process.
 * With "pcsc" as second argument, the APDUs go to a real card in the first PC/SC reader instead (javax.smartcardio),
 * after a SELECT of the keycard-hss applet (READER=<name part> picks another reader).
 *   java -cp jcardsim.jar:build ApduServer <port> [prod | pcsc]
 */
public class ApduServer {
  public static void main(String[] a) throws Exception {
    int port = a.length > 0 ? Integer.parseInt(a[0]) : 9998;
    boolean test = !(a.length > 1 && a[1].equals("prod"));
    if (a.length > 1 && a[1].equals("pcsc")) {
      pcsc(port);
      return;
    }
    CardSimulator sim = new CardSimulator();
    AID aid = AIDUtil.create("F05A4B4E4F5848535301");
    // GlobalPlatform install data: LV instance AID, LV privileges (none), LV applet parameters (54 = test mode)
    byte[] id = {(byte) 0xF0, 0x5A, 0x4B, 0x4E, 0x4F, 0x58, 0x48, 0x53, 0x53, 0x01};
    ByteArrayOutputStream inst = new ByteArrayOutputStream();
    inst.write(id.length);
    inst.write(id, 0, id.length);
    inst.write(0);
    if (test) { inst.write(1); inst.write(0x54); } else { inst.write(0); }
    byte[] params = inst.toByteArray();
    sim.installApplet(aid, zknox.hss.HssApplet.class, params, (short) 0, (byte) params.length);
    sim.selectApplet(aid);
    try (ServerSocket ss = new ServerSocket(port, 1, InetAddress.getLoopbackAddress())) {
      System.out.println("keycard-hss on jCardSim, " + (test ? "test" : "production") + " instance, port " + port);
      System.out.flush();
      while (true) {
        try (Socket s = ss.accept()) {
          DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
          DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
          while (true) {
            int len;
            try { len = in.readInt(); } catch (EOFException e) { break; }
            byte[] apdu = new byte[len];
            in.readFully(apdu);
            byte[] r;
            if (len >= 4 && apdu[0] == (byte) 0xFF && apdu[1] == (byte) 0xA4) { // reset + select (power cycle)
              sim.reset();
              sim.selectApplet(aid);
              r = new byte[] {(byte) 0x90, 0};
            } else {
              ResponseAPDU resp = sim.transmitCommand(new CommandAPDU(apdu));
              r = resp.getBytes();
            }
            out.writeInt(r.length - 2);
            out.write(r);
            out.flush();
          }
        }
      }
    }
  }

  static void pcsc(int port) throws Exception {
    javax.smartcardio.TerminalFactory tf = javax.smartcardio.TerminalFactory.getDefault();
    java.util.List<javax.smartcardio.CardTerminal> ts = tf.terminals().list();
    String want = System.getenv("READER");
    javax.smartcardio.CardTerminal term = null;
    for (javax.smartcardio.CardTerminal t : ts) {
      if (want == null || t.getName().contains(want)) { term = t; break; }
    }
    if (term == null) throw new IllegalStateException("no PC/SC reader" + (want != null ? " matching " + want : ""));
    javax.smartcardio.Card card = term.connect("*");
    javax.smartcardio.CardChannel ch = card.getBasicChannel();
    byte[] aid = {(byte) 0xF0, 0x5A, 0x4B, 0x4E, 0x4F, 0x58, 0x48, 0x53, 0x53, 0x01};
    ResponseAPDU sel = ch.transmit(new CommandAPDU(0x00, 0xA4, 0x04, 0x00, aid, 256));
    if (sel.getSW() != 0x9000) throw new IllegalStateException(String.format("SELECT keycard-hss: SW %04X", sel.getSW()));
    try (ServerSocket ss = new ServerSocket(port, 1, InetAddress.getLoopbackAddress())) {
      System.out.println("keycard-hss on " + term.getName() + ", port " + port);
      System.out.flush();
      while (true) {
        try (Socket s = ss.accept()) {
          DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
          DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
          while (true) {
            int len;
            try { len = in.readInt(); } catch (EOFException e) { break; }
            byte[] apdu = new byte[len];
            in.readFully(apdu);
            // short APDUs without Le from the host: ask for the whole answer (the card answers at most 240 bytes)
            byte[] cmd = apdu.length == 4 ? new byte[] {apdu[0], apdu[1], apdu[2], apdu[3], 0} :
                (apdu.length == 5 + (apdu[4] & 0xFF) ? java.util.Arrays.copyOf(apdu, apdu.length + 1) : apdu);
            byte[] r = ch.transmit(new CommandAPDU(cmd)).getBytes();
            out.writeInt(r.length - 2);
            out.write(r);
            out.flush();
          }
        }
      }
    }
  }
}

package zknox.hsstool;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Host side of HSS/LMS with SHA-256 and SHA-256/192 (RFC 8554, RFC 9858): verification of what the card signs, and
 * the public key of a tree from I and SEED for the NIST key generation vectors. Written from the RFC, apart from the
 * applet and from ref/hss_ref.py.
 */
final class Lms {
  private Lms() {}

  /** n, w, p, ls of an LM-OTS typecode. */
  static int[] ots(int type) {
    switch (type) {
      case 1: return new int[] {32, 1, 265, 7};
      case 2: return new int[] {32, 2, 133, 6};
      case 3: return new int[] {32, 4, 67, 4};
      case 4: return new int[] {32, 8, 34, 0};
      case 5: return new int[] {24, 1, 200, 8};
      case 6: return new int[] {24, 2, 101, 6};
      case 7: return new int[] {24, 4, 51, 4};
      case 8: return new int[] {24, 8, 26, 0};
      default: throw new IllegalArgumentException("LM-OTS type " + type);
    }
  }

  /** m, h of an LMS typecode. */
  static int[] lms(int type) {
    if (type >= 5 && type <= 9) {
      return new int[] {32, 5 * (type - 4)};
    }
    if (type >= 10 && type <= 14) {
      return new int[] {24, 5 * (type - 9)};
    }
    throw new IllegalArgumentException("LMS type " + type);
  }

  static byte[] hash(int n, byte[]... parts) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      for (byte[] p : parts) {
        md.update(p);
      }
      return Arrays.copyOf(md.digest(), n);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static byte[] u32(int x) {
    return new byte[] {(byte) (x >>> 24), (byte) (x >>> 16), (byte) (x >>> 8), (byte) x};
  }

  static byte[] u16(int x) {
    return new byte[] {(byte) (x >>> 8), (byte) x};
  }

  static int int32(byte[] b, int off) {
    return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
  }

  private static final byte[] D_PBLC = {(byte) 0x80, (byte) 0x80};
  private static final byte[] D_MESG = {(byte) 0x81, (byte) 0x81};
  private static final byte[] D_LEAF = {(byte) 0x82, (byte) 0x82};
  private static final byte[] D_INTR = {(byte) 0x83, (byte) 0x83};

  private static int coef(byte[] s, int i, int w) {
    return ((s[i * w / 8] & 0xFF) >>> (8 - (w * (i % (8 / w)) + w))) & ((1 << w) - 1);
  }

  /** Q followed by its checksum (RFC 8554 section 4.4). */
  private static byte[] withChecksum(byte[] q, int w, int ls) {
    int sum = 0;
    for (int i = 0; i < q.length * 8 / w; i++) {
      sum += (1 << w) - 1 - coef(q, i, w);
    }
    byte[] out = Arrays.copyOf(q, q.length + 2);
    int c = (sum << ls) & 0xFFFF;
    out[q.length] = (byte) (c >>> 8);
    out[q.length + 1] = (byte) c;
    return out;
  }

  private static byte[] chain(int n, byte[] id, int q, int i, byte[] x, int from, int to) {
    for (int j = from; j < to; j++) {
      x = hash(n, id, u32(q), u16(i), new byte[] {(byte) j}, x);
    }
    return x;
  }

  /** Kc of RFC 8554 algorithm 4b, from the LM-OTS signature at sig[off]. */
  private static byte[] otsCandidate(byte[] id, int q, byte[] sig, int off, byte[] msg) {
    int[] o = ots(int32(sig, off));
    int n = o[0];
    int w = o[1];
    int p = o[2];
    byte[] c = Arrays.copyOfRange(sig, off + 4, off + 4 + n);
    byte[] s = withChecksum(hash(n, id, u32(q), D_MESG, c, msg), w, o[3]);
    ByteArrayOutputStream z = new ByteArrayOutputStream();
    for (int i = 0; i < p; i++) {
      byte[] y = Arrays.copyOfRange(sig, off + 4 + n * (i + 1), off + 4 + n * (i + 2));
      z.writeBytes(chain(n, id, q, i, y, coef(s, i, w), (1 << w) - 1));
    }
    return hash(n, id, u32(q), D_PBLC, z.toByteArray());
  }

  /** Length of the LMS signature at sig[off], from its two typecodes; -1 if they are unknown or out of the array. */
  static int lmsSignatureLength(byte[] sig, int off) {
    try {
      int[] o = ots(int32(sig, off + 4));
      int lmsOff = off + 8 + o[0] * (o[2] + 1);
      int[] l = lms(int32(sig, lmsOff));
      return lmsOff + 4 + l[0] * l[1] - off;
    } catch (RuntimeException e) {
      return -1;
    }
  }

  static boolean lmsVerify(byte[] pub, byte[] msg, byte[] sig) {
    try {
      int lmsType = int32(pub, 0);
      int otsType = int32(pub, 4);
      int[] l = lms(lmsType);
      int[] o = ots(otsType);
      int m = l[0];
      int h = l[1];
      int otsLen = 4 + o[0] * (o[2] + 1);
      if (pub.length != 24 + m || sig.length != 8 + otsLen + m * h) {
        return false;
      }
      byte[] id = Arrays.copyOfRange(pub, 8, 24);
      int q = int32(sig, 0);
      if (int32(sig, 4) != otsType || int32(sig, 4 + otsLen) != lmsType || q < 0 || q >= (1 << h)) {
        return false;
      }
      int r = (1 << h) + q;
      byte[] tmp = hash(m, id, u32(r), D_LEAF, otsCandidate(id, q, sig, 4, msg));
      for (int k = 0; k < h; k++) {
        byte[] sibling = Arrays.copyOfRange(sig, 8 + otsLen + k * m, 8 + otsLen + (k + 1) * m);
        tmp = (r & 1) != 0 ? hash(m, id, u32(r >> 1), D_INTR, sibling, tmp) : hash(m, id, u32(r >> 1), D_INTR, tmp, sibling);
        r >>= 1;
      }
      return Arrays.equals(tmp, Arrays.copyOfRange(pub, 24, 24 + m));
    } catch (RuntimeException e) {
      return false;
    }
  }

  static boolean hssVerify(byte[] pub, byte[] msg, byte[] sig) {
    try {
      int levels = int32(pub, 0);
      if (levels < 1 || levels > 8 || int32(sig, 0) != levels - 1) {
        return false;
      }
      byte[] key = Arrays.copyOfRange(pub, 4, pub.length);
      int off = 4;
      for (int i = 0; i < levels - 1; i++) {
        int len = lmsSignatureLength(sig, off);
        if (len < 0) {
          return false;
        }
        byte[] signed = Arrays.copyOfRange(sig, off, off + len);
        off += len;
        byte[] child = Arrays.copyOfRange(sig, off, off + 24 + lms(int32(sig, off))[0]);
        off += child.length;
        if (!lmsVerify(key, child, signed)) {
          return false;
        }
        key = child;
      }
      return lmsVerify(key, msg, Arrays.copyOfRange(sig, off, sig.length));
    } catch (RuntimeException e) {
      return false;
    }
  }

  /** LMS public key of the tree with these secrets (RFC 8554 Appendix A for the one-time keys). */
  static byte[] lmsPublicKey(int lmsType, int otsType, byte[] id, byte[] seed) {
    int[] l = lms(lmsType);
    int[] o = ots(otsType);
    int m = l[0];
    int h = l[1];
    int n = o[0];
    byte[][] t = new byte[2 << h][];
    for (int q = 0; q < (1 << h); q++) {
      ByteArrayOutputStream ys = new ByteArrayOutputStream();
      for (int i = 0; i < o[2]; i++) {
        byte[] x = hash(n, id, u32(q), u16(i), new byte[] {(byte) 0xFF}, seed);
        ys.writeBytes(chain(n, id, q, i, x, 0, (1 << o[1]) - 1));
      }
      int r = (1 << h) + q;
      t[r] = hash(m, id, u32(r), D_LEAF, hash(n, id, u32(q), D_PBLC, ys.toByteArray()));
    }
    for (int r = (1 << h) - 1; r >= 1; r--) {
      t[r] = hash(m, id, u32(r), D_INTR, t[2 * r], t[2 * r + 1]);
    }
    ByteArrayOutputStream pub = new ByteArrayOutputStream();
    pub.writeBytes(u32(lmsType));
    pub.writeBytes(u32(otsType));
    pub.writeBytes(id);
    pub.writeBytes(t[1]);
    return pub.toByteArray();
  }

  // ---------------------------------------------------------------------------------------------- hex, vectors

  static String hex(byte[] b) {
    StringBuilder sb = new StringBuilder(b.length * 2);
    for (byte x : b) {
      sb.append(String.format("%02x", x));
    }
    return sb.toString();
  }

  static byte[] unhex(String s) {
    s = s.trim();
    if (s.startsWith("0x") || s.startsWith("0X")) {
      s = s.substring(2);
    }
    if (s.length() % 2 != 0) {
      throw new IllegalArgumentException("odd number of hex digits");
    }
    byte[] out = new byte[s.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }

  /** Records of "key = value" lines separated by blank lines; lines starting with # are comments. */
  static List<Map<String, String>> records(Path file) throws IOException {
    List<Map<String, String>> out = new ArrayList<>();
    Map<String, String> cur = new LinkedHashMap<>();
    for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
      line = line.trim();
      if (line.startsWith("#")) {
        continue;
      }
      if (line.isEmpty()) {
        if (!cur.isEmpty()) {
          out.add(cur);
          cur = new LinkedHashMap<>();
        }
        continue;
      }
      int eq = line.indexOf('=');
      cur.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
    }
    if (!cur.isEmpty()) {
      out.add(cur);
    }
    return out;
  }
}

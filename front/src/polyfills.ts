/** @ledgerhq/hw-transport attend le Buffer de Node : on l'expose dans le navigateur. */
import { Buffer } from "buffer";

const g = globalThis as unknown as { Buffer?: typeof Buffer };
if (!g.Buffer) g.Buffer = Buffer;

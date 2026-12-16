// Compares the Falcon-1024 key of ZKNOX-HW-FALCON (Speculos APDU port 9998) and HybridSigner (9999), same seed.
// Result 2026-12-16 (yellow x12): identical (first bytes a816e202f3151402).
import { ledgerFalconSigner, ledgerHybridSigner } from "../src/index.js";
import { SpeculosTransport } from "./speculos-lib.js";
const a = await SpeculosTransport.connect(9998);
const b = await SpeculosTransport.connect(9999);
const old = await ledgerFalconSigner(a as any).getPublicKey();
const neu = await ledgerHybridSigner(b as any, "falcon1024").getPublicKey();
console.log("old", old.length, Buffer.from(old.subarray(0, 8)).toString("hex"), "new", neu.length, Buffer.from(neu.subarray(0, 8)).toString("hex"), "equal", Buffer.compare(Buffer.from(old), Buffer.from(neu)) === 0);
await a.close(); await b.close();

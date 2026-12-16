import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { appHash, DEVICES, parseAppMap, parseIntelHex } from "../lib/sideload";

// Bundled Ledger builds (public/apps): sizes from app.map = app_load_params.json, and the hash the front
// computes = bin/app.sha256 of the SDK build (what the device shows).
const pub = join(process.cwd(), "public");
const catalog = JSON.parse(readFileSync(join(pub, "apps", "catalog.json"), "utf8")) as {
  apps: { id: string; appName: string; builds: Record<string, { hex: string; map?: string; params?: string; sha256?: string }> }[];
};
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

describe("bundled Ledger apps", () => {
  it("catalog has HybridSigner (one app for every scheme) on the 5 devices", () => {
    expect(catalog.apps.map((a) => a.id)).toEqual(["hybridsigner"]);
    expect(Object.keys(catalog.apps[0].builds).sort()).toEqual(["apexp", "flex", "nanosp", "nanox", "stax"]);
    for (const a of catalog.apps) expect(Object.keys(a.builds).length).toBeGreaterThan(0);
  });
  for (const app of catalog.apps) {
    for (const [device, b] of Object.entries(app.builds)) {
      it(`${app.id} ${device}: map, params and hash agree`, () => {
        const p = JSON.parse(readFileSync(join(pub, b.params!), "utf8"));
        expect(p.appName).toBe(app.appName);
        expect(parseInt(p.targetId, 16)).toBe(DEVICES[device].targetId);
        const sizes = parseAppMap(readFileSync(join(pub, b.map!), "utf8"));
        expect(sizes).toEqual({ dataSize: p.dataSize, installParamsSize: p.installparamsSize });
        const h = appHash({
          image: parseIntelHex(readFileSync(join(pub, b.hex), "utf8")),
          targetId: DEVICES[device].targetId,
          apiLevel: p.apiLevel,
          appFlags: parseInt(p.appFlags, 16),
          dataSize: p.dataSize,
          installParamsSize: p.installparamsSize,
        });
        expect(hex(h)).toBe(b.sha256);
      });
    }
  }
});

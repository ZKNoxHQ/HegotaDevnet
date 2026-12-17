import { useEffect, useRef, useState } from "react";
import {
  deviceName,
  DEVICES,
  getDashboardVersion,
  loadApp,
  openSecureChannel,
  parseAppMap,
  parseIntelHex,
  TEST_CA_PRIVATE_KEY,
  appHash,
  type ApduDevice,
} from "../lib/sideload";
import { secp256k1 } from "@noble/curves/secp256k1";
import { Field, StepsView, useRunner, Warn } from "./common";
import { BleHint, LinkPicker } from "./LedgerLink";
import { loadLink, openLedgerTransport, LINK_LABEL, type LedgerLink } from "../lib/transport";

interface CatalogBuild {
  hex: string;
  map?: string;
  params?: string;
  /** bin/app.sha256 of the build: the hash the device shows at install */
  sha256?: string;
}
interface CatalogApp {
  id: string;
  label: string;
  description: string;
  appName: string;
  builds: Record<string, CatalogBuild>;
}

interface Conn {
  dev: ApduDevice;
  close: () => Promise<void>;
  targetId: number;
  version: string;
  link: LedgerLink;
}

interface Params {
  appName: string;
  apiLevel: string;
  appFlags: string;
  dataSize: string;
  installParamsSize: string;
}

const EMPTY: Params = { appName: "", apiLevel: "", appFlags: "0x000", dataSize: "", installParamsSize: "" };

/** Fields of app_load_params.json (Ledger C SDK) -> form values. */
function fromLoadParams(j: Record<string, unknown>, p: Params): Params {
  const s = (v: unknown) => (v === undefined || v === null ? undefined : String(v));
  return {
    appName: s(j.appName) ?? p.appName,
    apiLevel: s(j.apiLevel) ?? p.apiLevel,
    appFlags: s(j.appFlags) ?? p.appFlags,
    dataSize: s(j.dataSize) ?? p.dataSize,
    installParamsSize: s(j.installparamsSize ?? j.installParamsSize) ?? p.installParamsSize,
  };
}

const int = (v: string) => (/^(0x[0-9a-f]+|\d+)$/i.test(v.trim()) ? Number(v.trim()) : NaN);

/** Dashboard link over USB (WebHID) or Bluetooth (Web Bluetooth): the sideloading APDUs are the same. */
async function connectDashboard(link: LedgerLink): Promise<Conn> {
  const transport = await openLedgerTransport(link);
  transport.setExchangeTimeout(300_000); // on-device confirmations
  const dev: ApduDevice = { exchange: async (apdu) => new Uint8Array(await transport.exchange(Buffer.from(apdu))) };
  try {
    const { targetId, version } = await getDashboardVersion(dev);
    return { dev, close: () => transport.close(), targetId, version, link };
  } catch (e) {
    await transport.close();
    throw e;
  }
}

async function fetchText(path: string): Promise<string> {
  const r = await fetch(`${import.meta.env.BASE_URL}${path}`);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.text();
}

export function SideloadPanel() {
  const [conn, setConn] = useState<Conn | null>(null);
  const [link, setLink] = useState<LedgerLink>(() => loadLink());
  const [connErr, setConnErr] = useState<string>();
  const [catalog, setCatalog] = useState<CatalogApp[]>([]);
  const [testCa, setTestCa] = useState(false);
  const [deleteFirst, setDeleteFirst] = useState(true);
  const [hexText, setHexText] = useState<string>();
  const [hexName, setHexName] = useState("");
  const [p, setP] = useState<Params>(EMPTY);
  const [progress, setProgress] = useState<number | null>(null);
  const [caName, setCaName] = useState("ZKNOX TEST CA");
  const [delName, setDelName] = useState("");
  const r = useRunner();
  const connRef = useRef<Conn | null>(null);
  connRef.current = conn;

  useEffect(() => {
    fetch(`${import.meta.env.BASE_URL}apps/catalog.json`)
      .then((x) => (x.ok ? x.json() : { apps: [] }))
      .then((j: { apps?: CatalogApp[] }) => setCatalog(j.apps ?? []))
      .catch(() => setCatalog([]));
    return () => void connRef.current?.close();
  }, []);

  const device = conn ? Object.entries(DEVICES).find(([, d]) => d.targetId === conn.targetId)?.[0] : undefined;

  async function connect() {
    setConnErr(undefined);
    await conn?.close();
    setConn(null);
    try {
      setConn(await connectDashboard(link));
    } catch (e) {
      setConnErr((e as Error).message);
    }
  }

  function channelKey() {
    return testCa ? TEST_CA_PRIVATE_KEY : undefined;
  }

  function install(image: string, params: Params, expectedHash?: string) {
    if (!conn) return;
    void r.run(async (onStep) => {
      const log = (m: string) => onStep({ label: "Device", value: m, kind: "info" });
      const img = parseIntelHex(image);
      const values = {
        apiLevel: int(params.apiLevel),
        appFlags: int(params.appFlags),
        dataSize: int(params.dataSize),
        installParamsSize: int(params.installParamsSize),
      };
      for (const [k, v] of Object.entries(values)) if (Number.isNaN(v)) throw new Error(`${k}: number expected`);
      if (!params.appName) throw new Error("app name required");
      if (expectedHash) {
        const h = Array.from(appHash({ image: img, targetId: conn.targetId, ...values }), (x) => x.toString(16).padStart(2, "0")).join("");
        if (h !== expectedHash.toLowerCase()) throw new Error(`app hash ${h} differs from the build's app.sha256 ${expectedHash}: build or parameters mismatch, nothing installed`);
        onStep({ label: "Build check", value: `app hash = app.sha256 of the build (${h.slice(0, 16)}…)`, kind: "ok" });
      }
      onStep({ label: "Target", value: `${deviceName(conn.targetId)}, OS ${conn.version}`, kind: "info" });
      onStep({ label: "Secure channel", value: testCa ? "test custom CA (private key = 1)" : "random signer key: confirm \"Allow unsafe manager\" on the device", kind: "info" });
      const sc = await openSecureChannel(conn.dev, conn.targetId, { rootPrivateKey: channelKey(), log });
      setProgress(0);
      const { hash } = await loadApp(sc, {
        image: img,
        appName: params.appName,
        targetId: conn.targetId,
        ...values,
        deleteFirst,
        signKey: testCa ? TEST_CA_PRIVATE_KEY : undefined,
        onProgress: (d, t) => setProgress(d / t),
        log,
      });
      onStep({ label: "App hash", value: hash, kind: "hash" });
      onStep({ label: "Installed", value: `${params.appName}: success`, kind: "ok" });
    }).finally(() => setProgress(null));
  }

  async function installFromCatalog(app: CatalogApp) {
    const b = device ? app.builds[device] : undefined;
    if (!b) return;
    let params: Params = { ...EMPTY, appName: app.appName };
    try {
      const [hex, map, lp] = await Promise.all([fetchText(b.hex), b.map ? fetchText(b.map) : undefined, b.params ? fetchText(b.params) : undefined]);
      if (map) {
        try {
          const s = parseAppMap(map);
          params = { ...params, dataSize: String(s.dataSize), installParamsSize: String(s.installParamsSize) };
        } catch (e) {
          if (!lp) throw e; // app_load_params.json carries the sizes too
        }
      }
      if (lp) params = fromLoadParams(JSON.parse(lp), params);
      setP(params);
      setHexText(hex);
      setHexName(`${app.label} (${b.hex})`);
      if (!params.apiLevel) throw new Error("API level unknown (no app_load_params.json): set it below, then use Install");
      install(hex, params, b.sha256);
    } catch (e) {
      void r.run(async () => {
        throw e;
      });
    }
  }

  async function readFile(f: File | undefined, kind: "hex" | "map" | "params") {
    if (!f) return;
    const t = await f.text();
    try {
      if (kind === "hex") {
        parseIntelHex(t);
        setHexText(t);
        setHexName(f.name);
      } else if (kind === "map") {
        const s = parseAppMap(t);
        setP((x) => ({ ...x, dataSize: String(s.dataSize), installParamsSize: String(s.installParamsSize) }));
      } else {
        setP((x) => fromLoadParams(JSON.parse(t), x));
      }
    } catch (e) {
      void r.run(async () => {
        throw e;
      });
    }
  }

  const set = (k: keyof Params) => (e: React.ChangeEvent<HTMLInputElement>) => setP({ ...p, [k]: e.target.value });

  return (
    <section className="card" id="sideload">
      <h2>
        <span className="num">HW</span> Ledger apps (sideload)
      </h2>
      <p className="muted">
        Install the PQ signer apps on a Ledger straight from this page, without Ledger Live, over USB or Bluetooth (Chrome or Edge). Device unlocked,
        on the dashboard, no app open. The device asks to allow the unknown manager and shows the app as non-genuine: that is expected
        for a sideloaded app.
      </p>
      <LinkPicker name="sideload-link" value={link} onChange={setLink} />
      {link === "ble" && <BleHint />}
      <div className="row">
        <button type="button" onClick={() => void connect()}>
          {conn ? "Reconnect device" : `Connect device (dashboard, ${LINK_LABEL[link]})`}
        </button>
        {conn && (
          <span className="mono">
            {deviceName(conn.targetId)} · OS {conn.version} · {LINK_LABEL[conn.link]}
          </span>
        )}
      </div>
      {conn?.link === "ble" && (
        <p className="hint">Bluetooth is slower than USB: an install can take several minutes. Keep the page open and the device close.</p>
      )}
      {connErr && <Warn level="danger">{connErr}</Warn>}

      <h3>ZKNOX apps</h3>
      <div className="app-grid">
        {catalog.map((app) => {
          const b = device ? app.builds[device] : undefined;
          return (
            <div className="app-card" key={app.id}>
              <strong>{app.label}</strong>
              <span className="hint">{app.description}</span>
              <span className="hint">
                Builds: {Object.keys(app.builds).length ? Object.keys(app.builds).map((d) => DEVICES[d]?.name ?? d).join(", ") : "none bundled yet"}
              </span>
              <button type="button" disabled={!conn || !b || r.running} onClick={() => void installFromCatalog(app)}>
                {conn && !b ? `No build for ${deviceName(conn.targetId)}` : `Install ${app.label}`}
              </button>
            </div>
          );
        })}
      </div>
      {catalog.every((a) => !Object.keys(a.builds).length) && (
        <p className="hint">
          No binary is bundled in this build. Add them with <code>npm run import-ledger-app -w front -- &lt;HybridSigner repo&gt; hybridsigner HybridSigner</code> (or{" "}
          another app id) after <code>make TARGET=…</code>, then commit <code>front/public/apps/</code>. Or load your own files below.
        </p>
      )}

      <details>
        <summary>Custom app (.hex + app.map)</summary>
        <div className="grid2">
          <Field label="Application (.hex)" hint={hexName || "build/<target>/bin/app.hex"}>
            <input type="file" accept=".hex" onChange={(e) => void readFile(e.target.files?.[0], "hex")} />
          </Field>
          <Field label="app.map (sizes)" hint="build/<target>/dbg/app.map">
            <input type="file" accept=".map" onChange={(e) => void readFile(e.target.files?.[0], "map")} />
          </Field>
          <Field label="app_load_params.json (optional)" hint="fills name, flags, API level, sizes">
            <input type="file" accept=".json" onChange={(e) => void readFile(e.target.files?.[0], "params")} />
          </Field>
          <Field label="App name">
            <input value={p.appName} onChange={set("appName")} placeholder="FALCON1024" />
          </Field>
          <Field label="API level" hint="must match the device OS (SDK API level)">
            <input value={p.apiLevel} onChange={set("apiLevel")} placeholder="e.g. 25" />
          </Field>
          <Field label="App flags">
            <input value={p.appFlags} onChange={set("appFlags")} placeholder="0x200" />
          </Field>
          <Field label="Data size (bytes)">
            <input value={p.dataSize} onChange={set("dataSize")} />
          </Field>
          <Field label="Install params size (bytes)">
            <input value={p.installParamsSize} onChange={set("installParamsSize")} />
          </Field>
        </div>
        <div className="row">
          <button type="button" disabled={!conn || !hexText || r.running} onClick={() => hexText && install(hexText, p)}>
            Install
          </button>
        </div>
      </details>

      <label className="check">
        <input type="checkbox" checked={deleteFirst} onChange={(e) => setDeleteFirst(e.target.checked)} />
        delete an app with the same name first
      </label>
      <label className="check">
        <input type="checkbox" checked={testCa} onChange={(e) => setTestCa(e.target.checked)} />
        use the ZKNOX test custom CA (private key = 1) for the secure channel and the app signature (only once that CA is enrolled)
      </label>

      {progress !== null && (
        <div className="progress" role="progressbar" aria-valuenow={Math.round(progress * 100)}>
          <div style={{ width: `${Math.round(progress * 100)}%` }} />
        </div>
      )}
      <StepsView {...r} />

      <details>
        <summary>Advanced: delete an app, custom CA (recovery mode)</summary>
        <div className="row">
          <input value={delName} onChange={(e) => setDelName(e.target.value)} placeholder="app name, e.g. FALCON1024" />
          <button
            type="button"
            className="secondary"
            disabled={!conn || !delName || r.running}
            onClick={() =>
              conn &&
              void r.run(async (onStep) => {
                const sc = await openSecureChannel(conn.dev, conn.targetId, { rootPrivateKey: channelKey() });
                await sc.deleteApp(delName);
                onStep({ label: "Deleted", value: delName, kind: "ok" });
              })
            }
          >
            Delete app
          </button>
        </div>
        <Warn>
          Custom CA: start the device in recovery mode (hold the right button / top-left corner while plugging it in), connect over
          USB (recovery mode has no Bluetooth), then enroll. The test CA private key is public (= 1): anyone can then sign apps that your device will trust. Devnet devices only.
        </Warn>
        <div className="row">
          <input value={caName} onChange={(e) => setCaName(e.target.value)} placeholder="CA name shown on the device" />
          <button
            type="button"
            className="secondary"
            disabled={!conn || !caName || r.running}
            onClick={() =>
              conn &&
              void r.run(async (onStep) => {
                const sc = await openSecureChannel(conn.dev, conn.targetId);
                await sc.setupCustomCA(caName, secp256k1.getPublicKey(TEST_CA_PRIVATE_KEY, false));
                onStep({ label: "Custom CA", value: `${caName} enrolled (public key = G)`, kind: "ok" });
              })
            }
          >
            Enroll test CA
          </button>
          <button
            type="button"
            className="secondary"
            disabled={!conn || r.running}
            onClick={() =>
              conn &&
              void r.run(async (onStep) => {
                const sc = await openSecureChannel(conn.dev, conn.targetId);
                await sc.resetCustomCA();
                onStep({ label: "Custom CA", value: "removed", kind: "ok" });
              })
            }
          >
            Remove custom CA
          </button>
        </div>
      </details>
    </section>
  );
}

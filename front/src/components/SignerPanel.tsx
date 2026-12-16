import { useState } from "react";
import { bytesToHex, hexToBytes, isHex } from "viem";
import { describeSigner, type SignerInfo } from "../lib/flows";
import { connectLedger, LEDGER_APPS } from "../lib/ledger";
import { loadSecret, storeSecret } from "../lib/secrets";
import { SCHEMES, SIZES } from "../lib/sizes";
import type { Backend, Scheme, SignerKind } from "../lib/types";
import { Field, Mono, Section, Warn } from "./common";

interface Props {
  backend: Backend;
  info: SignerInfo | null;
  onChange: (i: SignerInfo | null) => void;
}

export function SignerPanel({ backend, info, onChange }: Props) {
  const [scheme, setScheme] = useState<Scheme>(info?.scheme ?? "mldsa65");
  const [kind, setKind] = useState<SignerKind>(info?.kind ?? "noble");
  const [seed, setSeed] = useState(() => loadSecret("seed"));
  const [remember, setRemember] = useState(() => loadSecret("seed") !== "");
  const [path, setPath] = useState("");
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [closeLedger, setCloseLedger] = useState<() => Promise<void>>();

  const seedLen = SIZES[scheme].seed;
  const seedOk = isHex(seed) && seed.length === 2 + 2 * seedLen;

  async function activate() {
    setErr(undefined);
    setBusy(true);
    try {
      await closeLedger?.();
      setCloseLedger(undefined);
      let signer;
      if (kind === "noble") {
        if (!seedOk) throw new Error(`seed de ${seedLen} octets attendue (0x + ${2 * seedLen} hex)`);
        storeSecret("seed", seed, remember);
        signer = backend.sdk.nobleSigner(scheme, hexToBytes(seed));
      } else {
        const l = await connectLedger(backend, scheme, path || undefined);
        signer = l.signer;
        setCloseLedger(() => l.close);
      }
      onChange(await describeSigner(backend, signer));
    } catch (e) {
      onChange(null);
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section n={2} title="Signer post-quantique">
      <div className="radios">
        <strong>Schéma :</strong>
        {SCHEMES.map((s) => (
          <label key={s}>
            <input type="radio" name="scheme" checked={scheme === s} onChange={() => { setScheme(s); onChange(null); }} />
            {SIZES[s].label}
          </label>
        ))}
      </div>
      <div className="radios">
        <strong>Signer :</strong>
        <label>
          <input type="radio" name="kind" checked={kind === "noble"} onChange={() => { setKind("noble"); onChange(null); }} />
          noble (logiciel)
        </label>
        <label>
          <input type="radio" name="kind" checked={kind === "ledger"} onChange={() => { setKind("ledger"); onChange(null); }} />
          Ledger (WebHID)
        </label>
      </div>

      {kind === "noble" ? (
        <>
          <Warn level="danger">
            Devnet seulement : la seed est une clé privée manipulée par le navigateur. Ne l'utilisez jamais pour des fonds réels.
          </Warn>
          <Field label={`Seed (${seedLen} octets, hex)`}>
            <div className="row">
              <input
                type="password"
                autoComplete="off"
                spellCheck={false}
                className={seed && !seedOk ? "invalid" : ""}
                value={seed}
                placeholder="0x…"
                onChange={(e) => setSeed(e.target.value.trim())}
              />
              <button type="button" className="secondary" onClick={() => setSeed(bytesToHex(crypto.getRandomValues(new Uint8Array(seedLen))))}>
                Générer
              </button>
              <button type="button" className="secondary" disabled={!seed} onClick={() => void navigator.clipboard?.writeText(seed)}>
                Copier
              </button>
            </div>
          </Field>
          <label className="check">
            <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            mémoriser la seed en clair dans localStorage (sinon : mémoire seulement, perdue au rechargement)
          </label>
        </>
      ) : (
        <>
          <p>
            App attendue : <strong>{LEDGER_APPS[scheme]}</strong>. Chrome ou Edge, page servie en https ou sur localhost.
          </p>
          {scheme === "mldsa65" && (
            <Field label="Chemin de dérivation (optionnel)" hint="vide : chemin par défaut du SDK">
              <input value={path} placeholder="ex. m/44'/60'/0'/0/0" onChange={(e) => setPath(e.target.value.trim())} />
            </Field>
          )}
        </>
      )}

      <div className="row">
        <button type="button" disabled={busy || (kind === "noble" && !seedOk)} onClick={() => void activate()}>
          {kind === "noble" ? "Utiliser cette seed" : "Connecter le Ledger"}
        </button>
        {busy && <span className="muted">…</span>}
      </div>
      {err && <Warn level="danger">{err}</Warn>}

      {info && (
        <table className="kv">
          <tbody>
            <tr><th>Signer</th><td>{SIZES[info.scheme].label}, {info.kind}{backend.mock && <span className="badge">mock</span>}</td></tr>
            <tr><th>Clé brute</th><td>{info.rawPk.length.toLocaleString("fr-FR")} octets <Mono value={bytesToHex(info.rawPk)} max={48} /></td></tr>
            <tr><th>verifierPk</th><td>{info.verifierPk.length.toLocaleString("fr-FR")} octets <Mono value={bytesToHex(info.verifierPk)} max={48} /></td></tr>
            <tr><th>Signature (vérifieur)</th><td>{SIZES[info.scheme].verifierSig.toLocaleString("fr-FR")} octets</td></tr>
            <tr><th>pkHash</th><td><Mono value={info.pkHash} /></td></tr>
          </tbody>
        </table>
      )}
    </Section>
  );
}

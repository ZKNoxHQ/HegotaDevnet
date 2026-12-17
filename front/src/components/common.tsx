import { createContext, useContext, useState, type ReactNode } from "react";
import { isHex, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { EvmSigner } from "../lib/chain";
import type { Step } from "../lib/types";

export function Section(props: { n?: number; id?: string; title: string; children: ReactNode; disabled?: string }) {
  return (
    <section className={`card${props.disabled ? " locked" : ""}`} id={props.id ?? (props.n ? `etape-${props.n}` : undefined)}>
      <h2>
        {props.n ? <span className="num">{String(props.n).padStart(2, "0")}</span> : null} {props.title}
      </h2>
      {props.disabled ? <p className="muted locked-msg">{props.disabled}</p> : props.children}
    </section>
  );
}

export function Field(props: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <label className="field">
      <span className="label">{props.label}</span>
      {props.children}
      {props.hint && <span className="hint">{props.hint}</span>}
    </label>
  );
}

/** Long explanation folded under a one-line summary. */
export function More(props: { summary: string; children: ReactNode }) {
  return (
    <details className="more">
      <summary>{props.summary}</summary>
      <div className="more-body">{props.children}</div>
    </details>
  );
}

export function Warn(props: { children: ReactNode; level?: "warn" | "danger" | "info" }) {
  return <div className={`notice ${props.level ?? "warn"}`}>{props.children}</div>;
}

export function Mono(props: { value: string; max?: number }) {
  const [open, setOpen] = useState(false);
  const max = props.max ?? 66;
  const long = props.value.length > max;
  const shown = !long || open ? props.value : `${props.value.slice(0, max / 2)}…${props.value.slice(-max / 2 + 4)}`;
  return (
    <span className="mono">
      {shown}{" "}
      {long && (
        <button type="button" className="link" onClick={() => setOpen(!open)}>
          {open ? "less" : `all (${props.value.length} chars)`}
        </button>
      )}
      <button type="button" className="link" onClick={() => void navigator.clipboard?.writeText(props.value)}>
        copy
      </button>
    </span>
  );
}

/** A test secret (mnemonic) shown in full, with a copy button. Devnet only. */
export function SecretPhrase(props: { value: string; note?: ReactNode }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="secret">
      <span className="secret-words mono">
        {props.value.split(" ").map((w, i) => (
          <span key={i} className="secret-word">
            <span className="secret-n">{i + 1}</span>
            {w}
          </span>
        ))}
      </span>
      <button
        type="button"
        className="link"
        onClick={() => {
          void navigator.clipboard?.writeText(props.value);
          setCopied(true);
        }}
      >
        {copied ? "copied" : "copy"}
      </button>
      {props.note && <span className="hint">{props.note}</span>}
    </span>
  );
}

export function StepsView(props: { steps: Step[]; error?: string; running?: boolean }) {
  if (!props.steps.length && !props.error && !props.running) return null;
  return (
    <ol className="steps">
      {props.steps.map((s, i) => (
        <li key={i} className={`step ${s.kind ?? "info"}`}>
          <span className="step-label">{s.label}</span>
          {s.kind === "json" ? (
            <details>
              <summary>show</summary>
              <pre>{s.value}</pre>
            </details>
          ) : s.kind === "link" && s.href ? (
            <a href={s.href} target="_blank" rel="noreferrer">
              {s.value}
            </a>
          ) : s.kind === "hash" ? (
            <Mono value={s.value} />
          ) : s.kind === "secret" ? (
            <SecretPhrase value={s.value} />
          ) : (
            <span className="step-value">{s.value}</span>
          )}
        </li>
      ))}
      {props.running && <li className="step info">running…</li>}
      {props.error && (
        <li className="step error">
          <span className="step-label">Error</span>
          <span className="step-value">{props.error}</span>
        </li>
      )}
    </ol>
  );
}

/** Lance une action asynchrone en collectant ses étapes. */
export function useRunner() {
  const [steps, setSteps] = useState<Step[]>([]);
  const [error, setError] = useState<string>();
  const [running, setRunning] = useState(false);
  async function run<T>(fn: (onStep: (s: Step) => void) => Promise<T>): Promise<T | undefined> {
    setSteps([]);
    setError(undefined);
    setRunning(true);
    try {
      return await fn((s) => setSteps((prev) => [...prev, s]));
    } catch (e) {
      const err = e as { shortMessage?: string; message?: string };
      setError(err.shortMessage ?? err.message ?? String(e));
      return undefined;
    } finally {
      setRunning(false);
    }
  }
  return { steps, error, running, run };
}

export function isPrivateKey(v: string): v is Hex {
  return isHex(v) && v.length === 66;
}

export function addressOfKey(v: string): Address | null {
  try {
    return isPrivateKey(v) ? privateKeyToAccount(v).address : null;
  } catch {
    return null;
  }
}

/** Choix d'un signataire ECDSA : clé saisie ou wallet injecté. */
export function EcdsaPicker(props: {
  id: string;
  value: EvmSigner | null;
  onChange: (s: EvmSigner | null) => void;
  allowInjected?: boolean;
  keyHint?: ReactNode;
}) {
  const [mode, setMode] = useState<"local" | "injected">(props.value?.kind ?? "local");
  const [key, setKey] = useState(props.value?.kind === "local" ? props.value.privateKey : "");
  const [err, setErr] = useState<string>();
  const address = addressOfKey(key.trim());

  async function connectInjected() {
    setErr(undefined);
    const provider = window.ethereum;
    if (!provider) return setErr("no injected wallet (window.ethereum) detected");
    try {
      const accounts = (await provider.request({ method: "eth_requestAccounts" })) as Address[];
      if (!accounts[0]) throw new Error("no account authorized");
      props.onChange({ kind: "injected", address: accounts[0], provider });
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  return (
    <div className="picker">
      {props.allowInjected && (
        <div className="radios">
          <label>
            <input type="radio" name={`${props.id}-mode`} checked={mode === "local"} onChange={() => { setMode("local"); props.onChange(address ? { kind: "local", privateKey: key.trim() as Hex } : null); }} />
            ECDSA private key
          </label>
          <label>
            <input type="radio" name={`${props.id}-mode`} checked={mode === "injected"} onChange={() => { setMode("injected"); props.onChange(null); }} />
            Injected wallet (EIP-1193)
          </label>
        </div>
      )}
      {mode === "local" ? (
        <Field label="ECDSA private key (0x + 64 hex)" hint={address ? <>address: <span className="mono">{address}</span></> : props.keyHint}>
          <input
            type="password"
            autoComplete="off"
            spellCheck={false}
            value={key}
            placeholder="0x…"
            onChange={(e) => {
              const v = e.target.value;
              setKey(v);
              props.onChange(isPrivateKey(v.trim()) ? { kind: "local", privateKey: v.trim() as Hex } : null);
            }}
          />
        </Field>
      ) : (
        <div className="row">
          <button type="button" onClick={() => void connectInjected()}>
            Connect wallet
          </button>
          {props.value?.kind === "injected" && <span className="mono">{props.value.address}</span>}
        </div>
      )}
      {err && <Warn level="danger">{err}</Warn>}
    </div>
  );
}

/**
 * Session Ethereum wallet that pays gas (funder of new accounts, 8141 sponsor, relayer): an injected EIP-1193 wallet,
 * a generated test wallet (mnemonic remembered in localStorage) or a key typed by hand (memory only). See Wallet.tsx.
 */
export const PayerContext = createContext<{
  payer: EvmSigner | null;
  setPayer: (s: EvmSigner | null) => void;
  /** Advanced, hidden by default: a sponsor EOA distinct from the session wallet (memory only). null = same EOA. */
  sponsorOverride?: EvmSigner | null;
  setSponsorOverride?: (s: EvmSigner | null) => void;
}>({
  payer: null,
  setPayer: () => {},
});
export const usePayer = () => useContext(PayerContext);

/**
 * The 8141 sponsor: by default the same EOA as the one that funds / deploys the account (the session wallet), unless a
 * distinct sponsor was set under Advanced. It signs a raw hash, so it must be a local key (null otherwise).
 */
export function useSponsor(): { sponsor: EvmSigner | null; distinct: boolean } {
  const { payer, sponsorOverride } = usePayer();
  if (sponsorOverride) return { sponsor: sponsorOverride, distinct: true };
  return { sponsor: payer?.kind === "local" ? payer : null, distinct: false };
}

export function payerAddress(s: EvmSigner): Address {
  return s.kind === "local" ? privateKeyToAccount(s.privateKey).address : s.address;
}

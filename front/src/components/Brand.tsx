import type { ReactNode } from "react";

/** Habillage « ZKNOX Hegota Bunker » : logo, barre du haut, étapes. Purement visuel. */

export function BunkerLogo(props: { size?: number }) {
  const s = props.size ?? 34;
  return (
    <svg className="logo" width={s} height={s} viewBox="0 0 64 64" aria-hidden="true">
      <defs>
        <linearGradient id="zk-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#111318" />
          <stop offset="1" stopColor="#3b5bdb" />
        </linearGradient>
      </defs>
      {/* coque du bunker : hexagone */}
      <path d="M32 3 57 17.5v29L32 61 7 46.5v-29Z" fill="none" stroke="url(#zk-g)" strokeWidth="4" strokeLinejoin="round" />
      {/* porte blindée */}
      <path d="M20 46V31a12 12 0 0 1 24 0v15Z" fill="url(#zk-g)" opacity="0.18" />
      <path d="M20 46V31a12 12 0 0 1 24 0v15" fill="none" stroke="url(#zk-g)" strokeWidth="3.5" strokeLinecap="round" />
      <circle cx="32" cy="34" r="4" fill="url(#zk-g)" />
      <path d="M32 38v5" stroke="url(#zk-g)" strokeWidth="3.5" strokeLinecap="round" />
    </svg>
  );
}

export type Tab = "wallet" | "contracts" | "ledger";
export const TABS: { id: Tab; label: string; hash: string }[] = [
  { id: "wallet", label: "Wallet", hash: "#wallet" },
  { id: "contracts", label: "Network & contracts", hash: "#contracts" },
  { id: "ledger", label: "Ledger apps", hash: "#ledger" },
];
/** Tab of a location hash (older links: #sideload → Ledger apps). */
export function tabOfHash(h: string): Tab {
  if (h === "#contracts") return "contracts";
  if (h === "#ledger" || h === "#sideload") return "ledger";
  return "wallet";
}

export function TopBar(props: { chainId: number | null; chainError?: string; mock: boolean; tab?: Tab; onTab?: (t: Tab) => void; wallet?: ReactNode }) {
  const state = props.mock ? "mock" : props.chainId !== null ? "ok" : props.chainError ? "down" : "wait";
  const text =
    state === "mock" ? "mock" : state === "ok" ? `chain ${props.chainId}` : state === "down" ? "RPC unreachable" : "connecting…";
  return (
    <div className="topbar">
      <div className="topbar-inner">
        <a className="brand" href="#top">
          <BunkerLogo />
          <span className="brand-text">
            <span className="brand-zknox">ZKNOX</span>
            <span className="brand-name">Hegota Bunker</span>
          </span>
        </a>
        <span className="topbar-right">
        {props.onTab && (
          <nav className="tabs" aria-label="Sections">
            {TABS.map((t) => (
              <a
                key={t.id}
                href={t.hash}
                className={`tab${props.tab === t.id ? " on" : ""}`}
                aria-current={props.tab === t.id ? "page" : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  props.onTab?.(t.id);
                }}
              >
                {t.label}
              </a>
            ))}
          </nav>
        )}
        <span className={`net-pill ${state}`} title="hegota-devnet-0">
          <span className="dot" /> hegota-devnet-0 · {text}
        </span>
        {props.wallet}
        </span>
      </div>
    </div>
  );
}

export function Stepper(props: { done: boolean[] }) {
  const labels = ["Signer", "Account", "Send"];
  const current = props.done.findIndex((d) => !d);
  return (
    <nav className="stepper" aria-label="Steps">
      {labels.map((l, i) => (
        <a key={l} href={`#etape-${i + 1}`} className={`stepper-item${props.done[i] ? " done" : ""}${i === current ? " current" : ""}`}>
          <span className="stepper-num">{props.done[i] ? "✓" : i + 1}</span>
          <span className="stepper-label">{l}</span>
        </a>
      ))}
    </nav>
  );
}

import { useState } from "react";
import { bytesToHex, parseEther } from "viem";
import type { AppConfig } from "../config";
import type { Chain } from "../lib/chain";
import { describeSigner, onboardAccount8141, type AccountInfo, type SignerInfo } from "../lib/flows";
import { createKey, defaultBackend, type KeyBackend, type StatefulScheme } from "../lib/keystore";
import { loadSecret, storeSecret } from "../lib/secrets";
import { keystoreSigner } from "../lib/softsigner";
import { SIZES } from "../lib/sizes";
import type { Backend } from "../lib/types";
import { Field, PayerPicker, StepsView, usePayer, useRunner, Warn } from "./common";

type QuickScheme = StatefulScheme | "mldsa65";
/**
 * Schemes Quick start offers. Stateful keys live with their counter in the browser keystore; the ML-DSA-65 seed is
 * remembered in localStorage (plain text, devnet only), like the "remember" box of the signer step. Both survive a reload.
 */
const QUICK: { scheme: QuickScheme; note: string }[] = [
  { scheme: "mldsa65", note: "NIST ML-DSA (noble), sponsored 8141, ≈ 2.8 M gas per transaction. Seed remembered in plain text in localStorage" },
  { scheme: "ethshrincs", note: "direct 8141, no sponsor, ≈ 0.27 M gas per transaction. Key and counter in the browser keystore (IndexedDB)" },
  { scheme: "hss", note: "sponsored 8141, ≈ 0.5 M gas per transaction, 1,024 signatures. Key and counter in the browser keystore (IndexedDB)" },
];

/**
 * One click: a new software key in the browser keystore, the signer, then a delegated 8141 account funded by the
 * session gas payer.
 */
export function QuickStart(props: {
  backend: Backend;
  chain: Chain | null;
  chainId: number | null;
  config: AppConfig;
  onSigner: (i: SignerInfo) => void;
  onAccount: (a: AccountInfo) => void;
  keyBackend?: KeyBackend;
}) {
  const { payer } = usePayer();
  const [scheme, setScheme] = useState<QuickScheme>("ethshrincs");
  const [fund, setFund] = useState("0.05");
  const [ks] = useState<KeyBackend>(() => props.keyBackend ?? defaultBackend());
  const r = useRunner();
  let fundWei: bigint | null = null;
  try {
    fundWei = parseEther(fund || "0");
  } catch {
    fundWei = null;
  }
  const blocked = !props.chain || props.chainId === null ? "RPC unavailable" : !props.config.pqAccountImpl ? "no PQAccount implementation for this network" : undefined;

  return (
    <section className="card quick" id="quick-start">
      <h2>Quick start</h2>
      <p>
        One click: a new software key in this browser, then your 8141 account, funded by the gas payer. You can then send from step 3.
      </p>
      <div className="radios">
        <strong>Scheme</strong>
        {QUICK.map((q) => (
          <label key={q.scheme} title={q.note}>
            <input type="radio" name="quick-scheme" checked={scheme === q.scheme} onChange={() => setScheme(q.scheme)} />
            {SIZES[q.scheme].label}
          </label>
        ))}
      </div>
      <p className="hint">{QUICK.find((q) => q.scheme === scheme)!.note}. Devnet only.</p>
      <PayerPicker role="Funder" />
      <Field label="ETH sent to the new account">
        <input className={fundWei === null ? "invalid" : ""} value={fund} onChange={(e) => setFund(e.target.value)} />
      </Field>
      {blocked && <Warn>{blocked}</Warn>}
      <div className="row">
        <button
          type="button"
          disabled={!payer || fundWei === null || !!blocked || r.running}
          onClick={() =>
            void r.run(async (onStep) => {
              let info: SignerInfo;
              if (scheme === "mldsa65") {
                // never overwrite a remembered seed: its account would become unreachable
                if (loadSecret("seed")) throw new Error("a seed is already remembered in this browser: use it from step 1 (or forget it there first)");
                const seed = crypto.getRandomValues(new Uint8Array(SIZES.mldsa65.seed));
                storeSecret("seed", bytesToHex(seed), true);
                onStep({ label: "Key", value: "ML-DSA-65, new seed remembered in localStorage (plain text, devnet only)" });
                info = await describeSigner(props.backend, props.backend.sdk.nobleSigner("mldsa65", seed));
              } else {
                if (!ks.durable) throw new Error("no IndexedDB in this browser: a stateful key would lose its counter, refused");
                const key = await createKey(ks, { scheme, seed: crypto.getRandomValues(new Uint8Array(SIZES[scheme].seed)), next: 0 });
                onStep({ label: "Key", value: `${SIZES[scheme].label}, new key "${key.label}" in the browser keystore` });
                await new Promise((res) => setTimeout(res, 30));
                const { signer, extras } = keystoreSigner(props.backend, ks, key);
                info = { ...(await describeSigner(props.backend, signer, extras)), keyId: key.id };
              }
              props.onSigner(info);
              onStep({ label: "pkHash", value: info.pkHash, kind: "hash" });
              const a = await onboardAccount8141({
                backend: props.backend, chain: props.chain!, cfg: props.config, chainId: props.chainId!, info, funder: payer!, fund: fundWei!, onStep,
              });
              props.onAccount(a);
            })
          }
        >
          Create key & account
        </button>
      </div>
      <StepsView {...r} />
    </section>
  );
}

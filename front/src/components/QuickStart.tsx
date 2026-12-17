import { useState } from "react";
import { parseEther } from "viem";
import type { AppConfig } from "../config";
import type { Chain } from "../lib/chain";
import { describeSigner, onboardAccount8141, type AccountInfo, type SignerInfo } from "../lib/flows";
import { createKey, defaultBackend, type KeyBackend, type StatefulScheme } from "../lib/keystore";
import { DEFAULT_PATH } from "../lib/ledger";
import { defaultPqPhrase, newPqPhrase, phraseSigner, rememberPqPhrase } from "../lib/pqphrase";
import { keystoreSigner } from "../lib/softsigner";
import { SIZES } from "../lib/sizes";
import type { Backend } from "../lib/types";
import { Field, StepsView, usePayer, useRunner, Warn } from "./common";
import { PayerPicker } from "./Wallet";

type QuickScheme = StatefulScheme | "mldsa65";
/**
 * Schemes Quick start offers. Stateful keys live with their counter in the browser keystore; the ML-DSA-65 key derives
 * from the PQ seed phrase (HybridSigner derivation: the same phrase in a Ledger gives the same key), remembered in
 * localStorage (plain text, devnet only). Both survive a reload.
 */
const QUICK: { scheme: QuickScheme; note: string }[] = [
  { scheme: "mldsa65", note: "NIST ML-DSA, sponsored 8141, ≈ 2.8 M gas per transaction. Key from the seed phrase (Ledger-compatible), remembered in plain text in localStorage" },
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
                // the phrase already in use (PQ phrase, else the test wallet's), or a new one: a phrase is never replaced
                let phrase = defaultPqPhrase(payer);
                if (!phrase) {
                  phrase = newPqPhrase();
                  onStep({ label: "Seed phrase", value: phrase, kind: "secret" });
                }
                rememberPqPhrase(phrase, true);
                onStep({ label: "Key", value: `ML-DSA-65 from the seed phrase, ${DEFAULT_PATH.mldsa65} (HybridSigner derivation)` });
                info = { ...(await describeSigner(props.backend, await phraseSigner(props.backend, "mldsa65", phrase))), source: "phrase", path: DEFAULT_PATH.mldsa65 };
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

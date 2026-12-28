import { useEffect, useState } from "react";
import { isAddress } from "viem";
import { DEFAULT_CONFIG, normalizeConfig, PROXY_RPC_PATH, type AppConfig } from "../config";
import { withDeployment } from "../lib/deployments";
import { DIRECT_8141, SCHEMES, SIZES } from "../lib/sizes";
import type { Deployment } from "../lib/deployments";
import type { Scheme } from "../lib/types";
import { Field, Mono, Section, Warn } from "./common";

interface Props {
  config: AppConfig;
  onSave: (c: AppConfig) => void;
  chainId: number | null;
  chainError?: string;
  onReloadChainId: () => void;
  mock: boolean;
  /** deployments/<chainid>.json du chain id courant : adresses utilisées quand le champ est vide. */
  deployment?: Deployment | null;
}

function AddrInput(props: { value: string; onChange: (v: string) => void; placeholder?: string }) {
  const bad = props.value !== "" && !isAddress(props.value);
  return (
    <input
      className={bad ? "invalid" : ""}
      spellCheck={false}
      value={props.value}
      placeholder={props.placeholder ?? "0x… (not deployed)"}
      onChange={(e) => props.onChange(e.target.value.trim())}
    />
  );
}

export function NetworkPanel({ config, onSave, chainId, chainError, onReloadChainId, mock, deployment }: Props) {
  const fromDeployment = (a: string | undefined) => (a ? `${a} (deployments/${deployment?.chainId}.json)` : undefined);
  const [draft, setDraft] = useState(config);
  useEffect(() => setDraft(config), [config]);
  const dirty = JSON.stringify(draft) !== JSON.stringify(config);

  const setVerifier = (s: Scheme, k: "relayVerifier" | "proofVerifier", v: string) =>
    setDraft({ ...draft, verifiers: { ...draft.verifiers, [s]: { ...draft.verifiers[s], [k]: v } } });

  const invalid = [draft.pqAccountImpl, ...SCHEMES.flatMap((s) => [draft.verifiers[s].relayVerifier, draft.verifiers[s].proofVerifier])].some(
    (a) => a !== "" && !isAddress(a),
  );

  return (
    <Section id="contracts" title="Network & contracts">
      <div className="radios">
        <strong>Mode</strong>
        <label>
          <input type="radio" name="cfgmode" checked={draft.mode === "default"} onChange={() => setDraft({ ...draft, mode: "default" })} />
          Default
        </label>
        <label>
          <input type="radio" name="cfgmode" checked={draft.mode === "custom"} onChange={() => setDraft({ ...draft, mode: "custom" })} />
          Custom
        </label>
      </div>
      <p className="hint">
        {draft.mode === "default"
          ? "Public hegota-devnet-0 RPC and the contract addresses bundled in this build: nothing to configure."
          : "Your own RPC, explorer and contract addresses (an empty address falls back to the bundled deployment)."}
      </p>
      {draft.mode === "default" ? (
        <DefaultView deployment={deployment} chainId={chainId} />
      ) : (
      <>
      <div className="grid2">
        <Field label="RPC" hint={draft.rpcUrl.startsWith("/") ? "same-origin proxy to the public devnet RPC" : undefined}>
          <input value={draft.rpcUrl} onChange={(e) => setDraft({ ...draft, rpcUrl: e.target.value.trim() })} />
        </Field>
        <Field label="Explorer">
          <input value={draft.explorerUrl} onChange={(e) => setDraft({ ...draft, explorerUrl: e.target.value.trim() })} />
        </Field>
      </div>
      <p>
        Chain id (eth_chainId):{" "}
        {chainId !== null ? <strong className="mono">{chainId} (0x{chainId.toString(16)})</strong> : <em>unknown</em>}
        {mock && <span className="badge">mock</span>}{" "}
        <button type="button" className="link" onClick={onReloadChainId}>
          reload
        </button>
      </p>
      {chainError && (
        <Warn level="danger">
          RPC unreachable: {chainError}
          {config.rpcUrl.startsWith("/") ? (
            <p className="hint">
              <code>{config.rpcUrl}</code> is the same-origin proxy: it only exists under <code>npm run dev</code> / <code>npm run preview</code> (Vite) or
              on Netlify (<code>netlify.toml</code>). Serving <code>dist/</code> with another static server requires the same rewrite.
            </p>
          ) : (
            <p className="hint">
              Browsers block RPCs that do not send CORS headers (the public hegota-devnet-0 RPC does not).{" "}
              <button type="button" className="link" onClick={() => onSave(normalizeConfig({ ...config, rpcUrl: PROXY_RPC_PATH }))}>
                Use the {PROXY_RPC_PATH} proxy
              </button>
            </p>
          )}
        </Warn>
      )}

      <h3>Deployed contracts</h3>
      {deployment ? (
        <p className="hint">
          Empty field = address from <code>contracts/deployments/{deployment.chainId}.json</code> (written by <code>Deploy.s.sol</code>, bundled
          at build time); an address typed here takes precedence.
        </p>
      ) : (
        <p className="hint">No <code>contracts/deployments/&lt;chain id&gt;.json</code> for this network in this build: enter the addresses.</p>
      )}
      <Field label="PQAccount implementation (8141 account and 7702 delegate; V7 accepts every scheme and compact ML-DSA-65 keys; V6 every scheme with 38 kB ML-DSA-65 keys)">
        <AddrInput
          value={draft.pqAccountImpl}
          placeholder={fromDeployment(deployment?.pqAccountImpl)}
          onChange={(v) => setDraft({ ...draft, pqAccountImpl: v as AppConfig["pqAccountImpl"] })}
        />
      </Field>
      <Field label="ML-DSA-65p key layout (must match the implementation behind its verifier)">
        <select value={draft.mldsa65pLayout} onChange={(e) => setDraft({ ...draft, mldsa65pLayout: e.target.value as AppConfig["mldsa65pLayout"] })}>
          <option value="">{deployment?.mldsa65pLayout ? `DFQ65${deployment.mldsa65pLayout} (deployments/${deployment.chainId}.json)` : "from the deployment"}</option>
          <option value="G3">DFQ65G3 (2 contracts, Amsterdam chains)</option>
          <option value="X2">DFQ65X2 (4 contracts, Osaka chains)</option>
        </select>
      </Field>
      {SCHEMES.map((s) => (
        <div className="grid2" key={s}>
          <Field label={`${SIZES[s].label}: ERC-7913 verifier (relayer)`}>
            <AddrInput
              value={draft.verifiers[s].relayVerifier}
              placeholder={fromDeployment(deployment?.relayVerifier[s])}
              onChange={(v) => setVerifier(s, "relayVerifier", v)}
            />
          </Field>
          {DIRECT_8141[s] === "none" ? (
            <Field label={`${SIZES[s].label}: 8141 PROOF verifier`} hint="none: HSS uses the sponsored 8141 route or the relayer">
              <input disabled value="" placeholder="n/a" />
            </Field>
          ) : (
            <Field label={`${SIZES[s].label}: 8141 PROOF verifier`} hint="ZKNOX_*_proof, not the ERC-7913 verifier">
              <AddrInput
                value={draft.verifiers[s].proofVerifier}
                placeholder={fromDeployment(deployment?.proofVerifier[s])}
                onChange={(v) => setVerifier(s, "proofVerifier", v)}
              />
            </Field>
          )}
        </div>
      ))}
      </>
      )}
      <div className="row">
        <button type="button" disabled={!dirty || (invalid && draft.mode === "custom")} onClick={() => onSave(normalizeConfig(draft))}>
          Save
        </button>
        <button type="button" className="secondary" disabled={!dirty} onClick={() => setDraft(config)}>
          Cancel
        </button>
        {draft.mode === "custom" && (
          <button type="button" className="secondary" onClick={() => setDraft({ ...DEFAULT_CONFIG, mode: "custom" })}>
            Clear custom values
          </button>
        )}
        {invalid && draft.mode === "custom" && <span className="error-text">invalid address</span>}
      </div>
    </Section>
  );
}

/** Read-only view of the settings in force in default mode. */
function DefaultView({ deployment, chainId }: { deployment?: Deployment | null; chainId: number | null }) {
  const eff = withDeployment(DEFAULT_CONFIG, deployment ?? null);
  const a = (x: string) => (x ? <Mono value={x} max={14} /> : <span className="muted">not deployed</span>);
  return (
    <>
      <table className="kv">
        <tbody>
          <tr><th>RPC</th><td><code>{DEFAULT_CONFIG.rpcUrl}</code> <span className="muted">(same-origin proxy to the public RPC)</span></td></tr>
          <tr><th>Explorer</th><td>{DEFAULT_CONFIG.explorerUrl}</td></tr>
          <tr><th>Chain id</th><td>{chainId ?? <em>unknown</em>}</td></tr>
          <tr>
            <th>Contracts</th>
            <td>{deployment ? <code>contracts/deployments/{deployment.chainId}.json</code> : <span className="error-text">no deployment file for this chain in this build: use Custom</span>}</td>
          </tr>
        </tbody>
      </table>
      {deployment && (
        <details>
          <summary>Addresses in use</summary>
          <table className="kv">
            <tbody>
              <tr><th>PQAccount implementation</th><td>{a(eff.pqAccountImpl)}</td></tr>
              <tr><th>ML-DSA-65p key layout</th><td>{eff.mldsa65pLayout ? `DFQ65${eff.mldsa65pLayout}` : "not deployed"}</td></tr>
              {SCHEMES.map((s) => (
                <tr key={s}>
                  <th>{SIZES[s].label}</th>
                  <td>
                    ERC-7913 {a(eff.verifiers[s].relayVerifier)}
                    {DIRECT_8141[s] !== "none" && <> · PROOF {a(eff.verifiers[s].proofVerifier)}</>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </>
  );
}

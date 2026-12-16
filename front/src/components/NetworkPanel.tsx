import { useEffect, useState } from "react";
import { isAddress } from "viem";
import { DEFAULT_CONFIG, normalizeConfig, type AppConfig } from "../config";
import { SCHEMES, SIZES } from "../lib/sizes";
import type { Deployment } from "../lib/deployments";
import type { Scheme } from "../lib/types";
import { Field, Section, Warn } from "./common";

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
      placeholder={props.placeholder ?? "0x… (non déployé)"}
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
    <Section n={1} title="Réseau et compte">
      <div className="grid2">
        <Field label="RPC">
          <input value={draft.rpcUrl} onChange={(e) => setDraft({ ...draft, rpcUrl: e.target.value.trim() })} />
        </Field>
        <Field label="Explorateur">
          <input value={draft.explorerUrl} onChange={(e) => setDraft({ ...draft, explorerUrl: e.target.value.trim() })} />
        </Field>
      </div>
      <p>
        Chain id (eth_chainId) :{" "}
        {chainId !== null ? <strong className="mono">{chainId} (0x{chainId.toString(16)})</strong> : <em>inconnu</em>}
        {mock && <span className="badge">mock</span>}{" "}
        <button type="button" className="link" onClick={onReloadChainId}>
          relire
        </button>
      </p>
      {chainError && <Warn level="danger">RPC injoignable : {chainError}</Warn>}

      <h3>Adresses déployées</h3>
      {deployment ? (
        <p className="hint">
          Champ vide = adresse de <code>contracts/deployments/{deployment.chainId}.json</code> (sortie de <code>Deploy.s.sol</code>, lue au
          build) ; une adresse saisie l'emporte.
        </p>
      ) : (
        <p className="hint">Pas de fichier <code>contracts/deployments/&lt;chain id&gt;.json</code> pour ce réseau au build : adresses à saisir.</p>
      )}
      <Field label="Implémentation PQAccount (compte 8141 et délégué 7702)">
        <AddrInput
          value={draft.pqAccountImpl}
          placeholder={fromDeployment(deployment?.pqAccountImpl)}
          onChange={(v) => setDraft({ ...draft, pqAccountImpl: v as AppConfig["pqAccountImpl"] })}
        />
      </Field>
      {SCHEMES.map((s) => (
        <div className="grid2" key={s}>
          <Field label={`${SIZES[s].label} : vérifieur ERC-7913 (relayer)`}>
            <AddrInput
              value={draft.verifiers[s].relayVerifier}
              placeholder={fromDeployment(deployment?.relayVerifier[s])}
              onChange={(v) => setVerifier(s, "relayVerifier", v)}
            />
          </Field>
          <Field label={`${SIZES[s].label} : vérifieur PROOF 8141`} hint="ZKNOX_*_proof, pas le vérifieur ERC-7913">
            <AddrInput
              value={draft.verifiers[s].proofVerifier}
              placeholder={fromDeployment(deployment?.proofVerifier[s])}
              onChange={(v) => setVerifier(s, "proofVerifier", v)}
            />
          </Field>
        </div>
      ))}
      <details>
        <summary>Avancé : valeur uint8 « scheme » passée à initialize()</summary>
        <p className="hint">La spec ne fixe pas ces valeurs : alignez-les sur PQAccount.</p>
        <div className="grid2">
          {SCHEMES.map((s) => (
            <Field key={s} label={SIZES[s].label}>
              <input
                type="number"
                min={0}
                max={255}
                value={draft.schemeIds[s]}
                onChange={(e) => setDraft({ ...draft, schemeIds: { ...draft.schemeIds, [s]: Number(e.target.value) } })}
              />
            </Field>
          ))}
        </div>
      </details>
      <div className="row">
        <button type="button" disabled={!dirty || invalid} onClick={() => onSave(normalizeConfig(draft))}>
          Enregistrer (localStorage)
        </button>
        <button type="button" className="secondary" disabled={!dirty} onClick={() => setDraft(config)}>
          Annuler
        </button>
        <button type="button" className="secondary" onClick={() => setDraft(DEFAULT_CONFIG)}>
          Valeurs par défaut
        </button>
        {invalid && <span className="error-text">adresse invalide</span>}
      </div>
    </Section>
  );
}

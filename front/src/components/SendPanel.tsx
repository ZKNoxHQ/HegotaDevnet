import { useState } from "react";
import { parseEther } from "viem";
import type { AppConfig } from "../config";
import type { Chain, EvmSigner } from "../lib/chain";
import { parseCall, sendFrameTx, sendRelayed, type AccountInfo, type SignerInfo } from "../lib/flows";
import { MAX_VERIFY_GAS } from "../lib/sizes";
import type { Backend } from "../lib/types";
import { EcdsaPicker, Field, Section, StepsView, useRunner, Warn } from "./common";

interface Props {
  backend: Backend;
  config: AppConfig;
  chain: Chain | null;
  chainId: number | null;
  info: SignerInfo | null;
  account: AccountInfo | null;
}

export function SendPanel({ backend, config, chain, chainId, info, account }: Props) {
  const [kind, setKind] = useState<"eth" | "call">("eth");
  const [route, setRoute] = useState<"8141" | "relayer">("8141");
  const [to, setTo] = useState("");
  const [value, setValue] = useState("0");
  const [data, setData] = useState("");
  const [relayer, setRelayer] = useState<EvmSigner | null>(null);
  const [nonce, setNonce] = useState("");
  const r = useRunner();

  const disabled = !info ? "Choisissez d'abord un signer (étape 2)." : !account ? "Créez ou sélectionnez d'abord un compte (étape 3)." : !chain || chainId === null ? "RPC indisponible." : undefined;

  let parsed: { value: bigint } | { error: string };
  try {
    parsed = { value: parseEther(value || "0") };
  } catch {
    parsed = { error: "montant invalide" };
  }
  const nonceOk = nonce === "" || /^\d+$/.test(nonce);

  function submit() {
    if (!chain || !info || !account || chainId === null || "error" in parsed) return;
    const v = parsed.value;
    void r.run(async (onStep) => {
      const call = parseCall(to, v, kind === "eth" ? "0x" : data);
      const common = { backend, chain, cfg: config, chainId, info, account, calls: [call], onStep };
      if (route === "8141") return sendFrameTx(common);
      if (!relayer) throw new Error("clé du relayer manquante");
      return sendRelayed({ ...common, relayer, nonce: nonce === "" ? undefined : BigInt(nonce) });
    });
  }

  return (
    <Section n={4} title="Envoi" disabled={disabled}>
      <div className="radios">
        <strong>Opération :</strong>
        <label>
          <input type="radio" name="op" checked={kind === "eth"} onChange={() => setKind("eth")} />
          transfert ETH
        </label>
        <label>
          <input type="radio" name="op" checked={kind === "call"} onChange={() => setKind("call")} />
          appel arbitraire
        </label>
      </div>
      <div className="grid2">
        <Field label="Destinataire (to)">
          <input spellCheck={false} placeholder="0x…" value={to} onChange={(e) => setTo(e.target.value.trim())} />
        </Field>
        <Field label="Valeur (ETH)">
          <input className={"error" in parsed ? "invalid" : ""} value={value} onChange={(e) => setValue(e.target.value.trim())} />
        </Field>
      </div>
      {kind === "call" && (
        <Field label="Data (hex)">
          <textarea spellCheck={false} rows={3} placeholder="0x…" value={data} onChange={(e) => setData(e.target.value.trim())} />
        </Field>
      )}

      <div className="radios">
        <strong>Route :</strong>
        <label>
          <input type="radio" name="sendroute" checked={route === "8141"} onChange={() => setRoute("8141")} />
          frame tx 8141
        </label>
        <label>
          <input type="radio" name="sendroute" checked={route === "relayer"} onChange={() => setRoute("relayer")} />
          relayer (executeRelayed)
        </label>
      </div>

      {route === "8141" ? (
        <Warn>
          La vérification {info ? (info.scheme === "mldsa65" ? "ML-DSA-65" : "Falcon-1024") : "PQ"} dans la frame PROOF coûte bien plus que le
          plafond de {MAX_VERIFY_GAS.toLocaleString("fr-FR")} gas (MAX_VERIFY_GAS) des règles du mempool public EIP-8141 : la RPC peut refuser
          la transaction ou ne jamais la propager. Il faut alors un nœud ou un mempool qui l'accepte hors règles publiques.
        </Warn>
      ) : (
        <>
          <p>
            Le relayer (clé ECDSA tierce, qui paie le gas) envoie <code>executeRelayed(calls, nonce, deadline, verifierPk, sig)</code> au compte ;
            la signature PQ porte sur le digest EIP-712 <code>RelayedExecution</code>.
          </p>
          <EcdsaPicker id="relayer" value={relayer} onChange={setRelayer} allowInjected />
          <Field label="Nonce relayer" hint="vide : lu par relayNonce() sur le compte">
            <input className={nonceOk ? "" : "invalid"} value={nonce} placeholder="auto" onChange={(e) => setNonce(e.target.value.trim())} />
          </Field>
        </>
      )}

      <div className="row">
        <button type="button" disabled={r.running || "error" in parsed || !nonceOk || (route === "relayer" && !relayer)} onClick={submit}>
          {info?.kind === "ledger" ? "Signer sur le Ledger et envoyer" : "Signer et envoyer"}
        </button>
      </div>
      <StepsView {...r} />
    </Section>
  );
}

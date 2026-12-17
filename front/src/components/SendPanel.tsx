import { useEffect, useState } from "react";
import { parseEther } from "viem";
import type { AppConfig } from "../config";
import type { Chain } from "../lib/chain";
import { parseCall, sendFrameTx, sendRelayed, sendSponsoredFrameTx, type AccountInfo, type SignerInfo } from "../lib/flows";
import { DIRECT_8141, MAX_VERIFY_GAS, SIZES } from "../lib/sizes";
import type { Backend } from "../lib/types";
import { Field, More, Section, StepsView, usePayer, useRunner, useSponsor, Warn } from "./common";
import { PayerPicker, SponsorPicker } from "./Wallet";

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
  const sponsoredAvailable = typeof backend.frametx.buildSponsoredPqFrameTx === "function";
  const [route, setRoute] = useState<"8141" | "8141s" | "relayer">(sponsoredAvailable ? "8141s" : "relayer");
  const [to, setTo] = useState("");
  const [value, setValue] = useState("0");
  const [data, setData] = useState("");
  const { payer } = usePayer();
  const relayer = payer;
  const { sponsor } = useSponsor();
  const [nonce, setNonce] = useState("");
  const r = useRunner();
  const direct = info ? DIRECT_8141[info.scheme] : "over-cap";
  // automatic route: direct 8141 when the PQ verification fits MAX_VERIFY_GAS (SHRINCS, ETHSHRINCS), else sponsored 8141
  const auto: "8141" | "8141s" | "relayer" = direct === "ok" ? "8141" : sponsoredAvailable ? "8141s" : "relayer";
  useEffect(() => setRoute(auto), [auto]);
  const ROUTE_NAME = { "8141": "direct 8141 frame tx (the account pays, no sponsor)", "8141s": "sponsored 8141 frame tx (the gas payer pays)", relayer: "relayer (executeRelayed, the gas payer pays)" } as const;

  const disabled = !info ? "Pick a signer first (step 1)." : !account ? "Create or select an account first (step 2)." : !chain || chainId === null ? "RPC unavailable." : undefined;

  let parsed: { value: bigint } | { error: string };
  try {
    parsed = { value: parseEther(value || "0") };
  } catch {
    parsed = { error: "invalid amount" };
  }
  const nonceOk = nonce === "" || /^\d+$/.test(nonce);

  function submit() {
    if (!chain || !info || !account || chainId === null || "error" in parsed) return;
    const v = parsed.value;
    void r.run(async (onStep) => {
      const call = parseCall(to, v, kind === "eth" ? "0x" : data);
      const common = { backend, chain, cfg: config, chainId, info, account, calls: [call], onStep };
      if (route === "8141") return sendFrameTx(common);
      if (route === "8141s") {
        if (!sponsor) throw new Error("sponsor key missing");
        return sendSponsoredFrameTx({ ...common, sponsor });
      }
      if (!relayer) throw new Error("relayer key missing");
      return sendRelayed({ ...common, relayer, nonce: nonce === "" ? undefined : BigInt(nonce) });
    });
  }

  return (
    <Section n={3} title="Send" disabled={disabled}>
      <div className="radios">
        <strong>Operation</strong>
        <label>
          <input type="radio" name="op" checked={kind === "eth"} onChange={() => setKind("eth")} />
          ETH transfer
        </label>
        <label>
          <input type="radio" name="op" checked={kind === "call"} onChange={() => setKind("call")} />
          Arbitrary call
        </label>
      </div>
      <div className="grid2">
        <Field label="Recipient (to)">
          <input spellCheck={false} placeholder="0x…" value={to} onChange={(e) => setTo(e.target.value.trim())} />
        </Field>
        <Field label="Value (ETH)">
          <input className={"error" in parsed ? "invalid" : ""} value={value} onChange={(e) => setValue(e.target.value.trim())} />
        </Field>
      </div>
      {kind === "call" && (
        <Field label="Data (hex)">
          <textarea spellCheck={false} rows={3} placeholder="0x…" value={data} onChange={(e) => setData(e.target.value.trim())} />
        </Field>
      )}

      <p className="route-line">
        Route: <strong>{ROUTE_NAME[route]}</strong>
        {route === auto ? <span className="muted"> · automatic for {info ? SIZES[info.scheme].label : "this scheme"}</span> : <> · <button type="button" className="link" onClick={() => setRoute(auto)}>back to automatic</button></>}
      </p>
      <More summary="Other routes">
      <div className="radios">
        <strong>Route</strong>
        <label>
          <input type="radio" name="sendroute" checked={route === "8141s"} disabled={!sponsoredAvailable} onChange={() => setRoute("8141s")} />
          8141 sponsored
        </label>
        <label>
          <input type="radio" name="sendroute" checked={route === "8141"} disabled={direct === "none"} onChange={() => setRoute("8141")} />
          8141 frame tx (PQ PROOF){direct === "none" ? " (n/a)" : ""}
        </label>
        <label>
          <input type="radio" name="sendroute" checked={route === "relayer"} onChange={() => setRoute("relayer")} />
          Relayer (executeRelayed)
        </label>
      </div>
      </More>

      {route === "8141s" ? (
        <>
          <More summary="How the sponsored route works">
            Type 0x06 frame tx paid by a <strong>sponsor</strong> (an ECDSA key without code): PROOF secp256k1 of the sponsor ·
            VERIFY <code>verifySponsored()</code> on the account (approves execution only, and only for <code>executeRelayed</code> on
            itself) · VERIFY pay by the sponsor · SENDER <code>executeRelayed(calls, nonce, deadline, verifierPk, sig)</code>. The PQ
            signature is checked in the SENDER frame, outside the validation prefix (50,000 gas declared, under the{" "}
            {MAX_VERIFY_GAS.toLocaleString("en-US")} MAX_VERIFY_GAS of the public mempool). The sponsor signs a raw hash, so it must
            be a private key (not an injected wallet); its balance must cover <code>max_fee</code>. By default it is the same EOA
            as the one that funds and deploys the account (the session wallet); a distinct sponsor can be set under Advanced.
          </More>
          <SponsorPicker />
        </>
      ) : route === "8141" && direct === "ok" ? (
        <More summary="How the direct route works">
          Direct 8141: PROOF frame <code>{info?.scheme === "ethshrincs" ? "ZKNOX_ethshrincs_proof" : "ZKNOX_shrincs_proof"}</code> (pk ‖{" "}
          {info ? SIZES[info.scheme].label : "SHRINCS"} signature) · VERIFY <code>verify()</code> · SENDER <code>execute</code>. A stateful
          signature verifies in about {info?.scheme === "ethshrincs" ? "27,000 (Keccak-256)" : "70,000 (SHA-256 precompile)"} gas, so the
          validation prefix stays under the {MAX_VERIFY_GAS.toLocaleString("en-US")} MAX_VERIFY_GAS of the public mempool: no sponsor, no
          relayer, the account pays its own gas. Once the stateful signatures are used up (stateless, about{" "}
          {info?.scheme === "ethshrincs" ? "170,000" : "410,000"} gas), use the sponsored route or the relayer.
        </More>
      ) : route === "8141" ? (
        <Warn>
          {info ? SIZES[info.scheme].label : "PQ"} verification in the PROOF frame costs far more than the
          {" "}{MAX_VERIFY_GAS.toLocaleString("en-US")} gas cap (MAX_VERIFY_GAS) of the EIP-8141 public mempool rules: the public RPC rejects it
          (txErrorVerifyGasExceeded). You need a node or mempool that accepts it outside the public rules.
        </Warn>
      ) : (
        <>
          <More summary="How the relayer route works">
            The relayer (a third-party ECDSA key that pays for gas) sends <code>executeRelayed(calls, nonce, deadline, verifierPk, sig)</code> to the account;
            the PQ signature covers the EIP-712 <code>RelayedExecution</code> digest.
            <Field label="Relayer nonce" hint="empty: read from relayNonce() on the account">
              <input className={nonceOk ? "" : "invalid"} value={nonce} placeholder="auto" onChange={(e) => setNonce(e.target.value.trim())} />
            </Field>
          </More>
          <PayerPicker role="Relayer" />
        </>
      )}

      <div className="row">
        <button type="button" disabled={r.running || "error" in parsed || !nonceOk || (route === "relayer" && !relayer) || (route === "8141s" && !sponsor)} onClick={submit}>
          {info?.kind === "ledger" ? "Sign on Ledger & send" : "Sign & send"}
        </button>
      </div>
      <StepsView {...r} />
    </Section>
  );
}

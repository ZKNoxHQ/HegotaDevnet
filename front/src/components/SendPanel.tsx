import { useEffect, useState } from "react";
import { parseEther } from "viem";
import type { AppConfig } from "../config";
import type { Chain } from "../lib/chain";
import { defaultGasKey, parseCall, registerGasKey, sendFrameTx, sendGasKeyFrameTx, sendRelayed, sendSponsoredFrameTx, type AccountInfo, type SignerInfo } from "../lib/flows";
import { DIRECT_8141, MAX_VERIFY_GAS, SIZES } from "../lib/sizes";
import type { Backend } from "../lib/types";
import { Field, More, payerAddress, Section, StepsView, usePayer, useRunner, useSponsor, Warn } from "./common";
import { PayerPicker, SponsorPicker } from "./Wallet";

type Route = "gaskey" | "8141" | "8141s" | "relayer";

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
  const [route, setRoute] = useState<Route>("gaskey");
  const [to, setTo] = useState("");
  const [value, setValue] = useState("0");
  const [data, setData] = useState("");
  const { payer } = usePayer();
  const relayer = payer;
  const { sponsor } = useSponsor();
  // same key as the sponsor (local session wallet unless overridden); it must be the one registered in the account
  const gasSigner = sponsor;
  const [nonce, setNonce] = useState("");
  const r = useRunner();
  const direct = info ? DIRECT_8141[info.scheme] : "over-cap";
  // automatic route: the only 8141 shape that devnet-1 public nodes take (PROOF frames restricted to protocol verifiers)
  const auto: Route = typeof backend.frametx.buildGasKeyFrameTx === "function" ? "gaskey" : "relayer";
  useEffect(() => setRoute(auto), [auto]);
  const ROUTE_NAME = { gaskey: "8141 frame tx (the account pays, gas authorized by its gas key)", "8141": "direct 8141 frame tx (private node only)", "8141s": "sponsored 8141 frame tx (private node only)", relayer: "relayer (executeRelayed, the gas payer pays)" } as const;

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
      if (route === "gaskey") {
        if (!gasSigner) throw new Error("gas key missing");
        return sendGasKeyFrameTx({ ...common, gasSigner });
      }
      if (route === "8141s") {
        if (!sponsor) throw new Error("sponsor key missing");
        return sendSponsoredFrameTx({ ...common, sponsor });
      }
      if (!relayer) throw new Error("relayer key missing");
      return sendRelayed({ ...common, relayer, nonce: nonce === "" ? undefined : BigInt(nonce) });
    });
  }

  function register() {
    if (!chain || !info || !account || chainId === null || !gasSigner) return;
    void r.run((onStep) =>
      registerGasKey({ backend, chain, cfg: config, chainId, info, account, relayer: relayer ?? gasSigner, gasKey: defaultGasKey(gasSigner), onStep }),
    );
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
          <input type="radio" name="sendroute" checked={route === "gaskey"} disabled={auto !== "gaskey"} onChange={() => setRoute("gaskey")} />
          8141 with gas key
        </label>
        <label>
          <input type="radio" name="sendroute" checked={route === "8141s"} disabled={!sponsoredAvailable} onChange={() => setRoute("8141s")} />
          8141 sponsored (private node)
        </label>
        <label>
          <input type="radio" name="sendroute" checked={route === "8141"} disabled={direct === "none"} onChange={() => setRoute("8141")} />
          8141 direct (PQ PROOF, private node){direct === "none" ? " (n/a)" : ""}
        </label>
        <label>
          <input type="radio" name="sendroute" checked={route === "relayer"} onChange={() => setRoute("relayer")} />
          Relayer (executeRelayed)
        </label>
      </div>
      </More>

      {route === "gaskey" ? (
        <>
          <More summary="How the gas-key route works">
            Type 0x06 frame tx paid by the <strong>account</strong>: PROOF secp256k1 of its <strong>gas key</strong> · VERIFY{" "}
            <code>verifyGasKey()</code> on the account (approves execution and payment, only if everything after it is{" "}
            <code>executeRelayed</code> on the account and the fee is under the cap) · SENDER{" "}
            <code>executeRelayed(calls, nonce, deadline, verifierPk, sig)</code>, where the PQ signature is checked. hegota-devnet-1 public
            nodes accept no other shape: a PROOF frame can only call a protocol verifier (secp256k1, P-256). The gas key never moves funds:
            alone, it can only make the account burn gas, up to the cap for each transaction. A PQ-signed{" "}
            <code>setGasKey</code> replaces it.
          </More>
          {gasSigner ? (
            <p className="payer">
              Gas key: <span className="mono">{payerAddress(gasSigner)}</span> <span className="muted">(session wallet)</span>{" "}
              <button type="button" className="link" disabled={r.running || !!disabled} onClick={register}>
                register it in this account
              </button>{" "}
              <span className="muted">(only if the account has another gas key or none: PQ-signed, sent by the relayer route)</span>
            </p>
          ) : (
            <PayerPicker role="Gas key" localOnly />
          )}
        </>
      ) : route === "8141s" ? (
        <>
          <Warn>hegota-devnet-1 public nodes refuse this shape (the payer must be the sender). Use it with your own node only.</Warn>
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
        <>
        <Warn>hegota-devnet-1 public nodes refuse this shape (the PROOF verifier is a contract). Use it with your own node only.</Warn>
        <More summary="How the direct route works">
          Direct 8141: PROOF frame <code>{info?.scheme === "ethshrincs" ? "ZKNOX_ethshrincs_proof" : "ZKNOX_shrincs_proof"}</code> (pk ‖{" "}
          {info ? SIZES[info.scheme].label : "SHRINCS"} signature) · VERIFY <code>verify()</code> · SENDER <code>execute</code>. A stateful
          signature verifies in about {info?.scheme === "ethshrincs" ? "27,000 (Keccak-256)" : "70,000 (SHA-256 precompile)"} gas, so the
          validation prefix stays under the {MAX_VERIFY_GAS.toLocaleString("en-US")} MAX_VERIFY_GAS of the public mempool: no sponsor, no
          relayer, the account pays its own gas. Once the stateful signatures are used up (stateless, about{" "}
          {info?.scheme === "ethshrincs" ? "170,000" : "410,000"} gas), use the gas-key route or the relayer.
        </More>
        </>
      ) : route === "8141" ? (
        <Warn>
          {info ? SIZES[info.scheme].label : "PQ"} verification in the PROOF frame costs far more than the
          {" "}{MAX_VERIFY_GAS.toLocaleString("en-US")} gas cap (MAX_VERIFY_GAS) of the EIP-8141 public mempool rules, and its verifier is a
          contract: hegota-devnet-1 public nodes reject it. You need a node or mempool that accepts it outside the public rules.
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
        <button type="button" disabled={r.running || "error" in parsed || !nonceOk || (route === "relayer" && !relayer) || (route === "8141s" && !sponsor) || (route === "gaskey" && !gasSigner)} onClick={submit}>
          {info?.kind === "ledger" ? "Sign on Ledger & send" : "Sign & send"}
        </button>
      </div>
      <StepsView {...r} />
    </Section>
  );
}

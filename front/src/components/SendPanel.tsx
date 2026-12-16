import { useEffect, useState } from "react";
import { parseEther } from "viem";
import type { AppConfig } from "../config";
import type { Chain, EvmSigner } from "../lib/chain";
import { parseCall, sendFrameTx, sendRelayed, sendSponsoredFrameTx, type AccountInfo, type SignerInfo } from "../lib/flows";
import { DIRECT_8141, MAX_VERIFY_GAS, SIZES } from "../lib/sizes";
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
  const sponsoredAvailable = typeof backend.frametx.buildSponsoredPqFrameTx === "function";
  const [route, setRoute] = useState<"8141" | "8141s" | "relayer">(sponsoredAvailable ? "8141s" : "relayer");
  const [to, setTo] = useState("");
  const [value, setValue] = useState("0");
  const [data, setData] = useState("");
  const [relayer, setRelayer] = useState<EvmSigner | null>(null);
  const [sponsor, setSponsor] = useState<EvmSigner | null>(null);
  const [nonce, setNonce] = useState("");
  const r = useRunner();
  const direct = info ? DIRECT_8141[info.scheme] : "over-cap";
  // SHRINCS / ETHSHRINCS fit the direct route; HSS has no PROOF verifier
  useEffect(() => {
    if (direct === "ok") setRoute("8141");
    else if (direct === "none") setRoute((x) => (x === "8141" ? (sponsoredAvailable ? "8141s" : "relayer") : x));
  }, [direct, sponsoredAvailable]);

  const disabled = !info ? "Pick a signer first (step 2)." : !account ? "Create or select an account first (step 3)." : !chain || chainId === null ? "RPC unavailable." : undefined;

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
    <Section n={4} title="Send" disabled={disabled}>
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

      {route === "8141s" ? (
        <>
          <p>
            Type 0x06 frame tx paid by a <strong>sponsor</strong> (an ECDSA key without code): PROOF secp256k1 of the sponsor ·
            VERIFY <code>verifySponsored()</code> on the account (approves execution only, and only for <code>executeRelayed</code> on
            itself) · VERIFY pay by the sponsor · SENDER <code>executeRelayed(calls, nonce, deadline, verifierPk, sig)</code>. The PQ
            signature is checked in the SENDER frame, outside the validation prefix (50,000 gas declared, under the{" "}
            {MAX_VERIFY_GAS.toLocaleString("en-US")} MAX_VERIFY_GAS of the public mempool).
          </p>
          <Warn>
            Requires an account created with the V2 or V3 implementation (PQFrameOps V2, <code>pqAccountImplementationV2/V3</code>). The sponsor
            signs a raw hash, so it must be a local key (not an injected wallet); its balance must cover <code>max_fee</code>.
          </Warn>
          <EcdsaPicker id="sponsor" value={sponsor} onChange={setSponsor} keyHint="sponsor key (pays the gas, signs the sig hash)" />
        </>
      ) : route === "8141" && direct === "ok" ? (
        <Warn level="info">
          Direct 8141: PROOF frame <code>{info?.scheme === "ethshrincs" ? "ZKNOX_ethshrincs_proof" : "ZKNOX_shrincs_proof"}</code> (pk ‖{" "}
          {info ? SIZES[info.scheme].label : "SHRINCS"} signature) · VERIFY <code>verify()</code> · SENDER <code>execute</code>. A stateful
          signature verifies in about {info?.scheme === "ethshrincs" ? "27,000 (Keccak-256)" : "70,000 (SHA-256 precompile)"} gas, so the
          validation prefix stays under the {MAX_VERIFY_GAS.toLocaleString("en-US")} MAX_VERIFY_GAS of the public mempool: no sponsor, no
          relayer, the account pays its own gas. Once the stateful signatures are used up (stateless, about{" "}
          {info?.scheme === "ethshrincs" ? "170,000" : "410,000"} gas), use the sponsored route or the relayer.
        </Warn>
      ) : route === "8141" ? (
        <Warn>
          {info ? SIZES[info.scheme].label : "PQ"} verification in the PROOF frame costs far more than the
          {" "}{MAX_VERIFY_GAS.toLocaleString("en-US")} gas cap (MAX_VERIFY_GAS) of the EIP-8141 public mempool rules: the public RPC rejects it
          (txErrorVerifyGasExceeded). You need a node or mempool that accepts it outside the public rules.
        </Warn>
      ) : (
        <>
          <p>
            The relayer (a third-party ECDSA key that pays for gas) sends <code>executeRelayed(calls, nonce, deadline, verifierPk, sig)</code> to the account;
            the PQ signature covers the EIP-712 <code>RelayedExecution</code> digest.
          </p>
          <EcdsaPicker id="relayer" value={relayer} onChange={setRelayer} allowInjected />
          <Field label="Relayer nonce" hint="empty: read from relayNonce() on the account">
            <input className={nonceOk ? "" : "invalid"} value={nonce} placeholder="auto" onChange={(e) => setNonce(e.target.value.trim())} />
          </Field>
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

import { useEffect, useState } from "react";
import { formatEther, isAddress, parseEther, type Address } from "viem";
import { explorerAddress, type AppConfig } from "../config";
import { evmAddressSync, type AccountState, type Chain, type EvmSigner } from "../lib/chain";
import { defaultGasKey, delegate7702, disableEcdsa, onboardAccount8141, type AccountInfo, type SignerInfo } from "../lib/flows";
import type { GasKey } from "../lib/account";
import type { Backend } from "../lib/types";
import { EcdsaPicker, Field, More, Section, StepsView, usePayer, useRunner, Warn } from "./common";
import { PayerPicker, walletLabel } from "./Wallet";

interface Props {
  backend: Backend;
  chainId: number | null;
  config: AppConfig;
  chain: Chain | null;
  info: SignerInfo | null;
  account: AccountInfo | null;
  onAccount: (a: AccountInfo | null) => void;
}

export function AccountPanel({ backend, chainId, config, chain, info, account, onAccount }: Props) {
  const [route, setRoute] = useState<"8141" | "7702">("8141");
  return (
    <Section n={2} title="Account" disabled={!info ? "Pick a signer first (step 1)." : !chain ? "RPC unavailable." : undefined}>
      <div className="radios">
        <strong>Account type</strong>
        <label>
          <input type="radio" name="route" checked={route === "8141"} onChange={() => setRoute("8141")} />
          New 8141 account (recommended)
        </label>
        <label>
          <input type="radio" name="route" checked={route === "7702"} onChange={() => setRoute("7702")} />
          Upgrade an existing EOA (7702)
        </label>
      </div>
      <p className="hint">
        {route === "8141"
          ? "A fresh address, with its ECDSA key disabled from the start."
          : "Keeps your current address; its ECDSA key can be disabled later (EIP-7851)."}
      </p>
      {chain && info && (route === "8141" ? (
        <Onboard8141 backend={backend} chainId={chainId} config={config} chain={chain} info={info} onAccount={onAccount} />
      ) : (
        <Delegate7702 config={config} chain={chain} info={info} onAccount={onAccount} />
      ))}
      {account && (
        <div className="current">
          Active account: <a className="mono" href={explorerAddress(config, account.address)} target="_blank" rel="noreferrer">{account.address}</a>{" "}
          <span className="badge">{account.route === "8141" ? "8141" : "7702"}</span>
          {chain && info && <AccountStatus chain={chain} account={account} info={info} />}
          {account.route === "7702" && account.eoa && chain && (
            <DisableEcdsa config={config} chain={chain} account={account} onDone={() => onAccount({ ...account, eoa: undefined })} />
          )}
          {account.route === "7702" && !account.eoa && <p className="muted">ECDSA key not available in this session (disabled or not entered).</p>}
        </div>
      )}
    </Section>
  );
}

function Onboard8141(props: { backend: Backend; chainId: number | null; config: AppConfig; chain: Chain; info: SignerInfo; onAccount: (a: AccountInfo) => void }) {
  const { payer } = usePayer();
  // the gas key signs a raw hash: only a local key can hold that role
  const gasSigner = payer?.kind === "local" ? payer : null;
  const [fund, setFund] = useState("0.05");
  const [existing, setExisting] = useState("");
  const r = useRunner();
  let fundWei: bigint | null = null;
  try {
    fundWei = parseEther(fund || "0");
  } catch {
    fundWei = null;
  }
  return (
    <>
      <p>A funder key sends some ETH to a fresh address, which becomes your PQ account in one transaction (≈ 0.6 M gas).</p>
      <More summary="How it works">
        A fresh EOA is generated in this browser, funded by a regular ECDSA key (funder), then turned into the PQ account by ONE 8141
        frame transaction that it signs once: <code>VERIFY</code> (default code) · <code>SENDER</code> set-delegate, its code becomes{" "}
        <code>0xef0101 ‖ PQAccount</code> (EIP-7851: its ECDSA key is disabled) · <code>SENDER</code> <code>initialize(scheme, pkHash, …)</code> ·{" "}
        <code>SENDER</code> <code>setGasKey(session wallet, 0.05 ETH per transaction)</code>. The delegate is <code>PQGasGate</code>, a thin
        layer in front of PQAccount. About 0.6 M gas, paid by the new account, instead of about 12 M to deploy a PQAccount per user.
      </More>
      <PayerPicker role="Funder" />
      <p className="hint">
        {gasSigner ? (
          <>
            Gas key: <span className="mono">{evmAddressSync(gasSigner)}</span> (session wallet). It can only make the account pay its own gas,
            at most 0.05 ETH per transaction; every transfer or call still needs the post-quantum signature.
          </>
        ) : payer ? (
          "An injected wallet cannot be the gas key (it does not sign raw hashes): the account is created without one. You can register a local key later in step 3."
        ) : (
          "The session wallet also becomes the gas key of the account: it can only spend gas, never move funds."
        )}
      </p>
      <Field label="ETH sent to the new account (it pays its onboarding and its next transactions, at least 0.01)">
        <input className={fundWei === null ? "invalid" : ""} value={fund} onChange={(e) => setFund(e.target.value)} />
      </Field>
      <div className="row">
        <button
          type="button"
          disabled={!payer || fundWei === null || props.chainId === null || r.running}
          onClick={() =>
            void r.run(async (onStep) => {
              const a = await onboardAccount8141({
                backend: props.backend, chain: props.chain, cfg: props.config, chainId: props.chainId!, info: props.info, funder: payer!, fund: fundWei!, gasKey: gasSigner ? defaultGasKey(gasSigner) : undefined, onStep,
              });
              props.onAccount(a);
            })
          }
        >
          Create & onboard
        </button>
      </div>
      <StepsView {...r} />
      <details>
        <summary>Use an existing 8141 account</summary>
        <div className="row">
          <input placeholder="0x…" spellCheck={false} value={existing} onChange={(e) => setExisting(e.target.value.trim())} />
          <button type="button" className="secondary" disabled={!isAddress(existing)} onClick={() => props.onAccount({ address: existing as Address, route: "8141" })}>
            Use
          </button>
        </div>
      </details>
    </>
  );
}

function Delegate7702(props: { config: AppConfig; chain: Chain; info: SignerInfo; onAccount: (a: AccountInfo) => void }) {
  const { payer } = usePayer();
  const [eoa, setEoa] = useState<EvmSigner | null>(null);
  const r = useRunner();
  return (
    <>
      <p>Your EOA delegates to PQAccount and registers the PQ key in one type 4 transaction.</p>
      <More summary="How it works">
        The EOA sends a type 4 transaction to itself: 7702 authorization to PQAccount and an <code>initialize(…)</code> call in the same
        transaction (<code>msg.sender == address(this)</code>). Injected wallets usually do not expose 7702 authorization signing: the
        "ECDSA private key" option is the most reliable. The key stays in memory.
      </More>
      {payer && eoa !== payer && (
        <p className="row">
          <button type="button" className="secondary" onClick={() => setEoa(payer)}>
            Use the connected wallet ({walletLabel(payer)} {evmAddressSync(payer)})
          </button>
        </p>
      )}
      {eoa && eoa === payer ? (
        <p className="payer">
          EOA: <span className="mono">{evmAddressSync(eoa)}</span> <span className="muted">({walletLabel(eoa)})</span>{" "}
          <button type="button" className="link" onClick={() => setEoa(null)}>
            use another key
          </button>
        </p>
      ) : (
        <EcdsaPicker id="eoa" value={eoa} onChange={setEoa} allowInjected />
      )}
      <div className="row">
        <button
          type="button"
          disabled={!eoa || r.running}
          onClick={() =>
            void r.run(async (onStep) => {
              props.onAccount(await delegate7702({ chain: props.chain, cfg: props.config, info: props.info, eoa: eoa!, onStep }));
            })
          }
        >
          Delegate & initialize
        </button>
        {eoa && (
          <button
            type="button"
            className="secondary"
            onClick={() => props.onAccount({ address: evmAddressSync(eoa), route: "7702", eoa })}
          >
            Already delegated: use it
          </button>
        )}
      </div>
      <StepsView {...r} />
    </>
  );
}

export const CONFIRM_PHRASE = "DISABLE";

export function DisableEcdsa(props: { config: AppConfig; chain: Chain; account: AccountInfo; onDone: () => void }) {
  const [stage, setStage] = useState<0 | 1 | 2>(0);
  const [ack, setAck] = useState(false);
  const [phrase, setPhrase] = useState("");
  const r = useRunner();
  return (
    <div className="danger-zone">
      <h3>Disable ECDSA (EIP-7851, irreversible)</h3>
      {stage === 0 && (
        <button type="button" className="danger" onClick={() => setStage(1)}>
          Disable ECDSA (7851, irreversible)
        </button>
      )}
      {stage >= 1 && (
        <>
          <Warn level="danger">
            After this transaction, the ECDSA key of <span className="mono">{props.account.address}</span> can never sign again:
            no transaction, no 7702 authorization, no re-delegation. The account can only be controlled by the post-quantum signature
            (8141 frame tx or relayer). If the PQ key is lost, the funds are lost too.
          </Warn>
          <label className="check">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            I understand that the ECDSA key will never be able to sign again and that this is irreversible.
          </label>
          <button type="button" className="danger" disabled={!ack || stage !== 1} onClick={() => setStage(2)}>
            Continue
          </button>
        </>
      )}
      {stage === 2 && (
        <>
          <Field label={`Second confirmation: type ${CONFIRM_PHRASE}`}>
            <input aria-label="confirmation phrase" value={phrase} onChange={(e) => setPhrase(e.target.value)} />
          </Field>
          <div className="row">
            <button
              type="button"
              className="danger"
              disabled={phrase !== CONFIRM_PHRASE || r.running}
              onClick={() =>
                void r.run(async (onStep) => {
                  await disableEcdsa({ chain: props.chain, cfg: props.config, account: props.account, onStep });
                  props.onDone();
                })
              }
            >
              Send disableEcdsa()
            </button>
            <button type="button" className="secondary" onClick={() => { setStage(0); setAck(false); setPhrase(""); }}>
              Cancel
            </button>
          </div>
        </>
      )}
      <StepsView {...r} />
    </div>
  );
}

function describeCode(code: string): string {
  const c = code.toLowerCase();
  if (c === "0x") return "no code (plain EOA or nonexistent account)";
  if (c.startsWith("0xef0100") && c.length === 48) return `7702 delegation → 0x${c.slice(8)} (ECDSA active)`;
  if (c.startsWith("0xef0101") && c.length === 48) return `frozen 7851 delegation → 0x${c.slice(8)} (ECDSA disabled)`;
  return `contract, ${((c.length - 2) / 2).toLocaleString("en-US")} bytes`;
}

export function AccountStatus(props: { chain: Chain; account: AccountInfo; info: SignerInfo }) {
  const [st, setSt] = useState<AccountState | null>(null);
  const [gas, setGas] = useState<GasKey | undefined | null>(null);
  const [err, setErr] = useState<string>();
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    props.chain
      .readAccountState(props.account.address)
      .then((s) => live && (setSt(s), setErr(undefined)))
      .catch((e: Error) => live && setErr(e.message));
    void props.chain.readGasKey(props.account.address).then((g) => live && setGas(g));
    return () => {
      live = false;
    };
  }, [props.chain, props.account, tick]);
  if (err) return <Warn level="danger">Cannot read account state: {err}</Warn>;
  if (!st) return <p className="muted">reading state…</p>;
  const pkOk = st.pkHash?.toLowerCase() === props.info.pkHash.toLowerCase();
  return (
    <table className="kv">
      <tbody>
        <tr><th>Code</th><td>{describeCode(st.code)}</td></tr>
        <tr><th>Balance</th><td>{formatEther(st.balance)} ETH</td></tr>
        <tr><th>scheme / pkHash</th><td>{st.scheme ?? "?"} / {st.pkHash ? <span className={pkOk ? "" : "error-text"}>{pkOk ? "matches the signer" : `differs: ${st.pkHash}`}</span> : "unreadable (not initialized?)"}</td></tr>
        <tr><th>Gas key</th><td>{gas === null ? "not supported (no PQGasGate)" : gas ? <><span className="mono">{gas.key}</span>, at most {formatEther(gas.maxFeePerTx)} ETH per transaction</> : "none"}</td></tr>
        <tr><th>relayNonce</th><td>{st.relayNonce?.toString() ?? "?"} <button type="button" className="link" onClick={() => setTick(tick + 1)}>refresh</button></td></tr>
      </tbody>
    </table>
  );
}

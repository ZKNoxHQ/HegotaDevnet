/**
 * Ethereum wallet of the session (pays gas: funder, sponsor, relayer). "Connect wallet" first (EIP-1193 / EIP-6963:
 * Rabby, MetaMask…), otherwise a test wallet generated here as a mnemonic, shown on screen (devnet only).
 */
import { useEffect, useState } from "react";
import { formatEther, isHex, type Address, type Hex } from "viem";
import { explorerAddress, FAUCET_URL, type AppConfig } from "../config";
import { evmAddressSync, type Chain, type EvmSigner } from "../lib/chain";
import {
  connectInjected,
  ETH_PATH,
  generateTestMnemonic,
  KNOWN_WALLETS,
  loadTestMnemonic,
  mnemonicSigner,
  normalizeMnemonic,
  rememberTestMnemonic,
  switchToHegota,
  walletChainId,
  watchWallets,
  type DetectedWallet,
} from "../lib/wallet";
import { addressOfKey, EcdsaPicker, isPrivateKey, More, SecretPhrase, usePayer, Warn } from "./common";

export const WALLET_CARD_ID = "wallet-card";

const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

export function walletLabel(s: EvmSigner): string {
  if (s.kind === "injected") return s.name ?? "Browser wallet";
  return s.source === "generated" ? "Test wallet" : "Imported key";
}

function WalletIcon(props: { src?: string; name: string }) {
  if (props.src) return <img className="wallet-icon" src={props.src} alt="" width={24} height={24} />;
  // local key (test wallet, imported key): a key glyph
  return (
    <span className="wallet-icon wallet-icon-fallback" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="60%" height="60%" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="8" cy="15" r="4" />
        <path d="m10.8 12.2 8.2-8.2M16 7l3 3M14 9l2 2" />
      </svg>
    </span>
  );
}

export function useWallets(): DetectedWallet[] {
  const [wallets, setWallets] = useState<DetectedWallet[]>([]);
  useEffect(() => watchWallets(setWallets), []);
  return wallets;
}

/** Sets the session wallet; a generated one is remembered (its mnemonic, plain text, devnet only). */
export function useSetWallet() {
  const { setPayer } = usePayer();
  return (s: EvmSigner | null) => {
    if (s?.kind === "local" && s.source === "generated" && s.mnemonic) rememberTestMnemonic(s.mnemonic);
    setPayer(s);
  };
}

/**
 * Ways to connect: injected wallets (detected ones, then Rabby / MetaMask with an install link), a generated test
 * wallet, and, folded, a private key or mnemonic typed by hand. `localOnly`: only a local key fits (raw hash signing).
 */
export function ConnectOptions(props: { localOnly?: boolean; onDone?: () => void }) {
  const wallets = useWallets();
  const setWallet = useSetWallet();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState<string>();
  const [imp, setImp] = useState("");
  const [confirmNew, setConfirmNew] = useState(false);
  const remembered = loadTestMnemonic();
  const rememberedAddr = remembered ? evmAddressSync(mnemonicSigner(remembered, "generated")) : null;
  const detected = new Set(wallets.map((w) => w.info.rdns));
  const missing = KNOWN_WALLETS.filter((k) => !detected.has(k.rdns));

  const done = (s: EvmSigner) => {
    setWallet(s);
    props.onDone?.();
  };

  async function connect(w: DetectedWallet) {
    setErr(undefined);
    setBusy(w.info.uuid);
    try {
      done(await connectInjected(w));
    } catch (e) {
      setErr((e as { shortMessage?: string }).shortMessage ?? (e as Error).message);
    } finally {
      setBusy(undefined);
    }
  }

  const impTrim = imp.trim();
  const impMnemonic = normalizeMnemonic(impTrim);
  const impKey = isPrivateKey(impTrim) ? (impTrim as Hex) : null;
  const impAddr = impKey ? addressOfKey(impKey) : impMnemonic ? evmAddressSync(mnemonicSigner(impMnemonic, "imported")) : null;

  return (
    <div className="connect">
      {!props.localOnly && (
        <>
          <p className="connect-title">Connect wallet</p>
          <div className="wallet-list">
            {wallets.map((w) => (
              <button key={w.info.uuid} type="button" className="wallet-btn" disabled={!!busy} onClick={() => void connect(w)}>
                <WalletIcon src={w.info.icon || KNOWN_WALLETS.find((k) => k.rdns === w.info.rdns)?.icon} name={w.info.name} />
                <span>{w.info.name}</span>
                <span className="wallet-tag">{busy === w.info.uuid ? "connecting…" : "detected"}</span>
              </button>
            ))}
            {missing.map((k) => (
              <a key={k.rdns} className="wallet-btn missing" href={k.install} target="_blank" rel="noreferrer">
                <WalletIcon src={k.icon} name={k.name} />
                <span>{k.name}</span>
                <span className="wallet-tag">install ↗</span>
              </a>
            ))}
          </div>
          <p className="or">or, for testing</p>
        </>
      )}
      <div className="row">
        {rememberedAddr && (
          <button type="button" onClick={() => done(mnemonicSigner(remembered!, "generated"))}>
            Use test wallet {short(rememberedAddr)}
          </button>
        )}
        {rememberedAddr && !confirmNew ? (
          <button type="button" className="secondary" onClick={() => setConfirmNew(true)}>
            Generate a new test wallet
          </button>
        ) : (
          <button
            type="button"
            className={rememberedAddr ? "danger" : props.localOnly ? "" : "secondary"}
            onClick={() => done(mnemonicSigner(generateTestMnemonic(), "generated"))}
          >
            {rememberedAddr ? `Replace ${short(rememberedAddr)} with a new test wallet` : "Generate a test wallet"}
          </button>
        )}
      </div>
      <p className="hint">
        A test wallet is a new 12-word mnemonic ({ETH_PATH}), shown on screen and remembered in plain text in this browser. Devnet only.
      </p>
      <More summary="Import a private key or mnemonic">
        <label className="field">
          <span className="label">Private key (0x + 64 hex) or mnemonic (kept in memory only)</span>
          <input
            type="password"
            autoComplete="off"
            spellCheck={false}
            value={imp}
            placeholder="0x… or 12 words"
            onChange={(e) => {
              const v = e.target.value;
              setImp(v);
              const t = v.trim();
              if (isPrivateKey(t)) done({ kind: "local", privateKey: t as Hex, source: "imported" });
            }}
          />
          <span className="hint">
            {impAddr ? <>address: <span className="mono">{impAddr}</span></> : impTrim && !isHex(impTrim) ? "not a known 12 to 24 word English mnemonic" : null}
          </span>
        </label>
        {impMnemonic && (
          <button type="button" className="secondary" onClick={() => done(mnemonicSigner(impMnemonic, "imported"))}>
            Use this mnemonic
          </button>
        )}
      </More>
      {err && <Warn level="danger">{err}</Warn>}
    </div>
  );
}

export function FaucetLink(props: { address?: Address; low?: boolean }) {
  return (
    <p className={`faucet${props.low ? " low" : ""}`}>
      Need Hegota ETH?{" "}
      <a href={FAUCET_URL} target="_blank" rel="noreferrer">
        Get some from the hegota-devnet-1 faucet ↗
      </a>
      {props.address && (
        <>
          {" "}
          <button type="button" className="link" onClick={() => void navigator.clipboard?.writeText(props.address!)}>
            copy my address
          </button>
        </>
      )}
    </p>
  );
}

function useBalance(chain: Chain | null, address: Address | null) {
  const [bal, setBal] = useState<bigint | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    setBal(null);
    if (!chain || !address) return;
    let live = true;
    const read = () => chain.getBalance(address).then((b) => live && setBal(b)).catch(() => {});
    void read();
    const t = setInterval(read, 15_000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, [chain, address, tick]);
  return { bal, refresh: () => setTick((t) => t + 1) };
}

/** Top card of the Wallet tab: connect, then the connected address, its balance, the faucet and (test wallet) the mnemonic. */
export function WalletCard(props: { chain: Chain | null; chainId: number | null; config: AppConfig }) {
  const { payer } = usePayer();
  const setWallet = useSetWallet();
  const address = payer ? evmAddressSync(payer) : null;
  const { bal, refresh } = useBalance(props.chain, address);
  const [walletChain, setWalletChain] = useState<number | null>(null);
  const [err, setErr] = useState<string>();
  const [forget, setForget] = useState(false);

  // injected wallet: follow its account and chain
  useEffect(() => {
    if (payer?.kind !== "injected") return;
    const p = payer.provider;
    void walletChainId(p).then(setWalletChain);
    const onAccounts = (a: unknown) => {
      const list = a as Address[];
      setWallet(list?.[0] ? { ...payer, address: list[0] } : null);
    };
    const onChain = (c: unknown) => setWalletChain(Number(c));
    p.on?.("accountsChanged", onAccounts as never);
    p.on?.("chainChanged", onChain as never);
    return () => {
      p.removeListener?.("accountsChanged", onAccounts as never);
      p.removeListener?.("chainChanged", onChain as never);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [payer]);

  const wrongChain = payer?.kind === "injected" && props.chainId !== null && walletChain !== null && walletChain !== props.chainId;

  return (
    <section className="card wallet-card" id={WALLET_CARD_ID}>
      <h2>Ethereum wallet</h2>
      {!payer || !address ? (
        <>
          <p className="muted">It pays the gas: it funds your new PQ account and becomes its gas key, or relays its transactions.</p>
          <ConnectOptions />
          <FaucetLink />
        </>
      ) : (
        <>
          <div className="connected">
            <WalletIcon src={payer.kind === "injected" ? payer.icon : undefined} name={walletLabel(payer)} />
            <div className="connected-main">
              <span className="connected-name">
                {walletLabel(payer)} <span className="badge">{payer.kind === "injected" ? "EIP-1193" : payer.source === "generated" ? "mnemonic" : "in memory"}</span>
              </span>
              <a className="mono connected-addr" href={explorerAddress(props.config, address)} target="_blank" rel="noreferrer">
                {address}
              </a>
              <span className="muted">
                {bal === null ? "balance…" : `${formatEther(bal)} ETH`}{" "}
                <button type="button" className="link" onClick={refresh}>
                  refresh
                </button>
                <button type="button" className="link" onClick={() => void navigator.clipboard?.writeText(address)}>
                  copy address
                </button>
              </span>
            </div>
            <button type="button" className="secondary" onClick={() => setWallet(null)}>
              Disconnect
            </button>
          </div>
          {wrongChain && (
            <Warn>
              Your wallet is on chain {walletChain}, not hegota-devnet-1 ({props.chainId}).{" "}
              <button
                type="button"
                className="link"
                onClick={() => {
                  setErr(undefined);
                  switchToHegota((payer as Extract<EvmSigner, { kind: "injected" }>).provider, props.chainId!, props.config.explorerUrl)
                    .then(() => walletChainId((payer as Extract<EvmSigner, { kind: "injected" }>).provider).then(setWalletChain))
                    .catch((e: Error) => setErr(e.message));
                }}
              >
                Switch / add the network
              </button>
            </Warn>
          )}
          {err && <Warn level="danger">{err}</Warn>}
          <FaucetLink address={address} low={bal === 0n} />
          {payer.kind === "local" && payer.mnemonic && (
            <div className="mnemonic-box">
              <span className="label">
                {payer.source === "generated" ? "Test wallet mnemonic" : "Mnemonic"} ({ETH_PATH})
              </span>
              <SecretPhrase
                value={payer.mnemonic}
                note={
                  payer.source === "generated"
                    ? "Test only: stored in plain text in this browser (localStorage). Never send real funds to it."
                    : "Kept in memory only."
                }
              />
              {payer.source === "generated" &&
                (forget ? (
                  <p className="row">
                    <button
                      type="button"
                      className="danger"
                      onClick={() => {
                        rememberTestMnemonic(null);
                        setWallet(null);
                        setForget(false);
                      }}
                    >
                      Forget it (its ETH is lost unless you saved the words)
                    </button>
                    <button type="button" className="secondary" onClick={() => setForget(false)}>
                      Cancel
                    </button>
                  </p>
                ) : (
                  <button type="button" className="link" onClick={() => setForget(true)}>
                    forget this test wallet
                  </button>
                ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}

function openWalletCard() {
  setTimeout(() => globalThis.document?.getElementById(WALLET_CARD_ID)?.scrollIntoView?.({ behavior: "smooth" }), 0);
}

/** Top bar: the connected address, or a "Connect wallet" button. Both lead to the wallet card. */
export function WalletPill(props: { onOpen: () => void }) {
  const { payer } = usePayer();
  const open = () => {
    props.onOpen();
    openWalletCard();
  };
  if (!payer)
    return (
      <button type="button" className="connect-pill" onClick={open}>
        Connect wallet
      </button>
    );
  const a = evmAddressSync(payer);
  return (
    <button type="button" className="connect-pill connected" title={`${walletLabel(payer)}: ${a}`} onClick={open}>
      <WalletIcon src={payer.kind === "injected" ? payer.icon : undefined} name={walletLabel(payer)} />
      <span className="mono">{short(a)}</span>
    </button>
  );
}

/** The session wallet for one role (funder, sponsor, relayer): shown when set, otherwise connected here. */
export function PayerPicker(props: { role: string; localOnly?: boolean }) {
  const { payer } = usePayer();
  const [editing, setEditing] = useState(false);
  const usable = payer && (!props.localOnly || payer.kind === "local");
  if (usable && !editing)
    return (
      <p className="payer">
        {props.role}: <span className="mono">{evmAddressSync(payer)}</span> <span className="muted">({walletLabel(payer)}, session wallet)</span>{" "}
        <button type="button" className="link" onClick={() => setEditing(true)}>
          change
        </button>
      </p>
    );
  if (!payer && !props.localOnly)
    return (
      <p className="payer">
        {props.role}: no wallet connected.{" "}
        <button type="button" onClick={openWalletCard} className="secondary small">
          Connect wallet
        </button>
      </p>
    );
  return (
    <div className="payer-pick">
      <p className="hint">
        {props.role}: the Ethereum wallet that pays the gas, shared by the whole session (funder, gas key and relayer).
        {props.localOnly && payer?.kind === "injected"
          ? ` This route signs a raw hash, which ${walletLabel(payer)} cannot do: use a test wallet or a private key.`
          : ""}
      </p>
      <ConnectOptions localOnly={props.localOnly || !!payer} onDone={() => setEditing(false)} />
      {editing && (
        <button type="button" className="link" onClick={() => setEditing(false)}>
          cancel
        </button>
      )}
    </div>
  );
}

/**
 * 8141 sponsor. Default: the same EOA as the one that funds / deploys the account (the session wallet), nothing to set.
 * Folded under "Advanced": a distinct sponsor EOA (local key, memory only) that leaves the session wallet unchanged.
 */
export function SponsorPicker() {
  const { payer, sponsorOverride, setSponsorOverride } = usePayer();
  const [draft, setDraft] = useState<EvmSigner | null>(null);
  const advanced = setSponsorOverride && (
    <More summary="Advanced: distinct sponsor EOA">
      <p className="hint">
        By default the sponsor is the session wallet, the same EOA that funds and deploys the account. Enter another ECDSA key here
        to sponsor with a distinct EOA (memory only, the session wallet stays the funder and relayer).
      </p>
      <EcdsaPicker id="sponsor-override" value={draft} onChange={setDraft} />
      <button type="button" className="secondary small" disabled={!draft} onClick={() => setSponsorOverride(draft)}>
        Use as sponsor
      </button>
    </More>
  );
  if (sponsorOverride)
    return (
      <p className="payer">
        Sponsor: <span className="mono">{evmAddressSync(sponsorOverride)}</span> <span className="muted">(distinct sponsor EOA, advanced)</span>{" "}
        <button type="button" className="link" onClick={() => setSponsorOverride?.(null)}>
          use the session wallet again
        </button>
      </p>
    );
  if (payer?.kind === "local")
    return (
      <>
        <p className="payer">
          Sponsor: <span className="mono">{evmAddressSync(payer)}</span>{" "}
          <span className="muted">(same EOA as the funder / deployer: {walletLabel(payer)}, session wallet)</span>
        </p>
        {advanced}
      </>
    );
  return (
    <>
      <PayerPicker role="Sponsor" localOnly />
      {advanced}
    </>
  );
}

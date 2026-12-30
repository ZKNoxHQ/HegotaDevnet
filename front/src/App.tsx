import { useCallback, useEffect, useMemo, useState } from "react";
import { AccountPanel } from "./components/AccountPanel";
import { Stepper, tabOfHash, TABS, TopBar, type Tab } from "./components/Brand";
import { PayerContext, Warn } from "./components/common";
import { NetworkPanel } from "./components/NetworkPanel";
import { SendPanel } from "./components/SendPanel";
import { SideloadPanel } from "./components/SideloadPanel";
import { SignerPanel } from "./components/SignerPanel";
import { WalletCard, WalletPill } from "./components/Wallet";
import { restoreTestWallet } from "./lib/wallet";
import { activeConfig, loadConfig, saveConfig, type AppConfig } from "./config";
import { loadBackend } from "./lib/backend";
import { createRpcChain, fetchChainId, type Chain, type EvmSigner } from "./lib/chain";
import { deploymentFor, withDeployment, type Deployment } from "./lib/deployments";
import type { AccountInfo, SignerInfo } from "./lib/flows";
import { createMockChain } from "./lib/mock/chain";
import type { Backend } from "./lib/types";
import { deployments as builtDeployments } from "virtual:pqh-deployments";

export function App(props: { backend?: Backend; deployments?: Record<string, unknown> }) {
  const [backend, setBackend] = useState<Backend | null>(props.backend ?? null);
  const [config, setConfig] = useState<AppConfig>(() => loadConfig());
  const [chainId, setChainId] = useState<number | null>(null);
  const [chainError, setChainError] = useState<string>();
  const [info, setInfo] = useState<SignerInfo | null>(null);
  const [account, setAccount] = useState<AccountInfo | null>(null);
  const mockChain = useMemo(() => createMockChain(), []);
  // the generated test wallet (mnemonic in localStorage) comes back after a reload; injected wallets reconnect by hand
  const [payer, setPayer] = useState<EvmSigner | null>(() => restoreTestWallet());
  // advanced: sponsor EOA distinct from the session wallet (memory only); by default the sponsor is the session wallet
  const [sponsorOverride, setSponsorOverride] = useState<EvmSigner | null>(null);
  const payerCtx = useMemo(() => ({ payer, setPayer, sponsorOverride, setSponsorOverride }), [payer, sponsorOverride]);
  const [tab, setTabState] = useState<Tab>(() => tabOfHash(globalThis.location?.hash ?? ""));
  const setTab = useCallback((t: Tab) => {
    setTabState(t);
    const h = TABS.find((x) => x.id === t)!.hash;
    if (globalThis.history && globalThis.location?.hash !== h) globalThis.history.replaceState(null, "", h);
    globalThis.scrollTo?.({ top: 0 });
  }, []);
  // settings in force: defaults in default mode, stored values in custom mode
  const active = useMemo(() => activeConfig(config), [config]);

  useEffect(() => {
    if (!backend) void loadBackend().then(setBackend);
  }, [backend]);

  const readChainId = useCallback(async () => {
    if (!backend) return;
    setChainError(undefined);
    try {
      setChainId(backend.mock ? await mockChain.getChainId() : await fetchChainId(active.rpcUrl));
    } catch (e) {
      setChainId(null);
      setChainError((e as { shortMessage?: string }).shortMessage ?? (e as Error).message);
    }
  }, [backend, active.rpcUrl, mockChain]);

  useEffect(() => {
    void readChainId();
  }, [readChainId]);

  // contracts/deployments/<chainid>.json : valeurs par défaut des adresses laissées vides
  const allDeployments = props.deployments ?? builtDeployments;
  const deployment: Deployment | null = useMemo(() => deploymentFor(allDeployments, chainId), [allDeployments, chainId]);
  const effective = useMemo(() => withDeployment(active, deployment), [active, deployment]);

  const chain: Chain | null = useMemo(() => {
    if (!backend) return null;
    if (backend.mock) return mockChain;
    return chainId === null ? null : createRpcChain(active.rpcUrl, chainId);
  }, [backend, chainId, active.rpcUrl, mockChain]);

  if (!backend)
    return (
      <>
        <TopBar chainId={null} mock={false} />
        <main className="app">
          <p className="muted">Loading…</p>
        </main>
      </>
    );

  return (
    <>
    <PayerContext.Provider value={payerCtx}>
    <TopBar chainId={chainId} chainError={chainError} mock={backend.mock} tab={tab} onTab={setTab} wallet={<WalletPill onOpen={() => setTab("wallet")} />} />
    <main className="app" id="top">
      {backend.mock && (
        <Warn level="danger">
          <strong>Mock mode</strong> ({backend.mockReason}): SDK, frame tx and chain are simulated. No signature is real and nothing is sent
          to the network.
        </Warn>
      )}
      {tab !== "contracts" && chainError && (
        <Warn level="danger">
          RPC unreachable: {chainError}.{" "}
          <button type="button" className="link" onClick={() => setTab("contracts")}>Network & contracts</button>
        </Warn>
      )}
      {tab === "wallet" && !backend.mock && chainId !== null && !deployment && (
        <Warn>
          This build has no contract addresses for chain {chainId}.{" "}
          <button type="button" className="link" onClick={() => setTab("contracts")}>Enter them (Custom mode)</button>
        </Warn>
      )}
      <div hidden={tab !== "wallet"}>
        <header className="hero">
          <p className="eyebrow">Post-quantum account · hegota-devnet-1</p>
          <h1>
            Deploy a <span className="grad">post-quantum</span> account
          </h1>
          <p className="muted">Connect a wallet that pays the gas, pick a PQ signer, create the account, send transactions. EIP-8141 frame tx or EIP-7702 delegation.</p>
        </header>
        <WalletCard chain={chain} chainId={chainId} config={effective} />
        <Stepper done={[info !== null, account !== null, false]} />
        <SignerPanel backend={backend} info={info} onChange={(i) => { setInfo(i); }} slabRegistry={effective.verifiers.mldsa65p.relayVerifier} keyFactory={effective.mldsa65pKeyFactory} mldsa65pLayout={effective.mldsa65pLayout} />
        <AccountPanel backend={backend} chainId={chainId} config={effective} chain={chain} info={info} account={account} onAccount={setAccount} />
        <SendPanel backend={backend} config={effective} chain={chain} chainId={chainId} info={info} account={account} />
      </div>
      <div hidden={tab !== "contracts"}>
        <NetworkPanel
          config={config}
          onSave={(c) => {
            saveConfig(c);
            setConfig(c);
          }}
          chainId={chainId}
          chainError={chainError}
          onReloadChainId={() => void readChainId()}
          mock={backend.mock}
          deployment={deployment}
        />
      </div>
      <div hidden={tab !== "ledger"}>
        <SideloadPanel />
      </div>
      <footer className="muted">
        <p>Secrets: the generated test wallet mnemonic in plain text in localStorage (devnet only), imported ECDSA keys in memory only; PQ seed phrase in memory, or in plain text in localStorage if you tick "remember" (devnet only); SHRINCS / HSS keys and their counters in the browser keystore (IndexedDB).</p>
        <p className="footer-brand">ZKNOX · Hegota Bunker · ETHDILITHIUM / ETHFALCON / SHRINCS / HSS verifiers</p>
      </footer>
    </main>
    </PayerContext.Provider>
    </>
  );
}

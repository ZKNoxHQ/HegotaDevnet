import { useCallback, useEffect, useMemo, useState } from "react";
import { AccountPanel } from "./components/AccountPanel";
import { Stepper, TopBar } from "./components/Brand";
import { Warn } from "./components/common";
import { NetworkPanel } from "./components/NetworkPanel";
import { SendPanel } from "./components/SendPanel";
import { SideloadPanel } from "./components/SideloadPanel";
import { SignerPanel } from "./components/SignerPanel";
import { loadConfig, saveConfig, type AppConfig } from "./config";
import { loadBackend } from "./lib/backend";
import { createRpcChain, fetchChainId, type Chain } from "./lib/chain";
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

  useEffect(() => {
    if (!backend) void loadBackend().then(setBackend);
  }, [backend]);

  const readChainId = useCallback(async () => {
    if (!backend) return;
    setChainError(undefined);
    try {
      setChainId(backend.mock ? await mockChain.getChainId() : await fetchChainId(config.rpcUrl));
    } catch (e) {
      setChainId(null);
      setChainError((e as { shortMessage?: string }).shortMessage ?? (e as Error).message);
    }
  }, [backend, config.rpcUrl, mockChain]);

  useEffect(() => {
    void readChainId();
  }, [readChainId]);

  // contracts/deployments/<chainid>.json : valeurs par défaut des adresses laissées vides
  const allDeployments = props.deployments ?? builtDeployments;
  const deployment: Deployment | null = useMemo(() => deploymentFor(allDeployments, chainId), [allDeployments, chainId]);
  const effective = useMemo(() => withDeployment(config, deployment), [config, deployment]);

  const chain: Chain | null = useMemo(() => {
    if (!backend) return null;
    if (backend.mock) return mockChain;
    return chainId === null ? null : createRpcChain(config.rpcUrl, chainId);
  }, [backend, chainId, config.rpcUrl, mockChain]);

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
    <TopBar chainId={chainId} chainError={chainError} mock={backend.mock} />
    <main className="app" id="top">
      <header className="hero">
        <p className="eyebrow">Post-quantum account · hegota-devnet-0</p>
        <h1>
          Deploy a <span className="grad">post-quantum</span> account
        </h1>
        <p className="muted">ML-DSA-65 / ML-DSA-65p / Falcon-1024 / SHRINCS / HSS · EIP-8141 frame tx · EIP-7702 delegation + EIP-7851 ECDSA disabling</p>
        <div className="chips">
          <span className="chip">ML-DSA-65</span>
          <span className="chip">ML-DSA-65p</span>
          <span className="chip">Falcon-1024</span>
          <span className="chip">SHRINCS</span>
          <span className="chip">HSS</span>
          <span className="chip">EIP-8141</span>
          <span className="chip">EIP-7702</span>
          <span className="chip">EIP-7851</span>
        </div>
      </header>
      <Stepper done={[chainId !== null, info !== null, account !== null, false]} />
      {backend.mock && (
        <Warn level="danger">
          <strong>Mock mode</strong> ({backend.mockReason}): SDK, frame tx and chain are simulated. No signature is real and nothing is sent
          to the network.
        </Warn>
      )}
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
      <SignerPanel backend={backend} info={info} onChange={(i) => { setInfo(i); }} keyDataFactory={effective.keyDataFactory} />
      <AccountPanel backend={backend} chainId={chainId} config={effective} chain={chain} info={info} account={account} onAccount={setAccount} />
      <SendPanel backend={backend} config={effective} chain={chain} chainId={chainId} info={info} account={account} />
      <SideloadPanel />
      <footer className="muted">
        <p>Secrets: ECDSA keys in memory only; PQ seed in memory, or in plain text in localStorage if you tick "remember" (devnet only); SHRINCS / HSS keys and their counters in the browser keystore (IndexedDB).</p>
        <p className="footer-brand">ZKNOX · Hegota Bunker · ETHDILITHIUM / ETHFALCON / SHRINCS / HSS verifiers</p>
      </footer>
    </main>
    </>
  );
}

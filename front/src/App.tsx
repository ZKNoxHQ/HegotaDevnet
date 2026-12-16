import { useCallback, useEffect, useMemo, useState } from "react";
import { AccountPanel } from "./components/AccountPanel";
import { Warn } from "./components/common";
import { NetworkPanel } from "./components/NetworkPanel";
import { SendPanel } from "./components/SendPanel";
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

  if (!backend) return <main className="app">Chargement…</main>;

  return (
    <main className="app">
      <header>
        <h1>Compte post-quantique sur hegota-devnet-0</h1>
        <p className="muted">ML-DSA-65 / Falcon-1024 · frame tx EIP-8141 · délégation EIP-7702 + désactivation ECDSA EIP-7851</p>
      </header>
      {backend.mock && (
        <Warn level="danger">
          <strong>Mode mock</strong> ({backend.mockReason}) : SDK, frame tx et chaîne simulés. Aucune signature n'est réelle et rien n'est envoyé
          au réseau.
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
      <SignerPanel backend={backend} info={info} onChange={(i) => { setInfo(i); }} />
      <AccountPanel config={effective} chain={chain} info={info} account={account} onAccount={setAccount} />
      <SendPanel backend={backend} config={effective} chain={chain} chainId={chainId} info={info} account={account} />
      <footer className="muted">Secrets : clés ECDSA en mémoire seulement ; seed PQ en mémoire, ou en clair dans localStorage si vous cochez « mémoriser » (devnet seulement).</footer>
    </main>
  );
}

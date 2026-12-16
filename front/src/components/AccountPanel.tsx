import { useEffect, useState } from "react";
import { pqAccountArtifactPath, pqAccountBytecode } from "virtual:pqaccount-artifact";
import { formatEther, isAddress, parseEther, type Address } from "viem";
import { explorerAddress, type AppConfig } from "../config";
import { evmAddressSync, type AccountState, type Chain, type EvmSigner } from "../lib/chain";
import { delegate7702, deployAccount8141, disableEcdsa, type AccountInfo, type SignerInfo } from "../lib/flows";
import { EcdsaPicker, Field, Section, StepsView, useRunner, Warn } from "./common";

interface Props {
  config: AppConfig;
  chain: Chain | null;
  info: SignerInfo | null;
  account: AccountInfo | null;
  onAccount: (a: AccountInfo | null) => void;
}

export function AccountPanel({ config, chain, info, account, onAccount }: Props) {
  const [route, setRoute] = useState<"8141" | "7702">("7702");
  return (
    <Section n={3} title="Création du compte" disabled={!info ? "Choisissez d'abord un signer (étape 2)." : !chain ? "RPC indisponible." : undefined}>
      <div className="radios">
        <label>
          <input type="radio" name="route" checked={route === "8141"} onChange={() => setRoute("8141")} />
          (a) compte 8141 déployé
        </label>
        <label>
          <input type="radio" name="route" checked={route === "7702"} onChange={() => setRoute("7702")} />
          (b) EOA existante déléguée en 7702
        </label>
      </div>
      {chain && info && (route === "8141" ? (
        <Deploy8141 config={config} chain={chain} info={info} onAccount={onAccount} />
      ) : (
        <Delegate7702 config={config} chain={chain} info={info} onAccount={onAccount} />
      ))}
      {account && (
        <div className="current">
          Compte actif : <a className="mono" href={explorerAddress(config, account.address)} target="_blank" rel="noreferrer">{account.address}</a>{" "}
          <span className="badge">{account.route === "8141" ? "8141" : "7702"}</span>
          {chain && info && <AccountStatus chain={chain} account={account} info={info} />}
          {account.route === "7702" && account.eoa && chain && (
            <DisableEcdsa config={config} chain={chain} account={account} onDone={() => onAccount({ ...account, eoa: undefined })} />
          )}
          {account.route === "7702" && !account.eoa && <p className="muted">Clé ECDSA non disponible dans cette session (désactivée ou non saisie).</p>}
        </div>
      )}
    </Section>
  );
}

function Deploy8141(props: { config: AppConfig; chain: Chain; info: SignerInfo; onAccount: (a: AccountInfo) => void }) {
  const [funder, setFunder] = useState<EvmSigner | null>(null);
  const [fund, setFund] = useState("0");
  const mockBytecode = props.chain.mock && !pqAccountBytecode;
  const bytecode = pqAccountBytecode ?? (props.chain.mock ? "0x6080604052" : null);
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
      <p>
        Déploie un PQAccount dédié à la clé : <code>new PQAccount(frameOps, scheme, pkHash, relayVerifier, proofVerifier)</code>, le
        constructeur faisant l'initialisation. <code>frameOps</code> est lu sur l'implémentation configurée. Le déploiement est payé par une
        clé ECDSA ordinaire (financeur), qui peut aussi approvisionner le compte.
      </p>
      {bytecode ? (
        <p className="hint">Bytecode : artefact Foundry {mockBytecode ? "(mock)" : <code>{pqAccountArtifactPath}</code>}, {((bytecode.length - 2) / 2).toLocaleString("fr-FR")} octets.</p>
      ) : (
        <Warn level="danger">
          Bytecode PQAccount absent du build (<code>{pqAccountArtifactPath}</code>) : lancez <code>forge build</code> dans contracts/ puis
          relancez le front, ou utilisez un compte déjà déployé ci-dessous.
        </Warn>
      )}
      <EcdsaPicker id="funder" value={funder} onChange={setFunder} allowInjected />
      <Field label="ETH envoyé au compte au déploiement">
        <input className={fundWei === null ? "invalid" : ""} value={fund} onChange={(e) => setFund(e.target.value)} />
      </Field>
      <div className="row">
        <button
          type="button"
          disabled={!funder || fundWei === null || !bytecode || r.running}
          onClick={() =>
            void r.run(async (onStep) => {
              const a = await deployAccount8141({ chain: props.chain, cfg: props.config, info: props.info, funder: funder!, bytecode, fund: fundWei!, onStep });
              props.onAccount(a);
            })
          }
        >
          Déployer et initialiser
        </button>
      </div>
      <StepsView {...r} />
      <h3>Ou compte 8141 déjà déployé</h3>
      <div className="row">
        <input placeholder="0x…" spellCheck={false} value={existing} onChange={(e) => setExisting(e.target.value.trim())} />
        <button type="button" className="secondary" disabled={!isAddress(existing)} onClick={() => props.onAccount({ address: existing as Address, route: "8141" })}>
          Utiliser
        </button>
      </div>
    </>
  );
}

function Delegate7702(props: { config: AppConfig; chain: Chain; info: SignerInfo; onAccount: (a: AccountInfo) => void }) {
  const [eoa, setEoa] = useState<EvmSigner | null>(null);
  const r = useRunner();
  return (
    <>
      <p>
        L'EOA envoie une transaction type 4 vers elle-même : autorisation 7702 vers PQAccount et appel <code>initialize(…)</code> dans la même
        transaction (<code>msg.sender == address(this)</code>).
      </p>
      <Warn level="info">
        Les wallets injectés n'exposent en général pas la signature d'autorisation 7702 : la route « clé ECDSA saisie » est la plus sûre
        de fonctionner. La clé reste en mémoire.
      </Warn>
      <EcdsaPicker id="eoa" value={eoa} onChange={setEoa} allowInjected />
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
          Déléguer et initialiser
        </button>
        {eoa && (
          <button
            type="button"
            className="secondary"
            onClick={() => props.onAccount({ address: evmAddressSync(eoa), route: "7702", eoa })}
          >
            Déjà délégué : utiliser
          </button>
        )}
      </div>
      <StepsView {...r} />
    </>
  );
}

export const CONFIRM_PHRASE = "DESACTIVER";

export function DisableEcdsa(props: { config: AppConfig; chain: Chain; account: AccountInfo; onDone: () => void }) {
  const [stage, setStage] = useState<0 | 1 | 2>(0);
  const [ack, setAck] = useState(false);
  const [phrase, setPhrase] = useState("");
  const r = useRunner();
  return (
    <div className="danger-zone">
      <h3>Désactiver l'ECDSA (EIP-7851, irréversible)</h3>
      {stage === 0 && (
        <button type="button" className="danger" onClick={() => setStage(1)}>
          Désactiver l'ECDSA (7851, irréversible)
        </button>
      )}
      {stage >= 1 && (
        <>
          <Warn level="danger">
            Après cette transaction, la clé ECDSA de <span className="mono">{props.account.address}</span> ne pourra plus jamais signer :
            ni transaction, ni autorisation 7702, ni re-délégation. Le compte ne sera plus pilotable que par la signature post-quantique
            (frame tx 8141 ou relayer). Si la clé PQ est perdue, les fonds le sont aussi.
          </Warn>
          <label className="check">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            J'ai compris que la clé ECDSA ne pourra plus jamais signer et que c'est irréversible.
          </label>
          <button type="button" className="danger" disabled={!ack || stage !== 1} onClick={() => setStage(2)}>
            Continuer
          </button>
        </>
      )}
      {stage === 2 && (
        <>
          <Field label={`Seconde confirmation : tapez ${CONFIRM_PHRASE}`}>
            <input aria-label="phrase de confirmation" value={phrase} onChange={(e) => setPhrase(e.target.value)} />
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
              Envoyer disableEcdsa()
            </button>
            <button type="button" className="secondary" onClick={() => { setStage(0); setAck(false); setPhrase(""); }}>
              Annuler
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
  if (c === "0x") return "aucun code (EOA simple ou compte inexistant)";
  if (c.startsWith("0xef0100") && c.length === 48) return `délégation 7702 → 0x${c.slice(8)} (ECDSA actif)`;
  if (c.startsWith("0xef0101") && c.length === 48) return `délégation figée 7851 → 0x${c.slice(8)} (ECDSA désactivé)`;
  return `contrat, ${((c.length - 2) / 2).toLocaleString("fr-FR")} octets`;
}

export function AccountStatus(props: { chain: Chain; account: AccountInfo; info: SignerInfo }) {
  const [st, setSt] = useState<AccountState | null>(null);
  const [err, setErr] = useState<string>();
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    props.chain
      .readAccountState(props.account.address)
      .then((s) => live && (setSt(s), setErr(undefined)))
      .catch((e: Error) => live && setErr(e.message));
    return () => {
      live = false;
    };
  }, [props.chain, props.account, tick]);
  if (err) return <Warn level="danger">Lecture de l'état impossible : {err}</Warn>;
  if (!st) return <p className="muted">lecture de l'état…</p>;
  const pkOk = st.pkHash?.toLowerCase() === props.info.pkHash.toLowerCase();
  return (
    <table className="kv">
      <tbody>
        <tr><th>Code</th><td>{describeCode(st.code)}</td></tr>
        <tr><th>Solde</th><td>{formatEther(st.balance)} ETH</td></tr>
        <tr><th>scheme / pkHash</th><td>{st.scheme ?? "?"} / {st.pkHash ? <span className={pkOk ? "" : "error-text"}>{pkOk ? "correspond au signer" : `différent : ${st.pkHash}`}</span> : "non lisible (pas initialisé ?)"}</td></tr>
        <tr><th>relayNonce</th><td>{st.relayNonce?.toString() ?? "?"} <button type="button" className="link" onClick={() => setTick(tick + 1)}>actualiser</button></td></tr>
      </tbody>
    </table>
  );
}

import { useEffect, useState } from "react";
import { bytesToHex, hexToBytes, isHex } from "viem";
import { describeSigner, type SignerInfo } from "../lib/flows";
import { connectLedger, DEFAULT_PATH, effectivePath, LEDGER_APPS, LEDGER_SHRINCS_DEPTH, pathError } from "../lib/ledger";
import { createKey, defaultBackend, deleteKey as removeKey, deriveKey, type KeyBackend, type StoredKey } from "../lib/keystore";
import { defaultPqPhrase, newPqPhrase, normalizeMnemonic, phraseSigner, phraseStatefulSeed, rememberPqPhrase } from "../lib/pqphrase";
import { loadLink, LINK_LABEL, type LedgerLink } from "../lib/transport";
import { HSS_MAX, keystoreSigner } from "../lib/softsigner";
import { loadSecret, storeSecret } from "../lib/secrets";
import { HAS_LEDGER, isShrincsFamily, SCHEMES, shrincsSfSigBytes, SHRINCS_SL_SIG_BYTES, SIZES, STATEFUL } from "../lib/sizes";
import type { Backend, PQSigner, Scheme, SignerKind } from "../lib/types";
import { Field, Mono, More, Section, SecretPhrase, usePayer, Warn } from "./common";
import { BleHint, LinkPicker } from "./LedgerLink";

interface Props {
  backend: Backend;
  info: SignerInfo | null;
  onChange: (i: SignerInfo | null) => void;
  /** test hook */
  keyBackend?: KeyBackend;
  /** ML-DSA-65p: verifier (key registry) and layout of the effective config: the key addresses derive from them */
  slabRegistry?: string;
  mldsa65pLayout?: "" | "G3" | "X2";
}


/** One line per scheme: what it costs and which routes it has. */
const SCHEME_TAGLINE: Record<Scheme, string> = {
  mldsa65: "NIST ML-DSA (FIPS 204). Large key and signature: ≈ 1.7 M gas per transaction, sponsored 8141 or relayer.",
  mldsa65p: "ML-DSA-65 with the key compiled on chain once: ≈ 0.6 M gas per transaction after a ≈ 137 M gas installation.",
  falcon1024: "Falcon-1024 (FN-DSA). ≈ 0.85 M gas per transaction, sponsored 8141 or relayer.",
  shrincs: "Hash-based, stateful (SHA-256). Cheapest PQ route: direct 8141 transaction, no sponsor, ≈ 0.3 M gas.",
  ethshrincs: "SHRINCS with Keccak-256: same as SHRINCS, 2.5× cheaper verification (≈ 0.27 M gas direct 8141).",
  hss: "Hash-based, stateful (LMS/HSS, Keycard-compatible). 1,024 signatures, ≈ 0.5 M gas, sponsored 8141 or relayer.",
};

export function SignerPanel({ backend, info, onChange, keyBackend, slabRegistry, mldsa65pLayout }: Props) {
  const [scheme, setScheme] = useState<Scheme>(info?.scheme ?? "mldsa65");
  const [kind, setKind] = useState<SignerKind>(info?.kind ?? "noble");
  const [seed, setSeed] = useState(() => loadSecret("seed"));
  const [remember, setRemember] = useState(() => loadSecret("seed") !== "");
  const { payer } = usePayer();
  /** software key source: seed phrase (HybridSigner derivation, default) or raw hex seed (keys of v22 and before) */
  const [src, setSrc] = useState<"phrase" | "raw">(() => (loadSecret("seed") && !defaultPqPhrase() ? "raw" : "phrase"));
  const [phrase, setPhrase] = useState(() => defaultPqPhrase());
  const [rememberPhrase, setRememberPhrase] = useState(true);
  /** phrase generated in this session: its stateful keys never signed */
  const [generated, setGenerated] = useState<string>();
  const [fresh, setFresh] = useState(false);
  const [link, setLink] = useState<LedgerLink>(() => loadLink());
  const [path, setPath] = useState("");
  const [slot, setSlot] = useState(0);
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string>();
  const [closeLedger, setCloseLedger] = useState<() => Promise<void>>();
  const [ks] = useState<KeyBackend>(() => keyBackend ?? defaultBackend());
  const [keys, setKeys] = useState<StoredKey[]>([]);
  const [keyId, setKeyId] = useState("");
  const [importSeed, setImportSeed] = useState("");
  const [importNext, setImportNext] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);

  const stateful = STATEFUL[scheme];
  const softKind: SignerKind = stateful ? "software" : "noble";
  const seedLen = SIZES[scheme].seed;
  const seedOk = isHex(seed) && seed.length === 2 + 2 * seedLen;
  const phraseNorm = normalizeMnemonic(phrase);
  const pathBad = pathError(path);
  const usedPath = effectivePath(scheme, path, slot);
  const walletPhrase = payer?.kind === "local" ? payer.mnemonic : undefined;
  const schemeKeys = keys.filter((k) => k.scheme === scheme);
  const selected = schemeKeys.find((k) => k.id === keyId);

  const refreshKeys = () => ks.list().then(setKeys).catch((e: Error) => setErr(`browser keystore: ${e.message}`));
  useEffect(() => void refreshKeys(), [ks]); // eslint-disable-line react-hooks/exhaustive-deps
  // no phrase yet: take the wallet's once it exists (generated or imported test wallet)
  useEffect(() => {
    if (!phrase && walletPhrase) setPhrase(walletPhrase);
  }, [walletPhrase]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => setFresh(!!phraseNorm && phraseNorm === generated), [phraseNorm, generated]);
  // signer set from outside (parent state): show it here
  useEffect(() => {
    if (!info) return;
    setScheme(info.scheme);
    setKind(info.kind);
    if (info.kind === "noble" && info.source === "raw" && loadSecret("seed")) {
      setSrc("raw");
      setSeed(loadSecret("seed"));
      setRemember(true);
    }
    if (info.kind === "noble" && info.source === "phrase") {
      setSrc("phrase");
      setPhrase(defaultPqPhrase(payer));
    }
    if (info.keyId) {
      setKeyId(info.keyId);
      void refreshKeys();
    }
  }, [info]); // eslint-disable-line react-hooks/exhaustive-deps

  function pick(s: Scheme, k: SignerKind) {
    if (s !== scheme) setPath(""); // a path set for one scheme is not the path of another
    setScheme(s);
    setKind(k);
    setErr(undefined);
    setConfirmDelete(false);
    onChange(null);
  }

  async function activate() {
    setErr(undefined);
    setNote(undefined);
    setBusy(true);
    try {
      await closeLedger?.();
      setCloseLedger(undefined);
      let signer: PQSigner;
      let extras: Pick<SignerInfo, "nextSigLength" | "stateNote"> = {};
      if (pathBad) throw new Error(`derivation path: ${pathBad}`);
      if (kind === "noble" && src === "phrase") {
        if (!phraseNorm) throw new Error("seed phrase: 12 to 24 English BIP-39 words expected");
        rememberPqPhrase(phraseNorm, rememberPhrase);
        if (scheme === "falcon1024") setNote("Computing the Falcon-1024 key…");
        await new Promise((r) => setTimeout(r, 20));
        signer = await phraseSigner(backend, scheme, phraseNorm, usedPath);
      } else if (kind === "noble") {
        if (!seedOk) throw new Error(`expected a ${seedLen}-byte seed (0x + ${2 * seedLen} hex)`);
        storeSecret("seed", seed, remember);
        signer = backend.sdk.nobleSigner(scheme, hexToBytes(seed));
      } else if (kind === "software") {
        if (!selected) throw new Error("select or create a key in the browser keystore first");
        if (isShrincsFamily(scheme)) {
          setNote(`Computing the ${SIZES[scheme].label} key (about a second)…`);
          await new Promise((r) => setTimeout(r, 30));
        }
        ({ signer, extras } = keystoreSigner(backend, ks, selected));
      } else {
        setNote(link === "ble" ? "Pick the Ledger in the browser's Bluetooth window (pairing code on the device the first time)" : undefined);
        const l = await connectLedger(backend, scheme, {
          link,
          path: path || undefined,
          slot,
          onConfirmationRequest: () => setNote("Confirm on the device"),
          onStep: (d, t, job) => setNote(`${job === "keygen" ? "Key generation" : "Next tree"} on the device: ${d}/${t}`),
        });
        signer = l.signer;
        setCloseLedger(() => l.close);
        const dev = l.signer;
        if (scheme === "shrincs" || scheme === "ethshrincs") {
          setNote("If this slot has no key yet, review the key creation on the device (choose \"Allow, key is new\" only for a new key)");
          await dev.getPublicKey();
          extras = {
            nextSigLength: async () => {
              const i = await dev.info();
              const pos = i.exhausted ? undefined : backend.sdk.shrincsLeafSelect?.({ shape: 0, depth: LEDGER_SHRINCS_DEPTH }, i.next);
              return pos ? shrincsSfSigBytes(255 - pos.height) : SHRINCS_SL_SIG_BYTES;
            },
            stateNote: async () => {
              const i = await dev.info();
              return i.capacity === 0 || i.exhausted
                ? `stateless signatures only on the device (${usedPath})`
                : `${Math.min(i.next, i.capacity)} of ${i.capacity} stateful signatures used on the device (${usedPath})`;
            },
          };
        } else if (scheme === "hss") {
          setNote("If the device has no HSS key yet, approve its creation on the device (then about a minute of computation)…");
          await dev.getPublicKey();
          extras = { stateNote: async () => `${HSS_MAX - (await dev.remaining())} of ${HSS_MAX} signatures used on the device` };
        }
      }
      const described = await describeSigner(backend, signer, extras, { slabRegistry: slabRegistry as `0x${string}` | "" | undefined, mldsa65pLayout });
      const origin =
        kind === "noble" ? { source: src, path: src === "phrase" ? usedPath : undefined } : kind === "ledger" ? { source: "ledger" as const, path: usedPath, link } : { source: "keystore" as const, path: selected?.path };
      onChange(kind === "software" && selected ? { ...described, ...origin, keyId: selected.id } : { ...described, ...origin });
      setNote(extras.stateNote ? await extras.stateNote() : undefined);
    } catch (e) {
      onChange(null);
      setNote(undefined);
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function newKey(fromSeed?: Uint8Array, next?: number | null) {
    setErr(undefined);
    try {
      if (!ks.durable) throw new Error("no IndexedDB in this browser: stateful software keys would lose their counter, refused");
      const k = await createKey(ks, {
        scheme: scheme as "shrincs" | "ethshrincs" | "hss",
        seed: fromSeed ?? crypto.getRandomValues(new Uint8Array(seedLen)),
        next: next === undefined ? 0 : next,
      });
      await refreshKeys();
      setKeyId(k.id);
      setImportSeed("");
      setImportNext("");
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  function importKey() {
    const raw = importSeed.trim().replace(/^0x/, "");
    if (!/^[0-9a-fA-F]*$/.test(raw) || raw.length !== 2 * seedLen) return setErr(`seed: ${seedLen} bytes in hex expected`);
    const n = importNext.trim();
    if (scheme === "hss" && !/^\d+$/.test(n)) {
      return setErr("HSS import: the next unused index is required (never guess low: a reused index lets anyone forge)");
    }
    if (n !== "" && !/^\d+$/.test(n)) return setErr("counter: integer expected");
    void newKey(hexToBytes(`0x${raw}`), n === "" ? null : Number(n));
  }

  async function derive() {
    setErr(undefined);
    setNote(undefined);
    try {
      if (!isShrincsFamily(scheme)) throw new Error("only SHRINCS / ETHSHRINCS keys derive from the seed phrase (HSS keys are random, on the Ledger too)");
      if (!ks.durable) throw new Error("no IndexedDB in this browser: stateful software keys would lose their counter, refused");
      if (!phraseNorm) throw new Error("seed phrase: 12 to 24 English BIP-39 words expected");
      if (pathBad) throw new Error(`derivation path: ${pathBad}`);
      rememberPqPhrase(phraseNorm, rememberPhrase);
      const p = usedPath!;
      const { key, status } = await deriveKey(ks, { scheme, seed: phraseStatefulSeed(backend, scheme, phraseNorm, p), path: p, fresh });
      await refreshKeys();
      setKeyId(key.id);
      setNote(
        status === "existing"
          ? `This key is already in the keystore ("${key.label}"): selected, with its counter.`
          : status === "restored"
            ? `Key restored with its counter (${key.next === null ? "stateless only" : `next ${key.next}`}).`
            : key.next === null
              ? "New key, stateless signatures only (its counter is unknown here: it may have signed elsewhere)."
              : "New key, stateful signatures from counter 0.",
      );
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  async function deleteKey() {
    if (!selected) return;
    await removeKey(ks, selected);
    setConfirmDelete(false);
    setKeyId("");
    onChange(null);
    await refreshKeys();
  }

  const canActivate = !pathBad && (kind === "noble" ? (src === "phrase" ? !!phraseNorm : seedOk) : kind === "software" ? !!selected : true);

  const phraseBlock = (
    <>
      <Field
        label="Seed phrase (12 to 24 words)"
        hint="Same derivation as the HybridSigner Ledger app: this phrase restored in a Ledger gives the same PQ key, so the same account."
      >
        <div className="row">
          <input
            autoComplete="off"
            spellCheck={false}
            className={phrase && !phraseNorm ? "invalid" : ""}
            value={phrase}
            placeholder="twelve english words…"
            onChange={(e) => setPhrase(e.target.value)}
          />
          <button
            type="button"
            className="secondary"
            onClick={() => {
              const m = newPqPhrase();
              setGenerated(m);
              setPhrase(m);
            }}
          >
            Generate
          </button>
          {walletPhrase && walletPhrase !== phraseNorm && (
            <button type="button" className="secondary" onClick={() => setPhrase(walletPhrase)}>
              Use the wallet&apos;s phrase
            </button>
          )}
        </div>
      </Field>
      {phraseNorm && (
        <SecretPhrase
          value={phraseNorm}
          note={phraseNorm === walletPhrase ? "Also the phrase of the test wallet (its ECDSA address). Test only." : "Test only: never put real funds behind it."}
        />
      )}
      <label className="check">
        <input type="checkbox" checked={rememberPhrase} onChange={(e) => setRememberPhrase(e.target.checked)} />
        remember the phrase in plain text in localStorage (devnet only)
      </label>
    </>
  );

  const pathField = scheme !== "hss" && (
    <Field label="Derivation path" hint={`empty: ${isShrincsFamily(scheme) ? "the slot path" : "the HybridSigner app path"} (recommended). Every component is hardened for the PQ key.`}>
      <input className={pathBad ? "invalid" : ""} value={path} placeholder={isShrincsFamily(scheme) ? effectivePath(scheme, "", slot) : DEFAULT_PATH[scheme]} onChange={(e) => setPath(e.target.value)} />
    </Field>
  );
  const slotField = isShrincsFamily(scheme) && (
    <Field label="Key slot (0-3)" hint="m/44'/9005'/0'/0'/slot', as the Ledger app (which keeps the counter of each slot)">
      <input type="number" min={0} max={3} value={slot} onChange={(e) => setSlot(Math.max(0, Math.min(3, Number(e.target.value) || 0)))} />
    </Field>
  );

  return (
    <Section n={1} title="Post-quantum signer">
      <div className="radios">
        <strong>Scheme</strong>
        {SCHEMES.map((s) => (
          <label key={s}>
            <input
              type="radio"
              name="scheme"
              checked={scheme === s}
              onChange={() => pick(s, kind === "ledger" && HAS_LEDGER[s] ? "ledger" : STATEFUL[s] ? "software" : "noble")}
            />
            {SIZES[s].label}
          </label>
        ))}
      </div>
      <p className="hint">{SCHEME_TAGLINE[scheme]}</p>
      {scheme === "mldsa65p" && (
        <More summary="About ML-DSA-65p">
          ML-DSA-65p: same key and signers as ML-DSA-65, but the key is compiled into contracts once (2 or 4 contracts,
          ≈ 137 M gas, paid at account creation) instead of riding in every transaction: ≈ 0.6 M gas per transaction instead of ≈ 1.7 M,
          worth it after ≈ 130 transactions. Relayed and sponsored 8141 routes only (no PROOF verifier).
        </More>
      )}
      <div className="radios">
        <strong>Signer</strong>
        <label>
          <input type="radio" name="kind" checked={kind !== "ledger"} onChange={() => pick(scheme, softKind)} />
          {stateful ? "Software (browser keystore)" : "Software (seed phrase)"}
        </label>
        <label className={HAS_LEDGER[scheme] ? undefined : "disabled"} title={HAS_LEDGER[scheme] ? undefined : "No hardware signer for this scheme yet"}>
          <input type="radio" name="kind" disabled={!HAS_LEDGER[scheme]} checked={kind === "ledger"} onChange={() => pick(scheme, "ledger")} />
          Hardware (Ledger){HAS_LEDGER[scheme] ? "" : " (not available yet)"}
        </label>
      </div>
      {scheme === "ethshrincs" && (
        <More summary="About ETHSHRINCS">
          ETHSHRINCS is SHRINCS with Keccak-256 instead of SHA-256: same sizes and the same stateful / stateless behaviour, but the
          EVM hashes with its KECCAK256 opcode instead of calling the SHA-256 precompile, so verification costs ≈ 27k gas instead
          of ≈ 67k (stateless ≈ 169k instead of ≈ 408k). An ETHSHRINCS key is not a SHRINCS key. Signers: software (noble fork)
          or Ledger (HybridSigner 0.2.0 or later: update the app from the &quot;Ledger apps&quot; tab).
        </More>
      )}

      {kind === "noble" && (
        <>
          <Warn level="danger">Devnet only: the seed phrase is a secret handled by the browser. Never use it for real funds.</Warn>
          {src === "phrase" && phraseBlock}
          <details className="advanced">
            <summary>Advanced: derivation path, raw seed</summary>
            {src === "phrase" && pathField}
            <label className="check">
              <input type="checkbox" checked={src === "raw"} onChange={(e) => setSrc(e.target.checked ? "raw" : "phrase")} />
              use a raw hex seed instead (noble keygen, keys of v22 and before: not the Ledger key)
            </label>
          </details>
          {src === "raw" && (
          <>
          <Field label={`Seed (${seedLen} bytes, hex)`}>
            <div className="row">
              <input
                type="password"
                autoComplete="off"
                spellCheck={false}
                className={seed && !seedOk ? "invalid" : ""}
                value={seed}
                placeholder="0x…"
                onChange={(e) => setSeed(e.target.value.trim())}
              />
              <button type="button" className="secondary" onClick={() => setSeed(bytesToHex(crypto.getRandomValues(new Uint8Array(seedLen))))}>
                Generate
              </button>
              <button type="button" className="secondary" disabled={!seed} onClick={() => void navigator.clipboard?.writeText(seed)}>
                Copy
              </button>
            </div>
          </Field>
          <label className="check">
            <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            remember the seed in plain text in localStorage (otherwise memory only, lost on reload)
          </label>
          </>
          )}
        </>
      )}

      {kind === "software" && (
        <>
          <Warn level="danger">
            Stateful key: it lives in this browser with its counter. Do not clear this site&apos;s data. Devnet only.
          </Warn>
          <More summary="Why it matters">
            {SIZES[scheme].label} is stateful: each signature uses{" "}
            {scheme === "hss" ? "a one-time index (1,024 in total)" : "a counter (33 stateful signatures, then stateless ones)"}, and reusing
            one lets anyone forge. Seed and counter live together in this browser (IndexedDB, written to disk before each signature, one
            tab at a time). Do not clear this site&apos;s data and do not copy the seed elsewhere while the key is in use. Devnet only.
          </More>
          {schemeKeys.length > 0 ? (
            <div className="keylist" role="radiogroup" aria-label="Browser keys">
              {schemeKeys.map((k) => (
                <label key={k.id} className={`keyrow${k.id === keyId ? " on" : ""}`}>
                  <input
                    type="radio"
                    name="key"
                    checked={k.id === keyId}
                    onChange={() => {
                      setKeyId(k.id);
                      setConfirmDelete(false);
                      onChange(null);
                    }}
                  />
                  <span>{k.label}</span>
                  <span className="mono">{k.next === null ? "stateless only" : `next counter ${k.next}`}</span>
                </label>
              ))}
            </div>
          ) : (
            <p className="hint">No {SIZES[scheme].label} key in this browser yet.</p>
          )}
          {isShrincsFamily(scheme) && (
            <>
              {phraseBlock}
              <details className="advanced">
                <summary>Advanced: key slot, derivation path</summary>
                {slotField}
                {pathField}
              </details>
              <label className="check">
                <input type="checkbox" checked={fresh} onChange={(e) => setFresh(e.target.checked)} />
                this key never signed anywhere (start at counter 0). Unchecked: stateless signatures only, safe if it signed on a
                Ledger or another browser
              </label>
              <Warn level="info">
                Never sign with the same key both on a Ledger and here: each would keep its own counter and reuse one-time keys.
                Deriving here the slot of a Ledger is for recovery (stateless) or for a key you will only use here.
              </Warn>
            </>
          )}
          <div className="row">
            {isShrincsFamily(scheme) && (
              <button type="button" disabled={!phraseNorm || !!pathBad} onClick={() => void derive()}>
                Derive from the seed phrase ({usedPath})
              </button>
            )}
            <button type="button" className="secondary" onClick={() => void newKey()}>
              New random key
            </button>
            {selected && !confirmDelete && (
              <button type="button" className="secondary" onClick={() => setConfirmDelete(true)}>
                Delete key
              </button>
            )}
            {selected && confirmDelete && (
              <button type="button" className="danger" onClick={() => void deleteKey()}>
                Confirm: delete &quot;{selected.label}&quot; for good
              </button>
            )}
          </div>
          <details>
            <summary>Import an existing seed (with its counter)</summary>
            <div className="grid2">
              <Field label={`Seed (${seedLen} bytes, hex)`}>
                <input type="password" autoComplete="off" spellCheck={false} value={importSeed} onChange={(e) => setImportSeed(e.target.value)} />
              </Field>
              <Field
                label="Next unused counter"
                hint={scheme === "hss" ? "required: the highest index ever used + 1" : "empty = unknown: stateless signatures only (safe)"}
              >
                <input value={importNext} onChange={(e) => setImportNext(e.target.value)} placeholder={scheme === "hss" ? "e.g. 12" : "unknown"} />
              </Field>
            </div>
            <button type="button" className="secondary" onClick={importKey}>
              Import
            </button>
          </details>
        </>
      )}

      {kind === "ledger" && (
        <>
          <p>
            Expected app: <strong>{LEDGER_APPS[scheme]}</strong> (install it from the &quot;Ledger apps&quot; tab). Chrome or Edge,
            page served over https or on localhost.
          </p>
          <LinkPicker name="signer-link" value={link} onChange={setLink} />
          {link === "ble" && <BleHint />}
          {scheme !== "hss" && (
            <details className="advanced">
              <summary>Advanced: {isShrincsFamily(scheme) ? "key slot, " : ""}derivation path</summary>
              {slotField}
              {pathField}
            </details>
          )}
          {scheme === "hss" && (
            <Warn level="info">
              The HSS key is generated on the device (not derived from the recovery phrase): deleting the app loses it, and HybridSigner
              retires every stateful key after an app update (HSS stops signing, SHRINCS slots become stateless only): rotate the
              account key before updating the app. The
              ZKNOX Keycard (same protocol) cannot be reached from a browser: browsers expose no smart-card reader (PC/SC) and Web NFC
              only reads NDEF tags. Use the SDK&apos;s keycardHssSigner from Node for the Keycard.
            </Warn>
          )}
        </>
      )}

      <div className="row">
        <button type="button" disabled={busy || !canActivate} onClick={() => void activate()}>
          {kind === "noble" ? (src === "phrase" ? "Use this seed phrase" : "Use this seed") : kind === "software" ? "Use this key" : `Connect Ledger (${LINK_LABEL[link]})`}
        </button>
        {busy && <span className="muted">…</span>}
      </div>
      {note && <Warn level="info">{note}</Warn>}
      {err && <Warn level="danger">{err}</Warn>}

      {info && (
        <table className="kv">
          <tbody>
            <tr><th>Signer</th><td>{SIZES[info.scheme].label}, {info.kind}{info.link ? ` (${LINK_LABEL[info.link]})` : ""}{backend.mock && <span className="badge">mock</span>}</td></tr>
            {info.path && <tr><th>Path</th><td className="mono">{info.path}</td></tr>}
            <tr><th>Raw key</th><td>{info.rawPk.length.toLocaleString("en-US")} bytes <Mono value={bytesToHex(info.rawPk)} max={48} /></td></tr>
            <tr><th>verifierPk</th><td>{info.verifierPk.length.toLocaleString("en-US")} bytes <Mono value={bytesToHex(info.verifierPk)} max={48} /></td></tr>
            <tr>
              <th>Signature (verifier)</th>
              <td>
                {isShrincsFamily(info.scheme)
                  ? `548 + 16 (p - 1) bytes stateful, ${SHRINCS_SL_SIG_BYTES.toLocaleString("en-US")} bytes stateless`
                  : `${SIZES[info.scheme].verifierSig.toLocaleString("en-US")} bytes`}
              </td>
            </tr>
            <tr><th>pkHash</th><td><Mono value={info.pkHash} /></td></tr>
          </tbody>
        </table>
      )}
    </Section>
  );
}

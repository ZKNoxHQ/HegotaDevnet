/**
 * Parcours métier, indépendants de React. Chaque étape est rapportée par `onStep` pour l'affichage.
 */
import { bytesToHex, concat, formatEther, formatGwei, hexToBytes, isAddress, isHex, keccak256, toFunctionSelector, type Address, type Hex } from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { generateTestMnemonic, mnemonicSigner } from "./wallet";
import type { AppConfig } from "../config";
import { explorerTx } from "../config";
import {
  DEFAULT_MAX_FEE_PER_TX,
  delegationOf,
  encodeDisableEcdsa,
  encodeExecuteRelayed,
  encodeInitialize,
  encodePQAccountDeploy,
  encodeSetGasKey,
  relayedDigest,
  type GasKey,
} from "./account";
import { evmAddressSync, type Chain, type EvmSigner, type RawReceipt } from "./chain";
import { ledgerConfirmHint, ledgerErrorMessage } from "./ledger";
import { DIRECT_8141, isShrincsFamily, MAX_VERIFY_GAS, rawPkSize, SHRINCS_SL_SIG_BYTES, sigLengthOk, SIZES } from "./sizes";
import type { Backend, Call, Mldsa65pLayout, PQSigner, Scheme, StepFn } from "./types";
import { encodeDeployCode, encodeRegister, planKeyData, slabDeployGas, SLAB_REGISTER_GAS, type KeyDataPlan } from "./keydata";

export interface SignerInfo {
  signer: PQSigner;
  scheme: Scheme;
  kind: PQSigner["kind"];
  rawPk: Uint8Array;
  verifierPk: Uint8Array;
  pkHash: Hex;
  /** SHRINCS: length of the NEXT signature (stateful leaf depth or stateless), needed before signing a 8141 frame tx. */
  nextSigLength?: () => Promise<number>;
  /** Browser keystore key behind a software stateful signer. */
  keyId?: string;
  /** Stateful signers: human-readable counter state (signatures used / left). */
  stateNote?: () => Promise<string>;
  /** ML-DSA-65: compact key for the accounts whose verifier is ZKNOX_mldsa_wire (see relayPk) */
  wirePk?: Uint8Array;
  /** ... and ZKNOX_mldsa_wire4x */
  wire4xPk?: Uint8Array;
  /** ML-DSA-65p: the contracts of the compiled key (verifierPk = address of the root); installed by ensureKeyData. */
  keyData?: KeyDataPlan;
  /** where the key comes from: seed phrase (HybridSigner derivation), raw hex seed, browser keystore or Ledger */
  source?: "phrase" | "raw" | "keystore" | "ledger";
  /** derivation path of the key (phrase, derived keystore key, Ledger) */
  path?: string;
  /** Ledger link */
  link?: "usb" | "ble";
}

export type AccountRoute = "8141" | "7702";
export interface AccountInfo {
  address: Address;
  route: AccountRoute;
  /** Pour la route 7702 : la clé ECDSA de l'EOA (tant qu'elle n'est pas désactivée). */
  eoa?: EvmSigner;
}

export const toHexAny = (v: Hex | Uint8Array): Hex => (typeof v === "string" ? v : bytesToHex(v));
const fmtBytes = (n: number) => `${n.toLocaleString("en-US")} bytes`;
const short = (h: string, n = 18) => (h.length > 2 * n + 3 ? `${h.slice(0, n)}…${h.slice(-n + 2)}` : h);

export async function describeSigner(
  backend: Backend,
  signer: PQSigner,
  extras: Pick<SignerInfo, "nextSigLength" | "stateNote"> = {},
  opts: { slabRegistry?: Address | ""; keyFactory?: Address | ""; mldsa65pLayout?: Mldsa65pLayout | "" } = {},
): Promise<SignerInfo> {
  const rawPk = await signer.getPublicKey();
  const expectRaw = rawPkSize(signer.scheme, signer.kind);
  if (rawPk.length !== expectRaw) {
    throw new Error(`raw key of ${rawPk.length} bytes, expected ${expectRaw} for ${SIZES[signer.scheme].label} (${signer.kind})`);
  }
  if (signer.scheme === "mldsa65p") {
    // the key is compiled into contracts; the account commits to the address of the root one
    if (!opts.slabRegistry || !isAddress(opts.slabRegistry) || !opts.mldsa65pLayout)
      throw new Error("ML-DSA-65p: verifier address or key layout unknown (run DeployMldsaMain.s.sol, or set them in \"Network & contracts\")");
    const keyData = await planKeyData(backend.sdk, opts.slabRegistry, opts.mldsa65pLayout, rawPk, opts.keyFactory || undefined);
    const verifierPk = hexToBytes(keyData.verifierPk);
    return { signer, scheme: signer.scheme, kind: signer.kind, rawPk, verifierPk, pkHash: backend.sdk.pkHash(verifierPk), keyData, ...extras };
  }
  const verifierPk = backend.sdk.toVerifierPk(signer.scheme, rawPk);
  if (verifierPk.length !== SIZES[signer.scheme].verifierPk) {
    throw new Error(`verifierPk of ${verifierPk.length} bytes, expected ${SIZES[signer.scheme].verifierPk}`);
  }
  const wirePk = signer.scheme === "mldsa65" ? backend.sdk.mldsa65WirePk?.(rawPk) : undefined;
  const wire4xPk = signer.scheme === "mldsa65" ? backend.sdk.mldsa65Wire4xPk?.(rawPk) : undefined;
  return { signer, scheme: signer.scheme, kind: signer.kind, rawPk, verifierPk, pkHash: backend.sdk.pkHash(verifierPk), ...(wirePk && { wirePk }), ...(wire4xPk && { wire4xPk }), ...extras };
}

/** Selector of verifier65(), a getter only the wire front ends have, and of keccak4x(), only in ZKNOX_mldsa_wire4x. */
const WIRE_MARKER = toFunctionSelector("function verifier65()").slice(2);
const WIRE4X_MARKER = toFunctionSelector("function keccak4x()").slice(2);

/**
 * Key to put in executeRelayed. ML-DSA-65: the wire key in the format of the account's verifier (ZKNOX_mldsa_wire4x
 * or ZKNOX_mldsa_wire), the expanded key otherwise (accounts created before, which keep their verifier). The account's pkHash is the same in both cases.
 */
export async function relayPk(chain: Chain, info: SignerInfo, account: Address, onStep: StepFn): Promise<Uint8Array> {
  if (info.scheme !== "mldsa65") return info.verifierPk;
  const { relayVerifier } = await chain.readAccountState(account);
  if (!relayVerifier) throw new Error("relayVerifier() unreadable on the account: cannot tell which ML-DSA-65 key format it takes. Nothing sent.");
  const code = (await chain.getCode(relayVerifier)).toLowerCase();
  const wire = code.includes(WIRE_MARKER);
  const wirePk = code.includes(WIRE4X_MARKER) ? info.wire4xPk : info.wirePk;
  if (wire && !wirePk) throw new Error("this @pqh/sdk build cannot encode the ML-DSA-65 wire key of this account's verifier");
  const pk = wire ? wirePk! : info.verifierPk;
  onStep({ label: "ML-DSA-65 key in calldata", value: `${fmtBytes(pk.length)} (${wire ? "wire key, expanded on chain" : "expanded key: account created with the previous verifier"})`, kind: "info" });
  return pk;
}

/** Selector of ZKNOX_mldsa65p_hinted_7913.hintBytes(), a getter only the hinted verifier has. */
const HINT_MARKER = toFunctionSelector("function hintBytes()").slice(2);
const MLDSA65_SIG_BYTES = 3_309;

/**
 * Signature to put in executeRelayed. The signers of ML-DSA-65p return signature || hint; an account created with
 * the v28 verifier (same key, same pkHash) takes the signature alone.
 */
export async function relaySig(chain: Chain, info: SignerInfo, account: Address, sig: Uint8Array, onStep: StepFn): Promise<Uint8Array> {
  if (info.scheme !== "mldsa65p") return sig;
  const { relayVerifier } = await chain.readAccountState(account);
  if (!relayVerifier) throw new Error("relayVerifier() unreadable on the account: cannot tell which ML-DSA-65p signature format it takes. Nothing sent.");
  const hinted = (await chain.getCode(relayVerifier)).toLowerCase().includes(HINT_MARKER);
  onStep({ label: "ML-DSA-65p hint", value: hinted ? `${sig.length - MLDSA65_SIG_BYTES} bytes after the signature` : "not sent: account created with the previous verifier", kind: "info" });
  return hinted ? sig : sig.slice(0, MLDSA65_SIG_BYTES);
}

/** Signe un hash de 32 octets et renvoie la signature au format vérifieur, avec contrôle de taille. */
export async function signForVerifier(backend: Backend, info: SignerInfo, hash: Hex, onStep: StepFn) {
  onStep({ label: "Hash to sign", value: hash, kind: "hash" });
  if (info.kind === "ledger") onStep({ label: "Ledger", value: ledgerConfirmHint(info.scheme), kind: "info" });
  let raw: Uint8Array;
  try {
    raw = await info.signer.signHash(hexToBytes(hash));
  } catch (e) {
    const msg = info.kind === "ledger" ? ledgerErrorMessage(e) : undefined;
    if (!msg) throw e;
    onStep({ label: "Ledger", value: msg, kind: "error" });
    throw new Error(msg, { cause: e });
  }
  const verifierSig = backend.sdk.toVerifierSig(info.scheme, raw);
  if (!sigLengthOk(info.scheme, verifierSig.length)) {
    throw new Error(`verifierSig of ${verifierSig.length} bytes: not a valid ${SIZES[info.scheme].label} signature length`);
  }
  const kindNote =
    isShrincsFamily(info.scheme) ? (verifierSig.length === SHRINCS_SL_SIG_BYTES ? " (stateless)" : " (stateful)") : info.scheme === "hss" ? " (one HSS index used)" : "";
  onStep({ label: "Signature", value: `raw ${fmtBytes(raw.length)}, verifier format ${fmtBytes(verifierSig.length)}${kindNote}`, kind: "info" });
  if (info.stateNote) onStep({ label: "Signer state", value: await info.stateNote(), kind: "info" });
  return verifierSig;
}

function needAddress(v: string, what: string): Address {
  if (!isAddress(v)) throw new Error(`${what} missing or invalid: set it in "Network & contracts"`);
  return v;
}

export function initParams(cfg: AppConfig, info: SignerInfo) {
  const v = cfg.verifiers[info.scheme];
  return {
    schemeId: cfg.schemeIds[info.scheme],
    pkHash: info.pkHash,
    relayVerifier: needAddress(v.relayVerifier, `${SIZES[info.scheme].label} ERC-7913 verifier address`),
    // Sans vérifieur PROOF (ni saisi ni dans deployments/<chainid>.json) : adresse nulle acceptée, la route 8141 sera
    // alors inutilisable pour ce compte (relayer seulement).
    proofVerifier: (isAddress(v.proofVerifier) ? v.proofVerifier : "0x0000000000000000000000000000000000000000") as Address,
  };
}

/**
 * Tolerant hex / number -> bigint for receipts: clients differ (hegota devnet, 2026-12-17: frame `gasUsed` is an
 * array [execution, state], e.g. ["0xfa0","0x0"]). Arrays and {execution, state} objects are summed.
 */
export function big(x: unknown): bigint | undefined {
  if (x === undefined || x === null || x === "") return undefined;
  if (typeof x === "bigint") return x;
  if (typeof x === "number") return BigInt(Math.trunc(x));
  if (typeof x === "boolean") return x ? 1n : 0n;
  if (typeof x === "string") {
    try {
      return BigInt(x);
    } catch {
      return undefined;
    }
  }
  if (Array.isArray(x)) return x.reduce<bigint>((a, v) => a + (big(v) ?? 0n), 0n);
  if (typeof x === "object") {
    const o = x as Record<string, unknown>;
    if ("execution" in o || "state" in o) return (big(o.execution) ?? 0n) + (big(o.state) ?? 0n);
  }
  return undefined;
}

/** execution / state split of a frame's gas, whatever the layout. */
function frameGasParts(f: Record<string, unknown>): { total?: bigint; execution?: bigint; state?: bigint } {
  const g = f.gasUsed;
  const arr = Array.isArray(g) ? g : undefined;
  const obj = g && typeof g === "object" && !arr ? (g as Record<string, unknown>) : undefined;
  return {
    total: big(g),
    execution: big(f.executionGasUsed) ?? big(arr?.[0]) ?? big(obj?.execution),
    state: big(f.stateGasUsed) ?? big(arr?.[1]) ?? big(obj?.state),
  };
}

const fmtGas = (x: bigint) => x.toLocaleString("en-US");

export function receiptSteps(cfg: AppConfig, r: RawReceipt, onStep: StepFn, names = ["PROOF", "VERIFY", "SENDER"]) {
  const top = big(r.status);
  const frames = (r.frameReceipts ?? []) as unknown as Record<string, unknown>[];
  // 0x06 tx: the top-level status is unreliable on the devnet (0x0 with every frame ok): the frames decide
  // (names is empty for a classic tx). Without its frames, a 0x0 says nothing.
  const incomplete = !frames.length && names.length > 0;
  const ok = frames.length ? frames.every((f) => big(f.status) === 1n) : top === undefined || (incomplete && top !== 1n) ? undefined : top === 1n;
  const blockNo = big(r.blockNumber);
  onStep({
    label: "Receipt",
    value: `block ${blockNo ?? "?"}${ok === undefined ? "" : ok ? ", success" : ", FAILED"}`,
    kind: ok === false ? "error" : incomplete ? "warn" : "ok",
  });
  const used = big(r.gasUsed);
  if (used !== undefined) {
    const price = big(r.effectiveGasPrice);
    onStep({ label: "Gas used", value: `${fmtGas(used)}${price !== undefined ? ` at ${formatGwei(price)} gwei` : ""}`, kind: "info" });
  }
  if (r.payer) onStep({ label: "Payer", value: r.payer, kind: "info" });
  if (incomplete) {
    onStep({ label: "Frame details", value: "the RPC returned this receipt without its frames: check the explorer", kind: "warn" });
  }
  frames.forEach((f, i) => {
    const st = big(f.status);
    const status = st === 1n ? "success" : st === 2n ? "skipped (atomic batch)" : st === undefined ? "?" : "failed";
    const g = frameGasParts(f);
    const gas = [
      g.total !== undefined && `total ${fmtGas(g.total)}`,
      g.execution !== undefined && `execution ${fmtGas(g.execution)}`,
      g.state !== undefined && `state ${fmtGas(g.state)}`,
    ].filter(Boolean).join(", ");
    onStep({ label: `Frame ${i} (${names[i] ?? "?"})`, value: `${status} ; gas ${gas || "?"}`, kind: st === 1n ? "ok" : "error" });
  });
  onStep({ label: "Explorer", value: explorerTx(cfg, r.transactionHash), kind: "link", href: explorerTx(cfg, r.transactionHash) });
  onStep({ label: "Raw receipt", value: JSON.stringify(r, null, 2), kind: "json" });
}

async function sendAndWait(chain: Chain, cfg: AppConfig, signer: EvmSigner, req: Parameters<Chain["sendEvmTx"]>[1], onStep: StepFn) {
  const hash = await chain.sendEvmTx(signer, req);
  onStep({ label: "Transaction hash", value: hash, kind: "hash" });
  onStep({ label: "Waiting for receipt", value: "…", kind: "info" });
  const r = await chain.waitForReceipt(hash);
  receiptSteps(cfg, r, onStep, []);
  if (r.status !== undefined && big(r.status) !== 1n) throw new Error(`transaction ${hash} revert`);
  return r;
}

/**
 * ML-DSA-65p: creates the contracts of the compiled key that have no code yet (one tx each to the registry, paid by
 * `payer`), then registers the root. About 137M gas in all (EIP-8037 code deposit), once per key: a key already on
 * chain costs nothing. No-op for the other schemes.
 */
export async function ensureKeyData(p: { chain: Chain; cfg: AppConfig; info: SignerInfo; payer: EvmSigner; onStep: StepFn }) {
  const plan = p.info.keyData;
  if (p.info.scheme !== "mldsa65p") return;
  if (!plan) throw new Error("ML-DSA-65p signer without compiled key: activate the signer again");
  const total = plan.contracts.length;
  for (const [i, c] of plan.contracts.entries()) {
    const label = `Key contract ${i + 1}/${total}`;
    const code = await p.chain.getCode(c.address);
    const n = (c.code.length - 2) / 2;
    if (code !== "0x") {
      const same = code.toLowerCase() === c.code.toLowerCase();
      p.onStep({ label, value: `${c.address}: ${same ? "already on chain" : "UNEXPECTED code"}`, kind: same ? "ok" : "error" });
      if (!same) throw new Error(`${c.address} holds other code than this key`);
      continue;
    }
    const gas = slabDeployGas(n);
    p.onStep({ label, value: `${fmtBytes(n)} at ${c.address} via ${plan.factory}, ≈ ${gas.toLocaleString("en-US")} gas (once per key)`, kind: "warn" });
    await sendAndWait(p.chain, p.cfg, p.payer, { to: plan.factory, data: encodeDeployCode(c.code), gas }, p.onStep);
    if ((await p.chain.getCode(c.address)).toLowerCase() !== c.code.toLowerCase()) throw new Error(`key contract ${i + 1}: unexpected code at ${c.address} after its creation`);
  }
  const instance = await p.chain.readSlabInstance(plan.registry, plan.root);
  if ((await p.chain.getCode(instance)) === "0x") {
    p.onStep({ label: "Key registration", value: `register(${plan.root}) on ${plan.registry}`, kind: "info" });
    await sendAndWait(p.chain, p.cfg, p.payer, { to: plan.registry, data: encodeRegister(plan.root), gas: SLAB_REGISTER_GAS }, p.onStep);
    if ((await p.chain.getCode(instance)) === "0x") throw new Error(`key registration: no code at ${instance}`);
  } else p.onStep({ label: "Key registration", value: `${instance}: already on chain`, kind: "ok" });
}

/**
 * Route (a) : compte 8141 dédié = `new PQAccount(frameOps, scheme, pkHash, relayVerifier, proofVerifier)`,
 * frameOps lu sur l'implémentation configurée ; payé par une clé ECDSA ordinaire (`funder`).
 */
export async function deployAccount8141(p: {
  chain: Chain; cfg: AppConfig; info: SignerInfo; funder: EvmSigner; bytecode: Hex | null; fund?: bigint; onStep: StepFn;
}): Promise<AccountInfo> {
  const impl = needAddress(p.cfg.pqAccountImpl, "PQAccount implementation address");
  if (!p.bytecode) throw new Error("PQAccount bytecode missing from the build: run forge build in contracts/ (or npm run snapshot-artifact -w front) and rebuild the front");
  const frameOps = await p.chain.readFrameOps(impl);
  p.onStep({ label: "frameOps (read from implementation)", value: frameOps, kind: "info" });
  await ensureKeyData({ chain: p.chain, cfg: p.cfg, info: p.info, payer: p.funder, onStep: p.onStep });
  const init = initParams(p.cfg, p.info);
  p.onStep({ label: "Constructor", value: `scheme ${init.schemeId}, pkHash ${short(init.pkHash)}, relayVerifier ${init.relayVerifier}, proofVerifier ${init.proofVerifier}`, kind: "info" });
  p.onStep({ label: "Deployer", value: evmAddressSync(p.funder), kind: "info" });
  const r = await sendAndWait(p.chain, p.cfg, p.funder, { data: encodePQAccountDeploy(p.bytecode, frameOps, init), value: p.fund }, p.onStep);
  const address = r.contractAddress;
  if (!address) throw new Error("no contract address in the receipt");
  const st = await p.chain.readAccountState(address);
  const ok = st.pkHash?.toLowerCase() === p.info.pkHash.toLowerCase();
  p.onStep({ label: "8141 account", value: `${address}${ok ? " (pkHash verified on-chain)" : ": on-chain pkHash differs or is unreadable"}`, kind: ok ? "ok" : "warn" });
  return { address, route: "8141" };
}

export const ONBOARD_FRAME_NAMES = ["PROOF secp256k1 (EOA)", "VERIFY default code (EOA)", "SENDER set-delegate (0xef0101)", "SENDER initialize", "SENDER setGasKey"];
/** Gas money sent to the fresh EOA when no amount is given: the onboarding tx costs about 0.51 M gas. */
export const ONBOARD_MIN_FUND = 10n ** 16n; // 0.01 ETH

/**
 * Route (a), delegated 8141 account (no PQAccount deployed per user): a fresh EOA, generated here, funded by the
 * funder, then onboarded by ONE frame tx that it signs once with secp256k1: default-code VERIFY (approve), SENDER
 * set-delegate (code = 0xef0101 || implementation: EIP-7851 ECDSA-disabled delegation), SENDER initialize.
 * ≈ 0.51 M gas instead of ≈ 12.2 M for a PQAccount deployment. The EOA key is kept in localStorage until the
 * onboarding succeeds (a retry reuses it), then forgotten: it can no longer sign anything.
 * `gasKey` (delegate PQGasGate): a fifth frame registers the key that will answer for the account's gas (≈ 0.63 M gas in all).
 */
export async function onboardAccount8141(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; funder: EvmSigner; fund?: bigint; gasKey?: GasKey; onStep: StepFn;
}): Promise<AccountInfo> {
  const { backend, chain, onStep } = p;
  const build = backend.frametx.buildOnboardFrameTx;
  const sign = backend.frametx.signOnboardFrameTx;
  if (!build || !sign) throw new Error("this @pqh/frametx build has no delegated onboarding (buildOnboardFrameTx)");
  const impl = needAddress(p.cfg.pqAccountImpl, "PQAccount implementation address");
  await ensureKeyData({ chain, cfg: p.cfg, info: p.info, payer: p.funder, onStep });
  const init = initParams(p.cfg, p.info);
  const store = typeof localStorage === "undefined" ? undefined : localStorage;
  const slot = `pqh.onboard.${p.chainId}.${p.info.pkHash.toLowerCase()}`;
  // the slot holds a BIP-39 mnemonic (v22+) or, from an older interrupted onboarding, a raw 0x key
  let saved = store?.getItem(slot) ?? null;
  if (!saved) {
    saved = generateTestMnemonic();
    store?.setItem(slot, saved);
  }
  const mnemonic = saved.startsWith("0x") ? null : saved;
  const eoaKey: Hex = mnemonic ? mnemonicSigner(mnemonic, "generated").privateKey : (saved as Hex);
  const account = privateKeyToAddress(eoaKey);
  onStep({ label: "New EOA (becomes the account)", value: `${account} (its secp256k1 key signs once, then is disabled)`, kind: "info" });
  if (mnemonic) onStep({ label: "EOA mnemonic (test, m/44'/60'/0'/0/0)", value: mnemonic, kind: "secret" });
  const want = `0xef0101${impl.slice(2)}`.toLowerCase();
  const code = (await chain.getCode(account)).toLowerCase();
  if (code === want) {
    onStep({ label: "Already onboarded", value: `${account}: 0xef0101 → ${impl}`, kind: "ok" });
    store?.removeItem(slot);
    return { address: account, route: "8141" };
  }
  if (code !== "0x") throw new Error(`${account} already has code (${short(code)}): retry with a new key`);
  const fund = p.fund && p.fund > ONBOARD_MIN_FUND ? p.fund : ONBOARD_MIN_FUND;
  if (chain.mock || (await chain.getBalance(account)) < fund / 2n) {
    onStep({ label: "Funding", value: `${formatEther(fund)} ETH from ${evmAddressSync(p.funder)}`, kind: "info" });
    await sendAndWait(chain, p.cfg, p.funder, { to: account, value: fund, data: "0x" }, onStep);
  }
  const [nonce, fees] = await Promise.all([chain.getNonce(account), chain.getFees()]);
  const built = build({
    chainId: BigInt(p.chainId), account, nonce, implementation: impl, scheme: p.info.scheme, pkHash: p.info.pkHash,
    relayVerifier: init.relayVerifier, proofVerifier: init.proofVerifier,
    fees: { maxPriorityFeePerGas: fees.maxPriorityFeePerGas, baseFeePerGas: fees.baseFeePerGas },
    gasKey: p.gasKey,
  });
  onStep({ label: "Frames", value: `PROOF(0x81a1, ${account}) · VERIFY(default code, approve) · SENDER(set-delegate → ${impl}) · SENDER(initialize scheme ${init.schemeId})${p.gasKey ? ` · SENDER(setGasKey ${p.gasKey.key}, at most ${formatEther(p.gasKey.maxFeePerTx)} ETH per tx)` : ""}`, kind: "info" });
  const { tx, sigHash } = await sign(built, eoaKey);
  onStep({ label: "EOA signature", value: `secp256k1 over sig hash ${sigHash}`, kind: "info" });
  const raw = toHexAny(backend.frametx.serialize(tx));
  const sent = await chain.sendRawTransaction(raw);
  onStep({ label: "Onboarding tx (0x06)", value: sent, kind: "hash" });
  const r = await chain.waitForReceipt(sent, { frames: true });
  receiptSteps(p.cfg, r, onStep, ONBOARD_FRAME_NAMES);
  const after = (await chain.getCode(account)).toLowerCase();
  const st = await chain.readAccountState(account);
  const ok = after === want && st.pkHash?.toLowerCase() === p.info.pkHash.toLowerCase();
  onStep({
    label: "8141 account (delegated)",
    value: ok ? `${account}: 0xef0101 → ${impl}, ECDSA disabled, pkHash verified` : `${account}: code ${short(after)}, pkHash ${st.pkHash ?? "?"}`,
    kind: ok ? "ok" : "warn",
  });
  if (!ok) throw new Error("onboarding did not leave the expected delegation and key");
  store?.removeItem(slot);
  return { address: account, route: "8141" };
}

/** Route (b) : délégation 7702 de l'EOA vers PQAccount, avec initialize dans la même tx type 4. */
export async function delegate7702(p: { chain: Chain; cfg: AppConfig; info: SignerInfo; eoa: EvmSigner; onStep: StepFn }): Promise<AccountInfo> {
  const impl = needAddress(p.cfg.pqAccountImpl, "PQAccount implementation address");
  const address = evmAddressSync(p.eoa);
  await ensureKeyData({ chain: p.chain, cfg: p.cfg, info: p.info, payer: p.eoa, onStep: p.onStep });
  const init = encodeInitialize(initParams(p.cfg, p.info));
  p.onStep({ label: "EOA", value: address, kind: "info" });
  p.onStep({ label: "7702 authorization", value: `delegation to ${impl} (executor = self, nonce = tx nonce + 1)`, kind: "info" });
  p.onStep({ label: "initialize()", value: short(init, 40), kind: "info" });
  await sendAndWait(p.chain, p.cfg, p.eoa, { to: address, data: init, delegateTo: impl }, p.onStep);
  const code = await p.chain.getCode(address);
  const d = delegationOf(code);
  p.onStep({
    label: "On-chain delegation",
    value: d ? `0xef0100 → ${d}` : `unexpected code: ${short(code)}`,
    kind: d && d.toLowerCase() === impl.toLowerCase() ? "ok" : "warn",
  });
  return { address, route: "7702", eoa: p.eoa };
}

/** EIP-7851 : dernière signature ECDSA de l'EOA, qui appelle disableEcdsa() sur elle-même. */
export async function disableEcdsa(p: { chain: Chain; cfg: AppConfig; account: AccountInfo; onStep: StepFn }) {
  if (p.account.route !== "7702" || !p.account.eoa) throw new Error("ECDSA disabling: requires a 7702 account with its ECDSA key");
  p.onStep({ label: "disableEcdsa()", value: `${p.account.address} → SETSELFDELEGATE (0xA7)`, kind: "warn" });
  await sendAndWait(p.chain, p.cfg, p.account.eoa, { to: p.account.address, data: encodeDisableEcdsa() }, p.onStep);
  const code = await p.chain.getCode(p.account.address);
  p.onStep({ label: "Code after disabling", value: short(code, 30), kind: "info" });
}

export function parseCall(to: string, value: bigint, data: string): Call {
  if (!isAddress(to)) throw new Error("invalid recipient");
  const d = data.trim() === "" ? "0x" : data.trim();
  if (!isHex(d) || d.length % 2 !== 0) throw new Error("data: even-length hex expected (0x…)");
  if (value < 0n) throw new Error("negative value");
  return { to, value, data: d };
}

/**
 * Before any PQ send: the account must be initialized for THIS signer (same scheme id and pkHash), else the
 * verifier rejects the signature on chain after fees are spent. Unreadable state (RPC): let the send go on.
 */
export async function checkAccountSigner(chain: Chain, cfg: AppConfig, account: AccountInfo, info: SignerInfo, onStep: StepFn): Promise<void> {
  let st: Awaited<ReturnType<Chain["readAccountState"]>>;
  try {
    st = await chain.readAccountState(account.address);
  } catch {
    return;
  }
  const want = cfg.schemeIds[info.scheme];
  const label = SIZES[info.scheme].label;
  if (st.pkHash && st.pkHash.toLowerCase() !== info.pkHash.toLowerCase()) {
    const other = (Object.keys(cfg.schemeIds) as Scheme[]).find((k) => cfg.schemeIds[k] === st.scheme);
    throw new Error(
      `this account belongs to another key (${other ? SIZES[other].label : `scheme ${st.scheme}`}, pkHash ${short(st.pkHash, 10)}) ` +
        `while the signer of step 1 is ${label} (pkHash ${short(info.pkHash, 10)}): pick the matching signer in step 1, or create an account for this signer in step 2. Nothing sent.`,
    );
  }
  if (st.scheme !== null && st.scheme !== want) throw new Error(`account scheme ${st.scheme} but the signer is ${label} (scheme ${want}). Nothing sent.`);
  if (st.pkHash) onStep({ label: "Account key", value: `${label}, pkHash matches the signer`, kind: "ok" });
}

/** Route frame tx 8141 : PROOF + VERIFY + SENDER, signée PQ, envoyée par eth_sendRawTransaction. */
export async function sendFrameTx(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; account: AccountInfo; calls: Call[]; onStep: StepFn;
}) {
  const { backend, chain, info, onStep } = p;
  await checkAccountSigner(p.chain, p.cfg, p.account, p.info, p.onStep);
  if (DIRECT_8141[info.scheme] === "none") throw new Error(`${SIZES[info.scheme].label} has no 8141 PROOF verifier: use the sponsored 8141 route or the relayer`);
  const proofVerifier = needAddress(p.cfg.verifiers[info.scheme].proofVerifier, `${SIZES[info.scheme].label} PROOF verifier address`);
  const [nonce, fees] = await Promise.all([chain.getNonce(p.account.address), chain.getFees()]);
  onStep({
    label: "Nonce / fees",
    value: `nonce ${nonce}, base fee ${formatGwei(fees.baseFeePerGas)} gwei, tip ${formatGwei(fees.maxPriorityFeePerGas)} gwei`,
    kind: "info",
  });
  // SHRINCS: the PROOF frame gas depends on the signature length, which depends on the signer's next counter
  const sigLength = info.nextSigLength ? await info.nextSigLength() : SIZES[info.scheme].verifierSig;
  if (isShrincsFamily(info.scheme)) {
    onStep({ label: `Next ${SIZES[info.scheme].label} signature`, value: sigLength === SHRINCS_SL_SIG_BYTES ? `stateless, ${fmtBytes(sigLength)} (over MAX_VERIFY_GAS: the public RPC rejects it)` : `stateful, ${fmtBytes(sigLength)}`, kind: sigLength === SHRINCS_SL_SIG_BYTES ? "warn" : "info" });
  }
  const built = backend.frametx.buildPqFrameTx({
    chainId: BigInt(p.chainId), sender: p.account.address, nonce, fees, proofVerifier,
    verifierPk: info.verifierPk, sigLength, calls: p.calls, scheme: info.scheme,
  });
  onStep({ label: "Frames", value: `PROOF(${proofVerifier}) · VERIFY(${p.account.address}, verify()) · SENDER(execute, ${p.calls.length} call(s))`, kind: "info" });
  const prefix = backend.frametx.validationPrefixGas?.(built);
  if (prefix) {
    onStep({
      label: "Validation prefix gas",
      value: `${prefix.execution.toLocaleString("en-US")} (PROOF + VERIFY limits) vs MAX_VERIFY_GAS = ${MAX_VERIFY_GAS.toLocaleString("en-US")}`,
      kind: prefix.execution > MAX_VERIFY_GAS ? "warn" : "info",
    });
  }
  if (isShrincsFamily(info.scheme) && (sigLength === SHRINCS_SL_SIG_BYTES || (prefix && prefix.execution > MAX_VERIFY_GAS))) {
    throw new Error(`this ${SIZES[info.scheme].label} signature does not fit under MAX_VERIFY_GAS (stateless): use the sponsored 8141 route or the relayer. Nothing signed.`);
  }
  const sigHash = toHexAny(backend.frametx.computeSigHash(built));
  const verifierSig = await signForVerifier(backend, info, sigHash, onStep);
  if (verifierSig.length !== sigLength) {
    throw new Error(`signature of ${verifierSig.length} bytes, ${sigLength} expected (counter moved in the meantime?): nothing sent, retry`);
  }
  const proof = concat([info.verifierPk, verifierSig]);
  onStep({ label: "Proof", value: `verifierPk ‖ verifierSig = ${fmtBytes(proof.length)}`, kind: "info" });
  const tx = backend.frametx.attachProof(built, proof) ?? built;
  const raw = toHexAny(backend.frametx.serialize(tx));
  const size = (raw.length - 2) / 2;
  onStep({ label: "Encoded tx (type 0x06)", value: `${fmtBytes(size)} : ${short(raw, 40)}`, kind: "info" });
  const txHash = toHexAny(backend.frametx.computeTxHash(tx));
  onStep({ label: "Computed hash", value: txHash, kind: "hash" });
  if (!prefix || prefix.execution > MAX_VERIFY_GAS) {
    onStep({
      label: "Mempool",
      value: `PQ verification in the validation prefix exceeds MAX_VERIFY_GAS = ${MAX_VERIFY_GAS.toLocaleString("en-US")}: the public RPC may reject the tx.`,
      kind: "warn",
    });
  }
  const sent = await chain.sendRawTransaction(raw);
  onStep({ label: "Hash returned by the RPC", value: sent, kind: sent.toLowerCase() === txHash.toLowerCase() ? "hash" : "warn" });
  onStep({ label: "Waiting for receipt", value: "…", kind: "info" });
  const r = await chain.waitForReceipt(sent, { frames: true });
  receiptSteps(p.cfg, r, onStep);
  return r;
}

export const GAS_KEY_FRAME_NAMES = ["PROOF secp256k1 (gas key)", "VERIFY execution + payment (account)", "SENDER executeRelayed"];

/** Same address, whatever the case. */
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * Gas-key 8141 route, the one hegota-devnet-1 public nodes accept for every scheme. The account pays its own gas: the
 * PROOF frame carries a secp256k1 signature of its gas key, verifyGasKey() approves execution and payment after checking
 * that the rest of the tx is only executeRelayed on the account, and the PQ signature is checked there, in the SENDER
 * frame. Without a valid PQ signature nothing executes; the gas key alone can only spend gas, up to maxFeePerTx per tx.
 */
export async function sendGasKeyFrameTx(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; account: AccountInfo; calls: Call[];
  gasSigner: EvmSigner; deadlineSec?: number; onStep: StepFn;
}) {
  const { backend, chain, info, onStep } = p;
  const account = p.account.address;
  await checkAccountSigner(chain, p.cfg, p.account, info, onStep);
  const build = backend.frametx.buildGasKeyFrameTx;
  const sign = backend.frametx.signGasKeyFrameTx;
  if (!build || !sign) throw new Error("this @pqh/frametx build has no gas-key route (buildGasKeyFrameTx)");
  if (p.gasSigner.kind !== "local") throw new Error("the gas key must be a local ECDSA key: it signs a raw hash (an injected wallet cannot)");
  const signerAddr = evmAddressSync(p.gasSigner);
  const gasKey = await chain.readGasKey(account);
  if (gasKey === null) throw new Error(`account ${account} has no gas gate (delegate PQGasGate, DeployGasGate.s.sol): create a new account, or use the relayer. Nothing signed.`);
  if (!gasKey) throw new Error("this account has no gas key yet: register one first (button below). Nothing signed.");
  if (!same(gasKey.key, signerAddr)) throw new Error(`the gas key of this account is ${gasKey.key}, not ${signerAddr}: connect that key, or register this one (button below). Nothing signed.`);
  onStep({ label: "Gas key", value: `${gasKey.key}, at most ${formatEther(gasKey.maxFeePerTx)} ETH of fees per transaction`, kind: "ok" });
  const relayNonce = await chain.readRelayNonce(account);
  if (relayNonce === null) throw new Error("relayNonce() unreadable on the account");
  const [nonce, fees] = await Promise.all([chain.getNonce(account), chain.getFees()]);
  const deadline = BigInt(Math.floor(Date.now() / 1000) + (p.deadlineSec ?? 3600));
  onStep({
    label: "Nonces / fees",
    value: `account nonce ${nonce}, relay nonce ${relayNonce}, base fee ${formatGwei(fees.baseFeePerGas)} gwei, tip ${formatGwei(fees.maxPriorityFeePerGas)} gwei`,
    kind: "info",
  });
  const verifierPk = await relayPk(chain, info, account, onStep);
  const common = { chainId: BigInt(p.chainId), sender: account, nonce, gasKey: signerAddr, maxFeePerTx: gasKey.maxFeePerTx, fees, calls: p.calls, relayNonce, deadline, verifierPk };
  // 1. PQ signature over the EIP-712 relayed digest (it goes into the SENDER frame, which the sig hash covers)
  const digest = relayedDigest({ chainId: p.chainId, account, calls: p.calls, nonce: relayNonce, deadline });
  const verifierSig = await relaySig(chain, info, account, await signForVerifier(backend, info, digest, onStep), onStep);
  // 2. the frame tx, then the gas key's secp256k1 signature over its sig hash
  const built = build({ ...common, verifierSig });
  onStep({
    label: "Frames",
    value: `PROOF(0x81a1, gas key ${signerAddr}) · VERIFY(${account}, verifyGasKey(), flags 3) · SENDER(executeRelayed, ${p.calls.length} call(s))`,
    kind: "info",
  });
  const prefix = backend.frametx.validationPrefixGas?.(built);
  if (prefix) {
    onStep({
      label: "Validation prefix gas",
      value: `${prefix.execution.toLocaleString("en-US")} (frames 0-1 limits) vs MAX_VERIFY_GAS = ${MAX_VERIFY_GAS.toLocaleString("en-US")}`,
      kind: prefix.execution > MAX_VERIFY_GAS ? "warn" : "ok",
    });
  }
  const { tx, sigHash } = await sign(built, p.gasSigner.privateKey);
  onStep({ label: "Gas key signature", value: `secp256k1 over sig hash ${sigHash} (v ‖ r ‖ s, 65 bytes)`, kind: "info" });
  const raw = toHexAny(backend.frametx.serialize(tx));
  onStep({ label: "Encoded tx (type 0x06)", value: `${fmtBytes((raw.length - 2) / 2)} : ${short(raw, 40)}`, kind: "info" });
  const txHash = toHexAny(backend.frametx.computeTxHash(tx));
  onStep({ label: "Computed hash", value: txHash, kind: "hash" });
  const sent = await chain.sendRawTransaction(raw);
  onStep({ label: "Hash returned by the RPC", value: sent, kind: same(sent, txHash) ? "hash" : "warn" });
  onStep({ label: "Waiting for receipt", value: "…", kind: "info" });
  const r = await chain.waitForReceipt(sent, { frames: true });
  receiptSteps(p.cfg, r, onStep, GAS_KEY_FRAME_NAMES);
  if (r.payer) onStep({ label: "Payer check", value: same(r.payer, account) ? "the account paid its own gas" : `payer ${r.payer} is not the account`, kind: same(r.payer, account) ? "ok" : "warn" });
  const fee = (big(r.gasUsed) ?? 0n) * (big(r.effectiveGasPrice) ?? 0n);
  if (fee > 0n) onStep({ label: "Fee paid by the account", value: `${formatEther(fee)} ETH`, kind: "info" });
  return r;
}

/**
 * Registers (or replaces) the gas key of an account: setGasKey is a call of the account to itself, so it needs the PQ
 * signature. Sent by the relayer route, which works without a gas key.
 */
export async function registerGasKey(p: Omit<Parameters<typeof sendRelayed>[0], "calls" | "nonce"> & { gasKey: GasKey }) {
  const { gasKey, ...rest } = p;
  const account = p.account.address;
  if ((await p.chain.readGasKey(account)) === null) throw new Error(`account ${account} has no gas gate (delegate PQGasGate): it cannot hold a gas key. Nothing signed.`);
  p.onStep({ label: "setGasKey", value: `${gasKey.key}, at most ${formatEther(gasKey.maxFeePerTx)} ETH of fees per transaction`, kind: "info" });
  await sendRelayed({ ...rest, calls: [{ to: account, value: 0n, data: encodeSetGasKey(gasKey) }] });
  const now = await p.chain.readGasKey(account);
  const ok = !!now && same(now.key, gasKey.key);
  p.onStep({ label: "Gas key on chain", value: now ? now.key : "none", kind: ok ? "ok" : "error" });
  if (!ok) throw new Error("the gas key was not registered");
}

export const defaultGasKey = (s: EvmSigner): GasKey => ({ key: evmAddressSync(s), maxFeePerTx: DEFAULT_MAX_FEE_PER_TX });

/** Codehash of PQFrameOps V2 (contracts/src/frame/PQFrameOpsCode.sol): the module with approveSponsoredExecution. */
export const FRAME_OPS_V2_CODEHASH: Hex = "0x7e8dbe75374825c9c10037aa3cff0723f4e44546403d813b47fdb354b031a767";
export const SPONSORED_FRAME_NAMES = ["PROOF secp256k1 (sponsor)", "VERIFY only_verify (account)", "VERIFY pay (sponsor)", "SENDER executeRelayed"];

/**
 * Sponsored 8141 route (devnet-0 public mempool; devnet-1 public nodes refuse it, a block still accepts it): a type 0x06 tx whose validation prefix holds no PQ verification (PROOF secp256k1 of the
 * sponsor, the account's verifySponsored(), the sponsor's default-code pay frame: 50,000 gas declared, under
 * MAX_VERIFY_GAS), and whose SENDER frame runs executeRelayed: the PQ signature over the EIP-712 digest is checked
 * there. The sponsor (a local ECDSA key with no code) signs the sig hash and pays the gas.
 */
export async function sendSponsoredFrameTx(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; account: AccountInfo; calls: Call[];
  sponsor: EvmSigner; deadlineSec?: number; onStep: StepFn;
}) {
  const { backend, chain, info, onStep } = p;
  await checkAccountSigner(p.chain, p.cfg, p.account, p.info, p.onStep);
  const build = backend.frametx.buildSponsoredPqFrameTx;
  const signSponsor = backend.frametx.signSponsoredFrameTx;
  if (!build || !signSponsor) throw new Error("this @pqh/frametx build has no sponsored route (buildSponsoredPqFrameTx)");
  if (p.sponsor.kind !== "local") throw new Error("the sponsor must be a local ECDSA key: it signs a raw hash (an injected wallet cannot)");
  const sponsorAddr = evmAddressSync(p.sponsor);
  if (sponsorAddr.toLowerCase() === p.account.address.toLowerCase()) throw new Error("the sponsor must not be the account itself");
  if (!chain.mock) {
    const sponsorCode = await chain.getCode(sponsorAddr);
    if (sponsorCode !== "0x") throw new Error(`the sponsor ${sponsorAddr} has code: the pay frame needs an EOA without code (default code)`);
    const ops = await chain.readFrameOps(p.account.address).catch(() => null);
    const opsCode = ops ? await chain.getCode(ops) : "0x";
    if (!ops || keccak256(opsCode) !== FRAME_OPS_V2_CODEHASH) {
      throw new Error(
        `account ${p.account.address} does not use PQFrameOps V2 (verifySponsored): create it with the V2 implementation (pqAccountImplementationV2)`,
      );
    }
    onStep({ label: "PQFrameOps V2", value: `${ops} (codehash verified)`, kind: "ok" });
  }
  const relayNonce = await chain.readRelayNonce(p.account.address);
  if (relayNonce === null) throw new Error("relayNonce() unreadable on the account");
  const [nonce, fees] = await Promise.all([chain.getNonce(p.account.address), chain.getFees()]);
  const deadline = BigInt(Math.floor(Date.now() / 1000) + (p.deadlineSec ?? 3600));
  onStep({
    label: "Nonces / fees",
    value: `account nonce ${nonce}, relay nonce ${relayNonce}, base fee ${formatGwei(fees.baseFeePerGas)} gwei, tip ${formatGwei(fees.maxPriorityFeePerGas)} gwei`,
    kind: "info",
  });
  const verifierPk = await relayPk(chain, info, p.account.address, onStep);
  // 1. PQ signature over the EIP-712 relayed digest (it goes into the SENDER frame, which the sig hash covers)
  const digest = relayedDigest({ chainId: p.chainId, account: p.account.address, calls: p.calls, nonce: relayNonce, deadline });
  const verifierSig = await relaySig(chain, info, p.account.address, await signForVerifier(backend, info, digest, onStep), onStep);
  // 2. the frame tx, then the sponsor's secp256k1 signature over its sig hash
  const built = build({
    chainId: BigInt(p.chainId), sender: p.account.address, nonce, sponsor: sponsorAddr, fees, calls: p.calls,
    relayNonce, deadline, verifierPk, verifierSig,
  });
  onStep({
    label: "Frames",
    value: `PROOF(0x81a1, sponsor ${sponsorAddr}) · VERIFY(${p.account.address}, verifySponsored(), flags 2) · VERIFY(${sponsorAddr}, pay, flags 1) · SENDER(executeRelayed, ${p.calls.length} call(s))`,
    kind: "info",
  });
  const prefix = backend.frametx.validationPrefixGas?.(built);
  if (prefix) {
    onStep({
      label: "Validation prefix gas",
      value: `${prefix.execution.toLocaleString("en-US")} (frames 0-2 limits) vs MAX_VERIFY_GAS = ${MAX_VERIFY_GAS.toLocaleString("en-US")}`,
      kind: prefix.execution > MAX_VERIFY_GAS ? "warn" : "ok",
    });
  }
  const { tx, sigHash } = await signSponsor(built, p.sponsor.privateKey);
  onStep({ label: "Sponsor signature", value: `secp256k1 over sig hash ${sigHash} (v ‖ r ‖ s, 65 bytes)`, kind: "info" });
  const raw = toHexAny(backend.frametx.serialize(tx));
  onStep({ label: "Encoded tx (type 0x06)", value: `${fmtBytes((raw.length - 2) / 2)} : ${short(raw, 40)}`, kind: "info" });
  const txHash = toHexAny(backend.frametx.computeTxHash(tx));
  onStep({ label: "Computed hash", value: txHash, kind: "hash" });
  const sent = await chain.sendRawTransaction(raw);
  onStep({ label: "Hash returned by the RPC", value: sent, kind: sent.toLowerCase() === txHash.toLowerCase() ? "hash" : "warn" });
  onStep({ label: "Waiting for receipt", value: "…", kind: "info" });
  const r = await chain.waitForReceipt(sent, { frames: true });
  receiptSteps(p.cfg, r, onStep, SPONSORED_FRAME_NAMES);
  if (r.payer) {
    const isSponsor = r.payer.toLowerCase() === sponsorAddr.toLowerCase();
    onStep({ label: "Payer check", value: isSponsor ? `the sponsor paid (${sponsorAddr})` : `payer ${r.payer} is not the sponsor`, kind: isSponsor ? "ok" : "warn" });
  }
  const fee = (big(r.gasUsed) ?? 0n) * (big(r.effectiveGasPrice) ?? 0n);
  if (fee > 0n) onStep({ label: "Fee paid by the sponsor", value: `${formatEther(fee)} ETH`, kind: "info" });
  return r;
}

/** Route relayer : executeRelayed(calls, nonce, deadline, verifierPk, verifierSig) envoyé par une clé ECDSA tierce. */
export async function sendRelayed(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; account: AccountInfo; calls: Call[];
  relayer: EvmSigner; nonce?: bigint; deadlineSec?: number; onStep: StepFn;
}) {
  const { chain, onStep } = p;
  await checkAccountSigner(p.chain, p.cfg, p.account, p.info, p.onStep);
  let nonce = p.nonce;
  if (nonce === undefined) {
    const read = await chain.readRelayNonce(p.account.address);
    if (read === null) throw new Error("relayNonce() unreadable: enter the relayer nonce manually");
    nonce = read;
  }
  const deadline = BigInt(Math.floor(Date.now() / 1000) + (p.deadlineSec ?? 3600));
  onStep({ label: "Relayer nonce / deadline", value: `${nonce} / ${new Date(Number(deadline) * 1000).toLocaleString("en-US")}`, kind: "info" });
  const digest = relayedDigest({ chainId: p.chainId, account: p.account.address, calls: p.calls, nonce, deadline });
  const verifierPk = await relayPk(chain, p.info, p.account.address, onStep);
  const verifierSig = await relaySig(chain, p.info, p.account.address, await signForVerifier(p.backend, p.info, digest, onStep), onStep);
  const data = encodeExecuteRelayed(p.calls, nonce, deadline, bytesToHex(verifierPk), bytesToHex(verifierSig));
  onStep({ label: "Calldata executeRelayed", value: `${fmtBytes((data.length - 2) / 2)} : ${short(data, 30)}`, kind: "info" });
  onStep({ label: "Relayer", value: evmAddressSync(p.relayer), kind: "info" });
  return sendAndWait(chain, p.cfg, p.relayer, { to: p.account.address, data }, onStep);
}

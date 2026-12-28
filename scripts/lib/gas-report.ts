/**
 * Mesure exacte du gas des transactions d'un e2e, réconciliée avec les reçus (calculs : frametx/src/gas-report.ts).
 *
 *   const gas = await GasReport.open({ rpcUrl, root, e2e: '8141', scheme });
 *   await gas.classic('déploiement A', hash, { role: 'déploiement' });
 *   await gas.classic('relayed B -> A', hash, { call: { to: B, data }, verification: [...] });
 *   await gas.frame('8141 sponsorisée A -> B', hash, { tx, labels, verification: [...] });
 *   gas.compare('surcoût 8141', '8141 sponsorisée A -> B', 'relayed B -> A');
 *   gas.finish();   // tableau récapitulatif + e2e-out/gas-<e2e>-<scheme>-<horodatage>.json
 *
 * Méthodes, de la plus directe à la plus indirecte (chaque chiffre du JSON dit laquelle a servi) :
 *  - reçu (`gasUsed`, `frameReceipts`), formules des EIP pour l'intrinsèque et le plancher ;
 *  - `debug_traceTransaction` : `prestateTracer` diffMode (state gas : nouveaux slots, comptes, code, délégations),
 *    `callTracer` (gas des sous-appels au vérifieur ; ethrex ajoute `stateGasUsed` / `gasRefund` au niveau racine) ;
 *  - `eth_call` d'un compteur (initcode qui mesure avec GAS le même CALL vers la cible et vers une adresse vide, au
 *    bloc N−1) : exécution d'un appel ou d'une vérification de signature avec les mêmes octets, overhead d'appel
 *    soustrait par calibration. Marche sur toute RPC (pas besoin du namespace debug).
 * Sans namespace debug (RPC publique), le state gas d'une tx classique n'est pas mesurable : le rapport le dit.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { encodeFunctionData, formatEther, parseAbi, type Address, type Hex } from 'viem';
import {
  GAS_CONSTANTS,
  computeSigHash,
  decodeMeterResult,
  frameGas,
  meterInitcode,
  reconcileClassic,
  reconcileFrame,
  rpc,
  stateGasFromPrestateDiff,
  toBigOpt,
  toJson,
  waitForFrameReceipt,
  isProof,
  type ClassicBreakdown,
  type ClassicTx,
  type FrameBreakdown,
  type FrameTx,
  type FrameTxReceiptJson,
  type Measured,
  type PrestateDiff,
} from '../../frametx/src/index.ts';

const erc7913Abi = parseAbi(['function verify(bytes key, bytes32 hash, bytes signature) view returns (bytes4)']);

/** Calldata PQAccount sends to its ERC-7913 verifier: verify(pk, digest, sig). */
export const erc7913Input = (pk: Hex, digest: Hex, sig: Hex): Hex =>
  encodeFunctionData({ abi: erc7913Abi, functionName: 'verify', args: [pk, digest, sig] });

export type VerificationHint = {
  label: string;
  /** ERC-7913 verifier (verify(bytes,bytes32,bytes)) or PROOF frame verifier (raw key ‖ msg ‖ proof) */
  verifier: Address;
  /** the exact calldata the verifier receives */
  input: Hex;
  kind: 'ERC-7913' | 'PROOF';
};

export type VerificationResult = {
  label: string;
  kind: VerificationHint['kind'];
  verifier: Address;
  inputBytes: number;
  trace?: bigint;
  meter?: bigint;
  meterSuccess?: boolean;
  retained?: Measured;
  notes: string[];
};

type CallFrame = { to?: string; input?: string; gasUsed?: string; calls?: CallFrame[]; stateGasUsed?: string; gasRefund?: string; regularGasUsed?: string };

export type Entry = {
  label: string;
  role?: string;
  hash: Hex;
  type: number;
  blockNumber: bigint;
  status: string;
  gasUsed: bigint;
  gasLimit?: bigint;
  effectiveGasPrice?: bigint;
  feeWei?: bigint;
  breakdown: ClassicBreakdown | FrameBreakdown;
  verification: VerificationResult[];
  clientTrace?: { stateGasUsed?: bigint; gasRefund?: bigint; regularGasUsed?: bigint };
  notes: string[];
};

export type Comparison = {
  label: string;
  frame: string;
  classic: string;
  gasFrame: bigint;
  gasClassic: bigint;
  deltaGas: bigint;
  priceFrame?: bigint;
  deltaWeiAtFramePrice?: bigint;
  feeFrame?: bigint;
  feeClassic?: bigint;
  deltaFeeWei?: bigint;
  components: Record<string, { frame: bigint; classic: bigint; delta: bigint }>;
  /** gasUsed difference once the difference of the two PQ verifications (same scheme, other bytes) is removed */
  deltaGasSameVerification?: bigint;
  note?: string;
};

const fmt = (x: bigint | number | undefined) => {
  if (x === undefined) return '?';
  const s = (typeof x === 'number' ? BigInt(x) : x).toString();
  const neg = s.startsWith('-');
  const d = neg ? s.slice(1) : s;
  return (neg ? '−' : '') + d.replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
};

function table(headers: string[], rows: string[][], right: boolean[] = []): string {
  const w = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)));
  const line = (cells: string[]) =>
    '| ' + cells.map((c, i) => (right[i] ? (c ?? '').padStart(w[i]) : (c ?? '').padEnd(w[i]))).join(' | ') + ' |';
  return [line(headers), '|' + w.map((x, i) => (right[i] ? '-'.repeat(x + 1) + ':' : ':' + '-'.repeat(x + 1))).join('|') + '|', ...rows.map(line)].join('\n');
}

/** ethrex `eth_getTransactionByHash` frames -> FrameTx (fallback when the e2e has no FrameTx object). */
function frameTxFromJson(j: Record<string, any>): FrameTx {
  return {
    chainId: BigInt(j.chainId),
    nonceKeys: (j.nonceKeys ?? []).map((k: string) => BigInt(k)),
    nonce: BigInt(j.nonce),
    sender: (j.sender ?? j.from) as Address,
    frames: (j.frames ?? []).map((f: Record<string, any>) => ({
      mode: Number(f.mode),
      flags: Number(f.flags),
      target: f.target ?? null,
      gasLimit: BigInt(f.executionGas ?? f.gasLimit ?? f.limits?.execution ?? f.limits?.[0]),
      stateGasLimit: BigInt(f.stateGas ?? f.stateGasLimit ?? f.limits?.state ?? f.limits?.[1] ?? 0),
      value: BigInt(f.value ?? 0),
      data: (f.data ?? '0x').toLowerCase(),
    })),
    fees: { maxFee: BigInt(j.maxFee ?? j.fees?.maxFee ?? 0), maxPriorityFeePerGas: BigInt(j.maxPriorityFeePerGas ?? j.fees?.maxPriorityFeePerGas ?? 0) },
    blobVersionedHashes: j.blobVersionedHashes ?? [],
  };
}

/** Directory of the GasReport JSON files: GAS_REPORT_DIR (absolute or relative to `root`), else `<root>/e2e-out`. */
export function gasReportDir(root: string, env: NodeJS.ProcessEnv = process.env): string {
  return env.GAS_REPORT_DIR ? resolve(root, env.GAS_REPORT_DIR) : resolve(root, 'e2e-out');
}

export class GasReport {
  readonly entries: Entry[] = [];
  readonly comparisons: Comparison[] = [];
  readonly notes: string[] = [];
  debug: { available: boolean | undefined; error?: string } = { available: undefined };
  private startedAt = new Date();

  readonly opts: { rpcUrl: string; root: string; e2e: string; scheme: string; chainId: bigint; clientVersion: string; meterFrom?: Address };

  private constructor(opts: GasReport['opts']) {
    this.opts = opts;
  }

  static async open(o: { rpcUrl: string; root: string; e2e: string; scheme: string; meterFrom?: Address }): Promise<GasReport> {
    const chainId = BigInt(await rpc<Hex>(o.rpcUrl, 'eth_chainId'));
    const clientVersion = await rpc<string>(o.rpcUrl, 'web3_clientVersion').catch(() => '?');
    return new GasReport({ ...o, chainId, clientVersion });
  }

  // ------------------------------------------------------------------ RPC helpers (each failure is recorded)

  private async trace<T>(hash: Hex, config: object, notes: string[]): Promise<T | undefined> {
    if (this.debug.available === false) return undefined;
    try {
      const r = await rpc<T>(this.opts.rpcUrl, 'debug_traceTransaction', [hash, config]);
      this.debug.available = true;
      return r;
    } catch (e) {
      const m = (e as Error).message;
      if (/\[-32601\]|method not found|not enabled|does not exist|unsupported method/i.test(m)) {
        this.debug = { available: false, error: m.slice(0, 200) };
      } else
        notes.push(
          `debug_traceTransaction ${(config as { tracer?: string }).tracer ?? ''} : ${m.slice(0, 160)}${/parent block|state.*(not|un)available|missing trie|pruned/i.test(m) ? ' (état historique indisponible : bloc trop ancien pour le nœud)' : ''}`,
        );
      return undefined;
    }
  }

  /** eth_call of the GAS meter around a CALL to `to` with `data`, at block `block` (falls back to latest). */
  async meter(to: Address, data: Hex, block: bigint | undefined, notes: string[]): Promise<{ callGas: bigint; success: boolean; method: string } | undefined> {
    const call = { from: this.opts.meterFrom, data: meterInitcode(to, data), gas: '0xf42400' };
    const tags = block !== undefined && block >= 0n ? [`0x${block.toString(16)}`, 'latest'] : ['latest'];
    for (const tag of tags) {
      try {
        const ret = await rpc<Hex>(this.opts.rpcUrl, 'eth_call', [call, tag]);
        const r = decodeMeterResult(ret);
        return {
          callGas: r.callGas,
          success: r.success,
          method: `eth_call compteur GAS (bloc ${tag === 'latest' ? 'latest' : `${BigInt(tag)} = N−1`}, calibré sur un CALL vide)`,
        };
      } catch (e) {
        notes.push(`eth_call compteur (${tag}) : ${(e as Error).message.slice(0, 160)}`);
      }
    }
    return undefined;
  }

  private async measureVerifications(hints: VerificationHint[], callTrace: CallFrame | undefined, block: bigint, notes: string[]): Promise<VerificationResult[]> {
    const out: VerificationResult[] = [];
    for (const h of hints) {
      const v: VerificationResult = { label: h.label, kind: h.kind, verifier: h.verifier, inputBytes: (h.input.length - 2) / 2, notes: [] };
      if (callTrace) {
        const found: CallFrame[] = [];
        const walk = (c: CallFrame) => {
          if (c.to?.toLowerCase() === h.verifier.toLowerCase() && c.input?.toLowerCase() === h.input.toLowerCase()) found.push(c);
          c.calls?.forEach(walk);
        };
        walk(callTrace);
        if (found.length) v.trace = toBigOpt(found[0].gasUsed);
        else v.notes.push('appel au vérifieur absent de la trace callTracer (frame PROOF non tracée ?)');
      }
      const m = await this.meter(h.verifier, h.input, block - 1n, v.notes);
      if (m) {
        v.meter = m.callGas;
        v.meterSuccess = m.success;
        if (!m.success) v.notes.push('le vérifieur a revert sous eth_call : mesure non retenue');
      }
      if (v.trace !== undefined) v.retained = { value: v.trace, method: 'debug_traceTransaction callTracer : gasUsed du sous-appel au vérifieur, dans la tx réelle' };
      else if (v.meter !== undefined && v.meterSuccess) v.retained = { value: v.meter, method: m!.method };
      if (v.trace !== undefined && v.meter !== undefined && v.meterSuccess && v.trace !== v.meter)
        v.notes.push(`trace ${fmt(v.trace)} ≠ eth_call ${fmt(v.meter)} (écart ${fmt(v.trace - v.meter)})`);
      out.push(v);
    }
    notes.push(...out.flatMap((v) => v.notes.map((n) => `${v.label} : ${n}`)));
    return out;
  }

  // ------------------------------------------------------------------ classic transactions

  async classic(
    label: string,
    hash: Hex,
    o: { role?: string; call?: { to: Address; data: Hex }; verification?: VerificationHint[] } = {},
  ): Promise<Entry> {
    const notes: string[] = [];
    const [receipt, txj] = await Promise.all([
      rpc<Record<string, any>>(this.opts.rpcUrl, 'eth_getTransactionReceipt', [hash]),
      rpc<Record<string, any>>(this.opts.rpcUrl, 'eth_getTransactionByHash', [hash]),
    ]);
    if (!receipt || !txj) throw new Error(`gas-report: reçu ou tx introuvable pour ${hash}`);
    const blockNumber = BigInt(receipt.blockNumber);
    const block = await rpc<Record<string, any>>(this.opts.rpcUrl, 'eth_getBlockByNumber', [receipt.blockNumber, false]);
    const tx: ClassicTx = {
      type: Number(txj.type ?? 0),
      from: txj.from,
      to: txj.to ?? null,
      value: BigInt(txj.value ?? 0),
      input: (txj.input ?? txj.data ?? '0x').toLowerCase(),
      accessList: txj.accessList ?? [],
      authorizationCount: (txj.authorizationList ?? []).length,
      gas: toBigOpt(txj.gas),
    };
    const gasUsed = BigInt(receipt.gasUsed);

    // state gas: prestate diff, cross-checked with the client's callTracer extras (ethrex)
    const diff = await this.trace<PrestateDiff>(hash, { tracer: 'prestateTracer', tracerConfig: { diffMode: true } }, notes);
    const callTrace = await this.trace<CallFrame | CallFrame[]>(hash, { tracer: 'callTracer' }, notes);
    const top = Array.isArray(callTrace) ? callTrace[0] : callTrace;
    const clientTrace = top
      ? { stateGasUsed: toBigOpt(top.stateGasUsed), gasRefund: toBigOpt(top.gasRefund), regularGasUsed: toBigOpt(top.regularGasUsed) }
      : undefined;
    let state: Measured & { detail?: ReturnType<typeof stateGasFromPrestateDiff> };
    if (diff) {
      const detail = stateGasFromPrestateDiff(diff, [block.miner]);
      state = { value: detail.gas, method: 'debug_traceTransaction prestateTracer diffMode × CPSB', detail };
      if (clientTrace?.stateGasUsed !== undefined && clientTrace.stateGasUsed !== detail.gas)
        notes.push(`state gas : diff ${fmt(detail.gas)} ≠ trace client stateGasUsed ${fmt(clientTrace.stateGasUsed)} (écart ${fmt(detail.gas - clientTrace.stateGasUsed)})`);
    } else if (clientTrace?.stateGasUsed !== undefined) {
      state = { value: clientTrace.stateGasUsed, method: 'callTracer racine stateGasUsed (extension ethrex)' };
    } else if (receipt.contractAddress) {
      // creation without traces: the deposited code and the new account are visible on-chain, constructor slots are not
      const code = await rpc<Hex>(this.opts.rpcUrl, 'eth_getCode', [receipt.contractAddress, receipt.blockNumber]).catch(() =>
        rpc<Hex>(this.opts.rpcUrl, 'eth_getCode', [receipt.contractAddress, 'latest']),
      );
      const L = BigInt((code.length - 2) / 2);
      state = {
        value: (GAS_CONSTANTS.STATE_BYTES_PER_NEW_ACCOUNT + L) * GAS_CONSTANTS.CPSB,
        method: `PARTIEL eth_getCode : (120 + ${L} o de code) × CPSB ; slots écrits par le constructeur non mesurés (comptés dans l’exécution)`,
      };
      notes.push('state gas partiel (pas de trace) : les slots du constructeur restent dans la colonne exécution');
    } else {
      state = { value: 0n, method: 'NON MESURÉ (pas de trace prestate) : compté dans l’exécution' };
      notes.push('state gas non mesuré sans debug_traceTransaction : la colonne exécution inclut le state gas');
    }
    const refund: Measured | undefined =
      clientTrace?.gasRefund !== undefined ? { value: clientTrace.gasRefund, method: 'callTracer racine gasRefund (extension ethrex)' } : undefined;

    // independent execution measure of the top-level call (zero-value calls to a contract/delegated account only)
    let callGas: Measured | undefined;
    if (o.call && receipt.status === '0x1' && tx.value === 0n) {
      const m = await this.meter(o.call.to, o.call.data, blockNumber - 1n, notes);
      if (m && m.success) callGas = { value: m.callGas, method: m.method };
      else if (m) notes.push('le compteur eth_call a revert : exécution déduite du reçu');
    }
    const breakdown = reconcileClassic({ tx, gasUsed, state, refund, callGas });
    if (callGas && breakdown.reconciliation.status === 'écart' && Number(receipt.transactionIndex ?? 0) > 0)
      notes.push(`tx à l’index ${Number(receipt.transactionIndex)} du bloc : l’état N−1 du compteur peut différer`);
    if (breakdown.reconciliation.note) notes.push(breakdown.reconciliation.note);
    const verification = await this.measureVerifications(o.verification ?? [], top, blockNumber, notes);
    const price = toBigOpt(receipt.effectiveGasPrice);
    const e: Entry = {
      label,
      role: o.role,
      hash,
      type: tx.type,
      blockNumber,
      status: receipt.status,
      gasUsed,
      gasLimit: tx.gas,
      effectiveGasPrice: price,
      feeWei: price === undefined ? undefined : price * gasUsed,
      breakdown,
      verification,
      clientTrace,
      notes,
    };
    this.entries.push(e);
    return e;
  }

  // ------------------------------------------------------------------ frame transactions

  async frame(
    label: string,
    hash: Hex,
    o: { role?: string; tx?: FrameTx; receipt?: FrameTxReceiptJson; labels?: string[]; verification?: VerificationHint[]; refund?: Measured } = {},
  ): Promise<Entry> {
    const notes: string[] = [];
    // le reçu déjà lu par l'appelant, sinon on attend un reçu avec ses frames
    const receipt: Record<string, any> = o.receipt ?? (await waitForFrameReceipt(this.opts.rpcUrl, hash));
    let tx = o.tx;
    if (!tx) tx = frameTxFromJson(await rpc<Record<string, any>>(this.opts.rpcUrl, 'eth_getTransactionByHash', [hash]));
    const blockNumber = BigInt(receipt.blockNumber);
    const frames = (receipt.frameReceipts ?? []).map((f: never) => frameGas(f));
    const gasUsed = BigInt(receipt.gasUsed);
    const callTrace = await this.trace<CallFrame | CallFrame[]>(hash, { tracer: 'callTracer' }, notes);
    const top = Array.isArray(callTrace) ? callTrace[0] : callTrace;
    const verification = await this.measureVerifications(o.verification ?? [], top, blockNumber, notes);
    // PROOF frames with a contract verifier: consumption = entry access (cold, own access set) + verifier
    const proofConsumed: Record<number, Measured> = {};
    tx.frames.forEach((f, i) => {
      if (!isProof(f)) return;
      const v = verification.find((x) => x.kind === 'PROOF' && x.verifier.toLowerCase() === f.target?.toLowerCase());
      if (v?.retained)
        proofConsumed[i] = {
          value: GAS_CONSTANTS.COLD_ACCOUNT_ACCESS + v.retained.value,
          method: `accès froid 3 000 (jeu d’accès propre à la frame PROOF, supposé) + vérifieur : ${v.retained.method}`,
        };
    });
    const breakdown = reconcileFrame(tx, { gasUsed, frames }, { refund: o.refund, labels: o.labels, proofConsumed });
    notes.push(...breakdown.warnings);
    if (breakdown.reconciliation.note) notes.push(breakdown.reconciliation.note);
    const price = toBigOpt(receipt.effectiveGasPrice);
    const e: Entry = {
      label,
      role: o.role,
      hash,
      type: 6,
      blockNumber,
      status: receipt.status,
      gasUsed,
      gasLimit: breakdown.maxGas,
      effectiveGasPrice: price,
      feeWei: price === undefined ? undefined : price * gasUsed,
      breakdown,
      verification,
      notes,
    };
    this.entries.push(e);
    return e;
  }

  /** Verification input of a PROOF frame: key ‖ msg ‖ proof with a zero msg resolved to the sig hash. */
  static proofInput(tx: FrameTx, index: number): Hex {
    const d = tx.frames[index].data;
    const msg = d.slice(66, 130);
    const resolved = /^0+$/.test(msg) ? computeSigHash(tx).slice(2) : msg;
    return `0x${d.slice(2, 66)}${resolved}${d.slice(130)}` as Hex;
  }

  // ------------------------------------------------------------------ comparison 8141 vs classic

  compare(label: string, frameLabel: string, classicLabel: string, note?: string): Comparison | undefined {
    const f = this.entries.find((e) => e.label === frameLabel);
    const c = this.entries.find((e) => e.label === classicLabel);
    if (!f || !c) {
      this.notes.push(`comparaison « ${label} » impossible : ${!f ? frameLabel : classicLabel} absent`);
      return undefined;
    }
    const comp = (e: Entry) => {
      const b = e.breakdown;
      if (b.kind === 'frame')
        return { intrinsèque: b.intrinsic.total, exécution: b.sumExecution, state: b.sumState, refund: -b.refund.value, 'complément plancher': b.floorTopUp };
      return { intrinsèque: b.intrinsic.total, exécution: b.execution.value, state: b.state.value, refund: -b.refund.value, 'complément plancher': b.floorTopUp };
    };
    const cf = comp(f);
    const cc = comp(c);
    const components = Object.fromEntries(
      Object.keys(cf).map((k) => [k, { frame: cf[k as keyof typeof cf], classic: cc[k as keyof typeof cc], delta: cf[k as keyof typeof cf] - cc[k as keyof typeof cc] }]),
    );
    const verif = (e: Entry) => e.verification.find((v) => v.retained)?.retained?.value;
    const vf = verif(f);
    const vc = verif(c);
    if (vf !== undefined && vc !== undefined) components['dont vérification PQ'] = { frame: vf, classic: vc, delta: vf - vc };
    if (f.breakdown.kind === 'frame') {
      const firstSender = f.breakdown.frames.findIndex((x) => x.mode === 'SENDER');
      const prefix = f.breakdown.frames.slice(0, firstSender < 0 ? undefined : firstSender).reduce((a, x) => a + x.executionBilled, 0n);
      components['dont préfixe de validation (frames avant SENDER)'] = { frame: prefix, classic: 0n, delta: prefix };
    }
    const unmeasured = [f, c].filter((e) => e.breakdown.kind === 'classic' && e.breakdown.state.method.startsWith('NON MESURÉ'));
    if (unmeasured.length)
      note = `${note ? `${note} ; ` : ''}state gas non mesuré pour ${unmeasured.map((e) => `« ${e.label} »`).join(', ')} (pas de trace) : sa ligne exécution l’inclut`;
    const out: Comparison = {
      label,
      frame: frameLabel,
      classic: classicLabel,
      gasFrame: f.gasUsed,
      gasClassic: c.gasUsed,
      deltaGas: f.gasUsed - c.gasUsed,
      priceFrame: f.effectiveGasPrice,
      deltaWeiAtFramePrice: f.effectiveGasPrice === undefined ? undefined : (f.gasUsed - c.gasUsed) * f.effectiveGasPrice,
      feeFrame: f.feeWei,
      feeClassic: c.feeWei,
      deltaFeeWei: f.feeWei !== undefined && c.feeWei !== undefined ? f.feeWei - c.feeWei : undefined,
      components,
      deltaGasSameVerification: vf !== undefined && vc !== undefined ? f.gasUsed - c.gasUsed - (vf - vc) : undefined,
      note,
    };
    this.comparisons.push(out);
    return out;
  }

  // ------------------------------------------------------------------ output

  render(): string {
    const L: string[] = [];
    L.push(`\n=== Mesure du gas (${this.opts.e2e}, ${this.opts.scheme}) : chain id ${this.opts.chainId}, ${this.opts.clientVersion}`);
    L.push(
      `namespace debug : ${this.debug.available === true ? 'disponible (traces utilisées)' : this.debug.available === false ? `indisponible (${this.debug.error}) : state gas classique non mesuré, vérification par eth_call` : 'aucune trace obtenue (voir les notes)'}`,
    );
    const rows = this.entries.map((e) => {
      const b = e.breakdown;
      const exec = b.kind === 'frame' ? b.sumExecution : b.execution.value;
      const state = b.kind === 'frame' ? b.sumState : b.state.value;
      const data = b.kind === 'frame' ? b.intrinsic.dataWeighted + b.intrinsic.proofUniform : b.intrinsic.calldata + b.intrinsic.accessListData;
      return [
        e.label,
        b.kind === 'frame' ? '0x06' : `${e.type}`,
        fmt(e.gasUsed),
        fmt(b.intrinsic.total),
        fmt(data),
        `${fmt(b.floor.total)}${b.floorBinds ? ' (oui)' : ''}`,
        fmt(exec),
        b.kind === 'classic' && b.state.method.startsWith('NON MESURÉ') ? 'n. m.' : `${fmt(state)}${b.kind === 'classic' && b.state.method.startsWith('PARTIEL') ? ' (≥)' : ''}`,
        fmt(b.refund.value),
        fmt(b.floorTopUp),
        fmt(b.reconciliation.sum),
        fmt(b.reconciliation.gap),
        b.reconciliation.status,
      ];
    });
    L.push(
      table(
        ['tx', 'type', 'gasUsed reçu', 'intrinsèque', 'dont données', 'plancher (contraignant)', 'exécution', 'state gas', 'refund', 'complément plancher', 'Σ composantes', 'écart', 'réconciliation'],
        rows,
        [false, false, true, true, true, true, true, true, true, true, true, true, false],
      ),
    );
    L.push('exécution : EVM (frames : Σ gas_used.execution facturé) ; state gas : EIP-8037 (CPSB 1 530/octet) ; Σ = max(intrinsèque + exécution + state − refund, plancher) pour une tx classique, max(intrinsèque + exécution − refund, plancher) + state pour une 0x06.');

    for (const e of this.entries) {
      const b = e.breakdown;
      L.push(`\n--- ${e.label} : ${e.hash} (bloc ${e.blockNumber}, statut ${e.status})`);
      if (b.kind === 'frame') {
        const i = b.intrinsic;
        L.push(
          `intrinsèque 8141 ${fmt(i.total)} = base ${fmt(i.base)} + ${i.frameCount} frames × 475 = ${fmt(i.perFrame)} + valeur ${fmt(i.value)} + data pondérée ${fmt(i.dataWeighted)} + preuves (tarif uniforme) ${fmt(i.proofUniform)}`,
        );
        L.push(`plancher EIP-7976 ${fmt(b.floor.total)} = 12 000 + 64 × ${fmt(b.floor.contentBytes)} o de frames${b.floorBinds ? ' : CONTRAIGNANT' : ' : non contraignant'}`);
        L.push(
          table(
            ['frame', 'mode', 'rôle', 'statut', 'limite exéc.', 'facturé', 'consommé', 'méthode (consommé)', 'state', 'limite state', 'inutilisé'],
            b.frames.map((f) => [
              `${f.index}`,
              `${f.mode}${f.flags ? ` f${f.flags}` : ''}`,
              f.label ?? '',
              f.status === undefined ? '?' : f.status === 1 ? 'ok' : f.status === 0 ? 'échec' : 'sautée',
              fmt(f.limitExecution),
              fmt(f.executionBilled),
              f.executionConsumed ? fmt(f.executionConsumed.value) : '?',
              f.executionConsumed?.method ?? 'non mesuré',
              fmt(f.state),
              fmt(f.limitState),
              fmt(f.unusedExecution + f.unusedState),
            ]),
            [false, false, false, false, true, true, true, false, true, true, true],
          ),
        );
        L.push(`réservé (max_gas) ${fmt(b.maxGas)} ; consommé ${fmt(e.gasUsed)} (${((Number(e.gasUsed) / Number(b.maxGas)) * 100).toFixed(1)} %) ; non facturé ${fmt(b.maxGas - e.gasUsed)}`);
      } else {
        const i = b.intrinsic;
        const parts = [
          `base ${fmt(i.base)}`,
          i.recipient ? `destinataire ${fmt(i.recipient)}` : '',
          i.value ? `valeur ${fmt(i.value)}` : '',
          `calldata ${fmt(i.calldata)} (${fmt(i.calldataBytes)} o dont ${fmt(i.calldataZeroBytes)} nuls)`,
          i.initcodeWords ? `mots d’initcode ${fmt(i.initcodeWords)}` : '',
          i.accessList ? `access list ${fmt(i.accessList)} + données ${fmt(i.accessListData)}` : '',
          i.authorizationCount ? `${i.authorizationCount} autorisation(s) 7702 ${fmt(i.authorizations)}` : '',
        ].filter(Boolean);
        L.push(`intrinsèque ${fmt(i.total)} = ${parts.join(' + ')}`);
        L.push(`plancher EIP-7976 ${fmt(b.floor.total)} = base ${fmt(b.floor.base)} + 64 × octets ${fmt(b.floor.data + b.floor.accessListData)}${b.floorBinds ? ' : CONTRAIGNANT' : ' : non contraignant'}`);
        const d = b.state.detail;
        const hashCost = (d?.codeDeposits ?? []).reduce((a, c) => a + 6n * BigInt(Math.ceil(c.bytes / 32)), 0n);
        L.push(
          `exécution ${fmt(b.execution.value)} [${b.execution.method}]` +
            (hashCost ? ` dont hachage du code déposé 6 × ⌈L/32⌉ = ${fmt(hashCost)} (EIP-8037), constructeur et reste ${fmt(b.execution.value - hashCost)}` : ''),
        );
        L.push(
          `state gas ${fmt(b.state.value)} [${b.state.method}]` +
            (d
              ? ` : ${d.newSlots.length} slot(s) × 64 + ${d.newAccounts.length} compte(s) × 120 + code ${d.codeDeposits.map((c) => `${fmt(c.bytes)} o`).join(' + ') || '0'} + ${d.newDelegations.length} délégation(s) × 23 = ${fmt(d.stateBytes)} octets × 1 530`
              : ''),
        );
        L.push(`refund ${fmt(b.refund.value)} [${b.refund.method}]`);
      }
      for (const v of e.verification)
        L.push(
          `vérification ${v.label} (${v.kind}, ${fmt(v.inputBytes)} o) : ${v.retained ? fmt(v.retained.value) : 'non mesurée'}` +
            (v.trace !== undefined ? ` ; trace ${fmt(v.trace)}` : '') +
            (v.meter !== undefined ? ` ; eth_call ${fmt(v.meter)}${v.meterSuccess ? '' : ' (revert)'}` : '') +
            (v.retained ? ` [${v.retained.method}]` : ''),
        );
      if (e.feeWei !== undefined) L.push(`frais : ${fmt(e.gasUsed)} × ${fmt(e.effectiveGasPrice)} wei = ${formatEther(e.feeWei)} ETH`);
      for (const n of e.notes) L.push(`  ! ${n}`);
    }
    for (const c of this.comparisons) {
      L.push(`\n--- ${c.label} : « ${c.frame} » contre « ${c.classic} »`);
      L.push(
        table(
          ['composante', '8141', 'classique', 'écart'],
          [
            ...Object.entries(c.components).map(([k, v]) => [k, fmt(v.frame), fmt(v.classic), fmt(v.delta)]),
            ['gasUsed', fmt(c.gasFrame), fmt(c.gasClassic), fmt(c.deltaGas)],
          ],
          [false, true, true, true],
        ),
      );
      if (c.deltaGasSameVerification !== undefined)
        L.push(`écart à vérification PQ égale : ${fmt(c.deltaGasSameVerification)} gas (gasUsed − écart des deux vérifications, mêmes clés de taille, octets différents)`);
      if (c.deltaWeiAtFramePrice !== undefined)
        L.push(`écart ${fmt(c.deltaGas)} gas × ${fmt(c.priceFrame)} wei (prix effectif de la 8141) = ${formatEther(c.deltaWeiAtFramePrice)} ETH`);
      if (c.deltaFeeWei !== undefined) {
        const pc = this.entries.find((e) => e.label === c.classic)?.effectiveGasPrice;
        const differ = pc !== undefined && c.priceFrame !== undefined && (pc * 2n < c.priceFrame || c.priceFrame * 2n < pc);
        L.push(
          `frais réellement payés : 8141 ${formatEther(c.feeFrame!)} ETH, classique ${formatEther(c.feeClassic!)} ETH, écart ${formatEther(c.deltaFeeWei)} ETH` +
            (differ ? ` (prix effectifs très différents, ${fmt(c.priceFrame)} contre ${fmt(pc)} wei/gas : seul l’écart en gas, ou au même prix, est comparable)` : ''),
        );
      }
      if (c.note) L.push(`  ${c.note}`);
    }
    for (const n of this.notes) L.push(`  ! ${n}`);
    const bad = this.entries.filter((e) => e.breakdown.reconciliation.status === 'écart');
    L.push(
      bad.length
        ? `\nRÉCONCILIATION : ${bad.length} tx avec écart (${bad.map((e) => `${e.label} ${fmt(e.breakdown.reconciliation.gap)}`).join(', ')})`
        : `\nRÉCONCILIATION : ${this.entries.length} tx, aucun écart (${this.entries.map((e) => e.breakdown.reconciliation.status).join(', ')})`,
    );
    return L.join('\n');
  }

  toJSON() {
    return {
      e2e: this.opts.e2e,
      scheme: this.opts.scheme,
      startedAt: this.startedAt.toISOString(),
      writtenAt: new Date().toISOString(),
      chainId: this.opts.chainId,
      clientVersion: this.opts.clientVersion,
      debugNamespace: this.debug,
      constants: GAS_CONSTANTS,
      methods: {
        intrinsic: 'formules EIP-2780 / EIP-2028 / EIP-2930 / EIP-7981 / EIP-3860 (classique), EIP-8141 §Gas Accounting (0x06)',
        floor: 'EIP-7976 (64 gas/octet) sur la base EIP-2780 (classique) ou 12 000 + 64 × Σ len(rlp(frame)) (0x06)',
        frameExecution: 'frameReceipts[i].executionGasUsed (facturé ; une PROOF est facturée à sa limite)',
        frameState: 'frameReceipts[i].stateGasUsed',
        classicState: 'debug_traceTransaction prestateTracer diffMode : (64 × nouveaux slots + 120 × nouveaux comptes + octets de code + 23 × nouvelles délégations) × CPSB',
        classicExecution: 'eth_call compteur GAS au bloc N−1 (appel de valeur nulle) − state gas ; sinon déduite du reçu',
        verification: 'callTracer (sous-appel au vérifieur dans la tx réelle) et/ou eth_call compteur avec les mêmes octets au bloc N−1',
      },
      transactions: this.entries,
      comparisons: this.comparisons,
      notes: this.notes,
    };
  }

  /**
   * Prints the summary and writes <dir>/gas-<e2e>-<scheme>-<timestamp>.json; returns the path.
   * <dir> = GAS_REPORT_DIR (absolute, or relative to the repo root) if set, else e2e-out/ (bench:all sets it per case).
   */
  finish(): string {
    console.log(this.render());
    const dir = gasReportDir(this.opts.root);
    mkdirSync(dir, { recursive: true });
    const ts = this.startedAt.toISOString().replace(/[:.]/g, '-');
    const file = resolve(dir, `gas-${this.opts.e2e}-${this.opts.scheme}-${ts}.json`);
    writeFileSync(file, `${toJson(this.toJSON())}\n`);
    console.log(`\nrapport de gas détaillé : ${file}`);
    return file;
  }
}

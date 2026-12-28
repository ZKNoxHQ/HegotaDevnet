/**
 * Minimal JSON-RPC for frame transactions. Raw JSON on purpose: viem's receipt formatter drops the
 * frame-receipt fields (payer, frameReceipts).
 */
import type { Address, Hex } from 'viem';

export class RpcError extends Error {
  code: number;
  data: unknown;
  constructor(method: string, code: number, message: string, data: unknown) {
    super(`${method}: [${code}] ${message}${data === undefined ? '' : ` (data: ${JSON.stringify(data)})`}`);
    this.code = code;
    this.data = data;
  }
}

let nextId = 1;

export async function rpc<T>(rpcUrl: string, method: string, params: unknown[] = []): Promise<T> {
  let res: Response;
  try {
    res = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: nextId++, method, params }),
    });
  } catch (e) {
    const cause = (e as { cause?: { message?: string } }).cause?.message;
    throw new Error(`${method}: cannot reach ${rpcUrl}: ${(e as Error).message}${cause ? ` (${cause})` : ''}`);
  }
  const text = await res.text();
  let body: { result?: T; error?: { code: number; message: string; data?: unknown } };
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`${method}: HTTP ${res.status}, non-JSON reply: ${text.slice(0, 300)}`);
  }
  if (body.error) throw new RpcError(method, body.error.code, body.error.message, body.error.data);
  return body.result as T;
}

/** eth_sendRawTransaction; returns the node's tx hash (should equal computeTxHash). */
export const sendRawFrameTx = (rpcUrl: string, raw: Hex): Promise<Hex> =>
  rpc<Hex>(rpcUrl, 'eth_sendRawTransaction', [raw]);

export type FrameReceiptJson = {
  /** 0x0 failed, 0x1 success, 0x2 skipped (atomic batch) */
  status: Hex;
  /** execution + state */
  gasUsed: Hex;
  executionGasUsed: Hex;
  stateGasUsed: Hex;
  logs: unknown[];
};

export type FrameTxReceiptJson = {
  transactionHash: Hex;
  blockNumber: Hex;
  blockHash: Hex;
  type: Hex;
  /** Derived (no consensus status for type 0x06): 0x1 only if every frame succeeded. */
  status: Hex;
  gasUsed: Hex;
  cumulativeGasUsed: Hex;
  effectiveGasPrice?: Hex;
  from?: Address;
  payer: Address;
  frameReceipts: FrameReceiptJson[];
  logs: unknown[];
};

export const getFrameReceipt = (rpcUrl: string, hash: Hex): Promise<FrameTxReceiptJson | null> =>
  rpc<FrameTxReceiptJson | null>(rpcUrl, 'eth_getTransactionReceipt', [hash]);

/** A frame tx has at least one frame, so a receipt without frame receipts is incomplete, not "0 frames". */
export const hasFrameReceipts = (r: Partial<FrameTxReceiptJson> | null | undefined): boolean =>
  Array.isArray(r?.frameReceipts) && r.frameReceipts.length > 0;

/** The same receipt through eth_getBlockReceipts (another code path, possibly another node); null if unavailable. */
async function receiptFromBlock(rpcUrl: string, r: FrameTxReceiptJson): Promise<FrameTxReceiptJson | null> {
  try {
    const all = await rpc<FrameTxReceiptJson[] | null>(rpcUrl, 'eth_getBlockReceipts', [r.blockNumber]);
    return all?.find((x) => x.transactionHash?.toLowerCase() === r.transactionHash.toLowerCase()) ?? null;
  } catch {
    return null;
  }
}

/**
 * Waits for the receipt, then for its frame receipts: the public RPC can return a receipt without `payer` and
 * `frameReceipts` for an included frame tx. It is asked again for `incompleteMs`, also through eth_getBlockReceipts;
 * after that the incomplete receipt is returned, and the caller must check `hasFrameReceipts`.
 */
export async function waitForFrameReceipt(
  rpcUrl: string,
  hash: Hex,
  { timeoutMs = 180_000, pollMs = 2_000, incompleteMs = 60_000 } = {},
): Promise<FrameTxReceiptJson> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const r = await getFrameReceipt(rpcUrl, hash);
    if (r) return hasFrameReceipts(r) ? r : completeReceipt(rpcUrl, r, pollMs, incompleteMs);
    await new Promise((ok) => setTimeout(ok, pollMs));
  }
  throw new Error(`no receipt for ${hash} after ${timeoutMs / 1000}s (still pending, dropped, or never admitted)`);
}

async function completeReceipt(rpcUrl: string, first: FrameTxReceiptJson, pollMs: number, incompleteMs: number) {
  const start = Date.now();
  for (let wait = pollMs; ; wait = Math.min(wait * 2, 10_000)) {
    const viaBlock = await receiptFromBlock(rpcUrl, first);
    if (viaBlock && hasFrameReceipts(viaBlock)) return viaBlock;
    if (Date.now() - start >= incompleteMs) return first;
    await new Promise((ok) => setTimeout(ok, wait));
    const again = await getFrameReceipt(rpcUrl, first.transactionHash).catch(() => null);
    if (again && hasFrameReceipts(again)) return again;
  }
}

const FRAME_STATUS = ['failed', 'success', 'skipped'];

/** Tolerant hex/number -> bigint (receipts differ between clients: reth, nimbus, ethrex…). */
export function toBigOpt(x: unknown): bigint | undefined {
  if (x === undefined || x === null || x === '') return undefined;
  if (typeof x === 'bigint') return x;
  if (typeof x === 'number') return BigInt(x);
  if (typeof x === 'boolean') return x ? 1n : 0n;
  if (typeof x === 'string') {
    try {
      return BigInt(x);
    } catch {
      return undefined;
    }
  }
  if (Array.isArray(x)) return x.reduce<bigint>((a, v) => a + (toBigOpt(v) ?? 0n), 0n); // [execution, state]
  if (typeof x === 'object') {
    const o = x as Record<string, unknown>;
    if ('execution' in o || 'state' in o) return (toBigOpt(o.execution) ?? 0n) + (toBigOpt(o.state) ?? 0n);
  }
  return undefined;
}

/** Per-frame gas and status, whatever the client's field layout. */
export function frameGas(f: Partial<FrameReceiptJson> & Record<string, unknown>) {
  const g = f.gasUsed as unknown;
  const nested = g && typeof g === 'object' && !Array.isArray(g) ? (g as Record<string, unknown>) : undefined;
  const arr = Array.isArray(g) ? (g as unknown[]) : undefined;
  const execution = toBigOpt(f.executionGasUsed) ?? toBigOpt(nested?.execution) ?? toBigOpt(arr?.[0]) ?? toBigOpt(g);
  const state = toBigOpt(f.stateGasUsed) ?? toBigOpt(nested?.state) ?? toBigOpt(arr?.[1]) ?? 0n;
  const status = toBigOpt(f.status);
  return { status: status === undefined ? undefined : Number(status), execution, state };
}

/** Total gas of a frame tx receipt: top-level gasUsed, else the sum of the frames. */
export function receiptGasUsed(r: Partial<FrameTxReceiptJson>): bigint | undefined {
  return (
    toBigOpt(r.gasUsed) ??
    (r.frameReceipts?.length
      ? r.frameReceipts.reduce((a, f) => {
          const g = frameGas(f as never);
          return a + (g.execution ?? 0n) + (g.state ?? 0n);
        }, 0n)
      : undefined)
  );
}

const show = (x: bigint | undefined) => (x === undefined ? '?' : x.toString());

/** Human summary of a frame receipt (tolerant to missing or differently shaped fields). */
export function describeFrameReceipt(r: FrameTxReceiptJson, labels: string[] = []): string {
  const price = toBigOpt(r.effectiveGasPrice);
  const lines = [
    `tx ${r.transactionHash} block ${show(toBigOpt(r.blockNumber))} gasUsed ${show(receiptGasUsed(r))} payer ${r.payer ?? '?'}` +
      (price !== undefined ? ` effectiveGasPrice ${price}` : ''),
  ];
  if (!hasFrameReceipts(r)) lines.push(`  no frame receipts in the RPC reply (fields: ${Object.keys(r).join(', ')})`);
  (r.frameReceipts ?? []).forEach((f, i) => {
    const g = frameGas(f as never);
    lines.push(
      `  frame ${i}${labels[i] ? ` ${labels[i]}` : ''}: ${g.status === undefined ? '?' : (FRAME_STATUS[g.status] ?? g.status)}` +
        `, execution ${show(g.execution)}, state ${show(g.state)}, ${Array.isArray(f.logs) ? f.logs.length : 0} logs`,
    );
  });
  return lines.join('\n');
}

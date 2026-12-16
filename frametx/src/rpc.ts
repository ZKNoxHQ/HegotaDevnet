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

export async function waitForFrameReceipt(
  rpcUrl: string,
  hash: Hex,
  { timeoutMs = 180_000, pollMs = 2_000 } = {},
): Promise<FrameTxReceiptJson> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const r = await getFrameReceipt(rpcUrl, hash);
    if (r) return r;
    await new Promise((ok) => setTimeout(ok, pollMs));
  }
  throw new Error(`no receipt for ${hash} after ${timeoutMs / 1000}s (still pending, dropped, or never admitted)`);
}

const FRAME_STATUS = ['failed', 'success', 'skipped'];

/** Human summary of a frame receipt. */
export function describeFrameReceipt(r: FrameTxReceiptJson, labels: string[] = []): string {
  const lines = [
    `tx ${r.transactionHash} block ${BigInt(r.blockNumber)} gasUsed ${BigInt(r.gasUsed)} payer ${r.payer}` +
      (r.effectiveGasPrice ? ` effectiveGasPrice ${BigInt(r.effectiveGasPrice)}` : ''),
  ];
  (r.frameReceipts ?? []).forEach((f, i) =>
    lines.push(
      `  frame ${i}${labels[i] ? ` ${labels[i]}` : ''}: ${FRAME_STATUS[Number(BigInt(f.status))] ?? f.status}` +
        `, execution ${BigInt(f.executionGasUsed)}, state ${BigInt(f.stateGasUsed)}, ${f.logs.length} logs`,
    ),
  );
  return lines.join('\n');
}

// Local mock JSON-RPC server (no devnet access): request shape, error surfacing, receipt parsing.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, expect, test } from 'vitest';
import { RpcError, describeFrameReceipt, hasFrameReceipts, sendRawFrameTx, waitForFrameReceipt, type FrameTxReceiptJson } from '../src/index.ts';

let server: Server;
let url: string;
const seen: { method: string; params: unknown[] }[] = [];
const receipt: FrameTxReceiptJson = {
  transactionHash: '0xaa',
  blockNumber: '0x10',
  blockHash: '0xbb',
  type: '0x6',
  status: '0x1',
  gasUsed: '0x1e8480',
  cumulativeGasUsed: '0x1e8480',
  payer: '0x1111111111111111111111111111111111111111',
  frameReceipts: [
    { status: '0x1', gasUsed: '0xf4240', executionGasUsed: '0xf4240', stateGasUsed: '0x0', logs: [] },
    { status: '0x1', gasUsed: '0x3a98', executionGasUsed: '0x3a98', stateGasUsed: '0x0', logs: [] },
    { status: '0x1', gasUsed: '0x9c40', executionGasUsed: '0x7530', stateGasUsed: '0x2710', logs: [{}] },
  ],
  logs: [],
};

beforeAll(async () => {
  let polls = 0;
  let barePolls = 0;
  // receipt of an included frame tx as the public RPC returned it on 2026-12-28: no payer, no frameReceipts
  const bare = (hash: string) => ({ ...receipt, transactionHash: hash, payer: undefined, frameReceipts: undefined });
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const { id, method, params } = JSON.parse(body);
      seen.push({ method, params });
      let reply: object;
      if (method === 'eth_sendRawTransaction' && params[0] === '0x06bad')
        reply = { error: { code: -32000, message: 'frame validation prefix exceeds gas limit' } };
      else if (method === 'eth_sendRawTransaction') reply = { result: '0xaa' };
      else if (method === 'eth_getBlockReceipts') reply = params[0] === '0x20' ? { result: [{ ...bare('0xcc'), frameReceipts: receipt.frameReceipts }] } : { error: { code: -32601, message: 'n/a' } };
      else if (params[0] === '0xbb') reply = { result: barePolls++ < 2 ? bare('0xbb') : { ...receipt, transactionHash: '0xbb' } };
      else if (params[0] === '0xcc') reply = { result: { ...bare('0xcc'), blockNumber: '0x20' } };
      else if (params[0] === '0xdd') reply = { result: bare('0xdd') };
      else reply = { result: polls++ < 1 ? null : receipt };
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id, ...reply }));
    });
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((ok) => server.close(() => ok())));

test('eth_sendRawTransaction and receipt polling', async () => {
  expect(await sendRawFrameTx(url, '0x06c0')).toBe('0xaa');
  expect(seen[0]).toEqual({ method: 'eth_sendRawTransaction', params: ['0x06c0'] });
  const r = await waitForFrameReceipt(url, '0xaa', { pollMs: 10 });
  expect(r.payer).toBe(receipt.payer);
  expect(describeFrameReceipt(r, ['PROOF', 'VERIFY', 'SENDER'])).toContain('frame 2 SENDER: success, execution 30000, state 10000, 1 logs');
});

test('node rejection is surfaced with code and message', async () => {
  const err = await sendRawFrameTx(url, '0x06bad').catch((e) => e);
  expect(err).toBeInstanceOf(RpcError);
  expect(err.code).toBe(-32000);
  expect(err.message).toContain('frame validation prefix exceeds gas limit');
});

test('a receipt without frame receipts is asked again', async () => {
  const r = await waitForFrameReceipt(url, '0xbb', { pollMs: 5 });
  expect(r.payer).toBe(receipt.payer);
  expect(r.frameReceipts).toHaveLength(3);
});

test('frame receipts are also looked up in eth_getBlockReceipts', async () => {
  expect((await waitForFrameReceipt(url, '0xcc', { pollMs: 5 })).frameReceipts).toHaveLength(3);
});

test('a receipt that stays incomplete is returned as such after incompleteMs', async () => {
  const r = await waitForFrameReceipt(url, '0xdd', { pollMs: 5, incompleteMs: 40 });
  expect(hasFrameReceipts(r)).toBe(false);
  expect(describeFrameReceipt(r)).toContain('no frame receipts in the RPC reply');
});

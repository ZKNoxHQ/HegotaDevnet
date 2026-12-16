// End-to-end 7702 route on a LOCAL anvil (prague), with MockPQAccount (test/solidity/MockPQAccount.sol):
// type-4 delegation + initialize in one tx sent by the EOA, then executeRelayed by a relayer, the digest being
// recomputed in Solidity with address(this) = EOA and block.chainid. Skipped if anvil is not installed.
// EIP-7851 (disableEcdsa / SETSELFDELEGATE) cannot be exercised here: anvil does not implement it.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  http,
  keccak256,
  toHex,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { afterAll, beforeAll, expect, test } from 'vitest';
import {
  delegateAndInitialize,
  readDelegation,
  readRelayNonce,
  relayedExecutionDigest,
  sendRelayed,
  signRelayed,
  type Call,
  type PQSigner,
} from '../src/index.ts';

const anvilBin = [`${homedir()}/.foundry/bin/anvil`, 'anvil'].find(
  (b) => existsSync(b) || spawnSync(b, ['--version']).status === 0,
);
const port = 18545 + Math.floor(Math.random() * 1000);
const rpcUrl = `http://127.0.0.1:${port}`;
// anvil's well-known dev keys (local only)
const KEYS: Hex[] = [
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d',
  '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a',
];
const chain = defineChain({
  id: 31337,
  name: 'anvil',
  nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
  rpcUrls: { default: { http: [rpcUrl] } },
});
const pub = createPublicClient({ chain, transport: http(rpcUrl) });
const wallet = (k: Hex) => createWalletClient({ chain, transport: http(rpcUrl), account: privateKeyToAccount(k) });
const mockAbi = [
  { type: 'function', name: 'pkHash', inputs: [], outputs: [{ type: 'bytes32' }], stateMutability: 'view' },
  { type: 'function', name: 'scheme', inputs: [], outputs: [{ type: 'uint8' }], stateMutability: 'view' },
  { type: 'function', name: 'lastDigest', inputs: [], outputs: [{ type: 'bytes32' }], stateMutability: 'view' },
] as const;

let anvil: ChildProcess | undefined;

beforeAll(async () => {
  if (!anvilBin) return;
  anvil = spawn(anvilBin, ['--port', String(port), '--hardfork', 'prague', '--silent']);
  for (let i = 0; i < 100; i++) {
    try {
      await pub.getChainId();
      return;
    } catch {
      await new Promise((ok) => setTimeout(ok, 100));
    }
  }
  throw new Error('anvil did not start');
}, 20_000);
afterAll(() => {
  anvil?.kill();
});

test.skipIf(!anvilBin)('7702: delegate + initialize, then executeRelayed with the TS digest', async () => {
  const funder = wallet(KEYS[0]);
  const eoa = wallet(KEYS[1]);
  const relayer = wallet(KEYS[2]);
  const bytecode = JSON.parse(readFileSync(new URL('./vectors/mock-pqaccount.json', import.meta.url), 'utf8')).bytecode as Hex;
  const deployHash = await funder.deployContract({ abi: [], bytecode });
  const impl = (await pub.waitForTransactionReceipt({ hash: deployHash })).contractAddress as Address;

  const verifierPk = toHex(new Uint8Array(2048).fill(7));
  const pkHash = keccak256(verifierPk);
  const setup = await delegateAndInitialize(eoa, {
    implementation: impl,
    scheme: 'falcon1024',
    pkHash,
    relayVerifier: '0x0000000000000000000000000000000000000001',
    proofVerifier: '0x0000000000000000000000000000000000000002',
  });
  expect((await pub.waitForTransactionReceipt({ hash: setup })).status).toBe('success');
  const account = eoa.account.address;
  expect(await readDelegation(pub, account)).toEqual({ kind: 'eip7702', delegate: impl.toLowerCase() });
  expect(await pub.readContract({ address: account, abi: mockAbi, functionName: 'pkHash' })).toBe(pkHash);
  expect(await pub.readContract({ address: account, abi: mockAbi, functionName: 'scheme' })).toBe(2);

  const dest: Address = '0x000000000000000000000000000000000000dEaD';
  const calls: Call[] = [{ to: dest, value: 12345n, data: '0x' }];
  const nonce = await readRelayNonce(pub, account);
  expect(nonce).toBe(0n);
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
  const r = { chainId: 31337n, account, calls, nonce, deadline };
  const signer: PQSigner = {
    scheme: 'falcon1024',
    kind: 'noble',
    getPublicKey: async () => new Uint8Array(),
    signHash: async (h) => h, // MockPQAccount accepts sig == digest
  };
  const signed = await signRelayed(r, signer, verifierPk, (_s, raw) => raw);
  expect(signed.digest).toBe(relayedExecutionDigest(r));
  const before = await pub.getBalance({ address: dest });
  const hash = await sendRelayed(relayer, { account, calls, nonce, deadline, verifierPk, verifierSig: signed.verifierSig });
  expect((await pub.waitForTransactionReceipt({ hash })).status).toBe('success');
  expect(await pub.readContract({ address: account, abi: mockAbi, functionName: 'lastDigest' })).toBe(signed.digest);
  expect((await pub.getBalance({ address: dest })) - before).toBe(12345n);
  expect(await readRelayNonce(pub, account)).toBe(1n);

  // replay with the same nonce must fail
  await expect(
    sendRelayed(relayer, { account, calls, nonce, deadline, verifierPk, verifierSig: signed.verifierSig }),
  ).rejects.toThrow();
}, 60_000);

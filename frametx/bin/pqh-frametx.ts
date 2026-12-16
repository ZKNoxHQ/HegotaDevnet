#!/usr/bin/env node
/**
 * pqh-frametx: send PQAccount transactions on hegota-devnet-0 (node >= 22.18 runs this .ts directly).
 *
 *   node bin/pqh-frametx.ts send-frame    [--dry-run]   EIP-8141 frame tx: PROOF / VERIFY / SENDER
 *   node bin/pqh-frametx.ts send-relayed  [--dry-run]   executeRelayed by a relayer EOA (7702 route)
 *   node bin/pqh-frametx.ts setup-7702    [--dry-run]   type-4 tx: delegate EOA -> PQAccount + initialize
 *   node bin/pqh-frametx.ts disable-ecdsa --yes-irreversible [--dry-run]
 *
 * Configuration by environment variables: see SUBMISSION.md ("CLI"). --dry-run never touches the network.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import {
  bytesToHex,
  concat,
  createPublicClient,
  createWalletClient,
  defineChain,
  http,
  isAddress,
  keccak256,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  MAX_VERIFY_GAS,
  SCHEME_SIZES,
  attachProof,
  buildPqFrameTx,
  computeSigHash,
  computeTxHash,
  describeFrameReceipt,
  encodeDisableEcdsa,
  encodeExecuteRelayed,
  encodeInitialize,
  gasBreakdown,
  pkHashOf,
  readDelegation,
  readRelayNonce,
  relayedExecutionDigest,
  rpc,
  sendRawFrameTx,
  serialize,
  validationPrefixGas,
  waitForFrameReceipt,
  type Call,
  type FrameTx,
  type PQSigner,
  type Scheme,
} from '../src/index.ts';

const argv = process.argv.slice(2);
const cmd = argv[0];
const dryRun = argv.includes('--dry-run');
const env = process.env;

function need(name: string): string {
  const v = env[name];
  if (!v) throw new Error(`missing environment variable ${name}`);
  return v;
}
function addr(name: string): Address {
  const v = need(name);
  if (!isAddress(v)) throw new Error(`${name} is not an address: ${v}`);
  return v;
}
const big = (name: string, dflt?: bigint): bigint => (env[name] !== undefined ? BigInt(env[name]!) : (dflt as bigint));
const hexFile = (path: string): Hex => {
  const t = readFileSync(path, 'utf8').trim();
  return (t.startsWith('0x') ? t : `0x${t}`) as Hex;
};

function scheme(): Scheme {
  const s = env.PQ_SCHEME ?? 'mldsa65';
  if (s !== 'mldsa65' && s !== 'falcon1024') throw new Error(`PQ_SCHEME must be mldsa65 or falcon1024, got ${s}`);
  return s;
}

/** CALLS='[{"to":"0x..","value":"1000","data":"0x"}]'  or  TO / VALUE / DATA for a single call. */
function calls(): Call[] {
  if (env.CALLS) {
    const raw = JSON.parse(env.CALLS) as { to: Address; value?: string | number; data?: Hex }[];
    return raw.map((c) => ({ to: c.to, value: BigInt(c.value ?? 0), data: c.data ?? '0x' }));
  }
  return [{ to: addr('TO'), value: big('VALUE', 0n), data: (env.DATA ?? '0x') as Hex }];
}

type Sdk = {
  nobleSigner(scheme: Scheme, seed?: Uint8Array): PQSigner;
  toVerifierPk(scheme: Scheme, rawPk: Uint8Array): Uint8Array;
  toVerifierSig(scheme: Scheme, rawSig: Uint8Array): Uint8Array;
};

/**
 * Key material: PQ_SEED (hex) -> @pqh/sdk nobleSigner (imported at runtime only; build sdk first), or
 * VERIFIER_PK_FILE (+ VERIFIER_SIG_FILE once signed elsewhere, e.g. on a Ledger from the printed hash).
 */
async function keyMaterial(s: Scheme): Promise<{ verifierPk: Hex; sign?: (h: Hex) => Promise<Hex>; note: string }> {
  if (env.VERIFIER_PK_FILE) {
    const verifierPk = hexFile(env.VERIFIER_PK_FILE);
    const sigFile = env.VERIFIER_SIG_FILE;
    return {
      verifierPk,
      sign: sigFile ? async () => hexFile(sigFile) : undefined,
      note: sigFile ? `verifierSig from ${sigFile}` : 'no VERIFIER_SIG_FILE: placeholder (zero) signature',
    };
  }
  if (env.PQ_SEED) {
    let sdk: Sdk;
    try {
      sdk = (await import('@pqh/sdk' as string)) as Sdk;
    } catch (e) {
      throw new Error(`PQ_SEED needs @pqh/sdk built (npm run build -w sdk): ${(e as Error).message}`);
    }
    const seed = Uint8Array.from(Buffer.from(env.PQ_SEED.replace(/^0x/, ''), 'hex'));
    const signer = sdk.nobleSigner(s, seed);
    const verifierPk = bytesToHex(sdk.toVerifierPk(s, await signer.getPublicKey()));
    return {
      verifierPk,
      sign: async (h) => bytesToHex(sdk.toVerifierSig(s, await signer.signHash(Uint8Array.from(Buffer.from(h.slice(2), 'hex'))))),
      note: `noble ${s} signer from PQ_SEED`,
    };
  }
  throw new Error('set PQ_SEED (noble, via @pqh/sdk) or VERIFIER_PK_FILE [+ VERIFIER_SIG_FILE]');
}

async function chainCtx() {
  if (dryRun) {
    return { chainId: big('CHAIN_ID'), rpcUrl: undefined as string | undefined };
  }
  const rpcUrl = need('RPC_URL');
  const chainId = BigInt(await rpc<Hex>(rpcUrl, 'eth_chainId'));
  if (env.CHAIN_ID && BigInt(env.CHAIN_ID) !== chainId) throw new Error(`CHAIN_ID ${env.CHAIN_ID} != node ${chainId}`);
  return { chainId, rpcUrl };
}

function viemClients(rpcUrl: string, chainId: bigint, key: Hex) {
  const chain = defineChain({
    id: Number(chainId),
    name: `chain-${chainId}`,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const transport = http(rpcUrl, { timeout: 60_000 });
  return {
    pub: createPublicClient({ chain, transport }),
    wallet: createWalletClient({ chain, transport, account: privateKeyToAccount(key) }),
  };
}

function writeOut(name: string, data: string): string {
  const path = env.OUT_DIR ? `${env.OUT_DIR.replace(/\/$/, '')}/${name}` : name;
  writeFileSync(path, `${data}\n`);
  return path;
}

const short = (h: Hex) => (h.length > 140 ? `${h.slice(0, 70)}…${h.slice(-64)} (${(h.length - 2) / 2} bytes)` : h);
const MODE = ['DEFAULT', 'VERIFY', 'SENDER', 'PROOF'];

function printFrameTx(tx: FrameTx) {
  const g = gasBreakdown(tx);
  const p = validationPrefixGas(tx);
  console.log(`chainId ${tx.chainId} sender ${tx.sender} nonce ${tx.nonce}`);
  console.log(`fees: max_fee ${tx.fees.maxFee} wei (total budget), max_priority_fee_per_gas ${tx.fees.maxPriorityFeePerGas}`);
  tx.frames.forEach((f, i) =>
    console.log(
      `  frame ${i} ${MODE[f.mode].padEnd(7)} flags ${f.flags} target ${f.target ?? 'null(sender)'} ` +
        `limits [${f.gasLimit}, ${f.stateGasLimit}] data ${(f.data.length - 2) / 2} B`,
    ),
  );
  console.log(
    `gas: intrinsic ${g.intrinsic}, Σexec ${g.sumExecution}, Σstate ${g.sumState}, standard ${g.standard}, ` +
      `floor ${g.calldataFloor} (${g.contentBytes} frame bytes), max_gas ${g.maxGas}${g.floorBinds ? ' [EIP-7976 floor binds]' : ''}`,
  );
  console.log(`validation prefix limits.execution ${p.execution} (public mempool MAX_VERIFY_GAS ${MAX_VERIFY_GAS})`);
  if (p.execution > MAX_VERIFY_GAS)
    console.log('WARNING: above MAX_VERIFY_GAS: public mempools (geth/ethrex/besu) will reject this tx. See SUBMISSION.md.');
}

async function sendFrame() {
  const s = scheme();
  const { chainId, rpcUrl } = await chainCtx();
  const sender = addr('PQ_ACCOUNT');
  const km = await keyMaterial(s);
  const nonce =
    env.NONCE !== undefined || dryRun
      ? big('NONCE', 0n)
      : BigInt(await rpc<Hex>(rpcUrl!, 'eth_getTransactionCount', [sender, 'pending']));
  const baseFee =
    env.BASE_FEE !== undefined || dryRun
      ? big('BASE_FEE', 1_000_000_000n)
      : BigInt((await rpc<{ baseFeePerGas: Hex }>(rpcUrl!, 'eth_getBlockByNumber', ['latest', false])).baseFeePerGas);
  const gas = {
    proof: env.GAS_PROOF ? BigInt(env.GAS_PROOF) : undefined,
    verify: env.GAS_VERIFY ? BigInt(env.GAS_VERIFY) : undefined,
    sender: env.GAS_SENDER ? BigInt(env.GAS_SENDER) : undefined,
    senderState: env.STATE_GAS_SENDER ? BigInt(env.STATE_GAS_SENDER) : undefined,
  };
  let tx = buildPqFrameTx({
    chainId,
    sender,
    nonce,
    fees: {
      maxPriorityFeePerGas: big('PRIORITY_FEE', 1_000_000_000n),
      maxFee: env.MAX_FEE ? BigInt(env.MAX_FEE) : undefined,
      baseFeePerGas: baseFee,
    },
    proofVerifier: addr('PROOF_VERIFIER'),
    verifierPk: km.verifierPk,
    sigLength: SCHEME_SIZES[s].verifierSig,
    calls: calls(),
    gas,
    explicitTargets: env.EXPLICIT_TARGETS === '1',
  });
  const sigHash = computeSigHash(tx);
  console.log(`scheme ${s}; ${km.note}; pkHash ${pkHashOf(km.verifierPk)}`);
  console.log(`base fee used for max_fee: ${baseFee}${env.MAX_FEE ? ' (MAX_FEE given)' : ''}`);
  console.log(`sigHash (TXPARAM 0x08, what the PQ key signs): ${sigHash}`);
  const signed = km.sign !== undefined;
  if (km.sign) tx = attachProof(tx, concat([km.verifierPk, await km.sign(sigHash)]));
  printFrameTx(tx);
  const raw = serialize(tx);
  const txHash = computeTxHash(tx);
  console.log(`txHash (keccak(0x06||rlp([sigHash, witnessHash]))): ${txHash}${signed ? '' : '  [UNSIGNED placeholder]'}`);
  console.log(`raw: ${short(raw)}`);
  console.log(`raw written to ${writeOut('frame-tx.raw.hex', raw)}`);
  if (dryRun) return;
  if (!signed) throw new Error('refusing to send an unsigned transaction');
  console.log('eth_sendRawTransaction …');
  const got = await sendRawFrameTx(rpcUrl!, raw);
  console.log(`node returned ${got}${got.toLowerCase() === txHash.toLowerCase() ? ' (= computed txHash)' : ' (!= computed txHash)'}`);
  if (env.WAIT === '0') return;
  const r = await waitForFrameReceipt(rpcUrl!, got);
  console.log(describeFrameReceipt(r, ['PROOF', 'VERIFY', 'SENDER']));
}

async function sendRelayed() {
  const s = scheme();
  const { chainId, rpcUrl } = await chainCtx();
  const account = addr('PQ_ACCOUNT');
  const km = await keyMaterial(s);
  const cs = calls();
  let nonce: bigint;
  let relayerKey: Hex | undefined;
  let clients: ReturnType<typeof viemClients> | undefined;
  if (!dryRun) {
    relayerKey = need('RELAYER_KEY') as Hex;
    clients = viemClients(rpcUrl!, chainId, relayerKey);
    const d = await readDelegation(clients.pub, account);
    console.log(`account ${account}: ${d.kind}${d.delegate ? ` -> ${d.delegate}` : ''}`);
  }
  if (env.RELAY_NONCE !== undefined || dryRun) nonce = big('RELAY_NONCE', 0n);
  else nonce = await readRelayNonce(clients!.pub, account);
  const deadline = big('DEADLINE', BigInt(Math.floor(Date.now() / 1000) + 3600));
  const digest = relayedExecutionDigest({ chainId, account, calls: cs, nonce, deadline });
  console.log(`scheme ${s}; ${km.note}; pkHash ${pkHashOf(km.verifierPk)}`);
  console.log(`RelayedExecution chainId ${chainId} account ${account} nonce ${nonce} deadline ${deadline}`);
  console.log(`digest (what the PQ key signs): ${digest}`);
  const verifierSig = km.sign ? await km.sign(digest) : bytesToHex(new Uint8Array(SCHEME_SIZES[s].verifierSig));
  const data = encodeExecuteRelayed(cs, nonce, deadline, km.verifierPk, verifierSig);
  console.log(`executeRelayed calldata: ${short(data)}${km.sign ? '' : '  [UNSIGNED placeholder]'}`);
  console.log(`calldata written to ${writeOut('relayed.calldata.hex', data)}`);
  if (dryRun) return;
  if (!km.sign) throw new Error('refusing to send an unsigned executeRelayed');
  const { pub, wallet } = clients!;
  console.log(`relayer ${wallet.account.address} sends to ${account} …`);
  const gas = env.GAS ? BigInt(env.GAS) : undefined;
  const hash = await wallet.sendTransaction({ to: account, data, gas });
  console.log(`tx ${hash}`);
  const r = await pub.waitForTransactionReceipt({ hash, timeout: 180_000 });
  console.log(`status ${r.status} block ${r.blockNumber} gasUsed ${r.gasUsed} effectiveGasPrice ${r.effectiveGasPrice}`);
}

async function setup7702() {
  const s = scheme();
  const { chainId, rpcUrl } = await chainCtx();
  const impl = addr('PQ_IMPL');
  const relayVerifier = addr('RELAY_VERIFIER');
  const proofVerifier = addr('PROOF_VERIFIER');
  const pkHash = (env.PK_HASH as Hex | undefined) ?? keccak256((await keyMaterial(s)).verifierPk);
  const data = encodeInitialize(s, pkHash, relayVerifier, proofVerifier);
  console.log(`initialize(scheme=${s}, pkHash=${pkHash}, relayVerifier=${relayVerifier}, proofVerifier=${proofVerifier})`);
  console.log(`calldata ${data}`);
  if (dryRun) {
    if (env.EOA_KEY) console.log(`EOA ${privateKeyToAccount(env.EOA_KEY as Hex).address} -> authorization to ${impl} (chain ${chainId})`);
    return;
  }
  const { pub, wallet } = viemClients(rpcUrl!, chainId, need('EOA_KEY') as Hex);
  const eoa = wallet.account.address;
  const authorization = await wallet.signAuthorization({ contractAddress: impl, executor: 'self' });
  const hash = await wallet.sendTransaction({ to: eoa, data, authorizationList: [authorization] });
  console.log(`type-4 tx ${hash}`);
  const r = await pub.waitForTransactionReceipt({ hash, timeout: 180_000 });
  console.log(`status ${r.status} gasUsed ${r.gasUsed}`);
  const d = await readDelegation(pub, eoa);
  console.log(`${eoa}: ${d.kind}${d.delegate ? ` -> ${d.delegate}` : ''}`);
}

async function disableEcdsaCmd() {
  if (!argv.includes('--yes-irreversible')) throw new Error('disable-ecdsa is irreversible: pass --yes-irreversible');
  const data = encodeDisableEcdsa();
  console.log(`self-call disableEcdsa() calldata ${data}`);
  if (dryRun) return;
  const { chainId, rpcUrl } = await chainCtx();
  const { pub, wallet } = viemClients(rpcUrl!, chainId, need('EOA_KEY') as Hex);
  const eoa = wallet.account.address;
  const before = await readDelegation(pub, eoa);
  if (before.kind !== 'eip7702') throw new Error(`${eoa} is ${before.kind}, expected a 0xef0100 delegation`);
  const hash = await wallet.sendTransaction({ to: eoa, data });
  console.log(`tx ${hash}`);
  const r = await pub.waitForTransactionReceipt({ hash, timeout: 180_000 });
  const after = await readDelegation(pub, eoa);
  console.log(`status ${r.status}; ${eoa}: ${after.kind}${after.delegate ? ` -> ${after.delegate}` : ''}`);
}

const commands: Record<string, () => Promise<void>> = {
  'send-frame': sendFrame,
  'send-relayed': sendRelayed,
  'setup-7702': setup7702,
  'disable-ecdsa': disableEcdsaCmd,
};

const run = commands[cmd ?? ''];
if (!run) {
  console.log('usage: node bin/pqh-frametx.ts <send-frame|send-relayed|setup-7702|disable-ecdsa> [--dry-run]');
  process.exit(cmd ? 1 : 0);
}
run().catch((e: Error) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});

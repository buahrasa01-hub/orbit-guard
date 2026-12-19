#!/usr/bin/env node
// Orbit Guard smart-account testnet proof.
//
// Deploys contracts/smart-account (Soroban custom account, __check_auth
// session-key policy) to Stellar testnet with throwaway friendbot keys,
// funds it with SAC XLM, and proves on-chain:
//   1. agent-signed transfer to allowlisted merchant within caps: SUCCESS
//   2. over per-tx cap: rejected in __check_auth (enforce-sim + FAILED tx)
//   3. unknown merchant: rejected in __check_auth (enforce-sim)
//   4. wrong agent signature: rejected in __check_auth (enforce-sim + FAILED tx)
//   5. daily cap: second valid transfer fills the day, next is rejected
//
// Run from repo root:  node contracts/smart-account/scripts/proof.mjs
// POSTs to Stellar RPC may hang via some egress proxies; if so run with
//   ALL_PROXY=http://127.0.0.1:8899 https_proxy=http://127.0.0.1:8899 \
//   http_proxy=http://127.0.0.1:8899 NODE_USE_ENV_PROXY=1 node ...
// Throwaway testnet secrets are written only to /tmp, never the repo.
import { readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Address, Asset, Keypair, Networks, Operation, TransactionBuilder,
  authorizeEntry, inspectAuthEntry, nativeToScVal, rpc, scValToNative, xdr,
} from '@stellar/stellar-sdk';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..', '..', '..');
const wasmPath = join(here, '..', 'target', 'wasm32v1-none', 'release',
  'orbit_guard_smart_account.wasm');
const RPC_URL = process.env.STELLAR_RPC_URL ?? 'https://soroban-testnet.stellar.org';
const PASSPHRASE = Networks.TESTNET;
const XLM = 10_000_000n; // stroops
const PER_TX = 10n * XLM;
const DAILY = 15n * XLM;

const server = new rpc.Server(RPC_URL, { allowHttp: RPC_URL.startsWith('http://') });
const owner = Keypair.random();
const agent = Keypair.random();   // session key; only its pubkey goes on-chain
const merchant = Keypair.random();
const stranger = Keypair.random();
let smartAccount = null;
let lastGoodSorobanData = null;   // footprint of a valid enforce-sim, reused
                                  // to submit rejection attempts on-chain

const log = (...a) => console.log(new Date().toISOString(), ...a);

async function friendbot(kp) {
  const res = await fetch(`https://friendbot.stellar.org/?addr=${kp.publicKey()}`);
  if (!res.ok) throw new Error(`friendbot ${kp.publicKey()}: ${res.status}`);
  log('friendbot funded', kp.publicKey());
}

async function buildTx(op) {
  const account = await server.getAccount(owner.publicKey());
  return new TransactionBuilder(account, { fee: '1000000', networkPassphrase: PASSPHRASE })
    .addOperation(op).setTimeout(120).build();
}

async function signAuthEntries(entries, agentSigner) {
  const { sequence } = await server.getLatestLedger();
  const validUntil = sequence + 200;
  const signed = [];
  for (const entry of entries ?? []) {
    const info = inspectAuthEntry(entry);
    if (info.credentialType === 'sourceAccount') {
      signed.push(entry);
      continue;
    }
    const addr = info.address;
    if (smartAccount && addr === smartAccount) {
      // Custom account: signature is the raw BytesN<64> our
      // __check_auth expects, signed by the agent session key.
      signed.push(await authorizeEntry(entry, async (_preimage, payload) => ({
        signatureScVal: xdr.ScVal.scvBytes(Buffer.from(agentSigner.sign(payload))),
      }), validUntil, PASSPHRASE));
    } else if (addr === owner.publicKey()) {
      signed.push(await authorizeEntry(entry, owner, validUntil, PASSPHRASE));
    } else {
      throw new Error(`unexpected auth entry for ${addr}`);
    }
  }
  return signed;
}

async function pollTx(hash) {
  for (let i = 0; i < 60; i++) {
    const res = await server.getTransaction(hash);
    if (res.status !== 'NOT_FOUND') return res;
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(`tx ${hash} not found after polling`);
}

/// Invoke a contract function as owner (fee payer). Auth entries for the
/// smart account are signed by `agentSigner` (default: the real agent key).
/// Flow: record-mode sim to learn auth entries -> sign -> enforce-mode sim
/// (host actually runs __check_auth) -> submit. On enforce-sim rejection,
/// optionally still submit (with the last valid footprint) to leave a
/// FAILED tx hash on-chain as proof.
async function invoke({ contract, fn, args, agentSigner = agent, submitRejected = false, label }) {
  const func = xdr.HostFunction.hostFunctionTypeInvokeContract(
    new xdr.InvokeContractArgs({
      contractAddress: new Address(contract).toScAddress(),
      functionName: fn,
      args,
    }));
  const tx1 = await buildTx(Operation.invokeHostFunction({ func, auth: [] }));
  const recordSim = await server.simulateTransaction(tx1);
  if (rpc.Api.isSimulationError(recordSim)) {
    return { label, ok: false, stage: 'record-sim', error: recordSim.error };
  }
  const signedAuth = await signAuthEntries(recordSim.result?.auth, agentSigner);
  const tx2 = await buildTx(Operation.invokeHostFunction({ func, auth: signedAuth }));
  const enforceSim = await server.simulateTransaction(tx2, undefined, 'enforce');
  if (rpc.Api.isSimulationError(enforceSim)) {
    const out = { label, ok: false, stage: 'enforce-sim', error: enforceSim.error };
    if (submitRejected && lastGoodSorobanData) {
      const account = await server.getAccount(owner.publicKey());
      const tx = new TransactionBuilder(account, {
        fee: '1000000', networkPassphrase: PASSPHRASE, sorobanData: lastGoodSorobanData,
      }).addOperation(Operation.invokeHostFunction({ func, auth: signedAuth }))
        .setTimeout(120).build();
      tx.sign(owner);
      const sent = await server.sendTransaction(tx);
      out.submittedHash = sent.hash;
      if (sent.status !== 'ERROR') {
        const final = await pollTx(sent.hash);
        out.onChainStatus = final.status;
      } else {
        out.onChainStatus = 'ERROR';
        out.sendError = JSON.stringify(sent.errorResult?.toXDR('base64'));
      }
    }
    return out;
  }
  lastGoodSorobanData = enforceSim.transactionData.build();
  const built = rpc.assembleTransaction(tx2, enforceSim)
    .clearOperations()
    .addOperation(Operation.invokeHostFunction({ func, auth: signedAuth }))
    .build();
  built.sign(owner);
  const sent = await server.sendTransaction(built);
  if (sent.status === 'ERROR') {
    return { label, ok: false, stage: 'send', hash: sent.hash,
             error: sent.errorResult?.toXDR('base64') };
  }
  const final = await pollTx(sent.hash);
  return {
    label, ok: final.status === 'SUCCESS', stage: 'on-chain',
    hash: sent.hash, status: final.status,
    retval: enforceSim.result?.retval ? scValToNative(enforceSim.result.retval) : null,
  };
}

/// Read-only call via simulation.
async function view(contract, fn, args = []) {
  const tx = await buildTx(Operation.invokeContractFunction({
    contract, function: fn, args,
  }));
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`view ${fn}: ${sim.error}`);
  return scValToNative(sim.result.retval);
}

const addr = (s) => new Address(s).toScVal();
const i128 = (v) => nativeToScVal(v, { type: 'i128' });

async function main() {
  const sac = Asset.native().contractId(PASSPHRASE);
  log('SAC XLM', sac);
  await Promise.all([friendbot(owner), friendbot(merchant), friendbot(stranger)]);

  // Upload wasm.
  const wasm = readFileSync(wasmPath);
  const upload = await invokeHostOp(Operation.uploadContractWasm({ wasm }), 'upload-wasm');
  log('upload', upload.hash, upload.status);
  const wasmHash = upload.retval; // Buffer

  // Deploy with constructor = initialize(owner, agent_pubkey, token, caps, expiry).
  const expiry = Math.floor(Date.now() / 1000) + 7 * 24 * 3600;
  const deploy = await invokeHostOp(Operation.createCustomContract({
    address: new Address(owner.publicKey()),
    wasmHash,
    salt: randomBytes(32),
    constructorArgs: [
      addr(owner.publicKey()),
      xdr.ScVal.scvBytes(agent.rawPublicKey()),
      addr(sac),
      i128(PER_TX),
      i128(DAILY),
      nativeToScVal(expiry, { type: 'u64' }),
    ],
  }), 'deploy');
  smartAccount = deploy.retval;
  log('smart account', smartAccount, 'deploy tx', deploy.hash);

  const setMerchant = await invoke({
    contract: smartAccount, fn: 'set_merchant',
    args: [addr(merchant.publicKey()), nativeToScVal(true)], label: 'set-merchant',
  });
  log('set_merchant', setMerchant.hash, setMerchant.status);

  const fund = await invoke({
    contract: sac, fn: 'transfer',
    args: [addr(owner.publicKey()), addr(smartAccount), i128(100n * XLM)],
    label: 'fund-smart-account',
  });
  log('fund 100 XLM', fund.hash, fund.status);

  const transfer = (to, amount, extra = {}) => invoke({
    contract: sac, fn: 'transfer',
    args: [addr(smartAccount), addr(to), i128(amount)],
    label: extra.label, agentSigner: extra.agentSigner,
    submitRejected: extra.submitRejected,
  });

  const valid1 = await transfer(merchant.publicKey(), 5n * XLM, { label: 'valid-5xlm' });
  log('valid 5 XLM', valid1.hash, valid1.status);

  const overPerTx = await transfer(merchant.publicKey(), 11n * XLM,
    { label: 'over-per-tx-11xlm', submitRejected: true });
  log('over per-tx rejected:', overPerTx.stage, overPerTx.onChainStatus, overPerTx.submittedHash);

  const unknownMerchant = await transfer(stranger.publicKey(), 1n * XLM,
    { label: 'unknown-merchant-1xlm' });
  log('unknown merchant rejected:', unknownMerchant.stage);

  const wrongSig = await transfer(merchant.publicKey(), 1n * XLM,
    { label: 'wrong-signature-1xlm', agentSigner: stranger, submitRejected: true });
  log('wrong signature rejected:', wrongSig.stage, wrongSig.onChainStatus, wrongSig.submittedHash);

  const valid2 = await transfer(merchant.publicKey(), 10n * XLM, { label: 'valid-10xlm-fills-daily' });
  log('valid 10 XLM (daily now full)', valid2.hash, valid2.status);

  const overDaily = await transfer(merchant.publicKey(), 1n * XLM,
    { label: 'over-daily-1xlm', submitRejected: true });
  log('over daily rejected:', overDaily.stage, overDaily.onChainStatus, overDaily.submittedHash);

  const balances = {
    smartAccountStroops: (await view(sac, 'balance', [addr(smartAccount)])).toString(),
    merchantStroops: (await view(sac, 'balance', [addr(merchant.publicKey())])).toString(),
    strangerStroops: (await view(sac, 'balance', [addr(stranger.publicKey())])).toString(),
    spentTodayStroops: (await view(smartAccount, 'spent_today')).toString(),
    isMerchant: await view(smartAccount, 'is_merchant', [addr(merchant.publicKey())]),
    isStrangerMerchant: await view(smartAccount, 'is_merchant', [addr(stranger.publicKey())]),
  };
  log('balances', balances);

  const clean = (r) => ({
    label: r.label, ok: r.ok, stage: r.stage,
    hash: r.hash ?? r.submittedHash ?? null,
    status: r.status ?? r.onChainStatus ?? null,
    error: r.error ? String(r.error).slice(0, 600) : null,
  });
  const result = {
    network: 'testnet',
    contract: smartAccount,
    contractExplorer: `https://lab.stellar.org/r/testnet/contract/${smartAccount}`,
    source: 'contracts/smart-account/src/lib.rs',
    wasmBytes: wasm.length,
    tokenSac: sac,
    owner: owner.publicKey(),
    agentPubkey: agent.publicKey(),
    merchant: merchant.publicKey(),
    stranger: stranger.publicKey(),
    perTxCapStroops: PER_TX.toString(),
    dailyCapStroops: DAILY.toString(),
    expiryUnix: expiry,
    uploadTx: upload.hash,
    deployTx: deploy.hash,
    setMerchantTx: setMerchant.hash,
    fundTx: fund.hash,
    validTransferTx: valid1.hash,
    validTransfer2Tx: valid2.hash,
    overPerTxCap: clean(overPerTx),
    unknownMerchant: clean(unknownMerchant),
    wrongSignature: clean(wrongSig),
    overDailyCap: clean(overDaily),
    balances,
  };
  writeFileSync(join(repoRoot, 'smart-account-result.json'),
    JSON.stringify(result, null, 2) + '\n');
  const keysPath = '/tmp/orbit-smart-account-keys.json';
  writeFileSync(keysPath, JSON.stringify({
    owner: owner.secret(), agent: agent.secret(),
    merchant: merchant.secret(), stranger: stranger.secret(),
    smartAccount,
  }, null, 2));
  chmodSync(keysPath, 0o600);
  log('wrote smart-account-result.json; throwaway keys at', keysPath);
  console.log(JSON.stringify(result, null, 2));
}

/// Host ops that are not contract invokes (upload / create contract):
/// same record-sim -> sign auth -> enforce-sim -> submit flow.
async function invokeHostOp(op, label) {
  const tx1 = await buildTx(op);
  const recordSim = await server.simulateTransaction(tx1);
  if (rpc.Api.isSimulationError(recordSim)) {
    throw new Error(`${label} record-sim: ${recordSim.error}`);
  }
  const signedAuth = await signAuthEntries(recordSim.result?.auth, agent);
  const func = op.body.invokeHostFunctionOp.hostFunction;
  const tx2 = await buildTx(Operation.invokeHostFunction({
    func, auth: signedAuth,
  }));
  const enforceSim = await server.simulateTransaction(tx2, undefined, 'enforce');
  if (rpc.Api.isSimulationError(enforceSim)) {
    throw new Error(`${label} enforce-sim: ${enforceSim.error}`);
  }
  const built = rpc.assembleTransaction(tx2, enforceSim)
    .clearOperations()
    .addOperation(Operation.invokeHostFunction({ func, auth: signedAuth }))
    .build();
  built.sign(owner);
  const sent = await server.sendTransaction(built);
  if (sent.status === 'ERROR') throw new Error(`${label} send: ${sent.errorResult?.toXDR('base64')}`);
  const final = await pollTx(sent.hash);
  if (final.status !== 'SUCCESS') throw new Error(`${label} on-chain ${final.status}`);
  return {
    hash: sent.hash, status: final.status,
    retval: scValToNative(enforceSim.result.retval),
  };
}

main().catch((e) => { console.error('PROOF FAILED', e); process.exit(1); });

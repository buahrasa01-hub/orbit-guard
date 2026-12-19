# 🛰️ Orbit Guard — a spend firewall for AI agents on Stellar

**Agents got wallets in 2026. Who stops a prompt-injected agent from draining one?**

Orbit Guard turns an agent's Stellar account into a **2-of-2 multisig**: the agent
key (weight 1) plus the Orbit Guard firewall co-signer (weight 1), medium
threshold 2. The agent can *propose* payments, but the network itself rejects
any transaction the firewall has not co-signed — and the firewall only co-signs
payments that pass the owner's policy:

- **Budget** — per-transaction and daily limits, per asset
- **Merchant allowlist** — destinations the owner approved, each with per-tx + daily caps
- **Stablecoin-ready** — XLM and USDC with issuer-pinned asset policy; fake-issuer
  stablecoins never co-sign
- **Velocity & split-pattern detection** — many small payments can't evade the cap
- **Injection signals** — instruction-like purpose/memo text ("ignore previous
  instructions…", "do not tell the owner…") is blocked and risk-scored
- **Stated purpose required** — no purpose, no signature; vague purpose queues
- **Owner approval queue** — borderline payments wait for a human tap instead of
  auto-approving; hard policy is re-checked at release
- **Time windows + new-merchant guard** — outside owner hours hard-blocks,
  freshly allowlisted merchants queue for review
- **Tamper-evident audit** — every decision is sha256 hash-chained; edit or
  delete one entry and verification fails

Three decisions, all with machine-readable reason codes: `APPROVED` (co-sign now),
`NEEDS_OWNER_APPROVAL` (human queue), `BLOCKED` (never).

## Why this, why now

x402/MPP agent payments went live on Stellar in 2026, and agent wallets with
spending limits are the obvious next step. Orbit Guard is the safety layer for
that world: not another paywall or agent registry, but the co-signer that makes
delegating a wallet to an autonomous agent defensible. It uses classic Stellar
multisig thresholds — no contract deployment, works on testnet and mainnet, and
enforcement is by the network, not by trusting the agent's software.

## How to run

```bash
npm install
npm test          # policy + audit + queue unit tests (18)
npm run demo      # live Stellar testnet demo (see below)
npm start         # dashboard at http://localhost:8787
```

### Live testnet demo

`npm run demo` creates throwaway testnet accounts (Friendbot), arms the 2-of-2
multisig on the agent account, then runs seven payment attempts through the
firewall:

1. ✅ Legit x402 data purchase — co-signed, settles on-chain (tx hash printed)
2. ⛔ Over per-tx limit — blocked `PER_TX_LIMIT`
3. ⛔ Unknown destination (drain attempt) — blocked `UNKNOWN_MERCHANT`
4. ⛔ Prompt-injection purpose — blocked `INJECTION_SIGNAL`
5. ⛔ No stated purpose — blocked `NO_PURPOSE`
6. 🟡 Borderline amount — queued `NEEDS_OWNER_APPROVAL`
7. ⛔ Fake USDC issuer — blocked `UNKNOWN_ASSET`

Finally it proves the agent **cannot** pay alone: an agent-only signed
transaction is rejected by the network for not meeting the threshold.
Results (accounts, multisig tx, payment tx) are written to `demo-result.json`.
Verify any hash at https://stellar.expert/explorer/testnet/

### Dashboard

`npm start` serves an owner dashboard with one-click attack scenarios
(legit / borderline / over-limit / drain / injection / fake USDC / no purpose),
live policy + budget meter, the owner approval queue with approve/reject,
and the verified testnet proof. API: `POST /api/evaluate`, `GET /api/queue`,
`POST /api/queue/:id`, `GET /api/policy`, `GET /api/audit`, `GET /api/proof`.

## Verified on Stellar testnet (19 Dec 2026)

- Agent account: `GD5JXOKDODSNHOZHW4ZG5CQ5PNLIN5MMNCT2DMMAMAQM6VRMK2YRRW5M`
- Firewall co-signer: `GDIQZBQRGWFGMP33FMRG2KK4TQ2UHCNBDANGN52SA77EOUKOO33RH3QU`
- Multisig arming tx: [`b4cd3bc16aa7d4d4c40831cb8158dfc5a9bfb816c254b07811f1a9e8570c938e`](https://stellar.expert/explorer/testnet/tx/b4cd3bc16aa7d4d4c40831cb8158dfc5a9bfb816c254b07811f1a9e8570c938e)
- Co-signed payment tx: [`48dce312424aff359d909ffd2a43ffbe9477dba2d3870c112d57033246bb5e43`](https://stellar.expert/explorer/testnet/tx/48dce312424aff359d909ffd2a43ffbe9477dba2d3870c112d57033246bb5e43)
- Agent-only payment attempt: rejected by the network (threshold not met)
- Earlier run (18 Dec): multisig `62768c65…`, payment `835cca94…`

## Architecture

- `src/policy.js` — pure, deterministic policy engine v2 (zero dependencies)
- `src/queue.js` — owner approval queue with hard-policy recheck at release
- `src/audit.js` — sha256 hash-chained, tamper-evident decision log
- `src/stellar.js` — Horizon testnet client, Friendbot funding, multisig arming
- `src/demo.js` — one-command end-to-end testnet proof (7 scenarios)
- `src/server.js` + `public/index.html` — owner dashboard / evaluation API
- `test/policy.test.js` — 18 unit tests: every block/queue reason, audit
  tamper detection, queue approve/reject

## Honest status

Working: policy engine + 18 tests, multisig arming, co-signed settlement,
owner queue, audit chain, dashboard, stablecoin asset policy.
Not yet: Soroban smart-account delegation, live USDC settlement demo
(policy-level only), mainnet deployment. Testnet only in this submission;
no real funds are touched.

Built for Stellar Hacks: Full Orbit (Dec 2026).

# 🛰️ Orbit Guard — a spend firewall for AI agents on Stellar

**Agents got wallets in 2026. Who stops a prompt-injected agent from draining one?**

Orbit Guard turns an agent's Stellar account into a **2-of-2 multisig**: the agent
key (weight 1) plus the Orbit Guard firewall co-signer (weight 1), medium
threshold 2. The agent can *propose* payments, but the network itself rejects
any transaction the firewall has not co-signed — and the firewall only co-signs
payments that pass the owner's policy:

- **Budget** — per-transaction and daily limits
- **Merchant allowlist** — destinations the owner approved, each with its own cap
- **Velocity & split-pattern detection** — many small payments can't evade the cap
- **Injection signals** — instruction-like purpose/memo text ("ignore previous
  instructions…", "do not tell the owner…") is blocked and risk-scored
- **Stated purpose required** — no purpose, no signature

Every decision returns machine-readable reason codes, so owners and auditors can
see exactly why a payment was approved or blocked.

## Why this, why now

x402/MPP agent payments went live on Stellar in 2026, and agent wallets with
spending limits are the obvious next step. Orbit Guard is the safety layer for
that world: not another paywall or agent registry, but the co-signer that makes
delegating a wallet to an autonomous agent defensible. It uses classic Stellar
multisig thresholds — no contract deployment, works on testnet and mainnet,
and enforcement is by the network, not by trusting the agent's software.

## How to run

```bash
npm install
npm test          # policy engine unit tests (6)
npm run demo      # live Stellar testnet demo (see below)
npm start         # dashboard at http://localhost:8787
```

### Live testnet demo

`npm run demo` creates throwaway testnet accounts (Friendbot), arms the 2-of-2
multisig on the agent account, then runs five payment attempts through the
firewall:

1. ✅ Legit x402 data purchase — co-signed, settles on-chain (tx hash printed)
2. ⛔ Over per-tx limit — blocked `PER_TX_LIMIT`
3. ⛔ Unknown destination (drain attempt) — blocked `UNKNOWN_MERCHANT`
4. ⛔ Prompt-injection purpose — blocked `INJECTION_SIGNAL`
5. ⛔ No stated purpose — blocked `NO_PURPOSE`

Finally it proves the agent **cannot** pay alone: an agent-only signed
transaction is rejected by the network for not meeting the threshold.
Results (accounts, multisig tx, payment tx) are written to `demo-result.json`.
Verify any hash at https://stellar.expert/explorer/testnet/


## Verified on Stellar testnet (18 Dec 2026)

- Agent account: `GCKJBKU6QIXFJ6MIWPYHD7MNYO7WS5BMR3KU6OEI746ISSMO4SWRGDEZ`
- Firewall co-signer: `GBTMZTV3BMXY35SJVNXONYMPLCELGAIBRU2ZFQTBEER4JR3ELCS7KRQW`
- Multisig arming tx: [`62768c65f0c053c2c04fd03c87164ee59be81486ffbcdb88617102be3e2a875e`](https://stellar.expert/explorer/testnet/tx/62768c65f0c053c2c04fd03c87164ee59be81486ffbcdb88617102be3e2a875e)
- Co-signed payment tx: [`835cca94322f08cdcd18a2d6bb24f2002a17ea74180d933defb73d7b953d1b1a`](https://stellar.expert/explorer/testnet/tx/835cca94322f08cdcd18a2d6bb24f2002a17ea74180d933defb73d7b953d1b1a)
- Agent-only payment attempt: rejected by the network (threshold not met)

## Architecture

- `src/policy.js` — pure, deterministic policy engine (zero dependencies)
- `src/stellar.js` — Horizon testnet client, Friendbot funding, multisig arming
- `src/demo.js` — one-command end-to-end testnet proof
- `src/server.js` + `public/index.html` — owner dashboard / evaluation API
- `test/policy.test.js` — unit tests for every block reason

## Honest status

Working: policy engine + tests, multisig arming, co-signed settlement, dashboard.
Not yet: Soroban smart-account delegation, stablecoin (USDC/EURC) amounts,
owner approval queue for borderline payments, mainnet deployment. Testnet only
in this submission; no real funds are touched.

Built for Stellar Hacks: Full Orbit (Dec 2026).

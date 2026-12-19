# 🛰️ Orbit Guard — a spend firewall for AI agents on Stellar

**Agents got wallets in 2026. Who stops a prompt-injected agent from draining one?**

Orbit Guard turns an agent's Stellar account into a **2-of-2 multisig**: the agent
key (weight 1) plus the Orbit Guard firewall co-signer (weight 1), medium
threshold 2. The agent can *propose* payments, but the network itself rejects
any transaction the firewall has not co-signed — and the firewall only co-signs
payments that pass the owner's policy:

- **Budget** — per-transaction and daily limits, per asset
- **Merchant allowlist** — destinations the owner approved, each with per-tx + daily caps
- **Stablecoin live** — real testnet USDC (Circle issuer): trustlines, DEX
  purchase, co-signed USDC settlement; fake-issuer stablecoins never co-sign
  and are rejected on-chain (`op_no_trust`) even when force-signed
- **Soroban smart account** — full custom account (`__check_auth`): the
  agent session key can only authorize SAC transfers to allowlisted
  merchants within per-tx/daily caps before session expiry, enforced in
  the account's own auth on testnet (contract
  `CAQOFJ2LQFAU2CCXFM2JNFBV4O4V24YMCXPANJU2J7FWK3NWAWMY2JAK`, proof in
  `smart-account-result.json`, see `contracts/smart-account/`)
- **Soroban policy anchor** — daily cap + merchant allowlist anchored in a
  Soroban contract on testnet; `authorize_spend` enforces them on-chain
  (see `docs/SOROBAN.md`)
- **Live dashboard** — https://orbit-guard-buahrasa01.vercel.app/
- **Audited policy engine** — 168 tests incl. 144 attack cases + seeded
  fuzz invariants; audit found and fixed 7 policy bug classes
  (amount coercion, asset case/issuer spoofing, injection-text evasion,
  history-cap poisoning, malformed-field crashes, approval-queue
  aliasing/TOCTOU)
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
npm test          # policy + audit + queue + attack + fuzz tests (168)
npm run demo      # live Stellar testnet demo (see below)
npm start         # dashboard at http://localhost:8787
```

### Live testnet demo

`npm run demo` creates throwaway testnet accounts (Friendbot), opens USDC
trustlines, buys 20 testnet USDC on the Stellar DEX, arms the 2-of-2
multisig on the agent account, then runs eight payment attempts through the
firewall:

1. ✅ Legit x402 data purchase (XLM) — co-signed, settles on-chain
2. 🟡 Borderline amount — queued `NEEDS_OWNER_APPROVAL`
3. ✅ Legit stablecoin payment (USDC) — co-signed, settles on-chain
4. ⛔ Over per-tx limit — blocked `PER_TX_LIMIT`
5. ⛔ Unknown destination (drain attempt) — blocked `UNKNOWN_MERCHANT`
6. ⛔ Prompt-injection purpose — blocked `INJECTION_SIGNAL`
7. ⛔ No stated purpose — blocked `NO_PURPOSE`
8. ⛔ Fake USDC issuer — blocked `UNKNOWN_ASSET`

Finally it proves the agent **cannot** pay alone in XLM or USDC (agent-only
signatures rejected by the network), and that a fake-issuer USDC payment is
rejected on-chain (`op_no_trust`) even when force-signed with both keys.
Results (accounts, multisig tx, payment tx) are written to `demo-result.json`.
Verify any hash at https://stellar.expert/explorer/testnet/

### Dashboard

`npm start` serves an owner dashboard with one-click attack scenarios
(legit / borderline / over-limit / drain / injection / fake USDC / no purpose),
live policy + budget meter, the owner approval queue with approve/reject,
and the verified testnet proof. API: `POST /api/evaluate`, `GET /api/queue`,
`POST /api/queue/:id`, `GET /api/policy`, `GET /api/audit`, `GET /api/proof`.

## Verified on Stellar testnet (19 Dec 2026; fresh v6 demo run hashes in `demo-result.json`, v3 run below)

- Agent account: `GBLVARI23AIUMAYDOUM3U6GMC5ZGTKU3HSYZCOODO5QKXZYJ2V3HMH33`
- Firewall co-signer: `GAKTHUEPU6BF5VW324KX2BGIBXNHVWIHVM7NSCU5D3HOQH77UPEJJGIP`
- USDC trustlines: agent [`afc85173…`](https://stellar.expert/explorer/testnet/tx/afc851738691332fe12d396d767c31477e3cb812725c4b740cd90d803d3ecfc6), merchant [`f41d8038…`](https://stellar.expert/explorer/testnet/tx/f41d803858736ab1ce15f0146fce8a3712c0545dd2d1b810167feb825f7b3811)
- DEX buy 20 USDC tx: [`b217bf6f…`](https://stellar.expert/explorer/testnet/tx/b217bf6ffb469b466e3facc1e9b4ff1135cb152b22f39241d431f672d1af64c6)
- Multisig arming tx: [`b4391e0c…`](https://stellar.expert/explorer/testnet/tx/b4391e0c9538e630bc20bf19af91db6fa2d90933e2395fa6a4d22c9c72da26a3)
- Co-signed XLM payment tx: [`01d17e7b…`](https://stellar.expert/explorer/testnet/tx/01d17e7bc53c3b38207f32ee1fb7fcbc415acbce4a0552a30884d597d8fa6201)
- Co-signed USDC payment tx: [`3db0df80…`](https://stellar.expert/explorer/testnet/tx/3db0df80dc288bd95e85c4bd887f673f8c85e5bc601a1e23296cb8bc30ec526a)
  (merchant USDC balance after: 5.0000000; agent: 15.0000000)
- Agent-only XLM and USDC payments: rejected by the network (threshold not met)
- Fake-issuer USDC force-signed: rejected on-chain `op_no_trust`
- Soroban PolicyAnchor contract: `CDUQC6XNJYBK3CUJSC2UFW5JGKBGMLPEYT3D6RKPUVNMTCLGCOAXI47I`
  (deploy `b49baf91…`, authorize_spend `0d6802c8…`; see `docs/SOROBAN.md`)
- Narrated demo video: `docs/demo-v6.mp4` (96s, full English TTS narration incl. smart-account segment;
  script in `docs/narration.txt`)

## Architecture

- `src/policy.js` — pure, deterministic policy engine v2 (zero dependencies)
- `src/queue.js` — owner approval queue with hard-policy recheck at release
- `src/audit.js` — sha256 hash-chained, tamper-evident decision log
- `src/stellar.js` — Horizon testnet client, Friendbot funding, multisig arming
- `src/demo.js` — one-command end-to-end testnet proof (8 scenarios + USDC live)
- `contracts/policy-anchor/` — Soroban policy anchor (Rust, soroban-sdk 30)
- `contracts/smart-account/` — Soroban smart account (`__check_auth`)
- `src/server.js` + `public/index.html` — owner dashboard / evaluation API
- `test/` — 168 tests: policy, 144 attack cases, seeded fuzz invariants,
  audit tamper detection, queue approve/reject

## Honest status

Working: audited policy engine (168 tests), multisig arming, co-signed XLM
**and** USDC settlement on testnet, owner queue, audit chain, live
dashboard, Soroban policy anchor **and** full Soroban smart account
(`__check_auth`) deployed and exercised on testnet (valid transfer settles;
over-cap, unknown-merchant, wrong-signer and over-daily attempts are
rejected in auth — proof in `smart-account-result.json`), narrated demo
video.
Not yet: mainnet deployment (readiness in `docs/MAINNET.md`); CI badge —
workflow written, local CI proven (`docs/CI.md`), Actions push blocked
by token scope. Audit-log tail truncation is detected via external
anchor (`anchor()`/`verifyAgainstAnchor()`, `docs/audit-anchor.json`).
Dashboard is interactive client-side on the static deploy. Demo v6:
`docs/demo-v6.mp4` (96s, fully narrated incl. smart-account segment).
Testnet only in this submission; no real funds are touched.

Built for Stellar Hacks: Full Orbit (Dec 2026).

# Orbit Guard on Soroban — policy anchor (live on testnet)

v3 adds a Soroban companion to the classic 2-of-2 multisig firewall:
**PolicyAnchor**, a small Rust contract that anchors the owner's spend
policy on-chain.

- Contract (testnet): `CDUQC6XNJYBK3CUJSC2UFW5JGKBGMLPEYT3D6RKPUVNMTCLGCOAXI47I`
- Deploy tx: `b49baf91295da9834be215aa1e43a3c07753ff00bba387d1ca01e7454f5538a0`
- Initialize (daily limit 60) tx: `5384d1b018a728120e3c64468a65731a1c8599c2c238f65a4586a3d485025d3a`
- Allowlist merchant tx: `83852443078498f6e2dd38b0431f52440048f4f5bf3a1ec8c0f56394ebca0bab`
- Authorize spend 10 tx: `0d6802c828024d8bc195b56778a054140393a2947c947b334f116dcc376a04c6`
  → returned `true`, `spent(20261219)` reads back `"10"`.
- Over-limit authorization (100 > 60 cap): rejected in simulation
  (contract panics `daily limit exceeded`).
- Non-allowlisted merchant authorization: rejected in simulation
  (contract panics `merchant not allowlisted`).

Full record: `soroban-result.json`. Source: `contracts/policy-anchor/`
(soroban-sdk 30, wasm32v1-none, ~3.3 KB wasm).

## What it does

- `initialize(owner, daily_limit)` — owner anchors the policy.
- `set_merchant(merchant, allowed)` / `set_daily_limit(limit)` — owner-only.
- `authorize_spend(agent, merchant, amount, day)` — agent-authenticated;
  enforces allowlist + daily cap in contract storage, records the spend,
  emits a `spend` event. Rejection panics, so a denied authorization can
  never be recorded as approved.
- `spent(day)`, `daily_limit()`, `is_merchant(merchant)` — public views,
  so anyone can audit the policy and the day's authorized total on-chain.

## Honest scope

This is a **policy anchor**, not yet a full Soroban smart account. The
payment itself still settles through the classic multisig account, where
the firewall co-signer enforces the richer off-chain policy (injection
signals, purpose, velocity, owner queue). The contract makes the core
limits — daily cap and merchant allowlist — independently verifiable and
enforceable on-chain.

Migration path to a full smart account:

1. Custom account contract implementing `__check_auth` with the same
   policy state (limits, allowlist, spent-per-day) checked inside auth.
2. Session keys for the agent scoped by amount/merchant/expiry, owner
   key for policy changes and borderline approvals.
3. SAC token transfers (XLM/USDC) authorized by the account contract
   directly, retiring the classic multisig co-signer.

## Rebuild / redeploy

```bash
# stellar-cli v30+, rust with wasm32v1-none target
cd contracts/policy-anchor
stellar contract build
stellar contract deploy \
  --wasm target/wasm32v1-none/release/orbit_guard_policy_anchor.wasm \
  --source <funded-testnet-key> --network testnet
```

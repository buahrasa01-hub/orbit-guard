# Orbit Guard smart account (Soroban custom account)

Session-key smart account for an AI agent. The owner anchors a spend
policy in the account contract itself; `__check_auth`
(`CustomAccountInterface`) enforces it on every authorization the
agent key signs, before any funds move:

- ed25519 signature over the host signature payload must verify
  against the stored agent session public key;
- session must not be expired (`expiry`, unix seconds);
- every authorized context must be `transfer(from, to, amount)` on
  the one configured token contract (SAC), `from == this account`;
- `to` must be on the owner-managed merchant allowlist;
- `0 < amount <= per_tx_cap`, and the UTC-day total (ledger
  timestamp / 86_400, recorded in persistent storage inside
  `__check_auth`) must stay within `daily_cap`.

Anything else — other contracts/functions, contract creation,
unknown merchants, over-cap amounts, expired session, wrong key —
is rejected in auth. The owner (classic Stellar account) manages
allowlist, caps, expiry, and agent-key rotation/revocation
(`set_merchant`, `set_caps`, `set_expiry`, `set_agent_pubkey`).

This is the full smart-account step the PolicyAnchor
(`contracts/policy-anchor/`) pointed at: policy enforcement moves
from a co-signer/anchor into the account's own authorization.

## Build & test

```bash
cd contracts/smart-account
cargo test                       # unit tests (__check_auth contexts)
stellar contract build           # wasm32v1-none release wasm
```

## Testnet proof

```bash
# from repo root; throwaway friendbot keys, secrets only in /tmp
node contracts/smart-account/scripts/proof.mjs
```

Deploys to testnet (constructor initializes owner/agent/token/caps/
expiry), allowlists a merchant, funds the account with 100 SAC XLM,
then proves: valid agent-signed transfer succeeds; over-per-tx-cap,
unknown-merchant, wrong-signature, and over-daily-cap transfers are
rejected in `__check_auth` (enforce-mode simulation, plus FAILED
on-chain tx hashes where the footprint allows submission). Results
land in `smart-account-result.json` at the repo root.

If POSTs to Stellar RPC hang through your egress proxy, route via a
local proxy: `ALL_PROXY=http://127.0.0.1:8899
https_proxy=http://127.0.0.1:8899 http_proxy=http://127.0.0.1:8899
NODE_USE_ENV_PROXY=1 node contracts/smart-account/scripts/proof.mjs`.

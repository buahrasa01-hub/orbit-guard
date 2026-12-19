# Orbit Guard — mainnet readiness

Status: **NOT deployed to mainnet.** This document is the readiness plan,
cost estimate, and security checklist for a future mainnet launch. Nothing
here authorizes spending real funds; mainnet deployment needs a separate,
explicit owner decision after every gate below is checked.

Public static dashboard (testnet v3 proof):
https://orbit-guard-buahrasa01.vercel.app/

## What is already proven (testnet v3, 19 Dec 2026)

Evidence: `demo-result.json`, `soroban-result.json`, `docs/SOROBAN.md`.

- Agent account armed as 2-of-2 multisig (agent key weight 1 + firewall
  co-signer weight 1, medium threshold 2). Arming tx
  `b4391e0c9538e630bc20bf19af91db6fa2d90933e2395fa6a4d22c9c72da26a3`.
- Co-signed XLM payment settled:
  `01d17e7bc53c3b38207f32ee1fb7fcbc415acbce4a0552a30884d597d8fa6201`.
- Co-signed USDC payment settled (trustlines + DEX buy first):
  `3db0df80dc288bd95e85c4bd887f673f8c85e5bc601a1e23296cb8bc30ec526a`.
- Agent-only XLM and USDC payments rejected by the network (threshold not
  met). Fake-issuer USDC rejected on-chain (`op_no_trust`) even when
  force-signed.
- Eight policy scenarios behave as designed (approve / owner queue / block
  with reason codes); audit log is sha256 hash-chained.
- Soroban PolicyAnchor live on testnet at
  `CDUQC6XNJYBK3CUJSC2UFW5JGKBGMLPEYT3D6RKPUVNMTCLGCOAXI47I`
  (deploy `b49baf91295da9834be215aa1e43a3c07753ff00bba387d1ca01e7454f5538a0`,
  authorize_spend `0d6802c828024d8bc195b56778a054140393a2947c947b334f116dcc376a04c6`);
  over-limit and non-allowlisted authorizations rejected.

## What is NOT mainnet-ready yet

These gaps must close before real funds move:

1. **Key custody.** Testnet keys are throwaway. Mainnet needs: agent key in
   the agent runtime only; firewall co-signer key in a signer service
   (KMS/HSM or at minimum an isolated host with encrypted-at-rest key,
   never in the repo, env files in plaintext, or the dashboard host);
   owner key offline/hardware. Loss of the firewall key with a 2-of-2
   threshold means the agent account is frozen until thresholds are
   changed — and changing thresholds itself needs the high threshold, so
   plan the recovery signer set *before* arming (see checklist).
2. **Dashboard/API authentication.** `src/server.js` currently has no auth:
   anyone who can reach it can evaluate payments and approve/reject the
   owner queue. On mainnet the queue-approval and policy endpoints must
   require owner authentication, TLS, and rate limiting. The public
   Vercel page is a static proof snapshot only and holds no keys — keep it
   that way; never put the signer or queue API on the public static host.
3. **Persistence.** Policy history, audit log, and approval queue are
   in-memory. A restart resets daily-spend accounting and the queue.
   Mainnet needs durable storage, with daily totals reconciled against
   on-chain history (Horizon/RPC) at startup so a restart cannot reset
   the daily cap.
4. **Full-envelope verification.** The firewall must verify the *entire*
   transaction it co-signs — operation types (only whitelisted payment
   ops; reject set-options, account-merge, claimable-balance, path-payment
   surprises, etc.), source account, fee payer and fee cap, sequence,
   time bounds, memo — not just the agent's stated intent. Anything
   unrecognized is not co-signed.
5. **Network configuration.** Switch passphrase, Horizon/RPC endpoints,
   and asset issuers to mainnet values; remove Friendbot funding paths;
   fail closed if the configured network does not match the signing
   network. Mainnet USDC issuer (Circle):
   `GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN`
   (verify against Circle's published list and circle.com stellar.toml at
   deploy time — never trust this file alone).
6. **Policy values.** Demo limits (25 XLM/tx, 60/day, queue above 15,
   USDC 50/tx, 100/day, placeholder merchant) are demo numbers. Set real
   per-merchant caps, time windows, and velocity limits from the actual
   spend profile; start far below the intended steady state.
7. **Soroban operations.** PolicyAnchor is a policy anchor, not a smart
   account. On mainnet it additionally needs a TTL/rent plan (persistent
   and instance entries archive when TTL expires; extend before expiry),
   an owner-key procedure for `set_merchant`/`set_daily_limit`, and a
   decision on contract upgrade/admin rights.
8. **Monitoring and incident response.** Alerts on co-sign requests,
   blocks, queue age, signer-service health, account balance vs. minimum
   reserve, and Soroban TTL. A documented kill switch: owner raises
   thresholds / removes the agent signer / drains to a cold account.

## Deployment steps (when approved)

1. Freeze policy config; record exact limits, merchants, issuers.
2. Generate mainnet keypairs in their final custody locations (agent,
   firewall signer, owner/recovery). Back up per custody policy; never
   paste secrets into chat, tickets, or the repo.
3. Fund accounts with the reserves + float below. Create USDC trustline
   on the agent account (mainnet Circle issuer, verified as above).
4. Simulate every setup transaction first; check decoded intent
   (accounts, thresholds, weights) before signing.
5. Arm multisig: add firewall signer (weight 1), set thresholds
   (low/medium/high) per the recovery design — do not set master weight
   to 0 without a tested recovery path; a wrong threshold set can lock
   the account permanently.
6. Verify on Horizon: signers, thresholds, balances, subentry count.
   Prove agent-only payment is rejected (simulate; a real failed
   submission still pays its fee).
7. Deploy PolicyAnchor to mainnet Soroban (upload wasm → create →
   initialize → set merchants), simulating each step for the exact
   resource fee + rent before signing. Record contract id and tx hashes
   in a `mainnet-result.json` (public data only).
8. Canary: tiny real payments (e.g. 0.1 XLM, then smallest USDC amount)
   through approve, queue, and block paths. Reconcile audit log vs.
   on-chain results.
9. Ramp limits gradually over days, watching alerts; only then raise to
   steady-state policy.

## Cost estimate (XLM)

Network parameters at writing (re-read live values before deploying —
base reserve and fees are validator-set and can change): one base
reserve = 0.5 XLM; bare account minimum = 1 XLM; each subentry
(trustline, extra signer, offer, data entry) adds 0.5 XLM locked.
Classic inclusion fee floor = 100 stroops = 0.00001 XLM per operation,
higher under surge pricing. Soroban transactions pay resource fee +
rent + inclusion fee, priced by simulation.

| Item | Locked (reserve) | Fees (est.) |
| --- | ---: | ---: |
| Agent account (base) | 1.0 | — |
| Firewall signer subentry on agent account | 0.5 | — |
| Agent USDC trustline | 0.5 | — |
| Owner/recovery account (if new) | 1.0 | — |
| Firewall co-signer account (optional; signer key alone needs no funded account) | 0–1.0 | — |
| Setup transactions (create, trustline, arm multisig, ~6 tx) | — | < 0.001, budget 0.1 for surge |
| PolicyAnchor deploy + initialize + set_merchant (wasm ~3.3 KB) | — | order 0.01–0.5, exact figure only from mainnet simulation |
| Soroban rent / TTL extensions (small entries) | — | recurring, small; budget and automate before expiry |
| Per co-signed payment | — | 0.00001+ (classic), paid by source account |

- **Locked reserves: ~2.0 XLM** (agent with signer + USDC trustline),
  ~3.0 XLM including a fresh owner account. Reserves are locked, not
  spent; they are released if subentries are removed.
- **Fees: negligible for classic ops; Soroban deploy is the only
  non-trivial fee** and must be quoted by simulation at deploy time —
  the range above is an estimate, not a quote (UNVERIFIED until
  simulated against mainnet).
- **Recommended operational allocation: 10 XLM** to cover locked
  reserves, surge-fee buffer, Soroban deploy + first year of TTL
  extensions, and canary payments — *excluding* payment float.
- **Payment float is working capital, not cost:** fund the agent account
  only up to the policy's daily caps (demo policy: 60 XLM/day and
  100 USDC/day), refilled on a schedule, so worst-case loss is bounded
  by float + caps, not by the owner's whole balance.
- Merchant-side costs (their account/trustline reserves) are the
  merchant's, not Orbit Guard's.

## Risks

- **Lockout:** wrong thresholds/weights, or lost firewall/owner keys in
  a 2-of-2 setup, can freeze funds permanently. Highest-severity
  operational risk; mitigated by recovery signer design + canary.
- **Signer compromise:** whoever holds the firewall key plus the agent
  key can spend up to the float. The agent key alone cannot move funds;
  the firewall key alone cannot either — both must be compromised, but
  the signer service is the highest-value target and must be hardened
  and monitored accordingly.
- **Policy bypass:** any operation type or envelope field the firewall
  does not check is a hole (see gap 4). Prompt injection is mitigated,
  not solved: purpose/memo screening is heuristic, so caps, allowlist,
  and the owner queue are the real bounds on loss.
- **Availability:** firewall signer down = agent cannot pay (by design).
  Queue approvals need an owner who actually responds; stale queue
  entries must expire, not execute late.
- **Asset/issuer risk:** fake-issuer stablecoins (blocked by issuer
  pinning), issuer freeze/clawback flags on real USDC, DEX slippage if
  buying USDC on-chain.
- **Soroban archival:** expired TTL archives contract/instance entries;
  authorization then fails until restored/extended. Automate TTL checks.
- **Fee/reserve changes:** validator votes can change base reserve and
  fee rates; keep balance headroom above the minimum.
- **Compliance:** real-money agent payments may trigger KYC/AML, tax,
  and consumer-protection duties depending on jurisdiction and use;
  get advice before operating for third parties.

## Security checklist (all must pass before mainnet funds)

- [ ] Recovery design tested on testnet: lost agent key, lost firewall
      key, lost owner key — each recoverable or explicitly accepted.
- [ ] Thresholds/weights reviewed by a second person; master weight
      never 0 without tested recovery.
- [ ] Firewall key in KMS/HSM or isolated signer host; no secrets in
      repo, dashboard, static site, or chat; key rotation procedure
      written.
- [ ] Dashboard/queue API: owner auth, TLS, rate limits; public static
      page contains proof data only, no keys, no live API.
- [ ] Firewall verifies full tx envelope; op-type allowlist; fee cap;
      time bounds; unknown fields fail closed.
- [ ] Durable audit/queue/history storage; startup reconciliation of
      daily spend against on-chain data; audit chain verification job.
- [ ] Mainnet issuers verified from issuer's own published source at
      deploy time; network passphrase pinned and asserted in code.
- [ ] Every setup/deploy tx simulated and decoded before signing;
      Soroban resource fee + rent quoted from mainnet simulation.
- [ ] Canary payments through approve/queue/block paths reconciled
      on-chain before limits are raised.
- [ ] Alerts live: co-sign requests, blocks, queue age, signer health,
      reserve headroom, Soroban TTL; kill-switch procedure rehearsed.
- [ ] Float bounded by policy caps; refill schedule defined; worst-case
      loss figure written down and accepted by owner.
- [ ] `mainnet-result.json` recorded (public ids/hashes only) and this
      file updated with actual contract id, accounts, and costs.

## References

- Stellar lumens / base reserve:
  https://developers.stellar.org/docs/learn/fundamentals/lumens
- Fees, resource limits, metering:
  https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering
- Soroban state archival:
  https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/state-archival
- Circle USDC contract addresses:
  https://developers.circle.com/stablecoins/usdc-contract-addresses

# Orbit Guard — judge run instructions

One command demo (Stellar testnet, no secrets, no env vars needed):

```bash
npm ci && npm run demo
```

Tests (168, offline):

```bash
npm ci && npm test
```

Dashboard: `npm start` then http://localhost:8787 — live copy at
https://orbit-guard-buahrasa01.vercel.app/

Proof: `demo-result.json`, `smart-account-result.json`, `soroban-result.json`;
verify hashes at https://stellar.expert/explorer/testnet/
Video: `docs/demo-v6.mp4` (96s narrated). Honest status: testnet only,
mainnet readiness in `docs/MAINNET.md`, CI status in `docs/CI.md`.

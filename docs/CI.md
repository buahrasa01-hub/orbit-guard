# CI

Local CI (proven): `npm ci && npm test` — 168 tests.

GitHub Actions workflow is written at `.github/workflows/ci.yml`
(checkout, setup-node 20, npm ci, npm test) but cannot be pushed with
the current token, which lacks the `workflow` scope; `.github/` is
gitignored until a workflow-scoped token is available. No CI badge is
claimed until Actions actually runs green.

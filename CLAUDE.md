# CLAUDE.md

Repository for DevMoto identity (Keycloak). Read README.md, then shop_docs ADR-0019, then
docs/operations.md.

Non-negotiables:
- No secret values anywhere in this repo: realm files reference `$(env:NAME)` only (realmcheck enforces).
- Never put users, passkeys, group membership or realm keys in `config/realms` (identity data lives only in PostgreSQL).
- Change `config/realms/staging` and `config/realms/prod` together; `make verify` must pass.
- For image or Keycloak-version changes, `make images && scripts/local-smoke.sh` must pass.
- Never apply infrastructure, push images or merge a promotion; prepare it and hand it to the owner.
- Production promotion only after `make verify-postdeploy` passed against staging.

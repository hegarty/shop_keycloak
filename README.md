# shop_keycloak

DevMoto authentication with upstream Keycloak: realm configuration as code, the two
container images, and the Go post-deploy verification suite. Architecture and the
reasons behind it are in
[shop_docs ADR-0019](https://github.com/hegarty/shop_docs/blob/main/docs/adr/0019-keycloak-identity-provider.md).

| Environment | Issuer | App |
|---|---|---|
| production | `https://auth.devmoto.us/realms/devmoto` | `https://app.devmoto.us` |
| staging | `https://auth.staging.devmoto.us/realms/devmoto` | `https://app.staging.devmoto.us` |

Invite-only and passkey-only. Administrators use separate master-realm identities with
hardware security keys. There is no public registration; enabling it is a reviewed
configuration change.

## What lives where

| Repository | Responsibility |
|---|---|
| **shop_keycloak** (this) | `config/realms/<env>/` (desired realm state), `image/` (Keycloak + reconciler), `cmd/kc-launch` (Secrets Manager → environment, then exec), `cmd/fixture`, `tests/postdeploy/`, runbooks |
| `eks-prod-gitops` | `apps/keycloak/{base,prod,staging}`, `apps/devmoto-staging`: manifests and pinned digests |
| `eks-prod` | `workloads/identity/`: ALB/ACM/DNS edge, SES, secret shells, Pod Identity, ECR, CI roles; DB and secret scripts |
| `shop_product_portfolio` | the app's OIDC sign-in (its ADR 0008) |

## Layout
```
config/realms/{prod,staging}/  10-devmoto.yaml (the DevMoto realm), 90-master.yaml (administration)
image/keycloak/Containerfile   optimized upstream Keycloak 26.8.2 (digest-pinned) + RDS CA + kc-launch
image/reconciler/Containerfile keycloak-config-cli 6.6.0-26.8.1 (digest-pinned) + config/realms + kc-launch
cmd/kc-launch                  resolves KC_LAUNCH_SECRETS ("ENV=secret-id#field") and execs the real process
cmd/fixture                    provisions the staging post-deploy fixture passkey
internal/realmcheck            security invariants of config/realms (run by make verify)
internal/redact                credential redaction for the suite's logs and artifacts
tests/postdeploy               make verify-postdeploy / verify-postdeploy-persistence
scripts/local-smoke.sh         two-node Keycloak + Postgres + reconciler, locally (Docker)
docs/                          operations, verification, fargate-migration, physical-device-checks
```

## How configuration is applied
1. **Change:** edit `config/realms/staging/*.yaml` **and** `config/realms/prod/*.yaml`.
   They must stay identical apart from hostnames and the staging-only clients, and
   `TestStagingMatchesProduction` fails otherwise.
2. **Check locally:**
   - `make verify` runs the realm invariants: invite-only, passkey-only flows, PKCE S256
     and exact URIs on every client, no secrets in the YAML, no users or keys in desired
     state, hardware keys for admins, and the reconciler's admin-API scopes;
   - `make images && scripts/local-smoke.sh` applies the change to a real two-node
     Keycloak, three times, and checks keys and client IDs don't change.
3. **Review and release:** review the PR. Reviewers read the YAML diff, which is the
   whole change. Merging publishes the reconciler image, and its digest *is* the
   configuration revision.
4. **Promote:** pin that digest in `eks-prod-gitops` for staging, run `make
   verify-postdeploy`, then pin it for production (docs/operations.md, "Promotion").
5. **Apply:** the reconciler Job (keycloak-config-cli) applies the configuration with
   remote state, so it only deletes what it created. It never touches users, passkeys,
   group membership or realm signing keys. Drift made in the console is reverted on the
   next run.

## Commands
```bash
make verify                                     # unit + realm invariants (no network)
make images                                     # both images, locally
scripts/local-smoke.sh                          # real Keycloak, two nodes, three reconcile runs
make verify-postdeploy                          # against deployed staging (docs/verification.md)
make verify-postdeploy-persistence PHASE=capture|verify
make fixture                                    # provision/rotate the staging fixture
```

## Pins
| Component | Pin |
|---|---|
| Keycloak | `quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c2…ec43` (PostgreSQL 14–18 supported) |
| keycloak-config-cli | `adorsys/keycloak-config-cli:6.6.0-26.8.1@sha256:1fafe082…92f2` |
| Go builder | `golang:1.26.10-bookworm@sha256:5de7c99e…a473` |
| RDS CA bundle | `global-bundle.pem` sha256 `90a6f1a7…f21b` |

Bump Keycloak and keycloak-config-cli together. Run `scripts/local-smoke.sh`, then go
through staging.

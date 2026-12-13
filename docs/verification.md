# Post-deploy verification

`tests/postdeploy/` checks a **deployed** environment from the outside, the way a
user's phone or laptop reaches it. It is written in Go (`testing`, go-rod for the
browser, coreos/go-oidc for token validation).

| Target | When | What |
|---|---|---|
| `make verify-postdeploy` | After every staging rollout is Ready, **before** promoting to production | The five required checks below |
| `make verify-postdeploy-persistence PHASE=capture` / `PHASE=verify` | Around an infrastructure lifecycle change (rolling restart, runtime teardown and rebuild, `eks-lifecycle down`/`up`, Fargate cutover rehearsal) | The same passkey still signs in, with the same issuer, subject and permissions |

Both are `go test -count=1` (never cached). Exit code is non-zero if any required
check fails, or if any input or fixture is missing. Missing inputs fail with exit 2
before any check runs.

## The checks

| # | Check (subtest names) | Fails when |
|---|---|---|
| 1 | `1_discovery_and_signing_keys/`: `metadata_https_and_exact_issuer`, `pkce_s256_and_code_flow_advertised`, `jwks_served`, `real_id_token_key_resolves_via_jwks` | issuer is not byte-for-byte `PD_ISSUER`; an endpoint is not https under the issuer; S256 or `code` is not advertised; the `kid` of a **real** ID token (from check 3's flow) is not in the JWKS, or its signature does not verify against it |
| 2 | `2_passkey_sign_in` | the app's real login (protected route → Keycloak, `client_id=devmoto-app`, `code_challenge_method=S256`, state, nonce, exact `redirect_uri` → passkey ceremony with the fixture → back to the route) doesn't complete; `/auth/me` is not the fixture's issuer, subject and roles; the session cookie is not `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` and host-only |
| 3 | `3_oidc_validation/`: `signature_issuer_audience_expiry_verified`, `nonce_and_subject`, `rejects_tampered_wrong_audience_and_expired` | Authorization Code + PKCE S256 with the dedicated **devmoto-verify** client (loopback redirect) gives an ID token that fails go-oidc verification, has the wrong iss, aud, azp, exp window, nonce or sub, or if a tampered signature, wrong audience or post-expiry token *would* verify |
| 4 | `4_app_access_and_logout/`: `anonymous_denied`, `fixture_allowed_route`, `fixture_denied_route_outside_permissions`, `logout_revokes_session` | an anonymous request gets 200 or isn't sent to `/auth/login`; the fixture can't GET `PD_ALLOWED_PATH` (200) or *can* GET `PD_DENIED_PATH` (want 403); after the app's own logout, the old cookie still works, or Keycloak signs the browser back in without the passkey |
| 5 | `5_public_exposure/`: `public_discovery_and_login_page`, `self_registration_disabled`, `admin_and_management_paths_not_public`, `management_ports_closed`, `plain_http_redirects_to_https` | public discovery or login fails; the login page links to registration, or the registration endpoint serves a form; any of `PD_DENIED_AUTH_PATHS` (GET and POST) isn't the ALB's fixed 404; 9000, 8080 or 8443 accept TCP; `http://` isn't a permanent redirect to https |
| – | `cleanup_test_sessions` | the verification client's Keycloak session couldn't be ended (check 4 already logged out the app session) |

Retries happen only in the readiness wait (`PD_READY_TIMEOUT`, discovery and the app's
`/healthz`). Every check after that gets exactly one attempt, with bounded timeouts. TLS
uses the system roots with hostname verification. There is no `InsecureSkipVerify`
anywhere.

## Inputs

Environment variables. Defaults match the staging deployment in `eks-prod-gitops`.

| Variable | Required | Default / example |
|---|---|---|
| `PD_ISSUER` | yes | `https://auth.staging.devmoto.us/realms/devmoto` |
| `PD_APP_URL` | yes | `https://app.staging.devmoto.us` |
| `PD_FIXTURE_SECRET_ID` *or* `PD_FIXTURE_FILE` | yes | `keycloak/staging/verify-fixture` / a mode-600 JSON file |
| `PD_VERIFY_CREDENTIALS_SECRET_ID` *or* `PD_VERIFY_CREDENTIALS_FILE` | yes | `keycloak/staging/clients/devmoto-verify` (`{"client_secret": …}`) |
| `PD_APP_CLIENT_ID`, `PD_VERIFY_CLIENT_ID` | | `devmoto-app`, `devmoto-verify` |
| `PD_VERIFY_REDIRECT_URI` | | `http://127.0.0.1:53682/callback` (must match the client) |
| `PD_ALLOWED_PATH`, `PD_DENIED_PATH` | | `/catalog` (viewer may), `/skus/new` (needs `sku_reserver`) |
| `PD_IDENTITY_PATH`, `PD_LOGOUT_PATH`, `PD_LOGGED_OUT_PATH`, `PD_SESSION_COOKIE` | | `/auth/me`, `/logout`, `/auth/logged-out`, `__Host-pp_session` |
| `PD_DENIED_AUTH_PATHS` | | `/admin/`, `/admin/master/console/`, `/admin/realms/devmoto/users`, `/realms/master/…`, `/metrics`, `/health`, `/health/ready`, `/health/live`, `/q/health` |
| `PD_EDGE_DENY_BODY` | | `Not Found` (the ALB's fixed response) |
| `PD_CLOSED_PORTS` | | `9000,8080,8443` |
| `PD_READY_TIMEOUT`, `PD_HTTP_TIMEOUT`, `PD_STEP_TIMEOUT` | | `5m`, `15s`, `45s` |
| `PD_PASSKEY_BUTTON` | | `#authenticateWebAuthnButton` (Keycloak 26 login theme) |
| `PD_HEADLESS`, `PD_BROWSER_BIN` | | `true`; empty = rod downloads its pinned Chromium |
| `PD_ARTIFACTS_DIR` | | `artifacts` (redacted `postdeploy-report.json`) |
| `PD_PERSISTENCE_SNAPSHOT` | | `persistence-snapshot.json` (persistence target only) |
| `PD_ENV` | | label in the report |

**Safety:** the suite refuses any issuer whose host doesn't contain `staging`, unless
`PD_ALLOW_NON_STAGING=1` (for a dedicated non-production environment only). Fixtures
exist only in staging.

## Fixture

One dedicated staging user, `pd-fixture`, in group `devmoto-viewers` (role `viewer`),
with exactly one passkey. Its private key is stored as JSON in Secrets Manager
`keycloak/staging/verify-fixture`:

```json
{"username":"pd-fixture","subject":"<keycloak user id>","rp_id":"auth.staging.devmoto.us",
 "credential_id":"<base64url>","private_key":"<base64 PKCS#8 P-256>","user_handle":"<base64url>",
 "expected_roles":["viewer"],"provisioned_at":"…"}
```

It is a software key held by a Chrome virtual authenticator, not anyone's real passkey.
It is only readable by the operator and by the CI role
`github-shop-keycloak-verify-staging`.

**Provisioning (once, and after a staging database restore).** This uses only
documented Keycloak features:

```bash
kubectl -n keycloak-staging port-forward svc/keycloak-http 18080:8080 &
make fixture      # = go run ./cmd/fixture -issuer https://auth.staging.devmoto.us/realms/devmoto
```

`cmd/fixture` then does the following:

1. Using the staging reconciler client via the port-forward, it creates or reuses
   `pd-fixture`. Reusing keeps the subject stable across rotations. The `devmoto` user
   profile requires email, first and last name, so the fixture has the reserved,
   undeliverable address `pd-fixture@devmoto.invalid` (marked verified).
2. It adds the user to `devmoto-viewers`, deletes any old passkey, and sets a random
   one-time password.
3. It temporarily enables the staging-only `devmoto-fixture-enroll` client (browser
   flow override: password form) and signs in through the public hostname with
   `kc_action=webauthn-register-passwordless`. Keycloak's real registration ceremony
   creates the passkey in a virtual authenticator, and the tool exports it.
4. It writes the fixture JSON to Secrets Manager.
5. It **always**, including on failure, deletes the one-time password and disables the
   enrollment client. The next reconcile run disables that client as well.

**Reuse across deployments.** The passkey lives in the staging database, so it survives
every redeploy and rebuild. Each run loads the same private key into a fresh virtual
authenticator with a **signature counter of the current Unix time**. Keycloak rejects a
counter that doesn't increase, and time only increases, so the same key works on every
run without writing anything back. Rotate with `make fixture` (same subject, new key).

## Running it

**Browser dependencies.** go-rod downloads the Chromium revision pinned by its module
version into `~/.cache/rod` on first use. Alternatively, point `PD_BROWSER_BIN` at a local
Chrome or Chromium 120+ (it needs the CDP `WebAuthn` domain). On Linux CI the usual
headless-Chrome libraries are needed (`libnss3`, `libatk-bridge2.0-0`, `libgbm1`,
`libxkbcommon0`, `libasound2`), and GitHub's `ubuntu-24.04-arm` and `ubuntu-latest`
runners have them. Port 53682 must be free on the machine running the suite: it is the
verification client's loopback redirect.

**Locally**, with AWS credentials that can read the two staging secrets:

```bash
eval "$(aws configure export-credentials --profile tsh-eks-prod --format env)"
export PD_ENV=staging \
  PD_ISSUER=https://auth.staging.devmoto.us/realms/devmoto PD_APP_URL=https://app.staging.devmoto.us \
  PD_FIXTURE_SECRET_ID=keycloak/staging/verify-fixture \
  PD_VERIFY_CREDENTIALS_SECRET_ID=keycloak/staging/clients/devmoto-verify
make verify-postdeploy
```

**CI** uses `.github/workflows/postdeploy-staging.yml`: `workflow_dispatch` on `main`, in
GitHub environment `staging`, with AWS access through GitHub OIDC (role
`github-shop-keycloak-verify-staging`, read-only on the two secrets). Run it after the
staging promotion PR is merged and Flux reports the Kustomizations Ready at that
revision:

```bash
kubectl -n flux-system get kustomization keycloak-staging devmoto-staging   # READY True, REVISION = merge commit
gh workflow run postdeploy-staging.yml -f mode=postdeploy
```

Link the green run in the production promotion PR (docs/operations.md, "Promotion").

## Redaction

Everything logged or written goes through `internal/redact`, which masks:

- JWTs and Bearer/Basic values;
- `code`, `state`, `nonce`, `code_verifier`, `session_state`, `id_token_hint` and
  similar parameters;
- cookie values and `Set-Cookie` headers;
- client secrets, PEM blocks and the fixture's key fields.

Every secret value the suite handles is also registered and masked verbatim. The report
artifact holds check names, pass/fail and durations only.

### Sample result (redacted, as printed)

This is the expected shape, not a recorded run. No staging environment exists yet.

```
=== RUN   TestPostdeploy
    harness.go:153: ready: https://auth.staging.devmoto.us/realms/devmoto/.well-known/openid-configuration (attempt 1)
    harness.go:153: ready: https://app.staging.devmoto.us/healthz (attempt 1)
=== RUN   TestPostdeploy/1_discovery_and_signing_keys/jwks_served
    postdeploy_test.go:131: JWKS signing key ids: [Xq3…]
=== RUN   TestPostdeploy/1_discovery_and_signing_keys/real_id_token_key_resolves_via_jwks
    postdeploy_test.go:149: ID token signed with kid=Xq3… alg=RS256
=== RUN   TestPostdeploy/2_passkey_sign_in
    postdeploy_test.go:173: signed in as subject 6f1c…abcd with roles [viewer]; cookie __Host-pp_session Secure HttpOnly SameSite=Lax
=== RUN   TestPostdeploy/5_public_exposure/self_registration_disabled
    postdeploy_test.go:305: registrations endpoint answered 400 without a registration form
--- PASS: TestPostdeploy (21.84s)

==== post-deploy verification summary ====
PASS TestPostdeploy/1_discovery_and_signing_keys/metadata_https_and_exact_issuer     0.21s
PASS TestPostdeploy/1_discovery_and_signing_keys/real_id_token_key_resolves_via_jwks 6.02s
PASS TestPostdeploy/2_passkey_sign_in                                               4.77s
PASS TestPostdeploy/3_oidc_validation/rejects_tampered_wrong_audience_and_expired    0.05s
PASS TestPostdeploy/4_app_access_and_logout/logout_revokes_session                  3.40s
PASS TestPostdeploy/5_public_exposure/admin_and_management_paths_not_public         1.92s
…
==== 22 passed, 0 failed (exit 0) ====
```

A run with no inputs (this one was actually run on 2026-12-08):

```
postdeploy: configuration incomplete:
  - PD_ISSUER is required
  - PD_APP_URL is required
  - missing fixture: set PD_FIXTURE_SECRET_ID (Secrets Manager) or PD_FIXTURE_FILE (local, mode 600)
  - missing verification client secret: set PD_VERIFY_CREDENTIALS_SECRET_ID (Secrets Manager) or PD_VERIFY_CREDENTIALS_FILE (local, mode 600)
FAIL	github.com/hegarty/shop_keycloak/tests/postdeploy
```

## Physical devices

Automated checks use a virtual authenticator. Real phones and laptops are recorded
separately in [physical-device-checks.md](physical-device-checks.md).

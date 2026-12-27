# Operations runbook: DevMoto Keycloak

Architecture and the reasons behind it: shop_docs ADR-0019. Every command that changes
AWS, GitHub or the cluster is run **by a person, after review**. Nothing here runs
end-to-end automatically.

| | Production | Staging |
|---|---|---|
| Issuer | `https://auth.devmoto.us/realms/devmoto` | `https://auth.staging.devmoto.us/realms/devmoto` |
| App | `https://app.devmoto.us` (namespace `commerce-intel`) | `https://app.staging.devmoto.us` (namespace `devmoto-staging`) |
| Keycloak namespace (`<namespace>` below) | `keycloak` | `keycloak-staging` |
| Database (RDS `commerce-intel`) | `keycloak` / role `keycloak` | `keycloak_staging` / role `keycloak_staging`; app `portfolio_staging` |
| Secrets | `keycloak/prod/*` | `keycloak/staging/*`, `devmoto/staging/*` |
| GitOps | `eks-prod-gitops/apps/keycloak/prod` | `apps/keycloak/staging`, `apps/devmoto-staging` |
| ALB target groups | `kc-prod`, `app-prod` | `kc-staging`, `app-staging` |

**Where state lives.** Identity data is only in PostgreSQL. Secrets are only in Secrets
Manager. The public hostname, certificate and ALB are only in Terraform
(`eks-prod/us-east-1/workloads/identity/edge`). The Kubernetes runtime holds nothing
durable.

---

## 1. First bring-up (staging first, then production)

**Prerequisites** (blockers as of 2026-12-08; see the ADR):

- `hegarty/shop_keycloak` exists on GitHub, and its repo ID is filled into
  `eks-prod/.../identity/github_{push,verify}`.
- The terraform module tags exist (step 1 below).
- SES production access is requested.
- You can edit the `devmoto.us` zone in the management account (step 3a).

```bash
eval "$(aws configure export-credentials --profile tsh-eks-prod --format env)"; export AWS_REGION=us-east-1
```

1. **Terraform modules:** in `hegarty/terraform`, merge, then run
   `make release MODULE=edge/public_alb VERSION=1.0.0`, and the same for
   `ses/domain_identity`, `networking/sg_ingress_rules` and `acm/dns_certificate`.
2. **Database suitability (read-only):** run `eks-prod/scripts/keycloak/rds-preflight.sh`.
   Stop on any FAIL. Review WARNs against ADR-0019's trade-offs.
3a. **DNS records (once, by hand).** `devmoto.us` is in the management account
    (907815944224, zone `Z01087331AJV5PD2TAFOC`); nothing in eks-prod writes to it. Add
    records in the Route 53 console or with `AWS_PROFILE=tsh-root aws route53
    change-resource-record-sets`. None of them touch the apex, so Shopify and Google
    Workspace are unaffected.
    1. Apply the certificate alone (`./eks-lifecycle up --only
       us-east-1/workloads/identity/certificate`, after `plan up`), then list what to add:
       ```bash
       cd eks-prod/us-east-1/workloads/identity/certificate && terragrunt output -json validation_records
       ```
       Add each entry as a **CNAME** (TTL 300) and **leave it in place**, because ACM
       renews against it. Expect four records, `_<hash>.auth.devmoto.us` and so on. Wait for
       `aws acm describe-certificate --certificate-arn "$(terragrunt output -raw certificate_arn)"
       --query Certificate.Status` to show `ISSUED`, usually within minutes.
    2. Apply `edge` and `ses` (step 3 does this). `edge` waits up to 15 minutes for
       the certificate, and fails cleanly if it isn't issued yet. Then:
       ```bash
       cd ../edge && terragrunt output -json dns_records    # 4 hostnames -> ALB
       cd ../ses  && terragrunt output -json dns_records    # 3 DKIM CNAMEs, MX + TXT on mail.auth.devmoto.us
       ```
       For each hostname (`auth.`, `app.`, `auth.staging.`, `app.staging.devmoto.us`),
       add **either** a CNAME (TTL 300) whose value is the ALB DNS name
       (`devmoto-edge-<id>.us-east-1.elb.amazonaws.com`), **or** an alias A record
       targeting that DNS name in alias hosted zone `Z35SXDOTRQ7X7K` (the us-east-1 ALB
       zone, also given as `alias_zone_id`). Alias A is free to query and works across
       accounts. Then add the SES records exactly as printed.
       ```bash
       for h in auth app auth.staging app.staging; do dig +short $h.devmoto.us; done
       aws sesv2 get-email-identity --email-identity auth.devmoto.us --query 'DkimAttributes.Status'   # SUCCESS
       ```
    The ALB DNS name is stable for the life of the ALB. `edge` is retained and has
    deletion protection, so these records survive cluster rebuilds and a Fargate cutover.
3. **AWS resources:** merge the `eks-prod` and `eks-lifecycle` PRs, then
   `./eks-lifecycle plan up` → review → `./eks-lifecycle up --plan <dir>`. The plan
   should show only the new `workloads/identity/*` units, the load balancer controller,
   `eks/ingress/alb_to_nodes`, and the `product_portfolio` policy change. Check:
   ```bash
   aws elbv2 describe-target-groups --names kc-staging kc-prod app-staging app-prod --query 'TargetGroups[].TargetGroupName'
   curl -sI https://auth.staging.devmoto.us/ | head -1     # 404 from the ALB (nothing routed yet)
   kubectl -n kube-system get deploy aws-load-balancer-controller
   ```
4. **Database and role:**
   `eks-prod/scripts/keycloak/db-bootstrap.sh staging`. This creates `keycloak_staging`
   and `portfolio_staging` and writes their secrets.
5. **Secrets**, using `eks-prod/scripts/keycloak/populate-secrets.sh` (`P` below):
   ```bash
   P client keycloak/staging/reconciler shop-keycloak-reconciler
   P client keycloak/staging/clients/devmoto-app
   P client keycloak/staging/clients/devmoto-verify
   P bootstrap-admin keycloak/staging/bootstrap-admin
   P session-key devmoto/staging/app-session
   eks-prod/scripts/keycloak/ses-smtp-credentials.sh staging
   ```
6. **Images:** merge to `shop_keycloak` `main`. The release job pushes
   `identity/keycloak` and `identity/keycloak-reconciler` (arm64) and prints the tags and
   digests. The `shop_product_portfolio` release, with OIDC, does the same for the app.
7. **Deploy staging, first run with the bootstrap admin.** One PR to `eks-prod-gitops`:
   - set `newTag` **and** `digest` for both images in `apps/keycloak/staging`, and for
     the app in `apps/devmoto-staging`;
   - uncomment `reconcile-bootstrap.yaml` in `apps/keycloak/staging/kustomization.yaml`;
   - add `keycloak-staging.yaml` (not yet `devmoto-staging.yaml`) to
     `clusters/eks-prod/kustomization.yaml`.

   Merge, then:
   ```bash
   kubectl -n keycloak-staging rollout status deploy/keycloak --timeout=10m
   kubectl -n keycloak-staging logs job/keycloak-config | grep -E "Importing|ran in|ERROR"
   kubectl -n flux-system get kustomization keycloak-staging
   ```
8. **Steady state.** PR: comment out `reconcile-bootstrap.yaml` again, and add
   `devmoto-staging.yaml` to the cluster kustomization. Merge. The Job re-runs with
   client credentials (`shop-keycloak-reconciler`); check its log as above.
9. **Administrators** (§4): create your hardware-key admin, verify it, then retire the
   bootstrap admin.
10. **Fixture:** `make fixture` (docs/verification.md).
11. **Verify:** `make verify-postdeploy` against staging, then the physical device checks.

**Production** repeats steps 4–9 with `prod`, but without the verify client, fixture,
staging app or session-key steps. Then promote (§2). Finally switch the production app:
include `apps/commerce-intel/components/portfolio-oidc` (see its kustomization comment
for preconditions), and only after at least one person is invited and enrolled.

---

## 2. Promotion (Keycloak version, realm configuration or app changes)

1. A PR to `shop_keycloak` changes `config/realms/{staging,prod}` (identically, apart
   from the hosts, which `realmcheck` enforces), or the image pins. CI runs `make verify`
   (realm invariants) and builds both images. Reviewers read the realm YAML diff: it *is*
   the change.
2. Merge. The release job publishes the image digests.
3. A PR to `eks-prod-gitops` updates **staging** only (`apps/keycloak/staging`, and/or
   `apps/devmoto-staging`). Merge. Flux applies it, and the changed reconciler digest
   replaces and re-runs the Job (`force: true`).
4. Wait for `kubectl -n flux-system get kustomization keycloak-staging` to show
   `READY=True` at the merge revision. Then run
   `gh workflow run postdeploy-staging.yml -f mode=postdeploy` (or
   `make verify-postdeploy` locally). For WebAuthn, flow or Keycloak-version changes,
   also do the physical device checks.
5. Only with a green run: a PR to `eks-prod-gitops` sets the **same digests** in
   `apps/keycloak/prod`. Link the run.
6. **Rollback:** revert the GitOps PR. Database caveat: a Keycloak *upgrade* migrates the
   schema forward, and Keycloak does not support running an older version on a migrated
   schema. Before a version bump in production, take a manual snapshot (§6). A failed
   upgrade is rolled back by database restore (§6), not image revert.

---

## 3. Users

### Invite a user (invite-only)
Use the admin console (private path, §4) as an admin in `devmoto-user-admins` or
`platform-admins`:

1. Realm `devmoto` → *Users* → *Add user*: username and email, *Email verified* on.
   No password.
2. *Groups* → `devmoto-viewers`, `devmoto-operators` or `devmoto-admins`; add `devmoto-finance-viewers` (costs and documents, read-only) , `devmoto-cost-reviewers` (also upload and review documents) or `devmoto-cost-approvers` (also approve invoices into costs and manage supplier relationships) for anyone who should see costs.
3. *Credentials* → *Credential reset* → action **Passkey Register**
   (`webauthn-register-passwordless`), lifespan 24 h → *Send email*.

The user opens the link on their phone or laptop and creates a passkey. Their identity
in the app is (issuer, Keycloak user ID), and it never changes.

The same steps with `kcadm.sh` (inside the pod, through the port-forward session):
`kcadm.sh create users -r devmoto …`, then
`kcadm.sh update users/<id>/execute-actions-email -r devmoto -b '["webauthn-register-passwordless"]'`.

### Second passkey
The signed-in user goes to `https://auth.devmoto.us/realms/devmoto/account` →
*Account security* → *Signing in* → *Set up Passkey*, on the second device or with a
hybrid QR. The same authenticator can't be registered twice.

### Recovery (lost device or all passkeys)
1. The admin checks the person's identity out of band.
2. In *Users* → user → *Credentials*, the admin deletes the lost passkey(s). This
   immediately stops the lost device signing in.
3. The admin uses *Sign out* on the user's sessions (*Sessions* tab), so no live session
   remains.
4. The admin sends the invitation email again (*Credential reset* → Passkey Register).

The user re-enrolls, and their account, subject, groups and app history are unchanged.
**Never** delete and re-create the user: that changes the subject. App sessions already
issued last at most 12 h (shop_product_portfolio ADR 0008).

### Offboard
Disable the user, delete their passkeys, and sign out their sessions. Delete the user only
when their audit attribution is no longer needed.

---

## 4. Administrators (master realm, hardware keys)

**Private access only:**

```bash
kubectl -n keycloak-staging port-forward svc/keycloak-http 8080:8080   # production: -n keycloak
open http://localhost:8080/admin/master/console/
```

The local port must be 8080 (`KC_HOSTNAME_ADMIN`). The public ALB never routes `/admin`
or `/realms/master`, so the `master` realm's `frontendUrl` is `http://localhost:8080`:
its issuer, login pages and the console's sign-in all stay on the private path. When
that setting is first applied to an environment, the `keycloak-config` Job's first pod
fails partway (its token was issued under the old issuer) and the Job's retry completes;
every later run passes first time.

**Create a permanent admin** (as the bootstrap admin the first time, later as any admin):

1. Realm `master` → *Users* → *Add user* `<name>-admin` (a separate identity from any
   DevMoto app user).
2. Add them to group `platform-admins` (full) or `devmoto-user-admins` (invite and manage
   DevMoto users only).
3. *Credentials* → *Set password*, temporary.
4. Sign out. Sign in as the new admin, change the password, then register the
   **YubiKey** when prompted. Only allow-listed AAGUIDs (attestation `direct`) and
   PIN-protected keys are accepted. Register a **second** key for the same admin and
   store it separately.
5. Verify: sign out, then sign in with password plus key. Confirm that sign-in with the
   password but **without** the key is refused.

**Retire the bootstrap admin** (only after step 5 works for at least one
`platform-admins` member):

1. In the console, delete user `temp-admin` from realm `master`.
2. Run `populate-secrets.sh clear keycloak/<env>/bootstrap-admin`. `kc-launch` treats the
   empty secret as "no bootstrap admin". Keycloak only ever creates the bootstrap admin
   when the master realm doesn't exist yet, so this removes the credential entirely.
3. Check: the `master` users list shows no `temp-admin`.

**All admin keys lost** (break-glass):

1. Scale Keycloak to 0: `kubectl -n <namespace> scale deploy/keycloak --replicas=0`. Do this
   by suspending the Flux Kustomization first, or Flux will scale it back.
2. Run a one-off pod with the same image, Pod Identity service account and environment,
   running `kc-launch -- kc.sh bootstrap-admin user --username:env … --password:env …`.
   This uses Keycloak's supported recovery command. Set the values from a freshly
   populated `bootstrap-admin` secret.
3. Scale back, resume Flux, create a new hardware-key admin (above), and retire the
   recovery user again.

---

## 5. Runtime lifecycle: deploy, remove, rebuild

| Action | How | What survives |
|---|---|---|
| Deploy or upgrade | GitOps PR (§2) | everything |
| Rolling restart | `kubectl -n <namespace> rollout restart deploy/keycloak` | everything (database-backed; the second replica serves) |
| **Remove runtime** | PR deleting `keycloak-<env>.yaml` from `clusters/eks-prod/kustomization.yaml` (Flux prunes namespace, pods, Job, TargetGroupBinding) | database, secrets, ALB/DNS/certificate (returns 503: no targets), passkeys, signing keys |
| **Rebuild runtime** | Revert that PR | same; the reconciler re-applies the configuration; users and keys come from the database |
| Whole cluster | `eks-lifecycle down` / `up` (identity units are `retain: true`) | same |

**Verify persistence around any of these** (required for infrastructure changes):

```bash
make verify-postdeploy-persistence PHASE=capture   # before; writes persistence-snapshot.json
#   ... perform the restart / removal + rebuild / eks-lifecycle down+up ...
make verify-postdeploy-persistence PHASE=verify    # after: same passkey works, same issuer, subject, permissions
```

or `gh workflow run postdeploy-staging.yml -f mode=persistence-capture` and then
`-f mode=persistence-verify`. The workflow keeps the snapshot as an artifact between the
two runs.

---

## 6. Backup and restore

RDS automated backups (7 days, PITR) cover the whole instance. **Never restore the
shared instance in place**: that would also roll back the shop's databases.

**Restore Keycloak data only** (exercise on staging first; record the result below):

1. **Pick the point in time.** For a staging drill, first create a marker: invite user
   `restore-drill-<date>`, note the time T, then delete that user.
2. **Restore to a new instance** (no effect on the running one):
   ```bash
   aws rds restore-db-instance-to-point-in-time --source-db-instance-identifier commerce-intel \
     --target-db-instance-identifier kc-restore-$(date +%Y%m%d) --restore-time <T> \
     --db-subnet-group-name commerce-intel-subnets --vpc-security-group-ids <commerce-intel-rds SG> \
     --no-publicly-accessible --deletion-protection --no-multi-az
   aws rds wait db-instance-available --db-instance-identifier kc-restore-...
   ```
3. **Stop writers to the target database.** Suspend Flux for `keycloak-staging` and scale
   `deploy/keycloak` to 0.
4. **Copy only the Keycloak database** with the `postgres:16` admin pod pattern from
   `db-bootstrap.sh` (namespace `keycloak-db-admin`, verified TLS):
   - `pg_dump -Fc -d keycloak_staging` from the **restored** instance, as the master user;
   - on the live instance, run `DROP DATABASE keycloak_staging WITH (FORCE)`, then
     `CREATE DATABASE keycloak_staging OWNER keycloak_staging`, then
     `REVOKE ALL ON DATABASE keycloak_staging FROM PUBLIC` as the owner;
   - `pg_restore --no-owner --role=keycloak_staging -d keycloak_staging`.
5. **Resume:** scale up and resume Flux. The reconciler re-applies configuration (it does
   not touch users or keys).
6. **Verify:**
   - `restore-drill-<date>` exists again;
   - `make verify-postdeploy` passes (the fixture is in the same database, so it is
     restored too);
   - other databases on the instance are untouched (check row counts or a recent write
     in `commerce_intel`).
7. **Clean up:**
   `aws rds modify-db-instance --no-deletion-protection …` and
   `aws rds delete-db-instance --identifier kc-restore-… --skip-final-snapshot`.

**Before a Keycloak version upgrade in production:** run
`aws rds create-db-snapshot --db-instance-identifier commerce-intel --db-snapshot-identifier pre-keycloak-<ver>`.
A failed upgrade is recovered by the procedure above, from that snapshot (restore it with
`restore-db-instance-from-db-snapshot`).

| Drill date | Environment | Marker restored | verify-postdeploy | Other DBs untouched | Duration | Operator |
|---|---|---|---|---|---|---|
| _not yet run (no staging environment exists as of 2026-12-08)_ | | | | | | |

---

## 7. Secret rotation

| Secret | Rotate | Then |
|---|---|---|
| Database password | `db-bootstrap.sh <env> --rotate` | `kubectl -n <namespace> rollout restart deploy/keycloak` (or the staging app) |
| `devmoto-app` client secret | `populate-secrets.sh client keycloak/<env>/clients/devmoto-app --rotate` | Re-run the reconciler (`kubectl -n <namespace> delete job keycloak-config`; Flux re-creates it), then restart the app. Sign-ins fail between those two steps. |
| Reconciler client secret | `populate-secrets.sh client keycloak/<env>/reconciler shop-keycloak-reconciler --rotate` | Update it in Keycloak first, as an admin (*Clients* → shop-keycloak-reconciler → *Credentials*, paste the value via `aws secretsmanager get-secret-value` piped into the clipboard, never the terminal). Otherwise the next run can't log in. |
| SMTP | `ses-smtp-credentials.sh <env> --rotate` | Re-run the reconciler |
| App session key | `populate-secrets.sh session-key … --rotate` | Restart the app. In-progress sign-ins fail once. |
| Realm signing keys | Admin console → realm → *Keys* → add a new RSA provider with higher priority, and later disable the old one | No restart. Tokens signed by the old key stay valid until disabled. |

---

## 8. Troubleshooting

- **Pods not ready.** Check `kubectl -n <namespace> logs deploy/keycloak`. The first
  `kc-launch:` line lists the resolved variable *names*. A missing or empty secret fails
  before Java starts, naming the variable and secret ID.
- **Database TLS errors.** The RDS CA bundle pin in `image/keycloak/Containerfile` is out
  of date. Rebuild after checking the new bundle.
- **Reconciler 401.** The client lacks the `basic` or `kc-admin-api` scope (realmcheck
  guards this), or the reconciler secret differs from the client's secret in Keycloak.
- **ALB 503.** No healthy targets. Check `kubectl -n <namespace> get targetgroupbinding`,
  `kubectl -n kube-system logs deploy/aws-load-balancer-controller`, and target health
  in the target group.
- **ALB 404 for a realm path.** The path is not on the allow-list (expected for
  `/admin` and `/realms/master`), or it contains `..`, `%2e`, `%2f`, `%5c` or `;`.
- **Passkey prompt never appears.** The RP ID (`auth.<env>`) must equal the host the
  browser is on. A different host needs a new realm configuration *and* re-enrollment.

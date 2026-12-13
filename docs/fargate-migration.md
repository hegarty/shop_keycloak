# Runbook: moving the Keycloak runtime from EKS to ECS Fargate

Status: **future**. Nothing here has been built. The current design was chosen so that
this move changes only the runtime (shop_docs ADR-0019).

## What must not change
These items carry every account and passkey. The cutover preserves them by never moving
them:

| Item | Where it lives | Why it survives |
|---|---|---|
| Issuer `https://auth.devmoto.us/realms/devmoto` | DNS + Terraform ALB (`workloads/identity/edge`) | Same ALB and listener; only the target group behind the rule changes |
| WebAuthn RP ID `auth.devmoto.us` | Realm configuration + hostname | Same hostname, same realm file |
| Realm, client IDs, client roles, flows | `config/realms/prod`, applied by the reconciler | Same reconciler image, pointed at the new runtime |
| Signing keys, users, passkeys, sessions' durable data | PostgreSQL `keycloak` | Same database; never copied |
| Secrets | Secrets Manager `keycloak/prod/*` | `kc-launch` reads them with the ECS **task role** exactly as with Pod Identity |

## Building the Fargate side (before cutover)
- **Image:** the same `identity/keycloak` digest that production runs (arm64; use
  `runtimePlatform.cpuArchitecture = ARM64`). Same entrypoint (`kc-launch -- kc.sh start
  --optimized`).
- **Task definition:**
  - the same environment as `apps/keycloak/base/deployment.yaml` plus the prod overlay
    (`KC_HOSTNAME`, `KC_PROXY_HEADERS=xforwarded`, `KC_DB_TLS_MODE=verify-server`, pool
    sizes, `KC_CACHE_STACK=jdbc-ping`, `KC_LAUNCH_SECRETS`);
  - `KC_PROXY_TRUSTED_ADDRESSES` set to the ALB subnets' CIDRs (traffic is no longer
    SNATed through nodes);
  - `readonlyRootFilesystem: true` with ephemeral volumes for `/opt/keycloak/data` and
    `/tmp`;
  - 1 vCPU / 2 GiB per task, and `stopTimeout: 60`.
- **Task role:** `GetSecretValue` on `keycloak/prod/db` and
  `keycloak/prod/bootstrap-admin` only, matching `pod_identity/keycloak_prod`. Use a
  separate **execution role** for ECR pull and logs. Keep `secrets:` out of the task
  definition, so `kc-launch` remains the single delivery path.
- **Networking:**
  - tasks run in the private worker subnets (`awsvpc`);
  - the task security group allows 8080 from the ALB's security group, 7800 and 57800
    from itself (JGroups), and egress to 5432 on the RDS subnets plus 443 and 587 via NAT
    (Secrets Manager, SES);
  - the RDS security group already admits the VPC CIDR; tighten it to the task security
    group once EKS no longer needs access.
- **Load balancer:** add an `ip` target group `kc-prod-fargate` (port 8080) to
  `workloads/identity/edge`. The module already allows ALB egress to 8080 in the VPC.
  Set the health check to `/realms/devmoto/.well-known/openid-configuration` on the
  traffic port, or `/health/ready` on 9000 if the management port is opened to the ALB
  security group only. Turn on ECS container health checks against `/health/ready`
  (9000).
- **Clustering:** jdbc-ping works unchanged. Each task publishes its own address to the
  `JGROUPSPING` table. With `awsvpc`, the bind address is the task ENI, which is correct.
- **Reconciler:** run the same reconciler image as an ECS task (one-off `RunTask`, task
  role for `keycloak/prod/reconciler`, `clients/devmoto-app` and `smtp`) with
  `KEYCLOAK_URL` set to an internal address. Use an ECS Service Connect name or an
  internal ALB listener, never the public one, which doesn't route `/admin`.
- **Admin path:** ECS Exec into a task plus SSM port forwarding to `localhost:8080`,
  replacing `kubectl port-forward`. `KC_HOSTNAME_ADMIN` stays `http://localhost:8080`.
- **Observability:** awslogs or FireLens to the existing CloudWatch log groups. Metrics
  through ADOT, or keep them in Prometheus with a remote scrape.

## The rule: one Keycloak cluster per database at a time
Two **independently configured** Keycloak clusters on one database must not run at the
same time. Each would hold its own caches (sessions, authentication state, realm
cache), and they would invalidate each other's state inconsistently. Either:

- **(A) Stop-then-start (recommended; downtime about 2–5 minutes):** EKS goes to 0
  before any Fargate task starts.
- **(B) One joined cluster:** EKS pods and Fargate tasks form a single jdbc-ping cluster.
  This needs pod↔task reachability on 7800/57800, which Cilium overlay doesn't give
  without native routing. Not supported by the current design.

## Cutover (option A)
**Rehearse it on staging first** (`kc-staging` → `kc-staging-fargate`) with the
persistence suite.

1. **Freeze:** no realm changes, and announce a short sign-in outage. Existing app
   sessions keep working throughout, because the app validates sessions itself.
2. **Snapshot:** `aws rds create-db-snapshot ... pre-fargate-<date>` (§6 of
   operations.md).
3. **Capture:** run `make verify-postdeploy-persistence PHASE=capture` on staging during
   the rehearsal. In production, record a test admin's subject.
4. **Stop EKS writers:**
   - suspend Flux for `keycloak-prod`;
   - `kubectl -n keycloak-<env> scale deploy/keycloak --replicas=0`;
   - wait for zero pods;
   - delete the TargetGroupBinding so `kc-prod` has no targets.
5. **Start Fargate:** scale the service from 0 to 2. Wait for the ECS service to be
   steady and `kc-prod-fargate` targets to be healthy. Check the logs for a single
   cluster view of 2 members.
6. **Switch traffic:** Terraform PR on `workloads/identity/edge` so the `kc-prod` listener
   rule forwards to `kc-prod-fargate` (weighted forward 0/100). It's the same hostname,
   so DNS doesn't change.
7. **Reconcile:** run the reconciler task once (idempotent; expect no changes).
8. **Verify:**
   - discovery `issuer` is byte-identical;
   - the JWKS `kid`s are the same as before;
   - a real user and an admin sign in with existing passkeys;
   - on staging, `PHASE=verify` passes.
9. **Decommission EKS:** a GitOps PR removes `keycloak-prod.yaml` and `eks-prod` removes
   `pod_identity/keycloak_*`. Keep `kc-prod` for one release, as the rollback path.

## Rollback (any point before step 9)
1. Scale the Fargate service to 0 and wait for zero tasks. Never run both.
2. Point the listener rule back to `kc-prod`, re-create the TargetGroupBinding (resume
   Flux), and wait for healthy targets.
3. The database is unchanged by the move, so no data rollback is needed. Only restore the
   snapshot if a Keycloak *version* change was bundled with the move, which it must not
   be.

## Explicitly not part of the cutover
- Changing the Keycloak version: do that before or after, separately.
- Changing the realm name, hostname or RP ID: that would orphan every passkey.
- Moving the database: that is a separate decision (ADR-0019, "Revisit when").

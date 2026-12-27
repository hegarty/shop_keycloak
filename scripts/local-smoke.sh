#!/usr/bin/env bash
# Local smoke test of the two images and the realm configuration against a
# real Keycloak (no AWS, no cluster). Starts PostgreSQL 16 and TWO Keycloak
# nodes (jdbc-ping clustering) with the production container hardening
# (read-only root filesystem, non-root), then:
#   1. bootstrap reconcile with the temporary admin (password grant)
#   2. steady-state reconcile with the shop-keycloak-reconciler client
#      (client credentials) - proves the bootstrap -> steady hand-off
#   3. a second steady-state run - proves idempotency
# and checks realm keys and client IDs did not change between runs, that
# admin-cli lost password grants, and that registration is off.
#
# Uses the STAGING realm files (hostnames in them only matter for WebAuthn
# RP IDs and redirect URIs, which this test does not exercise).
# Needs: docker, curl, python3. Leaves nothing running (trap cleanup).
set -euo pipefail
cd "$(dirname "$0")/.."

NET=kc-smoke-$$
PG_IMAGE=${PG_IMAGE:-postgres:16}
KC_IMAGE=${KC_IMAGE:-shop-keycloak:local}
RC_IMAGE=${RC_IMAGE:-shop-keycloak-reconciler:local}
PORT=${PORT:-18080}
rand() { python3 -c 'import secrets;print(secrets.token_urlsafe(24))'; }
DB_PW=$(rand); ADMIN_PW=$(rand); RECON_SECRET=$(rand)

cleanup() { docker rm -f kc1-$$ kc2-$$ pg-$$ >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
[[ "${KEEP:-}" == 1 ]] || trap cleanup EXIT
docker network create "$NET" >/dev/null

docker run -d --name pg-$$ --network "$NET" -e POSTGRES_DB=keycloak -e POSTGRES_USER=keycloak -e POSTGRES_PASSWORD="$DB_PW" "$PG_IMAGE" >/dev/null

kc() { # name, host port mapping
  docker run -d --name "$1-$$" --network "$NET" --network-alias "$1" $2 \
    --read-only --tmpfs /opt/keycloak/data:uid=1000 --tmpfs /tmp:uid=1000 --cap-drop ALL --security-opt no-new-privileges \
    -e KC_DB_URL_HOST=pg-$$ -e KC_DB_URL_DATABASE=keycloak -e KC_DB_USERNAME=keycloak -e KC_DB_PASSWORD="$DB_PW" \
    -e KC_DB_POOL_MAX_SIZE=5 -e KC_HOSTNAME=https://localhost:$PORT -e KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true \
    -e KC_HTTP_ENABLED=true -e KC_PROXY_HEADERS=xforwarded -e KC_CACHE=ispn -e KC_CACHE_STACK=jdbc-ping \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=temp-admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN_PW" -e KC_LOG_CONSOLE_OUTPUT=json \
    "$KC_IMAGE" start --optimized >/dev/null
}
kc kc1 "-p 127.0.0.1:$PORT:8080"
sleep 5
kc kc2 ""

wait_ready() {
  for _ in $(seq 1 90); do
    if docker exec "$1-$$" bash -c 'exec 3<>/dev/tcp/127.0.0.1/9000; printf "GET /health/ready HTTP/1.0\r\n\r\n" >&3; grep -q "\"UP\"" <&3' 2>/dev/null; then echo "  $1 ready"; return 0; fi
    sleep 2
  done
  docker logs --tail 50 "$1-$$"; return 1
}
echo "== waiting for both nodes"; wait_ready kc1; wait_ready kc2

echo "== cluster membership (jdbc-ping)"
sleep 10
if docker logs kc1-$$ 2>&1 | grep -i 'cluster view' | grep -q '(2)'; then echo "  PASS two-member cluster view"; else echo "  FAIL no two-member cluster view"; docker logs kc1-$$ 2>&1 | grep -i 'view\|jgroups' | tail -3 | cut -c1-300; fi

echo "== WebAuthn attestation truststore"
# A security key's attestation chain is verified against these (master realm,
# attestation "direct"); without them registration fails "invalid cert path".
n=$(docker exec kc1-$$ sh -c 'grep -c "BEGIN CERTIFICATE" /opt/keycloak/conf/truststores/yubico-fido.pem; printf "%s" "$KC_TRUSTSTORE_PATHS"' 2>/dev/null | tr '\n' ' ')
if [[ $n == "8 /opt/keycloak/conf/truststores" ]] && ! docker logs kc1-$$ 2>&1 | grep -iE 'truststore' | grep -qiE 'error|fail|warn'; then
  echo "  PASS Yubico FIDO roots in KC_TRUSTSTORE_PATHS, loaded without errors"
else
  echo "  FAIL truststore: '$n'"; docker logs kc1-$$ 2>&1 | grep -i truststore | tail -3 | cut -c1-300; exit 1
fi

reconcile() { # mode label
  local auth=()
  if [[ $1 == bootstrap ]]; then
    auth=(-e KEYCLOAK_USER=temp-admin -e KEYCLOAK_PASSWORD="$ADMIN_PW" -e KEYCLOAK_GRANTTYPE=password -e KEYCLOAK_CLIENTID=admin-cli)
  else
    auth=(-e KEYCLOAK_GRANTTYPE=client_credentials -e KEYCLOAK_CLIENTID=shop-keycloak-reconciler -e KEYCLOAK_CLIENTSECRET="$RECON_SECRET")
  fi
  echo "== reconcile ($2)"
  # The first import sets the master realm's frontendUrl, which changes the
  # issuer of the token that run is holding, so it fails partway through. Its
  # retry (the Job's backoffLimit in the cluster) gets a token from the new
  # issuer and completes. Only the first run gets that one retry; every later
  # run must pass first time.
  local attempt tries=1
  [[ $2 == 1-bootstrap ]] && tries=2
  for ((attempt = 1; attempt <= tries; attempt++)); do
    docker run --rm --network "$NET" "${auth[@]}" \
      -e KEYCLOAK_URL=http://kc1:8080 -e KEYCLOAK_LOGINREALM=master \
      -e KEYCLOAK_AVAILABILITYCHECK_ENABLED=true -e KEYCLOAK_AVAILABILITYCHECK_TIMEOUT=120s \
      -e IMPORT_FILES_LOCATIONS='/config/realms/staging/*.yaml' -e IMPORT_VARSUBSTITUTION_ENABLED=true \
      -e IMPORT_REMOTESTATE_ENABLED=true -e IMPORT_VALIDATE=true -e IMPORT_CACHE_ENABLED=false \
      -e RECONCILER_CLIENT_SECRET="$RECON_SECRET" -e DEVMOTO_APP_CLIENT_SECRET=app-"$RECON_SECRET" \
      -e DEVMOTO_VERIFY_CLIENT_SECRET=verify-"$RECON_SECRET" -e SMTP_USERNAME=smoke -e SMTP_PASSWORD=smoke \
      "$RC_IMAGE" >"/tmp/kc-smoke-$$-$2.log" 2>&1 && break
    ((attempt < tries)) || { tail -40 "/tmp/kc-smoke-$$-$2.log"; return 1; }
    echo "  attempt $attempt failed (expected once: master frontendUrl changed the token issuer); retrying"
  done
  grep -E "keycloak-config-cli ran in|Importing file" "/tmp/kc-smoke-$$-$2.log" | sed 's/^/  /' | tail -3
}

token() {
  curl -fsS -d grant_type=client_credentials -d client_id=shop-keycloak-reconciler -d client_secret="$RECON_SECRET" \
    "http://localhost:$PORT/realms/master/protocol/openid-connect/token" | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])'
}
state() { # prints: key ids | client ids
  local t; t=$(token)
  echo "keys=$(curl -fsS -H "Authorization: Bearer $t" "http://localhost:$PORT/admin/realms/devmoto/keys" | python3 -c 'import json,sys;print(sorted(k["kid"] for k in json.load(sys.stdin)["keys"]))')"
  echo "clients=$(curl -fsS -H "Authorization: Bearer $t" "http://localhost:$PORT/admin/realms/devmoto/clients" | python3 -c 'import json,sys;print(sorted((c["clientId"],c["id"]) for c in json.load(sys.stdin) if c["clientId"].startswith("devmoto")))')"
}

reconcile bootstrap 1-bootstrap
S1=$(state)
reconcile steady 2-steady
S2=$(state)
reconcile steady 3-steady-again
S3=$(state)

fail=0
[[ "$S1" == "$S2" && "$S2" == "$S3" ]] && echo "PASS keys and client IDs unchanged across 3 reconcile runs" || { echo "FAIL state changed:"; printf '%s\n---\n%s\n---\n%s\n' "$S1" "$S2" "$S3"; fail=1; }

T=$(token)
python3 - "$PORT" "$T" <<'EOF' || fail=1
import json, sys, urllib.request
port, tok = sys.argv[1], sys.argv[2]
def get(p):
    r = urllib.request.Request(f"http://localhost:{port}/admin/realms/{p}", headers={"Authorization": "Bearer " + tok})
    return json.load(urllib.request.urlopen(r))
ok = True
def expect(name, cond):
    global ok
    print(("PASS " if cond else "FAIL ") + name); ok &= bool(cond)
r = get("devmoto")
expect("devmoto: registration disabled", r["registrationAllowed"] is False)
expect("devmoto: browser flow is the passkey flow", r["browserFlow"] == "devmoto passkey browser")
expect("devmoto: passkeys require resident key + UV", r["webAuthnPolicyPasswordlessRequireResidentKey"] == "Yes" and r["webAuthnPolicyPasswordlessUserVerificationRequirement"] == "required")
app = [c for c in get("devmoto/clients?clientId=devmoto-app")][0]
expect("devmoto-app: exact redirect + PKCE S256", app["redirectUris"] == ["https://app.staging.devmoto.us/auth/callback"] and app["attributes"].get("pkce.code.challenge.method") == "S256")
enroll = get("devmoto/clients?clientId=devmoto-fixture-enroll")[0]
expect("devmoto-fixture-enroll: disabled", enroll["enabled"] is False)
cli = get("master/clients?clientId=admin-cli")[0]
expect("master admin-cli: password grants disabled", cli["directAccessGrantsEnabled"] is False)
m = get("master")
expect("master: security-key browser flow", m["browserFlow"] == "admin browser with security key")
# The admin console signs in through master's frontend URL; it must be the
# private path, since the public load balancer 404s /realms/master.
iss = json.load(urllib.request.urlopen(f"http://localhost:{port}/realms/master/.well-known/openid-configuration"))["issuer"]
expect("master: issuer is the private admin path", iss == "http://localhost:8080/realms/master")
groups = sorted(g["name"] for g in get("devmoto/groups"))
expect("devmoto groups", groups == ["devmoto-admins", "devmoto-cost-approvers", "devmoto-cost-reviewers", "devmoto-finance-viewers", "devmoto-operators", "devmoto-viewers"])
sys.exit(0 if ok else 1)
EOF

echo "== public endpoints (direct to the node, no load balancer)"
# As in production, KC_HOSTNAME is an https URL (TLS ends at the load
# balancer), so the realm's sslRequired=all is satisfied and every URL
# Keycloak generates is https.
iss=$(curl -s "http://localhost:$PORT/realms/devmoto/.well-known/openid-configuration" | python3 -c 'import json,sys;print(json.load(sys.stdin)["issuer"])' 2>/dev/null || true)
if [[ $iss == "https://localhost:$PORT/realms/devmoto" ]]; then echo "PASS discovery issuer is the configured https hostname"; else echo "FAIL discovery issuer = '$iss'"; fail=1; fi
exit $fail

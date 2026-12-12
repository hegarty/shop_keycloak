.PHONY: verify build test vet fmt-check images verify-postdeploy verify-postdeploy-persistence fixture

# Deterministic checks (no network services): launcher, redaction, realm
# configuration invariants. Run on every PR.
verify: fmt-check vet build
	go test ./... -race -count=1

build:
	go build ./...
	go vet -tags postdeploy ./tests/postdeploy/

test: verify

vet:
	go vet ./...

fmt-check:
	@if [ -n "$$(gofmt -l .)" ]; then echo "Not gofmt'd:"; gofmt -l .; exit 1; fi

images:
	docker build -f image/keycloak/Containerfile -t shop-keycloak:local .
	docker build --build-arg REVISION=$$(git rev-parse --short=12 HEAD 2>/dev/null || echo dev) \
	  -f image/reconciler/Containerfile -t shop-keycloak-reconciler:local .

# Post-deploy verification against a DEPLOYED staging environment (after
# rollout and readiness, before production promotion). Inputs are
# environment variables - docs/verification.md. Exits non-zero if any
# required check fails or any input/fixture is missing.
POSTDEPLOY_TIMEOUT ?= 15m
verify-postdeploy:
	go test -count=1 -tags postdeploy -timeout $(POSTDEPLOY_TIMEOUT) -v -run '^TestPostdeploy$$' ./tests/postdeploy/

# Infrastructure changes only. The suite OBSERVES the lifecycle change; the
# deployment automation (or operator) PERFORMS it between the two phases:
#   make verify-postdeploy-persistence PHASE=capture
#   <rolling restart | runtime teardown + rebuild>
#   make verify-postdeploy-persistence PHASE=verify
verify-postdeploy-persistence:
	@case "$(PHASE)" in capture|verify) ;; *) echo "PHASE must be capture or verify"; exit 2;; esac
	PD_PERSISTENCE_PHASE=$(PHASE) go test -count=1 -tags postdeploy -timeout $(POSTDEPLOY_TIMEOUT) -v -run '^TestPersistence$$' ./tests/postdeploy/

# Provision/rotate the staging fixture (needs a port-forward to STAGING
# Keycloak and AWS credentials that may write keycloak/staging/verify-fixture).
fixture:
	go run ./cmd/fixture -issuer https://auth.staging.devmoto.us/realms/devmoto

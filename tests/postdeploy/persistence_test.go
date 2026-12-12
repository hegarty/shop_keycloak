//go:build postdeploy

package postdeploy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

// snapshot is what must survive a rolling restart or a runtime
// teardown/rebuild. It holds no credential: the credential ID is hashed.
type snapshot struct {
	Issuer         string   `json:"issuer"`
	Subject        string   `json:"subject"`
	Roles          []string `json:"roles"`
	CredentialHash string   `json:"credential_id_sha256"`
	AllowedStatus  int      `json:"allowed_status"`
	DeniedStatus   int      `json:"denied_status"`
	CapturedAt     string   `json:"captured_at"`
}

// TestPersistence observes an infrastructure lifecycle change; it never
// performs one. Deployment automation (or the operator) runs:
//
//	make verify-postdeploy-persistence PHASE=capture
//	<rolling restart | runtime teardown + rebuild>   (docs/operations.md)
//	make verify-postdeploy-persistence PHASE=verify
//
// verify fails if the snapshot is missing, or if the SAME existing passkey
// no longer signs in, or issuer, subject or permissions changed.
func TestPersistence(t *testing.T) {
	switch cfg.PersistencePhase {
	case "capture", "verify":
	default:
		t.Fatal("PD_PERSISTENCE_PHASE must be capture or verify")
	}
	waitReady(t, cfg)
	var cur snapshot
	check(t, cfg.PersistencePhase+"_sign_in_with_existing_passkey", func(t *testing.T) {
		cur = observe(t)
	})
	if t.Failed() {
		return
	}
	if cfg.PersistencePhase == "capture" {
		check(t, "capture_write_snapshot", func(t *testing.T) {
			b, _ := json.MarshalIndent(cur, "", "  ")
			if err := os.WriteFile(cfg.PersistenceSnapshot, b, 0o600); err != nil {
				fatalf(t, "writing %s: %v", cfg.PersistenceSnapshot, err)
			}
			logf(t, "captured issuer=%s subject=%s roles=%v -> %s", cur.Issuer, cur.Subject, cur.Roles, cfg.PersistenceSnapshot)
		})
		return
	}
	check(t, "verify_identity_and_permissions_unchanged", func(t *testing.T) {
		b, err := os.ReadFile(cfg.PersistenceSnapshot)
		if errors.Is(err, os.ErrNotExist) {
			fatalf(t, "missing snapshot %s: run PHASE=capture before the lifecycle change", cfg.PersistenceSnapshot)
		} else if err != nil {
			fatalf(t, "%v", err)
		}
		var before snapshot
		if err := json.Unmarshal(b, &before); err != nil {
			fatalf(t, "snapshot is not valid JSON")
		}
		if before.Issuer != cur.Issuer {
			failf(t, "issuer changed: %s -> %s", before.Issuer, cur.Issuer)
		}
		if before.Subject != cur.Subject {
			failf(t, "subject changed: %s -> %s (the account was re-created, not preserved)", before.Subject, cur.Subject)
		}
		if before.CredentialHash != cur.CredentialHash {
			failf(t, "a different passkey was used than at capture time")
		}
		if !sameSet(before.Roles, cur.Roles) || before.AllowedStatus != cur.AllowedStatus || before.DeniedStatus != cur.DeniedStatus {
			failf(t, "permissions changed: roles %v -> %v, allowed %d -> %d, denied %d -> %d",
				before.Roles, cur.Roles, before.AllowedStatus, cur.AllowedStatus, before.DeniedStatus, cur.DeniedStatus)
		}
		logf(t, "same subject %s, same roles %v, same passkey, captured %s", cur.Subject, cur.Roles, before.CapturedAt)
	})
}

func observe(t *testing.T) snapshot {
	s := newSession(t, cfg)
	id, value := appSignIn(t, s)
	if id.Issuer != cfg.Issuer || id.Subject != cfg.Fixture.Subject {
		failf(t, "identity (%s, %s) is not the fixture's", id.Issuer, id.Subject)
	}
	c := appClient(cfg, value)
	ctx := context.Background()
	st := func(p string) int {
		r, err := do(ctx, c, http.MethodGet, cfg.AppURL+p, nil)
		if err != nil {
			fatalf(t, "GET %s: %v", p, err)
		}
		return r.Status
	}
	snap := snapshot{
		Issuer: id.Issuer, Subject: id.Subject, Roles: id.Roles,
		CredentialHash: hashOf(cfg.Fixture.CredentialID),
		AllowedStatus:  st(cfg.AllowedPath), DeniedStatus: st(cfg.DeniedPath),
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if snap.AllowedStatus != http.StatusOK || snap.DeniedStatus != http.StatusForbidden {
		failf(t, "allowed=%d denied=%d, want 200/403", snap.AllowedStatus, snap.DeniedStatus)
	}
	logout(t, s) // clean up the test session
	return snap
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

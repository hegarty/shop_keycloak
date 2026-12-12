//go:build postdeploy

package postdeploy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-rod/rod/lib/proto"
)

var cfg *Config

// TestMain loads inputs once. Missing inputs or fixtures fail the run before
// any check starts (exit 1, with every missing item listed).
func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	c, err := LoadConfig(ctx)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "postdeploy: configuration incomplete:\n  - %s\nSee docs/verification.md (\"Inputs\").\n", report.clean(err.Error()))
		os.Exit(2)
	}
	cfg = c
	credID, _, _, _ := c.Fixture.decode()
	report.addSecret(c.Fixture.PrivateKey, c.Fixture.CredentialID, c.Fixture.UserHandle, c.VerifySecret, string(credID))
	code := m.Run()
	closeBrowser()
	writeReport(cfg, os.Getenv("PD_ENV"), code)
	os.Exit(code)
}

// TestPostdeploy runs the five required post-deploy checks in order. Each
// is reported by name; any failure makes `go test` (and the make target)
// exit non-zero.
func TestPostdeploy(t *testing.T) {
	if cfg.PersistencePhase != "" {
		t.Fatal("PD_PERSISTENCE_PHASE is set: run `make verify-postdeploy-persistence` instead")
	}
	waitReady(t, cfg)

	check(t, "1_discovery_and_signing_keys", checkDiscovery)
	// Check 2's browser session belongs to this (parent) test so check 4 can
	// log that same session out; it is closed when the run ends.
	var s2 *session
	var sessionValue string
	outer := t
	check(t, "2_passkey_sign_in", func(t *testing.T) { s2, sessionValue = checkPasskeySignIn(t, newSessionOwned(t, outer, cfg)) })
	check(t, "3_oidc_validation", checkOIDCValidation)
	check(t, "4_app_access_and_logout", func(t *testing.T) { checkAppAccessAndLogout(t, s2, sessionValue) })
	check(t, "5_public_exposure", checkPublicExposure)
	check(t, "cleanup_test_sessions", endVerificationSession)
}

// ---- 1. Discovery and signing keys -----------------------------------------

type discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	EndSessionEndpoint    string   `json:"end_session_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	ResponseTypes         []string `json:"response_types_supported"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
}

func checkDiscovery(t *testing.T) {
	c := httpClient(cfg, nil)
	ctx := context.Background()
	var d discovery
	check(t, "metadata_https_and_exact_issuer", func(t *testing.T) {
		r, err := do(ctx, c, http.MethodGet, cfg.Issuer+"/.well-known/openid-configuration", nil)
		if err != nil || r.Status != http.StatusOK {
			fatalf(t, "discovery: %v status=%v", err, status(r))
		}
		if err := json.Unmarshal([]byte(r.Body), &d); err != nil {
			fatalf(t, "discovery is not JSON")
		}
		if d.Issuer != cfg.Issuer {
			failf(t, "issuer = %q, want exactly %q", d.Issuer, cfg.Issuer)
		}
		for name, ep := range map[string]string{"authorization_endpoint": d.AuthorizationEndpoint, "token_endpoint": d.TokenEndpoint,
			"jwks_uri": d.JWKSURI, "end_session_endpoint": d.EndSessionEndpoint, "userinfo_endpoint": d.UserinfoEndpoint} {
			if !strings.HasPrefix(ep, cfg.Issuer+"/") {
				failf(t, "%s = %q is not an https endpoint under the issuer", name, ep)
			}
		}
	})
	check(t, "pkce_s256_and_code_flow_advertised", func(t *testing.T) {
		if !slices.Contains(d.CodeChallengeMethods, "S256") {
			failf(t, "code_challenge_methods_supported = %v, want S256", d.CodeChallengeMethods)
		}
		if !slices.Contains(d.ResponseTypes, "code") {
			failf(t, "response_types_supported lacks code")
		}
	})
	var kids []string
	check(t, "jwks_served", func(t *testing.T) {
		r, err := do(ctx, c, http.MethodGet, d.JWKSURI, nil)
		if err != nil || r.Status != http.StatusOK {
			fatalf(t, "jwks: %v status=%v", err, status(r))
		}
		var set struct {
			Keys []struct{ Kid, Use, Alg string } `json:"keys"`
		}
		if json.Unmarshal([]byte(r.Body), &set) != nil || len(set.Keys) == 0 {
			fatalf(t, "JWKS has no keys")
		}
		for _, k := range set.Keys {
			if k.Use == "sig" || k.Use == "" {
				kids = append(kids, k.Kid)
			}
		}
		logf(t, "JWKS signing key ids: %v", kids)
	})
	check(t, "real_id_token_key_resolves_via_jwks", func(t *testing.T) {
		tr := verificationToken(t, cfg)
		alg, kid, err := jwtHeader(tr.raw)
		if err != nil {
			fatalf(t, "ID token header: %v", err)
		}
		if !slices.Contains(kids, kid) {
			failf(t, "ID token kid %q is not in the JWKS %v", kid, kids)
		}
		if alg == "none" || strings.HasPrefix(alg, "HS") {
			failf(t, "ID token alg %q (want an asymmetric algorithm)", alg)
		}
		if _, err := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, httpClient(cfg, nil)), d.JWKSURI).VerifySignature(ctx, tr.raw); err != nil {
			failf(t, "ID token signature does not verify against the published JWKS: %v", err)
		}
		logf(t, "ID token signed with kid=%s alg=%s", kid, alg)
	})
}

// ---- 2. Passkey sign-in through the real app -------------------------------

func checkPasskeySignIn(t *testing.T, s *session) (*session, string) {
	id, value := appSignIn(t, s)
	if id.Issuer != cfg.Issuer || id.Subject != cfg.Fixture.Subject {
		failf(t, "app identity = (%s, %s), want (%s, %s)", id.Issuer, id.Subject, cfg.Issuer, cfg.Fixture.Subject)
	}
	if !sameSet(id.Roles, cfg.Fixture.ExpectedRoles) {
		failf(t, "app roles = %v, want %v", id.Roles, cfg.Fixture.ExpectedRoles)
	}
	c, err := s.cookie(cfg.SessionName, cfg.AppURL)
	if err != nil {
		fatalf(t, "%v", err)
	}
	if !c.Secure || !c.HTTPOnly || c.SameSite != proto.NetworkCookieSameSiteLax || c.Path != "/" || strings.HasPrefix(c.Domain, ".") {
		failf(t, "session cookie attributes: secure=%v httpOnly=%v sameSite=%q path=%q domain=%q; want Secure, HttpOnly, SameSite=Lax, Path=/, host-only",
			c.Secure, c.HTTPOnly, c.SameSite, c.Path, c.Domain)
	}
	logf(t, "signed in as subject %s with roles %v; cookie %s Secure HttpOnly SameSite=%s", id.Subject, id.Roles, cfg.SessionName, c.SameSite)
	return s, value
}

// ---- 3. OIDC validation with the dedicated verification client -------------

func checkOIDCValidation(t *testing.T) {
	tr := verificationToken(t, cfg)
	ctx := oidc.ClientContext(context.Background(), httpClient(cfg, nil))
	idt := tr.token
	var claims struct {
		Nonce string `json:"nonce"`
		Azp   string `json:"azp"`
	}
	_ = idt.Claims(&claims)
	check(t, "signature_issuer_audience_expiry_verified", func(t *testing.T) {
		// Verify() already checked signature (JWKS), iss, aud and exp; re-assert
		// the values so a library default can't silently relax them.
		if idt.Issuer != cfg.Issuer {
			failf(t, "iss = %q", idt.Issuer)
		}
		if !slices.Contains(idt.Audience, cfg.VerifyClientID) {
			failf(t, "aud %v lacks %s", idt.Audience, cfg.VerifyClientID)
		}
		if len(idt.Audience) > 1 && claims.Azp != cfg.VerifyClientID {
			failf(t, "multiple audiences and azp = %q", claims.Azp)
		}
		if !idt.Expiry.After(time.Now()) || idt.Expiry.Sub(idt.IssuedAt) > time.Hour {
			failf(t, "exp %s / iat %s outside the expected window", idt.Expiry, idt.IssuedAt)
		}
	})
	check(t, "nonce_and_subject", func(t *testing.T) {
		if claims.Nonce != tr.nonce {
			failf(t, "nonce does not match the one sent")
		}
		if idt.Subject != cfg.Fixture.Subject {
			failf(t, "sub = %q, want the fixture's %q", idt.Subject, cfg.Fixture.Subject)
		}
	})
	check(t, "rejects_tampered_wrong_audience_and_expired", func(t *testing.T) {
		v := func(c *oidc.Config) error { _, err := tr.provider.Verifier(c).Verify(ctx, tr.raw); return err }
		parts := strings.Split(tr.raw, ".")
		sig := []byte(parts[2])
		sig[len(sig)/2] ^= 'A' ^ 'B'
		tampered := parts[0] + "." + parts[1] + "." + string(sig)
		if _, err := tr.provider.Verifier(&oidc.Config{ClientID: cfg.VerifyClientID}).Verify(ctx, tampered); err == nil {
			failf(t, "a token with a modified signature verified")
		}
		if v(&oidc.Config{ClientID: cfg.AppClientID + "-other"}) == nil {
			failf(t, "token verified for the wrong audience")
		}
		if v(&oidc.Config{ClientID: cfg.VerifyClientID, Now: func() time.Time { return idt.Expiry.Add(time.Minute) }}) == nil {
			failf(t, "token verified after expiry")
		}
	})
}

// ---- 4. App access and logout ----------------------------------------------

func checkAppAccessAndLogout(t *testing.T, s2 *session, sessionValue string) {
	ctx := context.Background()
	anon := appClient(cfg, "")
	check(t, "anonymous_denied", func(t *testing.T) {
		for _, p := range []string{cfg.AllowedPath, cfg.DeniedPath, cfg.IdentityPath} {
			r, err := do(ctx, anon, http.MethodGet, cfg.AppURL+p, nil)
			if err != nil {
				fatalf(t, "GET %s: %v", p, err)
			}
			if r.Status == http.StatusOK {
				failf(t, "anonymous GET %s returned 200", p)
			}
		}
		r, err := do(ctx, anon, http.MethodGet, cfg.AppURL+cfg.AllowedPath, nil)
		if err == nil && ((r.Status != http.StatusSeeOther && r.Status != http.StatusFound) || !strings.HasPrefix(r.Location, "/auth/login")) {
			failf(t, "anonymous GET %s = %d -> %q, want a redirect to /auth/login", cfg.AllowedPath, r.Status, r.Location)
		}
	})
	if s2 == nil || sessionValue == "" {
		t.Fatal("no session from check 2 (passkey sign-in failed); cannot test authorization or logout")
	}
	authed := appClient(cfg, sessionValue)
	check(t, "fixture_allowed_route", func(t *testing.T) {
		r, err := do(ctx, authed, http.MethodGet, cfg.AppURL+cfg.AllowedPath, nil)
		if err != nil || r.Status != http.StatusOK {
			failf(t, "GET %s with the fixture session = %v %v, want 200", cfg.AllowedPath, status(r), err)
		}
	})
	check(t, "fixture_denied_route_outside_permissions", func(t *testing.T) {
		r, err := do(ctx, authed, http.MethodGet, cfg.AppURL+cfg.DeniedPath, nil)
		if err != nil || r.Status != http.StatusForbidden {
			failf(t, "GET %s with the fixture session = %v %v, want 403", cfg.DeniedPath, status(r), err)
		}
	})
	check(t, "logout_revokes_session", func(t *testing.T) {
		logout(t, s2)
		for _, p := range []string{cfg.AllowedPath, cfg.IdentityPath} {
			r, err := do(ctx, authed, http.MethodGet, cfg.AppURL+p, nil)
			if err != nil || r.Status == http.StatusOK {
				failf(t, "the logged-out session still reaches %s (%v %v)", p, status(r), err)
			}
		}
		// Keycloak's SSO session ended too: a new visit must ask for the passkey.
		s2.navigate(t, cfg.AppURL+cfg.AllowedPath)
		if !s2.onLoginPage(t) {
			failf(t, "after logout the app signed in again without a passkey (Keycloak SSO session survived)")
		}
	})
}

// logout uses the app's own logout form (CSRF-protected POST), which ends
// the app session server-side and then Keycloak's via RP-initiated logout.
func logout(t *testing.T, s *session) {
	t.Helper()
	s.navigate(t, cfg.AppURL+cfg.AllowedPath)
	btn, err := s.page.Timeout(cfg.StepTimeout).Element(`form[action="` + cfg.LogoutPath + `"] button`)
	if err != nil {
		fatalf(t, "no logout form on %s: %v", cfg.AllowedPath, err)
	}
	if err := btn.Click(proto.InputMouseButtonLeft, 1); err != nil {
		fatalf(t, "logout: %v", err)
	}
	s.waitURL(t, "the post-logout page", func(u *url.URL) bool { return u.Host == hostPort(cfg.AppURL) && u.Path == cfg.LoggedOut })
}

// endVerificationSession ends the Keycloak SSO session the verification
// client's code flow created (RP-initiated logout with id_token_hint).
func endVerificationSession(t *testing.T) {
	if tokenRes.raw == "" || tokenRes.provider == nil {
		logf(t, "no verification session to end")
		return
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := tokenRes.provider.Claims(&meta); err != nil || meta.EndSession == "" {
		fatalf(t, "no end_session_endpoint")
	}
	s := newSession(t, cfg)
	s.navigate(t, meta.EndSession+"?client_id="+url.QueryEscape(cfg.VerifyClientID)+"&id_token_hint="+url.QueryEscape(tokenRes.raw))
	logf(t, "verification client session ended at %s", s.url())
}

// ---- 5. Public exposure ----------------------------------------------------

func checkPublicExposure(t *testing.T) {
	ctx := context.Background()
	c := httpClient(cfg, nil)
	authOrigin := origin(cfg.Issuer)
	check(t, "public_discovery_and_login_page", func(t *testing.T) {
		r, err := do(ctx, c, http.MethodGet, cfg.Issuer+"/.well-known/openid-configuration", nil)
		if err != nil || r.Status != http.StatusOK {
			failf(t, "public discovery: %v %v", status(r), err)
		}
		login := cfg.Issuer + "/protocol/openid-connect/auth?client_id=" + cfg.AppClientID +
			"&response_type=code&scope=openid&code_challenge_method=S256&code_challenge=" + strings.Repeat("A", 43) +
			"&state=" + randomToken() + "&redirect_uri=" + url.QueryEscape(cfg.AppURL+"/auth/callback")
		r, err = do(ctx, c, http.MethodGet, login, nil)
		if err != nil || r.Status != http.StatusOK {
			fatalf(t, "public login page: %v %v", status(r), err)
		}
		if !strings.Contains(r.Body, strings.TrimPrefix(cfg.PasskeyButton, "#")) {
			failf(t, "login page does not offer passkey sign-in")
		}
		if strings.Contains(r.Body, "/login-actions/registration") || strings.Contains(r.Body, "kc-registration") {
			failf(t, "login page links to self-registration")
		}
	})
	check(t, "self_registration_disabled", func(t *testing.T) {
		u := cfg.Issuer + "/protocol/openid-connect/registrations?client_id=" + cfg.AppClientID +
			"&response_type=code&scope=openid&redirect_uri=" + url.QueryEscape(cfg.AppURL+"/auth/callback")
		r, err := do(ctx, c, http.MethodGet, u, nil)
		if err != nil {
			fatalf(t, "%v", err)
		}
		if strings.Contains(r.Body, "kc-register-form") {
			failf(t, "the registration form is served (status %d)", r.Status)
		}
		logf(t, "registrations endpoint answered %d without a registration form", r.Status)
	})
	check(t, "admin_and_management_paths_not_public", func(t *testing.T) {
		for _, p := range cfg.DeniedAuthPaths {
			for _, m := range []string{http.MethodGet, http.MethodPost} {
				r, err := do(ctx, c, m, authOrigin+p, nil)
				if err != nil {
					failf(t, "%s %s: %v", m, p, err)
					continue
				}
				if r.Status != http.StatusNotFound || strings.TrimSpace(r.Body) != cfg.EdgeDenyBody {
					failf(t, "%s %s = %d (want the load balancer's fixed 404; the request reached something behind it)", m, p, r.Status)
				}
			}
		}
	})
	check(t, "management_ports_closed", func(t *testing.T) {
		h := host(cfg.Issuer)
		for _, port := range cfg.ClosedPorts {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(h, fmt.Sprint(port)), 5*time.Second)
			if err == nil {
				_ = conn.Close()
				failf(t, "%s:%d accepts connections", h, port)
			}
		}
	})
	check(t, "plain_http_redirects_to_https", func(t *testing.T) {
		r, err := do(ctx, c, http.MethodGet, "http://"+host(cfg.Issuer)+"/realms/devmoto/", nil)
		if err != nil || (r.Status != http.StatusMovedPermanently && r.Status != http.StatusPermanentRedirect) || !strings.HasPrefix(r.Location, "https://") {
			failf(t, "http:// = %v -> %q, want a permanent redirect to https", status(r), r.Location)
		}
	})
}

// ---- helpers ---------------------------------------------------------------

func status(r *response) any {
	if r == nil {
		return "no response"
	}
	return r.Status
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

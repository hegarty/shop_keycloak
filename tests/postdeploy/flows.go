//go:build postdeploy

package postdeploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// identity is the app's view of the signed-in user (GET PD_IDENTITY_PATH).
type identity struct {
	Issuer  string   `json:"issuer"`
	Subject string   `json:"subject"`
	Name    string   `json:"name"`
	Roles   []string `json:"roles"`
}

// appSignIn drives the application's real login: an unauthenticated visit
// to a protected route, the redirect to Keycloak (checked for PKCE S256),
// the passkey ceremony, and the callback back into the app. It returns the
// identity the app reports and the app's session cookie value.
func appSignIn(t *testing.T, s *session) (identity, string) {
	t.Helper()
	cfg := s.cfg
	s.navigate(t, cfg.AppURL+cfg.AllowedPath)
	auth := s.waitURL(t, "redirect to the Keycloak authorization endpoint", func(u *url.URL) bool {
		return u.Host == hostPort(cfg.Issuer) && strings.HasSuffix(u.Path, "/protocol/openid-connect/auth")
	})
	q := auth.Query()
	for k, want := range map[string]string{"client_id": cfg.AppClientID, "response_type": "code", "code_challenge_method": "S256"} {
		if got := q.Get(k); got != want {
			failf(t, "app authorization request: %s=%q, want %q", k, got, want)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if q.Get(k) == "" {
			failf(t, "app authorization request has no %s", k)
		}
	}
	if got := q.Get("redirect_uri"); got != cfg.AppURL+"/auth/callback" {
		failf(t, "app redirect_uri = %q, want %s/auth/callback", got, cfg.AppURL)
	}
	s.passkeySignIn(t)
	s.waitURL(t, "return to "+cfg.AllowedPath+" after sign-in", func(u *url.URL) bool {
		return u.Host == hostPort(cfg.AppURL) && u.Path == cfg.AllowedPath
	})
	c, err := s.cookie(cfg.SessionName, cfg.AppURL)
	if err != nil {
		fatalf(t, "after sign-in: %v", err)
	}
	report.addSecret(c.Value)

	s.navigate(t, cfg.AppURL+cfg.IdentityPath)
	var id identity
	if err := json.Unmarshal([]byte(s.bodyText(t)), &id); err != nil {
		fatalf(t, "%s did not return identity JSON", cfg.IdentityPath)
	}
	return id, c.Value
}

// tokenResult is a real ID token obtained with the dedicated verification
// client through Authorization Code + PKCE S256.
type tokenResult struct {
	raw      string
	nonce    string
	provider *oidc.Provider
	token    *oidc.IDToken
	err      error
}

var (
	tokenOnce sync.Once
	tokenRes  tokenResult
)

// verificationToken runs the verification client's code flow once per run
// (in its own browser context, so check 2's app sign-in still has to use
// the passkey) and shares the validated result.
func verificationToken(t *testing.T, cfg *Config) tokenResult {
	t.Helper()
	tokenOnce.Do(func() { tokenRes = runCodeFlow(t, cfg) })
	if tokenRes.err != nil {
		fatalf(t, "verification client code flow: %v", tokenRes.err)
	}
	if tokenRes.token == nil {
		fatalf(t, "verification client code flow did not complete (see the first check that ran it)")
	}
	return tokenRes
}

func runCodeFlow(t *testing.T, cfg *Config) (res tokenResult) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*cfg.StepTimeout)
	defer cancel()
	hc := httpClient(cfg, nil)
	hc.CheckRedirect = nil
	ctx = oidc.ClientContext(ctx, hc)

	provider, err := oidc.NewProvider(ctx, cfg.Issuer) // fails unless discovery's issuer is exact
	if err != nil {
		res.err = err
		return res
	}
	res.provider = provider
	redirect, err := url.Parse(cfg.VerifyRedirect)
	if err != nil || redirect.Hostname() != "127.0.0.1" {
		res.err = errors.New("PD_VERIFY_REDIRECT_URI must be an http://127.0.0.1:<port>/... loopback URI")
		return res
	}
	ln, err := net.Listen("tcp", redirect.Host)
	if err != nil {
		res.err = err
		return res
	}
	type cb struct{ code, state, iss, errCode string }
	got := make(chan cb, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != redirect.Path {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		select {
		case got <- cb{q.Get("code"), q.Get("state"), q.Get("iss"), q.Get("error")}:
		default:
		}
		_, _ = w.Write([]byte("received; you can close this page\n"))
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	conf := oauth2.Config{
		ClientID: cfg.VerifyClientID, ClientSecret: cfg.VerifySecret,
		Endpoint: provider.Endpoint(), RedirectURL: cfg.VerifyRedirect,
		Scopes: []string{oidc.ScopeOpenID, "profile"},
	}
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	report.addSecret(state, nonce, verifier, cfg.VerifySecret)
	res.nonce = nonce

	s := newSession(t, cfg)
	s.navigate(t, conf.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
	s.passkeySignIn(t)
	var c cb
	select {
	case c = <-got:
	case <-ctx.Done():
		res.err = errors.New("no authorization response on the loopback redirect")
		return res
	}
	report.addSecret(c.code)
	switch {
	case c.errCode != "":
		res.err = errors.New("authorization error: " + c.errCode)
		return res
	case c.state != state:
		res.err = errors.New("state mismatch on the authorization response")
		return res
	case c.iss != "" && c.iss != cfg.Issuer:
		res.err = errors.New("authorization response iss does not match the issuer")
		return res
	}
	tok, err := conf.Exchange(ctx, c.code, oauth2.VerifierOption(verifier))
	if err != nil {
		res.err = errors.New("token exchange failed (PKCE verifier, client auth or code)")
		return res
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		res.err = errors.New("token response has no id_token")
		return res
	}
	report.addSecret(raw, tok.AccessToken, tok.RefreshToken)
	res.raw = raw
	idt, err := provider.Verifier(&oidc.Config{ClientID: cfg.VerifyClientID}).Verify(ctx, raw)
	if err != nil {
		res.err = errors.New("ID token failed verification: " + err.Error())
		return res
	}
	res.token = idt
	return res
}

// jwtHeader decodes a compact JWS header.
func jwtHeader(raw string) (alg, kid string, err error) {
	part, _, ok := strings.Cut(raw, ".")
	if !ok {
		return "", "", errors.New("not a compact JWS")
	}
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return "", "", err
	}
	var h struct{ Alg, Kid string }
	if err := json.Unmarshal(b, &h); err != nil {
		return "", "", err
	}
	return h.Alg, h.Kid, nil
}

// appClient is a plain HTTP client carrying (only) the given app session.
func appClient(cfg *Config, sessionValue string) *http.Client {
	jar := newJar()
	if sessionValue != "" {
		u, _ := url.Parse(cfg.AppURL)
		jar.SetCookies(u, []*http.Cookie{{Name: cfg.SessionName, Value: sessionValue, Path: "/", Secure: true}})
	}
	return httpClient(cfg, jar)
}

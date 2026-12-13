// Command fixture provisions (or rotates) the dedicated STAGING post-deploy
// fixture: user pd-fixture in group devmoto-viewers, with exactly one
// passkey, and stores that passkey's private key in Secrets Manager
// (keycloak/staging/verify-fixture) for tests/postdeploy.
//
// It enrolls the passkey through Keycloak's real registration ceremony
// using only documented features: a one-time password on the fixture user,
// the staging-only devmoto-fixture-enroll client (whose browser-flow
// override accepts that password), the webauthn-register-passwordless
// application-initiated action (kc_action), and a Chrome virtual
// authenticator whose credential is then exported. Afterwards - also on
// failure - it deletes the password and disables the client again.
//
// Admin access is private: run it through a port-forward to STAGING
//
//	kubectl -n keycloak-staging port-forward svc/keycloak-http 18080:8080
//	go run ./cmd/fixture -issuer https://auth.staging.devmoto.us/realms/devmoto
//
// See docs/verification.md ("Fixture").
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

type opts struct {
	issuer, adminURL, realm, username, group, enrollClient, enrollRedirect string
	adminSecretID, fixtureSecretID, out                                    string
	headless                                                               bool
	registerButton                                                         string
	timeout                                                                time.Duration
}

func main() {
	var o opts
	flag.StringVar(&o.issuer, "issuer", "", "staging issuer, e.g. https://auth.staging.devmoto.us/realms/devmoto (required)")
	flag.StringVar(&o.adminURL, "admin-url", "http://localhost:18080", "private admin base URL (port-forward to the STAGING keycloak-http service)")
	flag.StringVar(&o.realm, "realm", "devmoto", "realm")
	flag.StringVar(&o.username, "username", "pd-fixture", "fixture username")
	flag.StringVar(&o.group, "group", "devmoto-viewers", "group granting the fixture's expected roles")
	flag.StringVar(&o.enrollClient, "enroll-client", "devmoto-fixture-enroll", "staging-only enrollment client")
	flag.StringVar(&o.enrollRedirect, "enroll-redirect", "http://127.0.0.1:53683/enrolled", "its loopback redirect URI")
	flag.StringVar(&o.adminSecretID, "admin-secret-id", "keycloak/staging/reconciler", "Secrets Manager secret with {client_id, client_secret} of a master-realm admin client")
	flag.StringVar(&o.fixtureSecretID, "fixture-secret-id", "keycloak/staging/verify-fixture", "Secrets Manager secret to write the fixture to (empty: don't)")
	flag.StringVar(&o.out, "out", "", "also write the fixture JSON to this file (mode 600) for local runs")
	flag.StringVar(&o.registerButton, "register-button", "#registerWebAuthn", "selector of Keycloak's passkey registration button")
	flag.BoolVar(&o.headless, "headless", true, "headless browser")
	flag.DurationVar(&o.timeout, "timeout", 3*time.Minute, "overall timeout")
	flag.Parse()
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		os.Exit(1)
	}
}

func run(o opts) error {
	iss, err := url.Parse(o.issuer)
	if err != nil || iss.Scheme != "https" || !strings.Contains(iss.Hostname(), "staging") {
		return errors.New("-issuer must be the https STAGING issuer (this tool never touches production)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	sm := secretsmanager.NewFromConfig(awsCfg)
	adm, err := newAdmin(ctx, sm, o)
	if err != nil {
		return err
	}

	userID, err := adm.ensureUser(ctx, o.username)
	if err != nil {
		return err
	}
	if err := adm.ensureGroup(ctx, userID, o.group); err != nil {
		return err
	}
	if err := adm.deleteCredentials(ctx, userID, "webauthn-passwordless", "password"); err != nil {
		return err
	}
	password := randomString(32)
	if err := adm.put(ctx, "/users/"+userID+"/reset-password", map[string]any{"type": "password", "value": password, "temporary": false}); err != nil {
		return fmt.Errorf("setting the one-time password: %w", err)
	}
	clientUUID, err := adm.setClientEnabled(ctx, o.enrollClient, "", true)
	// Always undo: delete the one-time password and disable the client.
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		if err := adm.deleteCredentials(cctx, userID, "password"); err != nil {
			fmt.Fprintln(os.Stderr, "fixture: WARNING could not delete the one-time password:", err)
		}
		if _, err := adm.setClientEnabled(cctx, o.enrollClient, clientUUID, false); err != nil {
			fmt.Fprintln(os.Stderr, "fixture: WARNING could not disable", o.enrollClient+":", err)
		}
	}()
	if err != nil {
		return err
	}

	cred, err := enroll(ctx, o, password)
	if err != nil {
		return err
	}
	if string(cred.UserHandle) != userID {
		return errors.New("the enrolled passkey's user handle is not the fixture's user ID")
	}
	fixture := map[string]any{
		"username":       o.username,
		"subject":        userID,
		"rp_id":          iss.Hostname(),
		"credential_id":  base64.RawURLEncoding.EncodeToString(cred.CredentialID),
		"private_key":    base64.StdEncoding.EncodeToString(cred.PrivateKey),
		"user_handle":    base64.RawURLEncoding.EncodeToString(cred.UserHandle),
		"expected_roles": []string{"viewer"},
		"provisioned_at": time.Now().UTC().Format(time.RFC3339),
	}
	doc, _ := json.Marshal(fixture)
	if o.fixtureSecretID != "" {
		if _, err := sm.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{SecretId: aws.String(o.fixtureSecretID), SecretString: aws.String(string(doc))}); err != nil {
			return fmt.Errorf("writing %s: %w", o.fixtureSecretID, err)
		}
	}
	if o.out != "" {
		if err := os.WriteFile(o.out, doc, 0o600); err != nil {
			return err
		}
	}
	sum := sha256.Sum256(cred.CredentialID)
	fmt.Printf("fixture %s ready: subject=%s rp_id=%s credential_sha256=%x stored_in=%q\n", o.username, userID, iss.Hostname(), sum[:8], o.fixtureSecretID)
	return nil
}

// enroll signs in through the enrollment client with the one-time password
// and lets Keycloak's passkey registration run against a virtual
// authenticator, then exports the new credential.
func enroll(ctx context.Context, o opts, password string) (*proto.WebAuthnCredential, error) {
	redirect, _ := url.Parse(o.enrollRedirect)
	ln, err := net.Listen("tcp", redirect.Host)
	if err != nil {
		return nil, err
	}
	got := make(chan url.Values, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.URL.Query():
		default:
		}
		_, _ = io.WriteString(w, "enrolled\n")
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	u, err := launcher.New().Headless(o.headless).Leakless(true).Launch()
	if err != nil {
		return nil, fmt.Errorf("launching browser: %w", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		return nil, err
	}
	defer b.Close()
	page, err := b.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return nil, err
	}
	page = page.Context(ctx)
	if err := (proto.WebAuthnEnable{}).Call(page); err != nil {
		return nil, err
	}
	va, err := proto.WebAuthnAddVirtualAuthenticator{Options: &proto.WebAuthnVirtualAuthenticatorOptions{
		Protocol: proto.WebAuthnAuthenticatorProtocolCtap2, Transport: proto.WebAuthnAuthenticatorTransportInternal,
		HasResidentKey: true, HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true,
	}}.Call(page)
	if err != nil {
		return nil, err
	}
	// Keycloak asks for a label for the new passkey with window.prompt.
	wait, handle := page.HandleDialog()
	go func() {
		wait()
		_ = handle(&proto.PageHandleJavaScriptDialog{Accept: true, PromptText: "postdeploy fixture"})
	}()

	state := randomString(24)
	verifier := randomString(48)
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {o.enrollClient}, "response_type": {"code"}, "scope": {"openid"},
		"redirect_uri": {o.enrollRedirect}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"},
		"kc_action": {"webauthn-register-passwordless"}, "prompt": {"login"},
	}
	if err := page.Navigate(o.issuer + "/protocol/openid-connect/auth?" + q.Encode()); err != nil {
		return nil, err
	}
	for sel, val := range map[string]string{"#username": o.username, "#password": password} {
		el, err := page.Element(sel)
		if err != nil {
			return nil, fmt.Errorf("enrollment login form (%s): %w", sel, err)
		}
		if err := el.Input(val); err != nil {
			return nil, err
		}
	}
	login, err := page.Element("#kc-login")
	if err != nil {
		return nil, err
	}
	if err := login.Click(proto.InputMouseButtonLeft, 1); err != nil {
		return nil, err
	}
	reg, err := page.Element(o.registerButton)
	if err != nil {
		return nil, fmt.Errorf("passkey registration page (%s): %w", o.registerButton, err)
	}
	// The login theme wires the button from a module script that can run after
	// the element exists; a click before that does nothing. Wait for the page
	// to settle, then click again if the ceremony has not finished.
	_ = page.WaitLoad()
	_ = page.WaitIdle(5 * time.Second)
	var v url.Values
wait:
	for attempt := 1; ; attempt++ {
		if err := reg.Click(proto.InputMouseButtonLeft, 1); err != nil && attempt == 1 {
			return nil, err
		}
		select {
		case v = <-got:
			break wait
		case <-time.After(15 * time.Second):
			if attempt == 3 {
				return nil, fmt.Errorf("enrollment did not complete after %d clicks (%s)", attempt, describePage(page))
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("timed out waiting for enrollment to complete (%s)", describePage(page))
		}
	}
	if v.Get("state") != state {
		return nil, errors.New("state mismatch on the enrollment redirect")
	}
	if e := v.Get("error"); e != "" {
		return nil, errors.New("enrollment returned error " + e)
	}
	creds, err := proto.WebAuthnGetCredentials{AuthenticatorID: va.AuthenticatorID}.Call(page)
	if err != nil {
		return nil, err
	}
	issHost := hostOf(o.issuer)
	for _, c := range creds.Credentials {
		if c.RpID == issHost && c.IsResidentCredential {
			return c, nil
		}
	}
	return nil, errors.New("no resident passkey for the issuer host was created")
}

// describePage reports where the browser stopped: the path (no query string,
// which can carry codes) plus the page title, first heading and any alert or
// field-error text. Never form values.
func describePage(page *rod.Page) string {
	p := page.Context(context.Background()).Timeout(5 * time.Second)
	info, err := p.Info()
	if err != nil {
		return "page unavailable: " + err.Error()
	}
	where := info.URL
	if u, err := url.Parse(info.URL); err == nil {
		where = u.Scheme + "://" + u.Host + u.Path
	}
	res, err := p.Eval(`() => [document.title,
		(document.querySelector("h1") || {}).innerText || "",
		Array.from(document.querySelectorAll("[class*=alert], [id^=input-error], .kc-feedback-text")).map(e => e.innerText.trim()).filter(Boolean).join(" / ")
	].join(" | ")`)
	if err != nil {
		return where
	}
	return where + " | " + res.Value.Str()
}

// ---- admin API ------------------------------------------------------------

type admin struct {
	base  string // <admin-url>/admin/realms/<realm>
	token string
	hc    *http.Client
}

func newAdmin(ctx context.Context, sm *secretsmanager.Client, o opts) (*admin, error) {
	out, err := sm.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(o.adminSecretID)})
	if err != nil || out.SecretString == nil {
		return nil, fmt.Errorf("reading %s: %v", o.adminSecretID, err)
	}
	var c struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if json.Unmarshal([]byte(*out.SecretString), &c) != nil || c.ClientSecret == "" {
		return nil, fmt.Errorf("%s must be JSON {client_id, client_secret}", o.adminSecretID)
	}
	if c.ClientID == "" {
		c.ClientID = "shop-keycloak-reconciler"
	}
	hc := &http.Client{Timeout: 20 * time.Second}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.adminURL, "/")+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin token (is the port-forward running?): %w", err)
	}
	defer res.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&tok) != nil || tok.AccessToken == "" {
		return nil, fmt.Errorf("admin token: HTTP %d", res.StatusCode)
	}
	return &admin{base: strings.TrimRight(o.adminURL, "/") + "/admin/realms/" + o.realm, token: tok.AccessToken, hc: hc}, nil
}

func (a *admin) call(ctx context.Context, method, path string, body, out any) (http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := a.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s: HTTP %d", method, strings.SplitN(path, "?", 2)[0], res.StatusCode)
	}
	if out != nil {
		return res.Header, json.NewDecoder(res.Body).Decode(out)
	}
	return res.Header, nil
}

func (a *admin) put(ctx context.Context, path string, body any) error {
	_, err := a.call(ctx, http.MethodPut, path, body, nil)
	return err
}

// fixtureEmail is a reserved, undeliverable address (RFC 2606 ".invalid"):
// the devmoto user profile requires email, firstName and lastName, and a user
// missing one is sent to "Update Account Information" before any kc_action,
// so the passkey registration page never appears.
const fixtureEmail = "pd-fixture@devmoto.invalid"

func (a *admin) ensureUser(ctx context.Context, username string) (string, error) {
	profile := map[string]any{
		"username": username, "enabled": true, "firstName": "Post-deploy", "lastName": "Fixture",
		"email": fixtureEmail, "emailVerified": true,
	}
	var users []struct{ ID, Username string }
	if _, err := a.call(ctx, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(username), nil, &users); err != nil {
		return "", err
	}
	for _, u := range users {
		if u.Username == username {
			// Reuse keeps the subject stable across rotations; refresh the
			// required profile fields in case an older run created it without them.
			if err := a.put(ctx, "/users/"+u.ID, profile); err != nil {
				return "", fmt.Errorf("updating the fixture user's profile: %w", err)
			}
			return u.ID, nil
		}
	}
	h, err := a.call(ctx, http.MethodPost, "/users", profile, nil)
	if err != nil {
		return "", err
	}
	loc := h.Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:], nil
}

func (a *admin) ensureGroup(ctx context.Context, userID, group string) error {
	var groups []struct{ ID, Name string }
	if _, err := a.call(ctx, http.MethodGet, "/groups?exact=true&search="+url.QueryEscape(group), nil, &groups); err != nil {
		return err
	}
	for _, g := range groups {
		if g.Name == group {
			return a.put(ctx, "/users/"+userID+"/groups/"+g.ID, nil)
		}
	}
	return fmt.Errorf("group %s not found (has the realm been reconciled?)", group)
}

func (a *admin) deleteCredentials(ctx context.Context, userID string, types ...string) error {
	var creds []struct{ ID, Type string }
	if _, err := a.call(ctx, http.MethodGet, "/users/"+userID+"/credentials", nil, &creds); err != nil {
		return err
	}
	for _, c := range creds {
		for _, t := range types {
			if c.Type == t {
				if _, err := a.call(ctx, http.MethodDelete, "/users/"+userID+"/credentials/"+c.ID, nil, nil); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (a *admin) setClientEnabled(ctx context.Context, clientID, uuid string, enabled bool) (string, error) {
	if uuid == "" {
		var cs []map[string]any
		if _, err := a.call(ctx, http.MethodGet, "/clients?clientId="+url.QueryEscape(clientID), nil, &cs); err != nil {
			return "", err
		}
		if len(cs) != 1 {
			return "", fmt.Errorf("client %s not found (has the staging realm been reconciled?)", clientID)
		}
		uuid, _ = cs[0]["id"].(string)
	}
	var rep map[string]any
	if _, err := a.call(ctx, http.MethodGet, "/clients/"+uuid, nil, &rep); err != nil {
		return uuid, err
	}
	rep["enabled"] = enabled
	return uuid, a.put(ctx, "/clients/"+uuid, rep)
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

func hostOf(raw string) string {
	u, _ := url.Parse(raw)
	return u.Hostname()
}

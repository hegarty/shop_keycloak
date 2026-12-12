//go:build postdeploy

// Package postdeploy verifies a deployed Keycloak + DevMoto app environment
// from the outside, the way a user's phone or laptop reaches it. See
// docs/verification.md for inputs, fixtures, invocation and a sample result.
package postdeploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// Config is every documented input (docs/verification.md, "Inputs").
type Config struct {
	Issuer         string // exact expected issuer, e.g. https://auth.staging.devmoto.us/realms/devmoto
	AppURL         string // app base URL, e.g. https://app.staging.devmoto.us
	AppClientID    string
	VerifyClientID string
	VerifyRedirect string // loopback redirect registered on the verification client

	AllowedPath  string // a route the fixture's role may use
	DeniedPath   string // a route outside the fixture's permissions
	IdentityPath string // JSON identity of the signed-in user
	LogoutPath   string
	LoggedOut    string // post-logout landing path
	SessionName  string // app session cookie

	PasskeyButton   string   // selector of Keycloak's passkey sign-in button
	DeniedAuthPaths []string // must not be reachable on the public Keycloak host
	EdgeDenyBody    string   // body of the load balancer's fixed 404
	ClosedPorts     []int    // must not accept TCP on the public host

	ReadyTimeout time.Duration // readiness wait (the only retried step)
	HTTPTimeout  time.Duration // each HTTP request
	StepTimeout  time.Duration // each browser step

	Headless     bool
	BrowserBin   string
	ArtifactsDir string

	PersistencePhase    string // capture | verify
	PersistenceSnapshot string

	Fixture      Fixture
	VerifySecret string
}

// Fixture is the dedicated staging passkey user (docs/verification.md,
// "Fixture"). Stored as JSON in Secrets Manager keycloak/staging/verify-fixture.
type Fixture struct {
	Username      string   `json:"username"`
	Subject       string   `json:"subject"`
	RPID          string   `json:"rp_id"`
	CredentialID  string   `json:"credential_id"` // base64url
	PrivateKey    string   `json:"private_key"`   // base64 PKCS#8 (P-256)
	UserHandle    string   `json:"user_handle"`   // base64url
	ExpectedRoles []string `json:"expected_roles"`
}

func (f Fixture) decode() (credID, key, handle []byte, err error) {
	if credID, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(f.CredentialID, "=")); err != nil {
		return nil, nil, nil, errors.New("fixture credential_id is not base64url")
	}
	if key, err = base64.StdEncoding.DecodeString(f.PrivateKey); err != nil {
		return nil, nil, nil, errors.New("fixture private_key is not base64")
	}
	if handle, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(f.UserHandle, "=")); err != nil {
		return nil, nil, nil, errors.New("fixture user_handle is not base64url")
	}
	return credID, key, handle, nil
}

// LoadConfig reads the environment and the fixture/credential sources. Every
// problem is reported at once; any problem is a failed (non-zero) run.
func LoadConfig(ctx context.Context) (*Config, error) {
	var errs []string
	req := func(k string) string {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			errs = append(errs, k+" is required")
		}
		return v
	}
	def := func(k, d string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return d
	}
	dur := func(k string, d time.Duration) time.Duration {
		v := def(k, "")
		if v == "" {
			return d
		}
		x, err := time.ParseDuration(v)
		if err != nil || x <= 0 {
			errs = append(errs, k+" must be a positive duration")
			return d
		}
		return x
	}
	c := &Config{
		Issuer:         strings.TrimRight(req("PD_ISSUER"), "/"),
		AppURL:         strings.TrimRight(req("PD_APP_URL"), "/"),
		AppClientID:    def("PD_APP_CLIENT_ID", "devmoto-app"),
		VerifyClientID: def("PD_VERIFY_CLIENT_ID", "devmoto-verify"),
		VerifyRedirect: def("PD_VERIFY_REDIRECT_URI", "http://127.0.0.1:53682/callback"),
		AllowedPath:    def("PD_ALLOWED_PATH", "/catalog"),
		DeniedPath:     def("PD_DENIED_PATH", "/skus/new"),
		IdentityPath:   def("PD_IDENTITY_PATH", "/auth/me"),
		LogoutPath:     def("PD_LOGOUT_PATH", "/logout"),
		LoggedOut:      def("PD_LOGGED_OUT_PATH", "/auth/logged-out"),
		SessionName:    def("PD_SESSION_COOKIE", "__Host-pp_session"),
		PasskeyButton:  def("PD_PASSKEY_BUTTON", "#authenticateWebAuthnButton"),
		DeniedAuthPaths: split(def("PD_DENIED_AUTH_PATHS",
			"/admin/,/admin/master/console/,/admin/realms/devmoto/users,/realms/master/.well-known/openid-configuration,/realms/master/protocol/openid-connect/auth,/metrics,/health,/health/ready,/health/live,/q/health,"+
				// Traversal into the master realm and admin API through an allowed prefix.
				"/realms/devmoto/%2e%2e/master/.well-known/openid-configuration,/realms/devmoto/%2E%2E/master/protocol/openid-connect/auth,"+
				"/realms/devmoto/..%2fmaster/.well-known/openid-configuration,/realms/devmoto/../master/.well-known/openid-configuration,"+
				"/resources/%2e%2e/admin/,/resources/..;/admin/,/realms/devmoto/%5c..%5cmaster/.well-known/openid-configuration")),
		EdgeDenyBody: def("PD_EDGE_DENY_BODY", "Not Found"),
		ReadyTimeout: dur("PD_READY_TIMEOUT", 5*time.Minute),
		HTTPTimeout:  dur("PD_HTTP_TIMEOUT", 15*time.Second),
		StepTimeout:  dur("PD_STEP_TIMEOUT", 45*time.Second),
		Headless:     def("PD_HEADLESS", "true") != "false",
		BrowserBin:   def("PD_BROWSER_BIN", ""),
		ArtifactsDir: def("PD_ARTIFACTS_DIR", "artifacts"),

		PersistencePhase:    def("PD_PERSISTENCE_PHASE", ""),
		PersistenceSnapshot: def("PD_PERSISTENCE_SNAPSHOT", "persistence-snapshot.json"),
	}
	for _, p := range split(def("PD_CLOSED_PORTS", "9000,8080,8443")) {
		n, err := strconv.Atoi(p)
		if err != nil {
			errs = append(errs, "PD_CLOSED_PORTS must be a comma-separated list of ports")
			break
		}
		c.ClosedPorts = append(c.ClosedPorts, n)
	}
	for _, u := range []struct{ name, v string }{{"PD_ISSUER", c.Issuer}, {"PD_APP_URL", c.AppURL}} {
		if p, err := url.Parse(u.v); u.v != "" && (err != nil || p.Scheme != "https" || p.Host == "") {
			errs = append(errs, u.name+" must be an https URL")
		}
	}
	if c.Issuer != "" && c.AppURL != "" && host(c.Issuer) == host(c.AppURL) {
		errs = append(errs, "PD_ISSUER and PD_APP_URL must be different hosts")
	}
	// The fixtures exist only in staging; refuse to point the suite at
	// production by accident.
	if c.Issuer != "" && !strings.Contains(host(c.Issuer), "staging") && os.Getenv("PD_ALLOW_NON_STAGING") != "1" {
		errs = append(errs, "PD_ISSUER is not a staging host (set PD_ALLOW_NON_STAGING=1 only for a dedicated non-production environment)")
	}

	src, err := newSecretSource(ctx)
	if err != nil {
		errs = append(errs, err.Error())
	} else {
		raw, err := src.get(ctx, "PD_FIXTURE")
		if err != nil {
			errs = append(errs, "missing fixture: "+err.Error())
		} else if err := json.Unmarshal([]byte(raw), &c.Fixture); err != nil {
			errs = append(errs, "missing fixture: fixture is not valid JSON of the documented shape")
		} else if c.Fixture.Subject == "" || c.Fixture.CredentialID == "" || c.Fixture.PrivateKey == "" || c.Fixture.UserHandle == "" || c.Fixture.RPID == "" || len(c.Fixture.ExpectedRoles) == 0 {
			errs = append(errs, "missing fixture: subject, rp_id, credential_id, private_key, user_handle and expected_roles are all required")
		} else if _, _, _, err := c.Fixture.decode(); err != nil {
			errs = append(errs, "missing fixture: "+err.Error())
		} else if c.Issuer != "" && c.Fixture.RPID != host(c.Issuer) {
			errs = append(errs, "fixture rp_id does not match the issuer host")
		}
		raw, err = src.get(ctx, "PD_VERIFY_CREDENTIALS")
		if err != nil {
			errs = append(errs, "missing verification client secret: "+err.Error())
		} else {
			var s struct {
				ClientSecret string `json:"client_secret"`
			}
			if json.Unmarshal([]byte(raw), &s) != nil || s.ClientSecret == "" {
				errs = append(errs, `verification client secret must be JSON {"client_secret": "..."}`)
			}
			c.VerifySecret = s.ClientSecret
		}
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "\n  - "))
	}
	return c, nil
}

// secretSource reads <PREFIX>_SECRET_ID from Secrets Manager, or
// <PREFIX>_FILE from a local file readable only by its owner.
type secretSource struct{ sm *secretsmanager.Client }

func newSecretSource(ctx context.Context) (*secretSource, error) {
	if os.Getenv("PD_FIXTURE_SECRET_ID") == "" && os.Getenv("PD_VERIFY_CREDENTIALS_SECRET_ID") == "" {
		return &secretSource{}, nil
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	return &secretSource{sm: secretsmanager.NewFromConfig(cfg)}, nil
}

func (s *secretSource) get(ctx context.Context, prefix string) (string, error) {
	if id := os.Getenv(prefix + "_SECRET_ID"); id != "" {
		if s.sm == nil {
			return "", fmt.Errorf("%s_SECRET_ID set but no AWS client", prefix)
		}
		out, err := s.sm.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(id)})
		if err != nil {
			return "", fmt.Errorf("reading %s: %v", id, errors.Unwrap(err))
		}
		if out.SecretString == nil || *out.SecretString == "" {
			return "", fmt.Errorf("%s has no value (provision it: docs/verification.md)", id)
		}
		return *out.SecretString, nil
	}
	if f := os.Getenv(prefix + "_FILE"); f != "" {
		st, err := os.Stat(f)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %v", prefix, err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s_FILE must not be readable by group or others (chmod 600)", prefix)
		}
		b, err := os.ReadFile(f) //nolint:gosec // operator-supplied path
		return string(b), err
	}
	return "", fmt.Errorf("set %s_SECRET_ID (Secrets Manager) or %s_FILE (local, mode 600)", prefix, prefix)
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// origin returns scheme://host of a URL.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

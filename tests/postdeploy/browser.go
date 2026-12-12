//go:build postdeploy

package postdeploy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// session is one isolated browser context (its own cookies) with a virtual
// WebAuthn authenticator holding the fixture passkey.
type session struct {
	cfg  *Config
	ctx  *rod.Browser
	page *rod.Page
}

var (
	browserOnce sync.Once
	browser     *rod.Browser
	browserErr  error

	counterMu   sync.Mutex
	lastCounter int64
)

func sharedBrowser(cfg *Config) (*rod.Browser, error) {
	browserOnce.Do(func() {
		l := launcher.New().Headless(cfg.Headless).Leakless(true)
		if cfg.BrowserBin != "" {
			l = l.Bin(cfg.BrowserBin)
		}
		u, err := l.Launch()
		if err != nil {
			browserErr = fmt.Errorf("launching browser: %w", err)
			return
		}
		browser = rod.New().ControlURL(u)
		browserErr = browser.Connect()
	})
	return browser, browserErr
}

func closeBrowser() {
	if browser != nil {
		_ = browser.Close()
	}
}

// nextSignCount returns a signature counter strictly greater than any the
// relying party can have stored for the fixture credential: Keycloak rejects
// a counter that does not increase, and the private key is reused across
// runs and deployments. Unix time (seconds) only grows, fits the uint32
// counter until 2106, and successive pages in one run step past each other.
func nextSignCount() int {
	counterMu.Lock()
	defer counterMu.Unlock()
	n := time.Now().Unix()
	if n <= lastCounter+10 {
		n = lastCounter + 10
	}
	lastCounter = n
	return int(n)
}

// newSession opens an incognito context and loads the fixture passkey into
// a virtual platform authenticator (resident key, user verification).
func newSession(t *testing.T, cfg *Config) *session {
	t.Helper()
	return newSessionOwned(t, t, cfg)
}

// newSessionOwned reports failures on t but closes the session when owner
// finishes, so a later check can keep using it.
func newSessionOwned(t, owner *testing.T, cfg *Config) *session {
	t.Helper()
	b, err := sharedBrowser(cfg)
	if err != nil {
		fatalf(t, "%v (browser dependencies: docs/verification.md)", err)
	}
	inc, err := b.Incognito()
	if err != nil {
		fatalf(t, "incognito context: %v", err)
	}
	page, err := inc.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		fatalf(t, "new page: %v", err)
	}
	s := &session{cfg: cfg, ctx: inc, page: page}
	owner.Cleanup(s.close)

	if err := (proto.WebAuthnEnable{}).Call(page); err != nil {
		fatalf(t, "WebAuthn.enable: %v", err)
	}
	va, err := proto.WebAuthnAddVirtualAuthenticator{Options: &proto.WebAuthnVirtualAuthenticatorOptions{
		Protocol:                    proto.WebAuthnAuthenticatorProtocolCtap2,
		Transport:                   proto.WebAuthnAuthenticatorTransportInternal,
		HasResidentKey:              true,
		HasUserVerification:         true,
		IsUserVerified:              true,
		AutomaticPresenceSimulation: true,
	}}.Call(page)
	if err != nil {
		fatalf(t, "virtual authenticator: %v", err)
	}
	credID, key, handle, err := cfg.Fixture.decode()
	if err != nil {
		fatalf(t, "fixture: %v", err)
	}
	if err := (proto.WebAuthnAddCredential{AuthenticatorID: va.AuthenticatorID, Credential: &proto.WebAuthnCredential{
		CredentialID:         credID,
		IsResidentCredential: true,
		RpID:                 cfg.Fixture.RPID,
		PrivateKey:           key,
		UserHandle:           handle,
		SignCount:            nextSignCount(),
	}}).Call(page); err != nil {
		fatalf(t, "loading fixture passkey into the virtual authenticator: %v", err)
	}
	return s
}

func (s *session) close() {
	if s.ctx != nil {
		_ = s.ctx.Close()
	}
}

func (s *session) url() string {
	info, err := s.page.Info()
	if err != nil {
		return ""
	}
	return info.URL
}

func (s *session) navigate(t *testing.T, u string) {
	t.Helper()
	if err := s.page.Timeout(s.cfg.StepTimeout).Navigate(u); err != nil {
		fatalf(t, "navigate %s: %v", u, err)
	}
	_ = s.page.Timeout(s.cfg.StepTimeout).WaitLoad()
}

// waitURL polls until the current URL satisfies pred or the step times out.
func (s *session) waitURL(t *testing.T, what string, pred func(*url.URL) bool) *url.URL {
	t.Helper()
	deadline := time.Now().Add(s.cfg.StepTimeout)
	for {
		if u, err := url.Parse(s.url()); err == nil && pred(u) {
			return u
		}
		if time.Now().After(deadline) {
			fatalf(t, "timed out waiting for %s; browser is at %s", what, s.url())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// passkeySignIn is on Keycloak's login page: it presses the passkey button
// and lets the virtual authenticator answer the WebAuthn ceremony.
func (s *session) passkeySignIn(t *testing.T) {
	t.Helper()
	s.waitURL(t, "the Keycloak login page", func(u *url.URL) bool {
		return u.Host == hostPort(s.cfg.Issuer) && strings.Contains(u.Path, "/realms/")
	})
	btn, err := s.page.Timeout(s.cfg.StepTimeout).Element(s.cfg.PasskeyButton)
	if err != nil {
		fatalf(t, "passkey button %q not found on the login page: %v", s.cfg.PasskeyButton, err)
	}
	if err := btn.Click(proto.InputMouseButtonLeft, 1); err != nil {
		fatalf(t, "pressing the passkey button: %v", err)
	}
}

// onLoginPage reports whether the browser shows Keycloak's passkey prompt
// (i.e. there is no SSO session).
func (s *session) onLoginPage(t *testing.T) bool {
	t.Helper()
	deadline := time.Now().Add(s.cfg.StepTimeout)
	for time.Now().Before(deadline) {
		u, _ := url.Parse(s.url())
		if u != nil && u.Host == hostPort(s.cfg.Issuer) {
			if has, _, _ := s.page.Has(s.cfg.PasskeyButton); has {
				return true
			}
		}
		if u != nil && u.Host == hostPort(s.cfg.AppURL) && u.Path != "/auth/login" && u.Path != "/auth/callback" {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func (s *session) bodyText(t *testing.T) string {
	t.Helper()
	el, err := s.page.Timeout(s.cfg.StepTimeout).Element("body")
	if err != nil {
		fatalf(t, "page body: %v", err)
	}
	txt, err := el.Text()
	if err != nil {
		fatalf(t, "page text: %v", err)
	}
	return txt
}

func (s *session) cookie(name, forURL string) (*proto.NetworkCookie, error) {
	cs, err := s.page.Cookies([]string{forURL})
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if c.Name == name {
			return c, nil
		}
	}
	return nil, errors.New("cookie " + name + " not set")
}

func hostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

//go:build postdeploy

package postdeploy

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hegarty/shop_keycloak/internal/redact"
)

// ---- reporting ------------------------------------------------------------

type result struct {
	Check    string   `json:"check"`
	Status   string   `json:"status"` // pass | fail
	Seconds  float64  `json:"seconds"`
	Messages []string `json:"messages,omitempty"`
}

type reporter struct {
	mu      sync.Mutex
	results []result
	secrets []string
}

var report = &reporter{}

// addSecret registers a value that must never appear in logs or artifacts,
// whatever its shape.
func (r *reporter) addSecret(vals ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.secrets = append(r.secrets, vals...)
}

func (r *reporter) clean(s string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return redact.With(s, r.secrets...)
}

// check runs one named, required check as a subtest and records its result.
// A failed check fails the run (non-zero exit); nothing is ever skipped.
func check(t *testing.T, name string, fn func(t *testing.T)) bool {
	t.Helper()
	start := time.Now()
	var msgs []string
	ok := t.Run(name, func(t *testing.T) {
		t.Cleanup(func() {
			if t.Failed() {
				msgs = append(msgs, "see test log")
			}
		})
		fn(t)
	})
	status := "pass"
	if !ok {
		status = "fail"
	}
	report.mu.Lock()
	report.results = append(report.results, result{Check: t.Name() + "/" + name, Status: status, Seconds: time.Since(start).Round(10 * time.Millisecond).Seconds(), Messages: msgs})
	report.mu.Unlock()
	return ok
}

// logf logs through the redactor. Use it (never t.Logf) for anything that
// might contain a URL, header, body or token.
func logf(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Log(report.clean(fmt.Sprintf(format, args...)))
}

func failf(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Error(report.clean(fmt.Sprintf(format, args...)))
}

func fatalf(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Fatal(report.clean(fmt.Sprintf(format, args...)))
}

// writeReport writes the redacted summary artifact and prints a table.
func writeReport(cfg *Config, env string, code int) {
	report.mu.Lock()
	res := append([]result(nil), report.results...)
	report.mu.Unlock()
	pass, fail := 0, 0
	fmt.Println("\n==== post-deploy verification summary ====")
	for _, r := range res {
		if r.Status == "pass" {
			pass++
		} else {
			fail++
		}
		fmt.Printf("%-4s %-70s %6.2fs\n", strings.ToUpper(r.Status), r.Check, r.Seconds)
	}
	fmt.Printf("==== %d passed, %d failed (exit %d) ====\n", pass, fail, code)
	if cfg == nil || cfg.ArtifactsDir == "" {
		return
	}
	doc := map[string]any{
		"environment": env, "issuer": cfg.Issuer, "app": cfg.AppURL,
		"finished_at": time.Now().UTC().Format(time.RFC3339), "passed": pass, "failed": fail, "exit_code": code,
		"checks": res,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.MkdirAll(cfg.ArtifactsDir, 0o750); err == nil {
		_ = os.WriteFile(filepath.Join(cfg.ArtifactsDir, "postdeploy-report.json"), []byte(report.clean(string(b))), 0o600)
	}
}

// ---- HTTP -----------------------------------------------------------------

// httpClient never follows redirects (checks inspect them) and uses the
// default TLS verification: system roots, hostname checked.
func httpClient(cfg *Config, jar http.CookieJar) *http.Client {
	return &http.Client{
		Timeout: cfg.HTTPTimeout,
		Jar:     jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newJar() http.CookieJar {
	j, _ := cookiejar.New(nil)
	return j
}

type response struct {
	Status   int
	Location string
	Header   http.Header
	Body     string
}

func do(ctx context.Context, c *http.Client, method, url string, hdr map[string]string) (*response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "shop_keycloak-postdeploy")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return &response{Status: res.StatusCode, Location: res.Header.Get("Location"), Header: res.Header, Body: string(b)}, nil
}

// waitReady is the only retried step: the environment may still be rolling
// out when the run starts. Everything after it gets exactly one attempt.
func waitReady(t *testing.T, cfg *Config) {
	t.Helper()
	c := httpClient(cfg, nil)
	deadline := time.Now().Add(cfg.ReadyTimeout)
	targets := []string{cfg.Issuer + "/.well-known/openid-configuration", cfg.AppURL + "/healthz"}
	for _, u := range targets {
		for attempt := 1; ; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), cfg.HTTPTimeout)
			r, err := do(ctx, c, http.MethodGet, u, nil)
			cancel()
			if err == nil && r.Status == http.StatusOK {
				logf(t, "ready: %s (attempt %d)", u, attempt)
				break
			}
			if time.Now().After(deadline) {
				if err != nil {
					fatalf(t, "not ready after %s: %s: %v", cfg.ReadyTimeout, u, err)
				}
				fatalf(t, "not ready after %s: %s returned %d", cfg.ReadyTimeout, u, r.Status)
			}
			time.Sleep(5 * time.Second)
		}
	}
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

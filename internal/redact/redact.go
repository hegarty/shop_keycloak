// Package redact removes credentials from text before the post-deploy suite
// logs it or writes it to an artifact: JWTs, authorization codes, state and
// session parameters, cookie values, client secrets, bearer tokens and
// passkey key material. It is deliberately broad: a false positive costs a
// little log readability, a false negative leaks a credential into CI logs.
package redact

import (
	"regexp"
	"strings"
)

const mask = "[REDACTED]"

var patterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	// PEM blocks (private keys, certificates with embedded material).
	{regexp.MustCompile(`-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----`), mask},
	// JWT / JWS / JWE compact serialisations.
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*(\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*)?`), mask},
	// Bearer / Basic authorization values.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`), "$1 " + mask},
	// Sensitive query / form parameters.
	{regexp.MustCompile(`(?i)\b(code|state|nonce|session_state|code_verifier|code_challenge|client_secret|id_token_hint|id_token|access_token|refresh_token|password|token|key|kc_action_token|execution|tab_id|client_data|session_code)=([^&\s"'<>]+)`), "$1=" + mask},
	// JSON fields that carry secrets or key material.
	{regexp.MustCompile(`(?i)"(client_secret|password|private_key|privateKey|credential_id|credentialId|user_handle|userHandle|id_token|access_token|refresh_token|code|session_key|secret)"\s*:\s*"[^"]*"`), `"$1":"` + mask + `"`},
	// Cookie / Set-Cookie header values (keep the cookie name).
	{regexp.MustCompile(`(?i)((?:set-)?cookie:\s*)[^\r\n]+`), "$1" + mask},
	{regexp.MustCompile(`(?i)\b(__Host-[A-Za-z0-9_-]+|KEYCLOAK_[A-Z_]+|AUTH_SESSION_ID[A-Z_]*|KC_RESTART|pp_session|pp_auth)=([^;\s]+)`), "$1=" + mask},
}

// String returns s with credentials masked.
func String(s string) string {
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// URL masks credential-bearing query parameters and fragments of a URL
// string, keeping scheme, host and path readable for the report.
func URL(u string) string {
	base, frag, hasFrag := strings.Cut(u, "#")
	base = String(base)
	if hasFrag && frag != "" {
		return base + "#" + mask
	}
	return base
}

// With masks the given known secret values (six characters or longer) from
// s, then applies String. Use it when the suite holds a credential whose
// shape the patterns may not recognise.
func With(s string, secrets ...string) string {
	for _, v := range secrets {
		if len(v) >= 6 {
			s = strings.ReplaceAll(s, v, mask)
		}
	}
	return String(s)
}

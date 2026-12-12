package redact

import (
	"strings"
	"testing"
)

func TestString_MasksCredentials(t *testing.T) {
	cases := map[string]string{
		// Assembled at run time so secret scanners don't flag a JWT-shaped literal.
		"jwt":       "id_token " + strings.Join([]string{"eyJ" + "hbGciOiJSUzI1NiJ9", "eyJ" + "zdWIiOiIxMjMifQ", "c2lnbmF0dXJlLXZhbHVl"}, ".") + " done",
		"code":      "https://app.staging.devmoto.us/auth/callback?state=abc123state&session_state=s1&code=0a1b2c3d-secret-code&iss=x",
		"bearer":    "Authorization: Bearer abc.def-ghi",
		"cookie":    "Set-Cookie: __Host-pp_session=sessionvalue123; Path=/; Secure; HttpOnly",
		"kc cookie": "KEYCLOAK_IDENTITY=kcidentityvalue; KC_RESTART=restartvalue",
		"json":      `{"client_secret":"topsecretvalue","private_key":"MIGHAgEAMBMG","credential_id":"q83vEjRW"}`,
		"pem":       "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END PRIVATE KEY-----",
		"form":      "client_id=devmoto-verify&client_secret=hunter2hunter2&code_verifier=verifierverifier",
	}
	secrets := []string{"eyJ" + "zdWIiOiIxMjMifQ", "0a1b2c3d-secret-code", "abc123state", "abc.def-ghi", "sessionvalue123",
		"kcidentityvalue", "restartvalue", "topsecretvalue", "MIGHAgEAMBMG", "q83vEjRW", "MIGHAgEAMBMGByqGSM49", "hunter2hunter2", "verifierverifier"}
	for name, in := range cases {
		out := String(in)
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s: %q survived redaction: %s", name, s, out)
			}
		}
	}
}

func TestString_KeepsReadableContext(t *testing.T) {
	out := URL("https://auth.staging.devmoto.us/realms/devmoto/protocol/openid-connect/auth?client_id=devmoto-app&code_challenge_method=S256&state=xyz#frag")
	for _, keep := range []string{"auth.staging.devmoto.us", "client_id=devmoto-app", "code_challenge_method=S256"} {
		if !strings.Contains(out, keep) {
			t.Errorf("lost %q: %s", keep, out)
		}
	}
	if strings.Contains(out, "xyz") || strings.Contains(out, "frag") {
		t.Errorf("state or fragment survived: %s", out)
	}
}

func TestWith_ExplicitSecrets(t *testing.T) {
	if out := With("value=plainsecretvalue here", "plainsecretvalue"); strings.Contains(out, "plainsecretvalue") {
		t.Fatal(out)
	}
}

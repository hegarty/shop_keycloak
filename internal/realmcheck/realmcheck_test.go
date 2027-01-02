package realmcheck

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../.."

type env struct {
	name, authHost, appHost string
}

var envs = []env{
	{"prod", "auth.devmoto.us", "app.devmoto.us"},
	{"staging", "auth.staging.devmoto.us", "app.staging.devmoto.us"},
}

func load(t *testing.T, e env) (devmoto, master Doc) {
	t.Helper()
	docs, err := Load(root, e.name)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range docs {
		names = append(names, n)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"10-devmoto.yaml", "90-master.yaml"}) {
		t.Fatalf("%s: unexpected realm files %v (import order is by file name: devmoto before master)", e.name, names)
	}
	return docs["10-devmoto.yaml"], docs["90-master.yaml"]
}

func TestDevmotoRealm_InviteOnlyPasskeys(t *testing.T) {
	for _, e := range envs {
		t.Run(e.name, func(t *testing.T) {
			r, _ := load(t, e)
			want := map[string]string{
				"realm": "devmoto", "sslRequired": "all",
				"registrationAllowed": "false", "resetPasswordAllowed": "false",
				"loginWithEmailAllowed": "false", "rememberMe": "false",
				"bruteForceProtected":                                      "true",
				"webAuthnPolicyPasswordlessRpId":                           e.authHost,
				"webAuthnPolicyPasswordlessRequireResidentKey":             "Yes",
				"webAuthnPolicyPasswordlessUserVerificationRequirement":    "required",
				"webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister": "true",
			}
			for k, v := range want {
				if got := r.Str(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
			// The browser flow is cookie OR discoverable passkey, nothing else.
			top := r.Flow(r.Str("browserFlow"))
			if top == nil {
				t.Fatalf("browserFlow %q is not defined in this file", r.Str("browserFlow"))
			}
			used := authenticators(r, top)
			slices.Sort(used)
			if !slices.Equal(used, []string{"auth-cookie", "webauthn-authenticator-passwordless"}) {
				t.Errorf("browser flow authenticators = %v; want only auth-cookie + webauthn-authenticator-passwordless", used)
			}
			for _, f := range r.List("authenticationFlows") {
				if strings.HasPrefix(f.Str("alias"), "staging-only ") {
					if e.name != "staging" {
						t.Errorf("staging-only flow %q in %s", f.Str("alias"), e.name)
					}
					continue
				}
				for _, ex := range f.List("authenticationExecutions") {
					if a := ex.Str("authenticator"); strings.Contains(a, "password") && a != "webauthn-authenticator-passwordless" || strings.Contains(a, "username") || strings.Contains(a, "otp") {
						t.Errorf("flow %q uses %q: the DevMoto realm has no username/password/OTP step", f.Str("alias"), a)
					}
				}
			}
			var enabled []string
			for _, ra := range r.List("requiredActions") {
				if ra.Str("enabled") == "true" {
					enabled = append(enabled, ra.Str("alias"))
				}
			}
			if !slices.Equal(enabled, []string{"webauthn-register-passwordless"}) {
				t.Errorf("enabled required actions = %v", enabled)
			}
		})
	}
}

func authenticators(r Doc, flow Doc) []string {
	var out []string
	for _, ex := range flow.List("authenticationExecutions") {
		if ex.Str("authenticatorFlow") == "true" {
			sub := r.Flow(ex.Str("flowAlias"))
			if sub == nil {
				return append(out, "MISSING-SUBFLOW:"+ex.Str("flowAlias"))
			}
			out = append(out, authenticators(r, sub)...)
			continue
		}
		out = append(out, ex.Str("authenticator"))
	}
	return out
}

func TestDevmotoRealm_AppClientExactURLsAndPKCE(t *testing.T) {
	for _, e := range envs {
		t.Run(e.name, func(t *testing.T) {
			r, _ := load(t, e)
			c := r.Client("devmoto-app")
			if c == nil {
				t.Fatal("devmoto-app client missing")
			}
			// Exact URIs only: Product Portfolio at / and shop_advertising at /ads
			// (shop_docs ADR-0022 amendment 1), both on the app host.
			callback := "https://" + e.appHost + "/auth/callback"
			callbacks := []string{callback, "https://" + e.appHost + "/ads/auth/callback"}
			if got := c.Strings("redirectUris"); !slices.Equal(got, callbacks) {
				t.Errorf("redirectUris = %v, want exactly %v", got, callbacks)
			}
			wantLogout := "https://" + e.appHost + "/auth/logged-out##https://" + e.appHost + "/ads/auth/logged-out"
			if got := c.Map("attributes").Str("post.logout.redirect.uris"); got != wantLogout {
				t.Errorf("post.logout.redirect.uris = %q, want %q", got, wantLogout)
			}
			if e.appHost == e.authHost || strings.HasPrefix(callback, "https://"+e.authHost) {
				t.Error("issuer and app callback must be distinct hosts")
			}
			if c.Str("publicClient") != "false" {
				t.Error("devmoto-app must be confidential")
			}
			var roles []string
			for _, m := range c.List("protocolMappers") {
				if m.Str("protocolMapper") == "oidc-usermodel-client-role-mapper" && m.Map("config").Str("claim.name") == "roles" && m.Map("config").Str("id.token.claim") == "true" {
					roles = append(roles, m.Map("config").Str("usermodel.clientRoleMapping.clientId"))
				}
			}
			if !slices.Equal(roles, []string{"devmoto-app"}) {
				t.Error("devmoto-app must map its client roles into the ID token 'roles' claim")
			}
		})
	}
}

// Every client in every realm file: no implicit flow, no password grant,
// PKCE S256 wherever the code flow is on, exact redirect URIs, no CORS
// wildcard, and secrets only as $(env:...) references.
func TestAllClients_Hardened(t *testing.T) {
	envRef := regexp.MustCompile(`^\$\(env:[A-Z0-9_]+\)$`)
	for _, e := range envs {
		docs, err := Load(root, e.name)
		if err != nil {
			t.Fatal(err)
		}
		for file, r := range docs {
			for _, c := range r.List("clients") {
				id := c.Str("clientId")
				name := e.name + "/" + file + "/" + id
				if c.Str("implicitFlowEnabled") == "true" || c.Str("directAccessGrantsEnabled") == "true" {
					t.Errorf("%s: implicit flow or password grant enabled", name)
				}
				if id == "admin-cli" {
					if c.Str("directAccessGrantsEnabled") != "false" {
						t.Errorf("%s: must explicitly disable password grants", name)
					}
					continue
				}
				if (c.Str("standardFlowEnabled") == "true" || c.Str("serviceAccountsEnabled") == "true") && !slices.Contains(c.Strings("defaultClientScopes"), "basic") {
					t.Errorf("%s: issues tokens but lacks the 'basic' client scope (no sub claim; the admin API rejects such tokens with 401)", name)
				}
				if s := c.Str("secret"); s != "" && !envRef.MatchString(s) {
					t.Errorf("%s: client secret is a literal; use $(env:NAME)", name)
				}
				if c.Str("standardFlowEnabled") == "true" && c.Map("attributes").Str("pkce.code.challenge.method") != "S256" {
					t.Errorf("%s: code flow without PKCE S256", name)
				}
				for _, u := range append(c.Strings("redirectUris"), c.Strings("webOrigins")...) {
					if strings.Contains(u, "*") || u == "+" {
						t.Errorf("%s: wildcard redirect/web origin %q", name, u)
					}
				}
			}
		}
	}
}

// Identity data and signing keys are never desired state.
func TestNoUsersPasskeysOrKeysInConfig(t *testing.T) {
	for _, e := range envs {
		devmoto, master := load(t, e)
		if len(devmoto.List("users")) != 0 {
			t.Errorf("%s: users in the devmoto realm file (identity data lives only in the database)", e.name)
		}
		for _, u := range master.List("users") {
			if !strings.HasPrefix(u.Str("username"), "service-account-") || len(u.List("credentials")) > 0 {
				t.Errorf("%s: master realm file may only configure service-account role mappings, found %q", e.name, u.Str("username"))
			}
		}
		for _, d := range []Doc{devmoto, master} {
			for _, k := range []string{"keys", "components"} {
				if _, ok := d[k]; ok {
					t.Errorf("%s/%s: %q present - realm keys are generated by Keycloak and must never be reconciled", e.name, d.Str("realm"), k)
				}
			}
		}
	}
}

func TestMasterRealm_HardwareKeysForAdmins(t *testing.T) {
	for _, e := range envs {
		t.Run(e.name, func(t *testing.T) {
			_, m := load(t, e)
			want := map[string]string{
				"webAuthnPolicyAuthenticatorAttachment":         "cross-platform",
				"webAuthnPolicyAttestationConveyancePreference": "direct",
				"webAuthnPolicyUserVerificationRequirement":     "required",
				"registrationAllowed":                           "false",
			}
			for k, v := range want {
				if got := m.Str(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
			if r := m.Client("shop-keycloak-reconciler"); r == nil || !slices.Contains(r.Strings("defaultClientScopes"), "kc-admin-api") {
				t.Error("the reconciler client needs the kc-admin-api scope (admin-API audience) or every steady-state reconcile fails with 401")
			}
			if len(m.Strings("webAuthnPolicyAcceptableAaguids")) == 0 {
				t.Error("no AAGUID allow-list for administrator security keys")
			}
			used := authenticators(m, m.Flow(m.Str("browserFlow")))
			if !slices.Contains(used, "webauthn-authenticator") {
				t.Errorf("master browser flow %v does not require a security key", used)
			}
		})
	}
}

// Staging must test what production runs: identical apart from hostnames,
// display names, comments and the staging-only verification client.
func TestStagingMatchesProduction(t *testing.T) {
	for _, file := range []string{"10-devmoto.yaml", "90-master.yaml"} {
		prod := readNormalized(t, "prod", file, nil)
		staging := readNormalized(t, "staging", file, strings.NewReplacer(
			"DevMoto (staging)", "DevMoto",
			"   # the one SES identity (eks-prod identity/ses); \"(staging)\" in the display name", "",
			"auth.staging.devmoto.us", "auth.devmoto.us",
			"app.staging.devmoto.us", "app.devmoto.us",
			"(staging)", "(prod)",
			"STAGING", "PRODUCTION",
			"keycloak/staging/", "keycloak/prod/",
		))
		if file == "10-devmoto.yaml" {
			stagingOnlyClients := []string{"devmoto-verify", "devmoto-fixture-enroll"}
			var kept []any
			for _, c := range staging["clients"].([]any) {
				if !slices.Contains(stagingOnlyClients, asDoc(c).Str("clientId")) {
					kept = append(kept, c)
				}
			}
			staging["clients"] = kept
			var flows []any
			for _, f := range staging["authenticationFlows"].([]any) {
				if !strings.HasPrefix(asDoc(f).Str("alias"), "staging-only ") {
					flows = append(flows, f)
				}
			}
			staging["authenticationFlows"] = flows
			for _, id := range stagingOnlyClients {
				if Doc(prod).Client(id) != nil {
					t.Errorf("staging-only client %s must never exist in production", id)
				}
			}
			if c := Doc(readNormalized(t, "staging", file, nil)).Client("devmoto-fixture-enroll"); c == nil || c.Str("enabled") != "false" {
				t.Error("devmoto-fixture-enroll must be declared disabled (cmd/fixture enables it only while provisioning)")
			}
		}
		if !reflect.DeepEqual(prod, staging) {
			t.Errorf("%s: staging differs from production beyond the allowed substitutions", file)
		}
	}
}

func readNormalized(t *testing.T, envName, file string, r *strings.Replacer) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "config", "realms", envName, file))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if r != nil {
		s = r.Replace(s)
	}
	var out map[string]any
	if err := yaml.Unmarshal([]byte(s), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

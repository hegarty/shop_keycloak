// Package launch resolves secret-backed environment variables from AWS
// Secrets Manager just before a process starts.
//
// Keycloak and keycloak-config-cli read their credentials from environment
// variables, but the platform keeps secret values out of Git, Kubernetes
// objects and Terraform state (shop_docs ADR-0013, ADR-0019): workloads
// read Secrets Manager at runtime through their EKS Pod Identity role. The
// kc-launch entrypoint bridges the two. It reads a mapping like
//
//	KC_DB_PASSWORD=keycloak/prod/db#password;?KC_BOOTSTRAP_ADMIN_PASSWORD=keycloak/prod/bootstrap-admin#password
//
// fetches each secret once, and exec()s the real process with the values
// added to its environment. Values exist only in that process's memory.
// Nothing here logs or returns a value; errors name the variable, secret ID
// and field only.
//
// The same binary runs unchanged on ECS Fargate (the task role replaces Pod
// Identity through the same AWS SDK credential chain), so secret delivery is
// not tied to the EKS runtime.
package launch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Mapping binds one environment variable to one field of a JSON secret.
type Mapping struct {
	Env      string // environment variable to set
	SecretID string // Secrets Manager secret name or ARN
	Field    string // top-level JSON field in the secret string
	Optional bool   // a missing secret value or field leaves Env unset
}

var envName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// ParseMappings parses the KC_LAUNCH_SECRETS format: entries separated by
// ';' or newlines, each "[?]ENV=secret-id#field". A leading '?' marks the
// entry optional (used for the one-time bootstrap admin, whose secret is
// emptied once permanent admin access is verified).
func ParseMappings(spec string) ([]Mapping, error) {
	var out []Mapping
	seen := map[string]bool{}
	for _, raw := range strings.FieldsFunc(spec, func(r rune) bool { return r == ';' || r == '\n' }) {
		entry := strings.TrimSpace(raw)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		m := Mapping{}
		if strings.HasPrefix(entry, "?") {
			m.Optional = true
			entry = entry[1:]
		}
		env, ref, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("launch: entry %q: want ENV=secret-id#field", entry)
		}
		id, field, ok := strings.Cut(ref, "#")
		if !ok || id == "" || field == "" {
			return nil, fmt.Errorf("launch: entry for %s: want secret-id#field", env)
		}
		if !envName.MatchString(env) {
			return nil, fmt.Errorf("launch: %q is not a valid environment variable name", env)
		}
		if seen[env] {
			return nil, fmt.Errorf("launch: %s mapped twice", env)
		}
		seen[env] = true
		m.Env, m.SecretID, m.Field = env, id, field
		out = append(out, m)
	}
	return out, nil
}

// Source returns a secret's string value. ok is false when the secret exists
// but has no current value (an unpopulated Terraform-created shell).
type Source interface {
	SecretString(ctx context.Context, id string) (value string, ok bool, err error)
}

// Resolve fetches every mapped value. Each secret is read once. Transient
// errors are retried with backoff until ctx expires (the Pod Identity agent
// can lag a starting pod by a few seconds); a missing required value is not
// retried. The returned map holds secret values: never log it.
func Resolve(ctx context.Context, src Source, maps []Mapping) (map[string]string, error) {
	type doc struct {
		fields map[string]json.RawMessage
		empty  bool
	}
	cache := map[string]doc{}
	out := map[string]string{}
	var problems []string
	for _, m := range maps {
		d, ok := cache[m.SecretID]
		if !ok {
			raw, has, err := fetchWithRetry(ctx, src, m.SecretID)
			if err != nil {
				return nil, err
			}
			d = doc{empty: !has || strings.TrimSpace(raw) == ""}
			if !d.empty {
				if err := json.Unmarshal([]byte(raw), &d.fields); err != nil {
					return nil, fmt.Errorf("launch: secret %s is not a JSON object", m.SecretID)
				}
				if len(d.fields) == 0 {
					d.empty = true
				}
			}
			cache[m.SecretID] = d
		}
		val, present := "", false
		if !d.empty {
			if rawField, ok := d.fields[m.Field]; ok {
				var s string
				if err := json.Unmarshal(rawField, &s); err != nil {
					// Numbers (e.g. "port": 5432) are accepted verbatim.
					s = strings.TrimSpace(string(rawField))
				}
				val, present = s, s != "" && s != "null"
			}
		}
		switch {
		case present:
			out[m.Env] = val
		case m.Optional:
			// Leave unset.
		default:
			problems = append(problems, fmt.Sprintf("%s (secret %s, field %q) has no value", m.Env, m.SecretID, m.Field))
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("launch: %s", strings.Join(problems, "; "))
	}
	return out, nil
}

func fetchWithRetry(ctx context.Context, src Source, id string) (string, bool, error) {
	delay := 500 * time.Millisecond
	for {
		v, ok, err := src.SecretString(ctx, id)
		if err == nil {
			return v, ok, nil
		}
		var perm PermanentError
		if errors.As(err, &perm) {
			return "", false, fmt.Errorf("launch: reading secret %s: %w", id, err)
		}
		select {
		case <-ctx.Done():
			return "", false, fmt.Errorf("launch: reading secret %s: %w (gave up: %v)", id, err, ctx.Err())
		case <-time.After(delay):
		}
		if delay < 8*time.Second {
			delay *= 2
		}
	}
}

// PermanentError marks a source error that retrying cannot fix (access
// denied, secret not found).
type PermanentError struct{ Err error }

func (e PermanentError) Error() string { return e.Err.Error() }
func (e PermanentError) Unwrap() error { return e.Err }

// MergeEnv returns base with values set, replacing existing entries for the
// same names. base is in os.Environ() form.
func MergeEnv(base []string, values map[string]string) []string {
	out := make([]string, 0, len(base)+len(values))
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		if _, replaced := values[name]; replaced {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range values {
		out = append(out, k+"="+v)
	}
	return out
}

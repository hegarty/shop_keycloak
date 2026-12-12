// Package realmcheck loads the keycloak-config-cli realm files under
// config/realms/<env>/ so tests can enforce the security invariants a
// reviewer would otherwise have to re-check by eye on every change.
package realmcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"go.yaml.in/yaml/v3"
)

// Doc is one realm file as a generic YAML tree.
type Doc map[string]any

// Load returns every realm file of an environment, keyed by file name.
func Load(root, env string) (map[string]Doc, error) {
	files, err := filepath.Glob(filepath.Join(root, "config", "realms", env, "*.yaml"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no realm files for %s", env)
	}
	sort.Strings(files)
	out := map[string]Doc{}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // repository files
		if err != nil {
			return nil, err
		}
		var d Doc
		if err := yaml.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out[filepath.Base(f)] = d
	}
	return out, nil
}

// Str returns d[key] as a string ("" when absent or not a scalar).
func (d Doc) Str(key string) string {
	switch v := d[key].(type) {
	case string:
		return v
	case bool, int, float64:
		return fmt.Sprint(v)
	}
	return ""
}

// List returns d[key] as a list of maps.
func (d Doc) List(key string) []Doc {
	raw, _ := d[key].([]any)
	var out []Doc
	for _, item := range raw {
		if m := asDoc(item); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// asDoc accepts both map forms the decoder produces (nested maps take the
// named type of the document they were decoded into).
func asDoc(v any) Doc {
	switch m := v.(type) {
	case Doc:
		return m
	case map[string]any:
		return Doc(m)
	}
	return nil
}

// Strings returns d[key] as a list of strings.
func (d Doc) Strings(key string) []string {
	raw, _ := d[key].([]any)
	var out []string
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Map returns d[key] as a map.
func (d Doc) Map(key string) Doc {
	return asDoc(d[key])
}

// Client returns the client with the given clientId, or nil.
func (d Doc) Client(id string) Doc {
	for _, c := range d.List("clients") {
		if c.Str("clientId") == id {
			return c
		}
	}
	return nil
}

// Flow returns the authentication flow with the given alias, or nil.
func (d Doc) Flow(alias string) Doc {
	for _, f := range d.List("authenticationFlows") {
		if f.Str("alias") == alias {
			return f
		}
	}
	return nil
}

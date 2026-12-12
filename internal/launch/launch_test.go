package launch

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeSource struct {
	values map[string]string // id -> secret string; missing id = permanent not found
	empty  map[string]bool   // id exists without a value
	fails  int               // transient failures before success
	calls  map[string]int
}

func (f *fakeSource) SecretString(_ context.Context, id string) (string, bool, error) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[id]++
	if f.fails > 0 {
		f.fails--
		return "", false, errors.New("transient: connection refused")
	}
	if f.empty[id] {
		return "", false, nil
	}
	v, ok := f.values[id]
	if !ok {
		return "", false, PermanentError{errors.New("ResourceNotFoundException")}
	}
	return v, true, nil
}

func TestParseMappings(t *testing.T) {
	got, err := ParseMappings(" KC_DB_PASSWORD=keycloak/prod/db#password;\n?KC_BOOTSTRAP_ADMIN_PASSWORD=keycloak/prod/bootstrap-admin#password\n# comment\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []Mapping{
		{Env: "KC_DB_PASSWORD", SecretID: "keycloak/prod/db", Field: "password"},
		{Env: "KC_BOOTSTRAP_ADMIN_PASSWORD", SecretID: "keycloak/prod/bootstrap-admin", Field: "password", Optional: true},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{"NOEQUALS", "X=idonly", "X=#field", "lower=id#f", "A=x#y;A=x#z"} {
		if _, err := ParseMappings(bad); err == nil {
			t.Errorf("ParseMappings(%q) accepted", bad)
		}
	}
}

func TestResolve_ReadsEachSecretOnceAndAcceptsNumbers(t *testing.T) {
	src := &fakeSource{values: map[string]string{
		"db": `{"username":"keycloak","password":"s3cr3t-value","host":"h","port":5432}`,
	}}
	maps, _ := ParseMappings("KC_DB_USERNAME=db#username;KC_DB_PASSWORD=db#password;KC_DB_URL_PORT=db#port")
	got, err := Resolve(context.Background(), src, maps)
	if err != nil {
		t.Fatal(err)
	}
	if got["KC_DB_URL_PORT"] != "5432" || got["KC_DB_PASSWORD"] != "s3cr3t-value" {
		t.Fatalf("unexpected resolution for keys %v", keys(got))
	}
	if src.calls["db"] != 1 {
		t.Fatalf("secret read %d times, want 1", src.calls["db"])
	}
}

func TestResolve_OptionalEmptySecretIsSkipped(t *testing.T) {
	src := &fakeSource{values: map[string]string{"boot": `{}`}, empty: map[string]bool{"unset": true}}
	maps, _ := ParseMappings("?A=boot#password;?B=unset#password")
	got, err := Resolve(context.Background(), src, maps)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", keys(got), err)
	}
}

func TestResolve_MissingRequiredNeverLeaksValues(t *testing.T) {
	src := &fakeSource{values: map[string]string{"db": `{"password":"hunter2-should-not-appear"}`}}
	maps, _ := ParseMappings("KC_DB_USERNAME=db#username;KC_DB_PASSWORD=db#password")
	_, err := Resolve(context.Background(), src, maps)
	if err == nil || !strings.Contains(err.Error(), "KC_DB_USERNAME") {
		t.Fatalf("want error naming KC_DB_USERNAME, got %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatal("error message contains a secret value")
	}
}

func TestResolve_RetriesTransientThenStops(t *testing.T) {
	src := &fakeSource{values: map[string]string{"db": `{"password":"x"}`}, fails: 2}
	maps, _ := ParseMappings("P=db#password")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := Resolve(ctx, src, maps); err != nil {
		t.Fatalf("transient errors should be retried: %v", err)
	}

	notFound := &fakeSource{}
	start := time.Now()
	if _, err := Resolve(ctx, notFound, maps); err == nil {
		t.Fatal("missing secret accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("permanent error was retried")
	}
}

func TestResolve_NonJSONSecretRejected(t *testing.T) {
	src := &fakeSource{values: map[string]string{"db": "plain-text-password"}}
	maps, _ := ParseMappings("P=db#password")
	_, err := Resolve(context.Background(), src, maps)
	if err == nil || strings.Contains(err.Error(), "plain-text-password") {
		t.Fatalf("got %v", err)
	}
}

func TestMergeEnv_Replaces(t *testing.T) {
	got := MergeEnv([]string{"A=1", "B=2", "KC_DB_PASSWORD=placeholder"}, map[string]string{"KC_DB_PASSWORD": "real"})
	slices.Sort(got)
	if !slices.Equal(got, []string{"A=1", "B=2", "KC_DB_PASSWORD=real"}) {
		t.Fatalf("got %v", got)
	}
}

func keys(m map[string]string) []string {
	var k []string
	for name := range m {
		k = append(k, name)
	}
	slices.Sort(k)
	return k
}

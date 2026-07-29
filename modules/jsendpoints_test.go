package modules

import (
	"reflect"
	"testing"
)

func TestExtractJSPaths(t *testing.T) {
	body := []byte(`
	  const api = "/api/v1/users";
	  fetch('/api/login', {method:'POST'});
	  var img = "/_next/static/chunks/x.js";   // build-internal → drop
	  var css = "/theme/main.css";              // asset → drop
	  var deep = "/admin/settings/security";
	  var q = "/search?q=x";
	`)
	got := extractJSPaths(body)
	want := map[string]bool{
		"/api/v1/users":            true,
		"/api/login":               true,
		"/admin/settings/security": true,
		"/search?q=x":              true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v (%d), want %d", got, len(got), len(want))
	}
	for _, p := range got {
		if !want[p] {
			t.Errorf("unexpected path %q", p)
		}
	}
}

func TestSourceMapURL(t *testing.T) {
	if got := sourceMapURL([]byte("code;\n//# sourceMappingURL=app.js.map\n")); got != "app.js.map" {
		t.Errorf("got %q", got)
	}
	if got := sourceMapURL([]byte("no map here")); got != "" {
		t.Errorf("expected empty, got %q", got)
	}
}

func TestParseSourceMapSources(t *testing.T) {
	data := []byte(`{"version":3,"sources":["webpack:///./src/auth/login.ts","webpack:///./src/api/client.ts"],"names":[]}`)
	got := parseSourceMapSources(data)
	want := []string{"webpack:///./src/auth/login.ts", "webpack:///./src/api/client.ts"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if parseSourceMapSources([]byte("not json")) != nil {
		t.Error("invalid json should return nil")
	}
}

func TestIsNoisyPath(t *testing.T) {
	if !isNoisyPath("/_next/static/x") {
		t.Error("/_next/ should be noisy")
	}
	if isNoisyPath("/api/users") {
		t.Error("/api/users should not be noisy")
	}
}

package modules

import (
	"net/http"
	"testing"
)

func TestExtractTitle(t *testing.T) {
	cases := map[string]string{
		"<html><head><TITLE>Aura Demo</TITLE></head>": "Aura Demo",
		"<title>  spaced\n  out </title>":             "spaced out",
		"<title>Tom &amp; Jerry</title>":              "Tom & Jerry",
		"<div>no title here</div>":                    "",
	}
	for body, want := range cases {
		if got := extractTitle([]byte(body)); got != want {
			t.Errorf("extractTitle(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestMissingSecurityHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("X-Content-Type-Options", "nosniff")

	missing := missingSecurityHeaders(h)
	present := map[string]bool{}
	for _, m := range missing {
		present[m] = true
	}
	if present["Strict-Transport-Security"] {
		t.Error("HSTS is present, must not be reported missing")
	}
	if !present["Content-Security-Policy"] {
		t.Error("CSP is absent, must be reported missing")
	}
	if !present["X-Frame-Options"] {
		t.Error("X-Frame-Options is absent, must be reported missing")
	}
}

package modules

import (
	"context"
	"testing"

	"github.com/kogmau/atlas/core"
)

func factValues(fs []core.Fact, kind core.Kind) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		if f.Kind == kind {
			out[f.Value] = true
		}
	}
	return out
}

func TestDNSBrute_FiltersWildcard(t *testing.T) {
	const wildcardIP = "1.2.3.4"
	known := map[string][]string{
		"api.example.com":   {"9.9.9.9"},            // real, distinct IP → keep
		"www.example.com":   {wildcardIP},           // resolves to wildcard IP → drop
		"admin.example.com": {"9.9.9.9", "1.2.3.4"}, // mixed (one non-wildcard) → keep
	}
	lookup := func(_ context.Context, host string) ([]string, error) {
		if ips, ok := known[host]; ok {
			return ips, nil
		}
		// everything else (incl. the random wildcard probes) → wildcard IP
		return []string{wildcardIP}, nil
	}

	env := &core.Env{
		Target: "example.com",
		Scope:  core.NewScope([]string{"example.com"}),
		Store:  core.NewStore(),
	}
	m := DNSBrute{
		Words:       []string{"api", "www", "admin", "mail"},
		Lookup:      lookup,
		Concurrency: 4,
	}
	if err := m.Run(context.Background(), env); err != nil {
		t.Fatalf("run: %v", err)
	}

	got := factValues(env.Store.Facts(), core.KindSubdomain)
	if !got["api.example.com"] {
		t.Error("api.example.com (distinct IP) should be kept")
	}
	if !got["admin.example.com"] {
		t.Error("admin.example.com (one non-wildcard IP) should be kept")
	}
	if got["www.example.com"] {
		t.Error("www.example.com (wildcard-only IP) should be filtered")
	}
	if got["mail.example.com"] {
		t.Error("mail.example.com (wildcard-only IP) should be filtered")
	}
}

func TestAllIPsIn(t *testing.T) {
	set := map[string]bool{"1.1.1.1": true}
	if !allIPsIn([]string{"1.1.1.1"}, set) {
		t.Error("all-in should be true")
	}
	if allIPsIn([]string{"1.1.1.1", "2.2.2.2"}, set) {
		t.Error("one-out should be false")
	}
	if allIPsIn(nil, set) {
		t.Error("empty should be false")
	}
}

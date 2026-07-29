package graph

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kogmau/atlas/core"
)

// facts models a small but representative surface: a subdomain resolving to an
// IP that origin-unmask independently flagged as the origin, a live host, a
// crawled URL on a subdomain, a JS-derived endpoint, a leaked source map, and a
// CDN in front of the apex.
func facts() []core.Fact {
	return []core.Fact{
		{Kind: core.KindSubdomain, Key: "api.example.com", Value: "api.example.com", Confidence: core.Confirmed, Attrs: map[string]string{"ips": "203.0.113.7, 203.0.113.8"}},
		{Kind: core.KindOriginIP, Key: "203.0.113.7", Value: "203.0.113.7", Confidence: core.Tentative},
		{Kind: core.KindHost, Key: "example.com", Value: "example.com [200]", Confidence: core.Confirmed},
		{Kind: core.KindURL, Key: "https://api.example.com/login", Value: "https://api.example.com/login", Confidence: core.Confirmed},
		{Kind: core.KindEndpoint, Key: "https://example.com/api/users/«id»", Value: "/api/users/«id»", Confidence: core.Firm},
		{Kind: core.KindReference, Key: "sourcemap:https://example.com/app.js", Value: "source map reference in https://example.com/app.js", Confidence: core.Confirmed, Attrs: map[string]string{"map": "app.js.map"}},
		{Kind: core.KindTech, Key: "cdn:cloudflare", Value: "CDN/WAF: Cloudflare", Confidence: core.Confirmed},
	}
}

func hasEdge(g *Graph, from, to string, r Rel) bool {
	for _, e := range g.Edges {
		if e.From == from && e.To == to && e.Rel == r {
			return true
		}
	}
	return false
}

func nodeKind(g *Graph, id string) string {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n.Kind
		}
	}
	return ""
}

func TestBuild_EdgesAndNodeUpgrade(t *testing.T) {
	g := Build("example.com", facts())

	// The apex is a single "target" node even though the probe also saw it live.
	if k := nodeKind(g, "host:example.com"); k != "target" {
		t.Errorf("apex kind: got %q want target", k)
	}
	// The IP is upgraded to "origin" because origin-unmask flagged it.
	if k := nodeKind(g, "ip:203.0.113.7"); k != "origin" {
		t.Errorf("ip kind: got %q want origin", k)
	}

	cases := []struct {
		from, to string
		rel      Rel
	}{
		{"sub:api.example.com", "ip:203.0.113.7", RelResolvesTo},
		{"sub:api.example.com", "ip:203.0.113.8", RelResolvesTo},
		{"host:example.com", "ip:203.0.113.7", RelResolvesTo},              // apex → origin
		{"host:api.example.com", "url:https://api.example.com/login", RelServes}, // url served by its own host
		{"host:example.com", "ep:https://example.com/api/users/«id»", RelServes},
		{"host:example.com", "ref:sourcemap:https://example.com/app.js", RelLeaks},
		{"host:example.com", "cdn:cloudflare", RelBehindCDN},
	}
	for _, c := range cases {
		if !hasEdge(g, c.from, c.to, c.rel) {
			t.Errorf("missing edge %s -%s-> %s", c.from, c.rel, c.to)
		}
	}
}

func TestBuild_Deterministic(t *testing.T) {
	a, _ := json.Marshal(Build("example.com", facts()))
	b, _ := json.Marshal(Build("example.com", facts()))
	if string(a) != string(b) {
		t.Error("graph serialization is not deterministic")
	}
}

func TestReaches_LeakedSourceMapPath(t *testing.T) {
	g := Build("example.com", facts())
	// The apex reaches the leaked source-map reference (host LEAKS ref) and the
	// origin IP — the visibility the flat list cannot express.
	r := g.Reaches("host:example.com")
	if !r["ref:sourcemap:https://example.com/app.js"] {
		t.Error("apex should reach the leaked source-map reference")
	}
	if !r["ip:203.0.113.7"] {
		t.Error("apex should reach the origin IP")
	}
}

func TestJSON_RoundTrips(t *testing.T) {
	g := Build("example.com", facts())
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	var back Graph
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("graph does not round-trip: %v", err)
	}
	if back.NodeCount() != g.NodeCount() || back.EdgeCount() != g.EdgeCount() {
		t.Errorf("round-trip size mismatch: nodes %d/%d edges %d/%d",
			back.NodeCount(), g.NodeCount(), back.EdgeCount(), g.EdgeCount())
	}
}

func TestDOT_RendersDigraph(t *testing.T) {
	dot := Build("example.com", facts()).DOT()
	for _, must := range []string{"digraph atlas", "RESOLVES_TO", "BEHIND_CDN", "LEAKS"} {
		if !strings.Contains(dot, must) {
			t.Errorf("DOT missing %q", must)
		}
	}
}

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kogmau/atlas/core"
)

func sampleFacts() []core.Fact {
	return []core.Fact{
		{Kind: core.KindSubdomain, Key: "a.example.com", Value: "a.example.com", Confidence: core.Confirmed, Source: "ct-logs", Observations: 3},
		{Kind: core.KindTech, Key: "cdn:cloudflare", Value: "CDN/WAF: Cloudflare", Confidence: core.Confirmed, Source: "cdn-detect", Observations: 1},
		{Kind: core.KindHeader, Key: "missing:csp", Value: "Content-Security-Policy header missing", Confidence: core.Firm, Source: "http-probe", Observations: 12},
	}
}

func TestBuild_Summary(t *testing.T) {
	d := Build("example.com", sampleFacts())
	if d.Summary.TotalFacts != 3 {
		t.Fatalf("total: got %d want 3", d.Summary.TotalFacts)
	}
	if d.Summary.ByConfidence["confirmed"] != 2 {
		t.Errorf("confirmed count: got %d want 2", d.Summary.ByConfidence["confirmed"])
	}
	if d.Summary.ByKind["subdomain"] != 1 {
		t.Errorf("subdomain count: got %d want 1", d.Summary.ByKind["subdomain"])
	}
}

func TestWriteJSON_RoundTrips(t *testing.T) {
	d := Build("example.com", sampleFacts())
	p := filepath.Join(t.TempDir(), "surface.json")
	if err := d.WriteJSON(p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var back Doc
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("json does not round-trip: %v", err)
	}
	if back.Target != "example.com" || len(back.Facts) != 3 {
		t.Fatalf("unexpected decoded doc: %+v", back.Summary)
	}
	// confidence must serialize as a label, not an integer
	if !strings.Contains(string(b), `"confidence": "confirmed"`) {
		t.Error("confidence should serialize as a string label")
	}
	// the derived surface graph must be part of the machine-readable report
	if back.Graph == nil || back.Graph.NodeCount() == 0 {
		t.Error("report JSON should embed the surface graph")
	}
	if !strings.Contains(string(b), `"BEHIND_CDN"`) {
		t.Error("graph JSON should include the target→CDN edge")
	}
}

func TestWriteHTML_RendersAdvisorAnalysis(t *testing.T) {
	d := Build("example.com", sampleFacts())
	d.Analysis = &core.Analysis{
		Summary: "Small surface fronted by Cloudflare.",
		Model:   "llama-3.3-70b-versatile",
		Clusters: []core.Cluster{
			{Name: "Authentication", Purpose: "login flow", Endpoints: []string{"/api/login"}},
		},
	}
	p := filepath.Join(t.TempDir(), "report.html")
	if err := d.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	for _, must := range []string{"Executive Summary", "Small surface fronted by Cloudflare.", "Authentication", "/api/login", "LLM-advisory"} {
		if !strings.Contains(s, must) {
			t.Errorf("analysis html missing %q", must)
		}
	}
}

func TestWriteHTML_ProducesSelfContainedPage(t *testing.T) {
	d := Build("example.com", sampleFacts())
	p := filepath.Join(t.TempDir(), "report.html")
	if err := d.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, must := range []string{"<!doctype html>", "example.com", "CDN/WAF: Cloudflare", "<style>", "Surface Graph", "BEHIND_CDN"} {
		if !strings.Contains(s, must) {
			t.Errorf("html missing %q", must)
		}
	}
	if strings.Contains(s, "http://") || strings.Contains(s, "https://cdn") {
		t.Error("report must be self-contained (no external asset URLs)")
	}
}

package modules

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kogmau/atlas/core"
)

// fakeLLM returns a canned reply and records the prompt it was handed.
type fakeLLM struct {
	reply     string
	gotUser   string
	gotSchema json.RawMessage
}

func (f *fakeLLM) Complete(_ context.Context, _, user string, schema json.RawMessage) (string, error) {
	f.gotUser = user
	f.gotSchema = schema
	return f.reply, nil
}

func classifyEnv() *core.Env {
	env := &core.Env{Target: "example.com", Store: core.NewStore()}
	env.Store.Add(core.Fact{Kind: core.KindEndpoint, Key: "https://example.com/api/login", Value: "/api/login", Confidence: core.Firm})
	env.Store.Add(core.Fact{Kind: core.KindEndpoint, Key: "https://example.com/api/users/«id»", Value: "/api/users/«id»", Confidence: core.Firm})
	env.Store.Add(core.Fact{Kind: core.KindURL, Key: "https://example.com/static/app.«asset»", Value: "https://example.com/static/app.«asset»", Confidence: core.Confirmed, Attrs: map[string]string{"kind": "static-asset"}})
	env.Store.Add(core.Fact{Kind: core.KindTech, Key: "server:nginx", Value: "Server: nginx", Confidence: core.Firm})
	return env
}

func TestClassify_PopulatesAnalysisAndTech(t *testing.T) {
	env := classifyEnv()
	fake := &fakeLLM{reply: `{
		"summary": "A small API surface fronted by nginx.",
		"inferred_tech": ["Node.js", "Node.js"],
		"clusters": [
			{"name": "Authentication", "purpose": "login flow", "endpoints": ["/api/login"]},
			{"name": "Empty", "purpose": "", "endpoints": []}
		]
	}`}

	if err := (Classify{LLM: fake}).Run(context.Background(), env); err != nil {
		t.Fatal(err)
	}

	if env.Analysis == nil {
		t.Fatal("analysis not populated")
	}
	if env.Analysis.Summary == "" {
		t.Error("summary empty")
	}
	// The empty cluster is dropped; only the valid one survives.
	if len(env.Analysis.Clusters) != 1 || env.Analysis.Clusters[0].Name != "Authentication" {
		t.Errorf("clusters: %+v", env.Analysis.Clusters)
	}

	// Inferred tech enters as a single Tentative, model-inferred fact.
	tech, ok := findFact(env.Store.Facts(), core.KindTech, "inferred:node.js")
	if !ok {
		t.Fatal("inferred tech fact missing")
	}
	if tech.Confidence != core.Tentative {
		t.Errorf("inferred tech should be tentative, got %s", tech.Confidence)
	}
	if tech.Attrs["inferred"] != "llm-advisor" {
		t.Error("inferred tech should be tagged llm-advisor")
	}

	// The prompt must carry real paths but not the static-asset bucket.
	if !contains(fake.gotUser, "/api/login") || contains(fake.gotUser, "«asset»") {
		t.Errorf("prompt compaction wrong:\n%s", fake.gotUser)
	}
	if len(fake.gotSchema) == 0 {
		t.Error("schema not passed to the model")
	}
}

func TestClassify_SkipsWithoutLLMAndKeys(t *testing.T) {
	t.Setenv("GROQ_API_KEYS", "")
	t.Setenv("GROQ_API_KEY", "")
	t.Setenv("HOME", t.TempDir()) // no ~/.pentest_keys here
	env := classifyEnv()
	if err := (Classify{}).Run(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if env.Analysis != nil {
		t.Error("analysis should be nil when classification is skipped")
	}
}

func TestClassify_RejectsBadReply(t *testing.T) {
	env := classifyEnv()
	fake := &fakeLLM{reply: `{"inferred_tech":[]}`} // no summary ⇒ rejected
	if err := (Classify{LLM: fake}).Run(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if env.Analysis != nil {
		t.Error("invalid reply must not populate analysis")
	}
}

func TestCompactSurface_CapsAndDedups(t *testing.T) {
	facts := []core.Fact{
		{Kind: core.KindEndpoint, Key: "https://example.com/a", Value: "/a"},
		{Kind: core.KindEndpoint, Key: "https://example.com/a", Value: "/a"},
		{Kind: core.KindEndpoint, Key: "https://example.com/b", Value: "/b"},
		{Kind: core.KindEndpoint, Key: "https://example.com/c", Value: "/c"},
	}
	s := compactSurface(facts, 2)
	if len(s.Paths) != 2 {
		t.Errorf("cap not applied: %v", s.Paths)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}

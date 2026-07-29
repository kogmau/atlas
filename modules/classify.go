package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/kogmau/atlas/core"
	"github.com/kogmau/atlas/internal/llm"
)

// Classify is the LLM ADVISOR stage (ARCHITECTURE §6). It does NOT act on the
// target and sends it no traffic: it hands a compacted summary of already-
// observed facts to the model and asks — under a strict JSON schema — for an
// executive summary, likely tech inferred from weak signals, and a functional
// clustering of endpoints. A typed Go layer validates the reply before any of
// it is kept; the model never receives a shell or an action gate.
//
// It degrades gracefully: with no API key configured it is skipped and the
// pipeline continues. An injected LLM lets tests exercise it offline.
type Classify struct {
	LLM        llm.Completer // nil ⇒ built from env / ~/.pentest_keys
	MaxSurface int           // cap on endpoints sent to the model (0 ⇒ 60)
}

func (Classify) Name() string      { return "classify" }
func (Classify) Stage() core.Stage { return core.StageClassify }

// analysisSchema is the JSON schema the advisor's reply must satisfy.
var analysisSchema = json.RawMessage(`{
  "type": "object",
  "additionalProperties": false,
  "required": ["summary", "inferred_tech", "clusters"],
  "properties": {
    "summary": {"type": "string"},
    "inferred_tech": {"type": "array", "items": {"type": "string"}},
    "clusters": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "endpoints"],
        "properties": {
          "name": {"type": "string"},
          "purpose": {"type": "string"},
          "endpoints": {"type": "array", "items": {"type": "string"}}
        }
      }
    }
  }
}`)

const classifySystemPrompt = "You are a security-recon analyst. You ONLY describe and " +
	"group the reconnaissance facts you are given — you never suggest exploits, payloads, " +
	"or actions against the target. Use only the paths provided; do not invent endpoints. " +
	"Reply with a single JSON object with EXACTLY these fields: " +
	`"summary" (string, a concise 2-4 sentence executive summary), ` +
	`"inferred_tech" (array of strings, technologies reasonably inferred from weak signals), ` +
	`"clusters" (array of objects, each with "name" (string), "purpose" (string), and ` +
	`"endpoints" (array of the provided paths grouped by likely function)). ` +
	"Output only the JSON object, no prose."

type advisorReply struct {
	Summary      string   `json:"summary"`
	InferredTech []string `json:"inferred_tech"`
	Clusters     []struct {
		Name      string   `json:"name"`
		Purpose   string   `json:"purpose"`
		Endpoints []string `json:"endpoints"`
	} `json:"clusters"`
}

func (m Classify) Run(ctx context.Context, env *core.Env) error {
	client := m.LLM
	model := ""
	if client == nil {
		c, ok := llm.FromEnv()
		if !ok {
			fmt.Println("    skipped — no Groq key (set GROQ_API_KEYS or ~/.pentest_keys)")
			return nil
		}
		client, model = c, c.Model
	}

	max := m.MaxSurface
	if max == 0 {
		max = 60
	}
	surface := compactSurface(env.Store.Facts(), max)
	if surface.empty() {
		fmt.Println("    skipped — no endpoints/tech to classify")
		return nil
	}

	text, err := client.Complete(ctx, classifySystemPrompt, surface.prompt(env.Target), analysisSchema)
	if err != nil {
		fmt.Printf("    [!] advisor unavailable: %v\n", err)
		return nil // advisory only — never fail the run on the LLM
	}

	reply, err := parseAdvisorReply(text)
	if err != nil {
		fmt.Printf("    [!] advisor reply rejected: %v\n", err)
		return nil
	}

	analysis := &core.Analysis{Summary: strings.TrimSpace(reply.Summary), Model: model}
	for _, c := range reply.Clusters {
		eps := dedupNonEmpty(c.Endpoints)
		if c.Name == "" || len(eps) == 0 {
			continue
		}
		analysis.Clusters = append(analysis.Clusters, core.Cluster{
			Name: c.Name, Purpose: strings.TrimSpace(c.Purpose), Endpoints: eps,
		})
	}
	env.Analysis = analysis

	// Inferred tech is a WEAK signal, so it enters as Tentative and is tagged as
	// model-inferred — never conflated with a measured fingerprint.
	added := 0
	for _, t := range dedupNonEmpty(reply.InferredTech) {
		env.Store.Add(core.Fact{
			Kind: core.KindTech, Key: "inferred:" + strings.ToLower(t),
			Value: "Likely: " + t, Confidence: core.Tentative,
			Source: m.Name(), Attrs: map[string]string{"inferred": "llm-advisor"},
		})
		added++
	}

	fmt.Printf("    %d cluster(s), %d inferred tech; summary %d chars (model %s)\n",
		len(analysis.Clusters), added, len(analysis.Summary), model)
	return nil
}

// surfaceView is the compacted, token-bounded input handed to the model: paths
// and tech signals only — never raw HTML/JS bodies (ARCHITECTURE §6).
type surfaceView struct {
	Paths []string
	Tech  []string
}

func (s surfaceView) empty() bool { return len(s.Paths) == 0 && len(s.Tech) == 0 }

func (s surfaceView) prompt(target string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Target: %s\n\nDiscovered endpoints/paths:\n", target)
	for _, p := range s.Paths {
		b.WriteString("- " + p + "\n")
	}
	b.WriteString("\nObserved technology signals:\n")
	if len(s.Tech) == 0 {
		b.WriteString("- (none)\n")
	}
	for _, t := range s.Tech {
		b.WriteString("- " + t + "\n")
	}
	return b.String()
}

// compactSurface reduces the fact store to distinct paths and tech strings,
// capped at max paths, so the context window stays bounded regardless of scan
// size.
func compactSurface(facts []core.Fact, max int) surfaceView {
	pathSet := map[string]bool{}
	var paths, tech []string
	for _, f := range facts {
		switch f.Kind {
		case core.KindEndpoint:
			if p := pathOf(f.Value, f.Key); p != "" && !pathSet[p] {
				pathSet[p] = true
				paths = append(paths, p)
			}
		case core.KindURL:
			if f.Attrs["kind"] == "static-asset" {
				continue // buckets aren't attack surface worth clustering
			}
			if p := pathOf(f.Value, f.Key); p != "" && !pathSet[p] {
				pathSet[p] = true
				paths = append(paths, p)
			}
		case core.KindTech:
			tech = append(tech, f.Value)
		}
	}
	sort.Strings(paths)
	sort.Strings(tech)
	if len(paths) > max {
		paths = paths[:max]
	}
	return surfaceView{Paths: paths, Tech: tech}
}

// pathOf returns the request path of a URL-ish string, so the model reasons
// about routes rather than full origins.
func pathOf(candidates ...string) string {
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if strings.HasPrefix(c, "/") {
			return c
		}
		if i := strings.Index(c, "://"); i >= 0 {
			rest := c[i+3:]
			if j := strings.IndexByte(rest, '/'); j >= 0 {
				return rest[j:]
			}
			return "/"
		}
	}
	return ""
}

func parseAdvisorReply(text string) (advisorReply, error) {
	var r advisorReply
	text = strings.TrimSpace(text)
	if text == "" {
		return r, fmt.Errorf("empty reply")
	}
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return r, fmt.Errorf("not valid JSON: %w", err)
	}
	if strings.TrimSpace(r.Summary) == "" {
		return r, fmt.Errorf("missing summary")
	}
	return r, nil
}

func dedupNonEmpty(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

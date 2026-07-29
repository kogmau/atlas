package modules

import (
	"context"
	"fmt"
	"strings"

	"github.com/kogmau/atlas/core"
	"github.com/kogmau/atlas/graph"
)

// Correlate builds the surface graph from the flat fact store and promotes
// facts that independent signals corroborate. It sends NO traffic — it reasons
// over already-observed facts (ARCHITECTURE §4, multi-signal corroboration):
// an origin IP that the DNS/SPF pivot flagged is promoted to Confirmed only
// when a *separately* discovered subdomain is also observed resolving to it.
// Single-signal candidates stay as they were.
type Correlate struct{}

func (Correlate) Name() string      { return "correlate" }
func (Correlate) Stage() core.Stage { return core.StageCorrelate }

func (m Correlate) Run(_ context.Context, env *core.Env) error {
	g := graph.Build(env.Target, env.Store.Facts())

	corroborated := 0
	for _, n := range g.Nodes {
		if n.Kind != "origin" || !resolvedBySubdomain(g, n.ID) {
			continue
		}
		ip := strings.TrimPrefix(n.ID, "ip:")
		// Store.Add merges: this upgrades the origin fact's confidence to
		// Confirmed (if lower) and records the corroborating signal.
		env.Store.Add(core.Fact{
			Kind: core.KindOriginIP, Key: ip, Value: ip,
			Confidence: core.Confirmed, Source: m.Name(),
			Attrs: map[string]string{"corroborated": "subdomain-resolves+origin-pivot"},
		})
		corroborated++
	}

	fmt.Printf("    graph: %d nodes, %d edges", g.NodeCount(), g.EdgeCount())
	if corroborated > 0 {
		fmt.Printf("; %d origin IP(s) corroborated → confirmed", corroborated)
	}
	fmt.Println()
	return nil
}

// resolvedBySubdomain reports whether any subdomain node resolves to ipID — an
// origin signal independent of the DNS/SPF pivot that first proposed it.
func resolvedBySubdomain(g *graph.Graph, ipID string) bool {
	for _, n := range g.Nodes {
		if n.Kind != "subdomain" {
			continue
		}
		for _, e := range g.Neighbors(n.ID) {
			if e.To == ipID && e.Rel == graph.RelResolvesTo {
				return true
			}
		}
	}
	return false
}

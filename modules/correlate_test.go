package modules

import (
	"context"
	"testing"

	"github.com/kogmau/atlas/core"
)

func findFact(facts []core.Fact, kind core.Kind, key string) (core.Fact, bool) {
	for _, f := range facts {
		if f.Kind == kind && f.Key == key {
			return f, true
		}
	}
	return core.Fact{}, false
}

func TestCorrelate_PromotesCorroboratedOrigin(t *testing.T) {
	env := &core.Env{Target: "example.com", Store: core.NewStore()}
	// A subdomain resolves to 203.0.113.7; origin-unmask independently proposed
	// the same IP as a Tentative origin. Two independent signals ⇒ Confirmed.
	env.Store.Add(core.Fact{Kind: core.KindSubdomain, Key: "api.example.com", Value: "api.example.com",
		Confidence: core.Confirmed, Attrs: map[string]string{"ips": "203.0.113.7"}})
	env.Store.Add(core.Fact{Kind: core.KindOriginIP, Key: "203.0.113.7", Value: "203.0.113.7",
		Confidence: core.Tentative})
	// A second origin candidate with NO corroborating subdomain must stay put.
	env.Store.Add(core.Fact{Kind: core.KindOriginIP, Key: "198.51.100.9", Value: "198.51.100.9",
		Confidence: core.Tentative})

	if err := (Correlate{}).Run(context.Background(), env); err != nil {
		t.Fatal(err)
	}

	facts := env.Store.Facts()
	corr, ok := findFact(facts, core.KindOriginIP, "203.0.113.7")
	if !ok {
		t.Fatal("corroborated origin fact missing")
	}
	if corr.Confidence != core.Confirmed {
		t.Errorf("corroborated origin confidence: got %s want confirmed", corr.Confidence)
	}
	if corr.Attrs["corroborated"] == "" {
		t.Error("corroborated origin should carry a corroborated attr")
	}

	uncorr, _ := findFact(facts, core.KindOriginIP, "198.51.100.9")
	if uncorr.Confidence != core.Tentative {
		t.Errorf("single-signal origin must stay tentative, got %s", uncorr.Confidence)
	}
}

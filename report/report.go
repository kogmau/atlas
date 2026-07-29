// Package report renders the fact store into a structured JSON document and a
// self-contained dark-theme HTML page.
package report

import (
	"encoding/json"
	"html/template"
	"os"
	"sort"
	"time"

	"github.com/kogmau/atlas/core"
	"github.com/kogmau/atlas/graph"
)

type Summary struct {
	TotalFacts   int            `json:"total_facts"`
	ByKind       map[string]int `json:"by_kind"`
	ByConfidence map[string]int `json:"by_confidence"`
}

type Doc struct {
	Target      string         `json:"target"`
	GeneratedAt time.Time      `json:"generated_at"`
	Summary     Summary        `json:"summary"`
	Facts       []core.Fact    `json:"facts"`
	Graph       *graph.Graph   `json:"graph,omitempty"`
	Analysis    *core.Analysis `json:"analysis,omitempty"`
}

// Build assembles a report document from a fact snapshot, including the derived
// surface graph (assets as nodes, evidenced relations as edges).
func Build(target string, facts []core.Fact) Doc {
	s := Summary{TotalFacts: len(facts), ByKind: map[string]int{}, ByConfidence: map[string]int{}}
	for _, f := range facts {
		s.ByKind[string(f.Kind)]++
		s.ByConfidence[f.Confidence.String()]++
	}
	return Doc{
		Target:      target,
		GeneratedAt: time.Now().UTC(),
		Summary:     s,
		Facts:       facts,
		Graph:       graph.Build(target, facts),
	}
}

// WriteJSON writes the machine-readable report (for CI/CD pipelines).
func (d Doc) WriteJSON(path string) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

type group struct {
	Label string
	Facts []core.Fact
}

var kindLabel = map[core.Kind]string{
	core.KindSubdomain: "Subdomains",
	core.KindHost:      "Live Hosts",
	core.KindOriginIP:  "Origin IPs",
	core.KindURL:       "URLs",
	core.KindEndpoint:  "Endpoints",
	core.KindParam:     "Parameters",
	core.KindForm:      "Forms",
	core.KindTech:      "Technology",
	core.KindHeader:    "Header Findings",
	core.KindReference: "Leaked References",
}

var kindOrder = []core.Kind{
	core.KindSubdomain, core.KindHost, core.KindOriginIP, core.KindURL,
	core.KindEndpoint, core.KindParam, core.KindForm, core.KindTech,
	core.KindHeader, core.KindReference,
}

func (d Doc) groups() []group {
	byKind := map[core.Kind][]core.Fact{}
	for _, f := range d.Facts {
		byKind[f.Kind] = append(byKind[f.Kind], f)
	}
	var out []group
	seen := map[core.Kind]bool{}
	for _, k := range kindOrder {
		if fs, ok := byKind[k]; ok {
			out = append(out, group{Label: label(k), Facts: fs})
			seen[k] = true
		}
	}
	// Any kinds not in the fixed order, appended alphabetically.
	var rest []core.Kind
	for k := range byKind {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i] < rest[j] })
	for _, k := range rest {
		out = append(out, group{Label: label(k), Facts: byKind[k]})
	}
	return out
}

func label(k core.Kind) string {
	if l, ok := kindLabel[k]; ok {
		return l
	}
	return string(k)
}

// edgeRow is one relation rendered with human-readable endpoint labels rather
// than opaque node ids.
type edgeRow struct {
	From string
	Rel  string
	To   string
}

// graphView is the graph reduced to what the HTML section renders.
type graphView struct {
	Nodes int
	Edges []edgeRow
}

func (d Doc) graphView() graphView {
	if d.Graph == nil {
		return graphView{}
	}
	labels := make(map[string]string, len(d.Graph.Nodes))
	for _, n := range d.Graph.Nodes {
		labels[n.ID] = n.Label
	}
	rows := make([]edgeRow, 0, len(d.Graph.Edges))
	for _, e := range d.Graph.Edges {
		rows = append(rows, edgeRow{From: labels[e.From], Rel: string(e.Rel), To: labels[e.To]})
	}
	return graphView{Nodes: len(d.Graph.Nodes), Edges: rows}
}

// WriteHTML writes the self-contained dark-theme report.
func (d Doc) WriteHTML(path string) error {
	t := template.Must(template.New("report").Funcs(template.FuncMap{
		"confClass": func(c core.Confidence) string { return c.String() },
	}).Parse(htmlTmpl))

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return t.Execute(f, struct {
		Doc    Doc
		Groups []group
		Graph  graphView
	}{Doc: d, Groups: d.groups(), Graph: d.graphView()})
}

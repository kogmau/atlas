// Package graph derives a queryable surface graph from the flat fact store:
// assets become nodes and *evidenced* relations become directed edges
// (RESOLVES_TO, SERVES, BEHIND_CDN, LEAKS). It is a pure derivation — no I/O,
// no network — so the correlate stage and the report renderer build the same
// graph from a fact snapshot. This is section 7 of ARCHITECTURE: the model that
// turns a flat list into "which leaked reference reaches an asset that serves
// tenant data?" — a visibility query, never an exploit path to execute.
package graph

import (
	"net/url"
	"sort"
	"strings"

	"github.com/kogmau/atlas/core"
)

// Rel is the type of a directed relation between two assets.
type Rel string

const (
	RelResolvesTo Rel = "RESOLVES_TO" // a name → the IP it resolves to
	RelServes     Rel = "SERVES"      // a host → a URL/endpoint/form it serves
	RelBehindCDN  Rel = "BEHIND_CDN"  // the target → the CDN/WAF masking it
	RelLeaks      Rel = "LEAKS"       // a host → a leaked reference (e.g. source map)
)

// Node is one asset in the surface graph.
type Node struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Label      string          `json:"label"`
	Confidence core.Confidence `json:"confidence"`
}

// Edge is one directed, typed relation between two nodes.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  Rel    `json:"rel"`
}

// Graph is the derived surface graph. Its fields are exported so it serializes
// (and round-trips) as plain JSON with no custom marshaler.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// kindRank orders node kinds so a more specific observation upgrades a node's
// kind in place: an IP later confirmed as the origin becomes "origin", and the
// apex stays "target" even when the probe also records it as a live host.
var kindRank = map[string]int{
	"target":    4,
	"origin":    3,
	"host":      2,
	"subdomain": 2,
	"ip":        1,
}

type builder struct {
	target string
	nodes  map[string]*Node
	edges  map[string]Edge
}

func (b *builder) node(id, kind, label string, c core.Confidence) {
	if ex, ok := b.nodes[id]; ok {
		if c > ex.Confidence {
			ex.Confidence = c
		}
		if kindRank[kind] > kindRank[ex.Kind] {
			ex.Kind = kind
			ex.Label = label
		}
		return
	}
	b.nodes[id] = &Node{ID: id, Kind: kind, Label: label, Confidence: c}
}

func (b *builder) edge(from, to string, r Rel) {
	if from == "" || to == "" || from == to {
		return
	}
	k := from + "\x00" + string(r) + "\x00" + to
	if _, ok := b.edges[k]; !ok {
		b.edges[k] = Edge{From: from, To: to, Rel: r}
	}
}

func (b *builder) apexID() string { return "host:" + b.target }

// hostNode returns the node id for a hostname, folding the apex host into the
// single "target" node and creating an intermediate host node on demand.
func (b *builder) hostNode(hostname string) string {
	if hostname == "" || hostname == b.target {
		return b.apexID()
	}
	id := "host:" + hostname
	b.node(id, "host", hostname, core.Firm)
	return id
}

// Build derives the surface graph from a fact snapshot.
func Build(target string, facts []core.Fact) *Graph {
	b := &builder{
		target: strings.ToLower(strings.TrimSpace(target)),
		nodes:  map[string]*Node{},
		edges:  map[string]Edge{},
	}
	b.node(b.apexID(), "target", b.target, core.Confirmed)

	for _, f := range facts {
		switch f.Kind {
		case core.KindSubdomain:
			sid := "sub:" + f.Key
			b.node(sid, "subdomain", f.Value, f.Confidence)
			for _, ip := range splitCSV(f.Attrs["ips"]) {
				ipid := "ip:" + ip
				b.node(ipid, "ip", ip, core.Firm)
				b.edge(sid, ipid, RelResolvesTo)
			}

		case core.KindHost:
			b.node("host:"+f.Key, "host", f.Value, f.Confidence)

		case core.KindOriginIP:
			ipid := "ip:" + f.Key
			b.node(ipid, "origin", f.Value, f.Confidence)
			b.edge(b.apexID(), ipid, RelResolvesTo)

		case core.KindURL:
			uid := "url:" + f.Key
			b.node(uid, "url", f.Value, f.Confidence)
			b.edge(b.hostNode(hostOf(f.Value, f.Key)), uid, RelServes)

		case core.KindEndpoint:
			eid := "ep:" + f.Key
			b.node(eid, "endpoint", f.Value, f.Confidence)
			b.edge(b.hostNode(hostOf(f.Key)), eid, RelServes)

		case core.KindForm:
			fid := "form:" + f.Key
			b.node(fid, "form", f.Value, f.Confidence)
			action := f.Key
			if i := strings.IndexByte(action, '|'); i >= 0 {
				action = action[:i]
			}
			b.edge(b.hostNode(hostOf(action)), fid, RelServes)

		case core.KindReference:
			rid := "ref:" + f.Key
			b.node(rid, "reference", f.Value, f.Confidence)
			jsurl := strings.TrimPrefix(f.Key, "sourcemap:")
			b.edge(b.hostNode(hostOf(jsurl)), rid, RelLeaks)

		case core.KindTech:
			if name, ok := strings.CutPrefix(f.Key, "cdn:"); ok {
				cid := "cdn:" + name
				b.node(cid, "cdn", f.Value, f.Confidence)
				b.edge(b.apexID(), cid, RelBehindCDN)
			}
		}
	}

	return b.finish()
}

func (b *builder) finish() *Graph {
	g := &Graph{
		Nodes: make([]Node, 0, len(b.nodes)),
		Edges: make([]Edge, 0, len(b.edges)),
	}
	for _, n := range b.nodes {
		g.Nodes = append(g.Nodes, *n)
	}
	for _, e := range b.edges {
		g.Edges = append(g.Edges, e)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].Rel != g.Edges[j].Rel {
			return g.Edges[i].Rel < g.Edges[j].Rel
		}
		return g.Edges[i].To < g.Edges[j].To
	})
	return g
}

// NodeCount and EdgeCount report the graph's size.
func (g *Graph) NodeCount() int { return len(g.Nodes) }
func (g *Graph) EdgeCount() int { return len(g.Edges) }

// Neighbors returns the outgoing edges of a node.
func (g *Graph) Neighbors(id string) []Edge {
	var out []Edge
	for _, e := range g.Edges {
		if e.From == id {
			out = append(out, e)
		}
	}
	return out
}

// Reaches returns the set of node ids reachable from id by following edges.
func (g *Graph) Reaches(id string) map[string]bool {
	seen := map[string]bool{}
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range g.Neighbors(cur) {
			if !seen[e.To] {
				seen[e.To] = true
				queue = append(queue, e.To)
			}
		}
	}
	return seen
}

// DOT renders the graph as Graphviz source, so a run can produce a picture with
// `dot -Tsvg`. Purely a rendering of observed relations.
func (g *Graph) DOT() string {
	var sb strings.Builder
	sb.WriteString("digraph atlas {\n")
	sb.WriteString("  rankdir=LR;\n")
	sb.WriteString("  node [shape=box, style=rounded];\n")
	for _, n := range g.Nodes {
		sb.WriteString("  " + quote(n.ID) + " [label=" + quote(n.Label+"\n("+n.Kind+")") + "];\n")
	}
	for _, e := range g.Edges {
		sb.WriteString("  " + quote(e.From) + " -> " + quote(e.To) + " [label=" + quote(string(e.Rel)) + "];\n")
	}
	sb.WriteString("}\n")
	return sb.String()
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// hostOf returns the lowercased hostname of the first candidate that parses to
// one. A bare host (no scheme) is accepted by assuming https.
func hostOf(candidates ...string) string {
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "://") {
			c = "https://" + c
		}
		if u, err := url.Parse(c); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	return ""
}

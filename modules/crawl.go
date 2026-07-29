package modules

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/kogmau/atlas/core"
)

// Crawl walks the target with GET requests, recording URLs, forms, and
// parameter names. It is non-offensive: it navigates and observes, sending no
// payloads. Scope is enforced (only same-scope links are enqueued) and the walk
// is bounded by MaxPages / MaxDepth.
type Crawl struct {
	MaxPages int // 0 ⇒ 40
	MaxDepth int // 0 ⇒ 2
}

func (Crawl) Name() string      { return "crawler" }
func (Crawl) Stage() core.Stage { return core.StageCrawl }

var (
	refRe       = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"'#]+)["']`)
	formRe      = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	attrRe      = regexp.MustCompile(`(?i)(\w+)\s*=\s*["']([^"']*)["']`)
	inputNameRe = regexp.MustCompile(`(?is)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
)

var assetExt = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".webp": true, ".woff": true,
	".woff2": true, ".ttf": true, ".map": true, ".pdf": true, ".zip": true,
	".mp4": true, ".webm": true, ".json": true, ".xml": true,
}

func hasAssetExt(u string) bool {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if dot := strings.LastIndexByte(u, '.'); dot >= 0 {
		return assetExt[strings.ToLower(u[dot:])]
	}
	return false
}

// assetBucket collapses a static asset URL to its containing directory plus an
// «asset» placeholder, so a folder of content-hashed build chunks
// (e.g. /_next/static/chunks/055b72zi.js … 0uxz-6d.js) becomes ONE surface
// node with an observation count, not dozens of noise rows.
func assetBucket(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	dir := u.EscapedPath()
	if i := strings.LastIndexByte(dir, '/'); i >= 0 {
		dir = dir[:i+1]
	}
	return "https://" + strings.ToLower(u.Hostname()) + dir + "«asset»"
}

// extractRefs returns absolute http(s) URLs referenced by href/src in body,
// resolved against base.
func extractRefs(base string, body []byte) []string {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range refRe.FindAllSubmatch(body, -1) {
		ref := strings.TrimSpace(string(m[1]))
		if ref == "" || strings.HasPrefix(strings.ToLower(ref), "javascript:") ||
			strings.HasPrefix(strings.ToLower(ref), "mailto:") || strings.HasPrefix(ref, "data:") {
			continue
		}
		abs, err := baseURL.Parse(ref)
		if err != nil || (abs.Scheme != "http" && abs.Scheme != "https") {
			continue
		}
		abs.Fragment = ""
		s := abs.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func extractParams(rawurl string) []string {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type htmlForm struct {
	Action string
	Method string
	Inputs []string
}

func extractForms(base string, body []byte) []htmlForm {
	baseURL, _ := url.Parse(base)
	var forms []htmlForm
	for _, m := range formRe.FindAllSubmatch(body, -1) {
		f := htmlForm{Method: "GET"}
		for _, a := range attrRe.FindAllSubmatch(m[1], -1) {
			switch strings.ToLower(string(a[1])) {
			case "action":
				act := strings.TrimSpace(string(a[2]))
				if baseURL != nil && act != "" {
					if abs, err := baseURL.Parse(act); err == nil {
						act = abs.String()
					}
				}
				f.Action = act
			case "method":
				if v := strings.ToUpper(strings.TrimSpace(string(a[2]))); v != "" {
					f.Method = v
				}
			}
		}
		if f.Action == "" {
			f.Action = base
		}
		seen := map[string]bool{}
		for _, in := range inputNameRe.FindAllSubmatch(m[2], -1) {
			name := string(in[1])
			if !seen[name] {
				seen[name] = true
				f.Inputs = append(f.Inputs, name)
			}
		}
		forms = append(forms, f)
	}
	return forms
}

type crawlItem struct {
	url   string
	depth int
}

func (m Crawl) Run(ctx context.Context, env *core.Env) error {
	maxPages := m.MaxPages
	if maxPages == 0 {
		maxPages = 40
	}
	maxDepth := m.MaxDepth
	if maxDepth == 0 {
		maxDepth = 2
	}

	queue := []crawlItem{{"https://" + env.Target + "/", 0}}
	visited := map[string]bool{}
	pages := 0

	for len(queue) > 0 && pages < maxPages {
		it := queue[0]
		queue = queue[1:]
		canon := core.CanonicalURL(it.url)
		if visited[canon] {
			continue
		}
		visited[canon] = true

		resp, body, err := env.HTTP.Get(ctx, it.url)
		if err != nil {
			continue
		}
		pages++

		env.Store.Add(core.Fact{
			Kind: core.KindURL, Key: canon, Value: it.url,
			Confidence: core.Confirmed, Source: m.Name(),
		})
		for _, p := range extractParams(it.url) {
			env.Store.Add(core.Fact{
				Kind: core.KindParam, Key: "param:" + p, Value: p,
				Confidence: core.Firm, Source: m.Name(),
			})
		}

		if !strings.Contains(resp.Header.Get("Content-Type"), "html") {
			continue
		}

		for _, f := range extractForms(it.url, body) {
			env.Store.Add(core.Fact{
				Kind: core.KindForm, Key: core.CanonicalURL(f.Action) + "|" + f.Method,
				Value:      f.Method + " " + f.Action,
				Confidence: core.Confirmed, Source: m.Name(),
				Attrs: map[string]string{"inputs": strings.Join(f.Inputs, ",")},
			})
			for _, in := range f.Inputs {
				env.Store.Add(core.Fact{
					Kind: core.KindParam, Key: "param:" + in, Value: in,
					Confidence: core.Firm, Source: m.Name(),
				})
			}
		}

		refs := extractRefs(it.url, body)
		for _, r := range refs {
			ru, err := url.Parse(r)
			if err != nil {
				continue
			}
			if env.Scope != nil && !env.Scope.Allowed(ru.Hostname()) {
				continue
			}
			// Static assets collapse to one bucket per directory; real routes
			// are recorded individually and enqueued for crawling.
			if hasAssetExt(r) {
				bucket := assetBucket(r)
				env.Store.Add(core.Fact{
					Kind: core.KindURL, Key: bucket, Value: bucket,
					Confidence: core.Confirmed, Source: m.Name(),
					Attrs: map[string]string{"kind": "static-asset"},
				})
				continue
			}
			env.Store.Add(core.Fact{
				Kind: core.KindURL, Key: core.CanonicalURL(r), Value: r,
				Confidence: core.Confirmed, Source: m.Name(),
			})
			if it.depth < maxDepth {
				queue = append(queue, crawlItem{r, it.depth + 1})
			}
		}
	}
	return nil
}

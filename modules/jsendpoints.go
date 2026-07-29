package modules

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/kogmau/atlas/core"
)

// JSEndpoints downloads the target's JavaScript bundles and mines them for
// API paths and exposed source maps — the routes a crawler never sees because
// they're only ever built into fetch() calls at runtime. Non-offensive: it
// downloads and reads scripts, sends no payloads.
type JSEndpoints struct {
	MaxScripts int // 0 ⇒ 25
}

func (JSEndpoints) Name() string      { return "js-endpoints" }
func (JSEndpoints) Stage() core.Stage { return core.StageExtract }

var (
	jsPathRe    = regexp.MustCompile(`["'](/[A-Za-z0-9_\-./~]{2,}(?:\?[A-Za-z0-9_\-./~=&%]*)?)["']`)
	sourceMapRe = regexp.MustCompile(`(?i)//#\s*sourceMappingURL=([^\s"']+)`)
)

// noisyPrefixes are build-internal path roots that are not attack surface.
var noisyPrefixes = []string{"/_next/", "/static/", "/__next", "/assets/"}

func isNoisyPath(p string) bool {
	for _, pre := range noisyPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// extractJSPaths returns distinct absolute-path string literals found in a JS
// body, dropping static assets and build-internal noise.
func extractJSPaths(body []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range jsPathRe.FindAllSubmatch(body, -1) {
		p := string(m[1])
		if hasAssetExt(p) || isNoisyPath(p) || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func sourceMapURL(body []byte) string {
	if m := sourceMapRe.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return ""
}

// parseSourceMapSources extracts the original source file list from a .map file.
func parseSourceMapSources(data []byte) []string {
	var sm struct {
		Sources []string `json:"sources"`
	}
	if err := json.Unmarshal(data, &sm); err != nil {
		return nil
	}
	return sm.Sources
}

func (m JSEndpoints) Run(ctx context.Context, env *core.Env) error {
	limit := m.MaxScripts
	if limit == 0 {
		limit = 25
	}

	base := "https://" + env.Target + "/"
	_, home, err := env.HTTP.Get(ctx, base)
	if err != nil {
		return err
	}

	var jsURLs []string
	seen := map[string]bool{}
	for _, r := range extractRefs(base, home) {
		path := r
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		if !strings.HasSuffix(strings.ToLower(path), ".js") {
			continue
		}
		u, err := url.Parse(r)
		if err != nil || (env.Scope != nil && !env.Scope.Allowed(u.Hostname())) {
			continue
		}
		if !seen[r] {
			seen[r] = true
			jsURLs = append(jsURLs, r)
		}
	}
	if len(jsURLs) > limit {
		jsURLs = jsURLs[:limit]
	}

	for _, ju := range jsURLs {
		_, body, err := env.HTTP.Get(ctx, ju)
		if err != nil {
			continue
		}
		for _, p := range extractJSPaths(body) {
			abs := "https://" + env.Target + p
			env.Store.Add(core.Fact{
				Kind: core.KindEndpoint, Key: core.CanonicalURL(abs), Value: p,
				Confidence: core.Firm, // inferred from JS, not confirmed reachable
				Source:     m.Name(), Attrs: map[string]string{"from": "js-bundle"},
			})
		}
		if smu := sourceMapURL(body); smu != "" {
			env.Store.Add(core.Fact{
				Kind: core.KindReference, Key: "sourcemap:" + core.CanonicalURL(ju),
				Value:      "source map reference in " + ju,
				Confidence: core.Confirmed, Source: m.Name(),
				Attrs: map[string]string{"map": smu},
			})
		}
	}
	return nil
}

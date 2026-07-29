package modules

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/kogmau/atlas/core"
)

// Probe does a non-offensive HTTP GET against each known host (the target plus
// any subdomains already discovered), recording liveness, status, server/tech
// hints, page title, and MISSING security headers. It sends no payloads — it
// observes the response to a plain GET. All requests go through the shared,
// scope-enforcing client.
type Probe struct{}

func (Probe) Name() string      { return "http-probe" }
func (Probe) Stage() core.Stage { return core.StageResolve }

// securityHeaders are the response headers whose ABSENCE is worth reporting.
var securityHeaders = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html(string(m[1])))
}

// html collapses whitespace and unescapes the few entities that show up in
// titles, keeping this dependency-free.
func html(s string) string {
	s = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&#39;", "'", "&quot;", `"`).Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

func missingSecurityHeaders(h http.Header) []string {
	var missing []string
	for _, name := range securityHeaders {
		if h.Get(name) == "" {
			missing = append(missing, name)
		}
	}
	return missing
}

func (p Probe) Run(ctx context.Context, env *core.Env) error {
	hosts := map[string]struct{}{env.Target: {}}
	for _, f := range env.Store.Facts() {
		if f.Kind == core.KindSubdomain {
			hosts[f.Value] = struct{}{}
		}
	}

	for h := range hosts {
		resp, body, err := env.HTTP.Get(ctx, "https://"+h)
		if err != nil {
			continue // dead host / off-scope / timeout — simply not observed
		}

		env.Store.Add(core.Fact{
			Kind:       core.KindHost,
			Key:        h,
			Value:      h + " [" + strconv.Itoa(resp.StatusCode) + "]",
			Confidence: core.Confirmed,
			Source:     p.Name(),
			Attrs:      map[string]string{"status": strconv.Itoa(resp.StatusCode)},
		})

		if srv := resp.Header.Get("Server"); srv != "" {
			env.Store.Add(core.Fact{
				Kind: core.KindTech, Key: "server:" + strings.ToLower(srv), Value: "Server: " + srv,
				Confidence: core.Firm, Source: p.Name(),
			})
		}
		if pb := resp.Header.Get("X-Powered-By"); pb != "" {
			env.Store.Add(core.Fact{
				Kind: core.KindTech, Key: "powered-by:" + strings.ToLower(pb), Value: "X-Powered-By: " + pb,
				Confidence: core.Firm, Source: p.Name(),
			})
		}
		if t := extractTitle(body); t != "" {
			env.Store.Add(core.Fact{
				Kind: core.KindTech, Key: "title:" + h, Value: "Title: " + t,
				Confidence: core.Confirmed, Source: p.Name(),
			})
		}

		// Missing security headers → systemic facts (coarse key ⇒ one fact per
		// header type, observation count = how many hosts lack it).
		for _, name := range missingSecurityHeaders(resp.Header) {
			env.Store.Add(core.Fact{
				Kind: core.KindHeader, Key: "missing:" + strings.ToLower(name),
				Value: name + " header missing", Confidence: core.Confirmed, Source: p.Name(),
			})
		}
	}
	return nil
}

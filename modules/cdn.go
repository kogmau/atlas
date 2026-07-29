package modules

import (
	"context"
	"net/http"
	"strings"

	"github.com/kogmau/atlas/core"
)

// CDNDetect fingerprints the CDN/WAF in front of the target from response-header
// signatures. Knowing the edge is masked is what motivates origin-unmasking
// later; it also tells the crawler which stealth posture to adopt. Non-offensive:
// one GET, header inspection only.
type CDNDetect struct{}

func (CDNDetect) Name() string      { return "cdn-detect" }
func (CDNDetect) Stage() core.Stage { return core.StageFingerprint }

// detectCDN returns the CDN/WAF vendor implied by the headers, or "" if none is
// recognized. Kept as a pure function so it is unit-testable without network.
func detectCDN(h http.Header) string {
	get := func(k string) string { return strings.ToLower(h.Get(k)) }
	server := get("Server")

	switch {
	case h.Get("Cf-Ray") != "" || server == "cloudflare":
		return "Cloudflare"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(server, "cloudfront"):
		return "AWS CloudFront"
	case strings.Contains(server, "akamai") || h.Get("X-Akamai-Transformed") != "":
		return "Akamai"
	case h.Get("X-Sucuri-Id") != "" || h.Get("X-Sucuri-Cache") != "":
		return "Sucuri"
	case h.Get("X-Iinfo") != "" || strings.Contains(get("Set-Cookie"), "incap_ses") || strings.Contains(get("Set-Cookie"), "visid_incap"):
		return "Imperva Incapsula"
	case strings.Contains(get("Via"), "fastly") || h.Get("X-Fastly-Request-Id") != "" || strings.Contains(get("X-Served-By"), "cache"):
		return "Fastly"
	default:
		return ""
	}
}

func (m CDNDetect) Run(ctx context.Context, env *core.Env) error {
	resp, _, err := env.HTTP.Get(ctx, "https://"+env.Target)
	if err != nil {
		return err
	}
	vendor := detectCDN(resp.Header)
	if vendor == "" {
		return nil
	}
	env.Store.Add(core.Fact{
		Kind:       core.KindTech,
		Key:        "cdn:" + strings.ToLower(vendor),
		Value:      "CDN/WAF: " + vendor,
		Confidence: core.Confirmed,
		Source:     m.Name(),
		Attrs:      map[string]string{"origin": "masked — real IP requires unmasking"},
	})
	return nil
}

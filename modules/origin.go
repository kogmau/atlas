package modules

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/kogmau/atlas/core"
)

// OriginUnmask tries to find the real origin IP hiding behind a CDN. It gathers
// candidate IPs from the target's own DNS (SPF `ip4:` entries and the IPs of
// discovered subdomains), discards any that belong to the CDN's ranges, then
// confirms a candidate with a VHost check: connect to the candidate IP but send
// the target's Host header and TLS SNI. If it serves the same content WITHOUT a
// CDN marker (cf-ray), it is very likely the true origin.
//
// Non-offensive: this sends only a plain GET — no payload. The candidate IPs
// come from the target's own published DNS.
type OriginUnmask struct{}

func (OriginUnmask) Name() string      { return "origin-unmask" }
func (OriginUnmask) Stage() core.Stage { return core.StageResolve }

// cloudflareCIDRs are Cloudflare's published edge ranges; IPs inside them are
// the CDN, not the origin.
var cloudflareCIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

var cloudflareNets = parseCIDRs(cloudflareCIDRs)

func parseCIDRs(list []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func inCloudflareRange(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range cloudflareNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// parseSPFIPs pulls ip4: addresses out of SPF TXT records.
func parseSPFIPs(txts []string) []string {
	var ips []string
	for _, t := range txts {
		if !strings.HasPrefix(t, "v=spf1") {
			continue
		}
		for _, tok := range strings.Fields(t) {
			if v, ok := strings.CutPrefix(tok, "ip4:"); ok {
				if i := strings.IndexByte(v, '/'); i >= 0 {
					v = v[:i]
				}
				ips = append(ips, v)
			}
		}
	}
	return ips
}

// vhostConfirm connects to ip:443 while presenting host as SNI + Host header,
// and reports whether it serves the target's content directly (no cf-ray).
func vhostConfirm(ctx context.Context, ip, host, wantTitle string) bool {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true}, // #nosec G402 — recon compares content, not trust
	}
	client := &http.Client{
		Transport:     tr,
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return false
	}
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.Header.Get("Cf-Ray") != "" {
		return false // still the CDN edge
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK && wantTitle != "" && strings.Contains(string(body), wantTitle) {
		return true
	}
	return false
}

func (m OriginUnmask) Run(ctx context.Context, env *core.Env) error {
	res := net.DefaultResolver

	// Baseline title so a VHost hit can be recognized as "same content".
	var baselineTitle string
	if _, body, err := env.HTTP.Get(ctx, "https://"+env.Target); err == nil {
		baselineTitle = extractTitle(body)
	}

	candidates := map[string]bool{}
	if txts, err := res.LookupTXT(ctx, env.Target); err == nil {
		for _, ip := range parseSPFIPs(txts) {
			candidates[ip] = true
		}
	}
	for _, f := range env.Store.Facts() {
		if f.Kind == core.KindSubdomain {
			for _, ip := range strings.Split(f.Attrs["ips"], ",") {
				if ip = strings.TrimSpace(ip); ip != "" {
					candidates[ip] = true
				}
			}
		}
	}

	for ip := range candidates {
		if inCloudflareRange(ip) {
			continue // that's the CDN edge, not the origin
		}
		conf := core.Tentative
		note := "candidate origin: non-CDN IP found in target DNS/SPF"
		if vhostConfirm(ctx, ip, env.Target, baselineTitle) {
			conf = core.Confirmed
			note = "VHost confirmed: serves target content directly, no cf-ray"
		}
		env.Store.Add(core.Fact{
			Kind:       core.KindOriginIP,
			Key:        ip,
			Value:      ip,
			Confidence: conf,
			Source:     m.Name(),
			Attrs:      map[string]string{"note": note},
		})
	}
	return nil
}

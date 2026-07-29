package modules

import (
	"context"
	"math/rand/v2"
	"net"
	"strings"
	"sync"

	"github.com/kogmau/atlas/core"
)

// DNSBrute discovers subdomains by resolving candidate labels. It is
// non-offensive: it performs DNS lookups only, no traffic to the hosts.
//
// The hard part is wildcard DNS: a zone with `*.target` returns a valid IP for
// ANY label, which would flood the report with thousands of non-existent
// subdomains. DNSBrute detects this by first resolving several random 12-char
// labels; if those resolve, their IPs are the wildcard set, and any candidate
// resolving ONLY to that set is discarded as noise.
type DNSBrute struct {
	Words       []string                                                 // candidate labels (empty ⇒ builtin list)
	Lookup      func(ctx context.Context, host string) ([]string, error) // resolver override (tests)
	Concurrency int                                                      // parallel lookups (0 ⇒ 20)
}

func (DNSBrute) Name() string      { return "dns-brute" }
func (DNSBrute) Stage() core.Stage { return core.StageDiscover }

func (m DNSBrute) resolve(ctx context.Context, host string) ([]string, error) {
	if m.Lookup != nil {
		return m.Lookup(ctx, host)
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

func randLabel(n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[rand.IntN(len(alpha))]
	}
	return string(b)
}

// detectWildcard probes random labels; returns the wildcard IP set and whether
// a wildcard is active.
func (m DNSBrute) detectWildcard(ctx context.Context, domain string) (map[string]bool, bool) {
	wc := make(map[string]bool)
	active := false
	for i := 0; i < 3; i++ {
		ips, err := m.resolve(ctx, randLabel(12)+"."+domain)
		if err == nil && len(ips) > 0 {
			active = true
			for _, ip := range ips {
				wc[ip] = true
			}
		}
	}
	return wc, active
}

// allIPsIn reports whether every ip is in set (and there is at least one).
func allIPsIn(ips []string, set map[string]bool) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !set[ip] {
			return false
		}
	}
	return true
}

func (m DNSBrute) Run(ctx context.Context, env *core.Env) error {
	words := m.Words
	if len(words) == 0 {
		words = builtinSubdomainWords
	}
	conc := m.Concurrency
	if conc <= 0 {
		conc = 20
	}

	wildcard, hasWildcard := m.detectWildcard(ctx, env.Target)

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for _, w := range words {
		host := strings.ToLower(w) + "." + env.Target
		if env.Scope != nil && !env.Scope.Allowed(host) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			ips, err := m.resolve(ctx, host)
			if err != nil || len(ips) == 0 {
				return
			}
			if hasWildcard && allIPsIn(ips, wildcard) {
				return // wildcard noise, not a real record
			}
			env.Store.Add(core.Fact{
				Kind:       core.KindSubdomain,
				Key:        host,
				Value:      host,
				Confidence: core.Confirmed,
				Source:     "dns-brute",
				Attrs:      map[string]string{"ips": strings.Join(ips, ",")},
			})
		}(host)
	}
	wg.Wait()
	return nil
}

// builtinSubdomainWords is a compact starter list. Real engagements pass a
// larger wordlist via Words.
var builtinSubdomainWords = []string{
	"www", "mail", "ftp", "webmail", "smtp", "pop", "imap", "ns1", "ns2",
	"dns", "vpn", "api", "dev", "staging", "stage", "test", "qa", "uat",
	"admin", "portal", "app", "apps", "mobile", "m", "beta", "demo",
	"cdn", "static", "assets", "img", "images", "media", "files", "download",
	"blog", "shop", "store", "cms", "wp", "wordpress", "git", "gitlab",
	"jenkins", "ci", "jira", "confluence", "grafana", "kibana", "prometheus",
	"status", "monitor", "metrics", "dashboard", "auth", "login", "sso",
	"db", "database", "sql", "redis", "cache", "mq", "kafka", "internal",
	"intranet", "corp", "secure", "gateway", "proxy", "lb", "origin", "edge",
	"s3", "storage", "backup", "old", "new", "v1", "v2", "api-v1", "api-v2",
}

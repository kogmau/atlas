package core

import (
	"net"
	"strings"
)

// Scope is the allow-list of domains and CIDRs ATLAS may touch. It is a
// first-class invariant: the shared HTTP client refuses any request — or any
// redirect — whose host falls outside scope.
type Scope struct {
	domains []string
	nets    []*net.IPNet
}

// NewScope builds a Scope from entries that are either domains (a leading
// "*." is tolerated) or CIDRs.
func NewScope(entries []string) *Scope {
	s := &Scope{}
	for _, e := range entries {
		e = strings.TrimSpace(strings.ToLower(e))
		if e == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(e); err == nil {
			s.nets = append(s.nets, ipnet)
			continue
		}
		s.domains = append(s.domains, strings.TrimPrefix(e, "*."))
	}
	return s
}

// Allowed reports whether host (a hostname, optionally with :port, or an IP) is
// within scope.
func (s *Scope) Allowed(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range s.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range s.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

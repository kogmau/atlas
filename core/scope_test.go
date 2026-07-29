package core

import "testing"

func TestScope_DomainAndSubdomain(t *testing.T) {
	s := NewScope([]string{"aura-prime.online"})
	cases := map[string]bool{
		"aura-prime.online":      true,
		"cdn.aura-prime.online":  true,
		"a.b.aura-prime.online":  true,
		"aura-prime.online:443":  true,
		"aura-prime.com":         false,
		"evil-aura-prime.online": false, // suffix-without-dot must not match
		"notaura-prime.online":   false,
		"":                       false,
	}
	for host, want := range cases {
		if got := s.Allowed(host); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestScope_CIDR(t *testing.T) {
	s := NewScope([]string{"10.0.0.0/24"})
	if !s.Allowed("10.0.0.5") {
		t.Error("10.0.0.5 should be in 10.0.0.0/24")
	}
	if s.Allowed("10.0.1.5") {
		t.Error("10.0.1.5 should be out of 10.0.0.0/24")
	}
}

func TestScope_WildcardPrefixTolerated(t *testing.T) {
	s := NewScope([]string{"*.example.com"})
	if !s.Allowed("api.example.com") {
		t.Error("*.example.com should allow api.example.com")
	}
}

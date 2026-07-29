package core

import "testing"

func TestStore_MergesByCanonicalKey(t *testing.T) {
	s := NewStore()
	widths := []int{32, 48, 64, 96, 384, 640, 750, 828, 3840}
	for _, w := range widths {
		raw := sprintf("https://aura-prime.online/_next/image?url=x&w=%d&q=75", w)
		s.Add(Fact{Kind: KindEndpoint, Key: CanonicalURL(raw), Value: raw, Source: "crawl"})
	}
	if s.Len() != 1 {
		t.Fatalf("9 image variants should be 1 fact, got %d", s.Len())
	}
	if got := s.Facts()[0].Observations; got != 9 {
		t.Fatalf("observations: got %d, want 9", got)
	}
}

func TestStore_ConfidenceUpgradesNotDowngrades(t *testing.T) {
	s := NewStore()
	s.Add(Fact{Kind: KindHost, Key: "h", Value: "h", Confidence: Tentative})
	s.Add(Fact{Kind: KindHost, Key: "h", Value: "h", Confidence: Confirmed})
	s.Add(Fact{Kind: KindHost, Key: "h", Value: "h", Confidence: Firm})
	if got := s.Facts()[0].Confidence; got != Confirmed {
		t.Fatalf("confidence should hold at highest (confirmed), got %s", got)
	}
}

func TestStore_SystemicCollapsesViaCoarseKey(t *testing.T) {
	// A missing header observed on 200 endpoints, added under one coarse key,
	// is a single systemic fact with 200 observations — not 200 rows.
	s := NewStore()
	for i := 0; i < 200; i++ {
		s.Add(Fact{Kind: KindHeader, Key: "missing:x-frame-options", Value: "X-Frame-Options missing"})
	}
	if s.Len() != 1 {
		t.Fatalf("systemic finding should be 1 fact, got %d", s.Len())
	}
	if got := s.Facts()[0].Observations; got != 200 {
		t.Fatalf("observations: got %d, want 200", got)
	}
}

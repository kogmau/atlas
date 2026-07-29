package core

import (
	"strconv"
	"testing"
)

func TestCanonicalURL_CollapsesQueryVariants(t *testing.T) {
	// The nine Next.js image-proxy variants that a naive scanner reports as
	// nine separate findings must collapse to ONE canonical identity.
	// (Built by concatenation, not a format string, to avoid the %2F in the
	// pre-encoded url value colliding with printf verbs.)
	mk := func(w int) string {
		return "https://aura-prime.online/_next/image?url=%2Fapi%2Fdb%2Fx.png&w=" + strconv.Itoa(w) + "&q=75"
	}
	widths := []int{32, 48, 64, 96, 384, 640, 750, 828, 3840}
	want := CanonicalURL(mk(1))
	for _, w := range widths {
		got := CanonicalURL(mk(w))
		if got != want {
			t.Fatalf("w=%d: got %q, want %q", w, got, want)
		}
	}
	if want != "https://aura-prime.online/_next/image?q=«v»&url=«v»&w=«v»" {
		t.Fatalf("unexpected canonical form: %q", want)
	}
}

func TestCanonicalURL_DataDrivenPath(t *testing.T) {
	a := CanonicalURL("https://example.com/api/users/123/posts")
	b := CanonicalURL("https://example.com/api/users/456/posts")
	if a != b {
		t.Fatalf("numeric ids should collapse: %q vs %q", a, b)
	}
	if want := "https://example.com/api/users/«id»/posts"; a != want {
		t.Fatalf("got %q, want %q", a, want)
	}

	u1 := CanonicalURL("https://example.com/o/550e8400-e29b-41d4-a716-446655440000")
	if want := "https://example.com/o/«uuid»"; u1 != want {
		t.Fatalf("uuid: got %q, want %q", u1, want)
	}
}

func TestCanonicalURL_HostLowercasedSchemeDefaulted(t *testing.T) {
	got := CanonicalURL("HTTPS://API.EXAMPLE.COM/Path")
	if want := "https://api.example.com/Path"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCanonicalURL_DistinctRoutesStayDistinct(t *testing.T) {
	a := CanonicalURL("https://example.com/login")
	b := CanonicalURL("https://example.com/admin")
	if a == b {
		t.Fatalf("distinct routes must not collapse: %q", a)
	}
}

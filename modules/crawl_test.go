package modules

import (
	"reflect"
	"testing"
)

func TestExtractRefs(t *testing.T) {
	body := []byte(`
	  <a href="/login">login</a>
	  <a href="https://aura-prime.online/blog/">blog</a>
	  <a href="../curso/x">rel</a>
	  <script src="/_next/app.js"></script>
	  <a href="javascript:void(0)">skip</a>
	  <a href="mailto:x@y.com">skip</a>
	  <a href="#section">frag-only-skip</a>
	`)
	got := extractRefs("https://aura-prime.online/a/b", body)
	want := map[string]bool{
		"https://aura-prime.online/login":        true,
		"https://aura-prime.online/blog/":        true,
		"https://aura-prime.online/curso/x":      true,
		"https://aura-prime.online/_next/app.js": true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v (%d), want %d entries", got, len(got), len(want))
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected ref %q", g)
		}
	}
}

func TestExtractParams(t *testing.T) {
	got := extractParams("https://example.com/search?q=a&page=2&q=b")
	want := []string{"page", "q"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if extractParams("https://example.com/plain") != nil {
		t.Error("no-query URL should return nil")
	}
}

func TestExtractForms(t *testing.T) {
	body := []byte(`
	  <form action="/login" method="post">
	    <input type="text" name="user">
	    <input type="password" name="pass">
	    <input type="submit">
	  </form>
	  <form>
	    <input name="q">
	    <textarea name="comment"></textarea>
	  </form>
	`)
	forms := extractForms("https://example.com/page", body)
	if len(forms) != 2 {
		t.Fatalf("got %d forms, want 2", len(forms))
	}
	if forms[0].Method != "POST" || forms[0].Action != "https://example.com/login" {
		t.Errorf("form0 = %+v", forms[0])
	}
	if !reflect.DeepEqual(forms[0].Inputs, []string{"user", "pass"}) {
		t.Errorf("form0 inputs = %v", forms[0].Inputs)
	}
	// form with no action defaults to the page URL; GET default method
	if forms[1].Method != "GET" || forms[1].Action != "https://example.com/page" {
		t.Errorf("form1 = %+v", forms[1])
	}
	if !reflect.DeepEqual(forms[1].Inputs, []string{"q", "comment"}) {
		t.Errorf("form1 inputs = %v", forms[1].Inputs)
	}
}

func TestAssetBucket_CollapsesHashedChunks(t *testing.T) {
	a := assetBucket("https://aura-prime.online/_next/static/chunks/055b72zi_bfqg.js")
	b := assetBucket("https://aura-prime.online/_next/static/chunks/0uxz-6d.yi4m6.js")
	if a != b {
		t.Fatalf("chunks in same dir should bucket together: %q vs %q", a, b)
	}
	if want := "https://aura-prime.online/_next/static/chunks/«asset»"; a != want {
		t.Fatalf("got %q, want %q", a, want)
	}
	// different directory ⇒ different bucket
	c := assetBucket("https://aura-prime.online/img/logo.png")
	if c == a {
		t.Errorf("different dirs must not collapse together")
	}
}

func TestHasAssetExt(t *testing.T) {
	cases := map[string]bool{
		"https://example.com/app.js":      true,
		"https://example.com/style.css":   true,
		"https://example.com/img.png?v=2": true,
		"https://example.com/login":       false,
		"https://example.com/api/users":   false,
	}
	for u, want := range cases {
		if got := hasAssetExt(u); got != want {
			t.Errorf("hasAssetExt(%q) = %v, want %v", u, got, want)
		}
	}
}

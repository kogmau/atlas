package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestNextKey_RoundRobin(t *testing.T) {
	c := &Client{keys: []string{"a", "b", "c"}}
	var got []string
	for i := 0; i < 7; i++ {
		got = append(got, c.nextKey())
	}
	want := []string{"a", "b", "c", "a", "b", "c", "a"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rotation[%d]: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestKeysFromFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".pentest_keys")
	content := "# comment\nGROQ_KEY_1=gsk_one\nGROQ_KEY_2 = gsk_two\nOTHER=nope\n\nGROQ_API_KEY=gsk_three\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got := keysFromFile(p)
	want := []string{"gsk_one", "gsk_two", "gsk_three"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("key[%d]: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestResponseFormat(t *testing.T) {
	if string(responseFormat(nil)) != `{"type":"json_object"}` {
		t.Errorf("empty schema should yield json_object mode")
	}
	rf := responseFormat(json.RawMessage(`{"type":"object"}`))
	var m map[string]any
	if err := json.Unmarshal(rf, &m); err != nil {
		t.Fatal(err)
	}
	if m["type"] != "json_schema" {
		t.Errorf("schema should yield json_schema mode, got %v", m["type"])
	}
}

// TestComplete_RotatesOnRateLimit verifies a 429 on the first key rotates to the
// next key, which succeeds — the whole point of the pool.
func TestComplete_RotatesOnRateLimit(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"ok\":true}"}}]}`))
	}))
	defer srv.Close()

	c := &Client{Endpoint: srv.URL, Model: "test", HTTP: srv.Client(), keys: []string{"k1", "k2"}}
	out, err := c.Complete(context.Background(), "sys", "usr", nil)
	if err != nil {
		t.Fatal(err)
	}
	if out != `{"ok":true}` {
		t.Errorf("unexpected content: %q", out)
	}
	if calls.Load() != 2 {
		t.Errorf("expected 2 attempts (rotate once), got %d", calls.Load())
	}
}

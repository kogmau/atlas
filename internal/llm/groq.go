// Package llm is ATLAS's advisor transport: a thin, OpenAI-compatible Groq
// client used only to obtain STRUCTURED JSON annotations. It has no ability to
// act on a target — it POSTs a chat completion and returns the model's JSON
// text, which a typed Go layer then validates (ARCHITECTURE §6). Deliberately
// API-only: no UI scraping (which breaks on DOM changes and leaks session
// cookies).
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultEndpoint is Groq's OpenAI-compatible chat-completions URL.
const DefaultEndpoint = "https://api.groq.com/openai/v1/chat/completions"

// DefaultModel is a current Groq-hosted model; override with GROQ_MODEL.
const DefaultModel = "llama-3.3-70b-versatile"

// Completer is the seam the classify stage depends on, so it can be unit-tested
// with a fake and so the real Groq transport is swappable. schema is a JSON
// Schema object; an empty schema falls back to plain JSON-object mode.
type Completer interface {
	Complete(ctx context.Context, system, user string, schema json.RawMessage) (string, error)
}

// Client is a Groq API client with a round-robin key pool. Rotating across a
// pool spreads rate-limit budget and survives a single revoked key: a 401/403/
// 429 rotates to the next key and retries.
type Client struct {
	Endpoint string
	Model    string
	HTTP     *http.Client

	keys []string
	idx  atomic.Uint64
}

// FromEnv builds a Client from any configured Groq key pool. Sources, in order:
//
//  1. GROQ_API_KEYS   (comma-separated)
//  2. GROQ_API_KEY    (single)
//  3. ~/.pentest_keys (lines like GROQ_KEY_1=gsk_…)
//
// It returns (nil, false) when no key is found, so the caller can skip
// classification cleanly instead of failing the run.
func FromEnv() (*Client, bool) {
	keys := collectKeys()
	if len(keys) == 0 {
		return nil, false
	}
	model := strings.TrimSpace(os.Getenv("GROQ_MODEL"))
	if model == "" {
		model = DefaultModel
	}
	return &Client{
		Endpoint: DefaultEndpoint,
		Model:    model,
		HTTP:     &http.Client{Timeout: 60 * time.Second},
		keys:     keys,
	}, true
}

func collectKeys() []string {
	if ks := splitKeys(os.Getenv("GROQ_API_KEYS")); len(ks) > 0 {
		return ks
	}
	if k := strings.TrimSpace(os.Getenv("GROQ_API_KEY")); k != "" {
		return []string{k}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if ks := keysFromFile(filepath.Join(home, ".pentest_keys")); len(ks) > 0 {
			return ks
		}
	}
	return nil
}

func splitKeys(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// keysFromFile reads a KEY=VALUE file (e.g. ~/.pentest_keys) and returns the
// values of every entry whose name starts with GROQ, preserving file order so
// the round-robin start is deterministic.
func keysFromFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, val, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(name)), "GROQ") {
			continue
		}
		if val = strings.TrimSpace(val); val != "" {
			out = append(out, val)
		}
	}
	return out
}

// nextKey returns the next key in round-robin order.
func (c *Client) nextKey() string {
	i := c.idx.Add(1) - 1
	return c.keys[int(i)%len(c.keys)]
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model          string          `json:"model"`
	Messages       []chatMessage   `json:"messages"`
	Temperature    float64         `json:"temperature"`
	ResponseFormat json.RawMessage `json:"response_format,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Complete sends one chat completion and returns the assistant's message text.
// It requests structured output (json_schema when a schema is supplied, else
// json_object) and rotates keys on auth/rate-limit failures. If the model does
// not support json_schema, it falls back to json_object — the Go layer validates
// the reply against the schema regardless, so the guarantee is preserved.
func (c *Client) Complete(ctx context.Context, system, user string, schema json.RawMessage) (string, error) {
	text, err := c.complete(ctx, system, user, responseFormat(schema))
	if err != nil && len(schema) > 0 && isSchemaUnsupported(err) {
		return c.complete(ctx, system, user, json.RawMessage(`{"type":"json_object"}`))
	}
	return text, err
}

func (c *Client) complete(ctx context.Context, system, user string, rf json.RawMessage) (string, error) {
	body := chatRequest{
		Model:       c.Model,
		Temperature: 0.2,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		ResponseFormat: rf,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	var lastErr error
	for attempt := 0; attempt < len(c.keys); attempt++ {
		text, retry, err := c.do(ctx, raw)
		if err == nil {
			return text, nil
		}
		lastErr = err
		if !retry {
			return "", err
		}
	}
	return "", fmt.Errorf("groq: all %d key(s) exhausted: %w", len(c.keys), lastErr)
}

// isSchemaUnsupported reports whether an error is Groq rejecting json_schema
// mode for the chosen model (so the caller can retry in json_object mode).
func isSchemaUnsupported(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "json_schema") ||
		strings.Contains(msg, "response format") ||
		strings.Contains(msg, "response_format")
}

// do performs one attempt with the next key. retry is true when the failure is
// key-specific (auth/rate limit) and another key is worth trying.
func (c *Client) do(ctx context.Context, raw []byte) (text string, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.nextKey())
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", true, err // transport hiccup — another key/attempt may work
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch resp.StatusCode {
	case http.StatusOK:
		var cr chatResponse
		if err := json.Unmarshal(respBody, &cr); err != nil {
			return "", false, fmt.Errorf("groq: decode: %w", err)
		}
		if cr.Error != nil {
			return "", false, fmt.Errorf("groq: %s", cr.Error.Message)
		}
		if len(cr.Choices) == 0 {
			return "", false, fmt.Errorf("groq: empty choices")
		}
		return cr.Choices[0].Message.Content, false, nil
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return "", true, fmt.Errorf("groq: status %d", resp.StatusCode)
	default:
		return "", false, fmt.Errorf("groq: status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
}

func responseFormat(schema json.RawMessage) json.RawMessage {
	if len(schema) == 0 {
		return json.RawMessage(`{"type":"json_object"}`)
	}
	wrapped := struct {
		Type       string `json:"type"`
		JSONSchema struct {
			Name   string          `json:"name"`
			Schema json.RawMessage `json:"schema"`
		} `json:"json_schema"`
	}{Type: "json_schema"}
	wrapped.JSONSchema.Name = "atlas_analysis"
	wrapped.JSONSchema.Schema = schema
	b, err := json.Marshal(wrapped)
	if err != nil {
		return json.RawMessage(`{"type":"json_object"}`)
	}
	return b
}

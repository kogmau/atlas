package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kogmau/atlas/core"
)

// CTLogs discovers subdomains from Certificate Transparency logs via crt.sh.
// This is passive OSINT: it reads a public certificate ledger, it never touches
// the target itself. crt.sh is a data source, not the assessed asset, so the
// query to crt.sh is intentionally not scope-restricted; the subdomains it
// yields ARE filtered back through scope before being stored.
type CTLogs struct {
	// Endpoint overrides crt.sh (used by tests). Empty means the real crt.sh.
	Endpoint string
}

func (CTLogs) Name() string      { return "ct-logs" }
func (CTLogs) Stage() core.Stage { return core.StageDiscover }

type ctRow struct {
	NameValue string `json:"name_value"`
}

func (m CTLogs) Run(ctx context.Context, env *core.Env) error {
	endpoint := m.Endpoint
	if endpoint == "" {
		endpoint = "https://crt.sh/?q=" + url.QueryEscape("%."+env.Target) + "&output=json"
	}

	// crt.sh is frequently overloaded (502/503) and slow; retry with backoff.
	body, err := fetchWithRetry(ctx, endpoint, 4)
	if err != nil {
		return err
	}

	var rows []ctRow
	if err := json.Unmarshal(body, &rows); err != nil {
		return fmt.Errorf("crt.sh decode: %w", err)
	}

	added := 0
	for _, r := range rows {
		for _, name := range strings.Split(r.NameValue, "\n") {
			name = strings.ToLower(strings.TrimSpace(name))
			name = strings.TrimPrefix(name, "*.")
			if name == "" || strings.ContainsAny(name, " @") {
				continue
			}
			if env.Scope != nil && !env.Scope.Allowed(name) {
				continue
			}
			env.Store.Add(core.Fact{
				Kind:       core.KindSubdomain,
				Key:        name,
				Value:      name,
				Confidence: core.Confirmed, // present in a public CT log = it existed
				Source:     "ct-logs",
				Attrs:      map[string]string{"via": "crt.sh"},
			})
			added++
		}
	}
	if added == 0 {
		return fmt.Errorf("no in-scope names found")
	}
	return nil
}

// fetchWithRetry GETs url, retrying on transient errors and 5xx responses with
// exponential backoff. It returns the response body on the first 200.
func fetchWithRetry(ctx context.Context, url string, attempts int) ([]byte, error) {
	hc := &http.Client{Timeout: 45 * time.Second}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			backoff := time.Duration(1<<uint(i-1)) * time.Second // 1s, 2s, 4s
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "atlas-ct/0.1")

		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if readErr != nil {
				return nil, fmt.Errorf("crt.sh read: %w", readErr)
			}
			return b, nil
		}
		lastErr = fmt.Errorf("crt.sh status %d", resp.StatusCode)
		// crt.sh returns 404 and 5xx transiently under load, so both are worth
		// retrying; other 4xx are genuine client errors and won't self-heal.
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusNotFound {
			return nil, lastErr
		}
	}
	return nil, fmt.Errorf("crt.sh unavailable after %d attempts: %w", attempts, lastErr)
}

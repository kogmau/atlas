package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// browserUA is a browser-shaped User-Agent. NOTE: a matching User-Agent is not
// enough on its own — modern WAFs also fingerprint the TLS ClientHello (JA3/JA4)
// and block clients whose TLS signature says "Go net/http". A uTLS-based
// transport that emits a browser-shaped ClientHello is the planned upgrade
// (see ARCHITECTURE.md §5); the seam is this Client so modules never change.
const browserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

// ErrOffScope is returned when a request target is outside the allowed scope.
var ErrOffScope = errors.New("atlas: target off-scope")

// Client is the shared HTTP client. It enforces scope on both the initial
// request and every redirect, and caps the response body size. It performs GET
// only — there is no method here to send a body/payload.
type Client struct {
	scope   *Scope
	hc      *http.Client
	UA      string
	MaxBody int64
}

func NewClient(scope *Scope, timeout time.Duration) *Client {
	c := &Client{scope: scope, UA: browserUA, MaxBody: 5 << 20}
	c.hc = &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("atlas: too many redirects")
			}
			if c.scope != nil && !c.scope.Allowed(req.URL.Hostname()) {
				return fmt.Errorf("%w (redirect): %s", ErrOffScope, req.URL.Hostname())
			}
			return nil
		},
	}
	return c
}

// Get fetches rawurl (enforcing scope) and returns the response plus the body
// bytes (capped at MaxBody).
func (c *Client) Get(ctx context.Context, rawurl string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return nil, nil, err
	}
	if c.scope != nil && !c.scope.Allowed(req.URL.Hostname()) {
		return nil, nil, fmt.Errorf("%w: %s", ErrOffScope, req.URL.Hostname())
	}
	req.Header.Set("User-Agent", c.UA)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBody))
	return resp, body, err
}

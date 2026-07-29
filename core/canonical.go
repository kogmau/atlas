package core

import (
	"net/url"
	"sort"
	"strings"
)

// Canonicalization collapses surface variants to a single identity BEFORE they
// enter the store, so that (for example) the nine image-proxy URLs
//
//	/_next/image?url=…&w=32 … /_next/image?url=…&w=3840
//
// become one endpoint with nine observations, and
//
//	/api/users/123  /api/users/456
//
// become one data-driven node /api/users/«id». This is ZAP's Sites-Tree /
// Data-Driven-Node idea applied at ingestion.

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isHex(s string, min int) bool {
	if len(s) < min {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
			continue
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func isLongToken(s string) bool {
	if len(s) < 24 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// placeholderSegment replaces a volatile (data-driven) path segment with a
// stable placeholder; stable segments are returned unchanged.
func placeholderSegment(seg string) string {
	switch {
	case seg == "":
		return seg
	case isAllDigits(seg):
		return "«id»"
	case isUUID(seg):
		return "«uuid»"
	case isHex(seg, 16):
		return "«hash»"
	case isLongToken(seg):
		return "«token»"
	default:
		return seg
	}
}

// CanonicalURL returns the canonical identity of a URL: lowercased host,
// data-driven path segments replaced with placeholders, and the query reduced
// to sorted parameter names with placeholder values.
func CanonicalURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(raw)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	host := strings.ToLower(u.Hostname())

	segs := strings.Split(u.EscapedPath(), "/")
	for i, s := range segs {
		segs[i] = placeholderSegment(s)
	}
	path := strings.Join(segs, "/")
	if path == "" {
		path = "/"
	}

	q := ""
	if vals := u.Query(); len(vals) > 0 {
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + "=«v»"
		}
		q = "?" + strings.Join(parts, "&")
	}

	return scheme + "://" + host + path + q
}

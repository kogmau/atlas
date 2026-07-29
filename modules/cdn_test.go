package modules

import (
	"net/http"
	"testing"
)

func TestDetectCDN(t *testing.T) {
	cases := []struct {
		name   string
		header http.Header
		want   string
	}{
		{"cloudflare-via-cfray", http.Header{"Cf-Ray": {"abc-GRU"}}, "Cloudflare"},
		{"cloudflare-via-server", http.Header{"Server": {"cloudflare"}}, "Cloudflare"},
		{"cloudfront", http.Header{"X-Amz-Cf-Id": {"xyz"}}, "AWS CloudFront"},
		{"akamai", http.Header{"Server": {"AkamaiGHost"}}, "Akamai"},
		{"sucuri", http.Header{"X-Sucuri-Id": {"12"}}, "Sucuri"},
		{"incapsula-cookie", http.Header{"Set-Cookie": {"visid_incap_123=abc; path=/"}}, "Imperva Incapsula"},
		{"fastly", http.Header{"X-Served-By": {"cache-gru-abc"}}, "Fastly"},
		{"none", http.Header{"Server": {"nginx"}}, ""},
	}
	for _, c := range cases {
		if got := detectCDN(c.header); got != c.want {
			t.Errorf("%s: detectCDN = %q, want %q", c.name, got, c.want)
		}
	}
}

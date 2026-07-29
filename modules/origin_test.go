package modules

import "testing"

func TestInCloudflareRange(t *testing.T) {
	cases := map[string]bool{
		"104.21.19.106":  true,  // aura-prime.online edge (104.16.0.0/13)
		"172.67.192.199": true,  // Cloudflare (172.64.0.0/13)
		"8.8.8.8":        false, // Google DNS
		"93.184.216.34":  false, // example.com origin
		"not-an-ip":      false,
	}
	for ip, want := range cases {
		if got := inCloudflareRange(ip); got != want {
			t.Errorf("inCloudflareRange(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestParseSPFIPs(t *testing.T) {
	txts := []string{
		"v=spf1 ip4:203.0.113.10 ip4:198.51.100.0/24 include:_spf.google.com ~all",
		"some-unrelated-txt-record=verification",
		"v=spf1 a mx ip4:192.0.2.5 -all",
	}
	got := parseSPFIPs(txts)
	want := map[string]bool{"203.0.113.10": true, "198.51.100.0": true, "192.0.2.5": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want keys %v", got, want)
	}
	for _, ip := range got {
		if !want[ip] {
			t.Errorf("unexpected ip %q", ip)
		}
	}
}

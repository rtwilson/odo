package proxy

import (
	"context"
	"net"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestHTTPUpstreamOptIn(t *testing.T) {
	for _, value := range []string{"", "false", "invalid", "true"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("APP_PROXY_ALLOW_HTTP", value)
			raw := "http://vendor.example/a%2Fb?q=a%2Bb"
			target, err := NormalizeAndValidateTargetURL(raw)
			if value != "true" {
				if err == nil {
					t.Fatal("HTTP accepted without explicit opt-in")
				}
				return
			}
			if err != nil || target.String() != raw {
				t.Fatalf("target altered: %v %v", target, err)
			}
			for _, mode := range []string{ProxyURLModePath, ProxyURLModeQuery} {
				t.Setenv("APP_PROXY_URL_MODE", mode)
				path := BuildProxyURL(target)
				parsed, _, _, err := ParseProxyRequest(httptest.NewRequest("GET", path, nil))
				if err != nil || parsed.String() != raw {
					t.Fatalf("HTTP roundtrip failed: %s %v", path, err)
				}
			}
			for _, query := range []string{"url=" + raw, url.Values{"url": {raw}}.Encode()} {
				parsed, err := ParseLaunchQuery(query)
				if err != nil || parsed.String() != raw {
					t.Fatalf("launch failed: %v", err)
				}
			}
			for _, denied := range []string{"http://vendor.example:443/", "http://vendor.example:8080/", "http://user:pass@vendor.example/", "http://127.0.0.1/", "http://vendor.internal/", "ftp://vendor.example/"} {
				if _, err := NormalizeAndValidateTargetURL(denied); err == nil {
					t.Fatalf("unsafe syntax accepted: %s", denied)
				}
			}
			lookup := func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("10.0.9.10")}}, nil
			}
			if _, err := ValidateTargetURL(context.Background(), raw, lookup); err == nil {
				t.Fatal("HTTP bypassed private IP protection")
			}
		})
	}
}

func TestHTTPVirtualHostRewritePreservesProtocolChoice(t *testing.T) {
	hosts := map[string]string{"http://vendor.example": "vendor.proxy.example"}
	for _, raw := range []string{"http://vendor.example/a%2Fb?q=x", "//vendor.example/a%2Fb?q=x"} {
		got, ok := RewriteHostsURL(raw, hosts)
		if !ok || got != "https://vendor.proxy.example/a%2Fb?q=x" {
			t.Fatalf("HTTP rewrite: %s", got)
		}
	}
	if _, ok := RewriteHostsURL("https://vendor.example/private", hosts); ok {
		t.Fatal("HTTPS silently downgraded")
	}
}

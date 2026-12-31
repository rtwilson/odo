package proxy

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
)

func TestResourceIPDialIsExactAndNeverAppliesToDNS(t *testing.T) {
	for _, host := range []string{"10.0.9.10", "fd00::123"} {
		raw := "http://" + net.JoinHostPort(host, "80") + "/photos?q=a%2Fb"
		target, err := NormalizeResourceTargetURL(raw, true)
		if err != nil || target.String() != raw {
			t.Fatal(target, err)
		}
		if _, err := NormalizeAndValidateTargetURLWithHTTP(raw, true); err == nil {
			t.Fatal("generic/source URL parser acquired IP exception")
		}
		calls := 0
		dial := safeDialContext(func(context.Context, string) ([]net.IPAddr, error) { return []net.IPAddr{{IP: net.ParseIP(host)}}, nil }, func(_ context.Context, _ string, address string) (net.Conn, error) {
			calls++
			if address != net.JoinHostPort(host, "80") {
				t.Errorf("wrong address %s", address)
			}
			return nil, errors.New("test dial reached")
		})
		ctx := WithAuthorizedLiteralTarget(context.Background(), target)
		dial(context.Background(), "tcp", net.JoinHostPort(host, "80"))
		dial(ctx, "tcp", "vendor.example:80")
		dial(ctx, "tcp", "10.0.9.11:80")
		dial(ctx, "tcp", "169.254.169.254:80")
		if calls != 0 {
			t.Fatal("permission escaped its literal")
		}
		dial(ctx, "tcp", net.JoinHostPort(host, "80"))
		if calls != 1 {
			t.Fatal("authorized literal not dialed")
		}
		for _, mode := range []string{ProxyURLModePath, ProxyURLModeQuery} {
			routing := URLRoutingContext{Mode: mode}
			parsed, _, _, err := routing.ParseProxyRequest(httptest.NewRequest("GET", routing.BuildProxyURL(target), nil))
			if err != nil || parsed.String() != raw {
				t.Fatalf("IP URL roundtrip: %v %v", parsed, err)
			}
		}
	}
}

func TestResourceIPRegistry(t *testing.T) {
	for _, raw := range []string{"10.0.9.10", "fd00::123", "2606:4700:4700::1111"} {
		host, label, err := RegistryHostname(raw, "odo.example", "proxy.example")
		if err != nil || host != raw {
			t.Fatal(host, label, err)
		}
		if err := ValidateRegistryMapping(host, label, "odo.example", "proxy.example"); err != nil {
			t.Fatal(err)
		}
		if _, err := NormalizeRegistryHostname(raw); err == nil {
			t.Fatal("deployment DNS validation admitted IP")
		}
	}
}

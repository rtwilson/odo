package resources

import (
	"encoding/json"
	"testing"
)

func TestResourceHTTPOverride(t *testing.T) {
	yes, no := true, false
	for _, system := range []string{"false", "true"} {
		t.Run(system, func(t *testing.T) {
			t.Setenv("APP_PROXY_ALLOW_HTTP", system)
			for _, override := range []*bool{nil, &yes, &no} {
				item, err := Validate(Resource{ID: "vendor", Title: "Vendor", AllowHTTPUpstream: override, Domains: []DomainRule{{Host: "vendor.example", Behavior: "proxy"}}})
				if err != nil {
					t.Fatal(err)
				}
				want := system == "true"
				if override != nil {
					want = *override
				}
				got := TestURL("http://vendor.example/photos", []Resource{item})
				if got.Allowed != want || got.AllowHTTPUpstream != want {
					t.Fatalf("override %v: %#v", override, got)
				}
				if !TestURL("https://vendor.example/photos", []Resource{item}).Allowed {
					t.Fatal("HTTP setting disabled HTTPS")
				}
				encoded, _ := json.Marshal(item)
				decoded, err := Decode(encoded)
				if err != nil || (decoded.AllowHTTPUpstream == nil) != (override == nil) || override != nil && *decoded.AllowHTTPUpstream != *override {
					t.Fatal("roundtrip lost override")
				}
			}
		})
	}
	for _, raw := range []string{`"true"`, `1`, `{}`} {
		if _, err := Decode([]byte(`{"id":"v","title":"V","allow_http_upstream":` + raw + `,"domains":[{"host":"vendor.example"}]}`)); err == nil {
			t.Fatal("invalid override type accepted")
		}
	}
}

func TestHTTPOverrideDoesNotChangeRulePrecedence(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	yes, no := true, false
	broad, _ := Validate(Resource{ID: "broad", Title: "Broad", AllowHTTPUpstream: &yes, Domains: []DomainRule{{Host: "example.org", Behavior: "proxy", IncludeSubdomains: true}}})
	exact, _ := Validate(Resource{ID: "exact", Title: "Exact", AllowHTTPUpstream: &no, Domains: []DomainRule{{Host: "vendor.example.org", Behavior: "proxy"}}})
	result := TestURL("http://vendor.example.org/", []Resource{broad, exact})
	if result.Allowed || result.ResourceID != "exact" {
		t.Fatal("broad HTTP exception bypassed exact rule")
	}
	exact.Domains[0].Behavior = "block"
	result = TestURL("http://vendor.example.org/", []Resource{broad, exact})
	if result.Allowed || !result.Blocked {
		t.Fatal("HTTP exception bypassed block")
	}
}

func TestAnonymousHTTPOverride(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	yes, no := true, false
	item := Resource{ID: "assets", Title: "Assets", AllowHTTPUpstream: &yes, Domains: []DomainRule{{Host: "vendor.example", Behavior: "proxy"}}, AnonymousURLRules: []AnonymousURLRule{{Pattern: "http://vendor.example/assets/*", Behavior: "allow_public_proxy"}}}
	if _, err := Validate(item); err != nil {
		t.Fatal(err)
	}
	item.AllowHTTPUpstream = &no
	if _, err := Validate(item); err == nil {
		t.Fatal("HTTPS-only resource accepted HTTP anonymous rule")
	}
}

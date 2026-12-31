package resources

import (
	"encoding/json"
	"testing"
)

func TestIPResourceRules(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	yes := true
	for _, host := range []string{"8.8.8.8", "10.0.9.10", "172.16.2.3", "192.168.1.2", "fd00::123", "2606:4700:4700::1111"} {
		t.Run(host, func(t *testing.T) {
			item, err := Validate(Resource{ID: "ip", Title: "IP", AllowHTTPUpstream: &yes, EntryURLs: []string{"http://" + URLHost(host) + "/photos"}, Domains: []DomainRule{{Host: host}}})
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(item)
			decoded, err := Decode(payload)
			if err != nil || decoded.Domains[0].Host != host {
				t.Fatal("IP roundtrip failed", err)
			}
			if result := TestURL(item.EntryURLs[0], []Resource{decoded}); !result.Allowed {
				t.Fatal(result)
			}
			item.Domains[0].IncludeSubdomains = true
			if _, err := Validate(item); err == nil {
				t.Fatal("subdomain IP rule accepted")
			}
		})
	}
	for _, host := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "169.254.169.254", "fe80::1", "224.0.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1"} {
		if _, err := Validate(Resource{ID: "bad", Title: "Bad", Domains: []DomainRule{{Host: host}}}); err == nil {
			t.Fatalf("accepted prohibited %s", host)
		}
	}
	broad, _ := Validate(Resource{ID: "broad", Title: "Broad", Domains: []DomainRule{{Host: "9.10", IncludeSubdomains: true}}})
	if TestURL("https://10.0.9.10/", []Resource{broad}).Allowed {
		t.Fatal("IP matched a DNS suffix")
	}
}

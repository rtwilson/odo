package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.org/odo/internal/resources"
)

func TestVendorRedirectValidationAndDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, location, reason string
		duplicate              bool
	}{
		{"relative", "../next/a%2Fb?q=private-search&token=private-token", "", false},
		{"absolute", "https://vendor.example/next?q=private-token", "", false},
		{"registered sibling", "https://second.example/a%2Fb?q=private-token", "", false},
		{"loop", "/redirect", "", false},
		{"missing", "", "missing_location", false},
		{"malformed", "https://vendor.example/%zz?private-token", "invalid_location", false},
		{"multiple", "/next", "multiple_locations", true},
		{"private IP", "https://127.0.0.1/private-token", "target_safety_check_failed", false},
		{"private DNS", "https://private.example/private-token", "target_safety_check_failed", false},
		{"HTTP", "http://vendor.example/private-token", "target_safety_check_failed", false},
		{"unsupported scheme", "ftp://vendor.example/private-token", "target_safety_check_failed", false},
		{"unlisted", "https://unlisted.example/private-token", "no_matching_domain_rule", false},
		{"block", "https://blocked.example/private-token", "explicitly_blocked", false},
		{"external", "https://external.example/private-token", "", false},
		{"unregistered", "https://unregistered.example/private-token", "proxy_hostname_unavailable", false},
		{"cross resource", "https://other.example/private-token", "", false},
		{"reserved namespace", "/.well-known/odo/private-token", "unrepresentable_destination", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDeliveryHarnessWithSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/echo" {
					io.WriteString(w, r.Header.Get("Cookie"))
					return
				}
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				if tc.duplicate {
					w.Header().Add("Location", "/other")
				}
				w.Header().Set("Set-Cookie", "redirect=private-cookie; Path=/; Secure")
				w.WriteHeader(302)
			}))
			item, _, _ := d.h.server.store.GetResource("vendor")
			for _, host := range []string{"second.example", "private.example", "unregistered.example"} {
				item.Domains = append(item.Domains, resources.DomainRule{Host: host, Behavior: "proxy"})
			}
			item.Domains = append(item.Domains, resources.DomainRule{Host: "blocked.example", Behavior: "block"}, resources.DomainRule{Host: "external.example", Behavior: "external_allow"})
			if err := d.h.server.store.UpsertResource(item); err != nil {
				t.Fatal(err)
			}
			if err := d.h.server.store.UpsertResource(resources.Resource{ID: "other", Title: "Other", Domains: []resources.DomainRule{{Host: "other.example", Behavior: "proxy"}}}); err != nil {
				t.Fatal(err)
			}
			sibling, err := d.h.server.store.RegisterProxyHostname("second.example", "odo.example", "proxy.example")
			if err != nil {
				t.Fatal(err)
			}
			other, err := d.h.server.store.RegisterProxyHostname("other.example", "odo.example", "proxy.example")
			if err != nil {
				t.Fatal(err)
			}
			d.setResolver(func(ctx context.Context, host string) ([]net.IPAddr, error) {
				if host == "private.example" {
					return []net.IPAddr{{IP: net.ParseIP("10.1.2.3")}}, nil
				}
				return publicVendorLookup(ctx, host)
			})
			rec := d.serve("GET", "/redirect", d.grant, nil)
			if d.vendor.hits.Load() != 1 {
				t.Fatal("proxy followed upstream redirect")
			}
			events := d.h.server.proxyDiag.Recent()
			if len(events) != 1 {
				t.Fatalf("expected redirect diagnostic, got %d", len(events))
			}
			if tc.reason == "" {
				if rec.Code != 302 || (events[0].RewrittenRedirectCount != 1 && events[0].Action != "external_redirect") {
					t.Fatalf("valid redirect rejected: %d %#v", rec.Code, events[0])
				}
				host := d.authority
				if tc.name == "registered sibling" {
					host = sibling.Label + ".proxy.example"
				}
				if tc.name == "cross resource" {
					host = other.Label + ".proxy.example"
				}
				if tc.name == "external" {
					host = "external.example"
				}
				location := rec.Header().Get("Location")
				if !strings.HasPrefix(location, "https://"+host+"/") {
					t.Fatalf("wrong translated host: %s", location)
				}
				if strings.Contains(tc.location, "a%2Fb") && !strings.Contains(location, "a%2Fb?q=") {
					t.Fatal("escaped path/query lost")
				}
				if strings.Contains(tc.location, "private-token") && !strings.Contains(location, "private-token") {
					t.Fatal("opaque query lost")
				}
			} else {
				if rec.Code != 502 || rec.Header().Get("Location") != "" || len(rec.Result().Cookies()) != 0 || events[0].RedirectBlockReason != tc.reason {
					t.Fatalf("incorrect rejection: %d %#v", rec.Code, events[0])
				}
				if echo := d.serve("GET", "/echo", d.grant, nil); echo.Code != 200 || echo.Body.Len() != 0 {
					t.Fatal("rejected redirect stored vendor cookies")
				}
			}
			if tc.name == "cross resource" {
				for _, grant := range []string{"", d.grant} {
					req := httptest.NewRequest("GET", rec.Header().Get("Location"), nil)
					req.Header.Set("Sec-Fetch-Dest", "image")
					if grant != "" {
						req.AddCookie(&http.Cookie{Name: vendorGrantCookie, Value: grant})
					}
					denied := httptest.NewRecorder()
					d.routes.ServeHTTP(denied, req)
					if denied.Code != 401 || d.vendor.hits.Load() != 1 {
						t.Fatal("redirect granted access to another resource")
					}
				}
			}
			payload, _ := json.Marshal(events)
			for _, secret := range []string{"private-token", "private-search", "private-cookie", "?q=", "/.well-known/odo"} {
				if strings.Contains(string(payload), secret) {
					t.Fatalf("diagnostics leaked %s", secret)
				}
			}
			// Detailed failure reasons are available only through the protected API.
			req := httptest.NewRequest("GET", "https://odo.example/api/v1/diagnostics/proxy/recent", nil)
			anon := httptest.NewRecorder()
			d.routes.ServeHTTP(anon, req)
			if anon.Code != 401 {
				t.Fatalf("unprotected diagnostics: %d", anon.Code)
			}
		})
	}
}

func TestVendorRedirectPreservesStatusesAndMethods(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			d := newDeliveryHarnessWithSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/next?token=private-token")
				w.WriteHeader(status)
			}))
			item, _, _ := d.h.server.store.GetResource("vendor")
			item.HTTPMethods = []string{"GET", "POST", "PUT"}
			if err := d.h.server.store.UpsertResource(item); err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{"POST", "PUT"} {
				before := d.vendor.hits.Load()
				rec := d.serve(method, "/submit", d.grant, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") })
				if rec.Code != status || rec.Header().Get("Location") != "https://"+d.authority+"/next?token=private-token" || d.vendor.hits.Load() != before+1 || d.vendor.lastRequest().Method != method {
					t.Fatalf("redirect changed method/status or followed: %d", rec.Code)
				}
			}
		})
	}
}

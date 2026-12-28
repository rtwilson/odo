package api

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestVendorFailureDiagnosticsWithFakeUpstream(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		status                       int
		challenge, destination, kind string
	}{
		{"forbidden", 403, "", "document", "http_403"},
		{"challenge", 403, "challenge", "document", "likely_cdn_waf_challenge"},
		{"missing asset", 404, "", "script", "asset_failure"},
		{"HTML asset", 200, "", "script", "asset_failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDeliveryHarnessWithSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Server", "cloudflare")
				if tc.challenge != "" {
					w.Header().Set("Cf-Mitigated", tc.challenge)
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, "private-upstream-body")
			}))
			rec := d.serve("GET", "/secret?q=private-query", d.grant, func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", tc.destination) })
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), "private-upstream-body") {
				t.Fatal("diagnostic changed upstream delivery")
			}
			events := d.h.server.proxyDiag.Recent()
			if len(events) != 1 || events[0].Type != tc.kind || events[0].UpstreamStatus != tc.status {
				t.Fatalf("incorrect diagnostics: %#v", events)
			}
			payload, _ := json.Marshal(events)
			if strings.Contains(string(payload), "private-") {
				t.Fatal("diagnostics recorded content")
			}
		})
	}
	t.Run("TLS certificate failure", func(t *testing.T) {
		d := newDeliveryHarness(t)
		transport := d.h.vendor.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		d.h.vendor = &http.Client{Transport: transport}
		defer transport.CloseIdleConnections()
		rec := d.serve("GET", "/secret", d.grant, nil)
		events := d.h.server.proxyDiag.Recent()
		if rec.Code != 502 || len(events) != 1 || events[0].Type != "upstream_tls_failure" {
			t.Fatalf("TLS failure misclassified: %d %#v", rec.Code, events)
		}
	})
}

func TestAdminFetchDiagnosticClassifications(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		headers http.Header
		kind    string
	}{
		{"forbidden", 403, http.Header{}, "http_403"},
		{"challenge", 403, http.Header{"Cf-Mitigated": {"challenge"}}, "likely_cdn_waf_challenge"},
		{"missing redirect", 302, http.Header{}, "unsupported_redirect"},
		{"private redirect", 302, http.Header{"Location": {"https://127.0.0.1/private?secret=token"}}, "disallowed_redirect_destination"},
		{"allowed redirect", 302, http.Header{"Location": {"/next?q=private-search"}}, "upstream_redirect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t, "secret")
			allowTestFetchVendor(t, s)
			hits := 0
			s.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				hits++
				return &http.Response{StatusCode: tc.status, Header: tc.headers, Body: io.NopCloser(strings.NewReader("test body")), Request: r}, nil
			})}
			rec := performSecurityTestFetch(s)
			var result map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != 200 || result["classification"] != tc.kind || hits != 1 {
				t.Fatalf("incorrect test-fetch diagnostic: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret=token") || strings.Contains(rec.Body.String(), "private-search") {
				t.Fatal("redirect Location leaked")
			}
		})
	}
}

func TestVendorConnectionRefusedDiagnostic(t *testing.T) {
	d := newDeliveryHarness(t)
	// Stop the local fake upstream before dialing its validated destination.
	d.vendor.server.Close()
	rec := d.serve("GET", "/private?token=secret", d.grant, nil)
	events := d.h.server.proxyDiag.Recent()
	if rec.Code != 502 || len(events) != 1 || events[0].Type != "upstream_transport_failure" || events[0].Reason != "upstream_connection_refused" {
		t.Fatalf("connection refusal misclassified: %d %#v", rec.Code, events)
	}
	payload, _ := json.Marshal(events)
	if strings.Contains(string(payload), "token") || strings.Contains(string(payload), "private") || strings.Contains(rec.Body.String(), "upstream_connection_refused") {
		t.Fatal("connection details escaped the administrator diagnostic boundary")
	}
}

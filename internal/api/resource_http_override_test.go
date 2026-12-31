package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"example.org/odo/internal/config"
	"example.org/odo/internal/proxy"
	"example.org/odo/internal/resources"
)

func TestResourceHTTPOverridePathAndRedirect(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://other.example/next")
			w.WriteHeader(302)
			return
		}
		io.WriteString(w, "HTTP allowed")
	}))
	defer upstream.Close()
	s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
	yes, no := true, false
	item, _, _ := s.store.GetResource("jstor")
	item.AllowHTTPUpstream = &yes
	if err := s.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	request := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	for _, path := range []string{"/odo/http/www.jstor.org/", "/odo?url=http%3A%2F%2Fwww.jstor.org%2F"} {
		if rec := request(path); rec.Code != 200 {
			t.Fatalf("resource opt-in failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	if rec := request("/launch?" + url.Values{"url": {"http://www.jstor.org/"}}.Encode()); rec.Code != 302 {
		t.Fatalf("HTTP launch failed: %d", rec.Code)
	}
	other := resources.Resource{ID: "other", Title: "Other", Domains: []resources.DomainRule{{Host: "other.example", Behavior: "proxy"}}}
	if err := s.store.UpsertResource(other); err != nil {
		t.Fatal(err)
	}
	if rec := request("/odo/http/www.jstor.org/redirect"); rec.Code != 502 {
		t.Fatal("source exception leaked to redirect destination")
	}
	other.AllowHTTPUpstream = &yes
	if err := s.store.UpsertResource(other); err != nil {
		t.Fatal(err)
	}
	if rec := request("/odo/http/www.jstor.org/redirect"); rec.Code != 302 || rec.Header().Get("Location") != "/odo/http/other.example/next" {
		t.Fatal("destination opt-in not honored")
	}
	t.Setenv("APP_PROXY_ALLOW_HTTP", "true")
	item.AllowHTTPUpstream = &no
	if err := s.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	if rec := request("/odo/http/www.jstor.org/"); rec.Code != 403 {
		t.Fatal("resource HTTPS requirement ignored")
	}
	if rec := request("/odo/https/www.jstor.org/"); rec.Code != 200 {
		t.Fatal("HTTPS was disabled")
	}
	item.AllowHTTPUpstream = &yes
	if err := s.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	s.ipLookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.0.9.10")}}, nil
	}
	if _, result := s.proxyTarget(context.Background(), "http://www.jstor.org/photos"); result.Allowed || result.SafetyReason != proxy.SafetyReasonPrivateIP {
		t.Fatal("resource HTTP exception bypassed private-IP checks")
	}

}

func TestResourceHTTPOverrideVirtualHost(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	d := newDeliveryHarness(t)
	yes, no := true, false
	item, _, _ := d.h.server.store.GetResource("vendor")
	item.AllowHTTPUpstream = &yes
	item.EntryURLs = []string{"http://vendor.example/"}
	if err := d.h.server.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	d.target = "http://vendor.example/photos?q=opaque"
	d.grant = d.securityFixture.grant(t)
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); io.WriteString(w, "private resource HTTP") }))
	defer upstream.Close()
	d.h.vendor = proxy.NewSafeHTTPClient(publicVendorLookup, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(vendorPublicIP, "80") {
			return nil, errors.New("unexpected address")
		}
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}, nil)
	defer d.h.vendor.CloseIdleConnections()
	if rec := d.serve("GET", "/photos", d.grant, nil); rec.Code != 200 || hits.Load() != 1 {
		t.Fatalf("HTTP virtual host: %d", rec.Code)
	}
	if rec := d.serve("GET", "/photos", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "image") }); rec.Code != 401 || hits.Load() != 1 {
		t.Fatal("resource HTTP bypassed login")
	}
	t.Setenv("APP_PROXY_ALLOW_HTTP", "true")
	item.AllowHTTPUpstream = &no
	if err := d.h.server.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	if rec := d.serve("GET", "/photos", d.grant, nil); rec.Code == 200 || hits.Load() != 1 {
		t.Fatal("updated HTTPS-only policy not enforced")
	}
}

func TestResourceHTTPOverrideImportAndSourceRoundtrip(t *testing.T) {
	s := newTestServer(t, "secret")
	file := filepath.Join(t.TempDir(), "resources.json")
	if err := config.SaveResourceSources(s.configDir, []config.ResourceSource{{Name: "http policy", Location: file}}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`,"allow_http_upstream":true`, `,"allow_http_upstream":false`, ``} {
		payload := strings.TrimSuffix(resourceImportJSON, "}") + field + "}"
		req := httptest.NewRequest("POST", "/api/v1/resources/validate", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		var validated resources.ValidationResult
		if err := json.Unmarshal(rec.Body.Bytes(), &validated); err != nil || rec.Code != 200 {
			t.Fatalf("validation failed: %s", rec.Body.String())
		}
		if err := os.WriteFile(file, []byte("["+payload+"]"), 0600); err != nil {
			t.Fatal(err)
		}
		result, err := s.checkResourceSourcesLocked(context.Background(), "manual")
		if err != nil || !result.Valid || result.Changed != 1 {
			t.Fatalf("source preview: %#v %v", result, err)
		}
		revision, found, err := s.store.GetConfigRevision(result.RevisionID)
		if err != nil || !found {
			t.Fatal("missing staged revision")
		}
		var staged []resources.Resource
		if err := json.Unmarshal([]byte(revision.ConfigJSON), &staged); err != nil || len(staged) != 1 {
			t.Fatal("invalid source JSON")
		}
		want := field == `,"allow_http_upstream":true`
		check := func(item resources.Resource) {
			t.Helper()
			if (item.AllowHTTPUpstream == nil) != (field == "") || field != "" && *item.AllowHTTPUpstream != want {
				t.Fatal("override lost")
			}
		}
		check(validated.Normalized)
		check(staged[0])
		if err := s.store.UpsertResource(staged[0]); err != nil {
			t.Fatal(err)
		}
		req = httptest.NewRequest("GET", "/api/v1/resources/import-demo", nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec = httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		decoded, err := resources.Decode(rec.Body.Bytes())
		if err != nil || rec.Code != 200 {
			t.Fatal("export could not be reimported")
		}
		check(decoded)
	}
}

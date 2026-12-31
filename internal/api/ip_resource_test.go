package api

import (
	"context"
	"encoding/json"
	"errors"
	"example.org/odo/internal/config"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/odo/internal/proxy"
	"example.org/odo/internal/resources"
)

func TestIPResourcePathAndRedirect(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	for _, host := range []string{"10.0.9.10", "fd00::123", "8.8.8.8"} {
		t.Run(host, func(t *testing.T) {
			hits := 0
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				if r.URL.Path == "/redirect" {
					w.Header().Set("Location", "http://10.0.9.11/next")
					w.WriteHeader(302)
					return
				}
				if r.URL.RequestURI() != "/photos?q=a%2Fb" {
					t.Errorf("request details changed: %s", r.URL.RequestURI())
				}
				io.WriteString(w, "IP resource")
			}))
			defer upstream.Close()
			s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
			yes := true
			item, err := resources.Validate(resources.Resource{ID: "ip", Title: "IP", AllowHTTPUpstream: &yes, Domains: []resources.DomainRule{{Host: host}}, EntryURLs: []string{"http://" + resources.URLHost(host) + "/photos"}})
			if err != nil {
				t.Fatal(err)
			}
			s.store.UpsertResource(item)
			s.httpClient = proxy.NewSafeHTTPClient(func(context.Context, string) ([]net.IPAddr, error) {
				t.Error("literal used DNS")
				return nil, errors.New("DNS unused")
			}, func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != net.JoinHostPort(host, "80") {
					t.Fatalf("unexpected dial %s", address)
				}
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			}, nil)
			defer s.httpClient.CloseIdleConnections()
			request := func(path string) *httptest.ResponseRecorder {
				r := httptest.NewRecorder()
				s.Routes().ServeHTTP(r, httptest.NewRequest("GET", path, nil))
				return r
			}
			path := "/odo/http/" + resources.URLHost(host)
			if rec := request(path + "/photos?q=a%2Fb"); rec.Code != 200 {
				t.Fatalf("IP fetch %d %s", rec.Code, rec.Body.String())
			}
			if rec := request(path + "/redirect"); rec.Code != 502 {
				t.Fatalf("unconfigured private redirect: %d", rec.Code)
			}
			if rec := request("/odo/http/10.0.9.11/photos"); rec.Code != 403 {
				t.Fatal("unconfigured IP permitted")
			}
			item.Status = "disabled"
			s.store.UpsertResource(item)
			before := hits
			if rec := request(path + "/photos?q=a%2Fb"); rec.Code != 403 || hits != before {
				t.Fatal("disabled resource contacted")
			}
		})
	}
}

func TestIPResourceVirtualHost(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	for _, host := range []string{"10.0.9.10", "fd00::123"} {
		t.Run(host, func(t *testing.T) {
			d := newDeliveryHarness(t)
			yes := true
			item, _, _ := d.h.server.store.GetResource("vendor")
			item.Domains = []resources.DomainRule{{Host: host}}
			item.EntryURLs = []string{"http://" + resources.URLHost(host) + "/"}
			item.AllowHTTPUpstream = &yes
			if err := d.h.server.store.UpsertResource(item); err != nil {
				t.Fatal(err)
			}
			mappings, err := d.h.server.store.ReconcileProxyHostnames("odo.example", "proxy.example", nil)
			if err != nil || len(mappings) != 1 {
				t.Fatal(mappings, err)
			}
			d.authority = mappings[0].Label + ".proxy.example"
			d.target = "http://" + resources.URLHost(host) + "/photos?q=a%2Fb"
			d.grant = d.securityFixture.grant(t)
			hits := 0
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				if hits > 1 && !strings.Contains(r.Header.Get("Cookie"), "ip-cookie=isolated") {
					t.Error("host-only IP cookie was not retained")
				}
				http.SetCookie(w, &http.Cookie{Name: "ip-cookie", Value: "isolated", Path: "/"})
				w.Header().Set("Location", "/next?q=a%2Fb")
				w.WriteHeader(302)
			}))
			defer upstream.Close()
			d.h.vendor = proxy.NewSafeHTTPClient(publicVendorLookup, func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != net.JoinHostPort(host, "80") {
					t.Fatalf("unexpected IP dial %s", address)
				}
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			}, nil)
			defer d.h.vendor.CloseIdleConnections()
			rec := d.serve("GET", "/photos?q=a%2Fb", d.grant, nil)
			if rec.Code != 302 || rec.Header().Get("Location") != "https://"+d.authority+"/next?q=a%2Fb" {
				t.Fatalf("IP redirect %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Fatal("upstream cookie leaked to browser")
			}
			if rec := d.serve("GET", "/photos", d.grant, nil); rec.Code != 302 {
				t.Fatal("second IP request failed")
			}
			before := hits
			if rec := d.serve("GET", "/photos", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "image") }); rec.Code != 401 || hits != before {
				t.Fatal("IP bypassed grant")
			}
			item.Status = "disabled"
			d.h.server.store.UpsertResource(item)
			if rec := d.serve("GET", "/photos", d.grant, nil); rec.Code == 200 || hits != before {
				t.Fatal("disabled IP contacted")
			}
		})
	}
}

func TestIPResourceAPIImportExport(t *testing.T) {
	s := newTestServer(t, "secret")
	payload := `{"id":"ip","title":"IP","allow_http_upstream":true,"entry_urls":["http://10.0.9.10/photos"],"domains":[{"host":"10.0.9.10"}]}`
	for _, path := range []string{"/api/v1/resources/validate", "/api/v1/resources"} {
		req := httptest.NewRequest("POST", path, strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	}
	req := httptest.NewRequest("GET", "/api/v1/resources/ip", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	var item resources.Resource
	if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil || len(item.Domains) != 1 || item.Domains[0].Host != "10.0.9.10" {
		t.Fatal("IP export failed", rec.Body.String())
	}
}

func TestIPResourceSourceStaging(t *testing.T) {
	s := newTestServer(t, "secret")
	file := filepath.Join(t.TempDir(), "ips.json")
	payload := `[{"id":"ip-source","title":"IP source","allow_http_upstream":true,"entry_urls":["http://10.0.9.10/photos"],"domains":[{"host":"10.0.9.10"}]}]`
	if err := os.WriteFile(file, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveResourceSources(s.configDir, []config.ResourceSource{{Name: "IP source", Location: file}}); err != nil {
		t.Fatal(err)
	}
	result, err := s.checkResourceSourcesLocked(context.Background(), "manual")
	if err != nil || !result.Valid || result.Changed != 1 {
		t.Fatal(result, err)
	}
	if _, found, _ := s.store.GetResource("ip-source"); found {
		t.Fatal("source published without review")
	}
	revision, found, err := s.store.GetConfigRevision(result.RevisionID)
	if err != nil || !found {
		t.Fatal("missing source revision")
	}
	var staged []resources.Resource
	if err := json.Unmarshal([]byte(revision.ConfigJSON), &staged); err != nil || len(staged) != 1 || staged[0].Domains[0].Host != "10.0.9.10" {
		t.Fatal("IP source lost address")
	}
	if err := s.store.UpsertResource(staged[0]); err != nil {
		t.Fatal(err)
	}
	item, found, err := s.store.GetResource("ip-source")
	if err != nil || !found || item.EntryURLs[0] != "http://10.0.9.10/photos" {
		t.Fatal("IP source persistence failed")
	}
}

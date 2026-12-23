package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.org/odo/internal/resources"
)

func TestPathRedirectMethodsAndLoopLimit(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var method, body string
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/echo" {
					data, _ := io.ReadAll(r.Body)
					method, body = r.Method, string(data)
					io.WriteString(w, "done")
					return
				}
				w.Header().Set("Location", "/echo?q=a%2Fb&token=private-token")
				w.WriteHeader(status)
			}))
			defer upstream.Close()
			s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
			listener := httptest.NewServer(s.Routes())
			defer listener.Close()
			response, err := http.Post(listener.URL+"/odo/https/www.jstor.org/start", "text/plain", strings.NewReader("private-body"))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			wantMethod, wantBody := "GET", ""
			if status == 307 || status == 308 {
				wantMethod, wantBody = "POST", "private-body"
			}
			if response.StatusCode != 200 || method != wantMethod || body != wantBody || response.Request.URL.RawQuery != "q=a%2Fb&token=private-token" {
				t.Fatalf("redirect changed method/body/query: %d %s %q", response.StatusCode, method, body)
			}
		})
	}
	t.Run("loop", func(t *testing.T) {
		hits := 0
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.Header().Set("Location", "/loop")
			w.WriteHeader(302)
		}))
		defer upstream.Close()
		s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
		listener := httptest.NewServer(s.Routes())
		defer listener.Close()
		response, err := http.Get(listener.URL + "/odo/https/www.jstor.org/loop")
		if response != nil {
			response.Body.Close()
		}
		if err == nil || hits != 10 {
			t.Fatalf("client loop limit not preserved: hits=%d error=%v", hits, err)
		}
	})
}

func TestConfiguredExternalRedirectsDoNotBecomeProxyPermission(t *testing.T) {
	for _, behavior := range []string{"external_allow", "redirect_only", "cookie_domain", "block"} {
		t.Run(behavior, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://external.example/next?q=private-token")
				w.WriteHeader(302)
			}))
			defer upstream.Close()
			s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
			if err := s.store.UpsertResource(resources.Resource{ID: "external", Title: "External", Domains: []resources.DomainRule{{Host: "external.example", Behavior: behavior}}}); err != nil {
				t.Fatal(err)
			}
			request := func(path string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				s.Routes().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
				return rec
			}
			rec := request("/odo/https/www.jstor.org/start")
			allowed := behavior == "external_allow" || behavior == "redirect_only"
			if allowed && (rec.Code != 302 || rec.Header().Get("Location") != "https://external.example/next?q=private-token" || rec.Header().Get("Referrer-Policy") != "no-referrer") {
				t.Fatal("configured external redirect not delivered safely")
			}
			if !allowed && (rec.Code != 502 || rec.Header().Get("Location") != "") {
				t.Fatal("non-redirect permission was used")
			}
			if rec = request("/odo/https/external.example/next"); rec.Code != 403 {
				t.Fatal("external redirect granted proxy permission")
			}
		})
	}
}

func TestVendorCrossHostUnsafeRedirectsStayBlocked(t *testing.T) {
	for _, external := range []bool{false, true} {
		for _, status := range []int{307, 308} {
			d := newDeliveryHarnessWithSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://second.example/next")
				w.Header().Set("Set-Cookie", "failed=private-cookie; Path=/; Secure")
				w.WriteHeader(status)
			}))
			item, _, _ := d.h.server.store.GetResource("vendor")
			item.HTTPMethods = []string{"GET", "POST"}
			behavior := "proxy"
			if external {
				behavior = "external_allow"
			}
			item.Domains = append(item.Domains, resources.DomainRule{Host: "second.example", Behavior: behavior})
			if err := d.h.server.store.UpsertResource(item); err != nil {
				t.Fatal(err)
			}
			if _, err := d.h.server.store.RegisterProxyHostname("second.example", "odo.example", "proxy.example"); err != nil {
				t.Fatal(err)
			}
			rec := d.serve("POST", "/submit", d.grant, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") })
			if rec.Code != 502 || rec.Header().Get("Location") != "" || len(rec.Result().Cookies()) != 0 || d.vendor.hits.Load() != 1 {
				t.Fatal("unsafe cross-host redirect escaped")
			}
		}
	}
}

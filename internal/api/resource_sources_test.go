package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/odo/internal/config"
	"example.org/odo/internal/proxy"
	"example.org/odo/internal/resources"
)

func TestResourceSourcesStageWithoutPublishing(t *testing.T) {
	s := newTestServer(t, "secret")
	dir := t.TempDir()
	file := filepath.Join(t.TempDir(), "single.json")
	write := func(path, id string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(strings.ReplaceAll(resourceImportJSON, "import-demo", id)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "one.json"), "directory")
	write(file, "single")
	requests := 0
	s.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("[" + strings.ReplaceAll(resourceImportJSON, "import-demo", "remote") + "]")), Request: r}, nil
	})}
	sources := []config.ResourceSource{{Name: "directory", Location: dir}, {Name: "file", Location: file}, {Name: "remote", Location: "https://sources.example/resources.json"}}
	body, _ := json.Marshal(map[string]any{"sources": sources})
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		return rec
	}
	if rec := request("PUT", "/api/v1/config/resource-sources", string(body)); rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	saved, err := config.LoadResourceSources(s.configDir)
	if err != nil || len(saved) != 3 {
		t.Fatalf("sources not persisted: %v %v", saved, err)
	}
	check := func() resourceSourceCheck {
		t.Helper()
		rec := request("POST", "/api/v1/config/resource-sources/check", "")
		if rec.Code != 200 {
			t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
		}
		var result resourceSourceCheck
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := check()
	if !first.Valid || first.Changed != 3 || first.RevisionID == 0 || requests != 1 {
		t.Fatalf("unexpected check: %#v", first)
	}
	live, _ := s.store.ListResources()
	if len(live) != 0 {
		t.Fatal("check published live resources")
	}
	second := check()
	if second.RevisionID != first.RevisionID {
		t.Fatal("identical check created another stage")
	}
	revision, found, err := s.store.GetConfigRevision(first.RevisionID)
	if err != nil || !found || revision.Status != "staged" {
		t.Fatalf("stage missing: %v", err)
	}
	var staged []resources.Resource
	if err = json.Unmarshal([]byte(revision.ConfigJSON), &staged); err != nil {
		t.Fatal(err)
	}
	// The existing validated write API remains the explicit publication path.
	for _, resource := range staged {
		payload, _ := json.Marshal(resource)
		if rec := request("POST", "/api/v1/resources", string(payload)); rec.Code != 200 {
			t.Fatal(rec.Body.String())
		}
	}
	unchanged := check()
	if unchanged.Changed != 0 || unchanged.Unchanged != 3 || unchanged.RevisionID != 0 {
		t.Fatalf("unchanged check: %#v", unchanged)
	}
	// An invalid or conflicting source blocks staging the entire collection.
	write(filepath.Join(dir, "duplicate.json"), "single")
	duplicate := check()
	if duplicate.Valid || duplicate.RevisionID != 0 {
		t.Fatal("duplicate ID staged")
	}
	if err = os.Remove(filepath.Join(dir, "duplicate.json")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, []byte(`[{"id":"invalid"},null]`), 0600); err != nil {
		t.Fatal(err)
	}
	invalid := check()
	if invalid.Valid || invalid.RevisionID != 0 {
		t.Fatal("mixed invalid array staged")
	}
	live, _ = s.store.ListResources()
	if len(live) != 3 {
		t.Fatal("failed check changed live resources")
	}
}

func TestResourceSourceFetchSafetyAndLimits(t *testing.T) {
	for _, location := range []string{"http://example.org/a.json", "https://localhost/a.json", "https://127.0.0.1/a.json", "https://user:pass@example.org/a.json", "https://example.org:8443/a.json", "relative.json"} {
		if err := config.ValidateResourceSources([]config.ResourceSource{{Name: "unsafe", Location: location}}); err == nil {
			t.Fatalf("accepted %s", location)
		}
	}
	source := []config.ResourceSource{{Name: "remote", Location: "https://sources.example/resources.json"}}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://other.example/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	_, results := config.ReadResourceSources(context.Background(), source, client)
	if calls != 1 || len(results[0].Errors) == 0 {
		t.Fatal("redirect followed or accepted")
	}
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.Repeat("x", config.SourceJSONLimit+1))), Request: r}, nil
	})
	_, results = config.ReadResourceSources(context.Background(), source, client)
	if len(results[0].Errors) == 0 {
		t.Fatal("unbounded response accepted")
	}
	dialed := false
	safe := proxy.NewSafeHTTPClient(func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}, func(context.Context, string, string) (net.Conn, error) { dialed = true; return nil, nil }, nil)
	_, results = config.ReadResourceSources(context.Background(), source, safe)
	if dialed || len(results[0].Errors) == 0 {
		t.Fatal("private DNS address reached dialer")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "resource.json")
	link := filepath.Join(dir, "link.json")
	if err := os.WriteFile(file, []byte(resourceImportJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	_, results = config.ReadResourceSources(context.Background(), []config.ResourceSource{{Name: "link", Location: link}}, nil)
	if len(results[0].Errors) == 0 {
		t.Fatal("symlink accepted")
	}
}

func TestResourceSourceAuthorizationAndCSRF(t *testing.T) {
	s := newTestServer(t, "secret")
	createLocalTestUserWithRoles(t, s, "source-admin", "correct-password", []string{"admin"})
	cookie, csrf := loginTestUserWithCSRF(t, s, "source-admin", "correct-password", "/admin")
	token, _ := createTestAPIKey(t, s, "secret", []string{"config:read", "config:write"})
	for _, route := range []struct{ method, path string }{{"PUT", "/api/v1/config/resource-sources"}, {"POST", "/api/v1/config/resource-sources/check"}} {
		for _, tc := range []struct {
			name        string
			session     bool
			csrf, token string
			want        int
		}{{"anonymous", false, "", "", 401}, {"missing csrf", true, "", "", 403}, {"admin", true, csrf, "", 200}, {"config role", false, "", token, 200}} {
			t.Run(route.method+tc.name, func(t *testing.T) {
				want := tc.want
				if route.method == "PUT" && tc.name == "config role" {
					want = 403
				}
				req := httptest.NewRequest(route.method, route.path, strings.NewReader(`{"sources":[]}`))
				if tc.session {
					req.AddCookie(cookie)
				}
				req.Header.Set("X-Odo-CSRF", tc.csrf)
				if tc.token != "" {
					req.Header.Set("Authorization", "Bearer "+tc.token)
				}
				rec := httptest.NewRecorder()
				s.Routes().ServeHTTP(rec, req)
				if rec.Code != want {
					t.Fatalf("got %d want %d: %s", rec.Code, want, rec.Body.String())
				}
			})
		}
	}
}

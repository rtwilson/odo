package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/odo/internal/config"
	"example.org/odo/internal/resources"
)

func TestResourceCatalogVisibilityAndDirectAccess(t *testing.T) {
	t.Setenv("APP_PROXY_REQUIRE_LOGIN", "true")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hidden resource content")) }))
	defer upstream.Close()
	s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
	hidden := false
	item := resources.Resource{ID: "jstor", Title: "Hidden catalog resource", Status: "active", ShowInCatalog: &hidden, EntryURLs: []string{"https://www.jstor.org/"}, Domains: []resources.DomainRule{{Host: "www.jstor.org", Behavior: "proxy"}}}
	if err := s.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	visible := resources.Resource{ID: "visible", Title: "Default visible resource", EntryURLs: []string{"https://example.org/"}, Domains: []resources.DomainRule{{Host: "example.org"}}}
	if err := s.store.UpsertResource(visible); err != nil {
		t.Fatal(err)
	}
	createLocalTestUser(t, s, "patron", "correct horse battery")
	cookie := loginTestUser(t, s, "patron", "correct horse battery", "/resources")
	request := func(path string, session, admin bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Accept", "text/html")
		if session {
			req.AddCookie(cookie)
		}
		if admin {
			req.Header.Set("Authorization", "Bearer secret")
		}
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		return rec
	}
	catalog := request("/resources", true, false)
	if catalog.Code != 200 || strings.Contains(catalog.Body.String(), item.Title) || strings.Contains(catalog.Body.String(), "www.jstor.org") || !strings.Contains(catalog.Body.String(), visible.Title) {
		t.Fatalf("incorrect catalog: %d %s", catalog.Code, catalog.Body.String())
	}
	for _, path := range []string{"/api/v1/resources", "/api/v1/resources/jstor"} {
		rec := request(path, false, true)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), item.Title) || !strings.Contains(rec.Body.String(), `"show_in_catalog":false`) {
			t.Fatalf("admin lost hidden resource: %d %s", rec.Code, rec.Body.String())
		}
		if rec := request(path, true, false); rec.Code != 403 {
			t.Fatalf("patron gained management access: %d", rec.Code)
		}
	}
	for _, path := range []string{"/odo/https/www.jstor.org/", "/odo?url=https://www.jstor.org/"} {
		if rec := request(path, false, false); rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), "/login?") {
			t.Fatalf("hidden resource bypassed login: %d", rec.Code)
		}
		if rec := request(path, true, false); rec.Code != 200 || rec.Body.String() != "hidden resource content" {
			t.Fatalf("authorized hidden resource blocked: %d %s", rec.Code, rec.Body.String())
		}
	}
	item.Status = "disabled"
	if err := s.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	if rec := request("/odo/https/www.jstor.org/", true, false); rec.Code != 403 {
		t.Fatalf("hidden resource bypassed disabled status: %d", rec.Code)
	}
}

func TestResourceCatalogVisibilityAPIExportRoundTrip(t *testing.T) {
	s := newTestServer(t, "secret")
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		return rec
	}
	payload := strings.Replace(resourceImportJSON, `"status":"active"`, `"status":"active","show_in_catalog":false`, 1)
	preview := request("POST", "/api/v1/resources/validate", payload)
	var validation resources.ValidationResult
	if err := json.Unmarshal(preview.Body.Bytes(), &validation); err != nil || preview.Code != 200 || validation.Normalized.ShowInCatalog == nil || *validation.Normalized.ShowInCatalog {
		t.Fatalf("validation lost visibility: %s", preview.Body.String())
	}
	data, err := json.Marshal(validation.Normalized)
	if err != nil {
		t.Fatal(err)
	}
	if rec := request("POST", "/api/v1/resources", string(data)); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	exported := request("GET", "/api/v1/resources/import-demo", "")
	if exported.Code != 200 || !strings.Contains(exported.Body.String(), `"show_in_catalog":false`) {
		t.Fatal("export lost visibility")
	}
	if rec := request("PUT", "/api/v1/resources/import-demo", exported.Body.String()); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	item, found, err := s.store.GetResource("import-demo")
	if err != nil || !found || item.ShowInCatalog == nil || *item.ShowInCatalog {
		t.Fatal("reimport lost visibility")
	}
}

func TestResourceSourceCatalogVisibilityUpdates(t *testing.T) {
	s := newTestServer(t, "secret")
	file := filepath.Join(t.TempDir(), "catalog.json")
	if err := config.SaveResourceSources(s.configDir, []config.ResourceSource{{Name: "catalog", Location: file}}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`,"show_in_catalog":false`, `,"show_in_catalog":true`, ``} {
		payload := strings.TrimSuffix(resourceImportJSON, "}") + field + "}"
		if err := os.WriteFile(file, []byte("["+payload+"]"), 0600); err != nil {
			t.Fatal(err)
		}
		result, err := s.checkResourceSourcesLocked(context.Background(), "manual")
		if err != nil || !result.Valid {
			t.Fatalf("source check: %#v %v", result, err)
		}
		if field == "" {
			if result.Changed != 0 || result.Unchanged != 1 {
				t.Fatal("omission differs from explicit true")
			}
			continue
		}
		if result.Changed != 1 || result.RevisionID == 0 {
			t.Fatal("visibility update not staged")
		}
		revision, found, err := s.store.GetConfigRevision(result.RevisionID)
		if err != nil || !found {
			t.Fatal("missing revision")
		}
		var items []resources.Resource
		if err := json.Unmarshal([]byte(revision.ConfigJSON), &items); err != nil || len(items) != 1 {
			t.Fatal("invalid staged JSON")
		}
		want := field == `,"show_in_catalog":true`
		if items[0].ShowInCatalog == nil || *items[0].ShowInCatalog != want {
			t.Fatal("source lost visibility")
		}
		current, exists, err := s.store.GetResource("import-demo")
		if err != nil || (!want && exists) || (want && (!exists || *current.ShowInCatalog)) {
			t.Fatal("source check published changes")
		}
		if err := s.store.UpsertResource(items[0]); err != nil {
			t.Fatal(err)
		}
	}
}

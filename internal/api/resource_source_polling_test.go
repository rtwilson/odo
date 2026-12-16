package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.org/odo/internal/config"
)

func TestResourceSourcePollingStagesAndRetries(t *testing.T) {
	s := newTestServer(t, "secret")
	if err := config.SaveResourceSources(s.configDir, []config.ResourceSource{{Name: "remote", Location: "https://sources.example/resources.json"}}); err != nil {
		t.Fatal(err)
	}
	requested := make(chan struct{})
	replies := make(chan string)
	s.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case requested <- struct{}{}:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		select {
		case body := <-replies:
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.RunResourceSourceChecks(ctx, 5*time.Millisecond) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("polling did not stop")
		}
	})
	waitRequest := func() {
		t.Helper()
		select {
		case <-requested:
		case <-time.After(5 * time.Second):
			t.Fatal("no polling request")
		}
	}
	send := func(body string) {
		t.Helper()
		select {
		case replies <- body:
		case <-time.After(5 * time.Second):
			t.Fatal("polling not reading reply")
		}
	}
	status := func() resourceCheckStatus {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/v1/config/resource-sources/status", nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		var got resourceCheckStatus
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
		}
		return got
	}
	waitRequest() // First check happens immediately, with no timer delay.
	if got := status(); !got.Enabled || !got.Running || got.Interval != "5ms" {
		t.Fatalf("running status: %+v", got)
	}
	send(resourceImportJSON)
	waitRequest() // The next request proves the previous check has finished.
	first := status()
	if first.LastCheck == nil || !first.LastCheck.Valid || first.LastCheck.RevisionID == 0 || first.Trigger != "automatic" {
		t.Fatalf("first stage: %+v", first)
	}
	send(resourceImportJSON)
	waitRequest()
	if got := status(); got.LastCheck.RevisionID != first.LastCheck.RevisionID {
		t.Fatal("identical automatic check duplicated stage")
	}
	send(`[{"id":"invalid"}]`)
	waitRequest()
	if got := status(); got.LastCheck.Valid || got.LastCheck.RevisionID != 0 {
		t.Fatal("invalid source staged")
	}
	send(strings.ReplaceAll(resourceImportJSON, "Import Demo", "Updated Title"))
	waitRequest()
	if got := status(); !got.LastCheck.Valid || got.LastCheck.RevisionID == first.LastCheck.RevisionID {
		t.Fatal("corrected content did not produce new stage")
	}
	live, err := s.store.ListResources()
	if err != nil || len(live) != 0 {
		t.Fatalf("polling published: %v %v", live, err)
	}
	// Cancel while an HTTP fetch is pending; shutdown must interrupt it.
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight fetch prevented shutdown")
	}
}

func TestResourceSourcePollingDisabledBusyAndFailure(t *testing.T) {
	s := newTestServer(t, "secret")
	s.RunResourceSourceChecks(context.Background(), 0)
	if s.sourceCheckStatus.Enabled || s.sourceCheckStatus.LastAttemptAt != "" {
		t.Fatal("disabled worker checked sources")
	}
	s.resourceSourcesMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.RunResourceSourceChecks(ctx, time.Hour) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("busy worker blocked shutdown")
	}
	s.resourceSourcesMu.Unlock()
	if err := os.WriteFile(filepath.Join(s.configDir, "resource-sources.json"), []byte(`secret-invalid-json`), 0600); err != nil {
		t.Fatal(err)
	}
	s.resourceSourcesMu.Lock()
	_, err := s.checkResourceSourcesLocked(context.Background(), "automatic")
	s.resourceSourcesMu.Unlock()
	if err == nil || s.sourceCheckStatus.LastError == "" || strings.Contains(s.sourceCheckStatus.LastError, "secret") || s.sourceCheckStatus.Running {
		t.Fatal("failed check status missing or unsafe")
	}
}

func TestResourceSourceStatusAuthorization(t *testing.T) {
	s := newTestServer(t, "secret")
	read, _ := createTestAPIKey(t, s, "secret", []string{"config:read"})
	wrong, _ := createTestAPIKey(t, s, "secret", []string{"resources:read"})
	for _, tc := range []struct {
		token string
		want  int
	}{{"", 401}, {wrong, 403}, {read, 200}, {"secret", 200}} {
		req := httptest.NewRequest("GET", "/api/v1/config/resource-sources/status", nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("got %d want %d", rec.Code, tc.want)
		}
	}
}

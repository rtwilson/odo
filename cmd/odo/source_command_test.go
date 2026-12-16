package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.org/odo/internal/api"
	"example.org/odo/internal/config"
	"example.org/odo/internal/db"
)

const sourceCommandResource = `{"id":"demo","title":"Demo","status":"active","entry_urls":["https://example.org/"],"domains":[{"host":"example.org","behavior":"proxy"}]}`

func TestResourceCheckInterval(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
		bad   bool
	}{{"", 0, false}, {"0", 0, false}, {"1m", time.Minute, false}, {"15m", 15 * time.Minute, false}, {"24h", 24 * time.Hour, false}, {"-1m", 0, true}, {"30s", 0, true}, {"25h", 0, true}, {"bad", 0, true}} {
		got, err := resourceCheckInterval(tc.value)
		if got != tc.want || (err != nil) != tc.bad {
			t.Fatalf("%q: %s %v", tc.value, got, err)
		}
	}
}

func sourceCommandServer(t *testing.T, wrap func(http.Handler) http.Handler) (*db.Store, string, string) {
	t.Helper()
	store, err := db.Open(filepath.Join(t.TempDir(), "odo.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err = store.Migrate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	server := api.NewServer(store, dir, "test-source-key", slog.New(slog.NewTextHandler(io.Discard, nil)))
	var handler http.Handler = server.Routes()
	if wrap != nil {
		handler = wrap(handler)
	}
	listener := httptest.NewServer(handler)
	t.Cleanup(listener.Close)
	t.Setenv("ODO_API_KEY", "test-source-key")
	t.Setenv("ODO_URL", listener.URL)
	return store, dir, listener.URL
}

func commandResult(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, err bytes.Buffer
	code := runSourceCommand(args, &out, &err)
	if strings.Contains(out.String()+err.String(), "test-source-key") {
		t.Fatal("command exposed token")
	}
	return code, out.String(), err.String()
}

func TestSourceCommandCheckAndApply(t *testing.T) {
	store, dir, _ := sourceCommandServer(t, nil)
	path := filepath.Join(t.TempDir(), "source.json")
	if err := os.WriteFile(path, []byte(sourceCommandResource), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveResourceSources(dir, []config.ResourceSource{{Name: "test", Location: path}}); err != nil {
		t.Fatal(err)
	}
	code, out, errout := commandResult(t, "sources", "check")
	var check struct {
		Valid      bool  `json:"valid"`
		RevisionID int64 `json:"revision_id"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &check) != nil || !check.Valid || check.RevisionID == 0 {
		t.Fatalf("check: %d %s %s", code, out, errout)
	}
	live, _ := store.ListResources()
	if len(live) != 0 {
		t.Fatal("check published")
	}
	// Apply the immutable snapshot, even if the source file later becomes invalid.
	os.WriteFile(path, []byte(`invalid`), 0600)
	for attempt := 0; attempt < 2; attempt++ {
		code, out, errout = commandResult(t, "sources", "apply", "--revision", strconv.FormatInt(check.RevisionID, 10))
		var result sourceApplyResult
		if code != 0 || json.Unmarshal([]byte(out), &result) != nil || len(result.Errors) > 0 {
			t.Fatalf("apply: %d %s %s", code, out, errout)
		}
		if attempt == 0 && len(result.Applied) != 1 || attempt == 1 && len(result.Unchanged) != 1 {
			t.Fatalf("retry: %+v", result)
		}
	}
	live, _ = store.ListResources()
	if len(live) != 1 {
		t.Fatal("apply did not save resource")
	}
	code, _, _ = commandResult(t, "sources", "check")
	if code != 1 {
		t.Fatal("invalid check exited successfully")
	}
	// Explicitly applying a newer snapshot uses the existing update route.
	id, e := store.CreateConfigRevision("resource-sources", "staged", "", []byte("["+strings.ReplaceAll(sourceCommandResource, "Demo", "Updated")+"]"))
	if e != nil {
		t.Fatal(e)
	}
	code, out, _ = commandResult(t, "sources", "apply", "--revision", strconv.FormatInt(id, 10))
	if code != 0 {
		t.Fatal(out)
	}
	resource, _, _ := store.GetResource("demo")
	if resource.Title != "Updated" {
		t.Fatal("existing resource not updated")
	}
}

func TestSourceCommandRejectsWholeInvalidSnapshot(t *testing.T) {
	for _, body := range []string{`[]`, `[null]`, `[` + sourceCommandResource + `,{"id":"invalid"}]`, `[` + sourceCommandResource + `,` + sourceCommandResource + `]`} {
		t.Run(body, func(t *testing.T) {
			store, _, _ := sourceCommandServer(t, nil)
			id, err := store.CreateConfigRevision("resource-sources", "staged", "", []byte(body))
			if err != nil {
				t.Fatal(err)
			}
			code, out, _ := commandResult(t, "sources", "apply", "--revision", strconv.FormatInt(id, 10))
			live, _ := store.ListResources()
			if code != 1 || len(live) != 0 {
				t.Fatalf("invalid snapshot saved: %d %s", code, out)
			}
		})
	}
}

func TestSourceCommandPartialFailureAndRetry(t *testing.T) {
	var writes atomic.Int32
	store, _, _ := sourceCommandServer(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && r.URL.Path == "/api/v1/resources" && writes.Add(1) == 2 {
				http.Error(w, "unavailable", 503)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	body := "[" + sourceCommandResource + "," + strings.ReplaceAll(sourceCommandResource, `"demo"`, `"second"`) + "]"
	id, err := store.CreateConfigRevision("resource-sources", "staged", "", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"sources", "apply", "--revision", strconv.FormatInt(id, 10)}
	code, out, _ := commandResult(t, args...)
	var result sourceApplyResult
	json.Unmarshal([]byte(out), &result)
	if code != 1 || len(result.Applied) != 1 || result.Applied[0] != "demo" || len(result.Errors) != 1 {
		t.Fatalf("partial failure: %d %s", code, out)
	}
	code, out, _ = commandResult(t, args...)
	json.Unmarshal([]byte(out), &result)
	if code != 0 || len(result.Unchanged) != 1 || len(result.Applied) != 1 || result.Applied[0] != "second" {
		t.Fatalf("retry: %d %s", code, out)
	}
}

func TestSourceCommandPreflightFailureDoesNotWrite(t *testing.T) {
	store, _, _ := sourceCommandServer(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && r.URL.Path == "/api/v1/resources/second" {
				http.Error(w, "forbidden", 403)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	id, err := store.CreateConfigRevision("resource-sources", "staged", "", []byte("["+sourceCommandResource+","+strings.ReplaceAll(sourceCommandResource, `"demo"`, `"second"`)+"]"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := commandResult(t, "sources", "apply", "--revision", strconv.FormatInt(id, 10))
	live, _ := store.ListResources()
	if code != 1 || len(live) != 0 {
		t.Fatalf("preflight persisted: %d %s", code, out)
	}
}

func TestSourceCommandArgumentsAuthAndRedirects(t *testing.T) {
	store, _, origin := sourceCommandServer(t, nil)
	for _, args := range [][]string{{}, {"sources", "apply"}, {"sources", "apply", "--revision", "-1"}, {"sources", "check", "--url", "http://example.org"}, {"sources", "check", "--url", "https://user:pass@example.org"}, {"sources", "check", "--revision", "1"}} {
		code, _, _ := commandResult(t, args...)
		if code != 2 {
			t.Fatalf("accepted args: %v", args)
		}
	}
	t.Setenv("ODO_API_KEY", "wrong")
	code, _, _ := commandResult(t, "sources", "check")
	if code != 1 {
		t.Fatal("unauthorized check succeeded")
	}
	t.Setenv("ODO_API_KEY", "test-source-key")
	id, err := store.CreateConfigRevision("legacy", "staged", "", []byte("["+sourceCommandResource+"]"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ = commandResult(t, "sources", "apply", "--revision", strconv.FormatInt(id, 10))
	if code != 1 {
		t.Fatal("accepted non-source revision")
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, origin+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	code, out, errout := commandResult(t, "sources", "check", "--url", redirect.URL)
	if code != 1 || !strings.Contains(errout, "307") {
		t.Fatal(fmt.Sprintf("redirect followed: %d %s %s", code, out, errout))
	}
}

package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Use the same optional Chromium runner as the proxy navigation tests.
func TestBrowserAdminFieldLayout(t *testing.T) {
	browser := os.Getenv("ODO_TEST_BROWSER")
	if browser == "" {
		t.Skip("set ODO_TEST_BROWSER to a Chromium executable to check admin layout")
	}
	fixture, err := os.ReadFile("testdata/admin_layout.html")
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the real markup and CSS without running the admin API client.
	page, _, found := strings.Cut(AdminHTML(), "<script>")
	if !found {
		t.Fatal("admin script boundary not found")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte(page + "</body></html>"))
			return
		}
		_, _ = w.Write(fixture)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, browser, "--headless", "--disable-gpu", "--disable-background-networking", "--no-first-run", "--user-data-dir="+t.TempDir(), "--virtual-time-budget=5000", "--dump-dom", server.URL)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("browser failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), `<pre id="results">PASS</pre>`) {
		t.Fatalf("admin layout checks failed:\n%s", output)
	}
}

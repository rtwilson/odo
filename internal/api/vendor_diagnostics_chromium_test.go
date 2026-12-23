package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
)

func TestChromiumVendorDiagnostics(t *testing.T) {
	binary := os.Getenv("ODO_TEST_CHROMIUM")
	if binary == "" {
		t.Skip("set ODO_TEST_CHROMIUM to run admin diagnostic checks")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer upstream.Close()
	s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
	createLocalTestUserWithRoles(t, s, "admin", "correct horse battery", []string{"admin"})
	listener := httptest.NewServer(s.Routes())
	defer listener.Close()
	address, _ := url.Parse(listener.URL)
	c := newHandoffChromium(t, binary, address.Host, "")
	c.call("Page.navigate", map[string]any{"url": listener.URL + "/admin"})
	c.waitFor(`document.querySelector('input[name="password"]') !== null`)
	c.evaluate(`document.querySelector('[name="username"]').value='admin';document.querySelector('[name="password"]').value='correct horse battery';document.forms[0].requestSubmit();true`)
	c.waitFor(`document.querySelector('#session-summary')?.textContent.includes('admin')`)
	c.evaluate(`document.querySelector('[data-section="resources"]').click();document.querySelector('#url').value='https://www.jstor.org/';document.querySelector('#fetch-proxy').click();true`)
	c.waitFor(`document.querySelector('#resource-test-output').textContent.includes('http_403')`)
	if !c.evaluate(`!document.querySelector('#resource-test-output').textContent.includes('likely_cdn_waf_challenge')`) {
		t.Fatal("ordinary 403 mislabeled as challenge in admin UI")
	}
}

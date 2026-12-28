package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
)

func TestChromiumHTTPUpstreamNavigation(t *testing.T) {
	binary := os.Getenv("ODO_TEST_CHROMIUM")
	if binary == "" {
		t.Skip("set ODO_TEST_CHROMIUM to run HTTP navigation checks")
	}
	t.Setenv("APP_PROXY_ALLOW_HTTP", "true")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/next" {
			io.WriteString(w, `<h1 id="done">HTTP navigation complete</h1>`)
			return
		}
		io.WriteString(w, `<a id="next" href="/next?q=a%2Fb">Next</a>`)
	}))
	defer upstream.Close()
	s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
	listener := httptest.NewServer(s.Routes())
	defer listener.Close()
	address, _ := url.Parse(listener.URL)
	c := newHandoffChromium(t, binary, address.Host, "")
	c.call("Page.navigate", map[string]any{"url": listener.URL + "/odo/http/www.jstor.org/start"})
	c.waitFor(`document.querySelector('#next') !== null`)
	c.evaluate(`document.querySelector('#next').click();true`)
	c.waitFor(`document.querySelector('#done') !== null`)
	if !c.evaluate(`location.pathname === '/odo/http/www.jstor.org/next' && location.search === '?q=a%2Fb'`) {
		t.Fatal("HTTP navigation lost upstream scheme or query")
	}
}

package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"example.org/odo/internal/proxy"
)

func TestHTTPVirtualHostUpstream(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "true")
	d := newDeliveryHarness(t)
	item, _, _ := d.h.server.store.GetResource("vendor")
	item.EntryURLs = []string{"http://vendor.example/"}
	item.HTTPMethods = []string{"GET", "HEAD", "POST"}
	if err := d.h.server.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	d.target = "http://vendor.example/private?q=opaque"
	d.grant = d.securityFixture.grant(t)
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/cookie":
			http.SetCookie(w, &http.Cookie{Name: "plain", Value: "ok", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "secure", Value: "secret", Path: "/", Secure: true})
		case "/echo":
			io.WriteString(w, r.Header.Get("Cookie"))
		case "/redirect":
			w.Header().Set("Location", "/a%2Fb?q=opaque")
			w.WriteHeader(307)
		case "/upgrade":
			w.Header().Set("Location", "https://vendor.example/private")
			w.WriteHeader(302)
		case "/post":
			io.WriteString(w, r.Header.Get("Origin"))
		default:
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<a href="http://vendor.example/next">next</a>`)
		}
	}))
	defer upstream.Close()
	d.h.vendor = proxy.NewSafeHTTPClient(publicVendorLookup, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(vendorPublicIP, "80") {
			return nil, errors.New("unexpected destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}, nil)
	defer d.h.vendor.CloseIdleConnections()
	rec := d.serve("GET", "/", d.grant, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "https://"+d.authority+"/next") {
		t.Fatalf("HTTP delivery failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec = d.serve("GET", "/redirect", d.grant, nil); rec.Code != 307 || rec.Header().Get("Location") != "https://"+d.authority+"/a%2Fb?q=opaque" {
		t.Fatal("HTTP redirect changed status/path/query")
	}
	if rec = d.serve("GET", "/upgrade", d.grant, nil); rec.Code != 502 || rec.Header().Get("Location") != "" {
		t.Fatal("HTTPS redirect silently delivered over HTTP")
	}
	if rec = d.serve("GET", "/cookie", d.grant, nil); rec.Code != 200 {
		t.Fatal("cookie response failed")
	}
	rec = d.serve("GET", "/echo", d.grant, nil)
	if rec.Code != 200 || rec.Body.String() != "plain=ok" {
		t.Fatalf("secure cookie sent over HTTP: %s", rec.Body.String())
	}
	rec = d.serve("POST", "/post", d.grant, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") })
	if rec.Code != 200 || rec.Body.String() != "http://vendor.example" {
		t.Fatalf("incorrect upstream origin: %d %s", rec.Code, rec.Body.String())
	}
	before := hits.Load()
	if rec = d.serve("GET", "/", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "image") }); rec.Code != 401 || hits.Load() != before {
		t.Fatal("HTTP bypassed authentication")
	}
	t.Setenv("APP_PROXY_ALLOW_HTTP", "false")
	if rec = d.serve("GET", "/", d.grant, nil); rec.Code == 200 || hits.Load() != before {
		t.Fatal("disabled override still fetched HTTP")
	}
}

func TestHTTPVirtualHostProtocolSelection(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "true")
	d := newDeliveryHarness(t)
	scheme, err := d.h.upstreamScheme("vendor.example")
	if err != nil || scheme != "https" {
		t.Fatal("default scheme changed")
	}
	item, _, _ := d.h.server.store.GetResource("vendor")
	item.EntryURLs = []string{"http://vendor.example/", "https://vendor.example/"}
	if err := d.h.server.store.UpsertResource(item); err != nil {
		t.Fatal(err)
	}
	if _, err := d.h.upstreamScheme("vendor.example"); err == nil {
		t.Fatal("ambiguous upstream scheme accepted")
	}
}

func TestHTTPPathUpstream(t *testing.T) {
	t.Setenv("APP_PROXY_ALLOW_HTTP", "true")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/a%2Fb?q=opaque")
			w.WriteHeader(302)
			return
		}
		io.WriteString(w, "HTTP reached")
	}))
	defer upstream.Close()
	s := newProxyFetchTestServerWithAdmin(t, upstream.URL, "secret")
	for _, path := range []string{"/odo/http/www.jstor.org/start", "/odo?url=http%3A%2F%2Fwww.jstor.org%2Fstart"} {
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 302 || rec.Header().Get("Location") != "/odo/http/www.jstor.org/a%2Fb?q=opaque" {
			t.Fatalf("HTTP redirect: %d %s", rec.Code, rec.Header().Get("Location"))
		}
	}
}

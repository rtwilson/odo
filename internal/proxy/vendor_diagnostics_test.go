package proxy

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestVendorResponseClassifications(t *testing.T) {
	for _, tc := range []struct {
		name              string
		status            int
		headers           http.Header
		destination, kind string
	}{
		{"ordinary forbidden", 403, http.Header{}, "document", "http_403"},
		{"server name is not challenge evidence", 403, http.Header{"Server": {"cloudflare"}}, "document", "http_403"},
		{"explicit challenge", 403, http.Header{"Cf-Mitigated": {"challenge"}}, "document", "likely_cdn_waf_challenge"},
		{"challenge with other status", 503, http.Header{"Cf-Mitigated": {"challenge"}}, "script", "likely_cdn_waf_challenge"},
		{"asset missing", 404, http.Header{}, "script", "asset_failure"},
		{"asset receives HTML", 200, http.Header{"Content-Type": {"text/html; charset=utf-8"}}, "script", "asset_failure"},
		{"ordinary success", 200, http.Header{"Content-Type": {"text/html"}}, "document", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind, _ := UpstreamResponseFailure(tc.status, tc.headers, tc.destination)
			if kind != tc.kind {
				t.Fatalf("got %s want %s", kind, tc.kind)
			}
		})
	}
}

func TestVendorErrorClassifications(t *testing.T) {
	for _, tc := range []struct {
		err  error
		kind string
	}{
		{x509.UnknownAuthorityError{}, "upstream_tls_failure"},
		{x509.HostnameError{Certificate: &x509.Certificate{}, Host: "vendor.example"}, "upstream_tls_failure"},
		{context.DeadlineExceeded, "upstream_transport_failure"},
		{errors.New("private-transport-error"), "upstream_transport_failure"},
		{&SafetyError{Reason: SafetyReasonPrivateIP}, "upstream_destination_blocked"},
	} {
		kind, reason := UpstreamErrorFailure(&url.Error{Op: "Get", URL: "https://example.org/private?secret=token", Err: tc.err})
		if kind != tc.kind || reason == "" {
			t.Fatalf("incorrect classification: %s %s", kind, reason)
		}
	}
}

// A failed response read must not expose transport messages or partial content.
func TestRewriteReadFailureDiagnostic(t *testing.T) {
	store := NewDiagnosticsStore(10)
	handler := FetchHandlerWithOptions(FetchOptions{Diagnostics: store, Check: allowedTargetCheck, Client: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(failedVendorBody{}), Request: r}, nil
	}).client()})
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest("GET", "/odo/https/www.jstor.org/", nil))
	events := store.Recent()
	if rec.Code != 502 || len(events) != 1 || events[0].Type != "rewrite_failure" || strings.Contains(rec.Body.String(), "private-read-error") {
		t.Fatalf("unexpected rewrite failure: %d %#v", rec.Code, events)
	}
}

type failedVendorBody struct{}

func (failedVendorBody) Read([]byte) (int, error) { return 0, errors.New("private-read-error") }

func TestVendorConnectionFailureReasons(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{syscall.ECONNREFUSED, "upstream_connection_refused"},
		{syscall.EHOSTUNREACH, "upstream_host_unreachable"},
		{syscall.ENETUNREACH, "upstream_network_unreachable"},
		{syscall.ECONNRESET, "upstream_connection_reset"},
		{syscall.ETIMEDOUT, "upstream_timeout"},
		{errors.New("private-transport-error"), "upstream_connection_failed"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			// Match the wrapping used by net/http and the operating-system dialer.
			err := &url.Error{Op: "Get", URL: "https://vendor.example/private?token=secret",
				Err: &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: tc.err}}}
			kind, reason := UpstreamErrorFailure(err)
			if kind != "upstream_transport_failure" || reason != tc.reason {
				t.Fatalf("incorrect fixed diagnostic: %s %s", kind, reason)
			}
		})
	}
}

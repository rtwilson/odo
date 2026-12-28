package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// Return fixed classifications only. Upstream headers and error messages may
// contain credentials or patron activity and must never become diagnostic text.
func UpstreamResponseFailure(status int, headers http.Header, destination string) (string, string) {
	// https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/
	if strings.EqualFold(strings.TrimSpace(headers.Get("Cf-Mitigated")), "challenge") {
		return "likely_cdn_waf_challenge", "challenge_response_header"
	}
	if status == http.StatusForbidden {
		return "http_403", "upstream_forbidden"
	}
	switch destination {
	case "script", "style", "image", "font", "audio", "video", "worker", "sharedworker":
		if status >= 400 {
			return "asset_failure", "upstream_asset_http_error"
		}
		if status >= 200 && status < 300 && (destination == "script" || destination == "style") && diagnosticContentType(headers.Get("Content-Type")) == "text/html" {
			return "asset_failure", "unexpected_html_for_asset"
		}
	}
	if status >= 400 {
		return "upstream_http_error", "upstream_error_status"
	}
	return "", ""
}

func UpstreamErrorFailure(err error) (string, string) {
	if IsMalformedRedirectError(err) {
		return "unsupported_redirect", "invalid_location"
	}
	if SafetyReason(err) != "" {
		return "upstream_destination_blocked", "target_safety_check_failed"
	}
	var certificate *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	if errors.As(err, &certificate) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &record) {
		return "upstream_tls_failure", "tls_verification_or_protocol_failed"
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return "upstream_transport_failure", "upstream_timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "upstream_transport_failure", "request_canceled"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "upstream_transport_failure", "upstream_connection_refused"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "upstream_transport_failure", "upstream_host_unreachable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "upstream_transport_failure", "upstream_network_unreachable"
	case errors.Is(err, syscall.ECONNRESET):
		return "upstream_transport_failure", "upstream_connection_reset"
	}
	return "upstream_transport_failure", "upstream_connection_failed"
}

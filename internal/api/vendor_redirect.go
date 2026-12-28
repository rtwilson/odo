package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"example.org/odo/internal/proxy"
	"example.org/odo/internal/resources"
)

// Check the destination before delivering Location or storing response cookies.
// The browser follows the original status; the next request still needs its own
// live grant, resource/method authorization and connection-time IP validation.
func (h *handoffSecurity) checkedVendorRedirect(r *http.Request, target *url.URL, response *http.Response, resourceID string) (string, bool) {
	event := proxy.Diagnostics{TS: time.Now().UTC().Format(time.RFC3339), Type: "proxy_redirect", ProxyURLMode: proxy.ProxyURLModeVirtualHost, TargetHost: target.Hostname(), ResourceID: resourceID, Method: r.Method, UpstreamStatus: response.StatusCode}
	defer func() { h.server.proxyDiag.Add(event) }()
	deny := func(category, reason string) (string, bool) {
		event.Type = category
		event.Reason = reason
		event.RedirectBlockReason = reason
		return "", false
	}
	locations := response.Header.Values("Location")
	if len(locations) == 0 || (len(locations) == 1 && strings.TrimSpace(locations[0]) == "") {
		return deny("unsupported_redirect", "missing_location")
	}
	if len(locations) != 1 {
		return deny("unsupported_redirect", "multiple_locations")
	}
	raw := strings.TrimSpace(locations[0])
	if len(raw) > vendorContentMaxRequestURI {
		return deny("unsupported_redirect", "location_too_long")
	}
	next, err := target.Parse(raw)
	if err != nil {
		return deny("unsupported_redirect", "invalid_location")
	}
	// Preserve the existing fragment policy: fragments are browser-only and are
	// dropped by virtual-host translation, never sent upstream or into diagnostics.
	next.Fragment = ""
	next.RawFragment = ""
	if h.server.ipLookup == nil {
		return deny("disallowed_redirect_destination", "target_safety_check_unavailable")
	}
	validated, result, code := h.server.classifiedRedirectTarget(r.Context(), next.String())
	if result.InternalError != nil {
		return deny("unsupported_redirect", "resource_lookup_failed")
	}
	if validated == nil || !result.Allowed {
		reason := "target_not_allowed"
		switch code {
		case launchDeniedInvalid:
			reason = "invalid_destination"
		case launchDeniedUnsafe:
			reason = "target_safety_check_failed"
		case launchDeniedUnresolved:
			reason = "destination_dns_failed"
		case launchDeniedBlocked:
			reason = "explicitly_blocked"
		case launchDeniedNoResource:
			reason = "no_matching_domain_rule"
		case launchDeniedNotProxyable:
			reason = "not_proxyable"
		}
		return deny("disallowed_redirect_destination", reason)
	}
	// Only validated hostnames enter diagnostics; never path/query, raw Location,
	// resource rule notes, credentials or arbitrary upstream error strings.
	event.RedirectTargetHost = validated.Hostname()
	method := proxy.RedirectMethod(r.Method, response.StatusCode)
	if !resources.MethodAllowed(result, method) {
		return deny("disallowed_redirect_destination", "method_not_allowed")
	}
	if proxy.ExternalRedirectAllowed(result) {
		if method != http.MethodGet && method != http.MethodHead {
			return deny("unsupported_redirect", "external_method_not_supported")
		}
		event.Action = "external_redirect"
		return validated.String(), true
	}
	if validated.Hostname() != target.Hostname() && method != http.MethodGet && method != http.MethodHead {
		return deny("unsupported_redirect", "cross_host_method_not_supported")
	}
	// Resolve this exact destination independently of the capped sibling map.
	// This does not enroll a host or grant a session on the destination.
	scheme, schemeErr := h.upstreamScheme(validated.Hostname())
	if schemeErr != nil || validated.Scheme != scheme {
		return deny("unsupported_redirect", "upstream_scheme_mismatch")
	}
	mapping, err := h.upstreamMapping(validated.Hostname())
	if err != nil {
		return deny("unsupported_redirect", "proxy_hostname_unavailable")
	}
	authority := mapping.Label + "." + h.config.ProxyBaseDomain()
	location, ok := vendorRedirectLocation(validated, validated.Hostname(), authority, validated.String())
	if !ok {
		return deny("unsupported_redirect", "unrepresentable_destination")
	}
	event.RewrittenRedirectCount = 1
	event.RedirectedAfterPost = r.Method == http.MethodPost
	return location, true
}

// Test-fetch inspects one redirect without following it or exposing Location.
func (s *Server) testRedirectDiagnostic(ctx context.Context, target *url.URL, headers http.Header) (string, string) {
	locations := headers.Values("Location")
	if len(locations) == 0 || (len(locations) == 1 && strings.TrimSpace(locations[0]) == "") {
		return "unsupported_redirect", "missing_location"
	}
	if len(locations) != 1 {
		return "unsupported_redirect", "multiple_locations"
	}
	next, err := target.Parse(strings.TrimSpace(locations[0]))
	if err != nil {
		return "unsupported_redirect", "invalid_location"
	}
	_, result, code := s.classifiedRedirectTarget(ctx, next.String())
	if result.InternalError != nil {
		return "unsupported_redirect", "resource_lookup_failed"
	}
	if !result.Allowed {
		if code == launchDeniedUnsafe {
			return "disallowed_redirect_destination", "target_safety_check_failed"
		}
		if code == launchDeniedUnresolved {
			return "disallowed_redirect_destination", "destination_dns_failed"
		}
		if code == launchDeniedBlocked {
			return "disallowed_redirect_destination", "explicitly_blocked"
		}
		if code == launchDeniedNoResource {
			return "disallowed_redirect_destination", "no_matching_domain_rule"
		}
		return "disallowed_redirect_destination", "target_not_allowed"
	}
	if !resources.MethodAllowed(result, http.MethodGet) {
		return "disallowed_redirect_destination", "method_not_allowed"
	}
	if proxy.ExternalRedirectAllowed(result) {
		return "upstream_redirect", "configured_external_destination"
	}
	return "upstream_redirect", "configured_proxy_destination"
}

package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"example.org/odo/internal/accesslog"
	"example.org/odo/internal/httperror"
	"example.org/odo/internal/resources"
)

type TargetCheck func(ctx context.Context, rawURL string) (*url.URL, resources.TestResult)

type FetchOptions struct {
	Logger        *slog.Logger
	Client        *http.Client
	Check         TargetCheck
	RedirectCheck TargetCheck
	Sessions      *SessionStore
	DebugHeaders  bool
	Diagnostics   *DiagnosticsStore
	MaxBodyBytes  int64
}

const (
	recoveredContextKey      = "odo_recovered_from_referer"
	recoveryActionContextKey = "odo_recovery_action"
)

const DefaultProxyMaxBodyBytes int64 = 10 * 1024 * 1024

func DefaultHTTPClient() *http.Client {
	return DefaultHTTPClientWithResolver(net.DefaultResolver.LookupIPAddr)
}

func DefaultHTTPClientWithResolver(lookup IPLookupFunc) *http.Client {
	return NewSafeHTTPClient(lookup, nil, nil)
}

// NewSafeHTTPClient builds the upstream client: no cookie jar, no automatic
// redirects, bounded timeouts, standard certificate verification and
// connection-time IP validation of every resolved address. dial receives only
// an already validated "ip:port"; nil uses net.Dialer. A non-nil dial or
// tlsConfig exists for local fake-vendor tests (for example, test root CAs) and
// cannot disable the IP checks. tlsConfig must not set InsecureSkipVerify.
func NewSafeHTTPClient(lookup IPLookupFunc, dial DialContextFunc, tlsConfig *tls.Config) *http.Client {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	transport := &http.Transport{
		DialContext:           safeDialContext(lookup, dial),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	if tlsConfig != nil && !tlsConfig.InsecureSkipVerify {
		transport.TLSClientConfig = tlsConfig.Clone()
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func FetchHandler(client *http.Client, check TargetCheck) http.HandlerFunc {
	return FetchHandlerWithOptions(FetchOptions{Client: client, Check: check})
}

func FetchHandlerWithOptions(options FetchOptions) http.HandlerFunc {
	client := options.Client
	if client == nil {
		client = DefaultHTTPClient()
	}
	sessions := options.Sessions
	if sessions == nil {
		sessions = NewSessionStore(2 * time.Hour)
	}
	maxBodyBytes := options.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = ProxyMaxBodyBytes()
	}
	check := options.Check
	redirectCheck := options.RedirectCheck
	if redirectCheck == nil {
		redirectCheck = check
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !globallySupportedProxyMethod(r.Method) {
			writeProxyError(w, http.StatusMethodNotAllowed, "method not allowed", "")
			return
		}
		ctx, diagnostics := WithDiagnostics(r.Context())
		r = r.WithContext(ctx)
		session, err := sessions.GetOrCreate(r, w)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			httperror.Write(w, r, options.Logger, http.StatusInternalServerError, err)
			return
		}

		parsedTarget, parsedMode, _, parseErr := ParseProxyRequest(r)
		rawURL := ""
		var target *url.URL
		var result resources.TestResult
		if parseErr != nil {
			result = resources.TestResult{Allowed: false, Reason: parseErr.Error()}
		} else {
			rawURL = parsedTarget.String()
			target, result = check(r.Context(), rawURL)
		}
		diagnostics.Method = r.Method
		if target != nil {
			diagnostics.TargetHost = strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
			diagnostics.ChallengePathRequested = strings.HasPrefix(target.Path, "/_fs-ch-") || strings.HasPrefix(target.Path, "/cdn-cgi/challenge-platform/")
		} else if parsedTarget != nil {
			diagnostics.TargetHost = strings.ToLower(strings.TrimSuffix(parsedTarget.Hostname(), "."))
		}
		diagnostics.ProxyURLMode = parsedMode
		if diagnostics.ProxyURLMode == "" {
			diagnostics.ProxyURLMode = ProxyURLMode()
		}
		diagnostics.ResourceID = result.ResourceID
		diagnostics.MatchedDomain = result.RuleHost
		diagnostics.DomainBehavior = result.Behavior
		diagnostics.DomainRole = result.Role
		diagnostics.AnonymousRuleMatched = result.AnonymousRuleMatched
		diagnostics.AnonymousRulePattern = result.AnonymousRulePattern
		diagnostics.JavaScriptTextRewriteEnabled = result.JavaScriptTextRewriteEnabled
		if !result.Allowed && result.SafetyReason != "" {
			diagnostics.Type = "proxy_target_blocked"
			diagnostics.Reason = result.SafetyReason
		}
		defer func() {
			if diagnostics.RemovedCSPMetaCount > 0 {
				options.Diagnostics.Add(Diagnostics{
					Type: "response_meta_modified", Action: "removed_for_proxy_compatibility",
					TS: diagnostics.TS, TargetHost: diagnostics.TargetHost, ResourceID: diagnostics.ResourceID,
					ContentType: diagnostics.ContentType, RemovedCSPMetaCount: diagnostics.RemovedCSPMetaCount,
					CSPRemoved: true,
				})
			}
			options.Diagnostics.Add(*diagnostics)
		}()
		setAccessLogMetadata(r, rawURL, result)
		if result.InternalError != nil {
			httperror.Write(w, r, options.Logger, http.StatusInternalServerError, result.InternalError)
			return
		}
		if !result.Allowed {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "target URL is not allowed",
				"allowed": result.Allowed,
				"reason":  result.Reason,
			})
			return
		}
		diagnostics.MethodAllowed = resources.MethodAllowed(result, r.Method)
		if !diagnostics.MethodAllowed {
			writeProxyError(w, http.StatusMethodNotAllowed, "method not allowed", "")
			return
		}
		if parsedMode == ProxyURLModePath && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			prefix := PublicProxyPath + "/https/" + parsedTarget.Host
			if r.URL.Path == prefix+prefix || strings.HasPrefix(r.URL.Path, prefix+prefix+"/") {
				http.Redirect(w, r, BuildProxyURL(parsedTarget), http.StatusFound)
				return
			}
		}

		body, contentLength, ok := prepareUpstreamBody(w, r, maxBodyBytes, diagnostics)
		if !ok {
			return
		}
		upstreamReq, err := http.NewRequestWithContext(WithAuthorizedLiteralTarget(r.Context(), target), r.Method, target.String(), body)
		if err != nil {
			httperror.Write(w, r, options.Logger, http.StatusBadGateway, fmt.Errorf("create upstream request: %w", err))
			return
		}
		if contentLength >= 0 {
			upstreamReq.ContentLength = contentLength
		}
		copySafeRequestHeaders(upstreamReq, r, target, result.RequestHeaderRules)
		// Keep the transport from implicitly decompressing binary responses.
		upstreamReq.Header.Set("Accept-Encoding", "identity")
		diagnostics.HeaderRulesApplied = len(resources.RequestHeaderRemovals(result.RequestHeaderRules))
		if methodMayCarryBody(r.Method) {
			diagnostics.ProxiedPostCount = 1
		}

		sessionClient := clientWithJar(client, session.Jar)
		upstreamCookiesSent := len(session.Jar.Cookies(target))
		resp, err := sessionClient.Do(upstreamReq)
		if err != nil {
			diagnostics.Type, diagnostics.Reason = UpstreamErrorFailure(err)
			if IsMalformedRedirectError(err) {
				diagnostics.Type = "unsupported_redirect"
				diagnostics.Reason = "invalid_location"
				diagnostics.RedirectBlockReason = "invalid_location"
				httperror.Write(w, r, options.Logger, http.StatusBadGateway, fmt.Errorf("upstream redirect location is invalid"))
				return
			}
			if reason := SafetyReason(err); reason != "" {
				diagnostics.Type = "proxy_target_blocked"
				diagnostics.Reason = reason
			}
			httperror.Write(w, r, options.Logger, http.StatusBadGateway, fmt.Errorf("fetch upstream failed: %s", diagnostics.Reason))
			return
		}
		defer resp.Body.Close()
		upstreamCookiesReceived := len(resp.Cookies())
		if options.DebugHeaders {
			w.Header().Set("X-Odo-Proxy-Session", "true")
			w.Header().Set("X-Odo-Proxy-Session-Created", boolString(session.Created))
			w.Header().Set("X-Odo-Upstream-Cookies-Sent", strconv.Itoa(upstreamCookiesSent))
			w.Header().Set("X-Odo-Upstream-Cookies-Stored", strconv.Itoa(upstreamCookiesReceived))
			if recoveredFromReferer(r) {
				w.Header().Set("X-Odo-Recovered-From-Referer", "true")
				if action := recoveryAction(r); action != "" {
					w.Header().Set("X-Odo-Recovery-Action", RecoveryActionHeader(action))
				}
				if target != nil {
					w.Header().Set("X-Odo-Target-Host", strings.ToLower(strings.TrimSuffix(target.Hostname(), ".")))
				}
			}
		}

		if metadata := accesslog.MetadataFrom(r.Context()); metadata != nil {
			metadata.UpstreamStatus = resp.StatusCode
		}
		diagnostics.UpstreamStatus = resp.StatusCode
		if kind, reason := UpstreamResponseFailure(resp.StatusCode, resp.Header, r.Header.Get("Sec-Fetch-Dest")); kind != "" {
			diagnostics.Type, diagnostics.Reason = kind, reason
		}
		recordResponsePolicy(options.Diagnostics, diagnostics, resp.Header)
		defer func() { recordFrameContent(options.Diagnostics, diagnostics, r, resp.Header, w.Header()) }()
		if isJavaScriptContentType(resp.Header.Get("Content-Type")) || scriptPathKind(target.Path) != "other" || strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "script") {
			defer func() { recordScriptAsset(options.Diagnostics, diagnostics, target.Path, resp.Header, w.Header()) }()
		}

		if isRedirect(resp.StatusCode) {
			handleRedirect(w, r, target, resp, redirectCheck, options.Logger)
			return
		}

		copySafeResponseHeaders(w.Header(), resp.Header)
		applyContentTypeFallback(w.Header(), target)
		if diagnosticContentType(w.Header().Get("Content-Type")) == "application/octet-stream" &&
			scriptPathKind(target.Path) != "other" && result.JavaScriptTextRewriteEnabled {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		}
		contentType := w.Header().Get("Content-Type")
		if r.Method != http.MethodHead && resp.StatusCode != http.StatusPartialContent &&
			resp.Header.Get("Content-Encoding") == "" && isTransformable(contentType) {
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				diagnostics.Type, diagnostics.Reason = "rewrite_failure", "upstream_body_read_failed"
				httperror.Write(w, r, options.Logger, http.StatusBadGateway, fmt.Errorf("read upstream response failed"))
				return
			}
			transformed := transformBody(r.Context(), string(body), contentType, target, check, result)
			w.WriteHeader(resp.StatusCode)
			_, _ = io.WriteString(w, transformed)
			return
		}
		// These describe the original bytes and are safe only on the streaming path.
		for _, name := range []string{"Content-Length", "Content-Encoding", "Accept-Ranges", "Content-Range"} {
			for _, value := range resp.Header.Values(name) {
				w.Header().Add(name, value)
			}
		}
		if diagnosticContentType(w.Header().Get("Content-Type")) == "application/pdf" || strings.HasSuffix(strings.ToLower(target.Path), ".pdf") {
			recordPDFResponse(options.Diagnostics, diagnostics, r, resp.Header, w.Header())
		}
		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			if _, err := io.Copy(w, resp.Body); err != nil {
				diagnostics.Type, diagnostics.Reason = "upstream_transport_failure", "response_stream_failed"
			}
		}
	}
}

func WithRecoveredFromReferer(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), recoveredContextKey, true))
}

func WithRecoveryAction(r *http.Request, action string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), recoveryActionContextKey, action))
}

func recoveredFromReferer(r *http.Request) bool {
	value, _ := r.Context().Value(recoveredContextKey).(bool)
	return value
}

func recoveryAction(r *http.Request) string {
	value, _ := r.Context().Value(recoveryActionContextKey).(string)
	return value
}

func RecoveryActionHeader(action string) string {
	return strings.ReplaceAll(action, "_", "-")
}

func ProxyMaxBodyBytes() int64 {
	raw := strings.TrimSpace(os.Getenv("APP_PROXY_MAX_BODY_BYTES"))
	if raw == "" {
		return DefaultProxyMaxBodyBytes
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 {
		return DefaultProxyMaxBodyBytes
	}
	return value
}

func clientWithJar(base *http.Client, jar http.CookieJar) *http.Client {
	clone := *base
	clone.Jar = jar
	clone.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &clone
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func globallySupportedProxyMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodOptions, http.MethodDelete:
		return true
	default:
		return false
	}
}

func methodMayCarryBody(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func writeProxyError(w http.ResponseWriter, status int, errText, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]string{"error": errText}
	if reason != "" {
		body["reason"] = reason
	}
	_ = json.NewEncoder(w).Encode(body)
}

func prepareUpstreamBody(w http.ResponseWriter, r *http.Request, maxBodyBytes int64, diagnostics *Diagnostics) (io.Reader, int64, bool) {
	if !methodMayCarryBody(r.Method) {
		return nil, -1, true
	}
	if r.ContentLength > maxBodyBytes {
		diagnostics.RequestBodyLimited = true
		writeProxyError(w, http.StatusRequestEntityTooLarge, "request body too large", "")
		return nil, -1, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		writeProxyError(w, http.StatusBadRequest, "request body read failed", "")
		return nil, -1, false
	}
	if int64(len(body)) > maxBodyBytes {
		diagnostics.RequestBodyLimited = true
		writeProxyError(w, http.StatusRequestEntityTooLarge, "request body too large", "")
		return nil, -1, false
	}
	return bytes.NewReader(body), int64(len(body)), true
}

func copySafeRequestHeaders(dst *http.Request, src *http.Request, target *url.URL, rules []resources.RequestHeaderRule) {
	for _, name := range []string{"Accept", "Accept-Language", "User-Agent", "Range", "If-Range"} {
		if values := src.Header.Values(name); len(values) > 0 {
			for _, value := range values {
				dst.Header.Add(name, value)
			}
		}
	}
	if methodMayCarryBody(src.Method) {
		if contentType := src.Header.Get("Content-Type"); contentType != "" {
			dst.Header.Set("Content-Type", contentType)
		}
		if target != nil && target.Scheme == "https" {
			dst.Header.Set("Referer", target.String())
			dst.Header.Set("Origin", target.Scheme+"://"+target.Host)
		}
	}
	for _, name := range resources.RequestHeaderRemovals(rules) {
		dst.Header.Del(name)
	}
}

func copySafeResponseHeaders(dst, src http.Header) {
	// Explicit MVP policy: suppress both CSP headers for every vendor response
	// type (including non-HTML and HEAD). recordResponsePolicy reports this
	// allowlist decision without logging the header values. Odo app headers are
	// handled separately by the API layer.
	for _, name := range []string{"Content-Type", "Content-Disposition", "Cache-Control", "Last-Modified", "ETag", "Expires"} {
		if values := src.Values(name); len(values) > 0 {
			for _, value := range values {
				dst.Add(name, value)
			}
		}
	}
}

func applyContentTypeFallback(headers http.Header, target *url.URL) {
	if headers.Get("Content-Type") != "" || target == nil {
		return
	}
	path := strings.ToLower(target.EscapedPath())
	switch {
	case strings.HasSuffix(path, ".pdf"):
		headers.Set("Content-Type", "application/pdf")
	case strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".mjs"):
		headers.Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(path, ".json") || strings.Contains(path, "/manifest"):
		headers.Set("Content-Type", "application/json; charset=utf-8")
	case strings.HasSuffix(path, ".css"):
		headers.Set("Content-Type", "text/css; charset=utf-8")
	}
}

func isTransformable(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "text/html", "text/css", "application/javascript", "text/javascript", "application/x-javascript", "application/json", "application/xml", "text/xml":
		return true
	}
	return false
}

func isJavaScriptContentType(contentType string) bool {
	switch diagnosticContentType(contentType) {
	case "application/javascript", "text/javascript", "application/x-javascript":
		return true
	}
	return false
}

func transformBody(ctx context.Context, body, contentType string, base *url.URL, check TargetCheck, result resources.TestResult) string {
	contentType = strings.ToLower(contentType)
	if strings.Contains(contentType, "text/css") {
		body = RewriteCSS(ctx, body, base, check)
		return ApplyContentRewriteRules(ctx, body, contentType, base, result)
	}
	if strings.Contains(contentType, "text/html") {
		transformed := RewriteHTML(ctx, body, base, check)
		// Resource rules apply to vendor content, never the injected Odo shim.
		transformed = ApplyContentRewriteRules(ctx, transformed, contentType, base, result)
		if InjectJSShimEnabled() {
			targetOrigin := base.Scheme + "://" + base.Host
			var injected bool
			transformed, injected = InjectJSShim(transformed, targetOrigin, base.String())
			if diagnostics := DiagnosticsFrom(ctx); diagnostics != nil {
				diagnostics.JSShimInjected = injected
				diagnostics.JSFetchShimEnabled = injected
				diagnostics.JSXHRShimEnabled = injected
			}
		}
		return transformed
	}
	return ApplyContentRewriteRules(ctx, body, contentType, base, result)
}

func isRedirect(status int) bool {
	return status == http.StatusMovedPermanently ||
		status == http.StatusFound ||
		status == http.StatusSeeOther ||
		status == http.StatusTemporaryRedirect ||
		status == http.StatusPermanentRedirect
}

func handleRedirect(w http.ResponseWriter, r *http.Request, target *url.URL, resp *http.Response, check TargetCheck, logger *slog.Logger) {
	unsupported := func(reason string) {
		if diagnostics := DiagnosticsFrom(r.Context()); diagnostics != nil {
			diagnostics.Type = "unsupported_redirect"
			diagnostics.Reason = reason
			diagnostics.RedirectBlockReason = reason
		}
	}
	location := strings.TrimSpace(resp.Header.Get("Location"))
	if location == "" {
		unsupported("missing_location")
		httperror.Write(w, r, logger, http.StatusBadGateway, fmt.Errorf("upstream redirect missing location"))
		return
	}
	if len(resp.Header.Values("Location")) != 1 {
		unsupported("multiple_locations")
		httperror.Write(w, r, logger, http.StatusBadGateway, fmt.Errorf("upstream redirect has multiple locations"))
		return
	}
	parsed, err := url.Parse(location)
	if err != nil {
		unsupported("invalid_location")
		httperror.Write(w, r, logger, http.StatusBadGateway, fmt.Errorf("upstream redirect location is invalid"))
		return
	}
	resolved := target.ResolveReference(parsed)
	nextTarget, result := check(r.Context(), resolved.String())
	if result.InternalError != nil {
		httperror.Write(w, r, logger, http.StatusInternalServerError, result.InternalError)
		return
	}
	if !result.Allowed || nextTarget == nil {
		if diagnostics := DiagnosticsFrom(r.Context()); diagnostics != nil {
			diagnostics.Type = "proxy_target_blocked"
			diagnostics.Reason = "redirect_to_blocked_target"
			diagnostics.RedirectTargetHost = strings.ToLower(strings.TrimSuffix(resolved.Hostname(), "."))
			// Never copy a rule's arbitrary reason or the signed redirect URL.
			diagnostics.RedirectBlockReason = "target_not_allowed"
			switch {
			case result.SafetyReason != "":
				diagnostics.RedirectBlockReason = "target_safety_check_failed"
			case result.Blocked || result.Action == "block":
				diagnostics.RedirectBlockReason = "explicitly_blocked"
			case result.Reason == "not_proxyable":
				diagnostics.RedirectBlockReason = "not_proxyable"
			case result.Reason == "no active resource domain rule matched":
				diagnostics.RedirectBlockReason = "no_matching_domain_rule"
			}
		}
		httperror.Write(w, r, logger, http.StatusBadGateway, fmt.Errorf("upstream redirect target is not allowed"))
		return
	}
	method := RedirectMethod(r.Method, resp.StatusCode)
	if !resources.MethodAllowed(result, method) || (ExternalRedirectAllowed(result) && method != http.MethodGet && method != http.MethodHead) {
		unsupported("redirect_method_not_supported")
		httperror.Write(w, r, logger, http.StatusBadGateway, fmt.Errorf("upstream redirect method is not supported"))
		return
	}
	location = BuildProxyURL(nextTarget)
	if ExternalRedirectAllowed(result) {
		location = nextTarget.String()
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if diagnostics := DiagnosticsFrom(r.Context()); diagnostics != nil {
		if ExternalRedirectAllowed(result) {
			diagnostics.Action = "external_redirect"
		} else {
			diagnostics.RewrittenRedirectCount++
		}
		diagnostics.RedirectedAfterPost = r.Method == http.MethodPost
	}
	w.Header().Set("Location", location)
	w.WriteHeader(resp.StatusCode)
}

func setAccessLogMetadata(r *http.Request, rawURL string, result resources.TestResult) {
	metadata := accesslog.MetadataFrom(r.Context())
	if metadata == nil {
		return
	}
	if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		metadata.TargetHost = strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	}
	metadata.ResourceID = result.ResourceID
	if result.Allowed {
		metadata.Decision = "allowed"
	} else {
		metadata.Decision = "denied"
		metadata.DenialReason = result.Reason
	}
	if result.Matched != nil {
		metadata.RuleHost = result.Matched.Host
		metadata.RuleMatch = result.Matched.Match
	}
}

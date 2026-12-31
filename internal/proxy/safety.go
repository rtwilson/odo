package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"example.org/odo/internal/resources"
)

const (
	SafetyReasonInvalidScheme = "invalid_scheme"
	SafetyReasonPrivateIP     = "private_ip"
	SafetyReasonLoopbackIP    = "loopback_ip"
	SafetyReasonUnsafeIP      = "unsafe_ip"
	SafetyReasonDNSProtection = "dns_rebinding_protection"
)

type SafetyError struct {
	Reason string
	Text   string
}

func (e *SafetyError) Error() string { return e.Text }

func safetyError(reason, text string) error {
	return &SafetyError{Reason: reason, Text: text}
}

func SafetyReason(err error) string {
	var target *SafetyError
	if errors.As(err, &target) {
		return target.Reason
	}
	return ""
}

type IPLookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

var (
	errMalformedTargetURL = errors.New("target URL is malformed")
	errUnsafeTargetURL    = errors.New("target URL is not allowed")
	errTargetUnresolved   = errors.New("target hostname could not be resolved")
	errTargetNoAddresses  = errors.New("target hostname did not resolve")
)

// IsTargetResolutionError reports whether ValidateTargetURL failed because DNS
// gave no usable answer (as opposed to a malformed or unsafe destination).
func IsTargetResolutionError(err error) bool {
	return errors.Is(err, errTargetUnresolved) || errors.Is(err, errTargetNoAddresses)
}

func NormalizeAndValidateTargetURL(raw string) (*url.URL, error) {
	return NormalizeAndValidateTargetURLWithHTTP(raw, resources.HTTPUpstreamAllowed())
}

// WithHTTP separates a caller's explicit transport permission from URL/IP safety.
// Passing true does not grant resource, authentication or network permission.
func NormalizeAndValidateTargetURLWithHTTP(raw string, allowHTTP bool) (*url.URL, error) {
	return normalizeTargetURL(raw, allowHTTP, false)
}

// NormalizeResourceTargetURL admits literal syntax; callers must still authorize
// the exact resource rule before launching or contacting this destination.
func NormalizeResourceTargetURL(raw string, allowHTTP bool) (*url.URL, error) {
	return normalizeTargetURL(raw, allowHTTP, true)
}

func normalizeTargetURL(raw string, allowHTTP, allowLiteral bool) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errMalformedTargetURL
	}
	if parsed.User != nil {
		return nil, errors.New("target URL must not include userinfo")
	}
	if parsed.Fragment != "" {
		return nil, errors.New("target URL must not include a fragment")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return nil, errMalformedTargetURL
	}
	if allowDevelopmentLocalHTTP(parsed) {
		return parsed, nil
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && allowHTTP) {
		return nil, safetyError(SafetyReasonInvalidScheme, "target URL must use HTTPS")
	}
	defaultPort := "443"
	if parsed.Scheme == "http" {
		defaultPort = "80"
	}
	port := parsed.Port()
	if port != "" && port != defaultPort {
		return nil, errors.New("target URL must not use a non-default port")
	}

	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	if host == "" {
		return nil, errMalformedTargetURL
	}
	if strings.Contains(host, "/") {
		return nil, errors.New("target hostname must not contain path slashes")
	}
	if strings.Contains(host, "*") {
		return nil, errors.New("target hostname must not contain wildcards")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowLiteral || !resources.IsResourceIP(ip) {
			return nil, safetyError(classifyUnsafeIP(ip), "target IP address is not permitted")
		}
		host = ip.String()
	}
	if strings.Contains(host, "%") {
		return nil, errUnsafeTargetURL
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil, errors.New("target hostname must not be localhost")
	}
	if host == "local" || strings.HasSuffix(host, ".local") {
		return nil, errors.New("target hostname must not use .local")
	}
	if host == "internal" || strings.HasSuffix(host, ".internal") {
		return nil, errors.New("target hostname must not use .internal")
	}

	parsed.Host = resources.URLHost(host)
	if port != "" {
		parsed.Host = net.JoinHostPort(host, port)
	}
	return parsed, nil
}

func allowDevelopmentLocalHTTP(parsed *url.URL) bool {
	if parsed == nil || parsed.Scheme != "http" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV"))) != "development" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(os.Getenv("APP_PROXY_ALLOW_LOCAL_HTTP"))) != "true" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func ValidateTargetURL(ctx context.Context, raw string, lookup IPLookupFunc) (*url.URL, error) {
	return ValidateTargetURLWithHTTP(ctx, raw, lookup, resources.HTTPUpstreamAllowed())
}

func ValidateTargetURLWithHTTP(ctx context.Context, raw string, lookup IPLookupFunc, allowHTTP bool) (*url.URL, error) {
	return validateTargetURL(ctx, raw, lookup, allowHTTP, false)
}

// ValidateResourceTargetURL retains DNS protections while admitting exact IP
// syntax for subsequent resource authorization.
func ValidateResourceTargetURL(ctx context.Context, raw string, lookup IPLookupFunc, allowHTTP bool) (*url.URL, error) {
	return validateTargetURL(ctx, raw, lookup, allowHTTP, true)
}

func validateTargetURL(ctx context.Context, raw string, lookup IPLookupFunc, allowHTTP, allowLiteral bool) (*url.URL, error) {
	parsed, err := normalizeTargetURL(raw, allowHTTP, allowLiteral)
	if err != nil {
		return nil, err
	}
	if allowDevelopmentLocalHTTP(parsed) {
		return parsed, nil
	}
	if allowLiteral && net.ParseIP(parsed.Hostname()) != nil {
		return parsed, nil
	}
	if lookup == nil {
		return parsed, nil
	}
	addrs, err := lookup(ctx, parsed.Hostname())
	if err != nil {
		return nil, errTargetUnresolved
	}
	if len(addrs) == 0 {
		return nil, errTargetNoAddresses
	}
	for _, addr := range addrs {
		if !isSafeResolvedIP(addr.IP) {
			return nil, safetyError(classifyUnsafeIP(addr.IP), "hostname resolves to private IP")
		}
	}
	return parsed, nil
}

type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

func SafeDialContext(lookup IPLookupFunc) DialContextFunc {
	dialer := &net.Dialer{}
	return safeDialContext(lookup, dialer.DialContext)
}

func safeDialContext(lookup IPLookupFunc, dial DialContextFunc) DialContextFunc {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, safetyError(SafetyReasonDNSProtection, "outbound address is invalid")
		}
		if ip := net.ParseIP(host); ip != nil {
			if !isSafeResolvedIP(ip) && !(ctx.Value(authorizedLiteralKey{}) == ip.String() && resources.IsResourceIP(ip)) {
				return nil, safetyError(classifyUnsafeIP(ip), "outbound address is unsafe")
			}
			return dial(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		addrs, err := lookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, safetyError(SafetyReasonDNSProtection, "outbound hostname could not be safely resolved")
		}
		for _, addr := range addrs {
			if !isSafeResolvedIP(addr.IP) {
				return nil, safetyError(classifyUnsafeIP(addr.IP), "outbound hostname resolved to an unsafe IP address")
			}
		}
		var lastErr error
		for _, addr := range addrs {
			conn, err := dial(ctx, network, net.JoinHostPort(addr.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("connect to validated target: %w", lastErr)
	}
}

func classifyUnsafeIP(ip net.IP) string {
	if ip == nil {
		return SafetyReasonUnsafeIP
	}
	if ip.IsLoopback() {
		return SafetyReasonLoopbackIP
	}
	if ip.IsPrivate() {
		return SafetyReasonPrivateIP
	}
	return SafetyReasonUnsafeIP
}

func isSafeResolvedIP(ip net.IP) bool { return resources.IsPublicUpstreamIP(ip) }

// The exact literal is attached only after live resource/session authorization.
// It never permits DNS answers, other literals, or forbidden address classes.
type authorizedLiteralKey struct{}

func WithAuthorizedLiteralTarget(ctx context.Context, target *url.URL) context.Context {
	if target != nil {
		if ip := net.ParseIP(target.Hostname()); resources.IsResourceIP(ip) {
			return context.WithValue(ctx, authorizedLiteralKey{}, ip.String())
		}
	}
	return ctx
}

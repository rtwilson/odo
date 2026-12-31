package proxy

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"

	"example.org/odo/internal/resources"
)

const (
	PublicProxyPath = "/odo"

	ProxyURLModePath        = "path"
	ProxyURLModeQuery       = "query"
	ProxyURLModeDual        = "dual"
	ProxyURLModeVirtualHost = "virtual_host"
)

type URLStrategy interface {
	BuildProxyURL(target *url.URL) string
	ParseProxyRequest(r *http.Request) (*url.URL, string, bool, error)
}

// URLRoutingContext selects proxy URL output independently of process settings.
// Parsing still accepts both path and query URLs for compatibility. This context
// does not authorize targets or enable virtual-host routing.
type URLRoutingContext struct {
	Mode string
}

var _ URLStrategy = URLRoutingContext{}

func routingContextFromEnv() URLRoutingContext {
	return URLRoutingContext{Mode: ProxyURLMode()}
}

func ProxyURLMode() string {
	return NormalizeProxyURLMode(os.Getenv("APP_PROXY_URL_MODE"))
}

func NormalizeProxyURLMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ProxyURLModePath:
		return ProxyURLModePath
	case ProxyURLModeQuery:
		return ProxyURLModeQuery
	case ProxyURLModeDual:
		return ProxyURLModeDual
	case ProxyURLModeVirtualHost:
		// Path-form URLs remain the legacy bookmark shape; with virtual-host
		// routing on they are redirected to launch rather than served.
		return ProxyURLModePath
	default:
		return ProxyURLModePath
	}
}

func ProxyURLModeWarning(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	default:
		// virtual_host is served by the API's virtual-host runtime; legacy
		// path/query URLs are then redirected to launch, never served.
		return ""
	}
}

func BuildProxyURL(target *url.URL) string {
	return routingContextFromEnv().BuildProxyURL(target)
}

func BuildProxyURLWithMode(target *url.URL, mode string) string {
	return (URLRoutingContext{Mode: mode}).BuildProxyURL(target)
}

func (routing URLRoutingContext) BuildProxyURL(target *url.URL) string {
	if target == nil {
		return PublicProxyPath
	}
	target = normalizeProxyTarget(target)
	switch NormalizeProxyURLMode(routing.Mode) {
	case ProxyURLModeQuery:
		return PublicProxyPath + "?url=" + url.QueryEscape(target.String())
	default:
		return buildPathProxyURL(target)
	}
}

// Vendor code can combine its origin with an already-proxied path. Both
// incoming requests and generated links need the same vendor target.
func normalizeProxyTarget(target *url.URL) *url.URL {
	if target.Scheme != "https" && target.Scheme != "http" {
		return target
	}
	clean := *target
	prefix := PublicProxyPath + "/" + target.Scheme + "/" + target.Host
	for clean.Path == prefix || strings.HasPrefix(clean.Path, prefix+"/") {
		clean.Path = strings.TrimPrefix(clean.Path, prefix)
		if clean.Path == "" {
			clean.Path = "/"
		}
		if strings.HasPrefix(clean.RawPath, prefix+"/") {
			clean.RawPath = strings.TrimPrefix(clean.RawPath, prefix)
		} else {
			clean.RawPath = ""
		}
	}
	return &clean
}

// BuildProxyURLPrefix returns the path prefix that precedes a target host in a
// path-mode proxy URL. Prefix templates cannot safely represent query mode,
// where the complete target URL must be encoded as one query value.
func BuildProxyURLPrefix(scheme, mode string) (string, error) {
	return buildProxyURLPrefixWithHTTP(scheme, mode, resources.HTTPUpstreamAllowed())
}

func buildProxyURLPrefixWithHTTP(scheme, mode string, allowHTTP bool) (string, error) {
	if scheme != "https" && !(scheme == "http" && allowHTTP) {
		return "", errors.New("proxy URL prefix scheme must be http or https")
	}
	if NormalizeProxyURLMode(mode) == ProxyURLModeQuery {
		return "", errors.New("proxy URL prefix templates are not supported in query mode")
	}
	target := &url.URL{Scheme: scheme, Host: "odo-template.invalid", Path: "/"}
	built := BuildProxyURLWithMode(target, mode)
	wantSuffix := target.Host + "/"
	if !strings.HasSuffix(built, wantSuffix) {
		return "", errors.New("proxy URL strategy cannot produce a safe prefix for this scheme")
	}
	prefix := strings.TrimSuffix(built, wantSuffix)
	if !strings.HasSuffix(prefix, "/"+scheme+"/") {
		return "", errors.New("proxy URL strategy does not preserve the requested scheme")
	}
	return prefix, nil
}

func ParseProxyRequest(r *http.Request) (*url.URL, string, bool, error) {
	return routingContextFromEnv().ParseProxyRequest(r)
}

func (URLRoutingContext) ParseProxyRequest(r *http.Request) (*url.URL, string, bool, error) {
	if r == nil || r.URL == nil {
		return nil, "", false, errors.New("proxy request is invalid")
	}
	// Only query-form entry points use url as the proxy envelope. On a
	// path-form request every query parameter belongs to the vendor.
	queryForm := r.URL.Path == PublicProxyPath || r.URL.Path == PublicProxyPath+"/" || r.URL.Path == "/p"
	if queryForm {
		if raw := strings.TrimSpace(r.URL.Query().Get("url")); raw != "" {
			target, err := url.Parse(raw)
			if err != nil {
				return nil, ProxyURLModeQuery, true, errors.New("target URL is invalid")
			}
			return normalizeProxyTarget(target), ProxyURLModeQuery, true, nil
		}
	}

	rest := strings.TrimPrefix(r.URL.Path, PublicProxyPath)
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		return nil, "", false, errors.New("target URL is required")
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 {
		return nil, ProxyURLModePath, true, errors.New("proxy path is invalid")
	}
	if strings.ToLower(parts[0]) != "https" && strings.ToLower(parts[0]) != "http" {
		return nil, ProxyURLModePath, true, errors.New("only HTTPS proxy paths are supported")
	}
	host := strings.TrimSpace(parts[1])
	if host == "" {
		return nil, ProxyURLModePath, true, errors.New("target host is required")
	}
	targetPath := "/"
	if len(parts) == 3 {
		targetPath += parts[2]
	}
	target := &url.URL{
		Scheme:     strings.ToLower(parts[0]),
		Host:       host,
		Path:       targetPath,
		RawQuery:   r.URL.RawQuery,
		ForceQuery: r.URL.ForceQuery,
	}
	// Preserve escaped slashes and other path data when canonicalizing a link.
	if escaped := r.URL.EscapedPath(); strings.HasPrefix(escaped, PublicProxyPath+"/"+target.Scheme+"/"+host) {
		target.RawPath = strings.TrimPrefix(escaped, PublicProxyPath+"/"+target.Scheme+"/"+host)
	}
	return normalizeProxyTarget(target), ProxyURLModePath, true, nil
}

func buildPathProxyURL(target *url.URL) string {
	path := target.EscapedPath()
	if path == "" {
		path = "/"
	}
	proxyURL := PublicProxyPath + "/" + target.Scheme + "/" + target.Host + path
	if target.RawQuery != "" || target.ForceQuery {
		proxyURL += "?" + target.RawQuery
	}
	return proxyURL
}

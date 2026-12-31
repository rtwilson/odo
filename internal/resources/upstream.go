package resources

import (
	"os"
	"strings"
)

// HTTPUpstreamAllowed is an explicit operator opt-in. Unknown values fail closed.
// It changes upstream transport only, not browser/session security or IP policy.
func HTTPUpstreamAllowed() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("APP_PROXY_ALLOW_HTTP")), "true")
}

// HTTPUpstreamAllowed resolves a resource's tri-state override without changing
// the system default for other resources or resource-source downloads.
func (r Resource) HTTPUpstreamAllowed() bool {
	if r.AllowHTTPUpstream != nil {
		return *r.AllowHTTPUpstream
	}
	return HTTPUpstreamAllowed()
}

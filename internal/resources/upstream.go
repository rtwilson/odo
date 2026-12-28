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

func UpstreamSchemeAllowed(scheme string) bool {
	return scheme == "https" || scheme == "http" && HTTPUpstreamAllowed()
}

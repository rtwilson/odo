package proxy

import (
	"example.org/odo/internal/resources"
	"net/http"
)

// RedirectMethod models the browser redirect method without fetching the hop.
// 307/308 retain the method and body; 303 keeps HEAD but otherwise uses GET.
func RedirectMethod(method string, status int) string {
	if status == http.StatusSeeOther && method != http.MethodHead ||
		(status == http.StatusMovedPermanently || status == http.StatusFound) && method == http.MethodPost {
		return http.MethodGet
	}
	return method
}

func ExternalRedirectAllowed(result resources.TestResult) bool {
	return result.Allowed && result.Action == "allow" && (result.Behavior == "external_allow" || result.Behavior == "redirect_only")
}

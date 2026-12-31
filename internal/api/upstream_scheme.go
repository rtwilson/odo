package api

import (
	"errors"
	"net"
	"net/url"
	"strings"

	"example.org/odo/internal/resources"
)

// Virtual hosts do not encode the upstream scheme. Select it from the winning
// resource's explicit entry URLs for this host; otherwise retain HTTPS. Never
// switch protocols in response to a failed connection or browser input.
func (h *handoffSecurity) upstreamScheme(host string) (string, error) {
	items, err := h.resourceItems()
	if err != nil {
		if h.cookies != nil {
			h.cookies.jars.InvalidatePolicies()
		}
		return "", err
	}
	return upstreamSchemeFromResources(host, items)
}

func upstreamSchemeFromResources(host string, items []resources.Resource) (string, error) {
	result := resources.TestURL("https://"+resources.URLHost(host)+"/", items)
	if !result.Allowed || result.Action != "proxy" {
		return "https", nil
	}
	scheme := ""
	for _, item := range items {
		if item.ID != result.ResourceID {
			continue
		}
		for _, raw := range item.EntryURLs {
			entry, err := url.Parse(raw)
			if err != nil {
				continue
			}
			entryHost := strings.TrimSuffix(entry.Hostname(), ".")
			if ip := net.ParseIP(entryHost); ip != nil {
				entryHost = ip.String()
			}
			if !strings.EqualFold(entryHost, host) {
				continue
			}
			if scheme != "" && scheme != entry.Scheme {
				return "", errors.New("conflicting upstream schemes for virtual host")
			}
			scheme = entry.Scheme
		}
	}
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "https" && !(scheme == "http" && result.AllowHTTPUpstream) {
		return "", errHandoffDenied
	}
	return scheme, nil
}

// HTTP entries use a scheme-qualified key so HTTPS links cannot be silently
// downgraded when rewritten onto an HTTP-backed virtual host.
func upstreamRewriteKey(scheme, host string) string {
	if scheme == "http" {
		return "http://" + strings.ToLower(host)
	}
	return strings.ToLower(host)
}

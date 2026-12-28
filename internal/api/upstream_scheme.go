package api

import (
	"errors"
	"net/url"
	"strings"

	"example.org/odo/internal/resources"
)

// Virtual hosts do not encode the upstream scheme. Select it from the winning
// resource's explicit entry URLs for this host; otherwise retain HTTPS. Never
// switch protocols in response to a failed connection or browser input.
func (h *handoffSecurity) upstreamScheme(host string) (string, error) {
	if !resources.HTTPUpstreamAllowed() {
		return "https", nil
	}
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
	if !resources.HTTPUpstreamAllowed() {
		return "https", nil
	}
	result := resources.TestURL("https://"+host+"/", items)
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
			if err != nil || !strings.EqualFold(strings.TrimSuffix(entry.Hostname(), "."), host) {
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
	if !resources.UpstreamSchemeAllowed(scheme) {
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

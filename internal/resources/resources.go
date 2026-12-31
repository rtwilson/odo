package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

type Resource struct {
	ID                  string               `json:"id"`
	Name                string               `json:"name,omitempty"`
	Title               string               `json:"title,omitempty"`
	Status              string               `json:"status"`
	AllowHTTPUpstream   *bool                `json:"allow_http_upstream,omitempty"`
	ShowInCatalog       *bool                `json:"show_in_catalog,omitempty"`
	Description         string               `json:"description,omitempty"`
	EntryURLs           []string             `json:"entry_urls,omitempty"`
	HTTPMethods         []string             `json:"http_methods,omitempty"`
	CookiePolicy        CookiePolicy         `json:"cookie_policy,omitempty"`
	RequestHeaderRules  []RequestHeaderRule  `json:"request_header_rules,omitempty"`
	AnonymousURLRules   []AnonymousURLRule   `json:"anonymous_url_rules,omitempty"`
	ContentRewriteRules []ContentRewriteRule `json:"content_rewrite_rules,omitempty"`
	Domains             []DomainRule         `json:"domains"`
	Compatibility       Compatibility        `json:"compatibility,omitempty"`
	SampleURLs          []string             `json:"sample_urls,omitempty"`
	Tags                []string             `json:"tags,omitempty"`
}

type DomainRule struct {
	Host              string `json:"host"`
	Match             string `json:"match,omitempty"`
	Role              string `json:"role,omitempty"`
	Action            string `json:"action,omitempty"`
	Reason            string `json:"reason,omitempty"`
	Behavior          string `json:"behavior,omitempty"`
	IncludeSubdomains bool   `json:"include_subdomains,omitempty"`
	Notes             string `json:"notes,omitempty"`
	RewriteJavaScript bool   `json:"rewrite_javascript,omitempty"`
}

type CookiePolicy struct {
	Enabled              bool     `json:"enabled"`
	JarScope             string   `json:"jar_scope,omitempty"`
	AllowedCookieDomains []string `json:"allowed_cookie_domains,omitempty"`
}

type RequestHeaderRule struct {
	Name   string `json:"name"`
	Action string `json:"action"`
	Phase  string `json:"phase"`
}

type Compatibility struct {
	RefererRecovery         *bool `json:"referer_recovery,omitempty"`
	JSShim                  *bool `json:"js_shim,omitempty"`
	AppDataRecovery         *bool `json:"app_data_recovery,omitempty"`
	JavaScriptTextRewriting *bool `json:"javascript_text_rewriting,omitempty"`
}

type AnonymousURLRule struct {
	Pattern  string   `json:"pattern"`
	Behavior string   `json:"behavior"`
	Methods  []string `json:"methods,omitempty"`
	Notes    string   `json:"notes,omitempty"`
}

type ContentRewriteRule struct {
	ContentTypes []string `json:"content_types"`
	Find         string   `json:"find"`
	Replace      string   `json:"replace"`
}

type TestResult struct {
	InternalError                error                `json:"-"`
	Allowed                      bool                 `json:"allowed"`
	Blocked                      bool                 `json:"blocked,omitempty"`
	Host                         string               `json:"host,omitempty"`
	ResourceID                   string               `json:"resource_id,omitempty"`
	RuleHost                     string               `json:"rule_host,omitempty"`
	RuleMatch                    string               `json:"rule_match,omitempty"`
	Role                         string               `json:"role,omitempty"`
	Action                       string               `json:"action,omitempty"`
	Behavior                     string               `json:"domain_behavior,omitempty"`
	Matched                      *DomainRule          `json:"matched_rule,omitempty"`
	Reason                       string               `json:"reason"`
	AllowHTTPUpstream            bool                 `json:"-"`
	HTTPMethods                  []string             `json:"-"`
	RequestHeaderRules           []RequestHeaderRule  `json:"-"`
	ContentRewriteRules          []ContentRewriteRule `json:"-"`
	AnonymousRuleMatched         bool                 `json:"anonymous_rule_matched,omitempty"`
	AnonymousRulePattern         string               `json:"anonymous_rule_pattern,omitempty"`
	JavaScriptTextRewriteEnabled bool                 `json:"javascript_text_rewrite_enabled,omitempty"`
	MethodAllowed                bool                 `json:"method_allowed,omitempty"`
	SafetyReason                 string               `json:"-"`
}

type ValidationResult struct {
	Valid      bool     `json:"valid"`
	Warnings   []string `json:"warnings"`
	Errors     []string `json:"errors"`
	Normalized Resource `json:"normalized"`
}

func Decode(data []byte) (Resource, error) {
	var resource Resource
	if err := json.Unmarshal(data, &resource); err != nil {
		return Resource{}, errors.New("invalid resource JSON")
	}
	return Validate(resource)
}

func DecodeAll(data []byte) (Resource, []string) {
	var resource Resource
	if err := json.Unmarshal(data, &resource); err != nil {
		return Resource{}, []string{"invalid resource JSON"}
	}
	return ValidateAll(resource)
}

func Validate(resource Resource) (Resource, error) {
	resource, errs := ValidateAll(resource)
	if len(errs) > 0 {
		return Resource{}, errors.New(errs[0])
	}
	return resource, nil
}

func ValidateAll(resource Resource) (Resource, []string) {
	resource, errs, _ := Normalize(resource)
	return resource, errs
}

func ValidateDetailed(resource Resource) ValidationResult {
	normalized, errs, warnings := Normalize(resource)
	return ValidationResult{
		Valid:      len(errs) == 0,
		Warnings:   warnings,
		Errors:     errs,
		Normalized: normalized,
	}
}

func Normalize(resource Resource) (Resource, []string, []string) {
	var errs []string
	var warnings []string
	if resource.ShowInCatalog == nil {
		visible := true
		resource.ShowInCatalog = &visible
	}

	resource.ID = strings.TrimSpace(resource.ID)
	resource.Name = strings.TrimSpace(resource.Name)
	resource.Title = strings.TrimSpace(resource.Title)
	if resource.Title == "" {
		resource.Title = resource.Name
	}
	if resource.Name == "" {
		resource.Name = resource.Title
	}
	resource.Status = strings.ToLower(strings.TrimSpace(resource.Status))
	if resource.Status == "" {
		resource.Status = "active"
	}
	if resource.Status != "active" && resource.Status != "disabled" && resource.Status != "inactive" {
		errs = append(errs, "resource status must be active or disabled")
	}

	if resource.ID == "" {
		errs = append(errs, "resource id is required")
	}
	if resource.Title == "" {
		errs = append(errs, "resource title is required")
		errs = append(errs, "resource name is required")
	}
	if len(resource.Domains) == 0 {
		errs = append(errs, "at least one domain is required")
	}
	if len(resource.EntryURLs) == 0 {
		resource.EntryURLs = append(resource.EntryURLs, resource.SampleURLs...)
	}
	if len(resource.EntryURLs) == 0 && len(resource.SampleURLs) > 0 {
		resource.EntryURLs = append(resource.EntryURLs, resource.SampleURLs...)
	}
	if len(resource.SampleURLs) == 0 {
		resource.SampleURLs = append(resource.SampleURLs, resource.EntryURLs...)
	}
	resource.Tags = normalizeTags(resource.Tags)
	legacyShape := len(resource.EntryURLs) == 0 && len(resource.SampleURLs) == 0 && resource.Title == resource.Name

	resource.HTTPMethods, errs = normalizeHTTPMethods(resource.HTTPMethods, errs)
	resource.CookiePolicy = normalizeCookiePolicy(resource.CookiePolicy)

	seenDomains := map[string]bool{}
	for i := range resource.Domains {
		resource.Domains[i].Host = normalizeHost(resource.Domains[i].Host)
		resource.Domains[i].Behavior = strings.ToLower(strings.TrimSpace(resource.Domains[i].Behavior))
		if resource.Domains[i].Behavior != "" {
			resource.Domains[i].Action = actionForBehavior(resource.Domains[i].Behavior)
			resource.Domains[i].Match = "exact"
			if resource.Domains[i].IncludeSubdomains {
				resource.Domains[i].Match = "subdomain"
			}
		}
		resource.Domains[i].Match = strings.ToLower(strings.TrimSpace(resource.Domains[i].Match))
		if resource.Domains[i].Match == "" {
			resource.Domains[i].Match = "exact"
		}
		resource.Domains[i].Role = strings.ToLower(strings.TrimSpace(resource.Domains[i].Role))
		if resource.Domains[i].Role == "" {
			resource.Domains[i].Role = "content"
		}
		resource.Domains[i].Action = strings.ToLower(strings.TrimSpace(resource.Domains[i].Action))
		if resource.Domains[i].Action == "" {
			resource.Domains[i].Action = defaultActionForRole(resource.Domains[i].Role)
		}
		if resource.Domains[i].Behavior == "" {
			resource.Domains[i].Behavior = behaviorForActionRole(resource.Domains[i].Action, resource.Domains[i].Role)
		}
		resource.Domains[i].IncludeSubdomains = resource.Domains[i].Match == "subdomain"
		resource.Domains[i].Reason = strings.TrimSpace(resource.Domains[i].Reason)
		resource.Domains[i].Notes = strings.TrimSpace(resource.Domains[i].Notes)
		key := resource.Domains[i].Host + "|" + resource.Domains[i].Match
		if seenDomains[key] {
			warnings = append(warnings, fmt.Sprintf("domains[%d] duplicates an earlier domain rule", i))
		}
		seenDomains[key] = true
		errs = append(errs, validateDomainRule(i, resource.Domains[i])...)
	}

	for i, entry := range resource.EntryURLs {
		parsed, err := url.Parse(entry)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
			errs = append(errs, fmt.Sprintf("entry_urls[%d] must be a valid HTTP or HTTPS URL", i))
		} else if parsed.Scheme == "http" {
			warnings = append(warnings, fmt.Sprintf("entry_urls[%d] uses HTTP; HTTPS is preferred", i))
		}
	}
	if len(resource.EntryURLs) == 0 && !legacyShape {
		errs = append(errs, "at least one entry_url is required")
	}
	for i := range resource.RequestHeaderRules {
		resource.RequestHeaderRules[i].Name = strings.TrimSpace(resource.RequestHeaderRules[i].Name)
		resource.RequestHeaderRules[i].Action = strings.ToLower(strings.TrimSpace(resource.RequestHeaderRules[i].Action))
		resource.RequestHeaderRules[i].Phase = strings.ToLower(strings.TrimSpace(resource.RequestHeaderRules[i].Phase))
		if resource.RequestHeaderRules[i].Phase == "" {
			resource.RequestHeaderRules[i].Phase = "request"
		}
		if resource.RequestHeaderRules[i].Name == "" {
			errs = append(errs, fmt.Sprintf("request_header_rules[%d].name is required", i))
		}
		if resource.RequestHeaderRules[i].Action != "remove" && resource.RequestHeaderRules[i].Action != "preserve" {
			errs = append(errs, fmt.Sprintf("request_header_rules[%d].action must be remove or preserve", i))
		}
		if resource.RequestHeaderRules[i].Phase != "request" && resource.RequestHeaderRules[i].Phase != "response" {
			errs = append(errs, fmt.Sprintf("request_header_rules[%d].phase must be request or response", i))
		}
	}
	for i := range resource.AnonymousURLRules {
		resource.AnonymousURLRules[i].Pattern = strings.TrimSpace(resource.AnonymousURLRules[i].Pattern)
		resource.AnonymousURLRules[i].Behavior = strings.ToLower(strings.TrimSpace(resource.AnonymousURLRules[i].Behavior))
		if resource.AnonymousURLRules[i].Behavior == "" {
			resource.AnonymousURLRules[i].Behavior = "allow_public_proxy"
		}
		resource.AnonymousURLRules[i].Notes = strings.TrimSpace(resource.AnonymousURLRules[i].Notes)
		resource.AnonymousURLRules[i].Methods, errs = normalizeAnonymousMethods(resource.AnonymousURLRules[i].Methods, errs)
		errs = append(errs, validateAnonymousURLRule(i, resource.AnonymousURLRules[i], resource)...)
	}
	for i := range resource.ContentRewriteRules {
		for j := range resource.ContentRewriteRules[i].ContentTypes {
			resource.ContentRewriteRules[i].ContentTypes[j] = strings.ToLower(strings.TrimSpace(resource.ContentRewriteRules[i].ContentTypes[j]))
		}
		errs = append(errs, validateContentRewriteRule(i, resource.ContentRewriteRules[i])...)
		warnings = append(warnings, fmt.Sprintf("content_rewrite_rules[%d] can be brittle; use narrow find/replace patterns", i))
		if containsContentType(resource.ContentRewriteRules[i].ContentTypes, "application/json") {
			warnings = append(warnings, fmt.Sprintf("content_rewrite_rules[%d] rewrites JSON; review API payload impact carefully", i))
		}
	}
	for i := range resource.AnonymousURLRules {
		if resource.AnonymousURLRules[i].Behavior == "allow_public_proxy" {
			warnings = append(warnings, fmt.Sprintf("anonymous_url_rules[%d] should be narrow and reviewed carefully", i))
		}
	}

	return resource, errs, warnings
}

func normalizeTags(tags []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || seen[tag] {
			continue
		}
		out = append(out, tag)
		seen[tag] = true
	}
	return out
}

func validateDomainRule(i int, rule DomainRule) []string {
	var errs []string
	if rule.Host == "" {
		errs = append(errs, fmt.Sprintf("domains[%d].host is required", i))
	}
	if strings.Contains(rule.Host, "://") {
		errs = append(errs, fmt.Sprintf("domains[%d].host must not contain a scheme", i))
	}
	if strings.Contains(rule.Host, "/") {
		errs = append(errs, fmt.Sprintf("domains[%d].host must not contain path slashes", i))
	}
	if net.ParseIP(rule.Host) == nil && strings.ContainsAny(rule.Host, ":[]%") {
		errs = append(errs, fmt.Sprintf("domains[%d].host must be a hostname or unbracketed IP without a port or zone", i))
	}
	if strings.Contains(rule.Host, "*") {
		errs = append(errs, fmt.Sprintf("domains[%d].host must not contain wildcards", i))
	}
	if !allowDevelopmentLocalHTTPHost(rule.Host) {
		if rule.Host == "localhost" {
			errs = append(errs, fmt.Sprintf("domains[%d].host must not be localhost", i))
		}
		if rule.Host == "local" || strings.HasSuffix(rule.Host, ".local") {
			errs = append(errs, fmt.Sprintf("domains[%d].host must not use .local", i))
		}
		if rule.Host == "internal" || strings.HasSuffix(rule.Host, ".internal") {
			errs = append(errs, fmt.Sprintf("domains[%d].host must not use .internal", i))
		}
		if ip := net.ParseIP(rule.Host); ip != nil {
			if !IsResourceIP(ip) {
				errs = append(errs, fmt.Sprintf("domains[%d].host is a prohibited IP address", i))
			}
			if rule.Match != "exact" || rule.IncludeSubdomains {
				errs = append(errs, fmt.Sprintf("domains[%d] IP addresses require exact matching", i))
			}
		}
	}
	if rule.Match != "exact" && rule.Match != "subdomain" {
		errs = append(errs, fmt.Sprintf("domains[%d].match must be exact or subdomain", i))
	}
	if !validRole(rule.Role) {
		errs = append(errs, fmt.Sprintf("domains[%d].role must be content, asset, api, auth, redirect, cookie, external, blocked, or unknown", i))
	}
	if !validAction(rule.Action) {
		errs = append(errs, fmt.Sprintf("domains[%d].action must be proxy, allow, or block", i))
	}
	if !validBehavior(rule.Behavior) {
		errs = append(errs, fmt.Sprintf("domains[%d].behavior must be proxy, cookie_domain, redirect_only, block, or external_allow", i))
	}
	return errs
}

func TestURL(raw string, activeResources []Resource) TestResult {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" {
		return TestResult{Allowed: false, Reason: "url is invalid"}
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return TestResult{Allowed: false, Reason: "only HTTPS URLs are allowed"}
	}

	host := normalizeHost(parsed.Hostname())
	var best *matchCandidate
	for _, resource := range activeResources {
		if resource.Status != "active" {
			continue
		}
		resource, _ = Validate(resource)
		for _, rule := range resource.AnonymousURLRules {
			rule = normalizeAnonymousRule(rule)
			if anonymousRuleMatches(parsed, rule) {
				matchedRule := rule
				candidate := matchCandidate{
					resourceID:          resource.ID,
					allowHTTP:           resource.HTTPUpstreamAllowed() || resource.AllowHTTPUpstream == nil && allowDevelopmentLocalHTTPURL(parsed),
					rule:                DomainRule{Host: host, Match: "exact", Role: "asset", Action: actionForAnonymousBehavior(rule.Behavior), Behavior: "proxy", Reason: rule.Notes},
					methods:             rule.Methods,
					headerRules:         resource.RequestHeaderRules,
					contentRewriteRules: resource.ContentRewriteRules,
					anonymousRule:       &matchedRule,
					jsRewrite:           boolPtrValue(resource.Compatibility.JavaScriptTextRewriting),
				}
				if best == nil || candidate.beats(*best) {
					best = &candidate
				}
			}
		}
		for _, rule := range resource.Domains {
			rule = normalizeDomainRule(rule)
			if matches(host, rule) {
				matched := rule
				candidate := matchCandidate{
					resourceID:          resource.ID,
					allowHTTP:           resource.HTTPUpstreamAllowed() || resource.AllowHTTPUpstream == nil && allowDevelopmentLocalHTTPURL(parsed),
					rule:                matched,
					methods:             resource.HTTPMethods,
					headerRules:         resource.RequestHeaderRules,
					contentRewriteRules: resource.ContentRewriteRules,
					jsRewrite:           matched.RewriteJavaScript || boolPtrValue(resource.Compatibility.JavaScriptTextRewriting),
				}
				if best == nil || candidate.beats(*best) {
					best = &candidate
				}
			}
		}
	}

	if best != nil {
		result := best.result(host)
		if result.Allowed && parsed.Scheme == "http" && !best.allowHTTP {
			result.Allowed = false
			result.Reason = "HTTP upstream is disabled for this resource"
		}
		return result
	}

	return TestResult{Allowed: false, Reason: "no active resource domain rule matched"}
}

func AnonymousURLRuleResult(raw string, method string, activeResources []Resource) TestResult {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" {
		return TestResult{Allowed: false, Reason: "url is invalid"}
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return TestResult{Allowed: false, Reason: "only HTTPS URLs are allowed"}
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	host := normalizeHost(parsed.Hostname())
	for _, resource := range activeResources {
		if resource.Status != "active" {
			continue
		}
		resource, _ = Validate(resource)
		for _, rule := range resource.AnonymousURLRules {
			rule = normalizeAnonymousRule(rule)
			if rule.Behavior != "allow_public_proxy" || !anonymousRuleMatches(parsed, rule) {
				continue
			}
			methodAllowed := false
			for _, allowed := range rule.Methods {
				if method == allowed {
					methodAllowed = true
					break
				}
			}
			if !methodAllowed {
				return TestResult{Allowed: false, Host: host, ResourceID: resource.ID, Reason: "method not allowed by anonymous_url_rule"}
			}
			candidate := matchCandidate{
				resourceID:    resource.ID,
				allowHTTP:     resource.HTTPUpstreamAllowed() || resource.AllowHTTPUpstream == nil && allowDevelopmentLocalHTTPURL(parsed),
				rule:          DomainRule{Host: host, Match: "exact", Role: "asset", Action: "proxy", Behavior: "proxy", Reason: rule.Notes},
				methods:       rule.Methods,
				anonymousRule: &rule,
				jsRewrite:     boolPtrValue(resource.Compatibility.JavaScriptTextRewriting),
			}
			result := candidate.result(host)
			if parsed.Scheme == "http" && !candidate.allowHTTP {
				result.Allowed = false
				result.Reason = "HTTP upstream is disabled for this resource"
			}
			return result
		}
	}
	return TestResult{Allowed: false, Host: host, Reason: "no anonymous_url_rule matched"}
}

type matchCandidate struct {
	allowHTTP           bool
	resourceID          string
	rule                DomainRule
	methods             []string
	headerRules         []RequestHeaderRule
	contentRewriteRules []ContentRewriteRule
	anonymousRule       *AnonymousURLRule
	jsRewrite           bool
}

func (c matchCandidate) beats(other matchCandidate) bool {
	cExact := c.rule.Match == "exact"
	oExact := other.rule.Match == "exact"
	if cExact != oExact {
		return cExact
	}
	if len(c.rule.Host) != len(other.rule.Host) {
		return len(c.rule.Host) > len(other.rule.Host)
	}
	cBlock := c.rule.Action == "block"
	oBlock := other.rule.Action == "block"
	if cBlock != oBlock {
		return cBlock
	}
	if c.anonymousRule != nil && other.anonymousRule == nil {
		return c.rule.Action == "block"
	}
	if c.anonymousRule == nil && other.anonymousRule != nil {
		return other.rule.Action != "block"
	}
	return c.rule.Host < other.rule.Host
}

func (c matchCandidate) result(host string) TestResult {
	matched := c.rule
	blocked := matched.Action == "block"
	reason := "matched"
	if blocked {
		reason = "explicitly_blocked"
		if matched.Reason != "" {
			reason = matched.Reason
		}
	}
	result := TestResult{
		Allowed:                      !blocked,
		AllowHTTPUpstream:            c.allowHTTP,
		Blocked:                      blocked,
		Host:                         host,
		ResourceID:                   c.resourceID,
		RuleHost:                     matched.Host,
		RuleMatch:                    matched.Match,
		Role:                         matched.Role,
		Action:                       matched.Action,
		Behavior:                     matched.Behavior,
		Matched:                      &matched,
		Reason:                       reason,
		HTTPMethods:                  c.methods,
		RequestHeaderRules:           c.headerRules,
		ContentRewriteRules:          c.contentRewriteRules,
		AnonymousRuleMatched:         c.anonymousRule != nil,
		JavaScriptTextRewriteEnabled: c.jsRewrite,
	}
	if c.anonymousRule != nil {
		result.AnonymousRulePattern = safePatternPrefix(c.anonymousRule.Pattern)
	}
	return result
}

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func allowDevelopmentLocalHTTPURL(parsed *url.URL) bool {
	if parsed == nil || parsed.Scheme != "http" {
		return false
	}
	return allowDevelopmentLocalHTTPHost(parsed.Hostname())
}

func allowDevelopmentLocalHTTPHost(host string) bool {
	if strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV"))) != "development" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(os.Getenv("APP_PROXY_ALLOW_LOCAL_HTTP"))) != "true" {
		return false
	}
	host = normalizeHost(host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func matches(host string, rule DomainRule) bool {
	ruleHost := normalizeHost(rule.Host)
	switch rule.Match {
	case "exact":
		return host == ruleHost
	case "subdomain":
		if net.ParseIP(host) != nil || net.ParseIP(ruleHost) != nil {
			return false
		}
		return host == ruleHost || strings.HasSuffix(host, "."+ruleHost)
	default:
		return false
	}
}

func normalizeDomainRule(rule DomainRule) DomainRule {
	rule.Host = normalizeHost(rule.Host)
	rule.Behavior = strings.ToLower(strings.TrimSpace(rule.Behavior))
	if rule.Behavior != "" {
		rule.Action = actionForBehavior(rule.Behavior)
		if rule.IncludeSubdomains {
			rule.Match = "subdomain"
		}
	}
	rule.Match = strings.ToLower(strings.TrimSpace(rule.Match))
	if rule.Match == "" {
		rule.Match = "exact"
	}
	rule.Role = strings.ToLower(strings.TrimSpace(rule.Role))
	if rule.Role == "" {
		rule.Role = "content"
	}
	rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
	if rule.Action == "" {
		rule.Action = defaultActionForRole(rule.Role)
	}
	if rule.Behavior == "" {
		rule.Behavior = behaviorForActionRole(rule.Action, rule.Role)
	}
	rule.IncludeSubdomains = rule.Match == "subdomain"
	rule.Reason = strings.TrimSpace(rule.Reason)
	return rule
}

func defaultActionForRole(role string) string {
	switch role {
	case "blocked":
		return "block"
	case "external":
		return "allow"
	default:
		return "proxy"
	}
}

func validRole(role string) bool {
	switch role {
	case "content", "asset", "api", "auth", "redirect", "cookie", "unknown", "external", "blocked":
		return true
	default:
		return false
	}
}

func validAction(action string) bool {
	switch action {
	case "proxy", "allow", "block":
		return true
	default:
		return false
	}
}

func validBehavior(behavior string) bool {
	switch behavior {
	case "proxy", "cookie_domain", "redirect_only", "block", "external_allow":
		return true
	default:
		return false
	}
}

func actionForBehavior(behavior string) string {
	switch behavior {
	case "proxy":
		return "proxy"
	case "block":
		return "block"
	case "redirect_only", "external_allow", "cookie_domain":
		return "allow"
	default:
		return ""
	}
}

func behaviorForActionRole(action, role string) string {
	switch {
	case action == "block" || role == "blocked":
		return "block"
	case role == "external":
		return "external_allow"
	case role == "redirect":
		return "redirect_only"
	case role == "cookie":
		return "cookie_domain"
	default:
		return "proxy"
	}
}

func normalizeHTTPMethods(methods []string, errs []string) ([]string, []string) {
	if len(methods) == 0 {
		methods = []string{"GET", "HEAD", "POST"}
	}
	valid := map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "OPTIONS": true, "DELETE": true}
	seen := map[string]bool{}
	var out []string
	for _, method := range methods {
		method = strings.ToUpper(strings.TrimSpace(method))
		if !valid[method] {
			errs = append(errs, fmt.Sprintf("http_methods contains unsupported method %q", method))
			continue
		}
		if !seen[method] {
			out = append(out, method)
			seen[method] = true
		}
	}
	return out, errs
}

func normalizeCookiePolicy(policy CookiePolicy) CookiePolicy {
	policy.JarScope = strings.ToLower(strings.TrimSpace(policy.JarScope))
	if policy.JarScope == "" {
		policy.JarScope = "resource"
	}
	for i := range policy.AllowedCookieDomains {
		policy.AllowedCookieDomains[i] = normalizeHost(policy.AllowedCookieDomains[i])
	}
	return policy
}

func MethodAllowed(result TestResult, method string) bool {
	method = strings.ToUpper(strings.TrimSpace(method))
	methods := result.HTTPMethods
	if len(methods) == 0 {
		methods = []string{"GET", "HEAD", "POST"}
	}
	for _, allowed := range methods {
		if allowed == method {
			return true
		}
	}
	return false
}

func RequestHeaderRemovals(rules []RequestHeaderRule) []string {
	var out []string
	for _, rule := range rules {
		if strings.EqualFold(rule.Phase, "request") && strings.EqualFold(rule.Action, "remove") && strings.TrimSpace(rule.Name) != "" {
			out = append(out, strings.TrimSpace(rule.Name))
		}
	}
	return out
}

func normalizeAnonymousMethods(methods []string, errs []string) ([]string, []string) {
	if len(methods) == 0 {
		methods = []string{"GET", "HEAD"}
	}
	valid := map[string]bool{"GET": true, "HEAD": true}
	seen := map[string]bool{}
	var out []string
	for _, method := range methods {
		method = strings.ToUpper(strings.TrimSpace(method))
		if !valid[method] {
			errs = append(errs, fmt.Sprintf("anonymous_url_rules contains unsupported method %q", method))
			continue
		}
		if !seen[method] {
			out = append(out, method)
			seen[method] = true
		}
	}
	return out, errs
}

func validateAnonymousURLRule(i int, rule AnonymousURLRule, resource Resource) []string {
	var errs []string
	if rule.Pattern == "" {
		return []string{fmt.Sprintf("anonymous_url_rules[%d].pattern is required", i)}
	}
	if rule.Behavior != "allow_public_proxy" && rule.Behavior != "block" {
		errs = append(errs, fmt.Sprintf("anonymous_url_rules[%d].behavior must be allow_public_proxy or block", i))
	}
	wildcard := strings.Contains(rule.Pattern, "*")
	if wildcard && !strings.HasSuffix(rule.Pattern, "*") {
		errs = append(errs, fmt.Sprintf("anonymous_url_rules[%d].wildcard is only allowed at the end of the path", i))
	}
	parsed, err := url.Parse(strings.TrimSuffix(rule.Pattern, "*"))
	if err != nil || parsed.Hostname() == "" || !(parsed.Scheme == "https" || parsed.Scheme == "http" && (resource.HTTPUpstreamAllowed() || resource.AllowHTTPUpstream == nil && allowDevelopmentLocalHTTPURL(parsed))) {
		errs = append(errs, fmt.Sprintf("anonymous_url_rules[%d].pattern must be HTTPS or explicitly permitted HTTP", i))
		return errs
	}
	host := normalizeHost(parsed.Hostname())
	if !allowDevelopmentLocalHTTPHost(host) && (host == "localhost" || host == "local" || strings.HasSuffix(host, ".local") || host == "internal" || strings.HasSuffix(host, ".internal") || (net.ParseIP(host) != nil && !IsResourceIP(net.ParseIP(host)))) {
		errs = append(errs, fmt.Sprintf("anonymous_url_rules[%d].pattern host must not be private/internal or an IP address", i))
	}
	return errs
}

func validateContentRewriteRule(i int, rule ContentRewriteRule) []string {
	var errs []string
	if len(rule.ContentTypes) == 0 {
		errs = append(errs, fmt.Sprintf("content_rewrite_rules[%d].content_types is required", i))
	}
	if rule.Find == "" {
		errs = append(errs, fmt.Sprintf("content_rewrite_rules[%d].find is required", i))
	}
	if err := validateReplacementTemplate(rule.Replace); err != nil {
		errs = append(errs, fmt.Sprintf("content_rewrite_rules[%d].replace %s", i, err.Error()))
	}
	return errs
}

func validateReplacementTemplate(value string) error {
	const supported = "proxy_url, urlencoded_proxy_url, proxy_prefix_url"
	for {
		start := strings.Index(value, "{")
		close := strings.Index(value, "}")
		if start < 0 {
			if close >= 0 {
				return fmt.Errorf("contains an unexpected closing template brace. Supported tokens: %s", supported)
			}
			return nil
		}
		if close >= 0 && close < start {
			return fmt.Errorf("contains an unexpected closing template brace. Supported tokens: %s", supported)
		}
		end := strings.Index(value[start:], "}")
		if end < 0 {
			return fmt.Errorf("contains an unclosed template token. Supported tokens: %s", supported)
		}
		token := value[start+1 : start+end]
		if token == "proxy_host_suffix" || token == "proxy_base_url" || token == "target_origin" {
			value = value[start+end+1:]
			continue
		}
		if strings.HasPrefix(token, "proxy_url:") || strings.HasPrefix(token, "proxy_http_url:") || strings.HasPrefix(token, "urlencoded_proxy_url:") {
			raw := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(token, "proxy_url:"), "proxy_http_url:"), "urlencoded_proxy_url:")
			parsed, err := url.Parse(raw)
			if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
				return fmt.Errorf("contains invalid template token %q; use an absolute HTTPS URL. Supported tokens: %s", token, supported)
			}
			value = value[start+end+1:]
			continue
		}
		if strings.HasPrefix(token, "proxy_prefix_url:") {
			scheme := strings.TrimPrefix(token, "proxy_prefix_url:")
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("contains invalid template token %q; scheme must be http or https. Supported tokens: %s", token, supported)
			}
			value = value[start+end+1:]
			continue
		}
		name := strings.SplitN(token, ":", 2)[0]
		return fmt.Errorf("contains unsupported template token %q. Supported tokens: %s. Convert the EZproxy token to an Odo-native template or remove the rewrite rule", name, supported)
	}
}

func normalizeAnonymousRule(rule AnonymousURLRule) AnonymousURLRule {
	rule.Pattern = strings.TrimSpace(rule.Pattern)
	rule.Behavior = strings.ToLower(strings.TrimSpace(rule.Behavior))
	if rule.Behavior == "" {
		rule.Behavior = "allow_public_proxy"
	}
	rule.Methods, _ = normalizeAnonymousMethods(rule.Methods, nil)
	return rule
}

func anonymousRuleMatches(target *url.URL, rule AnonymousURLRule) bool {
	if target == nil || (target.Scheme != "https" && target.Scheme != "http") {
		return false
	}
	pattern := strings.TrimSpace(rule.Pattern)
	prefix := strings.TrimSuffix(pattern, "*")
	parsed, err := url.Parse(prefix)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Scheme != target.Scheme {
		return false
	}
	if normalizeHost(parsed.Hostname()) != normalizeHost(target.Hostname()) {
		return false
	}
	targetString := target.Scheme + "://" + target.Host + target.EscapedPath()
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(targetString, prefix)
	}
	return targetString == prefix
}

func actionForAnonymousBehavior(behavior string) string {
	if behavior == "block" {
		return "block"
	}
	return "proxy"
}

func safePatternPrefix(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if i := strings.Index(pattern, "?"); i >= 0 {
		pattern = pattern[:i]
	}
	return strings.TrimSuffix(pattern, "*")
}

func boolPtrValue(value *bool) bool {
	return value != nil && *value
}

func containsContentType(values []string, want string) bool {
	want = strings.ToLower(want)
	for _, value := range values {
		if strings.ToLower(strings.TrimSpace(value)) == want {
			return true
		}
	}
	return false
}

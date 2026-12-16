package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"example.org/odo/internal/config"
	"example.org/odo/internal/resources"
)

// The automation commands are API clients; they never open Odo's database.
func runSourceCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || args[0] != "sources" || (args[1] != "check" && args[1] != "apply") {
		fmt.Fprintln(stderr, "usage: odo sources check|apply [--url URL] [--revision ID]; set ODO_API_KEY")
		return 2
	}
	flags := flag.NewFlagSet("odo sources "+args[1], flag.ContinueOnError)
	flags.SetOutput(stderr)
	base := flags.String("url", env("ODO_URL", "http://127.0.0.1:8080"), "Odo API origin")
	revision := flags.Int64("revision", 0, "explicit staged revision to apply")
	if err := flags.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || args[1] == "apply" && *revision <= 0 || args[1] == "check" && *revision != 0 {
		fmt.Fprintln(stderr, "apply requires --revision ID; check does not accept a revision or positional arguments")
		return 2
	}
	parsed, err := url.Parse(*base)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		fmt.Fprintln(stderr, "--url must be an HTTP(S) origin without credentials, path, query or fragment")
		return 2
	}
	loopback := parsed.Hostname() == "localhost" || net.ParseIP(parsed.Hostname()) != nil && net.ParseIP(parsed.Hostname()).IsLoopback()
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopback) {
		fmt.Fprintln(stderr, "--url must use HTTPS, except HTTP on loopback for local testing")
		return 2
	}
	token := os.Getenv("ODO_API_KEY")
	if token == "" {
		fmt.Fprintln(stderr, "set ODO_API_KEY to an appropriately scoped API key")
		return 2
	}
	client := sourceAPIClient{base: strings.TrimRight(parsed.String(), "/"), token: token, client: &http.Client{
		Timeout: 150 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if args[1] == "check" {
		status, data, err := client.request(ctx, "POST", "/api/v1/config/resource-sources/check", nil)
		if err != nil || status != 200 {
			fmt.Fprintf(stderr, "source check failed (HTTP %d)\n", status)
			return 1
		}
		var result struct {
			Valid bool `json:"valid"`
		}
		if json.Unmarshal(data, &result) != nil {
			fmt.Fprintln(stderr, "invalid check response")
			return 1
		}
		if _, err := fmt.Fprintln(stdout, string(data)); err != nil {
			fmt.Fprintln(stderr, "could not write check result")
			return 1
		}
		if !result.Valid {
			return 1
		}
		return 0
	}
	result := client.apply(ctx, *revision)
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, "could not write apply result")
		return 1
	}
	if len(result.Errors) > 0 {
		return 1
	}
	return 0
}

type sourceAPIClient struct {
	base, token string
	client      *http.Client
}

func (c sourceAPIClient) request(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return 0, nil, errors.New("API request failed")
	}
	defer response.Body.Close()
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(data) > limit {
		return response.StatusCode, nil, errors.New("API response could not be read or exceeds 8 MiB")
	}
	return response.StatusCode, data, nil
}

type sourceApplyResult struct {
	RevisionID int64    `json:"revision_id"`
	Applied    []string `json:"applied"`
	Unchanged  []string `json:"unchanged"`
	Errors     []string `json:"errors"`
}

func (c sourceAPIClient) apply(ctx context.Context, id int64) sourceApplyResult {
	result := sourceApplyResult{RevisionID: id, Applied: []string{}, Unchanged: []string{}, Errors: []string{}}
	fail := func(message string) sourceApplyResult { result.Errors = append(result.Errors, message); return result }
	status, data, err := c.request(ctx, "GET", "/api/v1/config/revisions/"+strconv.FormatInt(id, 10), nil)
	if err != nil || status != 200 {
		return fail(fmt.Sprintf("could not read staged revision (HTTP %d)", status))
	}
	var revision struct {
		Source     string `json:"source"`
		Status     string `json:"status"`
		ConfigJSON string `json:"config_json"`
	}
	if json.Unmarshal(data, &revision) != nil || revision.Source != "resource-sources" || revision.Status != "staged" {
		return fail("revision must be a staged resource-sources snapshot")
	}
	if len(revision.ConfigJSON) > config.SourceJSONLimit {
		return fail("staged JSON exceeds 1 MiB")
	}
	var entries []json.RawMessage
	if json.Unmarshal([]byte(revision.ConfigJSON), &entries) != nil || len(entries) == 0 {
		return fail("staged snapshot must be a non-empty resource array")
	}
	candidates := []resources.Resource{}
	ids := map[string]bool{}
	// Validate every entry before making any persistence request.
	for index, entry := range entries {
		if len(bytes.TrimSpace(entry)) == 0 || bytes.TrimSpace(entry)[0] != '{' {
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d is not a resource object", index+1))
			continue
		}
		status, data, err = c.request(ctx, "POST", "/api/v1/resources/validate", entry)
		var validation resources.ValidationResult
		if err != nil || status != 200 || json.Unmarshal(data, &validation) != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d failed validation (HTTP %d)", index+1, status))
			continue
		}
		if !validation.Valid || validation.Normalized.ID == "" {
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d failed validation: %s", index+1, strings.Join(validation.Errors, "; ")))
			continue
		}
		candidate := validation.Normalized
		payload, _ := json.Marshal(candidate)
		if len(payload) > config.SourceJSONLimit {
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d exceeds 1 MiB after normalization", index+1))
		}
		if ids[candidate.ID] {
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d duplicates resource ID %q", index+1, candidate.ID))
		}
		ids[candidate.ID] = true
		candidates = append(candidates, candidate)
	}
	if len(result.Errors) > 0 {
		return result
	}
	type pendingWrite struct {
		id, path, method string
		payload          []byte
	}
	pending := []pendingWrite{}
	// Preflight every target and skip identical definitions so retries are useful.
	for _, candidate := range candidates {
		payload, _ := json.Marshal(candidate)
		path := "/api/v1/resources/" + url.PathEscape(candidate.ID)
		status, data, err = c.request(ctx, "GET", path, nil)
		if err != nil || status != 200 && status != 404 {
			result.Errors = append(result.Errors, fmt.Sprintf("could not inspect resource %q (HTTP %d)", candidate.ID, status))
			continue
		}
		if status == 200 {
			var current resources.Resource
			if json.Unmarshal(data, &current) != nil {
				result.Errors = append(result.Errors, "invalid resource response")
				continue
			}
			normalized, _ := json.Marshal(current)
			if bytes.Equal(normalized, payload) {
				result.Unchanged = append(result.Unchanged, candidate.ID)
				continue
			}
			pending = append(pending, pendingWrite{candidate.ID, path, "PUT", payload})
		} else {
			pending = append(pending, pendingWrite{candidate.ID, "/api/v1/resources", "POST", payload})
		}
	}
	if len(result.Errors) > 0 {
		return result
	}
	for _, write := range pending {
		status, _, err = c.request(ctx, write.method, write.path, write.payload)
		if err != nil || status != 200 {
			return fail(fmt.Sprintf("save not confirmed for %q (HTTP %d); earlier applied IDs are listed; retry this revision after resolving the error", write.id, status))
		}
		result.Applied = append(result.Applied, write.id)
	}
	return result
}

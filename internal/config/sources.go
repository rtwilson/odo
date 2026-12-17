package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"example.org/odo/internal/proxy"
	"example.org/odo/internal/resources"
)

const SourceJSONLimit = 1 << 20
const maxSourceFiles = 100

// Locations are configured by an administrator, never taken from resource JSON.
type ResourceSource struct {
	Name     string `json:"name"`
	Location string `json:"location"`
}

type SourceResult struct {
	Source     string   `json:"source"`
	File       string   `json:"file,omitempty"`
	Entry      int      `json:"entry,omitempty"`
	ResourceID string   `json:"resource_id,omitempty"`
	Errors     []string `json:"errors"`
}

func ValidateResourceSources(sources []ResourceSource) error {
	if len(sources) > 20 {
		return errors.New("configure at most 20 sources")
	}
	names, locations := map[string]bool{}, map[string]bool{}
	for _, source := range sources {
		if strings.TrimSpace(source.Name) != source.Name || source.Name == "" || len(source.Name) > 100 {
			return errors.New("each source needs a name of 1–100 characters without surrounding whitespace")
		}
		if names[source.Name] {
			return errors.New("source names must be unique")
		}
		names[source.Name] = true
		location := source.Location
		if location == "" || strings.TrimSpace(location) != location || len(location) > 4096 {
			return errors.New("each source needs a location of 1–4096 characters without surrounding whitespace")
		}
		if strings.HasPrefix(location, "https://") {
			if _, err := proxy.NormalizeAndValidateTargetURL(location); err != nil {
				return errors.New("remote sources must use a public HTTPS hostname, port 443, and no userinfo or fragment")
			}
		} else if !filepath.IsAbs(location) {
			return errors.New("local sources must use absolute paths; remote sources must use HTTPS")
		}
		if locations[location] {
			return errors.New("source locations must be unique")
		}
		locations[location] = true
	}
	return nil
}

func LoadResourceSources(configDir string) ([]ResourceSource, error) {
	data, err := readSourceFile(filepath.Join(configDir, "resource-sources.json"))
	if errors.Is(err, os.ErrNotExist) {
		return []ResourceSource{}, nil
	}
	if err != nil {
		return nil, err
	}
	var sources []ResourceSource
	if err = json.Unmarshal(data, &sources); err != nil {
		return nil, errors.New("invalid resource source settings")
	}
	if err = ValidateResourceSources(sources); err != nil {
		return nil, err
	}
	if sources == nil {
		sources = []ResourceSource{}
	}
	return sources, nil
}

func SaveResourceSources(configDir string, sources []ResourceSource) error {
	if err := ValidateResourceSources(sources); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sources, "", "  ")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(configDir, 0750); err != nil {
		return err
	}
	file, err := os.CreateTemp(configDir, ".resource-sources-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(configDir, "resource-sources.json"))
}

func readSourceFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("source must be a regular file, not a symlink or device")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readSourceJSON(file)
}

func readSourceJSON(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, SourceJSONLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > SourceJSONLimit {
		return nil, errors.New("resource JSON exceeds 1 MiB")
	}
	return data, nil
}

// ReadResourceSources only reads and validates. It never publishes resources.
// The supplied client must validate IP addresses at connection time, as Odo's
// proxy.DefaultHTTPClient does. A nil client uses that safe default.
func ReadResourceSources(ctx context.Context, sources []ResourceSource, client *http.Client) ([]resources.Resource, []SourceResult) {
	results := []SourceResult{}
	candidates := []resources.Resource{}
	seen := map[string]int{}
	if err := ValidateResourceSources(sources); err != nil {
		return nil, []SourceResult{{Errors: []string{err.Error()}}}
	}
	if client == nil {
		client = proxy.DefaultHTTPClient()
	}
	// Never follow redirects, even if an injected client's policy allows them.
	boundedClient := *client
	boundedClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	count := 0
	for _, source := range sources {
		locations := []string{source.Location}
		remote := strings.HasPrefix(source.Location, "https://")
		if !remote {
			info, err := os.Lstat(source.Location)
			if err != nil {
				results = append(results, SourceResult{Source: source.Name, Errors: []string{"source could not be read"}})
				continue
			}
			if info.IsDir() {
				dir, err := os.Open(source.Location)
				if err != nil {
					results = append(results, SourceResult{Source: source.Name, Errors: []string{"directory could not be read"}})
					continue
				}
				entries, err := dir.ReadDir(maxSourceFiles + 1)
				dir.Close()
				if err != nil && err != io.EOF || len(entries) > maxSourceFiles {
					results = append(results, SourceResult{Source: source.Name, Errors: []string{"directory could not be read or exceeds 100 entries"}})
					continue
				}
				locations = nil
				for _, entry := range entries {
					if strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
						locations = append(locations, filepath.Join(source.Location, entry.Name()))
					}
				}
				if len(locations) == 0 {
					results = append(results, SourceResult{Source: source.Name, Errors: []string{"directory contains no JSON files"}})
					continue
				}
			}
		}
		sort.Strings(locations)
		for _, location := range locations {
			result := SourceResult{Source: source.Name, Errors: []string{}}
			if !remote {
				result.File = filepath.Base(location)
			}
			count++
			if count > maxSourceFiles {
				result.Errors = []string{"check exceeds 100 files"}
				results = append(results, result)
				return candidates, results
			}
			if ctx.Err() != nil {
				result.Errors = []string{"check cancelled or timed out"}
				results = append(results, result)
				return candidates, results
			}
			var data []byte
			var err error
			if remote {
				var req *http.Request
				req, err = http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
				if err == nil {
					req.Header.Set("Accept", "application/json")
					var response *http.Response
					response, err = boundedClient.Do(req)
					if err == nil {
						if response.StatusCode != http.StatusOK {
							err = fmt.Errorf("source returned HTTP %d; redirects are not followed", response.StatusCode)
						} else {
							data, err = readSourceJSON(response.Body)
						}
						response.Body.Close()
					} else {
						err = errors.New("HTTPS source could not be fetched")
					}
				}
			} else {
				data, err = readSourceFile(location)
				if err != nil {
					err = errors.New("file could not be read (regular files only, at most 1 MiB)")
				}
			}
			if err != nil {
				result.Errors = []string{err.Error()}
				results = append(results, result)
				continue
			}
			var entries []json.RawMessage
			data = bytes.TrimSpace(data)
			if len(data) > 0 && data[0] == '[' {
				err = json.Unmarshal(data, &entries)
			} else {
				entries = []json.RawMessage{data}
			}
			if err != nil || len(entries) == 0 {
				result.Errors = []string{"provide a resource object or a non-empty array"}
				results = append(results, result)
				continue
			}
			for index, entry := range entries {
				item := result
				item.Entry = index + 1
				var resource resources.Resource
				if len(bytes.TrimSpace(entry)) == 0 || bytes.TrimSpace(entry)[0] != '{' || json.Unmarshal(entry, &resource) != nil {
					item.Errors = []string{"invalid resource JSON object"}
					results = append(results, item)
					continue
				}
				validation := resources.ValidateDetailed(resource)
				resource = validation.Normalized
				item.ResourceID = resource.ID
				item.Errors = validation.Errors
				if item.Errors == nil {
					item.Errors = []string{}
				}
				if resource.ID != "" {
					if previous, exists := seen[resource.ID]; exists {
						item.Errors = append(item.Errors, "duplicate resource ID across configured sources")
						results[previous].Errors = append(results[previous].Errors, "duplicate resource ID across configured sources")
					} else {
						seen[resource.ID] = len(results)
					}
				}
				results = append(results, item)
				if len(item.Errors) == 0 {
					candidates = append(candidates, resource)
				}
			}
		}
	}
	return candidates, results
}

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"example.org/odo/internal/config"
	"example.org/odo/internal/resources"
)

type resourceSourceCheck struct {
	Valid      bool                  `json:"valid"`
	CheckedAt  string                `json:"checked_at"`
	Results    []config.SourceResult `json:"results"`
	Changed    int                   `json:"changed"`
	Unchanged  int                   `json:"unchanged"`
	RevisionID int64                 `json:"revision_id,omitempty"`
}

func (s *Server) getResourceSources(w http.ResponseWriter, r *http.Request) {
	s.resourceSourcesMu.Lock()
	defer s.resourceSourcesMu.Unlock()
	sources, err := config.LoadResourceSources(s.configDir)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"sources": sources})
}

func (s *Server) setResourceSources(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sources []config.ResourceSource `json:"sources"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeError(w, 400, "invalid source settings JSON (at most 128 KiB)")
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, 400, "provide one source settings object")
		return
	}
	if body.Sources == nil {
		writeError(w, 400, "sources must be an array; use [] to remove all sources")
		return
	}
	if err := config.ValidateResourceSources(body.Sources); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	s.resourceSourcesMu.Lock()
	defer s.resourceSourcesMu.Unlock()
	if err := config.SaveResourceSources(s.configDir, body.Sources); err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.store.Audit("resource_sources.update", fmt.Sprintf(`{"count":%d}`, len(body.Sources))); err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, 200, body)
}

func (s *Server) checkResourceSources(w http.ResponseWriter, r *http.Request) {
	s.resourceSourcesMu.Lock()
	defer s.resourceSourcesMu.Unlock()
	response, err := s.checkResourceSourcesLocked(r.Context(), "manual")
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

// The caller serializes source settings and checks using resourceSourcesMu.
func (s *Server) checkResourceSourcesLocked(ctx context.Context, trigger string) (response resourceSourceCheck, err error) {
	s.sourceCheckStatusMu.Lock()
	s.sourceCheckStatus.Running = true
	s.sourceCheckStatusMu.Unlock()
	defer func() { s.recordSourceCheck(response, err, trigger) }()
	var cancel context.CancelFunc
	sources, err := config.LoadResourceSources(s.configDir)
	if err != nil {
		return resourceSourceCheck{}, err
	}
	ctx, cancel = context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	candidates, results := config.ReadResourceSources(ctx, sources, s.httpClient)
	response = resourceSourceCheck{Valid: true, CheckedAt: time.Now().UTC().Format(time.RFC3339), Results: results}
	for _, result := range results {
		if len(result.Errors) > 0 {
			response.Valid = false
		}
	}
	if !response.Valid {
		return response, nil
	}
	if err := ctx.Err(); err != nil {
		return resourceSourceCheck{}, err
	}
	current, err := s.store.ListResources()
	if err != nil {
		return resourceSourceCheck{}, err
	}
	active := map[string][]byte{}
	for _, resource := range current {
		active[resource.ID], _ = json.Marshal(resource)
	}
	changed := []resources.Resource{}
	for _, candidate := range candidates {
		data, _ := json.Marshal(candidate)
		if bytes.Equal(active[candidate.ID], data) {
			response.Unchanged++
		} else {
			changed = append(changed, candidate)
		}
	}
	response.Changed = len(changed)
	if len(changed) > 0 {
		sort.Slice(changed, func(i, j int) bool { return changed[i].ID < changed[j].ID })
		data, _ := json.Marshal(changed)
		if len(data) > config.SourceJSONLimit {
			response.Valid = false
			response.Results = append(response.Results, config.SourceResult{Errors: []string{"combined staged changes exceed the 1 MiB import limit; check smaller source groups"}})
			return response, nil
		}
		// Reuse an identical pending snapshot rather than creating a revision per check.
		revisions, err := s.store.ListConfigRevisions(25)
		if err != nil {
			return resourceSourceCheck{}, err
		}
		for _, revision := range revisions {
			if revision.Source != "resource-sources" || revision.Status != "staged" {
				continue
			}
			detail, _, err := s.store.GetConfigRevision(revision.ID)
			if err != nil {
				return resourceSourceCheck{}, err
			}
			if detail.ConfigJSON == string(data) {
				response.RevisionID = revision.ID
				break
			}
		}
		if response.RevisionID == 0 {
			response.RevisionID, err = s.store.CreateConfigRevision("resource-sources", "staged", fmt.Sprintf("changed=%d unchanged=%d", response.Changed, response.Unchanged), data)
			if err != nil {
				return resourceSourceCheck{}, err
			}
		}
	}
	return response, nil
}

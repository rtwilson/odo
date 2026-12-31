package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the actual import UI and APIs, including browser file selection cleanup.
func TestChromiumResourceArrayImport(t *testing.T) {
	binary := os.Getenv("ODO_TEST_CHROMIUM")
	if binary == "" {
		t.Skip("set ODO_TEST_CHROMIUM to run resource import browser checks")
	}
	server := newTestServer(t, "secret")
	createLocalTestUserWithRoles(t, server, "admin", "correct horse battery", []string{"admin"})
	var writes, validations, failWrite atomic.Int32
	var failRefresh, delayWrite atomic.Bool
	started, release := make(chan struct{}, 1), make(chan struct{}, 1)
	routes := server.Routes()
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/api/v1/resources/validate" {
			validations.Add(1)
		}
		if (r.Method == "POST" && r.URL.Path == "/api/v1/resources") || (r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/api/v1/resources/")) {
			if delayWrite.Load() {
				started <- struct{}{}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			n := writes.Add(1)
			if n == failWrite.Load() {
				http.Error(w, "test persistence failure", 500)
				return
			}
		}
		if failRefresh.Load() && r.Method == "GET" && r.URL.Path == "/api/v1/resources" {
			http.Error(w, "test refresh failure", 500)
			return
		}
		routes.ServeHTTP(w, r)
	}))
	defer listener.Close()
	address, _ := url.Parse(listener.URL)
	c := newHandoffChromium(t, binary, address.Host, "")
	c.call("Page.navigate", map[string]any{"url": listener.URL + "/admin"})
	c.waitFor(`document.querySelector('input[name="password"]') !== null`)
	c.evaluate(`document.querySelector('[name="username"]').value='admin';document.querySelector('[name="password"]').value='correct horse battery';document.forms[0].requestSubmit();true`)
	c.waitFor(`document.querySelector('#session-summary')?.textContent.includes('admin')`)
	c.evaluate(`document.querySelector('[data-section="resources"]').click();true`)
	check := func(expression, message string) {
		t.Helper()
		if !c.evaluate(expression) {
			t.Fatal(message)
		}
	}
	// Await existing async page functions without adding a browser dependency or test-only UI hooks.
	run := func(expression string) {
		t.Helper()
		var reply struct {
			Result struct {
				Value bool `json:"value"`
			} `json:"result"`
		}
		result := c.call("Runtime.evaluate", map[string]any{"expression": "(async()=>{" + expression + ";return true})()", "awaitPromise": true, "returnByValue": true})
		if err := json.Unmarshal(result, &reply); err != nil || !reply.Result.Value {
			t.Fatalf("browser action failed: %s", result)
		}
	}
	resource := func(id string) string { return strings.ReplaceAll(resourceImportJSON, "import-demo", id) }
	upload := func(payload string) {
		t.Helper()
		run(fmt.Sprintf(`const files=new DataTransfer();files.items.add(new File([%q],'resources.json',{type:'application/json'}));document.querySelector('#resource-files').files=files.files;await queueResourceFiles(Array.from(files.files));document.querySelector('#resource-file-queue button').click()`, payload))
		c.waitFor(`resourcePreview !== null || document.querySelector('#resource-preview').textContent.includes('Errors')`)
	}
	save := func() {
		t.Helper()
		check(`resourcePreview !== null`, "save has no validated preview")
		run(`document.querySelector('#confirm-resource-publish').checked=true;document.querySelector('#confirm-resource-publish').dispatchEvent(new Event('change'));await publishResource()`)
	}
	persisted := func(id string, want bool) {
		t.Helper()
		_, found, err := server.store.GetResource(id)
		if err != nil || found != want {
			t.Fatalf("resource %s persisted=%v want=%v: %v", id, found, want, err)
		}
	}
	check(`document.querySelector('#go-to-resource-review')===null`, "navigation offered before validation")

	t.Run("catalog visibility builder and raw JSON", func(t *testing.T) {
		run(`document.querySelector('#new-resource').click()`)
		check(`document.querySelector('#builder-show-in-catalog').checked`, "new resource is not visible by default")
		run(fmt.Sprintf(`setEditor(JSON.parse(%q));document.querySelector('#resource-mode-advanced').click()`, resource("catalog-builder")))
		check(`document.querySelector('#builder-show-in-catalog').checked`, "omitted visibility was not checked")
		// Space toggles the real checkbox and its existing draft-change handlers.
		run(`document.querySelector('#builder-show-in-catalog').focus()`)
		for _, event := range []string{"keyDown", "keyUp"} {
			c.call("Input.dispatchKeyEvent", map[string]any{"type": event, "key": " ", "code": "Space", "windowsVirtualKeyCode": 32, "text": " "})
		}
		check(`JSON.parse(editor.value).show_in_catalog===false`, "checkbox did not update raw JSON")
		run(`document.querySelector('#resource-mode-basic').click();document.querySelector('#resource-mode-advanced').click();document.querySelector('#builder-title').value='Hidden builder resource';document.querySelector('#builder-title').dispatchEvent(new Event('input',{bubbles:true}));await previewResource()`)
		check(`!document.querySelector('#builder-show-in-catalog').checked && resourcePreview.entries[0].candidate.show_in_catalog===false`, "mode switching or validation lost hidden visibility")
		save()
		item, found, err := server.store.GetResource("catalog-builder")
		if err != nil || !found || item.ShowInCatalog == nil || *item.ShowInCatalog {
			t.Fatal("builder save lost hidden visibility")
		}
		run(`document.querySelector('#resource-list .resource-actions button:nth-child(3)').click()`)
		check(`!document.querySelector('#builder-show-in-catalog').checked`, "loading saved resource lost checkbox state")
		run(`await previewResource();document.querySelector('#confirm-resource-publish').checked=true;document.querySelector('#confirm-resource-publish').dispatchEvent(new Event('change'));document.querySelector('#builder-show-in-catalog').click()`)
		check(`JSON.parse(editor.value).show_in_catalog===true && resourcePreview===null && !document.querySelector('#confirm-resource-publish').checked && document.querySelector('#save-resource').disabled`, "visibility edit did not invalidate approval")
		run(`document.querySelector('#resource-mode-basic').click();const draft=JSON.parse(editor.value);draft.show_in_catalog=false;editor.value=JSON.stringify(draft);editor.dispatchEvent(new Event('input'));document.querySelector('#resource-mode-advanced').click()`)
		check(`!document.querySelector('#builder-show-in-catalog').checked`, "raw edit did not refresh checkbox")
		run(`document.querySelector('#new-resource').click()`)
		check(`document.querySelector('#builder-show-in-catalog').checked`, "new resource retained previous hidden setting")
	})

	t.Run("IP resource builder and file import", func(t *testing.T) {
		payload := `{"id":"ip-builder","title":"IP builder","allow_http_upstream":true,"entry_urls":["http://10.0.9.10/photos"],"domains":[{"host":"10.0.9.10"}]}`
		run(fmt.Sprintf(`setEditor(JSON.parse(%q));document.querySelector('#resource-mode-advanced').click();await previewResource()`, payload))
		check(`document.querySelector('.domain-host').value==='10.0.9.10' && resourcePreview.entries[0].candidate.domains[0].host==='10.0.9.10'`, "builder lost IP rule")
		save()
		item, found, err := server.store.GetResource("ip-builder")
		if err != nil || !found || item.Domains[0].Host != "10.0.9.10" {
			t.Fatal("builder IP save failed")
		}
		upload("[" + strings.ReplaceAll(strings.ReplaceAll(payload, "ip-builder", "ip-upload"), "10.0.9.10", "10.0.9.11") + "]")
		save()
		item, found, err = server.store.GetResource("ip-upload")
		if err != nil || !found || item.Domains[0].Host != "10.0.9.11" {
			t.Fatal("file IP save failed")
		}
		run(`document.querySelector('#new-resource').click()`)
	})
	t.Run("HTTP override builder and bulk import", func(t *testing.T) {
		run(`document.querySelector('#new-resource').click()`)
		check(`document.querySelector('#builder-http-upstream').value==='inherit'`, "new resource did not inherit HTTP policy")
		payload := strings.TrimSuffix(resource("http-builder"), "}") + `,"allow_http_upstream":true}`
		run(fmt.Sprintf(`setEditor(JSON.parse(%q));document.querySelector('#resource-mode-advanced').click();await previewResource()`, payload))
		check(`document.querySelector('#builder-http-upstream').value==='true' && resourcePreview.entries[0].candidate.allow_http_upstream===true`, "loading or validation lost HTTP override")
		before := writes.Load()
		run(`document.querySelector('#confirm-resource-publish').checked=true;document.querySelector('#confirm-resource-publish').dispatchEvent(new Event('change'));const select=document.querySelector('#builder-http-upstream');select.value='false';select.dispatchEvent(new Event('change',{bubbles:true}))`)
		check(`JSON.parse(editor.value).allow_http_upstream===false && resourcePreview===null && !document.querySelector('#confirm-resource-publish').checked && document.querySelector('#save-resource').disabled`, "HTTP edit did not invalidate approval")
		if writes.Load() != before {
			t.Fatal("HTTP selection submitted a resource")
		}
		run(`await previewResource()`)
		save()
		item, _, err := server.store.GetResource("http-builder")
		if err != nil || item.AllowHTTPUpstream == nil || *item.AllowHTTPUpstream {
			t.Fatal("save lost HTTPS-only override")
		}
		savedJSON, _ := json.Marshal(item)
		run(fmt.Sprintf(`setEditor(JSON.parse(%q));const select=document.querySelector('#builder-http-upstream');select.value='inherit';select.dispatchEvent(new Event('change',{bubbles:true}));await previewResource()`, string(savedJSON)))
		check(`!Object.hasOwn(JSON.parse(editor.value),'allow_http_upstream')`, "inherit did not remove explicit override")
		save()
		item, _, err = server.store.GetResource("http-builder")
		if err != nil || item.AllowHTTPUpstream != nil {
			t.Fatal("inherit was persisted as an explicit choice")
		}
		allowed := strings.TrimSuffix(resource("http-upload-yes"), "}") + `,"allow_http_upstream":true}`
		denied := strings.TrimSuffix(resource("http-upload-no"), "}") + `,"allow_http_upstream":false}`
		upload("[" + allowed + "," + denied + "," + resource("http-upload-inherit") + "]")
		check(`resourcePreview.entries[0].candidate.allow_http_upstream===true && resourcePreview.entries[1].candidate.allow_http_upstream===false && !Object.hasOwn(resourcePreview.entries[2].candidate,'allow_http_upstream')`, "bulk validation lost HTTP choices")
		save()
		for _, id := range []string{"http-upload-yes", "http-upload-no", "http-upload-inherit"} {
			item, found, err := server.store.GetResource(id)
			if err != nil || !found || (item.AllowHTTPUpstream == nil) != (id == "http-upload-inherit") || item.AllowHTTPUpstream != nil && *item.AllowHTTPUpstream != (id == "http-upload-yes") {
				t.Fatal("bulk save lost HTTP override")
			}
		}
		run(`document.querySelector('#new-resource').click()`)
	})
	for _, method := range []string{"paste", "upload"} {
		t.Run("catalog visibility bulk export "+method, func(t *testing.T) {
			id := "catalog-" + method
			hidden := strings.Replace(resource(id), `"status":"active"`, `"status":"active","show_in_catalog":false`, 1)
			payload := "[" + hidden + "," + resource(id+"-default") + "]"
			if method == "upload" {
				upload(payload)
			} else {
				run(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));await previewResource()`, payload))
			}
			check(`resourcePreview.entries[0].candidate.show_in_catalog===false && resourcePreview.entries[1].candidate.show_in_catalog===true`, "bulk validation lost visibility")
			save()
			// Download the actual admin export, then import that file's contents.
			dir := t.TempDir()
			c.call("Browser.setDownloadBehavior", map[string]any{"behavior": "allow", "downloadPath": dir})
			run(fmt.Sprintf(`document.querySelector('#resource-search').value=%q;document.querySelector('#resource-search').dispatchEvent(new Event('input'));document.querySelector('#export-filtered-json').click()`, id))
			var exported []byte
			var err error
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				exported, err = os.ReadFile(filepath.Join(dir, "resources-export.json"))
				if err == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err != nil {
				t.Fatal(err)
			}
			var items []struct {
				ID      string `json:"id"`
				Visible *bool  `json:"show_in_catalog"`
			}
			if err := json.Unmarshal(exported, &items); err != nil || len(items) != 2 {
				t.Fatalf("invalid export: %s", exported)
			}
			for _, item := range items {
				if item.Visible == nil || *item.Visible != (item.ID == id+"-default") {
					t.Fatal("export lost visibility")
				}
			}
			upload(string(exported))
			save()
			item, found, err := server.store.GetResource(id)
			if err != nil || !found || item.ShowInCatalog == nil || *item.ShowInCatalog {
				t.Fatal("export/reimport lost hidden resource")
			}
			run(`document.querySelector('#resource-search').value='';document.querySelector('#resource-search').dispatchEvent(new Event('input'))`)
		})
	}

	for _, method := range []string{"paste", "upload"} {
		t.Run("large array navigation "+method, func(t *testing.T) {
			writes.Store(0)
			items := make([]string, 200)
			for i := range items {
				items[i] = resource(fmt.Sprintf("navigation-%d", i))
			}
			payload := "[" + strings.Join(items, ",") + "]"
			if method == "upload" {
				upload(payload)
			} else {
				run(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));document.querySelector('#validate-resource-editor').click()`, payload))
				check(`document.querySelector('#go-to-resource-review')===null`, "navigation offered during validation")
				c.waitFor(`resourcePreview!==null`)
			}
			check(`document.activeElement.id==='resource-preview'`, "validation completion moved focus")
			for _, width := range []int{1440, 375} {
				c.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": false})
				run(`const panel=document.querySelector('#resource-preview');window.scrollTo(0,scrollY+panel.getBoundingClientRect().top+panel.offsetHeight/2)`)
				check(`(() => {const b=document.querySelector('#go-to-resource-review');const r=b.getBoundingClientRect();return !b.closest('[hidden]') && r.top>=0 && r.bottom<innerHeight && r.left>=0 && r.right<=innerWidth && document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)===b})()`, "navigation not visible midway through large results")
				run(`document.querySelector('#go-to-resource-review').focus({preventScroll:true})`)
				for _, event := range []string{"keyDown", "keyUp"} {
					c.call("Input.dispatchKeyEvent", map[string]any{"type": event, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "text": "\r"})
				}
				check(`(() => {const h=document.querySelector('#resource-review-heading');const r=h.getBoundingClientRect();return document.activeElement===h && h.tabIndex===-1 && r.top>=0 && r.bottom<innerHeight})()`, "navigation did not scroll and focus review heading")
				check(`!document.querySelector('#confirm-resource-publish').checked && document.querySelector('#save-resource').disabled`, "navigation approved submission")
			}
			if writes.Load() != 0 {
				t.Fatal("navigation submitted resources")
			}
			run(`editor.value+=' ';editor.dispatchEvent(new Event('input'))`)
			check(`document.querySelector('#go-to-resource-review')===null`, "editing left stale navigation")
		})
	}
	for _, tc := range []struct {
		name, payload, want string
		validated           int32
	}{
		{"invalid array", `[{"id":"invalid-one"},{"id":"invalid-two"}]`, "Entry 2", 2},
		{"duplicate IDs", `[` + resource("duplicate") + `,` + resource(" duplicate ") + `]`, "duplicate ID", 2},
		{"mixed array", `[` + resource("mixed-valid") + `,null,{"id":"mixed-invalid"},` + resource("mixed-last") + `]`, "Entry 3", 3},
		{"empty array", `[]`, "non-empty array", 0},
		{"malformed JSON", `[{"id":`, "Invalid JSON", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validations.Store(0)
			writes.Store(0)
			upload(tc.payload)
			check(`document.querySelector('#save-resource').disabled && resourcePreview===null && document.querySelector('#go-to-resource-review')===null`, "invalid batch enabled save or navigation")
			check(fmt.Sprintf(`document.querySelector('#resource-preview').textContent.includes(%q)`, tc.want), "missing indexed/duplicate error")
			check(fmt.Sprintf(`editor.value===%q && document.querySelector('#resource-files').files.length===1`, tc.payload), "failed input was cleared")
			if validations.Load() != tc.validated || writes.Load() != 0 {
				t.Fatalf("validated %d want %d; writes %d", validations.Load(), tc.validated, writes.Load())
			}
			persisted("mixed-valid", false)
			persisted("mixed-last", false)
		})
	}
	t.Run("single object compatibility and cleanup", func(t *testing.T) {
		writes.Store(0)
		upload(resource("single-import"))
		check(`editor.value.length>0 && document.querySelector('#resource-files').files.length===1`, "preview cleared unsaved input")
		persisted("single-import", false)
		save()
		persisted("single-import", true)
		check(`editor.value==='' && document.querySelector('#resource-files').files.length===0 && document.querySelector('#builder-id').value===''`, "successful object import did not clear input")
	})
	t.Run("valid array with create and update", func(t *testing.T) {
		writes.Store(0)
		validations.Store(0)
		payload := `[` + strings.ReplaceAll(resource("single-import"), "Import Demo", "Updated") + `,` + resource("array-new") + `]`
		upload(payload)
		if writes.Load() != 0 || validations.Load() != 2 {
			t.Fatal("array was not fully validated before persistence")
		}
		check(`document.querySelector('#resource-preview').textContent.includes('This will update existing resource: single-import')`, "missing update review")
		save()
		persisted("array-new", true)
		updated, _, _ := server.store.GetResource("single-import")
		if updated.Title != "Updated" || writes.Load() != 2 {
			t.Fatal("array create/update failed")
		}
		check(`editor.value==='' && document.querySelector('#resource-files').files.length===0`, "successful array import did not clear input")
	})
	t.Run("partial persistence failure and retry", func(t *testing.T) {
		writes.Store(0)
		failWrite.Store(2)
		payload := `[` + resource("partial-one") + `,` + resource("partial-two") + `,` + resource("partial-three") + `]`
		upload(payload)
		save()
		persisted("partial-one", true)
		check(`document.querySelector('#go-to-resource-review')===null`, "partial failure left navigation")
		persisted("partial-two", false)
		persisted("partial-three", false)
		check(fmt.Sprintf(`editor.value===%q && document.querySelector('#resource-files').files.length===1 && document.querySelector('#resource-preview').textContent.includes('partial-one')`, payload), "partial failure lost input or saved-ID report")
		failWrite.Store(0)
		run(`await previewResource()`)
		save()
		persisted("partial-two", true)
		persisted("partial-three", true)
		check(`editor.value==='' && document.querySelector('#resource-files').files.length===0`, "retry did not clear successfully saved input")
	})
	t.Run("failed file corrected in raw editor", func(t *testing.T) {
		upload(`[{"id":`)
		run(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));await previewResource()`, resource("corrected")))
		save()
		persisted("corrected", true)
		check(`editor.value==='' && document.querySelector('#resource-files').files.length===0`, "corrected file was not cleared after save")
	})
	t.Run("refresh failure after persistence", func(t *testing.T) {
		upload(resource("refresh-saved"))
		failRefresh.Store(true)
		save()
		failRefresh.Store(false)
		persisted("refresh-saved", true)
		check(`editor.value==='' && document.querySelector('#resource-files').files.length===0 && document.querySelector('#resource-preview').textContent.includes('list could not be refreshed')`, "refresh error incorrectly retained successfully persisted input")
	})
	t.Run("pasted array", func(t *testing.T) {
		run(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));await previewResource()`, `[`+resource("pasted-one")+`,`+resource("pasted-two")+`]`))
		save()
		persisted("pasted-one", true)
		persisted("pasted-two", true)
		check(`editor.value===''`, "pasted array was not cleared after persistence")
	})
	t.Run("multiple files retain pending selection", func(t *testing.T) {
		run(fmt.Sprintf(`const files=new DataTransfer();files.items.add(new File([%q],'first.json'));files.items.add(new File(['[{"id":'],'second.json'));document.querySelector('#resource-files').files=files.files;await queueResourceFiles(Array.from(files.files));document.querySelector('#resource-file-queue button').click()`, resource("multi-first")))
		c.waitFor(`resourcePreview!==null`)
		save()
		persisted("multi-first", true)
		check(`editor.value==='' && document.querySelector('#resource-files').files.length===2`, "pending file selection was cleared")
		run(`document.querySelectorAll('#resource-file-queue button')[1].click()`)
		c.waitFor(`document.querySelector('#resource-preview').textContent.includes('Invalid JSON')`)
		check(`editor.value==='[{"id":'`, "failed file was not retained for correction")
		run(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));await previewResource()`, resource("multi-corrected")))
		save()
		persisted("multi-corrected", true)
		check(`document.querySelector('#resource-files').files.length===0`, "completed file selection was not cleared")
	})
	t.Run("failed first write retains input", func(t *testing.T) {
		writes.Store(0)
		failWrite.Store(1)
		payload := `[` + resource("failed-first") + `]`
		upload(payload)
		save()
		failWrite.Store(0)
		persisted("failed-first", false)
		check(fmt.Sprintf(`editor.value===%q && document.querySelector('#resource-files').files.length===1`, payload), "first-write failure cleared input")
	})
	t.Run("save completion preserves newer edits", func(t *testing.T) {
		upload(resource("slow-save"))
		delayWrite.Store(true)
		c.evaluate(`document.querySelector('#confirm-resource-publish').checked=true;publishResource();true`)
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("save did not start")
		}
		newer := resource("newer-draft")
		c.evaluate(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));true`, newer))
		release <- struct{}{}
		delayWrite.Store(false)
		c.waitFor(`!resourcePublishBusy`)
		persisted("slow-save", true)
		persisted("newer-draft", false)
		check(fmt.Sprintf(`editor.value===%q && document.querySelector('#resource-files').files.length===1`, newer), "late completion cleared newer input")
	})

}

package api

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChromiumResourceSourceReview(t *testing.T) {
	binary := os.Getenv("ODO_TEST_CHROMIUM")
	if binary == "" {
		t.Skip("set ODO_TEST_CHROMIUM to run source review checks")
	}
	s := newTestServer(t, "secret")
	createLocalTestUserWithRoles(t, s, "admin", "correct horse battery", []string{"admin"})
	source := filepath.Join(t.TempDir(), "resource.json")
	if err := os.WriteFile(source, []byte(strings.Replace(resourceImportJSON, `"status":"active"`, `"status":"active","show_in_catalog":false`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	listener := httptest.NewServer(s.Routes())
	defer listener.Close()
	address, _ := url.Parse(listener.URL)
	c := newHandoffChromium(t, binary, address.Host, "")
	c.call("Page.navigate", map[string]any{"url": listener.URL + "/admin"})
	c.waitFor(`document.querySelector('input[name="password"]')!==null`)
	c.evaluate(`document.querySelector('[name="username"]').value='admin';document.querySelector('[name="password"]').value='correct horse battery';document.forms[0].requestSubmit();true`)
	c.waitFor(`document.querySelector('#session-summary')?.textContent.includes('admin')`)
	c.evaluate(`document.querySelector('[data-section="config"]').click();document.querySelector('#load-resource-sources').click();true`)
	c.waitFor(`!document.querySelector('#add-resource-source').disabled`)
	c.evaluate(`document.querySelector('#add-resource-source').click();true`)
	if !c.evaluate(`document.activeElement.classList.contains('source-name')`) {
		t.Fatal("Add Source did not focus its name")
	}
	c.evaluate(fmt.Sprintf(`document.querySelector('.source-name').value='Test source';document.querySelector('.source-location').value=%q;document.querySelector('#save-resource-sources').click();true`, source))
	c.waitFor(`document.querySelector('#output').textContent.includes('Test source')`)
	c.evaluate(`document.querySelector('#check-resource-sources').click();true`)
	c.waitFor(`document.querySelector('#source-revision-id').value!==''`)
	live, _ := s.store.ListResources()
	if len(live) != 0 {
		t.Fatal("check auto-published source")
	}
	c.evaluate(`document.querySelector('#source-revision-id').value='';document.querySelector('#resource-source-status').click();true`)
	c.waitFor(`document.querySelector('#source-revision-id').value!=='' && document.querySelector('#output').textContent.includes('"trigger": "manual"')`)
	if !c.evaluate(`document.activeElement===document.querySelector('#output')`) {
		t.Fatal("status did not focus Output")
	}
	c.evaluate(`document.querySelector('#review-source-revision').click();true`)
	c.waitFor(`resourcePreview!==null && document.querySelector('#resource-preview').textContent.includes('import-demo')`)
	if !c.evaluate(`document.activeElement===editor && !document.querySelector('#resource-raw').hidden`) {
		t.Fatal("review did not reveal and focus Raw JSON")
	}
	if !c.evaluate(`JSON.parse(editor.value)[0].show_in_catalog===false && resourcePreview.entries[0].candidate.show_in_catalog===false`) {
		t.Fatal("staged source review lost catalog visibility")
	}
	c.evaluate(`document.querySelector('#confirm-resource-publish').checked=true;document.querySelector('#confirm-resource-publish').dispatchEvent(new Event('change'));document.querySelector('#save-resource').click();true`)
	c.waitFor(`!resourcePublishBusy && editor.value===''`)
	item, found, err := s.store.GetResource("import-demo")
	if err != nil || !found || item.ShowInCatalog == nil || *item.ShowInCatalog {
		t.Fatalf("reviewed source not saved: %v", err)
	}
	c.evaluate(`document.querySelector('[data-section="config"]').click();document.querySelector('#check-resource-sources').click();true`)
	c.waitFor(`document.querySelector('#output').textContent.includes('"unchanged": 1')`)
	if !c.evaluate(`document.querySelector('#source-revision-id').value===''`) {
		t.Fatal("unchanged source retained stale revision choice")
	}
}

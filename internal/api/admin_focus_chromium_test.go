package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"example.org/odo/internal/resources"
)

// Reuse the existing Chromium pipe runner with the real admin page and APIs.
func TestChromiumAdminActionFocus(t *testing.T) {
	binary := os.Getenv("ODO_TEST_CHROMIUM")
	if binary == "" {
		t.Skip("set ODO_TEST_CHROMIUM to run the admin focus regression")
	}
	server := newTestServer(t, "secret")
	createLocalTestUserWithRoles(t, server, "admin", "correct horse battery", []string{"admin"})
	if err := server.store.UpsertResource(resources.Resource{
		ID: "focus-resource", Title: "Focus Resource", Status: "active",
		EntryURLs: []string{"https://vendor.example/"},
		Domains:   []resources.DomainRule{{Host: "vendor.example", Behavior: "proxy", Role: "content"}},
	}); err != nil {
		t.Fatal(err)
	}
	var delay, fail atomic.Bool
	started, release := make(chan struct{}, 1), make(chan struct{}, 1)
	routes := server.Routes()
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/diagnostics/missed-rewrites/recent" {
			if delay.Load() {
				started <- struct{}{}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			if fail.Load() {
				http.Error(w, "diagnostic test failure", http.StatusInternalServerError)
				return
			}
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
	if !c.evaluate(`document.activeElement === document.body`) {
		t.Fatal("initial rendering moved focus")
	}
	// Activate real buttons through Chromium's keyboard events, including Space.
	activate := func(selector, key string) {
		t.Helper()
		if !c.evaluate(fmt.Sprintf(`(() => { const el=document.querySelector(%q); if (!el || el.disabled || !el.getClientRects().length) return false; el.focus(); el.scrollIntoView({block:'center'}); return true; })()`, selector)) {
			t.Fatalf("button unavailable: %s", selector)
		}
		code, keyCode := "Enter", 13
		if key == " " {
			code, keyCode = "Space", 32
		}
		for _, event := range []string{"keyDown", "keyUp"} {
			params := map[string]any{"type": event, "key": key, "code": code, "windowsVirtualKeyCode": keyCode}
			if event == "keyDown" {
				params["text"] = map[string]string{"Enter": "\r", " ": " "}[key]
			}
			c.call("Input.dispatchKeyEvent", params)
		}
	}
	expectFocus := func(selector string) {
		t.Helper()
		if !c.evaluate(fmt.Sprintf(`(() => { const el=document.querySelector(%q); if (!el || document.activeElement !== el) return false; const r=el.getBoundingClientRect(); return r.width>0 && r.height>0 && r.top>=0 && r.top<innerHeight && r.left>=0 && r.right<=innerWidth; })()`, selector)) {
			t.Logf("focus state: %s", c.call("Runtime.evaluate", map[string]any{"expression": fmt.Sprintf(`JSON.stringify({active:document.activeElement.tagName+'#'+document.activeElement.id,rect:document.querySelector(%q).getBoundingClientRect().toJSON(),width:innerWidth,height:innerHeight})`, selector), "returnByValue": true}))
			t.Fatalf("expected visible focus on %s", selector)
		}
	}
	for _, width := range []int{1440, 375} {
		t.Logf("viewport: %dpx", width)
		c.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": false})
		for _, section := range []string{"dashboard", "resources", "config", "diagnostics", "api-keys", "users", "auth", "settings"} {
			activate(`[data-section="`+section+`"]`, "Enter")
			expectFocus("#section-" + section + " h2")
		}
		activate(`[data-section="resources"]`, "Enter")
		activate("#load", "Enter")
		c.waitFor(`document.querySelector('#detail-edit-json') !== null`)
		expectFocus("#resource-list")
		activate("#resource-mode-advanced", "Enter")
		expectFocus("#builder-id")
		for _, row := range []struct{ button, list string }{
			{"add-domain", "builder-domains"}, {"add-header-rule", "builder-headers"},
			{"add-anonymous-rule", "builder-anonymous-rules"}, {"add-rewrite-rule", "builder-rewrite-rules"},
		} {
			hadRows := c.evaluate(fmt.Sprintf(`document.querySelector(%q).children.length > 0`, "#"+row.list))
			activate("#"+row.button, " ")
			expectFocus("#" + row.list + " .toolbar:last-child input")
			activate("#"+row.list+" .toolbar:last-child button", "Enter")
			if hadRows {
				expectFocus("#" + row.list + " .toolbar:last-child input")
			} else {
				expectFocus("#" + row.button)
			}
		}
		// Rendering a loaded builder must not focus its last generated Host.
		activate("#detail-load-builder", "Enter")
		expectFocus("#builder-id")
		activate("#resource-mode-basic", "Enter")
		expectFocus("#editor")
		activate("#resource-list .resource-actions button:nth-child(2)", "Enter")
		expectFocus("#editor")
		activate("#detail-edit-json", " ")
		expectFocus("#editor")
		for _, selector := range []string{"#detail-test", "#resource-list .resource-actions button:nth-child(5)", "#test"} {
			activate(selector, "Enter")
			c.waitFor(`document.querySelector('#output').textContent.includes('selected_resource_id')`)
			expectFocus("#output")
		}
		for _, action := range []struct{ section, button string }{
			{"resources", "resource-missed-rewrites"}, {"diagnostics", "missed-rewrites"}, {"dashboard", "dash-missed-rewrites"},
		} {
			activate(`[data-section="`+action.section+`"]`, "Enter")
			activate("#"+action.button, " ")
			c.waitFor(`document.querySelector('#output').textContent.includes('missed-rewrites/recent')`)
			expectFocus("#output")
		}
		for _, action := range []struct{ section, button, target string }{
			{"api-keys", "new-api-key", "api-key-editor"}, {"users", "new-user", "user-editor"},
			{"auth", "new-saml-provider", "saml-editor"}, {"settings", "settings-health", "output"},
		} {
			activate(`[data-section="`+action.section+`"]`, "Enter")
			activate("#"+action.button, "Enter")
			expectFocus("#" + action.target)
		}
	}
	activate(`[data-section="resources"]`, "Enter")
	// A delayed error still reaches Output, but cannot interrupt later editing.
	delay.Store(true)
	fail.Store(true)
	activate("#resource-missed-rewrites", "Enter")
	expectFocus("#output")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("diagnostic request did not start")
	}
	activate("#detail-edit-json", "Enter")
	c.evaluate(`window.savedScrollY=scrollY;true`)
	release <- struct{}{}
	c.waitFor(`document.querySelector('#output').textContent.includes('diagnostic test failure')`)
	expectFocus("#editor")
	if !c.evaluate(`scrollY===window.savedScrollY`) {
		t.Fatal("late response scrolled away from the editor")
	}
	delay.Store(false)
	activate("#resource-missed-rewrites", "Enter")
	c.waitFor(`document.querySelector('#output').textContent.includes('diagnostic test failure')`)
	expectFocus("#output")
	// Filtering is an update, not a request to move the typing cursor.
	c.evaluate(`document.querySelector('#resource-search').focus(); document.querySelector('#resource-search').value='Focus'; document.querySelector('#resource-search').dispatchEvent(new Event('input')); true`)
	if !c.evaluate(`document.activeElement.id==='resource-search'`) {
		t.Fatal("filter rendering stole focus")
	}
	activate("#new-resource", "Enter")
	expectFocus("#builder-id")
	// The two editor modes share one draft, including fields the builder cannot edit.
	for _, width := range []int{1440, 375} {
		c.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": false})
		activate("#new-resource", "Enter")
		expectFocus("#builder-id")
		if !c.evaluate(`document.querySelector('#resource-raw').hidden && !!(document.querySelector('#resource-advanced').compareDocumentPosition(document.querySelector('#resource-list')) & Node.DOCUMENT_POSITION_FOLLOWING)`) {
			t.Fatal("new resource did not prioritize the builder above the list")
		}
		activate("#resource-mode-basic", "Enter")
		c.evaluate(`editor.value=JSON.stringify({id:'draft-resource',title:'Draft',status:'disabled',tags:['keep'],description:'keep description',entry_urls:['https://vendor.example/','https://vendor.example/second'],domains:[{host:'first.example',behavior:'proxy',role:'content',reason:'first reason'},{host:'second.example',behavior:'proxy',role:'asset',reason:'second reason'}],cookie_policy:{enabled:true,jar_scope:'resource',allowed_cookie_domains:['vendor.example']},compatibility:{js_shim:false}});editor.dispatchEvent(new Event('input'));window.rawDraft=editor.value;true`)
		activate("#resource-mode-advanced", "Enter")
		expectFocus("#builder-id")
		activate("#resource-mode-basic", "Enter")
		if !c.evaluate(`editor.value===window.rawDraft`) {
			t.Fatal("mode switch changed raw draft")
		}
		activate("#resource-mode-advanced", "Enter")
		c.evaluate(`document.querySelector('#builder-title').value='Edited draft';document.querySelector('#builder-title').dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('#builder-entry-url').value='https://vendor.example/new';document.querySelector('#builder-entry-url').dispatchEvent(new Event('input',{bubbles:true}));true`)
		activate("#builder-domains .toolbar:first-child button", "Enter")
		activate("#resource-mode-basic", "Enter")
		if !c.evaluate(`(() => {const r=JSON.parse(editor.value);return r.title==='Edited draft' && r.status==='disabled' && r.tags[0]==='keep' && r.description==='keep description' && r.entry_urls.length===2 && r.entry_urls[1]==='https://vendor.example/second' && r.domains.length===1 && r.domains[0].reason==='second reason' && r.cookie_policy.jar_scope==='resource' && r.compatibility.js_shim===false;})()`) {
			t.Logf("draft: %s", c.call("Runtime.evaluate", map[string]any{"expression": "editor.value", "returnByValue": true}))
			t.Fatal("builder changes lost unexposed fields or row identity")
		}
		activate("#preview-resource", "Enter")
		c.waitFor(`document.querySelector('#resource-preview').textContent.includes('Validation successful')`)
		c.evaluate(`document.querySelector('#confirm-resource-publish').checked=true;document.querySelector('#confirm-resource-publish').dispatchEvent(new Event('change'));true`)
		activate("#resource-mode-advanced", "Enter")
		activate("#resource-mode-basic", "Enter")
		if !c.evaluate(`!document.querySelector('#save-resource').disabled && document.querySelector('#confirm-resource-publish').checked`) {
			t.Fatal("mode switch discarded validation or approval")
		}
		activate("#resource-mode-advanced", "Enter")
		activate("#add-anonymous-rule", "Enter")
		c.evaluate(`document.querySelector('.anon-notes').value='unfinished row';document.querySelector('.anon-notes').dispatchEvent(new Event('input',{bubbles:true}));true`)
		activate("#resource-mode-basic", "Enter")
		activate("#resource-mode-advanced", "Enter")
		if !c.evaluate(`document.querySelector('.anon-notes').value==='unfinished row' && document.querySelector('#save-resource').disabled && !document.querySelector('#confirm-resource-publish').checked`) {
			t.Fatal("partial row lost or edit failed to invalidate approval")
		}
		activate("#resource-mode-basic", "Enter")
		c.evaluate(`editor.value=JSON.stringify({id:'legacy',name:'Legacy',status:'active',sample_urls:['https://example.com/','https://example.com/second'],domains:[{host:'example.com',match:'exact',action:'proxy',role:'content'}]});editor.dispatchEvent(new Event('input'));true`)
		activate("#resource-mode-advanced", "Enter")
		c.evaluate(`document.querySelector('.domain-subdomains').checked=true;document.querySelector('.domain-subdomains').dispatchEvent(new Event('change',{bubbles:true}));document.querySelector('#builder-entry-url').value='';document.querySelector('#builder-entry-url').dispatchEvent(new Event('input',{bubbles:true}));true`)
		activate("#resource-mode-basic", "Enter")
		if !c.evaluate(`(() => {const r=JSON.parse(editor.value);return r.entry_urls[0]==='' && r.entry_urls[1]==='https://example.com/second' && r.domains[0].include_subdomains && r.domains[0].behavior==='proxy';})()`) {
			t.Fatal("legacy domain edit or cleared entry URL was lost")
		}
		for _, invalid := range []string{`{"id":`, `null`, `[]`, `{"domains":[null]}`} {
			c.evaluate(fmt.Sprintf(`editor.value=%q;editor.dispatchEvent(new Event('input'));true`, invalid))
			activate("#resource-mode-advanced", "Enter")
			expectFocus("#editor")
			if !c.evaluate(fmt.Sprintf(`editor.value===%q && document.querySelector('#resource-mode-error').textContent.length>0`, invalid)) {
				t.Fatal("invalid raw draft was discarded or hidden")
			}
		}
	}

}

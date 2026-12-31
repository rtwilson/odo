package ui

func AdminHTML() string {
	return `<!doctype html>
<html lang="en">
<head><link rel="icon" href="/favicon.ico">
  <meta charset="utf-8">
  <meta name="odo-csrf-cookie" content="odo_csrf">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>odo admin</title>
  <style>
    :root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, sans-serif; background: #101316; color: #f2f4f7; }
    body { margin: 0; }
    a { color: #8cc7ff; text-decoration: none; }
    a:hover { text-decoration: underline; }
    main { max-width: 1240px; margin: 0 auto; padding: 28px 20px 36px; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 16px; border-bottom: 1px solid #2b3138; padding-bottom: 16px; }
    h1 { margin: 0; font-size: 28px; letter-spacing: 0; }
    h2 { margin: 0 0 14px; font-size: 20px; letter-spacing: 0; }
    h3 { margin: 18px 0 10px; font-size: 16px; letter-spacing: 0; }
    .muted { color: #aab3bd; }
    .topbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 18px; }
    .layout { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: 20px; margin-top: 22px; align-items: start; }
    nav { position: sticky; top: 16px; display: grid; gap: 8px; }
    .nav-button, button, input, textarea { border: 1px solid #39414b; background: #181d22; color: #f2f4f7; border-radius: 6px; padding: 10px 12px; font: inherit; }
    button, .nav-button { cursor: pointer; background: #245c45; border-color: #327957; }
    button:hover, .nav-button:hover { background: #2c704f; }
    .nav-button { text-align: left; background: #1d242a; border-color: #303943; }
    .nav-button.active { background: #2c704f; border-color: #3f946a; }
    button.danger { background: #6b2f35; border-color: #9b3f49; }
    button.danger:hover { background: #7d3840; }
    button, input, select, textarea { box-sizing: border-box; min-width: 0; max-width: 100%; }
    .topbar > input { width: min(560px, 100%); }
    :focus-visible { outline: 2px solid #8cc7ff; outline-offset: 2px; }
    button, input, select, textarea, [tabindex="-1"] { scroll-margin-block: 12px; }
    label { color: #c5d0db; }
    .field { display: inline-grid; grid-template-columns: minmax(0, 1fr); gap: 4px; min-width: 0; max-width: 100%; flex: 1 1 200px; }
    .field > input, .field > select { width: 100%; }
    textarea { width: 100%; min-height: 340px; box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; line-height: 1.45; resize: vertical; }
    pre, .list, .table-wrap { overflow: auto; background: #181d22; border: 1px solid #2b3138; border-radius: 8px; padding: 12px; line-height: 1.45; }
    .card-list { display: grid; gap: 12px; }
    .resource-card { overflow-wrap: anywhere; background: #181d22; border: 1px solid #2b3138; border-radius: 8px; padding: 14px; }
    .resource-card.active { border-color: #5fb982; box-shadow: inset 4px 0 0 #5fb982; }
    .resource-card h4 { margin: 0 0 8px; font-size: 17px; letter-spacing: 0; }
    .resource-summary { display: grid; gap: 4px; margin: 0 0 10px; }
    .resource-summary div { overflow-wrap: anywhere; }
    .resource-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    details { margin-top: 8px; }
    summary { cursor: pointer; color: #cfe4ff; }
    .section { display: none; }
    .section.active { display: block; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin: 10px 0 16px; }
    .workspace { display: grid; grid-template-columns: 290px minmax(0, 1fr); gap: 18px; align-items: start; }
    .list { min-height: 340px; }
    .resource-item, .api-key-row, .user-row { display: block; width: 100%; text-align: left; margin-bottom: 8px; background: #1f262d; border-color: #303943; }
    .resource-item.active, .api-key-row.active, .user-row.active { background: #2c704f; border-color: #3f946a; }
    .sample { display: block; width: 100%; text-align: left; margin: 6px 0 10px; background: #222a32; border-color: #39424d; color: #cfe4ff; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border-bottom: 1px solid #2b3138; padding: 8px; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
    th { color: #c5d0db; font-weight: 600; }
    .output-title { margin-top: 22px; }
    footer { margin-top: 2rem; }
    #section-resources .workspace { grid-template-columns: minmax(0, 1fr); }
    #resource-list { grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); }
    #resource-preview, #resource-preview pre { white-space: pre-wrap; overflow-wrap: anywhere; }
    #resource-preview ul { padding-left: 20px; }
    #resource-review-navigation { position: sticky; top: 12px; z-index: 1; padding: 10px; background: #181d22; border: 1px solid #39414b; border-radius: 6px; white-space: normal; }
    .validation-error { color: #ffb4b4; }
    .validation-warning { color: #f5d48a; }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .resource-mode-button[aria-pressed="false"] { background: #1d242a; border-color: #303943; }
    @media (max-width: 860px) { .layout, .workspace { grid-template-columns: minmax(0, 1fr); } nav { position: static; grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>odo admin</h1>
      <span class="muted"><a href="/resources">Browse Resources</a> · <a href="/openapi.yaml">OpenAPI spec</a></span>
    </header>

    <section class="topbar" aria-label="Global admin controls">
      <input id="api-key" type="password" placeholder="Admin API Key" aria-label="Admin API Key">
      <span id="session-summary" class="muted">Loading current session...</span>
      <form method="post" action="/logout"><button>Logout</button></form>
      <span class="muted">Admin API Key is optional override mode and is used only in this page runtime.</span>
    </section>

    <div class="layout">
      <nav aria-label="Admin sections">
        <button class="nav-button active" data-section="dashboard">Dashboard</button>
        <button class="nav-button" data-section="resources" data-scopes="resources:read resources:write">Resources</button>
        <button class="nav-button" data-section="config" data-scopes="config:read config:write">Config</button>
        <button class="nav-button" data-section="diagnostics" data-scopes="diagnostics:read logs:read">Diagnostics / Logs</button>
        <button class="nav-button" data-section="api-keys" data-scopes="api_keys:read api_keys:write">API Keys</button>
        <button class="nav-button" data-section="users" data-scopes="users:read users:write">Users</button>
        <button class="nav-button" data-section="auth" data-scopes="auth:read auth:write">Auth / SAML</button>
        <button class="nav-button" data-section="settings" data-scopes="system:read">Settings / System</button>
      </nav>

      <div>
        <section id="section-dashboard" class="section active">
          <h2>Dashboard</h2>
          <div class="toolbar">
            <button id="dash-health">Health</button>
            <button id="dash-openapi">OpenAPI spec</button>
            <button id="dash-resources">Load Resources</button>
            <button id="dash-revisions">Load Config Revisions</button>
            <button id="dash-access-logs">Load Access Logs</button>
            <button id="dash-proxy-diagnostics">Load Proxy Diagnostics</button>
            <button id="dash-missed-rewrites">Load Missed Rewrites</button>
            <button id="dash-api-keys">Load API Keys</button>
            <button id="dash-users">Load Users</button>
          </div>
        </section>

        <section id="section-resources" class="section" data-resource-mode="advanced">
          <h2>Resources</h2>
          <div class="toolbar" role="group" aria-label="Resource editing mode">
            <button id="resource-mode-basic" class="resource-mode-button" aria-pressed="false" aria-controls="resource-raw">Raw JSON</button>
            <button id="resource-mode-advanced" class="resource-mode-button" aria-pressed="true" aria-controls="resource-advanced">Resource Config Builder</button>
          </div>
          <p id="resource-mode-error" role="alert"></p>
          <p class="muted">Use the builder for resource fields and Raw JSON for the complete configuration. Switching editors preserves your draft.</p>
          <div class="toolbar">
            <button id="load">Load Resources</button>
            <button id="new-resource">New Resource</button>
            <button id="delete-resource" class="danger">Delete Resource</button>
            <button id="export-filtered-json">Export Filtered JSON</button>
          </div>
          <div id="resource-advanced">
          <h3>Resource Config Builder</h3>
          <p class="muted">Edit resource fields here, or switch to Raw JSON for the complete configuration.</p>
          <p class="muted">Start with a title, entry URL, and main domain. Validate and review changes before saving. Add additional domains only when testing or diagnostics show they are needed. See docs/resource-how-to.md for the resource how-to guide.</p>
          <div class="toolbar">
            <label class="field">Resource ID<input id="builder-id" placeholder="example-resource"></label>
            <label class="field">Title<input id="builder-title" placeholder="Example Resource"></label>
            <label class="field">Entry URL<input id="builder-entry-url" placeholder="https://www.example.com/"></label>
          </div>
          <label><input id="builder-show-in-catalog" type="checkbox" checked aria-describedby="builder-catalog-help"> Show in resource catalog</label>
          <p id="builder-catalog-help" class="muted">Show this resource in the patron resource catalog. Unchecking hides it from the catalog; direct URLs still work when authentication and resource rules allow access.</p>
          <label class="field">HTTP upstream access<select id="builder-http-upstream" aria-describedby="builder-http-help"><option value="inherit">Use system setting</option><option value="true">Allow HTTP</option><option value="false">Require HTTPS</option></select></label>
          <p id="builder-http-help" class="muted">Override the system HTTP setting for this resource. HTTP upstream traffic is unencrypted. Use an explicit HTTP entry URL; this does not allow private IP destinations or disable certificate checks.</p>
          <div class="toolbar">
            <label><input type="checkbox" class="builder-method" value="GET" checked> GET</label>
            <label><input type="checkbox" class="builder-method" value="HEAD" checked> HEAD</label>
            <label><input type="checkbox" class="builder-method" value="POST" checked> POST</label>
            <label><input type="checkbox" class="builder-method" value="PUT"> PUT</label>
            <label><input type="checkbox" class="builder-method" value="PATCH"> PATCH</label>
            <label><input type="checkbox" class="builder-method" value="OPTIONS"> OPTIONS</label>
            <label><input type="checkbox" class="builder-method" value="DELETE"> DELETE</label>
          </div>
          <div class="toolbar">
            <label><input id="builder-cookie-enabled" type="checkbox" checked> Cookie policy enabled</label>
            <input id="builder-cookie-domains" placeholder="allowed cookie domains, comma-separated" aria-label="Allowed cookie domains">
          </div>
          <p class="muted">Hosts may be DNS names or exact IPv4/IPv6 addresses. An IP rule permits that address, including private networks; leave include subdomains unchecked. HTTP needs a separate opt-in. Loopback and link-local addresses remain blocked.</p>
          <div id="builder-domains" class="list"></div>
          <div class="toolbar"><button id="add-domain">Add Domain</button></div>
          <h3>Anonymous URL Rules</h3>
          <div id="builder-anonymous-rules" class="list"></div>
          <div class="toolbar"><button id="add-anonymous-rule">Add Anonymous Rule</button></div>
          <div id="builder-headers" class="list"></div>
          <div class="toolbar"><button id="add-header-rule">Add Header Rule</button></div>
          <h3>Content Rewrite Rules</h3>
          <div id="builder-rewrite-rules" class="list"></div>
          <div class="toolbar"><button id="add-rewrite-rule">Add Rewrite Rule</button></div>
          <div class="toolbar">
            <label><input id="builder-referer-recovery" type="checkbox" checked> referer recovery</label>
            <label><input id="builder-js-shim" type="checkbox" checked> JS shim</label>
            <label><input id="builder-app-data" type="checkbox" checked> app data recovery</label>
          </div>
          <div class="toolbar">
            <button id="generate-json">Generate JSON</button>
            <button id="validate-json">Validate JSON</button>
            <button id="save-builder-resource">Save as Resource</button>
            <button id="export-json">Export JSON</button>
            <button id="load-existing-builder">Load Existing Resource into Builder</button>
          </div>
          </div>
          <div id="resource-raw" hidden>
            <h3>Raw JSON Editor</h3>
            <p class="muted">Paste a resource JSON object or an array. Every entry must pass validation, with no duplicate IDs, before saving.</p>
            <textarea id="editor" spellcheck="false" aria-label="Resource JSON editor"></textarea>
          </div>
          <div class="toolbar"><button id="validate-resource-editor">Validate JSON</button><button id="preview-resource">Preview changes</button></div>
          <div id="resource-preview" class="resource-card" role="region" aria-label="Resource validation and preview" aria-live="polite">Validate and preview JSON before saving.</div>
          <h3 id="resource-review-heading" tabindex="-1">Review &amp; Save</h3>
          <div class="toolbar">
            <label><input id="confirm-resource-publish" type="checkbox" disabled> I reviewed the changes and want to publish this resource.</label>
            <button id="save-resource" disabled>Save Resource</button>
          </div>
          <h3>Resource List</h3>
          <p class="muted">The built-in admin UI is intentionally simple. Advanced customization and automation should use the documented JSON APIs.</p>
          <div class="toolbar">
            <label class="field">Search resources<input id="resource-search" placeholder="Search title, ID, entry URL, domain, tag, or notes"></label>
            <label class="field">Status<select id="resource-status-filter"><option value="all">all statuses</option><option value="active">active</option><option value="disabled">disabled</option><option value="inactive">inactive</option></select></label>
            <label class="field">Rule type<select id="resource-behavior-filter"><option value="all">all rule types</option><option value="proxy">has proxy domains</option><option value="anonymous">has anonymous URL rules</option><option value="rewrite">has content rewrite rules</option><option value="headers">has request header rules</option><option value="cookies">has cookie policy</option></select></label>
            <label class="field">Complexity<select id="resource-complexity-filter"><option value="all">all complexity</option><option value="simple">simple</option><option value="advanced">advanced</option></select></label>
            <label class="field">Tag<select id="resource-tag-filter"><option value="all">all tags</option></select></label>
            <label class="field">Sort by<select id="resource-sort"><option value="title">title</option><option value="id">id</option><option value="status">status</option><option value="updated_at">updated_at</option><option value="domain_count">domain count</option><option value="complexity">complexity</option></select></label>
            <label class="field">Sort order<select id="resource-order"><option value="asc">asc</option><option value="desc">desc</option></select></label>
          </div>
          <div class="workspace">
            <aside><div id="resource-list" class="card-list" role="region" aria-label="Resources">No resources loaded.</div></aside>
            <div>
              <div id="resource-detail" class="table-wrap" role="region" aria-label="Resource details">Select a resource to inspect domains, rules, compatibility, and actions.</div>
              <h3>Add or import resource</h3>
              <label class="field">Upload resource JSON files<input id="resource-files" type="file" accept=".json,application/json" multiple></label>
              <p class="muted">Up to 20 .json files, 1 MiB each. Each file may contain a resource object or an array. All entries must pass review before saving; failed input is retained.</p>
              <div id="resource-file-queue" class="card-list" aria-live="polite"></div>
              <details><summary>Resource sources</summary><p>Configure multiple local paths or HTTPS JSON URLs under Config → Resource sources. Check for updates, then review staged changes here before publishing.</p></details>
            </div>
          </div>
          <h3>Proxy Test</h3>
          <div class="toolbar">
            <label class="field">Target URL<input id="url" value="https://www.jstor.org/stable/example"></label>
            <button id="test">Test Rule</button>
            <button id="open-proxy">Open Through Proxy</button>
            <button id="fetch-proxy">Fetch Through Proxy</button>
            <button id="resource-missed-rewrites">Load Missed Rewrites</button>
          </div>
          <p class="muted">Proxy Test shows matched resource ID, matched domain rule, behavior, role, allowed/denied decision, denial reason, proxy_url, and fetch status when available.</p>
          <div id="resource-test-output" class="table-wrap">Select a resource or enter a target URL to test proxy matching.</div>

        </section>

        <section id="section-config" class="section">
          <h2>Config</h2>
          <div class="toolbar">
            <button id="validate">Validate Config</button>
            <button id="import">Import Config</button>
            <button id="revisions">Load Config Revisions</button>
          </div>
          <h3>Resource sources</h3>
          <p class="muted">Configure server-local JSON files or directories, or public HTTPS URLs serving a resource object or array. Checks validate and stage changes for review; they do not publish or delete live resources.</p>
          <div id="resource-sources" class="list" role="region" aria-label="Resource sources" tabindex="-1"></div>
          <div class="toolbar">
            <button id="load-resource-sources">Load Sources</button>
            <button id="add-resource-source" disabled>Add Source</button>
            <button id="save-resource-sources" disabled>Save Sources</button>
            <button id="check-resource-sources">Check for Updates</button>
            <button id="resource-source-status">Load Check Status</button>
          </div>
          <p class="muted">Save source changes before checking. Editing locations requires an administrator. Local paths are inside the Odo server or container. Directories include immediate .json files only.</p>
          <p class="muted">Automatic checks are disabled by default. Set APP_RESOURCE_CHECK_INTERVAL on the server to enable staging checks (for example, 15m). Load Check Status to see the latest result and staged revision.</p>
          <div class="toolbar">
            <label class="field">Staged revision ID<input id="source-revision-id" type="number" min="1"></label>
            <button id="review-source-revision">Review Staged Changes</button>
          </div>
        </section>

        <section id="section-diagnostics" class="section">
          <h2>Diagnostics / Logs</h2>
          <div class="toolbar">
            <button id="access-logs">Load Access Logs</button>
            <button id="proxy-diagnostics">Load Proxy Diagnostics</button>
            <button id="missed-rewrites">Load Missed Rewrites</button>
          </div>
        </section>

        <section id="section-api-keys" class="section">
          <h2>API Keys</h2>
          <div class="toolbar">
            <button id="load-api-keys">Load API Keys</button>
            <button id="new-api-key">New API Key</button>
            <button id="create-api-key">Create API Key</button>
            <button id="rotate-api-key">Rotate Selected Key</button>
            <button id="revoke-api-key" class="danger">Revoke Selected Key</button>
            <button id="delete-api-key" class="danger">Delete Selected Key</button>
          </div>
          <div id="api-key-table" class="table-wrap" role="region" aria-label="API keys">No API keys loaded.</div>
          <h3>API key JSON</h3>
          <textarea id="api-key-editor" spellcheck="false" aria-label="API key JSON editor"></textarea>
        </section>

        <section id="section-users" class="section">
          <h2>Users</h2>
          <div class="toolbar">
            <button id="load-users">Load Users</button>
            <label for="user-status-filter">User view</label>
            <select id="user-status-filter">
              <option value="current">Non-deleted users</option>
              <option value="deleted">Deleted users</option>
            </select>
            <button id="new-user" data-user-write hidden disabled>New User</button>
            <button id="create-user" data-user-write hidden disabled>Create User</button>
            <button id="update-user" data-user-write hidden disabled>Update User</button>
            <button id="set-user-password" data-user-write hidden disabled>Set Password</button>
            <button id="disable-user" class="danger" data-user-write hidden disabled>Disable</button>
            <button id="enable-user" data-user-write hidden disabled>Enable</button>
            <button id="lock-user" class="danger" data-user-write hidden disabled>Lock</button>
            <button id="unlock-user" data-user-write hidden disabled>Unlock</button>
            <button id="revoke-user-sessions" class="danger" data-user-write hidden disabled>Revoke Sessions</button>
          </div>
          <div class="workspace">
            <aside><div id="user-list" class="list" role="region" aria-label="Users">No users loaded.</div></aside>
            <div>
              <textarea id="user-editor" spellcheck="false" aria-label="User JSON editor"></textarea>
              <input id="user-password" type="password" placeholder="New user password" aria-label="New user password">
              <p id="user-lifecycle-summary" class="muted" aria-live="polite">Select a user to manage the account.</p>
              <button id="delete-user" class="danger" data-user-write hidden disabled>Delete User</button>
              <button id="restore-user" data-user-write hidden disabled>Restore User</button>
            </div>
          </div>
        </section>

        <section id="section-auth" class="section">
          <h2>Auth / SAML</h2>
          <p class="muted">Future SAML Service Provider configuration will live here.</p>
          <div class="toolbar">
            <button id="load-saml-providers">Load SAML Providers</button>
            <button id="new-saml-provider">New SAML Provider</button>
            <button id="save-saml-provider">Save SAML Provider</button>
            <button id="delete-saml-provider" class="danger">Delete SAML Provider</button>
            <button id="open-saml-metadata">Open SP Metadata</button>
          </div>
          <div id="saml-provider-list" class="list" role="region" aria-label="SAML providers">No SAML providers loaded.</div>
          <h3>SAML provider JSON</h3>
          <textarea id="saml-editor" spellcheck="false" aria-label="SAML provider JSON editor"></textarea>
        </section>

        <section id="section-settings" class="section">
          <h2>Settings / System</h2>
          <div class="toolbar">
            <button id="settings-health">Health check</button>
            <button id="settings-system">Load System Info</button>
            <button id="settings-openapi">OpenAPI spec</button>
          </div>
          <p class="muted">Runtime configuration is controlled by environment variables. Secrets are not displayed here.</p>
          <div id="system-info" class="table-wrap" role="region" aria-label="System information">System information not loaded.</div>

          <h3>Access-log patron keys</h3>
          <p class="muted">Access logs never record patron user or session IDs. Each patron appears as a pseudonymous key; this setting decides how long a key stays the same. Longer periods make repeated or automated use easier to spot; shorter ones link less activity together. Changes apply to new log lines only. Re-identifying a key requires the separate <code>logs:reidentify</code> scope and is audited.</p>
          <div class="toolbar">
            <button id="load-pseudonym-policy">Load key rotation</button>
          </div>
          <form id="pseudonym-policy-form">
            <label for="pseudonym-mode">Rotate keys</label>
            <select id="pseudonym-mode">
              <option value="time">On a schedule</option>
              <option value="session">Every login session</option>
              <option value="never">Never</option>
            </select>
            <label for="pseudonym-count">Every</label>
            <input id="pseudonym-count" type="number" min="1" max="366" value="1">
            <label for="pseudonym-unit" class="visually-hidden">Unit</label>
            <select id="pseudonym-unit">
              <option value="day">day(s)</option>
              <option value="week">week(s)</option>
              <option value="month" selected>month(s)</option>
            </select>
            <label for="pseudonym-reason">Reason for change</label>
            <input id="pseudonym-reason" type="text" minlength="10" maxlength="500" placeholder="Required, recorded in the audit log">
            <button id="save-pseudonym-policy" type="submit">Save key rotation</button>
          </form>
          <div id="pseudonym-policy-history" class="table-wrap" role="region" aria-label="Key rotation history">Key rotation not loaded.</div>
        </section>

        <h3 id="output-title" class="output-title">Output</h3>
        <pre id="output" tabindex="-1" role="region" aria-labelledby="output-title" aria-live="polite">Ready.</pre>
      </div>
    </div>
    <footer><small><a href="/about">Source &amp; license</a></small></footer>
  </main>

  <script>
    const output = document.querySelector('#output');
    const editor = document.querySelector('#editor');
    const apiKeyEditor = document.querySelector('#api-key-editor');
    const userEditor = document.querySelector('#user-editor');
    const samlEditor = document.querySelector('#saml-editor');
    const resourceList = document.querySelector('#resource-list');
    const resourceDetail = document.querySelector('#resource-detail');
    const resourceTestOutput = document.querySelector('#resource-test-output');
    const resourceSearch = document.querySelector('#resource-search');
    const resourceStatusFilter = document.querySelector('#resource-status-filter');
    const resourceBehaviorFilter = document.querySelector('#resource-behavior-filter');
    const resourceComplexityFilter = document.querySelector('#resource-complexity-filter');
    const resourceTagFilter = document.querySelector('#resource-tag-filter');
    const resourceSort = document.querySelector('#resource-sort');
    const resourceOrder = document.querySelector('#resource-order');
    const apiKeyTable = document.querySelector('#api-key-table');
    const userList = document.querySelector('#user-list');
    const samlProviderList = document.querySelector('#saml-provider-list');
    const systemInfo = document.querySelector('#system-info');
    const builderDomains = document.querySelector('#builder-domains');
    const builderHeaders = document.querySelector('#builder-headers');
    const builderAnonymousRules = document.querySelector('#builder-anonymous-rules');
    const builderRewriteRules = document.querySelector('#builder-rewrite-rules');
    function setResourceMode(value) {
      const mode = value === 'basic' ? 'basic' : 'advanced';
      document.querySelector('#section-resources').dataset.resourceMode = mode;
      document.querySelector('#resource-advanced').hidden = mode !== 'advanced';
      document.querySelector('#resource-raw').hidden = mode !== 'basic';
      document.querySelector('#resource-mode-basic').setAttribute('aria-pressed', String(mode === 'basic'));
      document.querySelector('#resource-mode-advanced').setAttribute('aria-pressed', String(mode === 'advanced'));

    }

    const resourceJSONLimit = 1024 * 1024;
    let resourcePreview = null;
    let resourcePreviewVersion = 0;
    let resourcePublishBusy = false;
    let resourceUploadVersion = 0;
    let resourceImportSource = null;
    let resourceFileImports = [];

    function updateResourcePublishControls() {
      const ready = !!resourcePreview && hasScope('resources:write') && !resourcePublishBusy;
      document.querySelector('#confirm-resource-publish').disabled = !ready;
      document.querySelector('#save-resource').disabled = !ready || !document.querySelector('#confirm-resource-publish').checked;
      const navigation = document.querySelector('#resource-review-navigation');
      if (navigation) navigation.hidden = !ready;
    }

    function invalidateResourcePreview() {
      resourcePreviewVersion++;
      resourcePreview = null;
      document.querySelector('#confirm-resource-publish').checked = false;
      document.querySelector('#save-resource').textContent = 'Save Resource';
      document.querySelector('#resource-preview').textContent = 'Validate and preview JSON before saving.';
      updateResourcePublishControls();
    }

    function stableResourceJSON(value) {
      if (Array.isArray(value)) return '[' + value.map(stableResourceJSON).join(',') + ']';
      if (value && typeof value === 'object') {
        return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + stableResourceJSON(value[key])).join(',') + '}';
      }
      return JSON.stringify(value);
    }

    function resourceChangeSummary(before, after) {
      if (!before) return ['New resource; no existing definition will be replaced.'];
      const changes = [];
      const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
      for (const key of Array.from(keys).sort()) {
        const oldValue = before[key], newValue = after[key];
        if (stableResourceJSON(oldValue) === stableResourceJSON(newValue)) continue;
        let action = !Object.prototype.hasOwnProperty.call(before, key) ? 'Added' : !Object.prototype.hasOwnProperty.call(after, key) ? 'Removed' : 'Changed';
        let detail = '';
        if (Array.isArray(oldValue) || Array.isArray(newValue)) {
          detail = ': ' + (Array.isArray(oldValue) ? oldValue.length : 0) + ' → ' + (Array.isArray(newValue) ? newValue.length : 0) + ' items';
        }
        changes.push(action + ' ' + key + detail);
      }
      return changes.length ? changes : ['No changes to the saved definition.'];
    }

    function resourcePreviewList(container, heading, values, className = '') {
      const title = document.createElement('h4');
      title.textContent = heading;
      title.className = className;
      const list = document.createElement('ul');
      for (const value of values) {
        const item = document.createElement('li');
        item.textContent = String(value);
        list.appendChild(item);
      }
      container.appendChild(title);
      container.appendChild(list);
    }

    function resourceWorkflowError(err) {
      const body = unwrap(err);
      if (err && err.status === 400 && body && Array.isArray(body.errors)) return body.errors;
      if (err && err.status === 400 && body && typeof body.error === 'string') return [body.error];
      if (err && err.status >= 500) return ['Unable to complete the request.' + (body && body.request_id ? ' Request ID: ' + body.request_id : '')];
      if (err && err.status === 401) return ['Sign in before managing resources.'];
      if (err && err.status === 403) return ['Resource read/write permissions and a valid session are required.'];
      if (err && err.status === 413) return ['Resource JSON must be at most 1 MiB.'];
      return ['Unable to complete the request. Check your connection and try again.'];
    }

    async function existingResource(id) {
      try { return unwrap(await api('/api/v1/resources/' + encodeURIComponent(id))); }
      catch (err) { if (err.status === 404) return null; throw err; }
    }

    function renderResourcePreview(panel, { candidate, before, validation }) {
      const heading = document.createElement('h4');
      heading.textContent = before ? 'This will update existing resource: ' + candidate.id : 'This will create a new resource: ' + candidate.id;
      panel.appendChild(heading);
      resourcePreviewList(panel, 'Validation successful', [
        'Title: ' + resourceTitle(candidate), 'ID: ' + candidate.id, 'Status: ' + candidate.status,
        'Entry URLs: ' + ((candidate.entry_urls || candidate.sample_urls || []).join(', ') || 'none'),
        'Domains: ' + (candidate.domains || []).length,
        'Anonymous URL rules: ' + (candidate.anonymous_url_rules || []).length,
        'Content rewrite rules: ' + (candidate.content_rewrite_rules || []).length,
        'Request header rules: ' + (candidate.request_header_rules || []).length
      ]);
      resourcePreviewList(panel, 'Warnings', validation.warnings && validation.warnings.length ? validation.warnings : ['None.'], 'validation-warning');
      resourcePreviewList(panel, 'Changes', resourceChangeSummary(before, candidate));
      const raw = document.createElement('details');
      const label = document.createElement('summary');
      label.textContent = 'JSON that will be saved (after server normalization)';
      const json = document.createElement('pre');
      json.textContent = JSON.stringify(candidate, null, 2);
      raw.appendChild(label);
      raw.appendChild(json);
      panel.appendChild(raw);
    }

    async function previewResource() {
      invalidateResourcePreview();
      const version = resourcePreviewVersion;
      const draft = editor.value;
      const source = resourceImportSource;
      const panel = document.querySelector('#resource-preview');
      if (new Blob([draft]).size > resourceJSONLimit) {
        resourcePreviewList(panel, 'Errors', ['Resource JSON must be at most 1 MiB.'], 'validation-error');
        return;
      }
      let parsed;
      try { parsed = JSON.parse(draft); }
      catch (_) {
        resourcePreviewList(panel, 'Errors', ['Invalid JSON. Check quotes, commas, and brackets.'], 'validation-error');
        return;
      }
      const batch = Array.isArray(parsed);
      const values = batch ? parsed : [parsed];
      if (batch) setResourceMode('basic');
      if (!values.length) {
        resourcePreviewList(panel, 'Errors', ['Provide a resource object or a non-empty array of resources.'], 'validation-error');
        return;
      }
      panel.textContent = 'Validating with Odo…';
      const entries = [], errors = [], ids = new Map();
      for (const [index, value] of values.entries()) {
        if (version !== resourcePreviewVersion || editor.value !== draft) return;
        const entryLabel = 'Entry ' + (index + 1);
        if (!value || typeof value !== 'object' || Array.isArray(value)) {
          errors.push(entryLabel + ': expected a resource object.');
          continue;
        }
        const id = typeof value.id === 'string' ? value.id.trim() : '';
        if (id) {
          if (ids.has(id)) errors.push(entryLabel + ': duplicate ID "' + id + '" (also entry ' + ids.get(id) + ').');
          else ids.set(id, index + 1);
        }
        try {
          const validation = unwrap(await api('/api/v1/resources/validate', { method: 'POST', body: JSON.stringify(value) }));
          const candidate = validation.normalized;
          if (new Blob([JSON.stringify(candidate)]).size > resourceJSONLimit) {
            errors.push(entryLabel + ': normalized resource JSON exceeds 1 MiB.');
            continue;
          }
          const before = await existingResource(candidate.id);
          entries.push({ candidate, before, validation, index });
        } catch (err) {
          for (const error of resourceWorkflowError(err)) errors.push(entryLabel + (id ? ' (' + id + ')' : '') + ': ' + error);
        }
      }
      if (version !== resourcePreviewVersion || editor.value !== draft) return;
      panel.textContent = '';
      if (errors.length) resourcePreviewList(panel, 'Errors — nothing will be saved', errors, 'validation-error');
      if (!errors.length && batch) {
        const navigation = document.createElement('div');
        navigation.id = 'resource-review-navigation';
        navigation.hidden = true;
        const summary = document.createElement('p');
        summary.textContent = 'Validation successful for all ' + entries.length + ' resources. Review the details below before approving.';
        const button = document.createElement('button');
        button.id = 'go-to-resource-review';
        button.type = 'button';
        button.textContent = 'Go to Review & Save';
        button.addEventListener('click', () => {
          if (!resourcePreview || document.querySelector('#confirm-resource-publish').disabled) return;
          focusArea(document.querySelector('#resource-review-heading'));
        });
        navigation.append(summary, button);
        panel.appendChild(navigation);
      }
      for (const entry of entries) {
        if (batch) resourcePreviewList(panel, 'Entry ' + (entry.index + 1), [entry.candidate.id]);
        renderResourcePreview(panel, entry);
      }
      if (errors.length) return;
      resourcePreview = { entries, draft, version, source };
      document.querySelector('#save-resource').textContent = batch ? 'Save ' + entries.length + ' resources' : entries[0].before ? 'Update existing resource' : 'Save as new resource';
      updateResourcePublishControls();
    }

    function clearPersistedImport(preview) {
      const source = preview.source;
      if (source && source.version === resourceUploadVersion && source.text === preview.draft) {
        source.saved = true;
        source.text = '';
        source.label.textContent = source.file.name + ' — Saved';
        source.review.disabled = true;
        if (resourceFileImports.every(item => item.saved)) {
          document.querySelector('#resource-files').value = '';
          document.querySelector('#resource-file-queue').textContent = '';
          resourceFileImports = [];
        }
      }
      // Never erase a newer draft or another file selected during the save.
      if (resourcePreview !== preview || editor.value !== preview.draft) return false;
      invalidateResourcePreview();
      editor.value = '';
      loadBuilder({});
      resourceImportSource = null;
      selectedResourceId = '';
      resourceDetail.textContent = 'Select a resource to inspect domains, rules, compatibility, and actions.';
      return true;
    }

    async function publishResource() {
      if (resourcePublishBusy || !resourcePreview || !document.querySelector('#confirm-resource-publish').checked || !hasScope('resources:write')) return;
      const preview = resourcePreview;
      if (editor.value !== preview.draft) { invalidateResourcePreview(); return; }
      resourcePublishBusy = true;
      updateResourcePublishControls();
      const saved = [];
      let completed = false;
      let resultVersion = preview.version;
      try {
        // Check every saved definition before the first write, not partway through a batch.
        for (const entry of preview.entries) {
          const current = await existingResource(entry.candidate.id);
          if (resourcePreview !== preview || editor.value !== preview.draft) return;
          if (stableResourceJSON(current) !== stableResourceJSON(entry.before)) {
            await previewResource();
            const notice = document.createElement('p');
            notice.textContent = 'The saved resource changed since your preview. Review it again and confirm before saving.';
            document.querySelector('#resource-preview').prepend(notice);
            return;
          }
        }
        for (const entry of preview.entries) {
          const path = entry.before ? '/api/v1/resources/' + encodeURIComponent(entry.candidate.id) : '/api/v1/resources';
          await api(path, { method: entry.before ? 'PUT' : 'POST', body: JSON.stringify(entry.candidate) });
          saved.push(entry.candidate.id);
        }
        completed = true;
        const cleared = clearPersistedImport(preview);
        if (cleared) resultVersion = resourcePreviewVersion;
        if (cleared) document.querySelector('#resource-preview').textContent = 'Saved resources: ' + saved.join(', ');
        await loadResources();
      } catch (err) {
        // A failed or partially completed batch retains the entire input for correction/review.
        if (resourcePreviewVersion === resultVersion) {
          invalidateResourcePreview();
          const panel = document.querySelector('#resource-preview');
          panel.textContent = completed ? 'Resources were saved, but the list could not be refreshed.' : 'Import incomplete. Input retained. Preview again before retrying.';
          if (saved.length) resourcePreviewList(panel, 'Saved resources', saved);
          resourcePreviewList(panel, 'Errors', resourceWorkflowError(err), 'validation-error');
        }
      } finally {
        resourcePublishBusy = false;
        updateResourcePublishControls();
      }
    }

    async function queueResourceFiles(files) {
      const version = ++resourceUploadVersion;
      resourceFileImports = [];
      resourceImportSource = null;
      const queue = document.querySelector('#resource-file-queue');
      queue.textContent = '';
      if (files.length > 20) { queue.textContent = 'Select at most 20 JSON files at a time.'; return; }
      // Register every selected file before reading, so an early save cannot clear pending files.
      resourceFileImports = files.map(file => ({ file, version, saved: false }));
      for (const source of resourceFileImports) {
        const file = source.file;
        if (version !== resourceUploadVersion) return;
        const row = document.createElement('div');
        row.className = 'resource-card';
        const label = document.createElement('p');
        source.label = label;
        label.textContent = file.name;
        row.appendChild(label);
        queue.appendChild(row);
        if (!file.name.toLowerCase().endsWith('.json')) { label.textContent += ' — Only .json files are accepted.'; continue; }
        if (file.size > resourceJSONLimit) { label.textContent += ' — File exceeds 1 MiB.'; continue; }
        try {
          source.text = await file.text();
          if (version !== resourceUploadVersion) return;
        } catch (_) {
          if (version !== resourceUploadVersion) return;
          label.textContent += ' — Could not read file. Select it again to retry.';
          continue;
        }
        label.textContent += ' — Pending review';
        const review = document.createElement('button');
        source.review = review;
        review.textContent = 'Review JSON';
        review.addEventListener('click', async () => {
          // Selecting/uploading a file never writes a resource; malformed input stays editable.
          invalidateResourcePreview();
          resourceImportSource = source;
          editor.value = source.text;
          setResourceMode('basic');
          focusArea(document.querySelector('#resource-preview'));
          await previewResource();
        });
        row.appendChild(review);
      }
    }

    function resourceDraftChanged() {
      if (resourceImportSource) resourceImportSource.text = editor.value;
      invalidateResourcePreview();
    }

    let resources = [];
    let apiKeys = [];
    let users = [];
    let samlProviders = [];
    let selectedResourceId = '';
    let selectedAPIKeyId = '';
    let selectedUserId = '';
    let userLifecycleBusy = false;
    let userListVersion = 0;
    let sessionLoadVersion = 0;
    let selectedSAMLProviderId = '';
    let currentSession = { authenticated: false, scopes: [] };

    const template = {
      id: 'new-resource',
      name: 'New Resource',
      status: 'active',
      description: '',
      tags: ['test'],
      domains: [
        { host: 'example.com', match: 'exact', role: 'content', action: 'proxy' }
      ],
      sample_urls: ['https://example.com/']
    };

    const apiKeyTemplate = {
      name: 'Local admin',
      scopes: ['admin'],
      expires_at: null
    };

    const userTemplate = {
      username: 'new-user',
      email: '',
      display_name: 'New User',
      password: '',
      roles: ['user'],
      status: 'active'
    };

    const samlProviderTemplate = {
      id: 'campus-shibboleth',
      name: 'Campus Shibboleth',
      status: 'active',
      entity_id: '',
      acs_url: '',
      sign_authn_requests: true,
      require_signed_assertions: true,
      require_signed_responses: true,
      attribute_mappings: {
        subject: 'urn:oid:0.9.2342.19200300.100.1.1',
        email: 'urn:oid:0.9.2342.19200300.100.1.3',
        affiliation: 'urn:oid:1.3.6.1.4.1.5923.1.1.1.1',
        entitlement: 'urn:oid:1.3.6.1.4.1.5923.1.1.1.7'
      },
      session_ttl_minutes: 480,
      idle_timeout_minutes: 60
    };

    const show = value => output.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);

    function focusArea(element) {
      if (!element || !element.isConnected) return;
      const section = element.closest('.section');
      if (section) switchSection(section.id.slice('section-'.length));
      if (element.closest('#resource-advanced')) setResourceMode('advanced');
      if (element.closest('#resource-raw')) setResourceMode('basic');
      if (!element.matches('input, select, textarea, button, a[href], [tabindex]')) element.tabIndex = -1;
      element.focus({ preventScroll: true });
      element.scrollIntoView({ behavior: 'auto', block: 'start', inline: 'nearest' });
    }

    async function runOutputAction(action) {
      show('Loading…');
      focusArea(output);
      // Move focus only when the action starts, never when a late response arrives.
      try { await action(); } catch (err) { show(err); }
    }

    function removeBuilderRow(row, addButtonID) {
      const adjacent = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      syncBuilderDraft();
      focusArea(adjacent ? adjacent.querySelector('input') : document.getElementById(addButtonID));
    }

    function addDomainRow(value = {}) {
      const row = document.createElement('div');
      row.className = 'toolbar';
      row.resourceValue = value;
      row.innerHTML = '<input class="domain-host" placeholder="host" aria-label="Host">' +
        '<select class="domain-behavior"><option>proxy</option><option>cookie_domain</option><option>redirect_only</option><option>block</option><option>external_allow</option></select>' +
        '<label><input type="checkbox" class="domain-subdomains"> include subdomains</label>' +
        '<select class="domain-role"><option>content</option><option>asset</option><option>api</option><option>auth</option><option>redirect</option><option>cookie</option><option>unknown</option></select>' +
        '<label><input type="checkbox" class="domain-rewrite-js"> rewrite_javascript</label>' +
        '<input class="domain-notes" placeholder="notes">' +
        '<button type="button" class="danger">Remove row</button>';
      row.querySelector('.domain-host').value = value.host || '';
      row.querySelector('.domain-behavior').value = domainBehavior(value);
      row.querySelector('.domain-subdomains').checked = !!value.include_subdomains || value.match === 'subdomain';
      row.querySelector('.domain-role').value = value.role || 'content';
      row.querySelector('.domain-rewrite-js').checked = !!value.rewrite_javascript;
      row.querySelector('.domain-notes').value = value.notes || '';
      row.querySelector('button').addEventListener('click', () => removeBuilderRow(row, 'add-domain'));
      builderDomains.appendChild(row);
      return row;
    }

    function addHeaderRuleRow(value = {}) {
      const row = document.createElement('div');
      row.className = 'toolbar';
      row.resourceValue = value;
      row.innerHTML = '<input class="header-name" placeholder="Header name">' +
        '<select class="header-action"><option>remove</option><option>preserve</option></select>' +
        '<select class="header-phase"><option>request</option><option>response</option></select>' +
        '<button type="button" class="danger">Remove row</button>';
      row.querySelector('.header-name').value = value.name || '';
      row.querySelector('.header-action').value = value.action || 'remove';
      row.querySelector('.header-phase').value = value.phase || 'request';
      row.querySelector('button').addEventListener('click', () => removeBuilderRow(row, 'add-header-rule'));
      builderHeaders.appendChild(row);
      return row;
    }

    function addAnonymousRuleRow(value = {}) {
      const row = document.createElement('div');
      row.className = 'toolbar';
      row.resourceValue = value;
      row.innerHTML = '<input class="anon-pattern" placeholder="https://host/path/*">' +
        '<select class="anon-behavior"><option>allow_public_proxy</option><option>block</option></select>' +
        '<input class="anon-methods" placeholder="GET, HEAD">' +
        '<input class="anon-notes" placeholder="notes">' +
        '<button type="button" class="danger">Remove Rule</button>';
      row.querySelector('.anon-pattern').value = value.pattern || '';
      row.querySelector('.anon-behavior').value = value.behavior || 'allow_public_proxy';
      row.querySelector('.anon-methods').value = (value.methods || ['GET', 'HEAD']).join(', ');
      row.querySelector('.anon-notes').value = value.notes || '';
      row.querySelector('button').addEventListener('click', () => removeBuilderRow(row, 'add-anonymous-rule'));
      builderAnonymousRules.appendChild(row);
      return row;
    }

    function addRewriteRuleRow(value = {}) {
      const row = document.createElement('div');
      row.className = 'toolbar';
      row.resourceValue = value;
      row.innerHTML = '<input class="rewrite-types" placeholder="text/html, application/javascript">' +
        '<input class="rewrite-find" placeholder="Find">' +
        '<input class="rewrite-replace" placeholder="Replace">' +
        '<button type="button" class="danger">Remove Rule</button>';
      row.querySelector('.rewrite-types').value = (value.content_types || ['text/html']).join(', ');
      row.querySelector('.rewrite-find').value = value.find || '';
      row.querySelector('.rewrite-replace').value = value.replace || '';
      row.querySelector('button').addEventListener('click', () => removeBuilderRow(row, 'add-rewrite-rule'));
      builderRewriteRules.appendChild(row);
      return row;
    }

    function switchSection(name) {
      for (const section of document.querySelectorAll('.section')) section.classList.remove('active');
      for (const button of document.querySelectorAll('.nav-button')) button.classList.toggle('active', button.dataset.section === name);
      const target = document.querySelector('#section-' + name);
      if (target) target.classList.add('active');
    }

    for (const button of document.querySelectorAll('.nav-button')) {
      button.addEventListener('click', () => focusArea(document.querySelector('#section-' + button.dataset.section + ' h2')));
    }

    function adminHeaders(extra = {}, needsAuth = true) {
      const apiKey = document.querySelector('#api-key').value.trim();
      const method = (extra['X-Odo-Method'] || '').toUpperCase();
      const unsafe = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
      const csrfName = document.querySelector('meta[name="odo-csrf-cookie"]').content;
      const csrf = document.cookie.split('; ').find(row => row.startsWith(csrfName + '='));
      return {
        'Content-Type': 'application/json',
        ...(needsAuth && apiKey ? { 'Authorization': 'Bearer ' + apiKey } : {}),
        ...(needsAuth && !apiKey && unsafe && csrf ? { 'X-Odo-CSRF': decodeURIComponent(csrf.split('=')[1]) } : {}),
        ...extra
      };
    }

    async function api(path, options = {}) {
      const method = options.method || 'GET';
      const needsAuth = options.auth !== false;
      const extraHeaders = { ...(options.headers || {}), 'X-Odo-Method': method };
      const headers = adminHeaders(extraHeaders, needsAuth);
      delete headers['X-Odo-Method'];
      const response = await fetch(path, { ...options, method, headers });
      const text = await response.text();
      let body = text;
      try { body = text ? JSON.parse(text) : null; } catch (_) {}
      const result = { method, url: path, status: response.status, ok: response.ok, body };
      if (!response.ok) throw result;
      return result;
    }

    function unwrap(result) {
      return result && Object.prototype.hasOwnProperty.call(result, 'body') ? result.body : result;
    }

    function hasScope(scope) {
      const scopes = currentSession.scopes || [];
      return scopes.includes('admin') || scopes.includes(scope);
    }

    function hasAnyScope(scopesText) {
      if (!scopesText) return true;
      return scopesText.split(/\s+/).filter(Boolean).some(hasScope);
    }

    function applyPermissions() {
      document.querySelector('#add-resource-source').disabled = !resourceSourcesLoaded || !hasScope('admin');
      document.querySelector('#save-resource-sources').disabled = !resourceSourcesLoaded || !hasScope('admin');
      for (const button of document.querySelectorAll('.nav-button[data-scopes]')) {
        button.hidden = !hasAnyScope(button.dataset.scopes);
      }
      const canWriteResources = hasScope('resources:write');
      for (const id of ['new-resource', 'delete-resource', 'save-builder-resource', 'validate-resource-editor', 'preview-resource', 'resource-files']) {
        const el = document.querySelector('#' + id);
        if (el) el.disabled = !canWriteResources;
      }
      updateResourcePublishControls();
      updateUserControls();
      document.querySelector('#session-summary').textContent = currentSession.authenticated
        ? ((currentSession.display_name || currentSession.username || currentSession.name || currentSession.subject_type) + ' | roles: ' + (currentSession.roles || []).join(', ') + ' | scopes: ' + (currentSession.scopes || []).join(', '))
        : 'Not signed in';
    }

    async function loadSession() {
      const version = ++sessionLoadVersion;
      try {
        const result = await api('/api/v1/session/me');
        if (version !== sessionLoadVersion) return;
        currentSession = unwrap(result) || { authenticated: false, scopes: [] };
        applyPermissions();
      } catch (err) {
        if (version !== sessionLoadVersion) return;
        currentSession = { authenticated: false, scopes: [] };
        applyPermissions();
      }
    }

    function proxyURL(raw) {
      return '/odo?url=' + encodeURIComponent(new URL(raw).href);
    }

    function summarizeMissedRewrites(data) {
      const summary = {};
      for (const event of data.events || []) {
        const key = [
          event.recovered_target_host || 'unknown-host',
          event.request_kind || 'unknown',
          event.recovery_action || 'not_recovered',
          event.upstream_status || 0
        ].join(' | ');
        summary[key] = (summary[key] || 0) + 1;
      }
      return { summary, events: data.events || [] };
    }

    function setEditor(value) {
      invalidateResourcePreview();
      resourceImportSource = null;
      editor.value = JSON.stringify(value, null, 2);
      loadBuilder(value);
      selectedResourceId = value.id || '';
      const entry = firstEntryURL(value);
      if (entry) document.querySelector('#url').value = entry;
      renderResourceDetail(value);
      renderResources();
    }

    function selectedResource() {
      return resources.find(resource => resource.id === selectedResourceId) || null;
    }

    function firstEntryURL(resource) {
      return ((resource || {}).entry_urls || (resource || {}).sample_urls || [''])[0] || '';
    }

    function resourceTitle(resource) {
      return resource.title || resource.name || resource.id || '';
    }

    function domainBehavior(domain) {
      return domain.behavior || domain.action || (domain.role === 'blocked' ? 'block' : 'proxy');
    }

    function resourceComplexity(resource) {
      const methods = resource.http_methods || ['GET', 'HEAD', 'POST'];
      const behaviors = new Set((resource.domains || []).map(domainBehavior));
      const basicHeaderRules = (resource.request_header_rules || []).filter(rule => rule.name !== 'X-Requested-With' || rule.action !== 'remove');
      const advanced = (resource.anonymous_url_rules || []).length ||
        (resource.content_rewrite_rules || []).length ||
        basicHeaderRules.length ||
        (resource.domains || []).length > 2 ||
        behaviors.size > 1 ||
        methods.some(method => !['GET', 'HEAD', 'POST'].includes(method));
      return advanced ? 'advanced' : 'simple';
    }

    function resourceSearchText(resource) {
      return [
        resourceTitle(resource),
        resource.id,
        ...(resource.entry_urls || []),
        ...((resource.domains || []).map(domain => [domain.host, domain.notes, domain.role, domain.behavior].join(' '))),
        ...(resource.tags || []),
        resource.description || ''
      ].join(' ').toLowerCase();
    }

    function filteredResources() {
      const search = resourceSearch.value.trim().toLowerCase();
      const status = resourceStatusFilter.value;
      const behavior = resourceBehaviorFilter.value;
      const complexity = resourceComplexityFilter.value;
      const tag = resourceTagFilter.value;
      let items = resources.filter(resource => {
        if (search && !resourceSearchText(resource).includes(search)) return false;
        if (status !== 'all' && (resource.status || 'active') !== status) return false;
        if (tag !== 'all' && !(resource.tags || []).includes(tag)) return false;
        if (complexity !== 'all' && resourceComplexity(resource) !== complexity) return false;
        if (behavior === 'proxy' && !(resource.domains || []).some(domain => domainBehavior(domain) === 'proxy')) return false;
        if (behavior === 'anonymous' && !(resource.anonymous_url_rules || []).length) return false;
        if (behavior === 'rewrite' && !(resource.content_rewrite_rules || []).length) return false;
        if (behavior === 'headers' && !(resource.request_header_rules || []).length) return false;
        if (behavior === 'cookies' && !(resource.cookie_policy || {}).enabled) return false;
        return true;
      });
      const sort = resourceSort.value;
      const dir = resourceOrder.value === 'desc' ? -1 : 1;
      items = items.slice().sort((a, b) => {
        const av = sort === 'title' ? resourceTitle(a).toLowerCase() :
          sort === 'id' ? (a.id || '') :
          sort === 'status' ? (a.status || 'active') :
          sort === 'updated_at' ? (a.updated_at || '') :
          sort === 'domain_count' ? (a.domains || []).length :
          resourceComplexity(a);
        const bv = sort === 'title' ? resourceTitle(b).toLowerCase() :
          sort === 'id' ? (b.id || '') :
          sort === 'status' ? (b.status || 'active') :
          sort === 'updated_at' ? (b.updated_at || '') :
          sort === 'domain_count' ? (b.domains || []).length :
          resourceComplexity(b);
        return av < bv ? -1 * dir : av > bv ? 1 * dir : 0;
      });
      return items;
    }

    function refreshTagFilter() {
      const current = resourceTagFilter.value;
      const tags = Array.from(new Set(resources.flatMap(resource => resource.tags || []))).sort();
      resourceTagFilter.textContent = '';
      const all = document.createElement('option');
      all.value = 'all';
      all.textContent = 'all tags';
      resourceTagFilter.appendChild(all);
      for (const tag of tags) {
        const option = document.createElement('option');
        option.value = tag;
        option.textContent = tag;
        resourceTagFilter.appendChild(option);
      }
      resourceTagFilter.value = tags.includes(current) ? current : 'all';
    }

    function summarizeList(items, emptyText) {
      return items && items.length ? items.join(', ') : emptyText;
    }

    function renderResourceDetail(resource) {
      if (!resource) {
        resourceDetail.textContent = 'Select a resource to inspect domains, rules, compatibility, and actions.';
        return;
      }
      const groups = {};
      for (const domain of resource.domains || []) {
        const behavior = domainBehavior(domain);
        groups[behavior] = groups[behavior] || [];
        groups[behavior].push(domain.host + (domain.include_subdomains || domain.match === 'subdomain' ? ' + subdomains' : '') + (domain.role ? ' (' + domain.role + ')' : ''));
      }
      const table = document.createElement('table');
      const rows = [
        ['title', resourceTitle(resource)],
        ['id', resource.id || ''],
        ['status', resource.status || 'active'],
        ['tags', summarizeList(resource.tags || [], 'none')],
        ['entry URLs', summarizeList(resource.entry_urls || resource.sample_urls || [], 'none')],
        ['domains by behavior', Object.entries(groups).map(([key, value]) => key + ': ' + value.join(', ')).join(' | ') || 'none'],
        ['HTTP methods', summarizeList(resource.http_methods || ['GET', 'HEAD', 'POST'], 'default')],
        ['cookie policy', (resource.cookie_policy || {}).enabled ? 'enabled; domains: ' + summarizeList((resource.cookie_policy || {}).allowed_cookie_domains || [], 'resource') : 'disabled'],
        ['request header rules', String((resource.request_header_rules || []).length)],
        ['anonymous URL rules', String((resource.anonymous_url_rules || []).length)],
        ['content rewrite rules', String((resource.content_rewrite_rules || []).length)],
        ['compatibility flags', JSON.stringify(resource.compatibility || {})],
        ['complexity', resourceComplexity(resource)]
      ];
      for (const [label, value] of rows) {
        const tr = document.createElement('tr');
        const th = document.createElement('th');
        const td = document.createElement('td');
        th.textContent = label;
        td.textContent = value;
        tr.appendChild(th);
        tr.appendChild(td);
        table.appendChild(tr);
      }
      const actions = document.createElement('div');
      actions.className = 'toolbar';
      actions.innerHTML = '<button id="detail-open">Open first entry URL through proxy</button><button id="detail-test">Test first entry URL</button><button id="detail-validate">Validate resource</button><button id="detail-load-builder" class="resource-advanced-only">Load into Builder</button><button id="detail-edit-json">Edit raw JSON</button><button id="detail-export">Export JSON</button>';
      resourceDetail.textContent = '';
      resourceDetail.appendChild(table);
      resourceDetail.appendChild(actions);
      actions.querySelector('#detail-open').addEventListener('click', () => { const entry = firstEntryURL(resource); if (entry) window.open(proxyURL(entry), '_blank', 'noopener'); });
      actions.querySelector('#detail-test').addEventListener('click', () => testFirstEntryURL(resource));
      actions.querySelector('#detail-validate').addEventListener('click', async () => validateResource(resource));
      actions.querySelector('#detail-load-builder').addEventListener('click', () => { setEditor(resource); show('Resource loaded into builder.'); focusArea(document.querySelector('#builder-id')); });
      actions.querySelector('#detail-edit-json').addEventListener('click', () => { setEditor(resource); focusArea(editor); });
      actions.querySelector('#detail-export').addEventListener('click', () => { downloadJSON('resource-' + (resource.id || 'selected') + '.json', resource); focusArea(output); });
    }

    function readBuilderFields() {
      const methods = Array.from(document.querySelectorAll('.builder-method:checked')).map(input => input.value);
      const domains = Array.from(builderDomains.querySelectorAll('.toolbar')).map(row => ({
        host: row.querySelector('.domain-host').value.trim(),
        behavior: row.querySelector('.domain-behavior').value,
        include_subdomains: row.querySelector('.domain-subdomains').checked,
        role: row.querySelector('.domain-role').value,
        rewrite_javascript: row.querySelector('.domain-rewrite-js').checked,
        notes: row.querySelector('.domain-notes').value.trim()
      }));
      const requestHeaderRules = Array.from(builderHeaders.querySelectorAll('.toolbar')).map(row => ({
        name: row.querySelector('.header-name').value.trim(),
        action: row.querySelector('.header-action').value,
        phase: row.querySelector('.header-phase').value
      }));
      const anonymousRules = Array.from(builderAnonymousRules.querySelectorAll('.toolbar')).map(row => ({
        pattern: row.querySelector('.anon-pattern').value.trim(),
        behavior: row.querySelector('.anon-behavior').value,
        methods: row.querySelector('.anon-methods').value.split(',').map(value => value.trim()).filter(Boolean),
        notes: row.querySelector('.anon-notes').value.trim()
      }));
      const rewriteRules = Array.from(builderRewriteRules.querySelectorAll('.toolbar')).map(row => ({
        content_types: row.querySelector('.rewrite-types').value.split(',').map(value => value.trim()).filter(Boolean),
        find: row.querySelector('.rewrite-find').value,
        replace: row.querySelector('.rewrite-replace').value
      }));
      const entryURL = document.querySelector('#builder-entry-url').value.trim();
      const cookieDomains = document.querySelector('#builder-cookie-domains').value.split(',').map(value => value.trim()).filter(Boolean);
      return {
        id: document.querySelector('#builder-id').value.trim(),
        title: document.querySelector('#builder-title').value.trim(),
        show_in_catalog: document.querySelector('#builder-show-in-catalog').checked,
        allow_http_upstream: document.querySelector('#builder-http-upstream').value === 'inherit' ? undefined : document.querySelector('#builder-http-upstream').value === 'true',
        status: 'active',
        tags: [],
        entry_urls: entryURL ? [entryURL] : [],
        http_methods: methods,
        cookie_policy: {
          enabled: document.querySelector('#builder-cookie-enabled').checked,
          jar_scope: 'resource',
          allowed_cookie_domains: cookieDomains
        },
        request_header_rules: requestHeaderRules,
        anonymous_url_rules: anonymousRules,
        content_rewrite_rules: rewriteRules,
        domains,
        compatibility: {
          referer_recovery: document.querySelector('#builder-referer-recovery').checked,
          js_shim: document.querySelector('#builder-js-shim').checked,
          app_data_recovery: document.querySelector('#builder-app-data').checked,
          javascript_text_rewriting: domains.some(domain => domain.rewrite_javascript)
        }
      };
    }

    // Keep fields not exposed by the builder, and patch only controls the user changed.
    let builderOriginal = {}, builderBaseline = {}, builderSyncedJSON = '';
    const builderLists = { domains: builderDomains, request_header_rules: builderHeaders,
      anonymous_url_rules: builderAnonymousRules, content_rewrite_rules: builderRewriteRules };
    function changedBuilderFields(original, before, after) {
      const result = { ...original };
      for (const [key, value] of Object.entries(after)) {
        if (stableResourceJSON(value) === stableResourceJSON((before || {})[key])) continue;
        result[key] = value && typeof value === 'object' && !Array.isArray(value)
          ? changedBuilderFields((original || {})[key], (before || {})[key], value) : value;
      }
      return result;
    }

    function buildResourceConfig() {
      const fields = readBuilderFields();
      const result = changedBuilderFields(builderOriginal, builderBaseline, fields);
      for (const [key, container] of Object.entries(builderLists)) {
        if (stableResourceJSON(fields[key]) === stableResourceJSON(builderBaseline[key])) continue;
        result[key] = Array.from(container.children).map((row, index) => {
          const value = fields[key][index];
          const updated = changedBuilderFields(row.resourceValue, row.resourceBaseline, value);
          // Legacy domain match/action fields must not override an edited checkbox.
          if (key === 'domains' && value.include_subdomains !== (row.resourceBaseline || {}).include_subdomains) updated.behavior = value.behavior;
          return updated;
        });
      }
      if (fields.allow_http_upstream === undefined) delete result.allow_http_upstream;
      if (stableResourceJSON(fields.entry_urls) !== stableResourceJSON(builderBaseline.entry_urls)) {
        result.entry_urls = [fields.entry_urls[0] || '', ...(builderOriginal.entry_urls || builderOriginal.sample_urls || []).slice(1)];
      }
      return result;
    }

    function syncBuilderDraft() {
      const text = JSON.stringify(buildResourceConfig(), null, 2);
      if (text !== editor.value) {
        editor.value = text;
        resourceDraftChanged();
      }
      builderSyncedJSON = editor.value;
    }

    function chooseResourceMode(mode) {
      if (mode === 'advanced' && editor.value !== builderSyncedJSON) {
        const resource = parseJSONEditor(editor, 'resource');
        if (!resource || typeof resource !== 'object' || Array.isArray(resource)) {
          document.querySelector('#resource-mode-error').textContent = 'Correct the resource JSON object before switching to the builder.';
          focusArea(editor);
          return;
        }
        try {
          if (resource.allow_http_upstream != null && typeof resource.allow_http_upstream !== 'boolean') throw new Error('Invalid HTTP override');
          for (const key of ['domains', 'request_header_rules', 'anonymous_url_rules', 'content_rewrite_rules']) {
            if (resource[key] != null && (!Array.isArray(resource[key]) || resource[key].some(row => !row || typeof row !== 'object' || Array.isArray(row)))) throw new Error('Invalid rows');
          }
          loadBuilder(resource);
        } catch (_) {
          document.querySelector('#resource-mode-error').textContent = 'This JSON cannot be shown in the builder. Correct its field types, then try again.';
          focusArea(editor);
          return;
        }
      }
      document.querySelector('#resource-mode-error').textContent = '';
      setResourceMode(mode);
      focusArea(document.querySelector(mode === 'advanced' ? '#builder-id' : '#editor'));
    }

    function loadBuilder(resource) {
      document.querySelector('#builder-id').value = resource.id || '';
      document.querySelector('#builder-title').value = resource.title || resource.name || '';
      document.querySelector('#builder-show-in-catalog').checked = resource.show_in_catalog !== false;
      document.querySelector('#builder-http-upstream').value = typeof resource.allow_http_upstream === 'boolean' ? String(resource.allow_http_upstream) : 'inherit';
      document.querySelector('#builder-entry-url').value = (resource.entry_urls || resource.sample_urls || [''])[0] || '';
      const methods = new Set(resource.http_methods || ['GET', 'HEAD', 'POST']);
      for (const input of document.querySelectorAll('.builder-method')) input.checked = methods.has(input.value);
      document.querySelector('#builder-cookie-enabled').checked = !!(resource.cookie_policy || {}).enabled;
      document.querySelector('#builder-cookie-domains').value = ((resource.cookie_policy || {}).allowed_cookie_domains || []).join(', ');
      builderDomains.textContent = '';
      for (const domain of resource.domains || []) addDomainRow(domain);
      builderHeaders.textContent = '';
      for (const rule of resource.request_header_rules || []) addHeaderRuleRow(rule);
      builderAnonymousRules.textContent = '';
      for (const rule of resource.anonymous_url_rules || []) addAnonymousRuleRow(rule);
      builderRewriteRules.textContent = '';
      for (const rule of resource.content_rewrite_rules || []) addRewriteRuleRow(rule);
      if (!builderDomains.children.length) addDomainRow();
      const compatibility = resource.compatibility || {};
      document.querySelector('#builder-referer-recovery').checked = compatibility.referer_recovery !== false;
      document.querySelector('#builder-js-shim').checked = compatibility.js_shim !== false;
      document.querySelector('#builder-app-data').checked = compatibility.app_data_recovery !== false;
      builderOriginal = resource;
      builderBaseline = readBuilderFields();
      builderSyncedJSON = editor.value;
      for (const [key, container] of Object.entries(builderLists)) {
        Array.from(container.children).forEach((row, index) => { row.resourceBaseline = builderBaseline[key][index]; });
      }
    }

    function parseJSONEditor(textarea, label) {
      try {
        return JSON.parse(textarea.value);
      } catch (err) {
        show({ error: label + ' JSON is invalid', detail: err.message });
        return null;
      }
    }

    function renderResources() {
      refreshTagFilter();
      const items = filteredResources();
      if (!resources.length) {
        resourceList.textContent = 'No resources loaded.';
        return;
      }
      if (!items.length) {
        resourceList.textContent = 'No resources match the current search and filters.';
        return;
      }
      resourceList.textContent = '';
      for (const resource of items) {
        const card = document.createElement('article');
        card.className = 'resource-card' + (resource.id === selectedResourceId ? ' active' : '');
        const title = document.createElement('h4');
        title.textContent = resourceTitle(resource) || 'Untitled resource';
        const summary = document.createElement('div');
        summary.className = 'resource-summary';
        const addSummary = (label, value) => {
          const item = document.createElement('div');
          const strong = document.createElement('strong');
          strong.textContent = label + ': ';
          item.appendChild(strong);
          item.appendChild(document.createTextNode(value || 'none'));
          summary.appendChild(item);
        };
        addSummary('ID', resource.id || '');
        addSummary('Status', resource.status || 'active');
        addSummary('Entry URL', firstEntryURL(resource));
        addSummary('Main domains', (resource.domains || []).slice(0, 3).map(domain => domain.host).join(', '));
        addSummary('Tags', (resource.tags || []).join(', '));
        addSummary('Domain count', String((resource.domains || []).length));
        if (resource.updated_at) addSummary('Updated at', resource.updated_at);
        addSummary('Complexity', resourceComplexity(resource));
        const details = document.createElement('details');
        const detailsSummary = document.createElement('summary');
        detailsSummary.textContent = 'Details';
        const detailList = document.createElement('div');
        detailList.className = 'resource-summary';
        const addDetail = (label, value) => {
          const item = document.createElement('div');
          const strong = document.createElement('strong');
          strong.textContent = label + ': ';
          item.appendChild(strong);
          item.appendChild(document.createTextNode(value || 'none'));
          detailList.appendChild(item);
        };
        addDetail('All domains', (resource.domains || []).map(domain => domain.host + ' (' + domainBehavior(domain) + ')').join(', '));
        addDetail('Updated at', resource.updated_at || '');
        addDetail('HTTP methods', summarizeList(resource.http_methods || ['GET', 'HEAD', 'POST'], 'default'));
        addDetail('Request header rules', String((resource.request_header_rules || []).length));
        addDetail('Anonymous URL rules', String((resource.anonymous_url_rules || []).length));
        addDetail('Content rewrite rules', String((resource.content_rewrite_rules || []).length));
        details.appendChild(detailsSummary);
        details.appendChild(detailList);
        const actions = document.createElement('div');
        actions.className = 'resource-actions';
        const select = document.createElement('button');
        select.textContent = 'View';
        select.addEventListener('click', () => { setEditor(resource); focusArea(resourceDetail); });
        const edit = document.createElement('button');
        edit.textContent = 'Edit JSON';
        edit.addEventListener('click', () => { setEditor(resource); focusArea(editor); });
        const builder = document.createElement('button');
        builder.textContent = 'Load into Builder';
        builder.className = 'resource-advanced-only';
        builder.addEventListener('click', () => { setEditor(resource); loadBuilder(resource); show('Resource loaded into builder.'); focusArea(document.querySelector('#builder-id')); });
        const validate = document.createElement('button');
        validate.textContent = 'Validate';
        validate.addEventListener('click', () => validateResource(resource));
        const test = document.createElement('button');
        test.textContent = 'Test';
        test.addEventListener('click', () => { setEditor(resource); testFirstEntryURL(resource); });
        const open = document.createElement('button');
        open.textContent = 'Open';
        open.addEventListener('click', () => { const entry = firstEntryURL(resource); if (entry) window.open(proxyURL(entry), '_blank', 'noopener'); });
        const exportButton = document.createElement('button');
        exportButton.textContent = 'Export JSON';
        exportButton.addEventListener('click', () => { downloadJSON('resource-' + (resource.id || 'selected') + '.json', resource); focusArea(output); });
        const del = document.createElement('button');
        del.textContent = 'Delete';
        del.className = 'danger';
        del.disabled = !hasScope('resources:write');
        del.addEventListener('click', async () => { setEditor(resource); document.querySelector('#delete-resource').click(); });
        for (const button of [select, edit, builder, validate, test, open, exportButton, del]) actions.appendChild(button);
        card.appendChild(title);
        card.appendChild(summary);
        card.appendChild(details);
        card.appendChild(actions);
        resourceList.appendChild(card);
      }
    }

    function selectAPIKey(key) {
      selectedAPIKeyId = key.id || '';
      apiKeyEditor.value = JSON.stringify({
        id: key.id,
        name: key.name,
        scopes: key.scopes || [],
        expires_at: key.expires_at || null
      }, null, 2);
      renderAPIKeys();
    }

    function renderAPIKeys() {
      if (!apiKeys.length) {
        apiKeyTable.textContent = 'No API keys loaded.';
        return;
      }
      const columns = ['id', 'name', 'key_prefix', 'scopes', 'status', 'expires_at', 'created_at', 'last_used_at', 'revoked_at'];
      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const headRow = document.createElement('tr');
      for (const column of ['select', ...columns]) {
        const th = document.createElement('th');
        th.textContent = column;
        headRow.appendChild(th);
      }
      thead.appendChild(headRow);
      table.appendChild(thead);
      const tbody = document.createElement('tbody');
      for (const key of apiKeys) {
        const row = document.createElement('tr');
        const selectCell = document.createElement('td');
        const select = document.createElement('button');
        select.className = 'api-key-row' + (key.id === selectedAPIKeyId ? ' active' : '');
        select.textContent = key.id === selectedAPIKeyId ? 'Selected' : 'Select';
        select.addEventListener('click', () => { selectAPIKey(key); focusArea(apiKeyEditor); });
        selectCell.appendChild(select);
        row.appendChild(selectCell);
        for (const column of columns) {
          const td = document.createElement('td');
          const value = column === 'scopes' ? (key.scopes || []).join(', ') : (key[column] || '');
          td.textContent = value;
          row.appendChild(td);
        }
        tbody.appendChild(row);
      }
      table.appendChild(tbody);
      apiKeyTable.textContent = '';
      apiKeyTable.appendChild(table);
    }

    function selectUser(user) {
      document.querySelector('#user-password').value = '';
      selectedUserId = user.id || '';
      userEditor.value = JSON.stringify({
        id: user.id,
        username: user.username,
        email: user.email || '',
        display_name: user.display_name || '',
        roles: user.roles || [],
        status: user.status || 'active',
        created_at: user.created_at || '',
        updated_at: user.updated_at || '',
        last_login_at: user.last_login_at || '',
        locked_at: user.locked_at || '',
        disabled_at: user.disabled_at || ''
      }, null, 2);
      renderUsers();
    }

    function renderUsers() {
      updateUserControls();
      if (!users.length) {
        userList.textContent = 'No users loaded.';
        return;
      }
      userList.textContent = '';
      for (const user of users) {
        const button = document.createElement('button');
        button.className = 'user-row' + (user.id === selectedUserId ? ' active' : '');
        button.textContent = user.username + ' - ' + user.status + ' - ' + (user.roles || []).join(', ');
        button.addEventListener('click', () => { selectUser(user); focusArea(userEditor); });
        userList.appendChild(button);
      }
    }

    function updateUserControls() {
      const user = users.find(user => user.id === selectedUserId);
      const deleted = user && user.status === 'deleted';
      const canWrite = hasScope('users:write');
      for (const button of document.querySelectorAll('[data-user-write]')) {
        button.hidden = !canWrite;
        button.disabled = !canWrite || userLifecycleBusy;
      }
      for (const id of ['update-user', 'set-user-password', 'disable-user', 'enable-user', 'lock-user', 'unlock-user', 'revoke-user-sessions']) {
        document.querySelector('#' + id).disabled = !canWrite || !user || deleted || userLifecycleBusy;
      }
      const deleteButton = document.querySelector('#delete-user');
      deleteButton.hidden = !canWrite || !user || deleted;
      deleteButton.disabled = !canWrite || !user || userLifecycleBusy || (currentSession.subject_type === 'user' && currentSession.id === selectedUserId);
      const restoreButton = document.querySelector('#restore-user');
      const needsAdmin = user && (user.roles || []).some(role => role !== 'user');
      restoreButton.hidden = !canWrite || !deleted;
      restoreButton.disabled = !canWrite || !deleted || userLifecycleBusy || (needsAdmin && !hasScope('admin'));
      document.querySelector('#user-lifecycle-summary').textContent = !user
        ? 'Select a user to manage the account.'
        : deleted
          ? 'Deleted account: ' + user.username + '. Enter a new password to restore it. It will remain disabled until explicitly enabled; old sessions stay revoked.' + (needsAdmin && !hasScope('admin') ? ' Admin permission is required to restore this account’s roles.' : '')
          : 'Selected account: ' + user.username + '. Deletion disables the account, removes its password, and revokes all sessions. The username remains reserved; this is not personal-data erasure.';
    }

    function clearUserSelection() {
      selectedUserId = '';
      userEditor.value = '';
      document.querySelector('#user-password').value = '';
      renderUsers();
    }

    async function userLifecycleAction(action) {
      const user = users.find(user => user.id === selectedUserId);
      if (!user || !hasScope('users:write') || userLifecycleBusy) return;
      const restoring = action === 'restore';
      if (restoring !== (user.status === 'deleted')) return;
      if (!restoring && currentSession.subject_type === 'user' && currentSession.id === user.id) return;
      if (restoring && (user.roles || []).some(role => role !== 'user') && !hasScope('admin')) return;
      const password = document.querySelector('#user-password').value;
      if (restoring && (new TextEncoder().encode(password).length < 8 || new TextEncoder().encode(password).length > 72)) {
        show({ error: 'Enter a new password between 8 and 72 bytes before restoring.' });
        return;
      }
      const message = restoring
        ? 'Restore user "' + user.username + '" with the new password? The account will remain disabled until explicitly enabled. Old sessions stay revoked.'
        : 'Delete user "' + user.username + '"? The account will be disabled, its password removed, and all sessions revoked. Its username stays reserved. This is not personal-data erasure.';
      if (!confirm(message)) return;
      userLifecycleBusy = true;
      updateUserControls();
      let completed = false;
      try {
        const result = await api('/api/v1/users/' + encodeURIComponent(user.id) + (restoring ? '/restore' : ''), {
          method: restoring ? 'POST' : 'DELETE',
          ...(restoring ? { body: JSON.stringify({ password }) } : {})
        });
        completed = true;
        clearUserSelection();
        show(result);
        await loadUsers(false);
      } catch (err) {
        if (completed) show({ error: 'The account was ' + (restoring ? 'restored and remains disabled' : 'deleted') + ', but the user list could not be refreshed. Load Users to refresh it.' });
        else show(err);
      } finally {
        userLifecycleBusy = false;
        updateUserControls();
      }
    }

    function setSAMLEditor(provider) {
      selectedSAMLProviderId = provider.id || '';
      samlEditor.value = JSON.stringify(provider, null, 2);
      renderSAMLProviders();
    }

    function renderSAMLProviders() {
      if (!samlProviders.length) {
        samlProviderList.textContent = 'No SAML providers loaded.';
        return;
      }
      samlProviderList.textContent = '';
      for (const provider of samlProviders) {
        const button = document.createElement('button');
        button.className = 'resource-item' + (provider.id === selectedSAMLProviderId ? ' active' : '');
        button.textContent = provider.id + ' - ' + provider.name + ' (' + provider.status + ')';
        button.addEventListener('click', () => { setSAMLEditor(provider); focusArea(samlEditor); });
        samlProviderList.appendChild(button);
      }
    }

    function renderSystemInfo(data) {
      const columns = ['app_env', 'public_url', 'public_url_set', 'data_dir', 'config_dir', 'proxy_require_login', 'trust_proxy_headers', 'version', 'commit'];
      const table = document.createElement('table');
      const tbody = document.createElement('tbody');
      for (const column of columns) {
        const row = document.createElement('tr');
        const th = document.createElement('th');
        th.textContent = column;
        const td = document.createElement('td');
        td.textContent = String(data[column] ?? '');
        row.appendChild(th);
        row.appendChild(td);
        tbody.appendChild(row);
      }
      table.appendChild(tbody);
      systemInfo.textContent = '';
      systemInfo.appendChild(table);
    }

    function showAPIKeyResponse(result) {
      const value = unwrap(result);
      if (value && value.token) {
        show({ warning: 'Copy this token now. It will not be shown again.', api_key: value });
        return;
      }
      show(result);
    }

    async function loadResources() {
      const result = await api('/api/v1/resources');
      const data = unwrap(result);
      resources = data.resources || [];
      renderResources();
      show(result);
    }

    async function validateResource(resource) {
      setEditor(resource);
      focusArea(document.querySelector('#resource-preview'));
      await previewResource();
    }

    function downloadJSON(filename, value) {
      const json = JSON.stringify(value, null, 2);
      const blob = new Blob([json + '\n'], { type: 'application/json' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = filename;
      link.click();
      URL.revokeObjectURL(link.href);
      show(json);
    }

    function testFirstEntryURL(resource) {
      return runOutputAction(async () => {
        const entry = firstEntryURL(resource);
        if (!entry) { show({ error: 'This resource has no entry URL to test.' }); return; }
        document.querySelector('#url').value = entry;
        await testRule();
      });
    }

    async function testRule() {
      const target = document.querySelector('#url').value.trim();
      const result = await api('/api/v1/rules/test-url', {
        method: 'POST',
        body: JSON.stringify({ url: target })
      });
      const body = unwrap(result) || {};
      const enriched = { ...body, proxy_url: target ? proxyURL(target) : '', selected_resource_id: selectedResourceId || '' };
      resourceTestOutput.textContent = JSON.stringify(enriched, null, 2);
      show({ ...result, body: enriched });
    }

    async function fetchThroughProxy() {
      const target = document.querySelector('#url').value.trim();
      const result = await api('/api/v1/proxy/test-fetch', {
        method: 'POST',
        body: JSON.stringify({ url: target })
      });
      const body = unwrap(result) || {};
      const enriched = { ...body, proxy_url: target ? proxyURL(target) : '', selected_resource_id: selectedResourceId || '' };
      resourceTestOutput.textContent = JSON.stringify(enriched, null, 2);
      show({ ...result, body: enriched });
    }

    let resourceSourcesLoaded = false;
    function addResourceSource(source = {}) {
      const row = document.createElement('div');
      row.className = 'toolbar';
      row.innerHTML = '<label class="field">Name<input class="source-name" placeholder="Library resources"></label><label class="field">Location<input class="source-location" placeholder="/etc/odo/resources or https://example.org/resources.json"></label><button type="button">Remove Source</button>';
      row.querySelector('.source-name').value = source.name || '';
      row.querySelector('.source-location').value = source.location || '';
      row.querySelector('button').addEventListener('click', () => {
        const next = row.nextElementSibling || row.previousElementSibling;
        row.remove();
        focusArea(next ? next.querySelector('input') : document.querySelector('#add-resource-source'));
      });
      document.querySelector('#resource-sources').appendChild(row);
      return row;
    }

    document.querySelector('#add-resource-source').addEventListener('click', () => focusArea(addResourceSource().querySelector('input')));
    document.querySelector('#load-resource-sources').addEventListener('click', async () => {
      const panel = document.querySelector('#resource-sources');
      focusArea(panel);
      try {
        const data = unwrap(await api('/api/v1/config/resource-sources'));
        panel.textContent = '';
        for (const source of data.sources) addResourceSource(source);
        resourceSourcesLoaded = true;
        applyPermissions();
      } catch (err) { show(err); }
    });
    document.querySelector('#save-resource-sources').addEventListener('click', () => runOutputAction(async () => {
      const sources = Array.from(document.querySelector('#resource-sources').children).map(row => ({
        name: row.querySelector('.source-name').value.trim(), location: row.querySelector('.source-location').value.trim()
      }));
      show(await api('/api/v1/config/resource-sources', { method: 'PUT', body: JSON.stringify({ sources }) }));
    }));
    document.querySelector('#check-resource-sources').addEventListener('click', () => runOutputAction(async () => {
      const data = unwrap(await api('/api/v1/config/resource-sources/check', { method: 'POST' }));
      document.querySelector('#source-revision-id').value = data.revision_id || '';
      show(data);
    }));
    document.querySelector('#resource-source-status').addEventListener('click', () => runOutputAction(async () => {
      const data = unwrap(await api('/api/v1/config/resource-sources/status'));
      document.querySelector('#source-revision-id').value = data.last_check?.revision_id || '';
      show(data);
    }));
    document.querySelector('#review-source-revision').addEventListener('click', async () => {
      const id = document.querySelector('#source-revision-id').value;
      if (!/^[1-9][0-9]*$/.test(id)) { show({ error: 'Choose a staged revision ID from a check or Config Revisions.' }); focusArea(output); return; }
      const draft = editor.value, version = resourcePreviewVersion;
      setResourceMode('basic');
      focusArea(editor);
      try {
        const revision = unwrap(await api('/api/v1/config/revisions/' + id));
        if (editor.value !== draft || resourcePreviewVersion !== version) return;
        if (revision.source !== 'resource-sources' || revision.status !== 'staged') throw { error: 'Choose a staged resource source revision.' };
        resourceImportSource = null;
        editor.value = revision.config_json;
        await previewResource();
      } catch (err) { show(err); }
    });

    async function loadConfigRevisions() {
      show(await api('/api/v1/config/revisions'));
    }

    async function loadAccessLogs() {
      show(await api('/api/v1/logs/access/recent'));
    }

    async function loadProxyDiagnostics() {
      show(await api('/api/v1/diagnostics/proxy/recent'));
    }

    async function loadMissedRewrites() {
      const result = await api('/api/v1/diagnostics/missed-rewrites/recent');
      show({ ...result, body: summarizeMissedRewrites(unwrap(result)) });
    }

    async function loadAPIKeys(showResult = true) {
      const result = await api('/api/v1/api-keys');
      const data = unwrap(result);
      apiKeys = data.api_keys || [];
      renderAPIKeys();
      if (showResult) show(result);
    }

    async function loadUsers(showResult = true) {
      const version = ++userListVersion;
      const deleted = document.querySelector('#user-status-filter').value === 'deleted';
      const result = await api('/api/v1/users' + (deleted ? '?deleted=true' : ''));
      if (version !== userListVersion) return;
      const data = unwrap(result);
      users = data.users || [];
      const selected = users.find(user => user.id === selectedUserId);
      if (selected) selectUser(selected);
      else clearUserSelection();
      if (showResult) show(result);
    }

    async function loadSAMLProviders(showResult = true) {
      const result = await api('/api/v1/auth/saml/providers');
      const data = unwrap(result);
      samlProviders = data.providers || [];
      renderSAMLProviders();
      if (showResult) show(result);
    }

    document.querySelector('#dash-health').addEventListener('click', async () => { try { show(await api('/api/v1/health', { auth: false })); } catch (err) { show(err); } });
    document.querySelector('#dash-openapi').addEventListener('click', () => window.open('/openapi.yaml', '_blank', 'noopener'));
    document.querySelector('#dash-resources').addEventListener('click', async () => { switchSection('resources'); try { await loadResources(); } catch (err) { show(err); } });
    document.querySelector('#dash-revisions').addEventListener('click', async () => { switchSection('config'); try { await loadConfigRevisions(); } catch (err) { show(err); } });
    document.querySelector('#dash-access-logs').addEventListener('click', async () => { switchSection('diagnostics'); try { await loadAccessLogs(); } catch (err) { show(err); } });
    document.querySelector('#dash-proxy-diagnostics').addEventListener('click', async () => { switchSection('diagnostics'); try { await loadProxyDiagnostics(); } catch (err) { show(err); } });
    document.querySelector('#dash-missed-rewrites').addEventListener('click', () => { switchSection('diagnostics'); runOutputAction(loadMissedRewrites); });
    document.querySelector('#dash-api-keys').addEventListener('click', async () => { switchSection('api-keys'); try { await loadAPIKeys(); } catch (err) { show(err); } });
    document.querySelector('#dash-users').addEventListener('click', async () => { switchSection('users'); try { await loadUsers(); } catch (err) { show(err); } });

    document.querySelector('#resource-mode-basic').addEventListener('click', () => chooseResourceMode('basic'));
    document.querySelector('#resource-mode-advanced').addEventListener('click', () => chooseResourceMode('advanced'));
    document.querySelector('#validate-resource-editor').addEventListener('click', previewResource);
    document.querySelector('#preview-resource').addEventListener('click', previewResource);
    document.querySelector('#confirm-resource-publish').addEventListener('change', updateResourcePublishControls);
    document.querySelector('#editor').addEventListener('input', resourceDraftChanged);
    document.querySelector('#resource-files').addEventListener('change', event => queueResourceFiles(Array.from(event.target.files)));

    document.querySelector('#load').addEventListener('click', async () => { try { await loadResources(); } catch (err) { show(err); } });
    document.querySelector('#new-resource').addEventListener('click', () => { setEditor(template); setResourceMode('advanced'); document.querySelector('#resource-mode-error').textContent = ''; show('New resource template loaded.'); focusArea(document.querySelector('#builder-id')); });
    document.querySelector('#save-resource').addEventListener('click', publishResource);
    document.querySelector('#delete-resource').addEventListener('click', async () => {
      const resource = parseJSONEditor(editor, 'resource');
      if (!resource) return;
      if (!resource.id) { show({ error: 'resource id is required before delete' }); return; }
      if (!confirm('Delete resource "' + resource.id + '"?')) return;
      try {
        show(await api('/api/v1/resources/' + encodeURIComponent(resource.id), { method: 'DELETE' }));
        editor.value = '';
        invalidateResourcePreview();
        selectedResourceId = '';
        await loadResources();
      } catch (err) { show(err); }
    });
    document.querySelector('#add-domain').addEventListener('click', () => focusArea(addDomainRow().querySelector('.domain-host')));
    document.querySelector('#add-anonymous-rule').addEventListener('click', () => focusArea(addAnonymousRuleRow().querySelector('input')));
    document.querySelector('#add-header-rule').addEventListener('click', () => focusArea(addHeaderRuleRow().querySelector('input')));
    document.querySelector('#add-rewrite-rule').addEventListener('click', () => focusArea(addRewriteRuleRow().querySelector('input')));
    document.querySelector('#generate-json').addEventListener('click', () => {
      syncBuilderDraft();
      show(buildResourceConfig());
    });
    document.querySelector('#validate-json').addEventListener('click', async () => {
      focusArea(document.querySelector('#resource-preview'));
      await previewResource();
    });
    document.querySelector('#save-builder-resource').addEventListener('click', async () => {
      syncBuilderDraft();
      focusArea(document.querySelector('#resource-preview'));
      await previewResource();
    });
    document.querySelector('#export-json').addEventListener('click', () => {
      const resource = parseJSONEditor(editor, 'resource') || buildResourceConfig();
      downloadJSON('resource-' + (resource.id || 'new-resource') + '.json', resource);
    });
    document.querySelector('#load-existing-builder').addEventListener('click', () => {
      const resource = parseJSONEditor(editor, 'resource');
      if (!resource) { focusArea(output); return; }
      loadBuilder(resource);
      show('Resource loaded into builder.');
      focusArea(document.querySelector('#builder-id'));
    });

    document.querySelector('#validate').addEventListener('click', async () => { try { show(await api('/api/v1/config/validate', { method: 'POST' })); } catch (err) { show(err); } });
    document.querySelector('#import').addEventListener('click', async () => { try { show(await api('/api/v1/config/import', { method: 'POST' })); } catch (err) { show(err); } });
    document.querySelector('#revisions').addEventListener('click', async () => { try { await loadConfigRevisions(); } catch (err) { show(err); } });

    document.querySelector('#test').addEventListener('click', () => runOutputAction(testRule));
    document.querySelector('#open-proxy').addEventListener('click', () => {
      const target = document.querySelector('#url').value.trim();
      if (!target) { show({ error: 'target URL is required' }); return; }
      try { window.open(proxyURL(target), '_blank', 'noopener'); } catch (err) { show({ error: 'target URL is invalid', detail: err.message }); }
    });
    document.querySelector('#fetch-proxy').addEventListener('click', () => runOutputAction(fetchThroughProxy));
    document.querySelector('#resource-missed-rewrites').addEventListener('click', () => runOutputAction(loadMissedRewrites));
    document.querySelector('#export-filtered-json').addEventListener('click', () => downloadJSON('resources-export.json', filteredResources()));
    for (const control of [resourceSearch, resourceStatusFilter, resourceBehaviorFilter, resourceComplexityFilter, resourceTagFilter, resourceSort, resourceOrder]) {
      control.addEventListener('input', renderResources);
      control.addEventListener('change', renderResources);
    }

    document.querySelector('#access-logs').addEventListener('click', async () => { try { await loadAccessLogs(); } catch (err) { show(err); } });
    document.querySelector('#proxy-diagnostics').addEventListener('click', async () => { try { await loadProxyDiagnostics(); } catch (err) { show(err); } });
    document.querySelector('#missed-rewrites').addEventListener('click', () => runOutputAction(loadMissedRewrites));

    document.querySelector('#load-api-keys').addEventListener('click', async () => { try { await loadAPIKeys(); } catch (err) { show(err); } });
    document.querySelector('#new-api-key').addEventListener('click', () => {
      selectedAPIKeyId = '';
      apiKeyEditor.value = JSON.stringify(apiKeyTemplate, null, 2);
      renderAPIKeys();
      show('New API key template loaded.');
    });
    document.querySelector('#create-api-key').addEventListener('click', async () => {
      const body = parseJSONEditor(apiKeyEditor, 'api key');
      if (!body) return;
      try {
        const result = await api('/api/v1/api-keys', { method: 'POST', body: JSON.stringify(body) });
        const created = unwrap(result);
        selectedAPIKeyId = created.id || '';
        showAPIKeyResponse(result);
        await loadAPIKeys(false);
      } catch (err) { show(err); }
    });
    document.querySelector('#rotate-api-key').addEventListener('click', async () => {
      const id = selectedAPIKeyId || (parseJSONEditor(apiKeyEditor, 'api key') || {}).id;
      if (!id) { show({ error: 'api key id is required' }); return; }
      try { showAPIKeyResponse(await api('/api/v1/api-keys/' + encodeURIComponent(id) + '/rotate', { method: 'POST' })); } catch (err) { show(err); }
    });
    document.querySelector('#revoke-api-key').addEventListener('click', async () => {
      const id = selectedAPIKeyId || (parseJSONEditor(apiKeyEditor, 'api key') || {}).id;
      if (!id) { show({ error: 'api key id is required' }); return; }
      if (!confirm('Revoke API key "' + id + '"?')) return;
      try { show(await api('/api/v1/api-keys/' + encodeURIComponent(id) + '/revoke', { method: 'POST' })); await loadAPIKeys(); } catch (err) { show(err); }
    });
    document.querySelector('#delete-api-key').addEventListener('click', async () => {
      const id = selectedAPIKeyId || (parseJSONEditor(apiKeyEditor, 'api key') || {}).id;
      if (!id) { show({ error: 'api key id is required' }); return; }
      if (!confirm('Delete API key "' + id + '"?')) return;
      try { show(await api('/api/v1/api-keys/' + encodeURIComponent(id), { method: 'DELETE' })); await loadAPIKeys(); } catch (err) { show(err); }
    });

    document.querySelector('#load-users').addEventListener('click', async () => { try { await loadUsers(); } catch (err) { show(err); } });
    document.querySelector('#user-status-filter').addEventListener('change', async () => {
      users = [];
      clearUserSelection();
      try { await loadUsers(); } catch (err) { show(err); }
    });
    document.querySelector('#delete-user').addEventListener('click', () => userLifecycleAction('delete'));
    document.querySelector('#restore-user').addEventListener('click', () => userLifecycleAction('restore'));
    document.querySelector('#api-key').addEventListener('input', () => {
      sessionLoadVersion++;
      userListVersion++;
      currentSession = { authenticated: false, scopes: [] };
      users = [];
      clearUserSelection();
      applyPermissions();
    });
    document.querySelector('#api-key').addEventListener('change', () => loadSession());
    document.querySelector('#new-user').addEventListener('click', () => {
      selectedUserId = '';
      userEditor.value = JSON.stringify(userTemplate, null, 2);
      document.querySelector('#user-password').value = '';
      renderUsers();
      show('New user template loaded.');
    });
    document.querySelector('#create-user').addEventListener('click', async () => {
      const user = parseJSONEditor(userEditor, 'user');
      if (!user) return;
      const password = document.querySelector('#user-password').value;
      if (password) user.password = password;
      try {
        const result = await api('/api/v1/users', { method: 'POST', body: JSON.stringify(user) });
        const created = unwrap(result);
        selectedUserId = created.id || '';
        document.querySelector('#user-password').value = '';
        show(result);
        await loadUsers(false);
      } catch (err) { show(err); }
    });
    document.querySelector('#update-user').addEventListener('click', async () => {
      const user = parseJSONEditor(userEditor, 'user');
      const id = selectedUserId || (user || {}).id;
      if (!user || !id) { show({ error: 'user id is required' }); return; }
      try {
        const result = await api('/api/v1/users/' + encodeURIComponent(id), {
          method: 'PATCH',
          body: JSON.stringify({
            email: user.email || '',
            display_name: user.display_name || '',
            roles: user.roles || [],
            status: user.status || 'active'
          })
        });
        show(result);
        await loadUsers(false);
      } catch (err) { show(err); }
    });
    document.querySelector('#set-user-password').addEventListener('click', async () => {
      const user = parseJSONEditor(userEditor, 'user');
      const id = selectedUserId || (user || {}).id;
      const password = document.querySelector('#user-password').value;
      if (!id) { show({ error: 'user id is required' }); return; }
      if (!password) { show({ error: 'new password is required' }); return; }
      try { show(await api('/api/v1/users/' + encodeURIComponent(id) + '/set-password', { method: 'POST', body: JSON.stringify({ password }) })); document.querySelector('#user-password').value = ''; } catch (err) { show(err); }
    });
    async function userAction(action, confirmText) {
      const user = parseJSONEditor(userEditor, 'user');
      const id = selectedUserId || (user || {}).id;
      if (!id) { show({ error: 'user id is required' }); return; }
      if (confirmText && !confirm(confirmText.replace('{id}', id))) return;
      try { show(await api('/api/v1/users/' + encodeURIComponent(id) + '/' + action, { method: 'POST' })); await loadUsers(false); } catch (err) { show(err); }
    }
    document.querySelector('#disable-user').addEventListener('click', () => userAction('disable', 'Disable user "{id}"?'));
    document.querySelector('#enable-user').addEventListener('click', () => userAction('enable'));
    document.querySelector('#lock-user').addEventListener('click', () => userAction('lock', 'Lock user "{id}"?'));
    document.querySelector('#unlock-user').addEventListener('click', () => userAction('unlock'));
    document.querySelector('#revoke-user-sessions').addEventListener('click', () => userAction('revoke-sessions', 'Revoke all sessions for user "{id}"?'));

    document.querySelector('#settings-health').addEventListener('click', async () => { try { show(await api('/api/v1/health', { auth: false })); } catch (err) { show(err); } });
    document.querySelector('#settings-system').addEventListener('click', async () => {
      try {
        const result = await api('/api/v1/system');
        renderSystemInfo(unwrap(result));
        show(result);
      } catch (err) { show(err); }
    });
    document.querySelector('#settings-openapi').addEventListener('click', () => window.open('/openapi.yaml', '_blank', 'noopener'));

    function describePseudonymPolicy(policy) {
      if (policy.mode === 'never') return 'Never rotates';
      if (policy.mode === 'session') return 'New key every login session';
      return 'Every ' + policy.count + ' ' + policy.unit + (policy.count === 1 ? '' : 's');
    }
    function syncPseudonymFields() {
      const timed = document.querySelector('#pseudonym-mode').value === 'time';
      document.querySelector('#pseudonym-count').disabled = !timed || !hasScope('admin');
      document.querySelector('#pseudonym-unit').disabled = !timed || !hasScope('admin');
    }
    async function loadPseudonymPolicy() {
      const result = await api('/api/v1/settings/log-pseudonymization');
      const body = unwrap(result);
      const current = body.current;
      document.querySelector('#pseudonym-mode').value = current.mode;
      if (current.mode === 'time') {
        document.querySelector('#pseudonym-unit').value = current.unit;
        document.querySelector('#pseudonym-count').value = current.count;
      }
      const table = document.createElement('table');
      const head = table.createTHead().insertRow();
      for (const label of ['Effective from (UTC)', 'Rotation']) {
        const th = document.createElement('th');
        th.scope = 'col';
        th.textContent = label;
        head.appendChild(th);
      }
      const rows = table.createTBody();
      for (const policy of body.history.slice().reverse()) {
        const row = rows.insertRow();
        row.insertCell().textContent = policy.effective_from.startsWith('1970-') ? 'Default' : policy.effective_from;
        row.insertCell().textContent = describePseudonymPolicy(policy);
      }
      const holder = document.querySelector('#pseudonym-policy-history');
      holder.replaceChildren(table);
      const canEdit = hasScope('admin');
      for (const id of ['pseudonym-mode', 'pseudonym-reason', 'save-pseudonym-policy']) {
        document.querySelector('#' + id).disabled = !canEdit;
      }
      syncPseudonymFields();
      return result;
    }
    document.querySelector('#pseudonym-mode').addEventListener('change', syncPseudonymFields);
    document.querySelector('#load-pseudonym-policy').addEventListener('click', async () => { try { show(await loadPseudonymPolicy()); } catch (err) { show(err); } });
    document.querySelector('#pseudonym-policy-form').addEventListener('submit', async event => {
      event.preventDefault();
      const mode = document.querySelector('#pseudonym-mode').value;
      const payload = { mode: mode, reason: document.querySelector('#pseudonym-reason').value.trim() };
      if (mode === 'time') {
        payload.unit = document.querySelector('#pseudonym-unit').value;
        payload.count = Number(document.querySelector('#pseudonym-count').value);
      }
      if (!confirm('Change access-log key rotation to: ' + describePseudonymPolicy(payload) + '?')) return;
      focusArea(output);
      try {
        show(await api('/api/v1/settings/log-pseudonymization', { method: 'PUT', body: JSON.stringify(payload) }));
        document.querySelector('#pseudonym-reason').value = '';
        await loadPseudonymPolicy();
      } catch (err) { show(err); }
    });

    document.querySelector('#load-saml-providers').addEventListener('click', async () => { try { await loadSAMLProviders(); } catch (err) { show(err); } });
    document.querySelector('#new-saml-provider').addEventListener('click', () => {
      selectedSAMLProviderId = '';
      samlEditor.value = JSON.stringify(samlProviderTemplate, null, 2);
      renderSAMLProviders();
      show('New SAML provider template loaded.');
    });
    document.querySelector('#save-saml-provider').addEventListener('click', async () => {
      const provider = parseJSONEditor(samlEditor, 'saml provider');
      if (!provider) return;
      try {
        const result = await api('/api/v1/auth/saml/providers', { method: 'POST', body: JSON.stringify(provider) });
        const saved = unwrap(result);
        selectedSAMLProviderId = saved.id || '';
        show(result);
        await loadSAMLProviders(false);
      } catch (err) { show(err); }
    });
    document.querySelector('#delete-saml-provider').addEventListener('click', async () => {
      const provider = parseJSONEditor(samlEditor, 'saml provider');
      const id = selectedSAMLProviderId || (provider || {}).id;
      if (!id) { show({ error: 'saml provider id is required' }); return; }
      if (!confirm('Delete SAML provider "' + id + '"?')) return;
      try { show(await api('/api/v1/auth/saml/providers/' + encodeURIComponent(id), { method: 'DELETE' })); await loadSAMLProviders(false); } catch (err) { show(err); }
    });
    document.querySelector('#open-saml-metadata').addEventListener('click', () => window.open('/auth/saml/metadata', '_blank', 'noopener'));

    // Keep destinations explicit. These listeners run after the action starts,
    // so selecting an option moves focus once; later data refreshes do not.
    const actionFocusTargets = {
      '#output': ['dash-health', 'dash-revisions', 'dash-access-logs', 'dash-proxy-diagnostics',
        'delete-resource', 'export-json', 'export-filtered-json', 'validate', 'import', 'revisions',
        'access-logs', 'proxy-diagnostics', 'create-api-key', 'rotate-api-key', 'revoke-api-key',
        'delete-api-key', 'create-user', 'update-user', 'set-user-password', 'disable-user',
        'enable-user', 'lock-user', 'unlock-user', 'revoke-user-sessions', 'delete-user',
        'restore-user', 'settings-health', 'save-saml-provider', 'delete-saml-provider'],
      '#resource-list': ['dash-resources', 'load'],
      '#resource-preview': ['validate-resource-editor', 'preview-resource', 'save-resource'],
      '#editor': ['generate-json'],
      '#api-key-table': ['dash-api-keys', 'load-api-keys'],
      '#api-key-editor': ['new-api-key'],
      '#user-list': ['dash-users', 'load-users'],
      '#user-editor': ['new-user'],
      '#saml-provider-list': ['load-saml-providers'],
      '#saml-editor': ['new-saml-provider'],
      '#system-info': ['settings-system'],
      '#pseudonym-policy-history': ['load-pseudonym-policy']
    };
    for (const [selector, ids] of Object.entries(actionFocusTargets)) {
      for (const id of ids) {
        document.getElementById(id).addEventListener('click', () => focusArea(document.querySelector(selector)));
      }
    }

    setResourceMode('advanced');
    const builderPanel = document.querySelector('#resource-advanced');
    builderPanel.addEventListener('input', syncBuilderDraft);
    builderPanel.addEventListener('change', syncBuilderDraft);
    builderPanel.addEventListener('click', event => {
      if (event.target.closest('#add-domain, #add-header-rule, #add-anonymous-rule, #add-rewrite-rule')) syncBuilderDraft();
    });

    setEditor(template);
    loadSession();
  </script>
</body>
</html>`
}

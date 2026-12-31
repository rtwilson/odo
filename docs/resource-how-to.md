# Adding Resources in Odo

This guide is for library systems staff, e-resource librarians, and access services staff who manage licensed resources in Odo. It assumes you know the resource your library licenses, but it does not assume you know proxy rewrite rules, browser cookies, or HTTP headers.

## What is an Odo resource?

An Odo resource is a JSON record that tells Odo which vendor sites are allowed through the proxy and how those sites should be handled.

A resource usually includes:

- A title users and staff can recognize.
- One or more entry URLs, such as the vendor home page or search page.
- One or more domains that Odo is allowed to proxy.
- Optional rules for cookies, request headers, anonymous asset URLs, and content rewriting.

Odo is default-deny. If a domain is not in a resource, Odo will not proxy it.

Uncheck **Show in resource catalog** in the Resource Config Builder, or set `"show_in_catalog": false` in resource JSON, to hide an active resource from the patron `/resources` catalog. The checkbox is checked by default. Omitted values default to `true`, including existing saved records. This controls catalog visibility only: authorized staff can still manage and export the resource, and direct URLs continue to work when authentication and resource rules permit them. Imports and resource-source updates preserve this setting; a source definition that omits it uses the default of `true`.

## Before you start

Gather the basic information first:

- The resource name, such as "Example Journals".
- The main vendor URL you expect users to open first.
- The vendor domains shown in the browser address bar during normal use.
- A few test URLs, such as a search page, article page, PDF page, video page, or sign-in redirect.
- Any known vendor notes from your license, support ticket, or implementation guide.

Use a test account or staff account when possible. Keep the first version small, then add domains only when testing shows Odo needs them.

## Builder and Raw JSON modes

The Resources page opens in **Resource Config Builder** mode, with the resource list below the editor. **New Resource** loads a new draft and focuses Resource ID. Resource cards show title, ID, status, entry URL, domains, and tags, with actions to view, edit JSON, export, validate, or test. An updated timestamp is shown when supplied by the API.

Choose **Raw JSON** to edit the complete configuration. Switching modes preserves unsaved values, fields not exposed by the builder, and validation results. Editing values invalidates previous validation and publish approval. Invalid JSON remains visible for correction before switching to the builder.

### Resource-specific HTTP upstreams

In **Advanced** mode, **HTTP upstream access** offers **Use system setting**, **Allow HTTP**, and **Require HTTPS**. The JSON field `allow_http_upstream` is optional: omit it to inherit `APP_PROXY_ALLOW_HTTP` (default `false`), set it to `true` to allow HTTP for this resource, or `false` to require HTTPS even when the system allows HTTP. Imports, exports, raw JSON edits, and resource-source updates preserve the field; an omitted field in a replacement definition restores inheritance.

HTTP sends upstream traffic unencrypted. This setting does not disable HTTPS certificate validation, authentication, resource rules, default-port restrictions, or DNS/IP protections. Redirect destinations must satisfy their own matching resource policy. In virtual-host mode, configure an HTTP entry URL for each HTTP upstream host; see [HTTP upstream routing](virtual-host-proxying.md#explicit-http-upstreams). Resource-source download permissions still use the system setting.

### Resources addressed by IP

Use an exact IPv4 or IPv6 address in a domain rule, without a scheme, port, path, brackets, or IPv6 zone. The rule is an explicit permission to contact that address, including RFC1918 private IPv4 and IPv6 unique-local addresses. For example:

```json
{
  "id": "internal-photos",
  "title": "Internal photos",
  "allow_http_upstream": true,
  "entry_urls": ["http://10.0.9.10/photos"],
  "domains": [{"host": "10.0.9.10", "behavior": "proxy"}]
}
```

The builder accepts addresses in its existing Host field. Leave **include subdomains** unchecked. IPv6 entry URLs need brackets, for example `http://[fd00::123]/photos`, while the rule host is `fd00::123`. Pasted/uploaded JSON, exports, and reviewed source updates use the same validation and serialization.

Resource rules and authentication still apply. Each redirect destination needs its own permitted rule. DNS names resolving to private addresses remain blocked, even if another resource lists that IP. Loopback, link-local/metadata, multicast, unspecified, and existing reserved ranges remain blocked. Only HTTP port 80 and HTTPS port 443 are supported; HTTPS certificates must validate for the IP. CIDR ranges, IPv6 zones, and arbitrary ports are unsupported. HTTP still needs explicit permission and is unencrypted.

Virtual-host enrollment supports IP resources; IPv6 uses a hashed proxy label. Upstream cookies remain isolated, with host-only cookies supported for IP origins and Domain cookies rejected. Source-definition downloads do not acquire these resource permissions.

## Import or update JSON

1. Upload `.json` files or select **Raw JSON** and paste a resource JSON object or a non-empty array into the editor. Uploads accept up to 20 files at a time, at most 1 MiB each. Each file can contain an object or an array; pasted input has the same 1 MiB limit. Arrays are edited in Raw JSON.
2. For uploaded files, select **Review JSON** beside a pending file. Uploading alone does not save anything.
3. Select **Validate JSON** or **Preview changes** for pasted JSON. Both validate every entry with the server validator and load existing resources by ID. Invalid entries are reported by entry number; duplicate IDs (including IDs that differ only by surrounding whitespace) block the import.
4. Review errors, warnings, title, ID, status, URLs, and rule counts. The preview states whether the ID creates a new resource or updates an existing one. It summarizes top-level fields added, removed, or changed and array count changes. Expand the normalized JSON to see what will be saved.
5. Check the confirmation box, then select **Save as new resource**, **Update existing resource**, or **Save N resources**. Each uploaded file is reviewed and saved separately.
6. Use **Proxy Test** and **Diagnostics** to check the saved resource.

Validation errors or duplicate IDs prevent any entry in that import from being saved. Editing the draft clears its preview and confirmation. Before saving the first entry, Odo checks every current resource again and requires another review if it changed. This check is not an atomic concurrency guarantee: simultaneous writers can still overwrite one another. Conditional writes would require a future API change.

Successful persistence clears the imported JSON and builder draft. The uploaded file selection clears once every selected file is saved; pending or failed files stay selected. Invalid JSON and failed saves remain editable. Saves use sequential requests, not an atomic batch: if a later request fails, the UI reports confirmed saved IDs and retains the full input. Preview again before retrying; previously saved IDs are reviewed as updates. A list-refresh failure after successful persistence does not restore the cleared input. Edits made during a save are never cleared by its completion.

The UI uses the existing resource validation, read, create, and update APIs. Existing scopes, browser-session CSRF checks, server validation, and create/update audit events apply. Resource create, update, and validation requests have a 1 MiB body limit, including for API clients. The preview confirmation is a UI safeguard; automation can still call the validated write APIs directly.

## Resource sources and update checks

Under **Config → Resource sources**, select **Load Sources**, then **Add Source** for each location. Give each source a unique name. **Save Sources** persists settings in `APP_CONFIG_DIR/resource-sources.json`; editing locations requires the `admin` scope. You can also provision this JSON array directly:

```json
[
  {"name": "Local collection", "location": "/etc/odo/resources"},
  {"name": "One resource", "location": "/mnt/library/news.json"},
  {"name": "Remote collection", "location": "https://example.org/resources.json"}
]
```

Local paths refer to the Odo server or container, so mount host directories into the container first. Directories include immediate `.json` files, without recursion. Individual files and HTTPS URLs can contain a resource object or an array. HTTPS sources must serve JSON directly; HTML directory indexes and Git repository pages are not scanned. Requests use Odo's validated-IP HTTP client, normal certificate verification, no credentials or cookie jar, and no redirects.

**Check for Updates** reads the saved sources, validates every entry, reports duplicate IDs across all sources, and compares normalized resources with live configuration. Any read/validation error blocks staging the entire check. New or changed resources become an immutable `resource-sources` config revision with status `staged`. Unchanged resources are omitted, missing source entries never delete live resources, and repeating an identical check reuses a matching recent stage. A staged revision records the checked content; review does not fetch it again.

Select **Review Staged Changes** to load that snapshot into Raw JSON and use the existing preview/confirmation/save flow. You can recover an earlier stage using **Load Config Revisions** and its revision ID. The stage is a historical snapshot, not an automatic publication queue. Publication still uses the existing per-resource APIs and may partially succeed if a later request fails.

Limits: 20 sources, 100 files per check, 100 directory entries per directory, 1 MiB per input file, 1 MiB combined staged JSON, and a two-minute check timeout. Local symlinks and non-regular files are rejected. Private repository credentials are not supported.

The API exposes the same steps for automation:

- `GET /api/v1/config/resource-sources` — read settings (`config:read`).
- `PUT /api/v1/config/resource-sources` with `{"sources":[...]}` — replace settings (`admin`, request limit 128 KiB).
- `GET /api/v1/config/resource-sources/status` — current polling settings and latest manual/automatic check (`config:read`).
- `POST /api/v1/config/resource-sources/check` — validate/stage (`config:write`); inspect `valid`, `results`, `changed`, `unchanged`, and optional `revision_id`.
- `GET /api/v1/config/revisions/{id}` — read the staged `config_json` (`config:read`).

Authenticated browser writes require CSRF as usual. A check never invokes the legacy `/config/import` endpoint. That endpoint continues to import `APP_CONFIG_DIR/resources/*.json` with its existing behavior. Nothing applies source changes automatically.

### Automatic checks and CI/CD

Set `APP_RESOURCE_CHECK_INTERVAL=15m` on the Odo server and restart it to check once at startup, then wait 15 minutes after each attempt. The default `0` disables polling; accepted nonzero durations range from `1m` through `24h`. Checks use the same validation, HTTPS safety protections and staging logic as manual checks. A busy manual check or settings update skips that automatic attempt. Failures retry at the next interval. **Load Check Status** shows whether polling is enabled, whether a check is running, and the latest result with its staged revision ID. Status resets on restart; saved revisions remain available. Run one Odo instance per config directory/database; this timer is not a distributed scheduler.

The Odo binary also provides API client commands. Configure `ODO_URL` (default `http://127.0.0.1:8080`) and supply `ODO_API_KEY` through your CI secret environment. HTTPS is required except for local loopback HTTP. Redirects are rejected. Commands do not open the database or read the server's local source files themselves.

```sh
export ODO_URL=https://access.example.edu
# Supply ODO_API_KEY from your CI secret store.
odo sources check > source-check.json
# Review source-check.json and its staged revision before explicitly applying:
odo sources apply --revision 42
```

`check` needs `config:write`. `apply` needs `config:read`, `resources:read`, and `resources:write`; an `admin` key also works. The `--url` flag overrides `ODO_URL`. Both commands write JSON results to stdout. Exit status is `0` for success (including no changes), `1` for invalid source content or failed API operations, and `2` for incorrect arguments/settings. An unchanged check has no revision to apply.

`apply` accepts only an explicitly selected staged `resource-sources` revision. It revalidates all entries and rejects duplicates before any save, inspects all current target resources, skips identical definitions, and uses the existing create/update APIs. It does not reread source locations. Results list confirmed `applied` IDs, `unchanged` IDs and `errors`. Writes are sequential, not a single transaction: a later failure can leave earlier resources saved. Retrying the same revision skips already-matching resources. An unconfirmed request may have reached the server; inspect or retry before assuming it failed to save. Concurrent admin changes are not locked out; applying an older snapshot can overwrite newer live definitions. Revisions remain historical `staged` snapshots after application, and subsequent checks compare sources with live resources. No command deletes resources.

## Quick add with the builder

To create a resource using individual fields, open the Resource Config Builder:

1. Open `/admin`.
2. Go to **Resources** and select **New Resource**.
3. Enter a resource ID, title, and entry URL.
4. Add the main domain from the entry URL.
5. Review allowed HTTP methods and cookie policy settings.
6. Select **Validate JSON** to review the draft. Field changes are synchronized automatically; **Generate JSON** also opens the raw editor.
7. Review the preview, check the confirmation box, and explicitly save or update.
8. Use the integrated **Proxy Test** area in the Resources tab and **Diagnostics** to test the entry URL and a few real pages.

The built-in admin UI is intentionally simple. Advanced customization, bulk updates, and automation should use the documented JSON APIs, and sites can build their own local tools on top of those endpoints.

Simple generic example:

```json
{
  "id": "example-journals",
  "title": "Example Journals",
  "status": "active",
  "entry_urls": [
    "https://www.example-journals.com/"
  ],
  "http_methods": [
    "GET",
    "HEAD",
    "POST"
  ],
  "cookie_policy": {
    "enabled": true,
    "jar_scope": "resource",
    "allowed_cookie_domains": [
      "example-journals.com"
    ]
  },
  "domains": [
    {
      "host": "www.example-journals.com",
      "behavior": "proxy",
      "include_subdomains": false,
      "role": "content"
    },
    {
      "host": "example-journals.com",
      "behavior": "cookie_domain",
      "include_subdomains": true,
      "role": "cookie"
    }
  ],
  "compatibility": {
    "referer_recovery": true,
    "js_shim": true,
    "app_data_recovery": true
  }
}
```

## What the main fields mean

- `id`: A short stable name for Odo and API use. Use lowercase letters, numbers, and hyphens.
- `title`: The human-readable resource name.
- `status`: Use `active` when ready. Use `disabled` or `inactive` to keep a resource saved but unavailable.
- `entry_urls`: Starting URLs for users and staff testing.
- `http_methods`: Request types Odo may send to the vendor.
- `cookie_policy`: How Odo stores vendor cookies for proxied browsing.
- `domains`: Vendor hosts that Odo may proxy, allow, or block.
- `request_header_rules`: Optional changes to outbound request headers.
- `anonymous_url_rules`: Narrow public proxy allowances for specific asset URLs.
- `content_rewrite_rules`: Explicit text substitutions for difficult pages or scripts.
- `compatibility`: Odo browser compatibility flags.
- `sample_urls`: Optional URLs that are useful for testing.
- `tags`: Optional labels, such as `database`, `newspaper`, `media`, `test`, or `complex`, for searching and filtering large collections.

## Domain behaviors

Domain behavior tells Odo what to do when a URL matches a host.

- `proxy`: Odo may fetch this host through the proxy.
- `cookie_domain`: The host may be used when deciding which vendor cookies belong with the resource.
- `redirect_only`: Odo may allow redirects involving this host without treating it as normal content.
- `block`: Odo should block this host even if another broader rule might allow it.
- `external_allow`: Links may leave Odo without being treated as proxy failures.

Use `proxy` for the main site. Use `cookie_domain` for a base domain when the vendor sets cookies there. Use `block` for known unwanted tracking or unrelated hosts.

## Include subdomains

`include_subdomains` controls whether a domain rule also matches hosts below it.

For example, this rule matches `www.example.com`, `assets.example.com`, and `login.example.com`:

```json
{
  "host": "example.com",
  "behavior": "proxy",
  "include_subdomains": true,
  "role": "content"
}
```

Use subdomain matching only when the vendor owns and uses many related subdomains. If you are not sure, start with the exact host and add more hosts after testing.

## Roles

Roles describe why a domain is present. They make diagnostics easier to understand.

Common roles are:

- `content`: Main pages, articles, search, PDFs, and other core resource content.
- `asset`: Images, scripts, fonts, stylesheets, or media needed by the main site.
- `api`: Vendor API or data URLs used by modern pages.
- `auth`: Vendor authentication or session-check URLs.
- `redirect`: Hosts used mainly for redirects.
- `cookie`: Domains used for vendor cookie scope.
- `external`: Sites users may leave to.
- `blocked`: Hosts intentionally blocked.
- `unknown`: A temporary label when you have not identified the host yet.

## HTTP methods

HTTP methods describe the kinds of requests Odo will allow.

Safe starting methods:

```json
[
  "GET",
  "HEAD",
  "POST"
]
```

`GET` loads pages and assets. `HEAD` checks metadata. `POST` is needed for many searches, forms, and sign-in flows. Add `PUT`, `PATCH`, `OPTIONS`, or `DELETE` only when vendor testing shows they are required.

## Request header rules

Headers are small pieces of request metadata sent to the vendor. Most resources do not need custom header rules.

Some vendors behave better when `X-Requested-With` is removed from outbound requests:

```json
"request_header_rules": [
  {
    "name": "X-Requested-With",
    "action": "remove",
    "phase": "request"
  }
]
```

Use header rules only for a known problem or a known vendor requirement.

## Cookie policy

Odo stores vendor cookies server-side for proxied browsing. The user's browser receives an Odo session cookie, while vendor cookies stay with Odo.

Recommended starting policy:

```json
"cookie_policy": {
  "enabled": true,
  "jar_scope": "resource",
  "allowed_cookie_domains": [
    "example.com"
  ]
}
```

Set `allowed_cookie_domains` to the vendor's base domain when the vendor uses cookies across several hosts. Keep the list narrow.

## Anonymous URL rules

Anonymous URL rules allow specific URLs through Odo without a normal logged-in resource session. They are useful for public assets that a vendor page requires, such as a public image or video host.

Keep these rules narrow:

```json
"anonymous_url_rules": [
  {
    "pattern": "https://cms-films.economist.com/*",
    "behavior": "allow_public_proxy",
    "methods": [
      "GET",
      "HEAD"
    ],
    "notes": "Public CMS film assets"
  }
]
```

Do not use anonymous rules for broad vendor access.

## Content rewrite rules

Content rewrite rules are explicit find-and-replace rules for response bodies. They can help when a vendor hard-codes a URL that Odo cannot otherwise rewrite.

Use them sparingly. They can be brittle because vendor pages and scripts change.

Example:

```json
"content_rewrite_rules": [
  {
    "content_types": [
      "text/html",
      "application/javascript",
      "text/javascript"
    ],
    "find": "https://www.example.com/",
    "replace": "{proxy_url:https://www.example.com/}"
  }
]
```

Useful replacement tokens include:

- `{proxy_url:https://www.example.com/}` for an HTTPS proxied URL.
- `{proxy_http_url:https://www.example.com/}` when the page contains an HTTP URL that should still route through Odo.
- `{proxy_base_url}` for Odo's public base URL.
- `{target_origin}` for the current upstream origin.
- `{proxy_host_suffix}` for host suffix rewriting cases.

## Testing a resource

After saving, test in this order:

1. Use the Resources tab **Proxy Test** area with the entry URL.
2. Open the entry URL through Odo.
3. Try a search.
4. Open a detail page, article page, or media page.
5. Try a PDF or download if the resource has one.
6. Check **Diagnostics** for blocked hosts, missed rewrites, or upstream errors.
7. Add only the domains or rules that testing shows are needed.
8. Validate and save again.

Retest after each change so you know which rule fixed or changed behavior.

## Common problems

- Validation says a domain is unsafe: Use a plain host like `www.example.com`. Do not include `https://`, paths, wildcards, ports, or localhost names. Exact permitted IP addresses are supported as described above.
- The home page works but search does not: The vendor may use a separate API host. Check Diagnostics and browser DevTools Network, then add the specific host if needed.
- Images or scripts are missing: Add the specific asset host with role `asset` if diagnostics show it is blocked.
- A page redirects away from Odo: Add the redirect host as `redirect_only` or proxy the exact host if it must stay inside Odo.
- Login or session state does not stick: Check `cookie_policy.allowed_cookie_domains` and add the vendor's base cookie domain if appropriate.
- A modern page shell loads but content is blank: Try compatibility flags and inspect missed rewrites before adding broad domains.
- A content rewrite rule stops working: The vendor may have changed its page or script text. Make the rule narrower and retest.

## Safe defaults

Use these defaults unless testing shows a reason to change them:

- Start with one entry URL.
- Start with the exact main domain.
- Enable cookies with `jar_scope` set to `resource`.
- Allow `GET`, `HEAD`, and `POST`.
- Enable `referer_recovery`, `js_shim`, and `app_data_recovery`.
- Keep anonymous URL rules narrow.
- Avoid content rewrite rules unless a specific hard-coded URL is causing a failure.
- Prefer specific hosts over broad subdomain rules.

## Recommended workflow

1. Add the smallest working resource in the builder.
2. Generate JSON.
3. Validate JSON.
4. Save the resource.
5. Test the entry URL in Proxy Test.
6. Browse through Odo as a user would.
7. Review Diagnostics and missed rewrites.
8. Add one domain or rule at a time.
9. Validate and save after each change.
10. Export JSON when the resource is working so it can be reviewed or kept with other configuration.

For large collections, use Resources tab search, status filters, rule-type filters, complexity filters, tags, and sort controls to find related or complex resources. You can export either the selected resource or the currently filtered resource set as JSON.

## JSTOR-style example

This example shows a larger scholarly resource with an entry URL, several main domains, cookie policy, `X-Requested-With` removal, and compatibility flags.

```json
{
  "id": "jstor-style",
  "title": "JSTOR Style Resource",
  "status": "active",
  "entry_urls": [
    "https://www.jstor.org/"
  ],
  "http_methods": [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "OPTIONS",
    "DELETE"
  ],
  "cookie_policy": {
    "enabled": true,
    "jar_scope": "resource",
    "allowed_cookie_domains": [
      "jstor.org"
    ]
  },
  "request_header_rules": [
    {
      "name": "X-Requested-With",
      "action": "remove",
      "phase": "request"
    }
  ],
  "domains": [
    {
      "host": "www.jstor.org",
      "behavior": "proxy",
      "include_subdomains": false,
      "role": "content"
    },
    {
      "host": "jstor.org",
      "behavior": "proxy",
      "include_subdomains": true,
      "role": "content"
    },
    {
      "host": "links.jstor.org",
      "behavior": "redirect_only",
      "include_subdomains": false,
      "role": "redirect"
    }
  ],
  "compatibility": {
    "referer_recovery": true,
    "js_shim": true,
    "app_data_recovery": true
  },
  "sample_urls": [
    "https://www.jstor.org/stable/example"
  ]
}
```

## Economist-style example

This example shows a modern news resource with an anonymous URL rule, content rewrite rule, cookie domain, and JavaScript rewriting flag.

```json
{
  "id": "economist-style",
  "title": "Economist Style Resource",
  "status": "active",
  "entry_urls": [
    "https://www.economist.com/"
  ],
  "http_methods": [
    "GET",
    "HEAD",
    "POST"
  ],
  "cookie_policy": {
    "enabled": true,
    "jar_scope": "resource",
    "allowed_cookie_domains": [
      "economist.com"
    ]
  },
  "domains": [
    {
      "host": "www.economist.com",
      "behavior": "proxy",
      "include_subdomains": false,
      "role": "content",
      "rewrite_javascript": true
    },
    {
      "host": "economist.com",
      "behavior": "cookie_domain",
      "include_subdomains": true,
      "role": "cookie"
    }
  ],
  "anonymous_url_rules": [
    {
      "pattern": "https://cms-films.economist.com/*",
      "behavior": "allow_public_proxy",
      "methods": [
        "GET",
        "HEAD"
      ],
      "notes": "Public CMS film assets"
    }
  ],
  "content_rewrite_rules": [
    {
      "content_types": [
        "text/html",
        "application/javascript",
        "text/javascript"
      ],
      "find": "https://www.economist.com/",
      "replace": "{proxy_url:https://www.economist.com/}"
    }
  ],
  "compatibility": {
    "referer_recovery": true,
    "js_shim": true,
    "app_data_recovery": true,
    "javascript_text_rewriting": true
  }
}
```

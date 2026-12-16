# odo

`odo` is an early MVP for a Go-based, self-hostable, API-first FOSS library access middleware/proxy application.

The important architectural rule is that management and configuration happen through versioned JSON APIs. The admin UI at `/admin` uses those same APIs with `fetch`; it is not a separate control plane.

## What This MVP Is

- A single compiled Go application.
- Local HTTP service on port 8080 by default.
- Versioned JSON APIs under `/api/v1`.
- Embedded SQLite persistence using `modernc.org/sqlite`.
- Resource registry import from dropped JSON config files.
- URL/domain rule testing.
- A minimal safe outbound `GET`/`HEAD` proxy for configured and allowed targets.
- Optional virtual-host proxying (new in 0.1.0): each vendor host gets its own proxy hostname and browser origin, behind wildcard DNS/TLS. See the [setup guide](docs/virtual-host-proxying.md).
- Partial HTML/CSS asset URL rewriting for basic proxied page rendering.
- Privacy-conscious first-pass request logging that avoids logging full query strings.
- Local users and browser sessions with `/login` and `/logout`; `/admin` for admin/staff roles and `/resources` for regular users.
- Hashed API keys for automation/bootstrap, scoped API authorization, and CSRF protection for unsafe browser-session API methods.

## What It Is Not Yet

- A full JavaScript-aware browser compatibility proxy.
- Complete institutional SAML/Shibboleth or OIDC login. SAML SP configuration and metadata scaffolding exist; login initiation and assertion validation are not implemented.
- A production HA deployment.
- A complete audit implementation.

## Readiness and security

Odo is not ready for production use. `APP_ENV=production` enables startup safeguards; it is not a readiness certification.

- **Controlled demo:** Local or access-restricted evaluation using synthetic data and selected resource flows.
- **Design-partner testing:** Limited, supervised testing with named partners, restricted access, and explicit checks of each resource and workflow. Compatibility and operational suitability remain to be validated.
- **Internet-facing pilot:** Before exposure, configure edge login rate limiting and alerting, verify application security headers in the browser and deployment, and complete supply-chain CI, security-event coverage, and HTTP server timeouts/graceful shutdown. TLS and startup checks alone are insufficient.
- **Production use:** Not currently supported as a readiness claim; requires further security, operational, and compatibility validation beyond pilot hardening.

The [OWASP review](docs/security/owasp-top10-2025-review.md) records no remaining original MVP implementation blockers. Formerly tracked databases contained synthetic/dev data only; no real-data credential rotation or history rewrite was required or performed. Remaining before-pilot work is still open.

Vendor and library-database compatibility must be tested per resource; sample configurations do not establish broad support. SQLite is the implemented storage backend; PostgreSQL/Redis support is future work.

## AI assistance disclosure

Odo is built with human direction and review, with some assistance from AI tools for drafting code, tests, documentation, examples, and design notes.

Because Odo concerns privacy, authentication, access control, and library infrastructure, AI-generated output is not treated as authoritative. All AI-assisted changes should be reviewed for correctness, security, privacy impact, maintainability, and alignment with the project’s goals.

The project maintainer and contributors remain responsible for what is committed to the repository.

## Installation

- Local development: create a local admin using the [bootstrap instructions](#local-users-and-browser-sessions), then sign in at `http://127.0.0.1:8080/login`.
- Linux VM install: build a binary, install the systemd unit, keep config in `/etc/odo`, data in `/var/lib/odo`, and logs in `/var/log/odo`. See [Installing Odo on a Linux VM](docs/install-linux-vm.md).
- Container install: build the image, mount persistent data/config volumes, and put a reverse proxy in front. See [Deploying Odo with a Container](docs/deploy-container.md).

## Local Run

Run without a bootstrap API key for local development. Protected API endpoints still require an authenticated user session or a stored API key:

```sh
go run ./cmd/odo
```

Run with an API key:

```sh
APP_ADMIN_API_KEY=devsecret go run ./cmd/odo
```

For stored API keys, set a hash secret:

```sh
APP_ADMIN_API_KEY=devsecret APP_KEY_HASH_SECRET='change-me-long-random-secret' go run ./cmd/odo
```

For browser access, first [create a local admin](#local-users-and-browser-sessions), then open `/login` and sign in before opening `/admin`.

## Deployment

For local development, use `go run ./cmd/odo`. For a Linux VM or container behind a real FQDN, set `APP_PUBLIC_URL`, use a persistent data volume for SQLite, and keep config under a persistent config directory. Server deployments need a strong `APP_KEY_HASH_SECRET` and an admin bootstrap path (a strong bootstrap API key, an active stored admin key, or strong local-admin bootstrap settings); do not expose a dev instance or `devsecret` publicly.

See [Installing Odo on a Linux VM](docs/install-linux-vm.md) for binary/systemd installs, or [Deploying Odo with a Container](docs/deploy-container.md) for Podman, Quadlet, persistent volume, and reverse proxy examples.

## API Documentation

`/api/v1` is the versioned API namespace and a safe, public JSON discovery endpoint. Its links expand to the routes available to a valid user session or API key; discovery does not grant access, and specific resources under `/api/v1/{resource}` retain their authentication and scope requirements.

The current OpenAPI 3.1 schema is served by the app at `/openapi.yaml`:

```text
http://127.0.0.1:8080/openapi.yaml
```

## Admin UI

Odo serves its own favicon at `/favicon.ico` for its login, admin, resources, and HTML error pages. Proxied vendor pages retain their own favicon links.

Open `http://127.0.0.1:8080/admin`. The admin UI is organized into sections for Dashboard, Resources, Config, Diagnostics / Logs, API Keys, Users, Auth / SAML, and Settings / System.

The **Browse Resources** link in the admin header opens the existing patron-facing `/resources` catalog using your signed-in session. Use the **Resources** admin section to manage resource configuration.

Admin navigation and action buttons move keyboard focus and scroll to the relevant section, editor, new row, or result panel. **Add Domain** focuses the new Host field; **Edit JSON** focuses the Raw JSON editor; resource tests and **Load Missed Rewrites** focus Output. Delayed responses update their results without moving focus again. **New Resource** opens the builder and focuses Resource ID.

The built-in admin UI is intentionally minimal: plain, readable, and focused on common sysadmin and library-staff tasks. All key operations use the documented `/api/v1` JSON endpoints, so sites can build their own custom UI, scripts, or automation against the same API instead of customizing the bundled page.

Sign in at `/login` with a local admin/staff account. The global Admin API Key field accepts a bootstrap or stored API key as an optional override for protected actions. The key is kept only in the page runtime and is not stored in browser storage. Resources can still be created, edited, and deleted using a raw JSON editor.

API key management is available in the API Keys section. Newly created or rotated tokens are shown once with a copy warning and are not persisted by the UI. The UI uses the same documented `/api/v1` endpoints available to scripts and integrations; it is not a separate control plane.

User management is available in the Users section. Admins can create local users, update roles/status, set passwords, lock/disable users, and revoke sessions through the same `/api/v1/users` endpoints used by scripts. Password hashes are never displayed.

The Users section also supports [soft deletion and restoration](docs/security/user-lifecycle.md) through `DELETE /api/v1/users/{id}`, `POST /api/v1/users/{id}/restore` with a new password, and `GET /api/v1/users?deleted=true`. Select an account to delete it with explicit confirmation, or choose the Deleted users view to restore it. Deletion atomically revokes sessions and reserves the username. Restored accounts remain disabled until explicitly enabled; old sessions stay revoked.

The Resources section includes search, sort, filters, readable resource list rows, resource details, raw JSON editing, the Resource Config Builder, export controls, and integrated Proxy Test controls. It can generate JSON, validate it through `/api/v1/resources/validate`, save it through the normal resource API, export a `resource-<id>.json` file, or export the currently filtered resources as JSON.

## Admin access

API keys are still supported for scripts, automation, and control-plane integrations. Human admins can also sign in at `/login` with a local account and use `/admin` through their browser session without pasting an API key. The Admin API Key field remains available as an optional override/testing mode and is not stored in browser storage.

Local user roles determine which admin sections are available. Backend scopes enforce permissions even if a UI section is hidden. Regular `user` accounts use `/resources`, not `/admin`.

Initial role mapping:

- `super_admin` or legacy `admin`: `admin`
- `systems_admin`: resources, config, diagnostics, logs, and system read access
- `resource_admin`: resources/config write and diagnostics read
- `support_staff`: resources, diagnostics, and logs read
- `security_admin`: user management plus logs and diagnostics read
- `viewer`: resources/config/diagnostics/system read
- `user`: no admin scopes

When the admin UI uses a browser session for unsafe API calls, it sends `X-Odo-CSRF`. Bearer API-key requests do not require CSRF.

## Adding resources

The Resources page defaults to **Resource Config Builder**, with a **Raw JSON** toggle and the existing resource list below the editor. Switching modes preserves unsaved values and validation; edits invalidate any previous publish approval. Invalid JSON stays in the raw editor for correction. Validate and preview each resource, review whether it creates or updates an ID, then explicitly confirm and save. Uploads accept up to 20 `.json` files of at most 1 MiB each, containing a single resource object or a non-empty array. Pasted JSON accepts the same formats and size limit. Every entry is validated before saving; invalid entries and duplicate IDs block the whole import. Successful persistence clears the imported JSON; file selection clears after all selected files have been saved. Failed or partially saved imports retain their input and report confirmed saved IDs. Both editors use the same review workflow before publishing. Under **Config → Resource sources**, administrators can register multiple local files/directories and public HTTPS JSON URLs. **Check for Updates** validates all sources and stages changes for explicit review; it never publishes or deletes resources. Optional automatic checks stage changes; CI/CD can explicitly apply a selected revision using `odo sources apply --revision ID`. See [Adding Resources](docs/resource-how-to.md) for details. After saving, use the integrated Proxy Test in the Resources tab and Diagnostics to check real resource pages. Search, filters, tags, and sorting help manage larger collections.

See [Adding Resources in Odo](docs/resource-how-to.md) for a plain-language workflow and examples.

Environment variables:

- `APP_BIND_ADDR`, preferred bind address for service installs, default `:8080`
- `APP_ADDR`, older name for the bind address; still supported when `APP_BIND_ADDR` is unset
- `APP_ENV`, default `development`; use `production` on servers
- `APP_DATA_DIR`, default `./data` in development and `/var/lib/odo` in production
- `APP_DB_PATH`, default `$APP_DATA_DIR/odo.db`; production preference is `/var/lib/odo/odo.db`. The path must not contain `?`. Each SQLite connection waits up to 5 seconds for another connection's write lock (`busy_timeout`) and begins transactions with `BEGIN IMMEDIATE`, so concurrent writes queue instead of failing with `SQLITE_BUSY`; the journal mode is unchanged.
- `APP_RESOURCE_CHECK_INTERVAL`, default `0` (disabled); check saved resource sources at startup and periodically, staging only. Accepts durations from `1m` to `24h` (for example, `15m`).
- `APP_CONFIG_DIR`, default `./config` in development and `/etc/odo` in production
- `APP_PUBLIC_URL`, public base URL used for SAML SP metadata defaults and cookie security; an absolute HTTPS URL is required in production mode
- `APP_SOURCE_URL`, public HTTPS URL for the corresponding source of this deployment, including local modifications; required in production unless embedded at build time
- `APP_BUILD_REVISION`, deployed source snapshot identifier; overrides the embedded commit/VCS revision and is required for known dirty builds in production
- `APP_LICENSE_NOTICE`, optional plain-text deployment legal notice on the public `/about` page; defaults to an AGPLv3 and no-warranty notice

- `APP_ADMIN_API_KEY`, optional bootstrap/dev fallback for creating and managing stored API keys
- `APP_BOOTSTRAP_ADMIN_USERNAME`, optional username used to create the first local admin user when no users exist
- `APP_BOOTSTRAP_ADMIN_PASSWORD`, optional password used to create the first local admin user when no users exist
- `APP_BOOTSTRAP_ADMIN_EMAIL`, optional email for the first local admin user
- `APP_PROXY_REQUIRE_LOGIN`, default is enabled once local users exist; set `false` for development-only anonymous proxy access
- `APP_SESSION_PERSIST_ON_RESTART`, default `true` in production and `false` in development; when `false`, existing browser sessions are rejected after Odo restarts
- `APP_SESSION_TTL_MINUTES`, default `480`; absolute browser session lifetime
- `APP_SESSION_IDLE_TIMEOUT_MINUTES`, default `60`; idle browser session timeout based on throttled `last_seen_at` updates
- `APP_KEY_HASH_SECRET`, required in production mode; secret used to HMAC stored API key tokens; if unset, local dev uses SHA-256 with a startup warning
- `APP_ACCESS_LOG_FORMAT`, default `privacy`
- `APP_ACCESS_LOG_PATH`, optional path to append access logs
- `APP_LOG_PSEUDONYM_SECRET`, required in production (at least 32 bytes); HMAC secret for pseudonymous access-log patron keys. Keep it separate from `APP_KEY_HASH_SECRET` and stable after deployment. Without it, development uses a random per-process secret, so keys cannot be re-identified after a restart
- `APP_PROXY_DEBUG`, default `false`; when `true`, `/odo` adds safe cookie/session diagnostic count headers without exposing cookie values
- `APP_PROXY_URL_MODE`, default `path`; use `query` for `/odo?url=...` compatibility links or `dual` to build path links while accepting both path and query forms
- `APP_PROXY_URL_MODE=virtual_host` enables [virtual-host proxying](docs/virtual-host-proxying.md). It requires `APP_HOST_GUARD=true`, an HTTPS `APP_PUBLIC_URL` and `APP_PROXY_BASE_DOMAIN`, plus wildcard DNS and TLS. Misconfiguration stops startup; there is no silent fallback to path mode. Single instance only. `APP_EXPERIMENTAL_HANDOFF=true` is a deprecated alias.
- `APP_HOST_GUARD`, default `false`; opt-in central-host-only admission using `APP_PUBLIC_URL` and `APP_PROXY_BASE_DOMAIN`. See [host routing](docs/architecture/virtual-host-routing.md) before enabling; health checks must use the central Host.
- `APP_PROXY_ALLOW_LOCAL_HTTP`, default `false`; development-only loopback HTTP allowance for `loadtest/` fake vendor runs, never for production
- `APP_PROXY_MAX_BODY_BYTES`, default `10485760`; maximum proxied POST request body size
- `APP_PROXY_INJECT_JS_SHIM`, default `true`; injects a small same-origin `fetch()`/XHR rewrite shim into proxied HTML
- `APP_PROXY_REFERER_RECOVERY`, default `true`; recovers missed local asset/script paths when a proxied Referer identifies the upstream host
- `APP_TRUST_PROXY_HEADERS`, default `false`; set `true` only behind a trusted reverse proxy that controls `X-Forwarded-*` headers

See [source code and legal notices](docs/source-and-license.md) for version-matched
source offers, modified deployments, and the additional production startup checks.

Internal failures return generic errors with an `X-Request-ID` for operator correlation. See [error responses and request IDs](docs/security/error-responses.md).

## API Examples

Health:

```sh
curl -s http://127.0.0.1:8080/api/v1/health
```

Validate resource config files without writing to the database:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/config/validate \
  -H 'Authorization: Bearer devsecret' | jq
```

Import resource config files:

```sh
curl -s -X POST http://127.0.0.1:8080/api/v1/config/import \
  -H 'Authorization: Bearer devsecret' | jq
```

List config revisions:

```sh
curl http://127.0.0.1:8080/api/v1/config/revisions \
  -H 'Authorization: Bearer devsecret' | jq
```

Get a config revision:

```sh
curl http://127.0.0.1:8080/api/v1/config/revisions/1 \
  -H 'Authorization: Bearer devsecret' | jq
```

List resources:

```sh
curl -s http://127.0.0.1:8080/api/v1/resources \
  -H 'Authorization: Bearer devsecret'
```

Get one resource:

```sh
curl http://127.0.0.1:8080/api/v1/resources/jstor \
  -H 'Authorization: Bearer devsecret' | jq
```

Delete a resource:

```sh
curl -X DELETE http://127.0.0.1:8080/api/v1/resources/jstor \
  -H 'Authorization: Bearer devsecret' | jq
```

Test a URL:

```sh
curl -s -X POST http://127.0.0.1:8080/api/v1/rules/test-url \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://www.jstor.org/stable/example"}'
```

Create or update a resource:

```sh
curl -s -X POST http://127.0.0.1:8080/api/v1/resources \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d @config/resources/jstor.json
```

Minimal proxy fetch:

```sh
curl -s 'http://127.0.0.1:8080/odo/https/www.jstor.org/stable/example'
```

Admin proxy test fetch:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/proxy/test-fetch \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://www.jstor.org/"}' | jq
```

Recent access logs:

```sh
curl http://127.0.0.1:8080/api/v1/logs/access/recent \
  -H 'Authorization: Bearer devsecret' | jq
```

## API Key Management

`APP_ADMIN_API_KEY` remains a bootstrap/dev fallback. For ongoing use, create database-backed API keys and send them as `Authorization: Bearer <token>`. Odo stores only a hash and short prefix, never the full token after creation. The full token is shown only when a key is created or rotated.

Create a stored key:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/api-keys \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d '{"name":"Local admin","scopes":["admin"]}' | jq
```

Use the returned token:

```sh
curl http://127.0.0.1:8080/api/v1/config/revisions \
  -H 'Authorization: Bearer odo_live_...' | jq
```

Rotate or revoke a key:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/api-keys/key_abc123/rotate \
  -H 'Authorization: Bearer odo_live_...' | jq

curl -X POST http://127.0.0.1:8080/api/v1/api-keys/key_abc123/revoke \
  -H 'Authorization: Bearer odo_live_...' | jq
```

Initial API key scopes are `admin`, `api_keys:read`, `api_keys:write`, `resources:read`, `resources:write`, `config:read`, `config:write`, `diagnostics:read`, `logs:read`, `logs:reidentify`, `auth:read`, `auth:write`, `system:read`, `users:read`, and `users:write`. The `admin` scope can access all management endpoints except patron re-identification, which needs `logs:reidentify` granted explicitly. Set `APP_KEY_HASH_SECRET` in persistent deployments so stored token hashes use HMAC-SHA256 instead of local-dev SHA-256.

## Local Users and Browser Sessions

Odo now has local user accounts for browser access to proxied resources. To create the first admin user on an empty database:

```sh
APP_BOOTSTRAP_ADMIN_USERNAME=admin \
APP_BOOTSTRAP_ADMIN_PASSWORD='change-me-long-random-password' \
APP_ADMIN_API_KEY=devsecret \
go run ./cmd/odo
```

Open `http://127.0.0.1:8080/login` to sign in; `/logout` revokes the session and clears session/CSRF cookies. Signed-in users can open `http://127.0.0.1:8080/resources` for a simple patron resource portal. Browser sessions use an HttpOnly `odo_session` cookie and proxy browsing also keeps upstream/vendor cookies in a separate server-side jar.

Logout verifies the session token before revocation. Database lookup/revocation
failures return a generic 500 without clearing cookies or claiming success;
missing or inactive sessions remain safe to log out again. See [logout behavior
and audit policy](docs/security/logout.md).

With `APP_HOST_GUARD=true`, central authentication instead uses `__Host-odo_session`
and `__Host-odo_csrf`; legacy cookie names are ignored. Sign out before changing
guard mode and sign in again afterward. See [central cookie boundaries](docs/architecture/virtual-host-routing.md).
Guarded login/logout POSTs and unsafe session-authenticated management requests
require the configured central HTTPS Origin. Existing management CSRF checks
still apply. Use POST for guarded logout; GET/HEAD return 405. Bearer API clients
can omit Origin, but a supplied Origin must match the central origin.

In production, browser sessions can persist across Odo restarts because session rows live in SQLite until they expire or are revoked. In development, `APP_SESSION_PERSIST_ON_RESTART` defaults to `false`, so an existing browser cookie is rejected after a restart without deleting the session row. Set `APP_SESSION_PERSIST_ON_RESTART=true` when you want restart-persistent sessions during local testing. Use `APP_SESSION_TTL_MINUTES` and `APP_SESSION_IDLE_TIMEOUT_MINUTES` to control absolute and idle session limits. `last_seen_at` updates are throttled so normal browsing does not write the session row on every proxied asset request.

Once local users exist, `/odo` proxy access requires login by default. When `APP_PROXY_REQUIRE_LOGIN=true`, every `/odo` proxy request requires a valid browser session unless the target matches an explicit `anonymous_url_rule`. Resource homepages, entry URLs, active resource domains, and direct deep links are not anonymous by default. For local development only, disable that gate with:

```sh
APP_PROXY_REQUIRE_LOGIN=false go run ./cmd/odo
```

Local browser login has bounded per-account and per-source throttling. See the [login-throttling policy](docs/security/login-throttling.md) for thresholds, generic responses, per-process limits, and required edge controls.

## Login and return-to-resource flow

Users can click Odo resource links directly, such as `/odo/https/www.jstor.org/stable/123456` or a resource homepage like `/odo/https/www.jstor.org/`. If they are not logged in, Odo sends browser navigation requests to `/login` with a safe local `next` path. After a successful login, the user returns to the original proxied URL, including the original path and query string.

Unsafe `next` values are rejected to prevent open redirects. Odo accepts local paths such as `/resources`, `/admin`, `/odo/https/www.jstor.org/`, and `/odo?url=https%3A%2F%2Fwww.jstor.org%2F`. Absolute URLs, scheme-relative URLs, malformed slash tricks, backslashes, and control characters fall back to `/resources`. A `next=/admin` redirect is honored only for users with admin-like scopes.

Fetch/API-style proxy requests receive a JSON `login_required` response instead of an HTML redirect. This keeps scripts and app data calls from accidentally receiving a login page as data.

Use `APP_PROXY_REQUIRE_LOGIN=false` only for local proxy testing. `anonymous_url_rules` remain narrow exceptions for public vendor assets and still pass the normal URL safety and resource checks.

Create a user through the management API:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/users \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d '{"username":"patron1","password":"change-me-too","roles":["user"],"status":"active"}' | jq
```

List users or revoke a user's sessions:

```sh
curl http://127.0.0.1:8080/api/v1/users \
  -H 'Authorization: Bearer devsecret' | jq

curl -X POST http://127.0.0.1:8080/api/v1/users/user_abc123/revoke-sessions \
  -H 'Authorization: Bearer devsecret' | jq
```

## SAML SP Scaffolding

Odo is designed to act as a SAML Service Provider for campus/Shibboleth-style identity infrastructure. Full SAML login initiation and assertion validation are future work, but the MVP includes SAML provider configuration APIs, admin UI controls, and a Service Provider metadata endpoint.

Manage provider config through:

```sh
curl http://127.0.0.1:8080/api/v1/auth/saml/providers \
  -H 'Authorization: Bearer devsecret' | jq
```

The public SP metadata endpoint is:

```text
http://127.0.0.1:8080/auth/saml/metadata
```

Placeholder routes are also present for future integration:

- `GET /auth/saml/login`
- `POST /auth/saml/acs`

A sample provider config lives at `config/auth/saml/campus-shibboleth.json`. The current scaffold omits signing certificates and does not validate SAML assertions yet. Login and ACS routes return HTTP 501. OIDC login is not implemented.

## Admin Troubleshooting Tools

The Resources tab includes an integrated Proxy Test panel that can test rule matching, open a target through `/odo`, or fetch a bounded body preview through the protected `/api/v1/proxy/test-fetch` endpoint. Selecting a resource prefills the test URL from its first entry URL.

Recent access logs are privacy-filtered and available through the admin UI. Proxy diagnostics are also exposed from the UI for checking blocked hosts, rewrite counts, and upstream status as those diagnostics grow. These tools are intended to make the access layer easier to understand and troubleshoot without exposing full target URLs, cookies, or authorization headers.

### Missed rewrites and referer recovery

Modern sites may generate paths dynamically in JavaScript. These can appear as local paths outside `/odo`, such as `/assets/app.js` or `/mfe-copper-roof/.../remoteEntry.js`, when they should have been proxied.

By default, Odo can infer the upstream host from a proxied `Referer` and recover the request through the normal proxy path. Recovery is still subject to URL safety checks, DNS/IP safety validation, resource allowlists, and domain rule actions.

Missed asset, script, CSS, image, and API-like URLs may be silently recovered from the proxied `Referer`. Missed top-level document navigations, such as a clicked link that lands on `/action/doAdvancedSearch`, redirect to the canonical `/odo/https/{host}/{path}` URL instead. This keeps the browser address bar and future relative URL resolution inside the proxy. Query strings are preserved in the redirect, but privacy logs and missed-rewrite diagnostics avoid recording full query strings.

Disable referer recovery with:

```sh
APP_PROXY_REFERER_RECOVERY=false
```

Use browser DevTools plus **Load Missed Rewrites** in the admin UI to inspect recovered, redirected, denied, and unrecovered missed rewrite events.

### Modern app-shell pages

Section, search, and landing pages may depend on JavaScript chunks, route manifests, JSON data routes, and API calls before the full header or navigation appears. Article pages may work earlier because they are often more server-rendered.

Odo classifies and recovers common app/data paths from a proxied `Referer`, including `_next` data routes, manifests, `mfe-` module chunks, `remoteEntry.js`, `/static/`, `/assets/`, `/api/`, and `/graphql` requests. These requests are silently proxied when they are safe and proxyable; document navigations still redirect to canonical `/odo/https/{host}/{path}` URLs. Use browser DevTools Network together with **Load Missed Rewrites** and **Load Proxy Diagnostics** to inspect section-page failures.

## Access Logging

Access logs default to privacy-filtered output on stdout. Privacy mode logs request metadata and safe proxy decisions without full query strings, target URLs, article URLs, search terms, or reading-history-like paths.

No access-log format records raw patron user or session IDs. Patron lines carry a pseudonymous `patron` key whose rotation (by days, weeks or months; per session; or never) is set on the Settings page or through the API. Re-identifying a key needs the explicit `logs:reidentify` scope and is audited. See [patron log pseudonymization](docs/security/patron-log-pseudonymization.md).

Available formats:

```sh
APP_ACCESS_LOG_FORMAT=privacy
APP_ACCESS_LOG_FORMAT=common
APP_ACCESS_LOG_FORMAT=combined
APP_ACCESS_LOG_FORMAT=json
```

Write access logs to a file by setting:

```sh
APP_ACCESS_LOG_PATH=/path/to/access.log
```

Example:

```sh
APP_ACCESS_LOG_FORMAT=json go run ./cmd/odo
```

## Proxy Safety

Odo is default-deny for proxy/access decisions. Proxy targets must be HTTPS URLs that match configured resource domains. Raw IP hosts, localhost, private networks, link-local addresses, non-global addresses, suspicious internal hostnames such as `.local` and `.internal`, URL userinfo, fragments, wildcards, and non-default ports are blocked before the proxy fetch is allowed.

`/odo/https/{host}/{path}` is the preferred local/MVP public proxy route. `/odo?url=https://...` is still accepted for compatibility and manual testing. Clicked links, asset references, GET form actions, and validated upstream redirects are generated through one proxy URL builder and rewritten back through `/odo` so the patron's browser continues to talk to Odo and vendors continue to see Odo's outbound IP rather than the patron's IP.

Path mode is the default:

```sh
APP_PROXY_URL_MODE=path
```

Query compatibility mode can be selected with:

```sh
APP_PROXY_URL_MODE=query
```

Dual mode builds path-mode URLs while continuing to accept older query-mode URLs:

```sh
APP_PROXY_URL_MODE=dual
```

### Proxy URL modes

Path mode is the default. Query mode is available for compatibility and development.

Virtual-host mode (`APP_PROXY_URL_MODE=virtual_host`) gives each vendor host its own proxy hostname, such as `www-jstor-org.proxy.library.example.edu`. Vendor pages, scripts and cookies then get their own browser origin, separate from Odo's login and from other vendors. It needs wildcard DNS and a wildcard TLS certificate (DNS-01). It supports a single Odo instance. See the [virtual-host setup guide](docs/virtual-host-proxying.md) for DNS, TLS, reverse-proxy, migration and rollback steps.

Unknown local paths now return `404` instead of redirecting to `/admin` unless referer-based recovery applies, which makes missed rewrites easier to spot during testing. Missed document navigations redirect to canonical `/odo/https/{host}/{path}` URLs, while missed assets can be silently proxied.

`/odo` performs a minimal safe outbound `GET`/`HEAD`/`POST` proxy. HTML `href`, `src`, `action`, and common asset attributes are rewritten when they point to safe, allowlisted proxy targets. `srcset` is partially supported. CSS `url(...)` references are partially rewritten for `text/css` responses and inline style attributes.

Odo keeps a server-side per-session cookie jar for proxied browsing. The browser receives only an `odo_proxy_sid` cookie; upstream/vendor cookies are stored server-side and are not exposed directly to the browser. This improves continuity across proxied requests and POST form submissions, but it is not user authentication. In HA deployments, the in-memory session store would need Redis or another shared session store.

Local browser login is separate from vendor cookie handling. Once local users exist, `/odo` requires a valid `odo_session` by default so patrons use Odo as the access path instead of reaching vendors directly. Narrow anonymous URL rules can still allow explicitly configured public proxy URLs.

POST form submissions are forwarded upstream when the target is safe and proxyable. Request bodies are size-limited by `APP_PROXY_MAX_BODY_BYTES`, and request bodies/form values are not logged. Full JavaScript rewriting, WebSockets, and full SPA compatibility are future work. Only a small set of safe request and response headers are copied. Redirects are validated before returning a local proxied redirect, which defaults to `/odo/https/{host}/{path}`. Both upstream CSP headers are suppressed for all proxied response types, and `integrity` attributes are removed when URLs are rewritten, because upstream CSP and SRI often reject proxied/transformed assets. Odo-owned pages have a separate application CSP that never governs vendor fetch responses. Privacy-safe diagnostics record CSP suppression and known challenge-path requests; this is not anti-bot bypass. See [response-header policy and limitations](docs/security/response-headers.md).

Odo injects a small JavaScript shim into proxied HTML pages by default. The shim rewrites same-origin `fetch()` and `XMLHttpRequest` calls back through `/odo`, which helps modern sites that render headers, search boxes, menus, and consent UI through JavaScript. This is not full JavaScript rewriting, and server-side URL validation remains authoritative. Disable it with:

```sh
APP_PROXY_INJECT_JS_SHIM=false
```

## Local load testing

See [Local Load Testing](loadtest/README.md) for the fake vendor server, sample resource config, k6 smoke/idle/active/spike/soak scripts, runtime metrics endpoint, and SQLite/session notes. The load-test setup is local-only and must not be used against real vendor sites.

## Domain Rules

Resource domain rules support roles and actions. Existing configs without `action` still work: `blocked` defaults to `block`, `external` defaults to `allow`, and all other roles default to `proxy`.

Common combinations:

- `content` / `proxy`
- `asset` / `proxy`
- `api` / `proxy`
- `auth` / `proxy`
- `redirect` / `allow`
- `external` / `allow`
- `blocked` / `block`

Broad subdomain proxy rules are useful for library resources, but explicit block rules should be added for analytics, tracking, ads, or unrelated third-party domains discovered during diagnostics. More specific exact rules take precedence over broader subdomain rules, and explicit blocks win when specificity is equal or greater.

## Podman

Build:

```sh
podman build -t odo:dev .
```

Run with mounted data and config directories. The `:Z` suffix lets Podman relabel the mounts for SELinux on Fedora:

```sh
mkdir -p data config/resources
podman run --rm -p 8080:8080 \
  -e APP_ADMIN_API_KEY=dev-secret \
  -v "$PWD/data:/data:Z" \
  -v "$PWD/config:/config:Z" \
  odo:dev
```

## Next Steps

- Before-pilot hardening listed in the [OWASP review](docs/security/owasp-top10-2025-review.md).
- SAML SP support as a first-class module.
- Signed proxy links.
- Deeper JavaScript-aware proxy rewriting.
- HA with PostgreSQL and Redis.


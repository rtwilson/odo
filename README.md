# Odo

**Open-source access middleware for libraries.**

Odo is a self-hostable, API-first proxy for connecting library users to licensed online resources. It is written in Go, uses SQLite, and gives libraries an explicit, inspectable way to configure which resources and upstream hosts may be accessed.

The management API is the control plane. The included web interface uses the same versioned JSON endpoints available to scripts, integrations, and other frontends.

> **Project status:** Odo is an early MVP and **is not yet ready for production use**. It supports controlled demonstrations and supervised design-partner testing. `APP_ENV=production` enables startup checks; it does not certify operational or security readiness. See [Readiness and security](#readiness-and-security).

## At a glance

- **Self-hostable:** one Go application, with SQLite persistence and Linux VM or container deployment.
- **API-first:** versioned management endpoints under `/api/v1`, an OpenAPI 3.1 description, and an admin UI built on the same API.
- **Explicit resource rules:** resource records, domain actions, URL testing, JSON import/export, and diagnostics.
- **Two proxy approaches:** conventional path/query URLs, or virtual-host URLs that give each vendor hostname a separate browser origin.
- **Authentication and administration:** local user accounts, sessions, scoped API keys, CSRF protection, and role-based admin access.
- **Privacy-minded operation:** access logging designed to avoid recording complete target URLs, search terms, and reading-history-like paths.

Odo is **not** yet a universal browser-compatibility proxy, a fully implemented institutional SAML/OIDC service, or a high-availability production platform. Vendor behavior must be tested individually.

## Getting started

### Requirements

- A Go toolchain suitable for the version declared in `go.mod`.
- A local checkout of this repository.

### Run locally

```sh
go run ./cmd/odo
```

By default, Odo listens on port **8080**. Its health and API discovery endpoints are available at:

```text
http://127.0.0.1:8080/api/v1/health
http://127.0.0.1:8080/api/v1
http://127.0.0.1:8080/openapi.yaml
```

Protected API endpoints still require an authenticated session or API key.

To bootstrap a local admin on an **empty database**, set initial credentials before starting Odo:

```sh
APP_BOOTSTRAP_ADMIN_USERNAME=admin \
APP_BOOTSTRAP_ADMIN_PASSWORD='replace-with-a-strong-password' \
APP_ADMIN_API_KEY='replace-with-a-local-bootstrap-key' \
go run ./cmd/odo
```

Then sign in at **<http://127.0.0.1:8080/login>**. Administrators use `/admin`; regular users can browse `/resources`.

**These examples are for local development.** Do not deploy the example credentials or a development instance on the public internet. See [Local users and sessions](#local-users-and-sessions) and the [Linux installation guide](docs/install-linux-vm.md) for persistent deployments.

### Install on a server

| Environment | Guide |
| --- | --- |
| Linux VM, binary and systemd | [Installing Odo on a Linux VM](docs/install-linux-vm.md) |
| Podman/container and reverse proxy | [Deploying Odo with a Container](docs/deploy-container.md) |
| Local fake-vendor load testing | [Local Load Testing](loadtest/README.md) |

A typical Linux installation keeps configuration in `/etc/odo`, the database in `/var/lib/odo`, and logs in `/var/log/odo`. Set `APP_PUBLIC_URL`, use persistent SQLite storage, and configure production secrets and startup requirements before deployment.

## Using Odo

### Resource configuration

A resource configuration identifies the licensed resource, its entry URLs, permitted HTTP methods, domain rules, and optional compatibility settings. Odo checks the configured resource policies before making outbound requests; it is **not an open proxy**.

Administrators can create and edit resources through `/admin`, upload or paste JSON, validate changes, preview and explicitly approve them, and test a URL using the built-in Proxy Test tools. JSON imports support up to 20 files of at most 1 MiB each, containing resource objects or non-empty arrays. Invalid entries or duplicate IDs block an import.

The admin UI also supports search, filters, tags, exporting configurations, and saved resource sources. Resource-source checks **stage changes for review**; they do not silently publish or delete resources. See [Adding Resources](docs/resource-how-to.md).

Common domain-rule combinations include:

| Role | Action | Typical purpose |
| --- | --- | --- |
| `content`, `asset`, `api`, `auth` | `proxy` | Authorized resource content and supporting endpoints |
| `redirect`, `external` | `allow` | Destinations that may remain outside the proxy |
| `blocked` | `block` | Explicitly denied hosts |

Exact rules take precedence over broader subdomain rules; explicit blocks take precedence when specificity is equal or greater. Existing configurations without an `action` retain the documented role-based defaults.

### Proxy URL modes

Set `APP_PROXY_URL_MODE` to select the delivery model:

| Value | Behavior |
| --- | --- |
| `path` (default) | Path-based proxy URLs such as `/odo/https/www.jstor.org/` |
| `query` | Query-based compatibility URLs such as `/odo?url=https://www.jstor.org/` |
| `dual` | Generate path URLs while accepting both path and query forms |
| `virtual_host` | Give each registered upstream hostname its own proxy hostname and browser origin |

Virtual-host mode uses readable names such as `www-jstor-org.proxy.library.example.edu`. It requires `APP_HOST_GUARD=true`, an HTTPS `APP_PUBLIC_URL`, `APP_PROXY_BASE_DOMAIN`, wildcard DNS and TLS, and a **single Odo instance**. Missing required configuration prevents startup rather than silently switching to path mode. The former `APP_EXPERIMENTAL_HANDOFF=true` setting is a deprecated alias.

**Follow the [virtual-host proxy setup guide](docs/virtual-host-proxying.md) before enabling this mode.** It covers DNS, certificates, reverse-proxy configuration, migration, and rollback.

Path/query mode includes limited HTML/CSS URL rewriting, optional JavaScript request rewriting, referer-based recovery, and GET/HEAD/POST proxy support subject to configured policy. Virtual-host mode and complex vendor applications have different compatibility constraints; neither mode guarantees that every licensed-resource site will work without further testing.

### Login and resource access

Odo supports local accounts and browser sessions. When local users exist, proxy access normally requires login, unless a resource has a narrowly configured anonymous URL exception. Browser navigation can resume the requested local proxy destination after authentication; API-style requests receive a JSON `login_required` response instead of an HTML page.

With host guarding enabled, central authentication uses host-only `__Host-odo_session` and `__Host-odo_csrf` cookies. Legacy cookie names are ignored in that mode. Guarded login/logout and browser-authenticated management actions enforce central-origin and CSRF checks. Sign out before changing guard mode, then sign in again.

Local account management includes role/status updates, password changes, session revocation, and [soft deletion/restoration](docs/security/user-lifecycle.md). Deleted users cannot sign in; deletion revokes sessions, and restoring an account does not revive them.

See [Logout behavior](docs/security/logout.md) and [Login throttling](docs/security/login-throttling.md).

### Administration

- **`/admin`** — resource management, configuration, diagnostics/logs, API keys, users, authentication settings, and system settings (subject to role permissions).
- **`/resources`** — patron-facing resource catalog.
- **`/api/v1`** — versioned API discovery; endpoint access remains subject to authentication and scopes.
- **`/openapi.yaml`** — current OpenAPI 3.1 schema.

The browser admin interface is intentionally small and uses the same API as integrations. The optional API-key field is held in page runtime memory, not browser storage. Newly created or rotated stored API tokens are displayed only once.

## API examples

The examples below use a **local-development bootstrap key**. For persistent use, create a database-backed API key with the minimum required scopes.

```sh
# Health check
curl -s http://127.0.0.1:8080/api/v1/health

# List resources
curl -s http://127.0.0.1:8080/api/v1/resources \
  -H 'Authorization: Bearer devsecret'

# Test a resource URL against configured rules
curl -s -X POST http://127.0.0.1:8080/api/v1/rules/test-url \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://www.jstor.org/stable/example"}'

# Validate resource configuration without importing
curl -s -X POST http://127.0.0.1:8080/api/v1/config/validate \
  -H 'Authorization: Bearer devsecret'

# Create or update a resource from a JSON file
curl -s -X POST http://127.0.0.1:8080/api/v1/resources \
  -H 'Authorization: Bearer devsecret' \
  -H 'Content-Type: application/json' \
  -d @config/resources/jstor.json
```

`devsecret` is a placeholder: use the value you actually supplied for `APP_ADMIN_API_KEY` in local development. The [OpenAPI schema](#administration) is the reference for other endpoints, including config revisions, diagnostics, users, and API-key operations.

### API keys and scopes

`APP_ADMIN_API_KEY` is primarily a bootstrap/development fallback. Stored API keys are hashed, scoped, and can be rotated or revoked. The full token is shown only when created or rotated. Provide it as `Authorization: Bearer <token>`.

Available scopes include `admin`, `api_keys:read`, `api_keys:write`, `resources:read`, `resources:write`, `config:read`, `config:write`, `diagnostics:read`, `logs:read`, `logs:reidentify`, `auth:read`, `auth:write`, `system:read`, `users:read`, and `users:write`.

The `admin` scope does **not** automatically grant patron-log re-identification; that requires the explicit `logs:reidentify` scope.

## Configuration reference

This is a summary of useful environment settings, **not a replacement for the deployment guides**. Defaults below reflect the current MVP documentation.

### Server and storage

| Variable | Purpose / default |
| --- | --- |
| `APP_BIND_ADDR` | Listen address; default `:8080` |
| `APP_ADDR` | Legacy listen-address setting, used if `APP_BIND_ADDR` is unset |
| `APP_ENV` | Default `development`; use `production` for production-oriented startup checks |
| `APP_PUBLIC_URL` | Public URL; HTTPS required in production |
| `APP_DATA_DIR` | `./data` in development; `/var/lib/odo` in production |
| `APP_DB_PATH` | Defaults to `$APP_DATA_DIR/odo.db` |
| `APP_CONFIG_DIR` | `./config` in development; `/etc/odo` in production |
| `APP_RESOURCE_CHECK_INTERVAL` | Resource-source staging check interval; default `0` (off), or `1m`–`24h` |
| `APP_TRUST_PROXY_HEADERS` | Default `false`; enable only behind a trusted reverse proxy controlling forwarded headers |

### Authentication and sessions

| Variable | Purpose / default |
| --- | --- |
| `APP_ADMIN_API_KEY` | Optional bootstrap/development API key |
| `APP_BOOTSTRAP_ADMIN_USERNAME` | Initial local administrator username |
| `APP_BOOTSTRAP_ADMIN_PASSWORD` | Initial local administrator password |
| `APP_BOOTSTRAP_ADMIN_EMAIL` | Optional initial administrator email |
| `APP_KEY_HASH_SECRET` | Required in production; HMAC secret for stored API-key hashes |
| `APP_PROXY_REQUIRE_LOGIN` | Normally enabled once local users exist; `false` is for development-only anonymous proxy testing |
| `APP_SESSION_PERSIST_ON_RESTART` | Default `true` in production, `false` in development |
| `APP_SESSION_TTL_MINUTES` | Default `480`; absolute session lifetime |
| `APP_SESSION_IDLE_TIMEOUT_MINUTES` | Default `60`; idle session timeout |

### Proxy behavior

| Variable | Purpose / default |
| --- | --- |
| `APP_PROXY_URL_MODE` | `path` (default), `query`, `dual`, `virtual_host` |
| `APP_HOST_GUARD` | Default `false`; required for virtual-host mode |
| `APP_PROXY_BASE_DOMAIN` | Required for virtual-host mode |
| `APP_PROXY_ALLOW_HTTP` | Default `false`; opt in to explicitly configured HTTP upstreams on port 80; destination/IP checks still apply; resource `allow_http_upstream` overrides this default |
| `APP_PROXY_ALLOW_LOCAL_HTTP` | Default `false`; local loopback load-test support only, not production |
| `APP_PROXY_MAX_BODY_BYTES` | Default `10485760` (10 MiB) for proxied POST bodies |
| `APP_PROXY_INJECT_JS_SHIM` | Default `true` for the documented path-proxy request shim |
| `APP_PROXY_REFERER_RECOVERY` | Default `true` for missed path-based asset recovery |
| `APP_PROXY_DEBUG` | Default `false`; safe `/odo` diagnostic count headers |

### Logging, source availability, and notices

| Variable | Purpose / default |
| --- | --- |
| `APP_ACCESS_LOG_FORMAT` | Default `privacy`; `common`, `combined`, and `json` also available |
| `APP_ACCESS_LOG_PATH` | Optional access-log file |
| `APP_LOG_PSEUDONYM_SECRET` | Required in production; separate stable HMAC secret, at least 32 bytes |
| `APP_SOURCE_URL` | Public URL for the corresponding deployed source, including modifications |
| `APP_BUILD_REVISION` | Deployed source identifier; needed for known dirty builds in production |
| `APP_LICENSE_NOTICE` | Optional plain-text legal notice on `/about` |

See [Source code and legal notices](docs/source-and-license.md) for the corresponding-source requirements and other production startup checks.

## Readiness and security

Odo's security model is **default-deny** for resource access. It applies resource/domain/method authorization and connection-time DNS/IP safety checks; target restrictions include private or non-global IP destinations, internal-looking hosts, unsupported ports, and malformed URL authorities. Browser credentials and upstream vendor cookies are handled separately. The exact security boundary depends on the configured proxy mode.

Internal failures return generic errors with `X-Request-ID` for correlation. See [Error responses and request IDs](docs/security/error-responses.md).

Access logging defaults to privacy filtering. It avoids raw search terms, complete target URLs and reading-history-like paths. Patron identifiers are pseudonymized; re-identification requires a separate privileged scope and is audited. See [Patron log pseudonymization](docs/security/patron-log-pseudonymization.md).

### Deployment stages

| Stage | Intended use |
| --- | --- |
| **Controlled demo** | Local or access-restricted evaluation with synthetic data and selected workflows |
| **Design-partner testing** | Supervised, limited testing with explicit checks of each vendor and workflow |
| **Internet-facing pilot** | Requires additional edge controls, monitoring, supply-chain checks, logging coverage and server hardening |
| **Production** | **Not currently claimed or supported as a readiness level**; further independent security, operational and compatibility validation is required |

The [OWASP Top 10 review](docs/security/owasp-top10-2025-review.md) reports no remaining **original MVP implementation blockers**, but documents outstanding before-pilot work. This is not a claim of an independent security audit or production certification.

Resource compatibility remains specific to each vendor. In particular, full JavaScript rewriting, WebSockets, comprehensive SPA support, institutional SAML/OIDC sign-in and high-availability multi-instance deployment remain incomplete or future work. SAML SP configuration and metadata scaffolding exist, but login initiation and assertion validation are **not implemented**; placeholder login/ACS routes return 501.

### Further technical documentation

- [Virtual-host proxy setup](docs/virtual-host-proxying.md)
- [Virtual-host routing architecture](docs/architecture/virtual-host-routing.md)
- [Response-header policy and limitations](docs/security/response-headers.md)
- [User lifecycle](docs/security/user-lifecycle.md)
- [Local load testing](loadtest/README.md)
- [Security review](docs/security/owasp-top10-2025-review.md)

## Development and AI assistance

Odo is developed with human direction and review and with assistance from AI tools for some code, tests, documentation, examples and design notes. AI output is not treated as authoritative. Changes still require review for correctness, security, privacy, maintainability and consistency with the project's goals. The maintainer and contributors are responsible for the code they commit.

Contributions, bug reports, reproducible compatibility findings and security review are welcome through the [GitHub repository](https://github.com/rtwilson/odo). Please avoid posting credentials, patron activity or sensitive vendor URLs in public issues.

## License and source

Odo is free and open-source software. See the repository license and [source-availability documentation](docs/source-and-license.md) for the applicable AGPL terms and obligations for modified network-served deployments.

# secure-mcp-oauth-2.1 — Enterprise-Grade Secured MCP Server

A hardened Model Context Protocol (MCP) Resource Server built with Python 3.12 and FastMCP over Streamable HTTP. Designed with banking-grade authentication, authorization, input validation, rate limiting, and auditability.

## Security Architecture & Controls

- **OAuth 2.1 Authentication (`src/calc_mcp/auth.py`):**
  - Supports **Google OAuth** (`GoogleProvider`) and enterprise **OIDC / RS256 JWKS** (`OIDCProxy` for Keycloak, Okta, or Entra ID).
  - Enforces PKCE (`S256`), DCR (RFC 7591) + CIMD (SEP-991), strict redirect URI allow-listing, proxy consent (`require_authorization_consent=True`), and bounded 15-minute access token lifetimes (`ACCESS_TOKEN_TTL_SECONDS`).
  - Zero token passthrough: upstream IdP tokens remain server-side; inbound tokens are strictly audience-bound (RFC 8707).
- **Deny-by-Default RBAC & SIEM Audit (`src/calc_mcp/rbac.py`):**
  - Startup YAML schema validation (`PolicyFile` with `extra="forbid"`) prevents malformed policies from booting.
  - Authoritative JWT role resolution (`realm_access.roles` for Keycloak, `groups` for Okta, or `roles`) overrides local `policy.yaml` user mappings when present.
  - Defense in depth: filters `tools/list` and enforces scopes independently on `tools/call` (`403 forbidden` `ToolError`).
  - Emits one JSON audit record per tool call to `stderr` (`ts`, `event`, `request_id`, `session_id`, `sub`, `client_id`, `email`, `tool`, `scope`, `allowed`, `outcome`, `latency_ms`) — never logging tool arguments or bearer tokens.
- **Runtime Hardening (`src/calc_mcp/server.py`, `src/calc_mcp/settings.py`):**
  - Fail-fast `pydantic-settings` configuration with `SecretStr` masking, minimum 32-character `JWT_SIGNING_KEY`, and mandatory `https://` URLs when `ENVIRONMENT=production`.
  - Per-principal token-bucket rate limiting (`RateLimitingMiddleware`) isolated by `sub`/`client_id`.
  - `mask_error_details=True` prevents internal Python stack traces from leaking to LLM clients while preserving intentional `ToolError` responses.
  - Strict Pydantic input schemas (`allow_inf_nan=False`), `math.isfinite()` overflow guards, per-tool execution timeouts, MCP `ToolAnnotations`, and an unauthenticated `/healthz` liveness probe.

## Project Layout

```text
├── .github/workflows/ci.yml   # Ruff, mypy --strict, Bandit, Pytest CI pipeline
├── docker-compose.yml         # Local Keycloak 26 OIDC IdP
├── keycloak/realm-export.json # Pre-configured realm, audience mapper, roles & demo users
├── policy.yaml                # Role-to-scope RBAC policy
├── pyproject.toml             # Hatchling build, Ruff, mypy --strict, Pytest config
├── src/calc_mcp/
│   ├── settings.py            # Fail-fast pydantic-settings + SecretStr validation
│   ├── auth.py                # GoogleProvider & OIDCProxy (RS256 JWKS) factory
│   ├── rbac.py                # Schema-validated RBAC + SIEM JSON audit middleware
│   └── server.py              # FastMCP factory, rate limiting, tools & /healthz
└── tests/test_security.py     # 27 offline RS256, RBAC, rate-limit & hardening tests
```

## Quick Start

### 1. Install & Run Quality/Security Gates
```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run bandit -q -r src
uv run pytest -v
```

### 2. Configure Environment
```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```
Set `JWT_SIGNING_KEY` (minimum 32 characters) and your chosen provider credentials in `.env`.

### 3. Run the Server
```bash
uv run --env-file .env calc-mcp
# Listening on http://127.0.0.1:8742/mcp (liveness probe: GET /healthz)
```

Verify the authentication boundary and discovery metadata:
```bash
curl -s http://127.0.0.1:8742/healthz
# {"status":"ok"}

curl -i -X POST http://127.0.0.1:8742/mcp
# HTTP/1.1 401 Unauthorized + WWW-Authenticate: Bearer ... resource_metadata=...

curl -s http://127.0.0.1:8742/.well-known/oauth-protected-resource/mcp | python3 -m json.tool
```

## Enterprise IdP Locally with Keycloak (Docker)

Run a local RS256 OIDC IdP with live `/jwks`, audience binding (`http://localhost:8742/mcp`), and roles in `realm_access.roles`:

```bash
docker compose up -d
```

Set `AUTH_PROVIDER=keycloak` (copy the `OIDC_*` variables from `.env.example`) in `.env` and start the server. Pre-configured local development users (password `password123`):
- `admin` / `analyst` → `add` and `multiply`
- `viewer` → `add` only (`multiply` hidden & returns `403 forbidden`)
- `stranger` → `0` tools (deny-by-default)

Keycloak Admin Console: `http://localhost:8180` (`admin` / `admin`, realm `calc-mcp`). Switching to Okta or Entra ID requires only updating `OIDC_CONFIG_URL`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET`.

## Connect MCP Clients

### MCP Inspector
```bash
npx @modelcontextprotocol/inspector
```
Select **Streamable HTTP** → `http://localhost:8742/mcp`.

### Antigravity (`~/.gemini/config/mcp_config.json`)
```json
"calc-mcp": {
  "url": "http://localhost:8742/mcp"
}
```
Fallback via `mcp-remote` if needed:
```json
"calc-mcp": {
  "command": "/opt/homebrew/bin/npx",
  "args": ["-y", "mcp-remote", "http://localhost:8742/mcp"],
  "env": { "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" }
}
```

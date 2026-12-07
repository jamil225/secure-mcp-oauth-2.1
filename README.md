# secure-mcp-oauth-2.1 — Enterprise-Grade Secured MCP Server (OAuth 2.1 + RBAC)

An enterprise-grade secured Model Context Protocol (MCP) server built with FastMCP over Streamable HTTP, enforcing OAuth 2.1 (PKCE + DCR via `GoogleProvider` proxy), deny-by-default YAML-backed RBAC middleware, structured JSON audit logging (no PII/args/tokens), strict Pydantic schema & overflow boundaries, and an offline RS256 JWT security test suite.

## 1. Google Cloud OAuth Setup (~10 min)
1. [Google Cloud Console](https://console.cloud.google.com/) → create/select project `calc-mcp`.
2. **APIs & Services → OAuth consent screen**: External, publishing status **Testing**, add your Gmail under **Test users**, add scopes `openid` and `https://www.googleapis.com/auth/userinfo.email`.
3. **Credentials → Create Credentials → OAuth client ID → Web application**:
   - **Authorized redirect URI** (exact match): `http://localhost:8742/auth/callback`
4. Copy `.env.example` to `.env` and fill in your credentials + a signing key:
   ```bash
   cp .env.example .env
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

## 2. Run & Test
```bash
uv sync
uv run pytest -v                  # 18 offline RS256 + RBAC + validation tests
uv run --env-file .env server.py  # starts on http://127.0.0.1:8742/mcp
```

Quick manual checks while the server is running:
```bash
curl -i -X POST http://127.0.0.1:8742/mcp
# Expect: HTTP/1.1 401 Unauthorized + WWW-Authenticate: Bearer ... resource_metadata=...

curl -s http://127.0.0.1:8742/.well-known/oauth-protected-resource/mcp | python3 -m json.tool
```

## 3. Connect Clients

### MCP Inspector (best for debugging OAuth step by step)
```bash
npx @modelcontextprotocol/inspector
```
Select **Streamable HTTP** → `http://localhost:8742/mcp` → complete Google login.

### Antigravity (`~/.gemini/config/mcp_config.json`)
Try **Option A** first; if Antigravity loops on 401, use **Option B** (the `mcp-remote` stdio bridge):

```json
"calc-mcp": {
  "url": "http://localhost:8742/mcp"
}
```

```json
"calc-mcp": {
  "command": "/opt/homebrew/bin/npx",
  "args": ["-y", "mcp-remote", "http://localhost:8742/mcp"],
  "env": { "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" }
}
```
Reload in **Skills & Customizations → Installed → MCP Servers**, sign in with Google, and ask: *"use calc-mcp to add 2 and 3"*.

To verify RBAC live: change your role in `policy.yaml` from `admin` to `viewer`, restart the server, and reload — `multiply` disappears from `tools/list` and direct calls return `403 forbidden`.

## 4. Phase 4 — Enterprise IdP Locally with Keycloak (Docker)
Run a real enterprise OIDC IdP locally (RS256 JWT access tokens, live `/jwks`, audience binding, and roles in `realm_access.roles` — zero cloud signup):

```bash
colima start                      # or start Docker Desktop
docker compose up -d              # Keycloak on http://localhost:8180 (imports keycloak/realm-export.json)
```

In `.env`, set `AUTH_PROVIDER=keycloak` (copy the `OIDC_*` lines from `.env.example`), then run:
```bash
uv run --env-file .env server.py
```

Connect MCP Inspector (`http://localhost:8742/mcp`) and sign in with any of the 4 pre-baked local users (password `password123`):
- `admin` → sees `add` + `multiply`
- `analyst` → sees `add` + `multiply`
- `viewer` → sees **`add` only** (`multiply` hidden & returns `403 forbidden`)
- `stranger` → sees **0 tools** (deny-by-default; JWT roles override `policy.yaml` users)

Keycloak Admin Console: `http://localhost:8180` (`admin` / `admin`, realm `calc-mcp`).
*(Switching to Okta later is just changing `OIDC_CONFIG_URL`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET` — `rbac.py` already reads Okta's `groups` claim.)*

## 5. Interview Cheat Sheet (3-Word Anchor Rule)
- **OAuth 2.1 Proxy (`auth.py`):**
  1. **Library:** `fastmcp.server.auth.providers.google.GoogleProvider`.
  2. **Mechanism:** Bridges MCP's Dynamic Client Registration (RFC 7591) + PKCE to Google's pre-registered OAuth app, keeps Google's opaque token server-side, and issues a FastMCP-signed JWT to the client.
  3. **Failure Mode:** Missing/expired/wrong-`aud` bearer token → HTTP `401 Unauthorized` + `WWW-Authenticate` with RFC 9728 `resource_metadata`.
- **RBAC & Audit (`rbac.py`):**
  1. **Library:** `fastmcp.server.middleware.Middleware` (`on_list_tools`, `on_call_tool`) + `get_access_token()`.
  2. **Mechanism:** Verifies `email_verified` (handling Google's `"true"`/`"false"` strings), maps lowercased email → role → scopes from `policy.yaml`, filters `tools/list`, enforces on `tools/call`, and logs JSON decision metadata to stderr.
  3. **Failure Mode:** Missing scope, unverified email, or unknown user → MCP `ToolError` (`403 forbidden`) with `"allowed": false` audit entry (never leaks args or tokens).
- **Schema & Overflow Boundary (`server.py`):**
  1. **Library:** `pydantic.Field(allow_inf_nan=False)` + `math.isfinite`.
  2. **Mechanism:** Rejects `NaN`/`Infinity` at JSON-Schema validation before the tool runs, and rejects arithmetic overflow (`1e308 * 10`) before returning.
  3. **Failure Mode:** `NaN`/`Infinity` input → validation `ToolError`; overflow → `ToolError("overflow: result is not finite")`.

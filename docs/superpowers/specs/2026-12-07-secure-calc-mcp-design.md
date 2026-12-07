# Secure Calculator MCP Server — Design Spec (Phases 1–2)

**Date:** 2026-12-07 · **Owner:** Jamil Ahmad · **Status:** Draft for approval
**Scope of this spec:** Phase 1 (OAuth + MCP + tools) and Phase 2 (RBAC + audit + security tests).
Phases 3–5 are listed in the Roadmap section as separate sub-projects, each getting its own spec later.

---

## 1. Intent and why

Build a small MCP server, `calc-mcp`, whose tools are trivial (`add`, `multiply`) and whose **security is
enterprise-grade**. The tools are deliberately boring so all the effort goes into authentication,
authorization, and the failure modes around them.

Why: hands-on proof for the resume line *"Built a governed MCP server ... enforcing OAuth 2.1/JWT
authentication, per-service token exchange, RBAC/ABAC, JSON-schema validation ..."*. The owner must be able
to explain every line one layer deep in Product AI Engineer / FDE interviews: which library, what the
token flow is, and which exact HTTP/error code each failure produces (the "3-Word Anchor Rule" from
`high_roi_study_build_plan_local_agent_brief.md`).

Success looks like:
1. Antigravity connects to `calc-mcp`, the owner signs in with Google, and the agent calls `add` and `multiply`.
2. Changing the owner's role in a policy file changes which tools the agent can see and call.
3. An automated test suite shows every auth failure mode (401s, RBAC denials, input validation) passing
   offline, with no Google account involved.

## 2. Goals, non-goals, anti-goals

**Goals**
- MCP server over **Streamable HTTP** at `http://localhost:8000/mcp`, built with **FastMCP** (Python).
- **OAuth 2.1** authorization-code flow with **PKCE** and **Dynamic Client Registration**, with Google as
  the upstream identity provider, via FastMCP's `GoogleProvider` (an OAuth proxy).
- **RBAC:** email → role → scopes, from a YAML policy file. Each tool declares the one scope it requires.
- An **audit log** line for every tool-call authorization decision.
- **Offline security test suite** that signs real RS256 JWTs with a local test key.
- Works with **Antigravity** and **MCP Inspector**.

**Non-goals (this spec)**
- Writing our own OAuth authorization server.
- Deployment (Cloud Run), TLS, containers.
- External / downstream API calls (Phase 3).
- Okta, Cross-App Access / ID-JAG (Phases 4–5).
- ABAC, policy engines (Casbin/OPA), multi-tenancy, UI.
- Persistent token storage beyond FastMCP's defaults.

**Anti-goals (would be a failure even if it "works")**
- **Over-engineered or sloppy code.** The owner explicitly wants less code, modular code, nothing generic.
  Target ~4 small source files. No framework layers, base classes, or config systems that nobody asked for.
- **Security theatre:** hiding tools without also enforcing on call, allowing access by default, or
  test-only backdoors in production code.
- **Leaking secrets:** tokens, client secrets, or tool arguments in logs, stdout, or git.
- **Code the owner can't explain.** Prefer explicit FastMCP primitives over clever indirection.

## 3. Constraints

- macOS, `uv` package manager, **Python 3.12** (pinned; the system has 3.14, whose wheels may lag).
- Dependencies limited to `fastmcp`, `pyyaml`, and dev-only `pytest`, `pytest-asyncio`. `httpx`,
  `pydantic`, `PyJWT`, and `cryptography` come with FastMCP. Anything else needs a reason.
- The server binds to **127.0.0.1** only.
- Secrets live only in `.env` (gitignored). `.env.example` is committed with placeholder values.
- Logs go to **stderr**, never stdout.
- The owner edits `~/.gemini/config/mcp_config.json` by hand (it's outside the agent sandbox).
- The owner creates the Google OAuth client manually (steps in §7).

## 4. Approaches considered

| # | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | **FastMCP `GoogleProvider` (OAuth proxy), then our own RBAC middleware + tests on top** | Fast and correct. The proxy hides DCR plumbing, but RBAC, audit, and tests stay ours to explain | **Chosen** |
| B | GoogleProvider only, minimal custom code | Fastest, but little to defend in interviews | Rejected |
| C | Our own authorization server (FastAPI: DCR, PKCE, JWKS, RS256) with Google upstream | Teaches the most, but slow (2–3 days) and easy to get subtly wrong | Rejected; parts of it come back narrowly in Phase 5 |
| D | Keycloak first | Real JWTs with roles, but the owner asked for Google, and Keycloak lacks ID-JAG | Replaced by Okta in Phase 4 |

**Why a proxy is required with Google:** Google doesn't support DCR (RFC 7591), and its access tokens
are opaque (not JWTs) and carry no roles. MCP clients expect DCR. FastMCP's `GoogleProvider` looks
DCR-capable to MCP clients, uses one pre-registered Google client upstream, keeps the Google token on the
server, and issues **its own signed JWT** to the MCP client.

## 5. Design decisions (owner-agreed)

1. **Auth = FastMCP `GoogleProvider`.** Scopes requested from Google: `openid` and
   `https://www.googleapis.com/auth/userinfo.email`. Redirect URI: `http://localhost:8000/auth/callback`.
2. **The IdP is isolated in one module.** Only the auth module knows Google exists. Phase 4 swaps it for Okta.
3. **RBAC model = roles → scopes → tools.**
   - Policy file `policy.yaml`:
     ```yaml
     roles:
       viewer:  [calc:add]
       analyst: [calc:add, calc:multiply]
       admin:   [calc:add, calc:multiply, ext:api]   # ext:api reserved for Phase 3
     users:
       jamil.ahmad7720@gmail.com: admin
     ```
   - Each tool declares exactly one required scope: `add` → `calc:add`, `multiply` → `calc:multiply`.
   - **Deny by default:** an unknown email, an unverified email, a tool with no declared scope, or a missing
     scope means no access.
   - Emails are compared **case-insensitively**.
   - A user mapped to a role that isn't defined is a **startup error** (fail fast). It must never silently grant nothing.
4. **Enforcement point = one FastMCP middleware**, with two hooks:
   - On `tools/list`: return only the tools whose scope the caller holds (the LLM never sees the rest).
   - On `tools/call`: check again and deny with a tool error whose message starts `403 forbidden`.
     Hiding a tool is not security, so the call path enforces independently.
5. **401 vs 403 semantics** (a deliberate teaching point):
   - A missing, malformed, expired, wrong-audience, wrong-issuer, or bad-signature token is rejected at the
     **HTTP layer** with **401** and a `WWW-Authenticate` header (FastMCP's job).
   - An RBAC denial happens inside an authenticated JSON-RPC session, so it returns an **MCP tool error**
     (`isError: true`, message `403 forbidden: '<tool>' requires scope '<scope>'`).
6. **Input validation at the schema boundary:** both operands must be finite numbers. `NaN` and `±Infinity`
   are rejected before the tool body runs (Pydantic `allow_inf_nan=False`).
   Result type: `float`. Results that overflow to infinity (e.g. `1e308 * 10`) must not be returned as
   `inf`; return a tool error instead.
7. **Audit log:** one JSON line per tool-call decision on the `audit` logger (stderr):
   `{"ts": <unix float>, "email": "<email or empty>", "tool": "<name>", "scope": "<required or null>", "allowed": <bool>}`.
   It **never** contains tool arguments, tokens, or secrets. `tools/list` filtering isn't audited (too noisy).
8. **No test backdoor in production code:** the server is built by a factory that takes the auth provider
   as a parameter. Production passes `GoogleProvider`. Tests pass a `JWTVerifier` backed by a local test
   RSA key. There's no env flag that turns auth off.
9. **Proxy hardening (Phase 1):**
   - Keep FastMCP's proxy **consent page enabled**. A proxy with one static upstream client_id plus open
     DCR is the *confused deputy* risk named in the MCP security best practices.
   - **Allow-list the client redirect URIs** the proxy accepts: `http://localhost:*`, `http://127.0.0.1:*`,
     `https://antigravity.google/oauth-callback`. Anything else is rejected, to prevent auth-code theft or
     open redirects.
   - **No token passthrough:** the upstream Google token never leaves the server.
   - The proxy's JWTs are signed with `JWT_SIGNING_KEY` from `.env`.
10. **Python 3.12 via `uv`**, run with `uv run --env-file .env ...` (no `python-dotenv`).

## 6. Components (target shape)

| File | Responsibility |
|---|---|
| `auth.py` | Builds the production auth provider (`GoogleProvider`) from env vars. Fails fast if a required var is missing. |
| `server.py` | Server factory (takes auth + policy path); defines `add` and `multiply` with their scopes; `__main__` runs HTTP on 127.0.0.1:8000. |
| `rbac.py` | Loads `policy.yaml` into email → scopes; RBAC middleware (list filter, call enforcement, audit). |
| `policy.yaml` | Roles and user assignments (§5.3). |
| `tests/` | Offline security suite (§8). |
| `pyproject.toml`, `.env.example`, `.gitignore`, `README.md` | Project setup; the README holds the run and connect instructions from §7. |

## 7. Run and connect (owner-facing behavior)

**Google Cloud setup (owner, about 10 minutes):** new project → OAuth consent screen: External, publishing
status *Testing*, the owner added as a test user, scopes `openid` and `userinfo.email` → Credentials →
OAuth client ID → *Web application* → authorized redirect URI `http://localhost:8000/auth/callback`
(exact match) → copy the ID and secret into `.env`.

**Env vars:** `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `JWT_SIGNING_KEY`, `BASE_URL` (default `http://localhost:8000`).

**Clients:**
- MCP Inspector: `npx @modelcontextprotocol/inspector` → Streamable HTTP → `http://localhost:8000/mcp`.
- Antigravity, option A (try first): `"calc-mcp": { "url": "http://localhost:8000/mcp" }`.
- Antigravity, option B (fallback; the same pattern that already works for `fold-mcp`):
  `"calc-mcp": { "command": "/opt/homebrew/bin/npx", "args": ["-y", "mcp-remote", "http://localhost:8000/mcp"], "env": { "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" } }`.

## 8. Testing strategy

Offline, deterministic, no Google. A real uvicorn server runs in-process on a free port, using the server
factory with a `JWTVerifier` (local test RSA public key, a fixed test issuer, and audience = the test
server's `/mcp` URL). The tests sign RS256 tokens with the matching private key.

Required cases:

| Case | Expected |
|---|---|
| No `Authorization` header | HTTP 401 + `WWW-Authenticate` |
| `Bearer garbage` | HTTP 401 |
| Valid signature, `exp` in the past | HTTP 401 |
| Valid signature, wrong `aud` | HTTP 401 |
| Signed by a different key, or wrong `iss` | HTTP 401 |
| viewer: `tools/list` | exactly `["add"]` |
| viewer calls `multiply` | tool error starting `403 forbidden`; audit line with `"allowed": false` |
| analyst calls `multiply(3, 4)` | `12.0`; audit line with `"allowed": true` |
| Email not in policy | empty tool list; any call → `403 forbidden` |
| `email_verified: false` | empty tool list; any call → `403 forbidden` |
| Mixed-case email matching a policy entry | treated as that user |
| `add` with `NaN` / `Infinity` operand | validation error; tool body not run |
| `multiply(1e308, 10)` | tool error (no `inf` result) |
| Policy with a user mapped to an unknown role | startup raises |
| Audit line for any call | contains no argument values and no token |

**Manual (owner):** the full Google OAuth flow in MCP Inspector; Antigravity connects and *"add 2 and 3"* returns `5`;
switching to `viewer` + restart makes `multiply` disappear from Antigravity; `curl -i -X POST http://localhost:8000/mcp`
returns 401 with `WWW-Authenticate`; `GET /.well-known/oauth-protected-resource` returns JSON metadata.

## 9. Left to the builder

- Exact FastMCP API names for the installed version: middleware hook signatures, how to read token claims,
  how to attach and read a per-tool scope (tool `meta` or tags), the consent-page and redirect-allow-list
  parameter names, and the test-key helper (`RSAKeyPair` or `cryptography` + PyJWT). Verify against the
  installed package, not memory.
- **Claim keys produced by `GoogleProvider`** (e.g. whether `email_verified` is present). If the provider
  doesn't surface `email_verified`, the builder must find where it can be obtained and keep deny-by-default.
  Don't drop the check.
- Test fixture mechanics (free port, server startup and shutdown).
- README wording.
- `git init` and commit cadence.

## 10. Roadmap (separate sub-projects, each gets its own spec)

- **Phase 3 — Downstream REST:** a tool calls the owner's own Java or Python REST service through one
  `httpx.AsyncClient` (timeouts, bounded `tenacity` retries) with an RFC 8693 token exchange (`sub` + `act`)
  per downstream service. Uses the reserved `ext:api` scope. *Designed once that service exists.*
- **Phase 4 — Okta as the enterprise IdP:** Okta Integrator Free org, a custom authorization server with
  audience = the MCP URL, scopes `calc:*`, and a `groups` claim. RS256 JWT access tokens are checked locally
  via JWKS. MCP clients still go through FastMCP's `OIDCProxy`, because Okta has no anonymous DCR. Roles come
  from `groups`, and the `users:` section of `policy.yaml` is deleted.
- **Phase 5 — Enterprise-Managed Authorization / Cross-App Access (ID-JAG)**, per Aaron Parecki's
  *Enterprise-Ready MCP*: IdP login → RFC 8693 exchange for an ID-JAG → RFC 7523 jwt-bearer grant at our
  AS → short-lived MCP token. Uses a custom `xaa_client.py`, either FastMCP's identity-assertion support
  (unverified) or a narrow PyJWT token endpoint, and xaa.dev or Okta XAA as the IdP.

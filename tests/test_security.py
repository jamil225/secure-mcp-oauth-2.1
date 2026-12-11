import json
import logging
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.google import GoogleProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from pydantic import SecretStr, ValidationError

from calc_mcp.auth import build_auth
from calc_mcp.rbac import load_policy
from calc_mcp.server import READ_ONLY_MATH, Num, _finite, create_server
from calc_mcp.settings import Settings

ISSUER = "https://test-idp.local"
VALID_SIGNING_KEY = "a-strong-32-byte-minimum-signing-key-value!"


def _create_calc_test_server(
    auth: Any,
    policy_path: Path,
    **kwargs: Any,
) -> FastMCP:
    """Attach test-only add/multiply tools since production server.py comments them out."""
    mcp = create_server(auth, policy_path, **kwargs)

    @mcp.tool(meta={"scope": "calc:add"}, annotations=READ_ONLY_MATH)
    def add(a: Num, b: Num) -> float:
        return _finite(a + b)

    @mcp.tool(meta={"scope": "calc:multiply"}, annotations=READ_ONLY_MATH)
    def multiply(a: Num, b: Num) -> float:
        return _finite(a * b)

    return mcp


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"test server on port {port} did not start")


@pytest.fixture(scope="module")
def keys() -> tuple[RSAKeyPair, RSAKeyPair]:
    return RSAKeyPair.generate(), RSAKeyPair.generate()


@pytest.fixture(scope="module")
def test_policy(tmp_path_factory: pytest.TempPathFactory) -> Path:
    p = tmp_path_factory.mktemp("policy") / "policy.yaml"
    p.write_text(
        "roles:\n"
        "  viewer: [calc:add]\n"
        "  analyst: [calc:add, calc:multiply]\n"
        "users:\n"
        "  viewer@example.com: viewer\n"
        "  analyst@example.com: analyst\n"
        "  alice@example.com: viewer\n",
        encoding="utf-8",
    )
    return p


@pytest.fixture(scope="module")
def server_url(keys: tuple[RSAKeyPair, RSAKeyPair], test_policy: Path) -> Iterator[str]:
    good_key, _ = keys
    port = _free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"

    verifier = JWTVerifier(
        public_key=good_key.public_key,
        issuer=ISSUER,
        audience=mcp_url,
    )
    mcp = _create_calc_test_server(
        verifier,
        test_policy,
        rate_limit_rps=100.0,
        rate_limit_burst=200,
    )
    app = mcp.http_app(transport="http")

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    srv = uvicorn.Server(config)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    _wait_ready(port)
    try:
        yield mcp_url
    finally:
        srv.should_exit = True
        thread.join(timeout=5)


def _mint(
    key: RSAKeyPair,
    url: str,
    *,
    email: str = "viewer@example.com",
    email_verified: bool | str = True,
    issuer: str = ISSUER,
    audience: str | None = None,
    expires_in_seconds: int = 3600,
    scopes: list[str] | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    claims: dict[str, Any] = {
        "email": email,
        "email_verified": email_verified,
        **(extra_claims or {}),
    }
    return str(
        key.create_token(
            subject=email,
            issuer=issuer,
            audience=audience or url,
            scopes=scopes,
            expires_in_seconds=expires_in_seconds,
            additional_claims=claims,
        )
    )


async def _raw_post(url: str, headers: dict[str, str] | None = None) -> httpx2.Response:
    async with httpx2.AsyncClient() as client:
        return await client.post(
            url,
            headers={"Accept": "application/json, text/event-stream", **(headers or {})},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )


# --- HTTP 401 authentication boundary ---


async def test_missing_auth_header_returns_401(server_url: str) -> None:
    resp = await _raw_post(server_url)
    assert resp.status_code == 401
    assert "www-authenticate" in {k.lower() for k in resp.headers}


async def test_garbage_bearer_returns_401(server_url: str) -> None:
    resp = await _raw_post(server_url, {"Authorization": "Bearer not-a-jwt"})
    assert resp.status_code == 401


async def test_expired_jwt_returns_401(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, expires_in_seconds=-60)
    resp = await _raw_post(server_url, {"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 401


async def test_wrong_audience_jwt_returns_401(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, audience="http://other-server/mcp")
    resp = await _raw_post(server_url, {"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 401


async def test_wrong_key_and_wrong_issuer_return_401(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, rogue_key = keys
    bad_sig = _mint(rogue_key, server_url)
    bad_iss = _mint(good_key, server_url, issuer="https://evil-idp.local")
    assert (await _raw_post(server_url, {"Authorization": f"Bearer {bad_sig}"})).status_code == 401
    assert (await _raw_post(server_url, {"Authorization": f"Bearer {bad_iss}"})).status_code == 401


# --- RBAC & SIEM audit ---


async def test_viewer_lists_only_add(server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="viewer@example.com")
    async with Client(server_url, auth=tok) as client:
        tools = await client.list_tools()
    assert [t.name for t in tools] == ["add"]


async def test_tool_annotations_exposed_on_list_tools(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    async with Client(server_url, auth=tok) as client:
        tools = await client.list_tools()
    assert len(tools) == 2
    for t in tools:
        assert t.annotations is not None
        assert t.annotations.read_only_hint is True
        assert t.annotations.idempotent_hint is True
        assert t.annotations.destructive_hint is False
        assert t.annotations.open_world_hint is False


async def test_viewer_cannot_call_multiply_and_audits_deny(
    server_url: str,
    keys: tuple[RSAKeyPair, RSAKeyPair],
    caplog: pytest.LogCaptureFixture,
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="viewer@example.com")
    with caplog.at_level(logging.INFO, logger="audit"):
        async with Client(server_url, auth=tok) as client:
            with pytest.raises(ToolError, match=r"^403 forbidden"):
                await client.call_tool("multiply", {"a": 2, "b": 3})
    entry = json.loads(caplog.records[-1].message)
    assert entry["event"] == "mcp.tool.call"
    assert entry["sub"] == "viewer@example.com"
    assert entry["email"] == "viewer@example.com"
    assert entry["tool"] == "multiply"
    assert entry["scope"] == "calc:multiply"
    assert entry["allowed"] is False
    assert entry["outcome"] == "denied"
    assert isinstance(entry["latency_ms"], float)


async def test_analyst_calls_multiply_and_audits_allow(
    server_url: str,
    keys: tuple[RSAKeyPair, RSAKeyPair],
    caplog: pytest.LogCaptureFixture,
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    with caplog.at_level(logging.INFO, logger="audit"):
        async with Client(server_url, auth=tok) as client:
            res = await client.call_tool("multiply", {"a": 3, "b": 4})
    assert res.data == 12.0
    entry = json.loads(caplog.records[-1].message)
    assert entry["email"] == "analyst@example.com"
    assert entry["tool"] == "multiply"
    assert entry["allowed"] is True
    assert entry["outcome"] == "success"
    assert entry["ts"].endswith("+00:00")
    assert "request_id" in entry
    assert "client_id" in entry


async def test_unknown_email_denied(server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="stranger@example.com")
    async with Client(server_url, auth=tok) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError, match=r"^403 forbidden"):
            await client.call_tool("add", {"a": 1, "b": 2})


@pytest.mark.parametrize("verified_val", [False, "false"])
async def test_unverified_email_denied(
    server_url: str,
    keys: tuple[RSAKeyPair, RSAKeyPair],
    verified_val: bool | str,
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com", email_verified=verified_val)
    async with Client(server_url, auth=tok) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError, match=r"^403 forbidden"):
            await client.call_tool("add", {"a": 1, "b": 2})


async def test_mixed_case_email_allowed(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="Alice@Example.COM", email_verified="true")
    async with Client(server_url, auth=tok) as client:
        res = await client.call_tool("add", {"a": 2, "b": 3})
    assert res.data == 5.0


# --- Input validation, overflow, policy schema & audit hygiene ---


async def test_nan_and_inf_rejected(server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    async with Client(server_url, auth=tok) as client:
        with pytest.raises(ToolError):
            await client.call_tool("add", {"a": "NaN", "b": 1})
        with pytest.raises(ToolError):
            await client.call_tool("add", {"a": "Infinity", "b": 1})


async def test_overflow_returns_tool_error(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    async with Client(server_url, auth=tok) as client:
        with pytest.raises(ToolError, match="overflow"):
            await client.call_tool("multiply", {"a": 1e308, "b": 10})
        with pytest.raises(ToolError, match="overflow"):
            await client.call_tool("add", {"a": 1e308, "b": 1e308})


def test_unknown_role_in_policy_fails_fast(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "roles:\n  viewer: [calc:add]\nusers:\n  a@b.com: ghost_role\n", encoding="utf-8"
    )
    with pytest.raises(KeyError):
        load_policy(bad)


def test_malformed_policy_yaml_rejected(tmp_path: Path) -> None:
    # A string instead of a list would silently iterate characters without Pydantic validation.
    str_scope = tmp_path / "str_scope.yaml"
    str_scope.write_text("roles:\n  viewer: calc:add\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_policy(str_scope)

    extra_key = tmp_path / "extra_key.yaml"
    extra_key.write_text("roles:\n  viewer: [calc:add]\nunknown_top_key: true\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_policy(extra_key)


async def test_unknown_tool_call_denied_cleanly(
    server_url: str,
    keys: tuple[RSAKeyPair, RSAKeyPair],
    caplog: pytest.LogCaptureFixture,
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    with caplog.at_level(logging.INFO, logger="audit"):
        async with Client(server_url, auth=tok) as client:
            with pytest.raises(ToolError, match=r"^403 forbidden"):
                await client.call_tool("divide", {"a": 10, "b": 2})
    entry = json.loads(caplog.records[-1].message)
    assert entry["tool"] == "divide"
    assert entry["scope"] is None
    assert entry["allowed"] is False


async def test_audit_log_excludes_args_and_tokens(
    server_url: str,
    keys: tuple[RSAKeyPair, RSAKeyPair],
    caplog: pytest.LogCaptureFixture,
) -> None:
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    with caplog.at_level(logging.INFO, logger="audit"):
        async with Client(server_url, auth=tok) as client:
            await client.call_tool("add", {"a": 987654.321, "b": 111222.333})
    raw = caplog.records[-1].message
    assert "987654" not in raw
    assert "111222" not in raw
    assert tok[:20] not in raw


# --- Settings, secret hygiene, health probe, error masking & rate limiting ---


def test_settings_validation_and_secret_masking() -> None:
    # Weak signing key (< 32 chars) rejected at startup.
    with pytest.raises(ValidationError):
        Settings(
            jwt_signing_key=SecretStr("too-short"),
            google_client_id="id",
            google_client_secret=SecretStr("sec"),
        )

    # Production rejects plaintext http:// URLs.
    with pytest.raises(ValidationError, match="https://"):
        Settings(
            environment="production",
            base_url="http://localhost:8742",
            jwt_signing_key=SecretStr(VALID_SIGNING_KEY),
            google_client_id="id",
            google_client_secret=SecretStr("sec"),
        )

    # Missing provider-specific credentials rejected at startup.
    with pytest.raises(ValidationError, match="OIDC_CONFIG_URL"):
        Settings(
            auth_provider="keycloak",
            jwt_signing_key=SecretStr(VALID_SIGNING_KEY),
        )

    # SecretStr never leaks raw values in repr() or str().
    cfg = Settings(
        jwt_signing_key=SecretStr(VALID_SIGNING_KEY),
        google_client_id="dummy-id.apps.googleusercontent.com",
        google_client_secret=SecretStr("super-secret-value-xyz"),
    )
    rendered = f"{cfg!r} {cfg}"
    assert VALID_SIGNING_KEY not in rendered
    assert "super-secret-value-xyz" not in rendered
    assert isinstance(build_auth(cfg), GoogleProvider)


async def test_healthz_unauthenticated_and_minimal(server_url: str) -> None:
    health_url = server_url.removesuffix("/mcp") + "/healthz"
    async with httpx2.AsyncClient() as client:
        resp = await client.get(health_url)
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


async def test_internal_exception_masked_while_tool_error_preserved(
    keys: tuple[RSAKeyPair, RSAKeyPair], test_policy: Path
) -> None:
    good_key, _ = keys
    port = _free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    verifier = JWTVerifier(public_key=good_key.public_key, issuer=ISSUER, audience=mcp_url)
    mcp = _create_calc_test_server(verifier, test_policy)

    @mcp.tool(meta={"scope": "calc:add"})
    def explode() -> float:
        raise RuntimeError("INTERNAL_DB_PASSWORD_LEAK_12345")

    app = mcp.http_app(transport="http")
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    _wait_ready(port)
    try:
        tok = _mint(good_key, mcp_url, email="viewer@example.com")
        async with Client(mcp_url, auth=tok) as client:
            with pytest.raises(ToolError) as exc_info:
                await client.call_tool("explode", {})
            assert "INTERNAL_DB_PASSWORD_LEAK_12345" not in str(exc_info.value)

            # Intentional ToolError (403 RBAC denial) is preserved.
            with pytest.raises(ToolError, match=r"^403 forbidden"):
                await client.call_tool("multiply", {"a": 2, "b": 3})
    finally:
        srv.should_exit = True
        thread.join(timeout=5)


async def test_per_principal_rate_limiting_isolates_callers(
    keys: tuple[RSAKeyPair, RSAKeyPair], test_policy: Path
) -> None:
    good_key, _ = keys
    port = _free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    verifier = JWTVerifier(public_key=good_key.public_key, issuer=ISSUER, audience=mcp_url)
    # Tight bucket: burst=4 (covers handshake + 2 calls; subsequent calls trip limiter).
    mcp = _create_calc_test_server(
        verifier,
        test_policy,
        rate_limit_rps=0.01,
        rate_limit_burst=4,
    )
    app = mcp.http_app(transport="http")
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    _wait_ready(port)
    try:
        tok_a = _mint(good_key, mcp_url, email="viewer@example.com")
        tok_b = _mint(good_key, mcp_url, email="analyst@example.com")

        # Exhaust User A's bucket.
        throttled = False
        async with Client(mcp_url, auth=tok_a) as client_a:
            for _ in range(6):
                try:
                    await client_a.call_tool("add", {"a": 1, "b": 1})
                except Exception as exc:  # noqa: BLE001
                    if "rate limit" in str(exc).lower():
                        throttled = True
                        break
        assert throttled, "User A should be throttled after exhausting burst"

        # User B has an isolated bucket and still succeeds immediately.
        async with Client(mcp_url, auth=tok_b) as client_b:
            res = await client_b.call_tool("add", {"a": 4, "b": 5})
        assert res.data == 9.0
    finally:
        srv.should_exit = True
        thread.join(timeout=5)


# --- Enterprise JWT roles (Keycloak realm_access / Okta groups) & token scopes ---


async def test_keycloak_realm_roles_grant_scopes_without_yaml_user(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(
        good_key,
        server_url,
        email="new.hire@enterprise.local",
        extra_claims={"realm_access": {"roles": ["default-roles-calc-mcp", "analyst"]}},
    )
    async with Client(server_url, auth=tok) as client:
        tools = await client.list_tools()
        assert sorted(t.name for t in tools) == ["add", "multiply"]
        res = await client.call_tool("multiply", {"a": 6, "b": 7})
    assert res.data == 42.0


async def test_okta_groups_claim_grants_scopes(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    good_key, _ = keys
    tok = _mint(
        good_key,
        server_url,
        email="okta.user@enterprise.local",
        extra_claims={"groups": ["Everyone", "viewer"]},
    )
    async with Client(server_url, auth=tok) as client:
        tools = await client.list_tools()
        assert [t.name for t in tools] == ["add"]
        with pytest.raises(ToolError, match=r"^403 forbidden"):
            await client.call_tool("multiply", {"a": 2, "b": 3})


async def test_jwt_roles_override_local_yaml_users(
    server_url: str, keys: tuple[RSAKeyPair, RSAKeyPair]
) -> None:
    # Even though analyst@example.com is in policy.yaml, an IdP token with no calc roles is denied.
    good_key, _ = keys
    tok = _mint(
        good_key,
        server_url,
        email="analyst@example.com",
        extra_claims={"realm_access": {"roles": ["default-roles-calc-mcp"]}},
    )
    async with Client(server_url, auth=tok) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError, match=r"^403 forbidden"):
            await client.call_tool("add", {"a": 1, "b": 1})


async def test_missing_token_required_scope_rejected_at_http_boundary(
    keys: tuple[RSAKeyPair, RSAKeyPair], test_policy: Path
) -> None:
    good_key, _ = keys
    port = _free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    verifier = JWTVerifier(
        public_key=good_key.public_key,
        issuer=ISSUER,
        audience=mcp_url,
        required_scopes=["mcp:access"],
    )
    app = _create_calc_test_server(verifier, test_policy).http_app(transport="http")
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    _wait_ready(port)
    try:
        tok_without_scope = _mint(good_key, mcp_url, email="analyst@example.com", scopes=["openid"])
        resp = await _raw_post(mcp_url, {"Authorization": f"Bearer {tok_without_scope}"})
        assert resp.status_code == 401

        tok_with_scope = _mint(
            good_key, mcp_url, email="analyst@example.com", scopes=["openid", "mcp:access"]
        )
        async with Client(mcp_url, auth=tok_with_scope) as client:
            res = await client.call_tool("add", {"a": 10, "b": 5})
        assert res.data == 15.0
    finally:
        srv.should_exit = True
        thread.join(timeout=5)

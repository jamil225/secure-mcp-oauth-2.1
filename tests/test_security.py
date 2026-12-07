import json
import logging
import socket
import threading
import time
from pathlib import Path

import httpx2
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.google import GoogleProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair

from auth import build_auth
from rbac import load_policy
from server import create_server

ISSUER = "https://test-idp.local"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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
        "  alice@example.com: viewer\n"
    )
    return p


@pytest.fixture(scope="module")
def server_url(keys: tuple[RSAKeyPair, RSAKeyPair], test_policy: Path):
    good_key, _ = keys
    port = _free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"

    verifier = JWTVerifier(
        public_key=good_key.public_key,
        issuer=ISSUER,
        audience=mcp_url,
    )
    mcp = create_server(verifier, str(test_policy))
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
    extra_claims: dict | None = None,
) -> str:
    claims = {"email": email, "email_verified": email_verified, **(extra_claims or {})}
    return key.create_token(
        subject=email,
        issuer=issuer,
        audience=audience or url,
        scopes=scopes,
        expires_in_seconds=expires_in_seconds,
        additional_claims=claims,
    )


async def _raw_post(url: str, headers: dict[str, str] | None = None) -> httpx2.Response:
    async with httpx2.AsyncClient() as client:
        return await client.post(
            url,
            headers={"Accept": "application/json, text/event-stream", **(headers or {})},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )


# --- HTTP 401 authentication boundary ---


async def test_missing_auth_header_returns_401(server_url: str):
    resp = await _raw_post(server_url)
    assert resp.status_code == 401
    assert "www-authenticate" in {k.lower() for k in resp.headers}


async def test_garbage_bearer_returns_401(server_url: str):
    resp = await _raw_post(server_url, {"Authorization": "Bearer not-a-jwt"})
    assert resp.status_code == 401


async def test_expired_jwt_returns_401(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, expires_in_seconds=-60)
    resp = await _raw_post(server_url, {"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 401


async def test_wrong_audience_jwt_returns_401(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, audience="http://other-server/mcp")
    resp = await _raw_post(server_url, {"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 401


async def test_wrong_key_and_wrong_issuer_return_401(server_url: str, keys):
    good_key, rogue_key = keys
    bad_sig = _mint(rogue_key, server_url)
    bad_iss = _mint(good_key, server_url, issuer="https://evil-idp.local")
    assert (await _raw_post(server_url, {"Authorization": f"Bearer {bad_sig}"})).status_code == 401
    assert (await _raw_post(server_url, {"Authorization": f"Bearer {bad_iss}"})).status_code == 401


# --- RBAC & audit ---


async def test_viewer_lists_only_add(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="viewer@example.com")
    async with Client(server_url, auth=tok) as client:
        tools = await client.list_tools()
    assert [t.name for t in tools] == ["add"]


async def test_viewer_cannot_call_multiply_and_audits_deny(server_url: str, keys, caplog):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="viewer@example.com")
    with caplog.at_level(logging.INFO, logger="audit"):
        async with Client(server_url, auth=tok) as client:
            with pytest.raises(ToolError, match=r"^403 forbidden"):
                await client.call_tool("multiply", {"a": 2, "b": 3})
    entry = json.loads(caplog.records[-1].message)
    assert entry["email"] == "viewer@example.com"
    assert entry["tool"] == "multiply"
    assert entry["scope"] == "calc:multiply"
    assert entry["allowed"] is False


async def test_analyst_calls_multiply_and_audits_allow(server_url: str, keys, caplog):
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


async def test_unknown_email_denied(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="stranger@example.com")
    async with Client(server_url, auth=tok) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError, match=r"^403 forbidden"):
            await client.call_tool("add", {"a": 1, "b": 2})


@pytest.mark.parametrize("verified_val", [False, "false"])
async def test_unverified_email_denied(server_url: str, keys, verified_val):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com", email_verified=verified_val)
    async with Client(server_url, auth=tok) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError, match=r"^403 forbidden"):
            await client.call_tool("add", {"a": 1, "b": 2})


async def test_mixed_case_email_allowed(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="Alice@Example.COM", email_verified="true")
    async with Client(server_url, auth=tok) as client:
        res = await client.call_tool("add", {"a": 2, "b": 3})
    assert res.data == 5.0


# --- Input validation, overflow & failure modes ---


async def test_nan_and_inf_rejected(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    async with Client(server_url, auth=tok) as client:
        with pytest.raises(ToolError):
            await client.call_tool("add", {"a": "NaN", "b": 1})
        with pytest.raises(ToolError):
            await client.call_tool("add", {"a": "Infinity", "b": 1})


async def test_overflow_returns_tool_error(server_url: str, keys):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    async with Client(server_url, auth=tok) as client:
        with pytest.raises(ToolError, match="overflow"):
            await client.call_tool("multiply", {"a": 1e308, "b": 10})
        with pytest.raises(ToolError, match="overflow"):
            await client.call_tool("add", {"a": 1e308, "b": 1e308})


def test_unknown_role_in_policy_fails_fast(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("roles:\n  viewer: [calc:add]\nusers:\n  a@b.com: ghost_role\n")
    with pytest.raises(KeyError):
        load_policy(str(bad))


async def test_unknown_tool_call_denied_cleanly(server_url: str, keys, caplog):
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


async def test_audit_log_excludes_args_and_tokens(server_url: str, keys, caplog):
    good_key, _ = keys
    tok = _mint(good_key, server_url, email="analyst@example.com")
    with caplog.at_level(logging.INFO, logger="audit"):
        async with Client(server_url, auth=tok) as client:
            await client.call_tool("add", {"a": 987654.321, "b": 111222.333})
    raw = caplog.records[-1].message
    assert "987654" not in raw
    assert "111222" not in raw
    assert tok[:20] not in raw


def test_build_auth_env_validation(monkeypatch: pytest.MonkeyPatch):
    for var in (
        "AUTH_PROVIDER",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "JWT_SIGNING_KEY",
        "OIDC_CONFIG_URL",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
    ):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(KeyError):
        build_auth()

    monkeypatch.setenv("GOOGLE_CLIENT_ID", "dummy-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "dummy-secret")
    monkeypatch.setenv("JWT_SIGNING_KEY", "dummy-signing-key-32-bytes-minimum!!")
    provider = build_auth()
    assert isinstance(provider, GoogleProvider)

    monkeypatch.setenv("AUTH_PROVIDER", "keycloak")
    with pytest.raises(KeyError):
        build_auth()

    monkeypatch.setenv("AUTH_PROVIDER", "bogus")
    with pytest.raises(ValueError, match="Unsupported AUTH_PROVIDER"):
        build_auth()


# --- Phase 4: Enterprise JWT roles (Keycloak realm_access / Okta groups) & HTTP 403 ---


async def test_keycloak_realm_roles_grant_scopes_without_yaml_user(server_url: str, keys):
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


async def test_okta_groups_claim_grants_scopes(server_url: str, keys):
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


async def test_jwt_roles_override_local_yaml_users(server_url: str, keys):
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


async def test_missing_token_required_scope_rejected_at_http_boundary(keys, test_policy: Path):
    good_key, _ = keys
    port = _free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    verifier = JWTVerifier(
        public_key=good_key.public_key,
        issuer=ISSUER,
        audience=mcp_url,
        required_scopes=["mcp:access"],
    )
    app = create_server(verifier, str(test_policy)).http_app(transport="http")
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    _wait_ready(port)
    try:
        tok_without_scope = _mint(good_key, mcp_url, email="analyst@example.com", scopes=["openid"])
        resp = await _raw_post(mcp_url, {"Authorization": f"Bearer {tok_without_scope}"})
        assert resp.status_code == 401

        tok_with_scope = _mint(good_key, mcp_url, email="analyst@example.com", scopes=["openid", "mcp:access"])
        async with Client(mcp_url, auth=tok_with_scope) as client:
            res = await client.call_tool("add", {"a": 10, "b": 5})
        assert res.data == 15.0
    finally:
        srv.should_exit = True
        thread.join(timeout=5)

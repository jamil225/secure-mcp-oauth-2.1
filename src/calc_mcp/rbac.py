"""Schema-validated RBAC policy loader and SIEM-ready audit middleware."""

import json
import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import yaml
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import Tool
from mcp import types as mt
from pydantic import BaseModel, ConfigDict, Field

audit = logging.getLogger("audit")
log = logging.getLogger("rbac")


class PolicyFile(BaseModel):
    """Strict YAML schema preventing typoed keys or string-iterated scope bugs."""

    model_config = ConfigDict(extra="forbid")

    roles: dict[str, list[Annotated[str, Field(min_length=1)]]]
    users: dict[str, str] = Field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Policy:
    roles: Mapping[str, frozenset[str]]
    users: Mapping[str, frozenset[str]]


@dataclass(frozen=True, slots=True)
class CallerIdentity:
    sub: str
    email: str
    client_id: str
    scopes: frozenset[str]


def load_policy(path: str | Path) -> Policy:
    """Validate and load policy YAML; undefined user roles fail fast with KeyError."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    parsed = PolicyFile.model_validate(raw)
    roles = {name: frozenset(scopes) for name, scopes in parsed.roles.items()}
    users = {email.lower(): roles[role] for email, role in parsed.users.items()}
    return Policy(roles=roles, users=users)


def _is_verified(val: object) -> bool:
    # Google tokeninfo returns "true"/"false" strings; bool("false") would be True.
    return val is True or (isinstance(val, str) and val.lower() == "true")


def _jwt_roles(claims: Mapping[str, Any]) -> list[str] | None:
    """Extract IdP-asserted roles (Keycloak realm_access.roles, Okta groups, or generic roles)."""
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, Mapping) and "roles" in realm_access:
        raw_roles = realm_access["roles"]
        return [str(r) for r in raw_roles] if isinstance(raw_roles, list) else []
    for key in ("groups", "roles"):
        if key in claims:
            raw_roles = claims[key]
            return [str(r) for r in raw_roles] if isinstance(raw_roles, list) else []
    return None


class RBACMiddleware(Middleware):
    """Deny-by-default RBAC enforcing least privilege on tools/list and tools/call."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def _caller(self) -> CallerIdentity:
        tok = get_access_token()
        claims: Mapping[str, Any] = tok.claims if tok and tok.claims else {}
        sub = str(tok.subject or claims.get("sub") or "") if tok else ""
        client_id = str(tok.client_id or "") if tok else ""
        email = str(claims.get("email") or "").lower()

        if not _is_verified(claims.get("email_verified")):
            log.warning(
                "RBAC deny: sub=%r email=%r email_verified=%r",
                sub,
                email,
                claims.get("email_verified"),
            )
            return CallerIdentity(sub=sub, email="", client_id=client_id, scopes=frozenset())

        jwt_roles = _jwt_roles(claims)
        if jwt_roles is not None:
            # Enterprise IdP (Keycloak/Okta): JWT claims are authoritative; ignore local users list.
            scopes = frozenset().union(*(self.policy.roles.get(r, frozenset()) for r in jwt_roles))
            if not scopes:
                log.warning("RBAC deny: sub=%r email=%r jwt_roles=%r", sub, email, jwt_roles)
            return CallerIdentity(sub=sub, email=email, client_id=client_id, scopes=scopes)

        scopes = self.policy.users.get(email, frozenset())
        if not scopes:
            log.warning("RBAC deny: sub=%r email=%r not in policy", sub, email)
        return CallerIdentity(sub=sub, email=email, client_id=client_id, scopes=scopes)

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        # [FLOW 3 · Hide Unauthorized Tools (UX + Context Savings)] Only return tools
        # whose required scope is in the caller's verified role scopes.
        caller = self._caller()
        tools = await call_next(context)
        return [t for t in tools if (t.meta or {}).get("scope") in caller.scopes]

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, Any],
    ) -> Any:
        # [FLOW 4 · Enforce Scope on Execution + SIEM Audit] Hiding in tools/list is UX,
        # not security. Re-check scope here to block direct crafted calls with 403.
        start = time.perf_counter()
        caller = self._caller()
        name = context.message.name
        fctx = context.fastmcp_context
        request_id = str(fctx.request_id) if fctx is not None else ""
        session_id = str(fctx.session_id) if fctx is not None else ""

        tool: Tool | None = None
        if fctx is not None:
            try:
                tool = await fctx.fastmcp.get_tool(name)
            except (KeyError, LookupError, ValueError):
                tool = None

        need_raw = (tool.meta or {}).get("scope") if tool is not None else None
        need = need_raw if isinstance(need_raw, str) else None
        allowed = need is not None and need in caller.scopes

        if not allowed:
            self._emit_audit(
                caller=caller,
                request_id=request_id,
                session_id=session_id,
                tool=name,
                scope=need,
                allowed=False,
                outcome="denied",
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )
            raise ToolError(f"403 forbidden: '{name}' requires scope '{need}'")

        outcome = "success"
        try:
            return await call_next(context)
        except Exception:
            outcome = "error"
            raise
        finally:
            self._emit_audit(
                caller=caller,
                request_id=request_id,
                session_id=session_id,
                tool=name,
                scope=need,
                allowed=True,
                outcome=outcome,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

    @staticmethod
    def _emit_audit(
        *,
        caller: CallerIdentity,
        request_id: str,
        session_id: str,
        tool: str,
        scope: str | None,
        allowed: bool,
        outcome: str,
        latency_ms: float,
    ) -> None:
        # Never log tool arguments, bearer tokens, or secrets.
        audit.info(
            json.dumps(
                {
                    "ts": datetime.now(UTC).isoformat(),
                    "event": "mcp.tool.call",
                    "request_id": request_id,
                    "session_id": session_id,
                    "sub": caller.sub,
                    "client_id": caller.client_id,
                    "email": caller.email,
                    "tool": tool,
                    "scope": scope,
                    "allowed": allowed,
                    "outcome": outcome,
                    "latency_ms": round(latency_ms, 2),
                }
            )
        )

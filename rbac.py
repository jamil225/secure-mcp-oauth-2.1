import json
import logging
import time

import yaml
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext

audit = logging.getLogger("audit")
log = logging.getLogger("rbac")


def load_policy(path: str) -> dict[str, set[str]]:
    """Map lowercased email -> allowed scopes; unknown role raises KeyError at startup."""
    with open(path) as f:
        policy = yaml.safe_load(f)
    roles = policy["roles"]
    return {email.lower(): set(roles[role]) for email, role in policy["users"].items()}


def _is_verified(val: object) -> bool:
    # Google tokeninfo returns "true"/"false" strings; bool("false") would be True.
    return val is True or (isinstance(val, str) and val.lower() == "true")


class RBACMiddleware(Middleware):
    def __init__(self, policy: dict[str, set[str]]) -> None:
        self.policy = policy

    def _caller(self) -> tuple[str, set[str]]:
        tok = get_access_token()
        claims = tok.claims if tok else {}
        email = str(claims.get("email") or "").lower()
        if not _is_verified(claims.get("email_verified")):
            log.warning("RBAC deny: email=%r email_verified=%r", email, claims.get("email_verified"))
            return "", set()
        scopes = self.policy.get(email, set())
        if not scopes:
            log.warning("RBAC deny: email=%r not in policy.yaml", email)
        return email, scopes

    async def on_list_tools(self, context: MiddlewareContext, call_next):
        _, scopes = self._caller()
        tools = await call_next(context)
        return [t for t in tools if (t.meta or {}).get("scope") in scopes]

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        email, scopes = self._caller()
        name = context.message.name
        tool = None
        if context.fastmcp_context is not None:
            try:
                tool = await context.fastmcp_context.fastmcp.get_tool(name)
            except Exception:
                tool = None
        need = (tool.meta or {}).get("scope") if tool is not None else None
        allowed = need is not None and need in scopes
        audit.info(
            json.dumps(
                {
                    "ts": time.time(),
                    "email": email,
                    "tool": name,
                    "scope": need,
                    "allowed": allowed,
                }
            )
        )
        if not allowed:
            raise ToolError(f"403 forbidden: '{name}' requires scope '{need}'")
        return await call_next(context)

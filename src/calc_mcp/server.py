"""Governed FastMCP server with error masking, per-principal rate limiting, and health probe."""

import logging
import math
import sys
from pathlib import Path
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import MiddlewareContext
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from calc_mcp import __version__
from calc_mcp.auth import build_auth
from calc_mcp.rbac import RBACMiddleware, load_policy
from calc_mcp.settings import Settings

Num = Annotated[float, Field(allow_inf_nan=False, description="A finite number")]

READ_ONLY_MATH = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def _finite(val: float) -> float:
    if not math.isfinite(val):
        raise ToolError("overflow: result is not finite")
    return val


def _principal_bucket(_context: MiddlewareContext[Any]) -> str:
    """Isolate token-bucket rate limits per authenticated subject/client."""
    tok = get_access_token()
    if tok is not None:
        return tok.subject or tok.client_id or "authenticated"
    return "anonymous"


def configure_logging() -> None:
    """Send all server and audit logs to stderr (never stdout, preserving MCP framing)."""
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def create_server(
    auth: AuthProvider,
    policy_path: str | Path = Path("policy.yaml"),
    *,
    rate_limit_rps: float = 10.0,
    rate_limit_burst: int = 20,
    tool_timeout_seconds: float = 5.0,
) -> FastMCP:
    policy = load_policy(policy_path)
    mcp = FastMCP(
        "calc-mcp",
        version=__version__,
        auth=auth,
        mask_error_details=True,
        strict_input_validation=True,
        middleware=[
            RateLimitingMiddleware(
                max_requests_per_second=rate_limit_rps,
                burst_capacity=rate_limit_burst,
                get_client_id=_principal_bucket,
            ),
            RBACMiddleware(policy),
        ],
    )

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        # Intentionally minimal: no version, environment, or config disclosure.
        return JSONResponse({"status": "ok"})

    @mcp.tool(
        meta={"scope": "calc:add"},
        annotations=READ_ONLY_MATH,
        timeout=tool_timeout_seconds,
    )
    def add(a: Num, b: Num) -> float:
        """Add two finite numbers and return the sum."""
        return _finite(a + b)

    @mcp.tool(
        meta={"scope": "calc:multiply"},
        annotations=READ_ONLY_MATH,
        timeout=tool_timeout_seconds,
    )
    def multiply(a: Num, b: Num) -> float:
        """Multiply two finite numbers and return the product."""
        return _finite(a * b)

    return mcp


def main() -> None:
    configure_logging()
    settings = Settings()
    server = create_server(
        build_auth(settings),
        policy_path=settings.policy_path,
        rate_limit_rps=settings.rate_limit_rps,
        rate_limit_burst=settings.rate_limit_burst,
        tool_timeout_seconds=settings.tool_timeout_seconds,
    )
    server.run(transport="http", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()

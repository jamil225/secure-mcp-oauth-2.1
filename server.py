import logging
import math
import os
from typing import Annotated

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from auth import build_auth
from rbac import RBACMiddleware, load_policy

Num = Annotated[float, Field(allow_inf_nan=False, description="A finite number")]


def _finite(val: float) -> float:
    if not math.isfinite(val):
        raise ToolError("overflow: result is not finite")
    return val


def create_server(auth, policy_path: str | None = None) -> FastMCP:
    policy = load_policy(policy_path or os.environ.get("POLICY_PATH", "policy.yaml"))
    mcp = FastMCP("calc-mcp", auth=auth, middleware=[RBACMiddleware(policy)])

    @mcp.tool(meta={"scope": "calc:add"})
    def add(a: Num, b: Num) -> float:
        """Add two finite numbers and return the sum."""
        return _finite(a + b)

    @mcp.tool(meta={"scope": "calc:multiply"})
    def multiply(a: Num, b: Num) -> float:
        """Multiply two finite numbers and return the product."""
        return _finite(a * b)

    return mcp


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    port = int(os.environ.get("PORT", "8742"))
    create_server(build_auth()).run(transport="http", host="127.0.0.1", port=port)

"""Governed FastMCP server (`flight-mcp`) with error masking, rate limiting, and health probe."""

import logging
import math
import sys
import uuid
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
from calc_mcp.downstream import FlightAPIClient, TokenExchanger
from calc_mcp.rbac import RBACMiddleware, load_policy
from calc_mcp.settings import Settings

Num = Annotated[float, Field(allow_inf_nan=False, description="A finite number")]
AirportCode = Annotated[
    str, Field(pattern=r"^[A-Za-z]{3}$", description="3-letter IATA airport code, e.g. PNQ")
]
IsoDate = Annotated[
    str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$", description="Departure date (YYYY-MM-DD)")
]
PassengerName = Annotated[
    str, Field(min_length=2, max_length=80, description="Passenger full name")
]
PnrCode = Annotated[str, Field(pattern=r"^[A-Za-z0-9]{6}$", description="6-character PNR code")]
FlightNumber = Annotated[
    str, Field(pattern=r"^[A-Za-z0-9]{2,3}-\d{2,4}$", description="Flight number, e.g. 6E-512")
]

READ_ONLY_MATH = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
FLIGHT_WRITE_HINTS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
FLIGHT_READ_HINTS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)


def _finite(val: float) -> float:
    if not math.isfinite(val):
        raise ToolError("overflow: result is not finite")
    return val


def _principal_bucket(_context: MiddlewareContext[Any]) -> str:
    """Isolate token-bucket rate limits per authenticated subject/client."""
    # [FLOW 2 · Per-User Quota] Key rate limits by verified JWT `sub` so one runaway
    # agent loop cannot exhaust capacity for other authenticated users.
    tok = get_access_token()
    if tok is not None:
        return tok.subject or tok.client_id or "authenticated"
    return "anonymous"


def _caller_identity() -> tuple[str, str]:
    """Return (sub, username) from the verified inbound JWT."""
    # [FLOW 5 · Trusted Caller Identity] Pull `sub` and `username` strictly from the
    # verified token context (never from LLM-supplied arguments) to prevent spoofing.
    tok = get_access_token()
    if tok is None:
        raise ToolError("unauthenticated caller")
    claims = tok.claims or {}
    sub = str(tok.subject or claims.get("sub") or "")
    if not sub:
        raise ToolError("authenticated token missing sub claim")
    username = str(claims.get("preferred_username") or claims.get("email") or sub)
    return sub, username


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
    flight_client: FlightAPIClient | None = None,
) -> FastMCP:
    policy = load_policy(policy_path)
    # [Request Pipeline Order] HTTP Bearer JWT verify (`auth`) -> Per-User Rate Limit
    # (`RateLimitingMiddleware`) -> Role Check & SIEM Audit (`RBACMiddleware`) -> Tool.
    mcp = FastMCP(
        "flight-mcp",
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

    # Commented out on the flight-mcp branch so only flight tools are exposed.
    # @mcp.tool(
    #     meta={"scope": "calc:add"},
    #     annotations=READ_ONLY_MATH,
    #     timeout=tool_timeout_seconds,
    # )
    # def add(a: Num, b: Num) -> float:
    #     """Add two finite numbers and return the sum."""
    #     return _finite(a + b)
    #
    # @mcp.tool(
    #     meta={"scope": "calc:multiply"},
    #     annotations=READ_ONLY_MATH,
    #     timeout=tool_timeout_seconds,
    # )
    # def multiply(a: Num, b: Num) -> float:
    #     """Multiply two finite numbers and return the product."""
    #     return _finite(a * b)

    if flight_client is not None:

        @mcp.tool(
            meta={"scope": "ext:api"},
            annotations=FLIGHT_WRITE_HINTS,
            timeout=tool_timeout_seconds,
        )
        async def book_flight(
            origin: AirportCode,
            destination: AirportCode,
            departure_date: IsoDate,
            passenger_name: PassengerName,
            idempotency_key: str | None = None,
        ) -> dict[str, Any]:
            """Book a flight via the secured downstream Flight API and return the PNR."""
            sub, username = _caller_identity()
            return await flight_client.book_flight(
                subject_sub=sub,
                username=username,
                origin=origin,
                destination=destination,
                departure_date=departure_date,
                passenger_name=passenger_name,
                idempotency_key=idempotency_key or uuid.uuid4().hex,
            )

        @mcp.tool(
            meta={"scope": "ext:api"},
            annotations=FLIGHT_READ_HINTS,
            timeout=tool_timeout_seconds,
        )
        async def get_flight_booking(pnr: PnrCode) -> dict[str, Any]:
            """Retrieve a flight booking by its 6-character PNR (owner-only)."""
            sub, username = _caller_identity()
            return await flight_client.get_booking(
                subject_sub=sub,
                username=username,
                pnr=pnr,
            )

        @mcp.tool(
            meta={"scope": "ext:api"},
            annotations=FLIGHT_READ_HINTS,
            timeout=tool_timeout_seconds,
        )
        async def search_flights(
            origin: AirportCode,
            destination: AirportCode,
            departure_date: IsoDate,
        ) -> dict[str, Any]:
            """Search available flights for a route and departure date."""
            sub, username = _caller_identity()
            return await flight_client.search_flights(
                subject_sub=sub,
                username=username,
                origin=origin,
                destination=destination,
                departure_date=departure_date,
            )

        @mcp.tool(
            meta={"scope": "ext:api"},
            annotations=FLIGHT_READ_HINTS,
            timeout=tool_timeout_seconds,
        )
        async def get_airport_weather(airport: AirportCode) -> dict[str, Any]:
            """Get current airport weather and delay advisory for an IATA code."""
            sub, username = _caller_identity()
            return await flight_client.get_airport_weather(
                subject_sub=sub,
                username=username,
                airport=airport,
            )

        @mcp.tool(
            meta={"scope": "ext:api"},
            annotations=FLIGHT_READ_HINTS,
            timeout=tool_timeout_seconds,
        )
        async def get_flight_status(flight_number: FlightNumber) -> dict[str, Any]:
            """Check live gate, terminal, and on-time status for a flight number."""
            sub, username = _caller_identity()
            return await flight_client.get_flight_status(
                subject_sub=sub,
                username=username,
                flight_number=flight_number,
            )

        @mcp.tool(
            meta={"scope": "ext:api"},
            annotations=FLIGHT_READ_HINTS,
            timeout=tool_timeout_seconds,
        )
        async def get_trip_overview(
            origin: AirportCode,
            destination: AirportCode,
            departure_date: IsoDate,
        ) -> dict[str, Any]:
            """Run flight search plus origin & destination weather in parallel."""
            # Composite server-side fan-out avoids bouncing 3 intermediate JSON payloads
            # back and forth through the LLM context window.
            sub, username = _caller_identity()
            return await flight_client.get_trip_overview(
                subject_sub=sub,
                username=username,
                origin=origin,
                destination=destination,
                departure_date=departure_date,
            )

    return mcp


def main() -> None:
    configure_logging()
    settings = Settings()
    flight_client: FlightAPIClient | None = None
    if settings.flight_api_url and settings.flight_sts_secret is not None:
        exchanger = TokenExchanger(
            signing_key=settings.flight_sts_secret.get_secret_value(),
            algorithm="HS256",
            issuer=settings.flight_sts_issuer,
            actor_id="flight-mcp",
        )
        flight_client = FlightAPIClient(
            base_url=settings.flight_api_url,
            exchanger=exchanger,
            target_audience=settings.flight_api_audience,
        )

    server = create_server(
        build_auth(settings),
        policy_path=settings.policy_path,
        rate_limit_rps=settings.rate_limit_rps,
        rate_limit_burst=settings.rate_limit_burst,
        tool_timeout_seconds=settings.tool_timeout_seconds,
        flight_client=flight_client,
    )
    server.run(transport="http", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()

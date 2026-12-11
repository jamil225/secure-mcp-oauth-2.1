"""End-to-end RS256 service-to-service tests for MCP -> downstream Flight API."""

import asyncio
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import jwt
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from calc_mcp.downstream import CircuitBreaker, CircuitState, FlightAPIClient, TokenExchanger
from calc_mcp.server import create_server

IDP_ISSUER = "https://test-idp.local"
STS_ISSUER = "calc-mcp-sts"
FLIGHT_AUD = "flight-booking-api"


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
    raise RuntimeError(f"server on port {port} did not start")


def _run_bg(app: Any, port: int) -> tuple[uvicorn.Server, threading.Thread]:
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    _wait_ready(port)
    return srv, thread


def _mock_flight_api(sts_public_key: str) -> Starlette:
    """Self-contained mock of the standalone flight_api service (zero cross-repo imports)."""
    bookings: dict[str, dict[str, Any]] = {}
    idem: dict[tuple[str, str], str] = {}
    seq = {"n": 0}

    def _auth(
        request: Request, need_scope: str
    ) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        hdr = request.headers.get("authorization", "")
        if not hdr.startswith("Bearer "):
            return None, JSONResponse({"detail": "missing"}, status_code=401)
        try:
            claims = jwt.decode(
                hdr.removeprefix("Bearer ").strip(),
                sts_public_key,
                algorithms=["RS256"],
                issuer=STS_ISSUER,
                audience=FLIGHT_AUD,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError:
            return None, JSONResponse({"detail": "invalid"}, status_code=401)
        act = claims.get("act")
        if not isinstance(act, dict) or not act.get("sub"):
            return None, JSONResponse({"detail": "missing act"}, status_code=401)
        if need_scope not in str(claims.get("scope", "")).split():
            return None, JSONResponse({"detail": "missing scope"}, status_code=403)
        return dict(claims), None

    async def book(request: Request) -> JSONResponse:
        claims, err = _auth(request, "flights:book")
        if err is not None or claims is None:
            return err or JSONResponse({}, status_code=401)
        body = await request.json()
        if body.get("origin") == body.get("destination"):
            return JSONResponse({"detail": "same airport"}, status_code=422)
        sub = str(claims["sub"])
        key = request.headers.get("idempotency-key", "")
        if key and (sub, key) in idem:
            return JSONResponse({**bookings[idem[(sub, key)]], "idempotent_replay": True})
        seq["n"] += 1
        pnr = f"PNR00{seq['n']}"
        rec = {
            "status": "booked",
            "pnr": pnr,
            "origin": body["origin"],
            "destination": body["destination"],
            "departure_date": body["departure_date"],
            "passenger_name": body["passenger_name"],
            "booked_by_sub": sub,
            "username": str(claims.get("username") or sub),
            "acted_by": claims["act"]["sub"],
            "source_instance": claims["act"].get("instance_id", ""),
            "idempotency_key": key or None,
        }
        bookings[pnr] = rec
        if key:
            idem[(sub, key)] = pnr
        return JSONResponse({**rec, "idempotent_replay": False}, status_code=201)

    async def get_one(request: Request) -> JSONResponse:
        claims, err = _auth(request, "flights:read")
        if err is not None or claims is None:
            return err or JSONResponse({}, status_code=401)
        rec = bookings.get(str(request.path_params["pnr"]).upper())
        if rec is None:
            return JSONResponse({"detail": "not found"}, status_code=404)
        if rec["booked_by_sub"] != str(claims["sub"]):
            return JSONResponse({"detail": "idor forbidden"}, status_code=403)
        return JSONResponse(rec)

    async def search(request: Request) -> JSONResponse:
        claims, err = _auth(request, "flights:read")
        if err is not None or claims is None:
            return err or JSONResponse({}, status_code=401)
        await asyncio.sleep(0.12)
        return JSONResponse(
            {
                "origin": request.query_params["origin"],
                "destination": request.query_params["destination"],
                "departure_date": request.query_params["departure_date"],
                "flights": [{"flight_number": "6E-512", "airline": "IndiGo", "fare_inr": 4850}],
            }
        )

    async def weather(request: Request) -> JSONResponse:
        claims, err = _auth(request, "flights:read")
        if err is not None or claims is None:
            return err or JSONResponse({}, status_code=401)
        await asyncio.sleep(0.12)
        airport = str(request.path_params["airport"]).upper()
        return JSONResponse({"airport": airport, "condition": "Clear", "delay_risk": "low"})

    async def status(request: Request) -> JSONResponse:
        claims, err = _auth(request, "flights:read")
        if err is not None or claims is None:
            return err or JSONResponse({}, status_code=401)
        await asyncio.sleep(0.12)
        fn = str(request.path_params["flight_number"]).upper()
        return JSONResponse({"flight_number": fn, "status": "on_time", "gate": "B14"})

    return Starlette(
        routes=[
            Route("/flights/book", book, methods=["POST"]),
            Route("/flights/search", search, methods=["GET"]),
            Route("/flights/weather/{airport:str}", weather, methods=["GET"]),
            Route("/flights/status/{flight_number:str}", status, methods=["GET"]),
            Route("/flights/{pnr:str}", get_one, methods=["GET"]),
        ]
    )


@pytest.fixture(scope="module")
def keypairs() -> tuple[RSAKeyPair, RSAKeyPair]:
    return RSAKeyPair.generate(), RSAKeyPair.generate()


@pytest.fixture(scope="module")
def flight_policy(tmp_path_factory: pytest.TempPathFactory) -> Path:
    p = tmp_path_factory.mktemp("flight_policy") / "policy.yaml"
    p.write_text(
        "roles:\n"
        "  viewer: [calc:add]\n"
        "  analyst: [calc:add, calc:multiply]\n"
        "  admin: [calc:add, calc:multiply, ext:api]\n"
        "users:\n"
        "  viewer@example.com: viewer\n"
        "  analyst@example.com: analyst\n"
        "  admin@example.com: admin\n"
        "  admin2@example.com: admin\n",
        encoding="utf-8",
    )
    return p


@pytest.fixture(scope="module")
def stack(keypairs: tuple[RSAKeyPair, RSAKeyPair], flight_policy: Path) -> Iterator[dict[str, Any]]:
    idp_key, sts_key = keypairs
    flight_port = _free_port()
    mcp_port = _free_port()
    flight_url = f"http://127.0.0.1:{flight_port}"
    mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"

    flight_srv, flight_thread = _run_bg(_mock_flight_api(sts_key.public_key), flight_port)

    exchanger = TokenExchanger(
        signing_key=sts_key.private_key.get_secret_value(),
        algorithm="RS256",
        issuer=STS_ISSUER,
        actor_id="flight-mcp",
        instance_id="flight-mcp-test01",
    )
    flight_client = FlightAPIClient(
        base_url=flight_url,
        exchanger=exchanger,
        target_audience=FLIGHT_AUD,
    )
    verifier = JWTVerifier(public_key=idp_key.public_key, issuer=IDP_ISSUER, audience=mcp_url)
    mcp = create_server(
        verifier,
        flight_policy,
        rate_limit_rps=100.0,
        rate_limit_burst=200,
        flight_client=flight_client,
    )
    mcp_srv, mcp_thread = _run_bg(mcp.http_app(transport="http"), mcp_port)
    try:
        yield {
            "mcp_url": mcp_url,
            "flight_url": flight_url,
            "idp_key": idp_key,
            "exchanger": exchanger,
        }
    finally:
        mcp_srv.should_exit = True
        flight_srv.should_exit = True
        mcp_thread.join(timeout=5)
        flight_thread.join(timeout=5)


def _mint_user(
    idp_key: RSAKeyPair, mcp_url: str, email: str, preferred_username: str | None = None
) -> str:
    claims: dict[str, Any] = {"email": email, "email_verified": True}
    if preferred_username:
        claims["preferred_username"] = preferred_username
    return str(
        idp_key.create_token(
            subject=email,
            issuer=IDP_ISSUER,
            audience=mcp_url,
            expires_in_seconds=3600,
            additional_claims=claims,
        )
    )


async def test_admin_books_flight_via_mcp_and_gets_pnr(stack: dict[str, Any]) -> None:
    tok = _mint_user(stack["idp_key"], stack["mcp_url"], "admin@example.com", "admin")
    async with Client(stack["mcp_url"], auth=tok) as client:
        tools = sorted(t.name for t in await client.list_tools())
        assert tools == [
            "book_flight",
            "get_airport_weather",
            "get_flight_booking",
            "get_flight_status",
            "get_trip_overview",
            "search_flights",
        ]
        res = await client.call_tool(
            "book_flight",
            {
                "origin": "pnq",
                "destination": "blr",
                "departure_date": "2026-12-20",
                "passenger_name": "Jamil Ahmad",
            },
        )
    data = res.data
    assert data["status"] == "booked"
    assert len(data["pnr"]) == 6
    assert data["origin"] == "PNQ"
    assert data["destination"] == "BLR"
    assert data["booked_by_sub"] == "admin@example.com"
    assert data["username"] == "admin"
    assert data["acted_by"] == "flight-mcp"
    assert data["source_instance"] == "flight-mcp-test01"
    assert data["idempotent_replay"] is False


async def test_idempotency_key_returns_same_pnr_without_duplicate(stack: dict[str, Any]) -> None:
    tok = _mint_user(stack["idp_key"], stack["mcp_url"], "admin@example.com")
    args = {
        "origin": "BOM",
        "destination": "DEL",
        "departure_date": "2026-12-25",
        "passenger_name": "Jamil Ahmad",
        "idempotency_key": "idem-flight-req-001",
    }
    async with Client(stack["mcp_url"], auth=tok) as client:
        first = (await client.call_tool("book_flight", args)).data
        second = (await client.call_tool("book_flight", args)).data
    assert first["pnr"] == second["pnr"]
    assert first["idempotent_replay"] is False
    assert second["idempotent_replay"] is True


async def test_owner_reads_booking_and_other_user_blocked_by_idor(stack: dict[str, Any]) -> None:
    tok_owner = _mint_user(stack["idp_key"], stack["mcp_url"], "admin@example.com")
    tok_other = _mint_user(stack["idp_key"], stack["mcp_url"], "admin2@example.com")

    async with Client(stack["mcp_url"], auth=tok_owner) as owner:
        booked = (
            await owner.call_tool(
                "book_flight",
                {
                    "origin": "HYD",
                    "destination": "MAA",
                    "departure_date": "2026-12-28",
                    "passenger_name": "Owner User",
                },
            )
        ).data
        fetched = (await owner.call_tool("get_flight_booking", {"pnr": booked["pnr"]})).data
        assert fetched["pnr"] == booked["pnr"]
        assert fetched["booked_by_sub"] == "admin@example.com"

    async with Client(stack["mcp_url"], auth=tok_other) as other:
        with pytest.raises(ToolError, match="downstream authorization error"):
            await other.call_tool("get_flight_booking", {"pnr": booked["pnr"]})


async def test_inbound_mcp_jwt_rejected_by_flight_api_no_token_passthrough(
    stack: dict[str, Any],
) -> None:
    inbound_jwt = _mint_user(stack["idp_key"], stack["mcp_url"], "admin@example.com")
    async with httpx2.AsyncClient() as http:
        resp = await http.post(
            f"{stack['flight_url']}/flights/book",
            headers={"Authorization": f"Bearer {inbound_jwt}"},
            json={
                "origin": "PNQ",
                "destination": "DEL",
                "departure_date": "2026-12-20",
                "passenger_name": "Replay Attacker",
            },
        )
    assert resp.status_code == 401


async def test_downstream_rejects_missing_scope_with_403(stack: dict[str, Any]) -> None:
    read_only_jwt = stack["exchanger"].exchange(
        subject_sub="admin@example.com",
        target_audience=FLIGHT_AUD,
        scope="flights:read",
    )
    async with httpx2.AsyncClient() as http:
        resp = await http.post(
            f"{stack['flight_url']}/flights/book",
            headers={"Authorization": f"Bearer {read_only_jwt}"},
            json={
                "origin": "PNQ",
                "destination": "DEL",
                "departure_date": "2026-12-20",
                "passenger_name": "Scope Escalator",
            },
        )
    assert resp.status_code == 403


async def test_viewer_and_analyst_cannot_see_or_call_flight_tools(stack: dict[str, Any]) -> None:
    for email in ("viewer@example.com", "analyst@example.com"):
        tok = _mint_user(stack["idp_key"], stack["mcp_url"], email)
        async with Client(stack["mcp_url"], auth=tok) as client:
            names = [t.name for t in await client.list_tools()]
            assert "book_flight" not in names
            assert "get_flight_booking" not in names
            with pytest.raises(ToolError, match=r"^403 forbidden"):
                await client.call_tool(
                    "book_flight",
                    {
                        "origin": "PNQ",
                        "destination": "BLR",
                        "departure_date": "2026-12-20",
                        "passenger_name": "Unauthorized User",
                    },
                )


async def test_same_origin_and_destination_rejected(stack: dict[str, Any]) -> None:
    tok = _mint_user(stack["idp_key"], stack["mcp_url"], "admin@example.com")
    async with Client(stack["mcp_url"], auth=tok) as client:
        with pytest.raises(ToolError, match="invalid flight booking details"):
            await client.call_tool(
                "book_flight",
                {
                    "origin": "PNQ",
                    "destination": "PNQ",
                    "departure_date": "2026-12-20",
                    "passenger_name": "Loop Traveler",
                },
            )


async def test_transient_504_retries_and_succeeds_with_idempotency(
    keypairs: tuple[RSAKeyPair, RSAKeyPair],
) -> None:
    _, sts_key = keypairs
    seen_keys: list[str] = []
    attempts = {"count": 0}

    async def flaky_book(request: Request) -> JSONResponse:
        attempts["count"] += 1
        seen_keys.append(request.headers.get("idempotency-key", ""))
        if attempts["count"] <= 2:
            return JSONResponse({"detail": "gateway timeout"}, status_code=504)
        return JSONResponse({"status": "booked", "pnr": "R3TRY9"}, status_code=201)

    async def always_504(_request: Request) -> JSONResponse:
        return JSONResponse({"detail": "gateway timeout"}, status_code=504)

    flaky_app = Starlette(
        routes=[
            Route("/flights/book", flaky_book, methods=["POST"]),
            Route("/flights/{pnr:str}", always_504, methods=["GET"]),
        ]
    )
    port = _free_port()
    srv, thread = _run_bg(flaky_app, port)
    try:
        exchanger = TokenExchanger(
            signing_key=sts_key.private_key.get_secret_value(),
            algorithm="RS256",
        )
        client = FlightAPIClient(
            base_url=f"http://127.0.0.1:{port}",
            exchanger=exchanger,
            max_retries=2,
            backoff_base_seconds=0.01,
        )
        result = await client.book_flight(
            subject_sub="admin@example.com",
            origin="PNQ",
            destination="BLR",
            departure_date="2026-12-20",
            passenger_name="Retry User",
            idempotency_key="retry-key-77",
        )
        assert result == {"status": "booked", "pnr": "R3TRY9"}
        assert attempts["count"] == 3
        assert seen_keys == ["retry-key-77", "retry-key-77", "retry-key-77"]

        with pytest.raises(ToolError, match="unavailable after retries"):
            await client.get_booking(subject_sub="admin@example.com", pnr="R3TRY9")
    finally:
        srv.should_exit = True
        thread.join(timeout=5)


async def test_parallel_tool_calls_and_trip_overview_execute_concurrently(
    stack: dict[str, Any],
) -> None:
    tok = _mint_user(stack["idp_key"], stack["mcp_url"], "admin@example.com", "admin")
    async with Client(stack["mcp_url"], auth=tok) as client:
        # 1. Three separate MCP tool calls fired in parallel via asyncio.gather (each sleeps 0.12s).
        t0 = time.monotonic()
        r_search, r_weather, r_status = await asyncio.gather(
            client.call_tool(
                "search_flights",
                {"origin": "PNQ", "destination": "BLR", "departure_date": "2026-12-22"},
            ),
            client.call_tool("get_airport_weather", {"airport": "PNQ"}),
            client.call_tool("get_flight_status", {"flight_number": "6E-512"}),
        )
        parallel_elapsed = time.monotonic() - t0
        assert r_search.data["flights"][0]["flight_number"] == "6E-512"
        assert r_weather.data["airport"] == "PNQ"
        assert r_status.data["status"] == "on_time"
        # Serial would be >= 0.36s; parallel should complete well under 0.34s.
        assert parallel_elapsed < 0.34

        # 2. Composite get_trip_overview fans out 3 downstream HTTP calls in parallel.
        t1 = time.monotonic()
        overview = (
            await client.call_tool(
                "get_trip_overview",
                {"origin": "PNQ", "destination": "BLR", "departure_date": "2026-12-22"},
            )
        ).data
        overview_elapsed = time.monotonic() - t1
        assert overview["route"] == "PNQ->BLR"
        assert overview["origin_weather"]["airport"] == "PNQ"
        assert overview["destination_weather"]["airport"] == "BLR"
        assert overview_elapsed < 0.34


async def test_circuit_breaker_closed_open_half_open_recovery(
    keypairs: tuple[RSAKeyPair, RSAKeyPair],
) -> None:
    _, sts_key = keypairs
    mode = {"status": 504, "hits": 0}

    async def dynamic_weather(_request: Request) -> JSONResponse:
        mode["hits"] += 1
        if mode["status"] == 200:
            return JSONResponse({"airport": "PNQ", "condition": "Clear"})
        return JSONResponse({"detail": "error"}, status_code=mode["status"])

    app = Starlette(routes=[Route("/flights/weather/{airport:str}", dynamic_weather)])
    port = _free_port()
    srv, thread = _run_bg(app, port)
    try:
        breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=0.15)
        exchanger = TokenExchanger(
            signing_key=sts_key.private_key.get_secret_value(), algorithm="RS256"
        )
        client = FlightAPIClient(
            base_url=f"http://127.0.0.1:{port}",
            exchanger=exchanger,
            max_retries=0,
            circuit_breaker=breaker,
        )

        def _state() -> CircuitState:
            return breaker.state

        # 404 client error must NOT trip the breaker.
        mode["status"] = 404
        with pytest.raises(ToolError, match="booking not found"):
            await client.get_airport_weather(subject_sub="admin@example.com", airport="PNQ")
        assert _state() is CircuitState.CLOSED

        # 2 transient 504 failures trip CLOSED -> OPEN.
        mode["status"] = 504
        for _ in range(2):
            with pytest.raises(ToolError, match="unavailable after retries"):
                await client.get_airport_weather(subject_sub="admin@example.com", airport="PNQ")
        assert _state() is CircuitState.OPEN

        # While OPEN, call fails fast with ZERO downstream HTTP hits!
        hits_before = mode["hits"]
        with pytest.raises(ToolError, match="circuit breaker open"):
            await client.get_airport_weather(subject_sub="admin@example.com", airport="PNQ")
        assert mode["hits"] == hits_before

        # Wait past recovery cooldown: failing probe in HALF_OPEN re-opens breaker.
        await asyncio.sleep(0.18)
        with pytest.raises(ToolError, match="unavailable after retries"):
            await client.get_airport_weather(subject_sub="admin@example.com", airport="PNQ")
        assert _state() is CircuitState.OPEN

        # Wait again, backend recovers -> HALF_OPEN probe succeeds -> CLOSED!
        await asyncio.sleep(0.18)
        mode["status"] = 200
        res = await client.get_airport_weather(subject_sub="admin@example.com", airport="PNQ")
        assert res["airport"] == "PNQ"
        assert _state() is CircuitState.CLOSED
    finally:
        srv.should_exit = True
        thread.join(timeout=5)

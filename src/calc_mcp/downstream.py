"""RFC 8693 token exchange, async-safe Circuit Breaker, and resilient Flight API client."""

import asyncio
import logging
import time
import uuid
from collections.abc import Callable
from enum import StrEnum
from typing import Any, Literal

import httpx2
import jwt
from fastmcp.exceptions import ToolError

log = logging.getLogger("downstream")

TRANSIENT_STATUS_CODES = frozenset({502, 503, 504})


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Async-safe 3-state circuit breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED).

    Only transient infrastructure failures (timeouts, connect errors, 502/503/504)
    trip the breaker; client/business errors (401/403/404/422) never do.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be > 0")
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._lock = asyncio.Lock()
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at = 0.0
        self._probe_in_flight = False

    @property
    def state(self) -> CircuitState:
        return self._state

    async def before_call(self) -> None:
        async with self._lock:
            if self._state is CircuitState.CLOSED:
                return
            if self._state is CircuitState.OPEN:
                elapsed = self._clock() - self._opened_at
                if elapsed < self._recovery_timeout:
                    raise ToolError(
                        "circuit breaker open: downstream flight service temporarily paused"
                    )
                self._state = CircuitState.HALF_OPEN
                self._probe_in_flight = True
                log.warning("Circuit breaker transition: OPEN -> HALF_OPEN (probing downstream)")
                return
            # HALF_OPEN: allow only one concurrent probe to prevent thundering herd.
            if self._probe_in_flight:
                raise ToolError("circuit breaker half-open: probe already in progress")
            self._probe_in_flight = True

    async def record_success(self) -> None:
        async with self._lock:
            prev = self._state
            self._consecutive_failures = 0
            self._probe_in_flight = False
            self._state = CircuitState.CLOSED
            if prev is not CircuitState.CLOSED:
                log.info("Circuit breaker transition: %s -> CLOSED (recovered)", prev.value.upper())

    async def record_transient_failure(self) -> None:
        async with self._lock:
            prev = self._state
            self._consecutive_failures += 1
            self._probe_in_flight = False
            if prev is CircuitState.HALF_OPEN or (
                self._consecutive_failures >= self._failure_threshold
            ):
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                log.warning(
                    "Circuit breaker transition: %s -> OPEN (failures=%d, cooldown=%.1fs)",
                    prev.value.upper(),
                    self._consecutive_failures,
                    self._recovery_timeout,
                )

    async def release_probe_if_client_error(self) -> None:
        """Client errors (4xx) prove downstream is reachable; close HALF_OPEN without tripping."""
        async with self._lock:
            if self._state is CircuitState.HALF_OPEN:
                self._state = CircuitState.CLOSED
                self._consecutive_failures = 0
                self._probe_in_flight = False
                log.info("Circuit breaker transition: HALF_OPEN -> CLOSED (downstream reachable)")


class TokenExchanger:
    """Mints short-lived, single-audience downstream JWTs carrying `sub` and `act`.

    Terminates inbound MCP tokens at the server boundary (no token passthrough).
    """

    def __init__(
        self,
        *,
        signing_key: str | bytes,
        algorithm: Literal["RS256", "HS256"] = "HS256",
        issuer: str = "calc-mcp-sts",
        actor_id: str = "flight-mcp",
        instance_id: str | None = None,
        ttl_seconds: int = 60,
    ) -> None:
        self._signing_key = signing_key
        self._algorithm = algorithm
        self._issuer = issuer
        self._actor_id = actor_id
        self._instance_id = instance_id or f"{actor_id}-{uuid.uuid4().hex[:8]}"
        self._ttl_seconds = ttl_seconds

    @property
    def actor_id(self) -> str:
        return self._actor_id

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def exchange(
        self,
        *,
        subject_sub: str,
        target_audience: str,
        scope: str,
        username: str | None = None,
    ) -> str:
        if not subject_sub:
            raise ToolError("cannot exchange token without an authenticated subject")
        now = int(time.time())
        # [FLOW 7 · Delegated (On-Behalf-Of) Token Exchange] Inbound MCP token stops here.
        # Mint a 60s token scoped solely to `target_audience` carrying both human `sub`
        # (who asked) and agent `act` (which MCP instance acted).
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "aud": target_audience,
            "sub": subject_sub,
            "username": username or subject_sub,
            "act": {"sub": self._actor_id, "instance_id": self._instance_id},
            "scope": scope,
            "iat": now,
            "exp": now + self._ttl_seconds,
            "jti": uuid.uuid4().hex,
        }
        return str(jwt.encode(payload, self._signing_key, algorithm=self._algorithm))


class FlightAPIClient:
    """Async HTTP client for the Flight API with bounded retries and a Circuit Breaker."""

    def __init__(
        self,
        *,
        base_url: str,
        exchanger: TokenExchanger,
        target_audience: str = "flight-booking-api",
        timeout_seconds: float = 3.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.05,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._exchanger = exchanger
        self._target_audience = target_audience
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._backoff_base_seconds = backoff_base_seconds
        self._breaker = circuit_breaker or CircuitBreaker()

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._breaker

    async def _request(
        self,
        method: str,
        path: str,
        *,
        subject_sub: str,
        username: str,
        scope: str,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        # [FLOW 6 · 3-State Circuit Breaker Gate] Fails fast with zero HTTP traffic when OPEN;
        # allows a single trial probe after cooldown when HALF_OPEN.
        await self._breaker.before_call()

        downstream_jwt = self._exchanger.exchange(
            subject_sub=subject_sub,
            username=username,
            target_audience=self._target_audience,
            scope=scope,
        )
        headers: dict[str, str] = {
            "Authorization": f"Bearer {downstream_jwt}",
            "X-Source-Service": self._exchanger.actor_id,
            "X-Source-Instance": self._exchanger.instance_id,
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key

        url = f"{self._base_url}{path}"
        last_error = "unknown downstream failure"

        # [FLOW 8 · Bounded Exponential Backoff + Idempotency] Retries only transient
        # network/502/503/504 faults; 4xx client errors release HALF_OPEN without tripping.
        async with httpx2.AsyncClient(timeout=self._timeout_seconds) as client:
            for attempt in range(self._max_retries + 1):
                try:
                    resp = await client.request(
                        method, url, headers=headers, params=params, json=json_body
                    )
                except (httpx2.TimeoutException, httpx2.ConnectError) as exc:
                    last_error = type(exc).__name__
                    log.warning(
                        "Downstream %s %s failed (%s), attempt %d/%d",
                        method,
                        path,
                        last_error,
                        attempt + 1,
                        self._max_retries + 1,
                    )
                    if attempt < self._max_retries:
                        await asyncio.sleep(self._backoff_base_seconds * (2**attempt))
                        continue
                    await self._breaker.record_transient_failure()
                    raise ToolError("downstream flight service unavailable after retries") from exc

                if resp.status_code in TRANSIENT_STATUS_CODES:
                    last_error = f"HTTP {resp.status_code}"
                    log.warning(
                        "Downstream %s %s transient %s, attempt %d/%d",
                        method,
                        path,
                        last_error,
                        attempt + 1,
                        self._max_retries + 1,
                    )
                    if attempt < self._max_retries:
                        await asyncio.sleep(self._backoff_base_seconds * (2**attempt))
                        continue
                    await self._breaker.record_transient_failure()
                    raise ToolError("downstream flight service unavailable after retries")

                if resp.status_code in (401, 403):
                    await self._breaker.release_probe_if_client_error()
                    raise ToolError("downstream authorization error")
                if resp.status_code == 404:
                    await self._breaker.release_probe_if_client_error()
                    raise ToolError("booking not found")
                if resp.status_code == 422:
                    await self._breaker.release_probe_if_client_error()
                    raise ToolError("invalid flight booking details")
                if resp.status_code >= 500:
                    await self._breaker.record_transient_failure()
                    raise ToolError(f"downstream flight service error (HTTP {resp.status_code})")
                if resp.status_code >= 400:
                    await self._breaker.release_probe_if_client_error()
                    raise ToolError(f"downstream flight service error (HTTP {resp.status_code})")

                await self._breaker.record_success()
                data: dict[str, Any] = resp.json()
                return data

        await self._breaker.record_transient_failure()
        raise ToolError(f"downstream flight service unavailable: {last_error}")

    async def book_flight(
        self,
        *,
        subject_sub: str,
        origin: str,
        destination: str,
        departure_date: str,
        passenger_name: str,
        idempotency_key: str,
        username: str = "",
    ) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/flights/book",
            subject_sub=subject_sub,
            username=username or subject_sub,
            scope="flights:book",
            json_body={
                "origin": origin.upper(),
                "destination": destination.upper(),
                "departure_date": departure_date,
                "passenger_name": passenger_name,
            },
            idempotency_key=idempotency_key,
        )

    async def get_booking(
        self,
        *,
        subject_sub: str,
        pnr: str,
        username: str = "",
    ) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/flights/{pnr.strip().upper()}",
            subject_sub=subject_sub,
            username=username or subject_sub,
            scope="flights:read",
        )

    async def search_flights(
        self,
        *,
        subject_sub: str,
        origin: str,
        destination: str,
        departure_date: str,
        username: str = "",
    ) -> dict[str, Any]:
        return await self._request(
            "GET",
            "/flights/search",
            subject_sub=subject_sub,
            username=username or subject_sub,
            scope="flights:read",
            params={
                "origin": origin.upper(),
                "destination": destination.upper(),
                "departure_date": departure_date,
            },
        )

    async def get_airport_weather(
        self,
        *,
        subject_sub: str,
        airport: str,
        username: str = "",
    ) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/flights/weather/{airport.strip().upper()}",
            subject_sub=subject_sub,
            username=username or subject_sub,
            scope="flights:read",
        )

    async def get_flight_status(
        self,
        *,
        subject_sub: str,
        flight_number: str,
        username: str = "",
    ) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/flights/status/{flight_number.strip().upper()}",
            subject_sub=subject_sub,
            username=username or subject_sub,
            scope="flights:read",
        )

    async def get_trip_overview(
        self,
        *,
        subject_sub: str,
        origin: str,
        destination: str,
        departure_date: str,
        username: str = "",
    ) -> dict[str, Any]:
        """Fan out flight search + origin/destination weather concurrently via asyncio.gather."""
        # [FLOW 6b · Concurrent Downstream Fan-Out] Executes all 3 GET calls in ~1 network
        # round-trip instead of 3 serial trips.
        flights, origin_weather, dest_weather = await asyncio.gather(
            self.search_flights(
                subject_sub=subject_sub,
                origin=origin,
                destination=destination,
                departure_date=departure_date,
                username=username,
            ),
            self.get_airport_weather(subject_sub=subject_sub, airport=origin, username=username),
            self.get_airport_weather(
                subject_sub=subject_sub, airport=destination, username=username
            ),
        )
        return {
            "route": f"{origin.upper()}->{destination.upper()}",
            "departure_date": departure_date,
            "flights": flights["flights"],
            "origin_weather": origin_weather,
            "destination_weather": dest_weather,
        }

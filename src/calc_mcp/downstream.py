"""RFC 8693 token exchange (sub + act + instance_id) and resilient Flight API client."""

import asyncio
import logging
import time
import uuid
from typing import Any, Literal

import httpx2
import jwt
from fastmcp.exceptions import ToolError

log = logging.getLogger("downstream")

TRANSIENT_STATUS_CODES = frozenset({502, 503, 504})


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
    """Async HTTP client for the downstream Flight Booking API with bounded retries."""

    def __init__(
        self,
        *,
        base_url: str,
        exchanger: TokenExchanger,
        target_audience: str = "flight-booking-api",
        timeout_seconds: float = 3.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.05,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._exchanger = exchanger
        self._target_audience = target_audience
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._backoff_base_seconds = backoff_base_seconds

    async def _request(
        self,
        method: str,
        path: str,
        *,
        subject_sub: str,
        username: str,
        scope: str,
        json_body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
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

        async with httpx2.AsyncClient(timeout=self._timeout_seconds) as client:
            for attempt in range(self._max_retries + 1):
                try:
                    resp = await client.request(method, url, headers=headers, json=json_body)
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
                    raise ToolError("downstream flight service unavailable after retries")

                if resp.status_code in (401, 403):
                    raise ToolError("downstream authorization error")
                if resp.status_code == 404:
                    raise ToolError("booking not found")
                if resp.status_code == 422:
                    raise ToolError("invalid flight booking details")
                if resp.status_code >= 400:
                    raise ToolError(f"downstream flight service error (HTTP {resp.status_code})")

                data: dict[str, Any] = resp.json()
                return data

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

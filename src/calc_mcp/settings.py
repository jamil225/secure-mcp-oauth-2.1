"""Fail-fast, typed runtime settings with SecretStr masking."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        frozen=True,
        extra="ignore",
        populate_by_name=True,
    )

    environment: Literal["local", "staging", "production"] = "local"
    auth_provider: Literal["google", "oidc", "keycloak", "okta"] = "google"
    host: str = "127.0.0.1"
    port: Annotated[int, Field(ge=1, le=65535)] = 8742
    base_url: str = "http://localhost:8742"
    policy_path: Path = Path("policy.yaml")

    jwt_signing_key: SecretStr = Field(min_length=32)
    access_token_ttl_seconds: Annotated[int, Field(ge=60, le=3600)] = 900
    rate_limit_rps: Annotated[float, Field(gt=0, le=1000)] = 10.0
    rate_limit_burst: Annotated[int, Field(ge=1, le=2000)] = 20
    tool_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 5.0

    google_client_id: str | None = None
    google_client_secret: SecretStr | None = None

    oidc_config_url: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: SecretStr | None = None
    oidc_audience: str | None = None

    flight_api_url: str | None = None
    flight_api_audience: str = "flight-booking-api"
    flight_sts_issuer: str = "calc-mcp-sts"
    flight_sts_secret: SecretStr | None = None

    @model_validator(mode="after")
    def _validate_provider_and_tls(self) -> Self:
        if self.auth_provider == "google":
            if not self.google_client_id or not (
                self.google_client_secret and self.google_client_secret.get_secret_value()
            ):
                raise ValueError(
                    "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required for google auth"
                )
        else:
            if (
                not self.oidc_config_url
                or not self.oidc_client_id
                or not (self.oidc_client_secret and self.oidc_client_secret.get_secret_value())
            ):
                raise ValueError(
                    "OIDC_CONFIG_URL, OIDC_CLIENT_ID, and OIDC_CLIENT_SECRET are required "
                    f"for {self.auth_provider} auth"
                )

        if self.flight_api_url is not None and not (
            self.flight_sts_secret and len(self.flight_sts_secret.get_secret_value()) >= 32
        ):
            raise ValueError(
                "FLIGHT_STS_SECRET (>= 32 chars) is required when FLIGHT_API_URL is set"
            )

        if self.environment == "production":
            if not self.base_url.startswith("https://"):
                raise ValueError("BASE_URL must use https:// in production")
            if self.oidc_config_url and not self.oidc_config_url.startswith("https://"):
                raise ValueError("OIDC_CONFIG_URL must use https:// in production")
            if self.flight_api_url and not self.flight_api_url.startswith("https://"):
                raise ValueError("FLIGHT_API_URL must use https:// in production")

        return self

    @property
    def resolved_audience(self) -> str:
        return self.oidc_audience or f"{self.base_url.rstrip('/')}/mcp"

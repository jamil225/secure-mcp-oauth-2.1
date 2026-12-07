import os

from fastmcp.server.auth.oidc_proxy import OIDCProxy
from fastmcp.server.auth.providers.google import GoogleProvider

ALLOWED_REDIRECT_URIS = [
    "http://localhost:*",
    "http://127.0.0.1:*",
    "https://antigravity.google/oauth-callback",
]


def build_auth() -> GoogleProvider | OIDCProxy:
    # shortcut: uses FastMCP default local disk token store; upgrade to Redis in multi-replica prod.
    provider = os.environ.get("AUTH_PROVIDER", "google").lower()
    base_url = os.environ.get("BASE_URL", "http://localhost:8742")
    signing_key = os.environ["JWT_SIGNING_KEY"]

    if provider == "google":
        return GoogleProvider(
            client_id=os.environ["GOOGLE_CLIENT_ID"],
            client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
            base_url=base_url,
            required_scopes=[
                "openid",
                "https://www.googleapis.com/auth/userinfo.email",
            ],
            jwt_signing_key=signing_key,
            require_authorization_consent=True,
            allowed_client_redirect_uris=ALLOWED_REDIRECT_URIS,
        )

    if provider in ("oidc", "keycloak", "okta"):
        return OIDCProxy(
            config_url=os.environ["OIDC_CONFIG_URL"],
            client_id=os.environ["OIDC_CLIENT_ID"],
            client_secret=os.environ["OIDC_CLIENT_SECRET"],
            audience=os.environ.get("OIDC_AUDIENCE", f"{base_url}/mcp"),
            algorithm="RS256",
            required_scopes=["openid", "email"],
            base_url=base_url,
            jwt_signing_key=signing_key,
            require_authorization_consent=True,
            allowed_client_redirect_uris=ALLOWED_REDIRECT_URIS,
        )

    raise ValueError(f"Unsupported AUTH_PROVIDER: {provider!r}")

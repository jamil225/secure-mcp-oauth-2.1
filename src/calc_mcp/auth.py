"""OAuth 2.1 / OIDC provider factory isolated from tool and RBAC layers."""

from fastmcp.server.auth.oidc_proxy import OIDCProxy
from fastmcp.server.auth.providers.google import GoogleProvider

from calc_mcp.settings import Settings

# [FLOW 1a · Redirect Allow-List] Restricts Dynamic Client Registration (/register)
# to trusted local inspector ports and Antigravity's official HTTPS callback.
ALLOWED_REDIRECT_URIS: tuple[str, ...] = (
    "http://localhost:*",
    "http://127.0.0.1:*",
    "https://antigravity.google/oauth-callback",
)


def build_auth(settings: Settings) -> GoogleProvider | OIDCProxy:
    """Build the configured OAuth 2.1 proxy with bounded token lifetime and consent enabled."""
    # shortcut: uses FastMCP default local disk token store; upgrade to Redis in multi-replica prod.
    signing_key = settings.jwt_signing_key.get_secret_value()
    redirects = list(ALLOWED_REDIRECT_URIS)

    # [FLOW 1b · OAuth 2.1 Proxy Mode (Google)] Google lacks Dynamic Client Registration
    # and issues opaque access tokens; FastMCP proxies PKCE + consent, swaps the login
    # code on the back channel with client_secret, and mints a short-lived MCP JWT.
    if settings.auth_provider == "google":
        if not settings.google_client_id or settings.google_client_secret is None:
            raise ValueError("Missing Google OAuth credentials")
        return GoogleProvider(
            client_id=settings.google_client_id,
            client_secret=settings.google_client_secret.get_secret_value(),
            base_url=settings.base_url,
            required_scopes=[
                "openid",
                "https://www.googleapis.com/auth/userinfo.email",
            ],
            jwt_signing_key=signing_key,
            fastmcp_access_token_expiry_seconds=settings.access_token_ttl_seconds,
            require_authorization_consent=True,
            allowed_client_redirect_uris=redirects,
        )

    if (
        not settings.oidc_config_url
        or not settings.oidc_client_id
        or settings.oidc_client_secret is None
    ):
        raise ValueError("Missing OIDC credentials")
    # [FLOW 1c · Enterprise OIDC Mode (Keycloak / Okta)] Exposes /.well-known discovery,
    # handles DCR (Inspector) + CIMD metadata URLs (Antigravity), enforces PKCE S256,
    # and verifies signed RS256 JWTs locally via the IdP's public /jwks endpoint.
    return OIDCProxy(
        config_url=settings.oidc_config_url,
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret.get_secret_value(),
        audience=settings.resolved_audience,
        algorithm="RS256",
        required_scopes=["openid", "email"],
        base_url=settings.base_url,
        jwt_signing_key=signing_key,
        fastmcp_access_token_expiry_seconds=settings.access_token_ttl_seconds,
        require_authorization_consent=True,
        allowed_client_redirect_uris=redirects,
    )

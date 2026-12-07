import os

from fastmcp.server.auth.providers.google import GoogleProvider


def build_auth() -> GoogleProvider:
    # Phase 4 swaps this function to Okta OIDCProxy; nothing else knows about Google.
    # shortcut: uses FastMCP default local disk token store; upgrade to Redis in multi-replica prod.
    return GoogleProvider(
        client_id=os.environ["GOOGLE_CLIENT_ID"],
        client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        base_url=os.environ.get("BASE_URL", "http://localhost:8742"),
        required_scopes=[
            "openid",
            "https://www.googleapis.com/auth/userinfo.email",
        ],
        jwt_signing_key=os.environ["JWT_SIGNING_KEY"],
        require_authorization_consent=True,
        allowed_client_redirect_uris=[
            "http://localhost:*",
            "http://127.0.0.1:*",
            "https://antigravity.google/oauth-callback",
        ],
    )

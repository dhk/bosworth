"""Protected-resource metadata (RFC 9728; design §5.2).

The document carries only what a client needs to find the issuer: no tenant, source,
capability or account detail.
"""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from bosworth.auth import REQUIRED_SCOPE

WELL_KNOWN = "/.well-known/oauth-protected-resource"


def metadata_paths(resource_url: str) -> tuple[str, str]:
    """The bare well-known path and the path-suffixed form (``…/mcp``)."""
    path = urlsplit(resource_url).path
    return WELL_KNOWN, WELL_KNOWN + path


def metadata_url(resource_url: str) -> str:
    """The URL advertised in ``WWW-Authenticate``: the RFC 9728 path-suffixed form."""
    parts = urlsplit(resource_url)
    return urlunsplit((parts.scheme, parts.netloc, WELL_KNOWN + parts.path, "", ""))


def metadata_document(resource_url: str, issuer: str) -> dict[str, object]:
    return {
        "resource": resource_url,
        "authorization_servers": [issuer],
        "scopes_supported": [REQUIRED_SCOPE],
        "bearer_methods_supported": ["header"],
    }

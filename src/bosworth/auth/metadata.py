"""Protected-resource metadata (RFC 9728; design §5.2).

The document carries only what a client needs to find the issuer: no tenant, source,
capability or account detail.

When Bosworth is published under a mount path (``https://host/bosworth/mcp``) by a
proxy that strips the mount, the RFC 9728 location ``https://host/.well-known/…`` sits
outside the mount, where another service may answer. So the ``WWW-Authenticate``
challenge then advertises ``https://host/bosworth/.well-known/oauth-protected-resource``,
which reaches this process as ``/.well-known/oauth-protected-resource``. MCP clients
use the advertised URL first. The RFC location is still served locally, for a proxy
that also forwards it (runbook).
"""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from bosworth.auth import REQUIRED_SCOPE
from bosworth.config import mount_path

WELL_KNOWN = "/.well-known/oauth-protected-resource"


def metadata_paths(resource_url: str) -> tuple[str, str]:
    """Paths this process serves the document on, as it sees them after the proxy.

    The bare well-known path and the RFC 9728 path-suffixed form of the public path
    (``…/mcp`` or ``…/bosworth/mcp``).
    """
    path = urlsplit(resource_url).path
    return WELL_KNOWN, WELL_KNOWN + path


def metadata_url(resource_url: str) -> str:
    """The URL advertised in ``WWW-Authenticate``.

    Without a mount, the RFC 9728 path-suffixed form. With one, the bare well-known
    path inside the mount, the one place the proxy is sure to send to this process.
    """
    parts = urlsplit(resource_url)
    mount = mount_path(resource_url)
    path = mount + WELL_KNOWN if mount else WELL_KNOWN + parts.path
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def metadata_document(resource_url: str, issuer: str) -> dict[str, object]:
    return {
        "resource": resource_url,
        "authorization_servers": [issuer],
        "scopes_supported": [REQUIRED_SCOPE],
        "bearer_methods_supported": ["header"],
    }

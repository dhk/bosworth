"""Inbound authorization (design §5): Bosworth is an OAuth resource server only.

* ``keys``: where verification keys come from (AuthKit JWKS, or keys a test injects).
* ``verifier``: checks a bearer JWT and returns the SDK's ``AccessToken``.
* ``gate``: ASGI middleware in front of ``/mcp`` that sends the 401/403/429 answers.
* ``metadata``: the protected-resource metadata document and its URLs.
* ``ratelimit``: the per-principal request limit (AT-F6).
"""

REQUIRED_SCOPE = "bosworth:read"

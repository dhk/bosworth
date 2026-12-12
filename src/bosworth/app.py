"""HTTP application. PR 1 serves only ``/healthz``; the MCP endpoint arrives in PR 2."""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from bosworth import __version__
from bosworth.config import Settings


async def healthz(_request: Request) -> JSONResponse:
    # Liveness only. Discloses no configuration, tenant, source or account detail.
    return JSONResponse(
        {"status": "ok", "version": __version__},
        headers={"Cache-Control": "no-store"},
    )


def create_app(settings: Settings) -> Starlette:
    """Build the app from already-validated settings.

    Taking ``Settings`` (not raw environment) means an app cannot exist without a
    configuration that passed ``load_settings``.
    """
    app = Starlette(routes=[Route("/healthz", healthz, methods=["GET"])])
    app.state.settings = settings
    return app

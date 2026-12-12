"""Command line: ``bosworth check-config`` and ``bosworth serve``.

Both refuse to continue, exiting with status 2, when configuration is invalid.
"""

from __future__ import annotations

import argparse
import sys

from bosworth import __version__
from bosworth.config import ConfigError, Settings, load_settings

EXIT_CONFIG_ERROR = 2


def _refuse(exc: ConfigError) -> SystemExit:
    print("bosworth: refusing to start, invalid configuration:", file=sys.stderr)
    for problem in exc.problems:
        print(f"  - {problem}", file=sys.stderr)
    return SystemExit(EXIT_CONFIG_ERROR)


def _load_or_exit() -> Settings:
    try:
        return load_settings()
    except ConfigError as exc:
        raise _refuse(exc) from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bosworth")
    parser.add_argument("--version", action="version", version=f"bosworth {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check-config", help="validate configuration and exit")
    sub.add_parser("serve", help="validate configuration and run the HTTP server")
    args = parser.parse_args(argv)

    settings = _load_or_exit()

    if args.command == "check-config":
        print(f"bosworth: configuration ok ({settings.environment.value})")
        return 0

    import uvicorn

    from bosworth.app import create_app

    try:
        app = create_app(settings)
    except ConfigError as exc:
        raise _refuse(exc) from None

    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

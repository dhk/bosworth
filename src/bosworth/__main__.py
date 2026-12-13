"""Command line: ``bosworth check-config``, ``bosworth serve`` and ``bosworth admin``.

``check-config`` and ``serve`` refuse to continue, exiting with status 2, when
configuration is invalid. ``admin`` works on the database file only and needs no
issuer configuration (see ``bosworth.admin``).
"""

from __future__ import annotations

import argparse
import sys

from bosworth import __version__, admin
from bosworth.config import ConfigError, Settings, load_settings
from bosworth.vault import VaultError, load_key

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
    admin.add_parser(sub)
    args = parser.parse_args(argv)

    if args.command == "admin":
        return admin.run(args)

    settings = _load_or_exit()

    if args.command == "check-config":
        # Read the vault key here too, so the unit's ExecStartPre refuses what serve
        # would refuse (it opens no database: check-config must not create one).
        if settings.vault_key_file:
            try:
                load_key(settings.vault_key_file)
            except VaultError as exc:
                raise _refuse(ConfigError([str(exc)])) from None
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

"""Command line for Hold Platform: create an org, add a user, or serve the API."""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from .config import Settings
from .db import make_session_factory
from .service import PlatformService, ServiceError


def _service(settings: Settings) -> PlatformService:
    return PlatformService(make_session_factory(settings.database_url), settings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hold-platform")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("create-org", help="Create an organisation and its owner")
    p.add_argument("--name", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password-env", default="HOLD_ADMIN_PASSWORD", help="Environment variable that holds the owner password")
    p.add_argument("--owner-name", default="Owner")

    p = sub.add_parser("add-user", help="Add a user to an organisation")
    p.add_argument("--org-id", required=True)
    p.add_argument("--actor-id", default="cli")
    p.add_argument("--email", required=True)
    p.add_argument("--name", default="")
    p.add_argument("--role", default="viewer", choices=["owner", "admin", "analyst", "viewer"])
    p.add_argument("--password-env", default="HOLD_USER_PASSWORD")

    p = sub.add_parser("serve")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)
    settings = Settings.from_env()
    try:
        if args.cmd == "create-org":
            password = os.environ.get(args.password_env, "") or getpass.getpass("Owner password (10+ chars): ")
            out = _service(settings).create_org(args.name, args.email, password, args.owner_name)
            print("Organisation created:", out["org_id"])
            print("Owner user:", out["user_id"], out["email"])
            return 0
        if args.cmd == "add-user":
            password = os.environ.get(args.password_env, "") or getpass.getpass("User password (10+ chars): ")
            out = _service(settings).create_user(args.org_id, args.actor_id, args.email, args.name, args.role, password)
            print("User created:", out["id"], out["email"], out["role"])
            return 0
        if args.cmd == "serve":
            import uvicorn
            from .api import create_app
            uvicorn.run(create_app(settings), host=args.host, port=args.port)
            return 0
    except ServiceError as exc:
        print("Error:", exc, file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Start the website:   python -m webapp
Create an account:     python -m webapp create-user NAME
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from . import service
from .config import load_settings
from .db import connect, init_db
from .security import MIN_PASSWORD, hash_password, new_api_key


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="webapp")
    p.add_argument("command", nargs="?", default="run", choices=["run", "create-user"])
    p.add_argument("username", nargs="?")
    p.add_argument("--host", default=os.environ.get("APIINV_HOST", "127.0.0.1"), help="use 0.0.0.0 only if other computers must reach it")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    p.add_argument("--data-dir", default=None, help="where the database lives (default ./data)")
    args = p.parse_args(argv)
    settings = load_settings(args.data_dir)

    if args.command == "create-user":
        if not args.username:
            print("Usage: python -m webapp create-user NAME", file=sys.stderr)
            return 1
        db = connect(settings.db_path)
        init_db(db)
        if service.get_user_by_name(db, args.username):
            print("That username already exists.", file=sys.stderr)
            return 1
        password = getpass.getpass("Password: ")
        if len(password) < MIN_PASSWORD or password != getpass.getpass("Repeat password: "):
            print(f"Passwords must match and be at least {MIN_PASSWORD} characters.", file=sys.stderr)
            return 1
        service.create_user(db, args.username, hash_password(password), new_api_key())
        print(f"Created user {args.username}.")
        return 0

    import uvicorn
    from .app import create_app
    print(f"\nAPI Inventory is starting. Open http://{args.host}:{args.port}\nData folder: {settings.data_dir}\n")
    # Behind a hosting platform's HTTPS proxy: trust X-Forwarded-* so we see each visitor's real address.
    behind_proxy = os.environ.get("APIINV_BEHIND_PROXY") == "1"
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="info",
                proxy_headers=behind_proxy, forwarded_allow_ips="*" if behind_proxy else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())

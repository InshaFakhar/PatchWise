"""Command line for managing users.

    python -m patchwise.auth create-user --username insha --role analyst
    python -m patchwise.auth list-users
    python -m patchwise.auth deactivate-user --username insha
    python -m patchwise.auth set-password --username insha     (also lifts a login lock)

Note: --db (if used) goes BEFORE the command, e.g.
    python -m patchwise.auth --db data/demo.db list-users

The password is typed at a hidden prompt (getpass), so it is not shown on screen,
not saved in shell history and not part of any file in the project.
"""

import argparse
import getpass
import sys

from patchwise.auth import users
from patchwise.auth.passwords import PasswordError
from patchwise.db.connection import DEFAULT_DB_PATH


def main(argv=None, password_reader=getpass.getpass):
    parser = argparse.ArgumentParser(prog="python -m patchwise.auth")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="database file")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-user")
    create.add_argument("--username", required=True)
    create.add_argument("--role", choices=users.ROLES, default="viewer")
    sub.add_parser("list-users")
    deact = sub.add_parser("deactivate-user")
    deact.add_argument("--username", required=True)
    setpw = sub.add_parser("set-password", help="give a user a new password and lift any login lock")
    setpw.add_argument("--username", required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "create-user":
            first = password_reader("Password (12-128 characters): ")
            if first != password_reader("Repeat password: "):
                print("Passwords do not match. Nothing was saved.")
                return 1
            users.create_user(args.db, args.username, first, args.role)
            print(f"User '{args.username}' created with role '{args.role}'.")
        elif args.command == "list-users":
            rows = users.list_users(args.db)
            if not rows:
                print("No users yet. Create one with: python -m patchwise.auth create-user --username NAME --role analyst")
            for u in rows:
                state = "active" if u["is_active"] else "deactivated"
                print(f"{u['user_id']:>3}  {u['username']:<20} {u['role']:<8} {state}  {u['created_at']}")
        elif args.command == "set-password":
            first = password_reader("New password (12-128 characters): ")
            if first != password_reader("Repeat new password: "):
                print("Passwords do not match. Nothing was saved.")
                return 1
            users.set_password(args.db, args.username, first)
            print(f"Password changed for '{args.username}'. Any login lock was lifted.")
        elif args.command == "deactivate-user":
            users.deactivate_user(args.db, args.username)
            print(f"User '{args.username}' deactivated.")
    except (users.UserError, PasswordError) as error:
        print(f"Error: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
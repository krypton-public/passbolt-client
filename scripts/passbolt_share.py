#!/usr/bin/env python3
"""
passbolt-client: share, unshare, audit and metadata-key repair.

This repo contains no secrets, keys, passwords, domains, IP addresses or other
private identifiers. Everything instance-specific is read from YOUR OWN local
config (config/passbolt.env.example), which you create and never commit.

A command-line front end to the permission calls of passbolt_api.py. It never
prints a secret: it reports ids, names and permission rows.

  python3 passbolt_share.py resolve <user>
      Who is <user>: id, username (the account's address on this server),
      its email field when the server row carries one, and the current key
      fingerprint.

  python3 passbolt_share.py share --user <user> --type <n> <resource-id> [<resource-id> ...]
      Give <user> access to each resource. --type is said every time:
      15 (Owner), 7 (Update) or 1 (Read); nothing is given without it.

  python3 passbolt_share.py unshare --user <user> <resource-id> [<resource-id> ...]
      Remove <user>'s access to each resource.

  python3 passbolt_share.py audit --user <user>
      List which resources <user> can and cannot see.

  python3 passbolt_share.py has-metadata-key
      Print "yes <metadata-key-id>" when the account that logs in already
      holds a copy of the shared metadata private key, "no" when it holds
      none. The check before fix-metadata-key --post: the server keeps one
      copy per account and key, and refuses a second one.

  python3 passbolt_share.py fix-metadata-key --user <user> [--post] [--out FILE]
      Build a fresh copy of the shared metadata private key, encrypted to
      <user>'s current key. --out FILE writes it as JSON. --post also sends it
      to the server, which only works AFTER <user>'s stale rows were removed on
      the server (references/sharing.md explains that server-side step).

<user> is a user UUID, username or email address.

"Share everything with X" is: share with every id printed by
`passbolt_api.py list`, then run audit and check that shared + not shared adds
up to the number of resources. A resource that fails to share is reported and
the run continues; the audit shows what is left.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from passbolt_api import (PERM_NAMES, PERM_OWNER, PERM_UPDATE,  # noqa: E402
                          PERM_READ, ConfigError,  # noqa: E402
                          PassboltClient, load_config)


def _client():
    load_config()
    try:
        client = PassboltClient()
        if not client.key_is_present():
            raise SystemExit("the key %s is not in the GPG keyring. Run "
                             "'passbolt_api.py import-key' first." % client.fingerprint)
        client.login()
    except (ConfigError, RuntimeError, OSError) as exc:
        raise SystemExit("error: %s" % exc)
    return client


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="passbolt_share.py",
        description="Share, unshare, audit and metadata-key repair. Never prints a secret.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("resolve", help="who is a user")
    p.add_argument("user", help="user UUID, username or email address")

    p = sub.add_parser("share", help="give a user access to resources")
    p.add_argument("--user", required=True, help="user UUID, username or email address")
    p.add_argument("--type", type=int, required=True, choices=(PERM_OWNER, PERM_UPDATE, PERM_READ),
                   help="permission type, always said explicitly: 15 Owner, 7 Update, 1 Read")
    p.add_argument("resource_ids", nargs="+", metavar="resource-id")

    p = sub.add_parser("unshare", help="remove a user's access to resources")
    p.add_argument("--user", required=True, help="user UUID, username or email address")
    p.add_argument("resource_ids", nargs="+", metavar="resource-id")

    p = sub.add_parser("audit", help="which resources a user can and cannot see")
    p.add_argument("--user", required=True, help="user UUID, username or email address")

    p = sub.add_parser("has-metadata-key",
                       help="does the logging-in account hold a copy of the "
                            "shared metadata private key")

    p = sub.add_parser("fix-metadata-key",
                       help="rebuild a user's copy of the shared metadata private key")
    p.add_argument("--user", required=True, help="user UUID, username or email address")
    p.add_argument("--post", action="store_true", help="also post the new copy to the server")
    p.add_argument("--out", help="write the new copy as JSON to this file (mode 600)")

    args = parser.parse_args(argv)
    client = _client()

    try:
        if args.cmd == "resolve":
            u = client.resolve_user(args.user)
            print("id:               %s" % u.get("id"))
            print("username:         %s" % u.get("username"))
            if u.get("email"):   # CE 5.18 rows carry the address in username only
                print("email:            %s" % u.get("email"))
            print("key fingerprint:  %s" % client.user_gpg_key(u).get("fingerprint", "?"))
            return 0

        if args.cmd == "has-metadata-key":
            # One private-key row per account and metadata key: the server
            # refuses a second copy with 400 and _isUnique. Only the holder
            # sees the row, hence no --user option.
            rows = [row for row in client.metadata_private_key_rows()
                    if row.get("user_id") == client.user_id]
            if rows:
                for row in rows:
                    print("yes %s" % row.get("metadata_key_id"))
            else:
                print("no")
            return 0

        target = client.resolve_user(args.user)
    except RuntimeError as exc:
        raise SystemExit("error: %s" % exc)
    print("recipient: %s (%s)" % (target.get("username"), target.get("id")))

    if args.cmd == "share":
        if args.type not in PERM_NAMES:
            parser.error("--type must be 1, 7 or 15")
        failed = 0
        for rid in args.resource_ids:
            try:
                client.share_resource(rid, target, args.type)
                print("shared  %s  (%s)" % (rid, PERM_NAMES[args.type]))
            except Exception as exc:  # report, then continue so the audit shows the rest
                failed += 1
                print("FAILED  %s  %s" % (rid, exc))
        print("%d shared, %d failed, %d requested" % (len(args.resource_ids) - failed, failed,
                                                      len(args.resource_ids)))
        return 1 if failed else 0

    if args.cmd == "unshare":
        failed = removed = 0
        for rid in args.resource_ids:
            try:
                if client.unshare_resource(rid, target):
                    removed += 1
                    print("unshared  %s" % rid)
                else:
                    print("unchanged %s  (no permission to remove)" % rid)
            except Exception as exc:
                failed += 1
                print("FAILED    %s  %s" % (rid, exc))
        print("%d removed, %d failed, %d requested" % (removed, failed, len(args.resource_ids)))
        return 1 if failed else 0

    if args.cmd == "audit":
        shared, not_shared = client.audit_access(target)
        total = len(shared) + len(not_shared)
        print("shared with %s: %d of %d" % (target.get("username"), len(shared), total))
        for res in shared:
            print("  shared     %s  %s" % (res["id"], res.get("name") or "[no name]"))
        for res in not_shared:
            print("  not shared %s  %s" % (res["id"], res.get("name") or "[no name]"))
        return 0

    if args.cmd == "fix-metadata-key":
        if not args.post and not args.out:
            parser.error("pass --post and/or --out FILE")
        payload = client.metadata_key_envelope_for(target)
        if args.out:
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)  # an existing file may have had wider rights
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            print("wrote the encrypted copy to %s" % args.out)
        if args.post:
            client.post_metadata_private_keys(payload)
            print("posted a metadata key copy for %s; they must sign out and back in"
                  % target.get("username"))
        return 0

    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ConfigError, RuntimeError, OSError) as exc:
        # One error line and exit 1 — never a traceback (same contract
        # passbolt_api.py enforces for its commands).
        sys.exit("error: %s" % exc)

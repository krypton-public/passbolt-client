#!/usr/bin/env python3
"""doctor.py — one-shot health check for a Passbolt agent setup.

Runs SKILL.md's Verification list non-destructively and prints PASS/FAIL per
check. Run it with the Python that has the client's libraries (the same one
you use for passbolt_api.py).

  python3 scripts/doctor.py                # read-only: checks 1, 2, 5 + the drift checks
  python3 scripts/doctor.py --write        # + the create/get/delete round-trip (3)
  python3 scripts/doctor.py --write --share <user>   # + the share check (4)

The drift checks need no flag and write nothing: key identity (the config,
the Go CLI key and the server hold one key), session keys (every v5
resource's name decrypts) and scrub patterns (the local patterns file is
in place).

Exit 0 = every selected check passed.
"""
import argparse
import hashlib
import os
import signal
import subprocess
import sys

# die quietly when a downstream pipe closes (doctor.py | head), like other CLIs
signal.signal(signal.SIGPIPE, signal.SIG_DFL)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # the skill tree the gate checks; HERE is its scripts/ dir
sys.path.insert(0, HERE)

results = []


def check(name, ok, note=""):
    results.append((name, bool(ok), note))
    print("%-4s %-28s %s" % ("PASS" if ok else "FAIL", name, note[:200]))


def scrub_gate():
    """The scrub gate needs no login: it runs even when the client checks cannot."""
    try:
        # run from the tree ROOT with no path: the gate then applies its own rule
        # (the git working tree in a checkout, a walk otherwise) over the whole
        # tree — from scripts/ it would see only that directory, and from the
        # caller's directory it would scan whatever the doctor was launched from
        r = subprocess.run([sys.executable, os.path.join(HERE, "scrub_check.py")],
                           cwd=ROOT, capture_output=True, text=True, timeout=60)
        check("scrub gate", r.returncode == 0 and "SCRUB CLEAN" in r.stdout,
              (r.stdout.strip().splitlines() or ["no output"])[-1])
    except Exception as exc:
        check("scrub gate", False, str(exc)[:160])


warnings = []


def warn(name, note=""):
    warnings.append((name, note))
    print("%-4s %-28s %s" % ("WARN", name, note[:200]))


def scrub_patterns_check():
    """The built-in rules cannot know your own names or places (scrub_check.py
    says so): the local patterns file closes that gap. A missing file is a
    warning when none was configured (the gate still ran on its built-in
    rules) and a failure when HERMES_PASSBOLT_SCRUB_PATTERNS names a file
    that is not there: a configured file that cannot be read is a
    misconfiguration, not an optional extra."""
    env = os.environ.get("HERMES_PASSBOLT_SCRUB_PATTERNS")
    path = os.path.expanduser(env or "~/.config/hermes-passbolt/scrub-local-patterns.txt")
    where = path + ("" if not env else " (from HERMES_PASSBOLT_SCRUB_PATTERNS)")
    if os.path.isfile(path):
        check("scrub patterns", True, "local patterns from %s" % where)
    elif env:
        check("scrub patterns", False,
              "HERMES_PASSBOLT_SCRUB_PATTERNS names %s, which is not a readable "
              "file; fix the path or unset the variable" % path)
    else:
        warn("scrub patterns",
             "no patterns file at %s: the gate ran on built-in rules only, "
             "which cannot flag your own names, hosts or places (see the "
             "Local patterns section of scrub_check.py)" % where)


def summary_and_exit():
    failed = [n for n, ok, _ in results if not ok]
    tail = ("" if not warnings
            else ", %d warning%s" % (len(warnings), "" if len(warnings) == 1 else "s"))
    print("\n%d checks, %d failed%s" % (len(results), len(failed), tail))
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true",
                    help="also run the create/get/delete round-trip")
    ap.add_argument("--share", metavar="USER",
                    help="also share the round-trip resource to USER and audit it "
                         "(needs --write)")
    ap.add_argument("--go-config", metavar="FILE",
                    help="the Go CLI config file of the account being checked "
                         "(a second account's toml); without it the Go CLI "
                         "uses its own default config")
    args = ap.parse_args()
    if args.share and not args.write:
        ap.error("--share needs --write")

    # 1. config loads and the identity is the one you expect
    try:
        from passbolt_api import PassboltClient, load_config
        load_config()
        client = PassboltClient()
        client.login()
        me = client.get_current_user()
        check("config + login", True, "logged in as %s" % (me.get("username") or me.get("id")))
    except Exception as exc:
        check("config + login", False, str(exc)[:200])
        print("\nwithout a login the client checks cannot run; fix the config first.")
        print("the scrub gate needs no login, so it still runs:")
        scrub_gate()
        scrub_patterns_check()
        return summary_and_exit()

    # 1b. one identity in three places: the config, the Go CLI key, the server
    try:
        import tomllib
        toml = os.path.expanduser(args.go_config or
                                  "~/.config/go-passbolt-cli/go-passbolt-cli.toml")
        go_fp = ""
        try:
            with open(toml, "rb") as fh:
                arm = tomllib.load(fh).get("userprivatekey", "")
        except OSError:
            arm = ""
        if arm:
            g = subprocess.run(["gpg", "--batch", "--show-keys", "--with-colons"],
                               input=arm, capture_output=True, text=True, timeout=30)
            for line in g.stdout.splitlines():
                if line.startswith("fpr:"):
                    go_fp = line.split(":")[9]  # the first fpr is the primary key
                    break
        r = client.session.get(client.base_url + "/users/me.json?contain[gpgkey]=1")
        body = (r.json().get("body") or {}) if r.status_code == 200 else {}
        srv_fp = ((body.get("gpgkey") or {}).get("fingerprint")
                  or "").replace(" ", "").upper()
        places = [("config", client.fingerprint), ("Go key", go_fp), ("server", srv_fp)]
        present = [(n, f) for n, f in places if f]
        agree = len(present) >= 2 and len({f for _, f in present}) == 1
        note = ", ".join("%s %s…%s" % (n, f[:8], f[-4:]) if f else "%s —" % n
                         for n, f in places)
        if len(present) < 2:
            tail = "; only %d of the 3 could be read" % len(present)
        elif agree:
            tail = "; one key everywhere"
        else:
            tail = ("; keys DISAGREE — stale copy after a re-key? re-run "
                    "import-key and the Go CLI configure (re-key.md R7)")
        check("key identity", agree, note + tail)
    except Exception as exc:
        check("key identity", False, str(exc)[:200])

    # 1c. every v5 resource has a session key in hand (its name decrypts)
    try:
        r = client.session.get(client.base_url + "/resources.json")
        items = (r.json().get("body") or []) if r.status_code == 200 else []
        keys = client._get_session_keys()  # the same fetcher the scripts use
        v5 = [x for x in items if isinstance(x, dict) and x.get("metadata")
              and x.get("metadata_key_type") in ("shared_key", "user_key")]
        if not v5:
            # nothing in reach: a pass here would have examined nothing
            warn("session keys",
                 "no v5 resources in reach, so no session key was checked")
        else:
            blank = [x for x in v5 if x.get("id") not in keys]
            check("session keys", not blank,
                  "%d/%d v5 resources decrypt" % (len(v5) - len(blank), len(v5))
                  + ("" if not blank else
                     "; %d show placeholder names — one Go CLI read fetches the "
                     "missing keys (v5-resource-model.md)" % len(blank)))
    except Exception as exc:
        check("session keys", False, str(exc)[:200])

    # 2. both clients authenticate
    try:
        go = ["passbolt"] + (["--config", args.go_config] if args.go_config else [])
        r = subprocess.run(go + ["list", "resource"], capture_output=True,
                           text=True, timeout=60)
        if r.returncode == 0 and r.stdout.strip():
            check("Go CLI auth", True, "exit 0, %d bytes of table" % len(r.stdout))
        else:
            # `list` breaks vault-wide on a >255-char resource name (client-quirks):
            # probe auth with a get on a well-formed but nonexistent id instead —
            # auth passes if the server answers with a not-found class error.
            fake = "-".join(["0" * 8, "0" * 4, "4" + "0" * 3, "8" + "0" * 3, "0" * 12])
            g = subprocess.run(go + ["get", "resource", "--id", fake],
                               capture_output=True, text=True, timeout=60)
            err = (g.stderr or g.stdout).lower()
            auth_ok = g.returncode != 0 and ("404" in err or "not found" in err
                                             or "does not exist" in err)
            check("Go CLI auth", auth_ok,
                  "list is broken (long name in vault, client-quirks); "
                  "get-probe says auth %s" % ("passes" if auth_ok else "FAILED"))
    except FileNotFoundError:
        check("Go CLI auth", False, "passbolt CLI not on PATH")
    except Exception as exc:
        check("Go CLI auth", False, str(exc)[:200])

    # 3. round trip (opt-in: it writes)
    rid = None
    if args.write:
        try:
            made = client.create_resource("doctor round trip", "doctor-round-trip-value")
            rid = made["id"]
            got = client.get_secret(rid)["password"]
            same = hashlib.sha256(got.encode()).hexdigest() == \
                hashlib.sha256(b"doctor-round-trip-value").hexdigest()
            check("round trip", same, "created, read back byte-exact=%s" % same)
        except Exception as exc:
            check("round trip", False, str(exc)[:200])
    else:
        print("skip round trip            (needs --write)")

    # 4. share is real (opt-in)
    if args.share:
        try:
            from passbolt_api import PERM_READ
            rec = client.resolve_user(args.share)
            client.share_resource(rid, rec, PERM_READ)
            # audit_access returns TWO lists: what the user can see and what it
            # cannot; the resource must be in the first
            shared, not_shared = client.audit_access(rec)
            ids = [x.get("id") if isinstance(x, dict) else x for x in shared]
            found = rid in ids
            check("share is real", found,
                  ("shared to %s and found in its audit" if found
                   else "shared to %s but NOT found in its audit") % args.share
                  + " (%d visible to the user, %d not)" % (len(shared), len(not_shared)))
        except Exception as exc:
            check("share is real", False, str(exc)[:200])
    else:
        print("skip share check           (needs --write --share USER)")

    # 5. the scrub gate is clean for this repo (it needs no login)
    scrub_gate()
    scrub_patterns_check()

    # the round-trip resource is deleted either way
    if rid:
        try:
            client.delete_resource(rid)
        except Exception:
            pass

    return summary_and_exit()


if __name__ == "__main__":
    sys.exit(main())

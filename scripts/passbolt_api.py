#!/usr/bin/env python3
"""
passbolt-client: Passbolt API client (Python).

This repo contains no secrets, keys, passwords, domains, IP addresses or other
private identifiers. Everything instance-specific is read from YOUR OWN local
config (see config/passbolt.env.example), which you create and never commit.

A small client for a Passbolt CE v5 server. It handles the OpenPGP (GPGAuth)
login, the v5 "encrypted metadata" layer, secret decryption, and the resource
calls the Go CLI (go-passbolt-cli) does not cover well: raw share payloads,
unshare, permission audits and metadata-key repair.

Dependencies: Python 3.11+, httpx, python-gnupg, and GnuPG installed on the
system with your Passbolt private key imported into your keyring.

Config (environment variables, or ~/.config/hermes-passbolt/env):
  PASSBOLT_URL             base URL of your server
  PASSBOLT_FINGERPRINT     fingerprint of your Passbolt key (40 hex chars)
  PASSBOLT_PASSPHRASE_FILE file holding the passphrase of that key
                           (or PASSBOLT_PASSPHRASE, for one-off use)
  PASSBOLT_KEY_FILE        optional, armored private key (used by import_key())
  PASSBOLT_VERIFY_SSL      "true" (default) or "false"

Command line:
    python3 passbolt_api.py me
    python3 passbolt_api.py list
    python3 passbolt_api.py search <query>
    python3 passbolt_api.py get <resource-id>
    python3 passbolt_api.py create <name> <password> [--username U] [--uri U] [--description D]
    python3 passbolt_api.py delete <resource-id>
    python3 passbolt_api.py users | list-groups | list-folders | folder-perms <folder-id>
    python3 passbolt_api.py permissions <resource-id> | group-members <group-id>
    python3 passbolt_api.py create-group <name>                  # acting account as manager
    python3 passbolt_api.py group-add <group-id> <user> [--manager]
    python3 passbolt_api.py group-remove <group-id> <user>
    python3 passbolt_api.py import-key            # load PASSBOLT_KEY_FILE into the keyring

As a library:
from passbolt_api import PassboltClient
c = PassboltClient()
c.login()
c.get_secret("<resource-id>")            # the ONE secret you are about to use
c.share_resource("<resource-id>", "<user-id-or-email>", perm_type=15)
c.unshare_resource("<resource-id>", "<user-id-or-email>")
c.delete_resource("<resource-id>")
c.create_group("<name>")
c.group_add("<group-id>", "<user-id-or-email>", manager=False)
c.group_remove("<group-id>", "<user-id-or-email>")
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse

import gnupg
import httpx

CONFIG_ENV = "HERMES_PASSBOLT_CONFIG"
DEFAULT_CONFIG_FILE = "~/.config/hermes-passbolt/env"
GO_CLI_CONFIG = "~/.config/go-passbolt-cli/go-passbolt-cli.toml"

# Same on every Passbolt installation: the "password and description (v5)" type.
RESOURCE_TYPE_PASSWORD_V5 = "dd1f723d-0d1e-513f-8218-4055dc0530d0"

# Permission types on a resource or folder.
PERM_READ, PERM_UPDATE, PERM_OWNER = 1, 7, 15
PERM_NAMES = {PERM_READ: "Read", PERM_UPDATE: "Update", PERM_OWNER: "Owner"}

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                     re.IGNORECASE)
FP_RE = re.compile(r"^[0-9A-F]{40}$")


class ConfigError(RuntimeError):
    """A required local setting is missing."""


def config_file_path():
    return os.path.expanduser(os.environ.get(CONFIG_ENV) or DEFAULT_CONFIG_FILE)


def load_config(path=None):
    """Load KEY=VALUE lines from the local config file into the environment.

    Real environment variables always win over the file. Lines starting with
    "#" and blank lines are ignored. No shell expansion is performed.
    """
    path = os.path.expanduser(path or config_file_path())
    if not path or not os.path.isfile(path):
        return path
    mode = os.stat(path).st_mode & 0o777
    if mode & 0o077:
        print("warning: %s is readable by other users; run: chmod 600 %s" % (path, path),
              file=sys.stderr)
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            os.environ.setdefault(key, value)
    return path


def _setting(name, explicit=None):
    if explicit is not None:
        return explicit
    value = os.environ.get(name, "").strip()
    return value or None


def _require(name):
    value = _setting(name)
    if not value:
        raise ConfigError(
            "%s is not set. Put it in %s (copy config/passbolt.env.example there) "
            "or export it." % (name, config_file_path()))
    return value


def _go_cli_server_address():
    """The Go CLI keeps the server address in its own config; reuse it."""
    path = os.path.expanduser(GO_CLI_CONFIG)
    if not os.path.isfile(path):
        return None
    try:
        import tomllib
        with open(path, "rb") as fh:
            return tomllib.load(fh).get("serveraddress")
    except Exception:
        return None


class PassboltClient:
    """GPGAuth client for one Passbolt user. Reads its settings from the
    environment (see module docstring). Explicit arguments override."""

    def __init__(self, base_url=None, fingerprint=None, passphrase=None,
                 passphrase_file=None, verify_ssl=None, gnupghome=None):
        self.base_url = (_setting("PASSBOLT_URL", base_url)
                         or _go_cli_server_address() or "").rstrip("/")
        if not self.base_url:
            raise ConfigError("PASSBOLT_URL is not set and the Go CLI config has no "
                              "server address.")
        fp = (_setting("PASSBOLT_FINGERPRINT", fingerprint) or "").replace(" ", "").upper()
        if not fp:
            raise ConfigError("PASSBOLT_FINGERPRINT is not set (the fingerprint of "
                              "your Passbolt key).")
        if not FP_RE.match(fp):
            raise ConfigError("PASSBOLT_FINGERPRINT must be 40 hex characters "
                              "(the fingerprint of your Passbolt key).")
        self.fingerprint = fp

        if passphrase is not None:
            self.passphrase = passphrase
        else:
            env_value = _setting("PASSBOLT_PASSPHRASE")
            if env_value:
                self.passphrase = env_value
                # not left in the environment for commands this one starts
                os.environ.pop("PASSBOLT_PASSPHRASE", None)
            else:
                pf = _require("PASSBOLT_PASSPHRASE_FILE")
                pf = os.path.expanduser(pf)
                try:
                    with open(pf, encoding="utf-8") as fh:
                        self.passphrase = fh.read().strip()
                except OSError as exc:
                    raise ConfigError(
                        "cannot read PASSBOLT_PASSPHRASE_FILE (%s): %s. "
                        "Check the path in %s." % (pf, exc.strerror or exc,
                                                   config_file_path())) from None
                if not self.passphrase:
                    raise ConfigError("the passphrase file %s is empty." % pf)

        verify = (_setting("PASSBOLT_VERIFY_SSL", verify_ssl) or "true").strip().lower()
        if verify in ("1", "true", "yes", "on"):
            self.verify_ssl = True
        elif verify in ("0", "false", "no", "off"):
            self.verify_ssl = False
        else:
            raise ConfigError(
                "PASSBOLT_VERIFY_SSL is %r: it must say true or false in plain words "
                "(true, yes, on, 1 / false, no, off, 0). A value that is not "
                "understood is never taken as false." % verify)

        home = gnupghome or os.environ.get("GNUPGHOME") or os.path.expanduser("~/.gnupg")
        # python-gnupg >=0.5 refuses a gnupghome that does not exist yet, which
        # would kill every command on a machine where gpg has never run.
        os.makedirs(home, mode=0o700, exist_ok=True)
        self.gpg = gnupg.GPG(gnupghome=home)
        self.session = httpx.Client(verify=self.verify_ssl, timeout=60)
        self.authenticated = False
        self.user_id = None
        self._session_keys = None  # cached: {resource_id: session_key}

    def __repr__(self):
        return "PassboltClient(base_url=%r, authenticated=%s)" % (
            self.base_url, self.authenticated)

    def close(self):
        """Close the connection to the server when the client is no longer used."""
        self.session.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ── keyring ──

    def import_key(self, key_file=None):
        """Import an armored private key (PASSBOLT_KEY_FILE) into the keyring.

        Needed once per machine. Does nothing when the key is already present.
        """
        path = os.path.expanduser(_require("PASSBOLT_KEY_FILE") if key_file is None
                                  else key_file)
        with open(path, encoding="utf-8") as fh:
            self.gpg.import_keys(fh.read())
        if not self.gpg.list_keys(keys=self.fingerprint):
            raise RuntimeError("the key in %s does not match fingerprint %s" % (path, self.fingerprint))

    def key_is_present(self):
        return bool(self.gpg.list_keys(keys=self.fingerprint))

    # ── auth ──

    def login(self):
        """Two-stage GPGAuth login."""
        r1 = self.session.post(
            f"{self.base_url}/auth/login.json",
            json={"data": {"gpg_auth": {"keyid": self.fingerprint}}},
        )
        if r1.status_code != 200:
            raise RuntimeError("Stage 1 failed: HTTP %d. Check PASSBOLT_URL, the "
                               "fingerprint, and that the user account is set up."
                               % r1.status_code)
        token_header = r1.headers.get("x-gpgauth-user-auth-token", "")
        if not token_header:
            raise RuntimeError("Stage 1: no x-gpgauth-user-auth-token header")
        decoded = urllib.parse.unquote(token_header).replace("\\+", " ")
        result = self.gpg.decrypt(decoded, passphrase=self.passphrase, always_trust=True)
        if not result.ok:
            raise RuntimeError("Stage 1: token decryption failed: %s" % result.stderr)

        r2 = self.session.post(
            f"{self.base_url}/auth/login.json",
            json={"data": {"gpg_auth": {"keyid": self.fingerprint,
                                        "user_token_result": str(result)}}},
            cookies=r1.cookies,
        )
        if r2.headers.get("x-gpgauth-authenticated") != "true":
            raise RuntimeError("Stage 2 authentication failed. Progress: %s"
                               % r2.headers.get("x-gpgauth-progress", "unknown"))
        self.authenticated = True
        me = self.get_current_user()
        self.user_id = me.get("id") if isinstance(me, dict) else None
        return True

    def _check_auth(self):
        if not self.authenticated:
            raise RuntimeError("Not authenticated. Call login() first.")

    def decrypt_pgp(self, pgp_message):
        """Decrypt a PGP message with the keyring's private key."""
        result = self.gpg.decrypt(pgp_message, passphrase=self.passphrase, always_trust=True)
        if not result.ok:
            raise RuntimeError("PGP decryption failed: %s" % result.stderr)
        return str(result)

    # ── v5 metadata (session keys) ──

    def _get_session_keys(self):
        """{resource_id: session_key} for every v5 resource we can read."""
        if self._session_keys is not None:
            return self._session_keys
        self._session_keys = {}
        r = self.session.get(f"{self.base_url}/metadata/session-keys.json")
        if r.status_code != 200:
            return self._session_keys
        for entry in r.json().get("body", []) or []:
            try:
                dec = json.loads(self.decrypt_pgp(entry["data"]))
            except Exception:
                continue
            for skey in dec.get("session_keys", []):
                fid = skey.get("foreign_id")
                if fid and skey.get("session_key"):
                    self._session_keys[fid] = skey["session_key"]
        return self._session_keys

    def _decrypt_metadata(self, metadata_pgp, resource_id):
        """Decrypt v5 metadata with its session key. Returns dict or None.

        gpg exits non-zero when the message carries a signature from a key that
        is not trusted (the Passbolt metadata signing key). The decrypted text
        is still on stdout, so it is parsed regardless of the exit code.
        """
        sk = self._get_session_keys().get(resource_id)
        if not sk:
            return None
        fd, tmp_path = tempfile.mkstemp(prefix="passbolt-meta-", suffix=".pgp")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(metadata_pgp)
            result = subprocess.run(
                ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback",
                 "--override-session-key", sk, "--decrypt", tmp_path],
                capture_output=True, text=True,
            )
        finally:
            os.unlink(tmp_path)
        if result.stdout:
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError:
                pass
        return None

    @staticmethod
    def _apply_metadata(res, meta):
        res["decrypted_metadata"] = meta
        res["name"] = meta.get("name", "")
        res["username"] = meta.get("username", "")
        uris = meta.get("uris") or ([meta["uri"]] if meta.get("uri") else [])
        res["uri"] = uris[0] if uris else ""

    def _resolve_metadata_field(self, res, resource_id=None):
        """Fill res['name'/'username'/'uri'] from whatever the server sent.

        Three shapes exist in the wild:
        - v5 encrypted metadata (PGP message): decrypt with the session key.
          If no session key is held, names show as a placeholder — run one Go CLI
          read first; it fetches session keys and after that these decrypt.
        - legacy cleartext metadata (v4 JSON): parse it directly.
        - no metadata field at all: keep whatever top-level name/username/uri
          the server already returned. Never blank what came back readable.
        Returns the metadata dict when one was parsed/decrypted, else None.
        """
        rid = resource_id or res.get("id")
        mp = res.get("metadata") or ""
        if isinstance(mp, str) and "PGP MESSAGE" in mp:
            meta = self._decrypt_metadata(mp, rid)
            if meta is None:
                res["name"] = ""
                res["username"] = ""
                res["uri"] = ""
                return None
            self._apply_metadata(res, meta)
            return meta
        if isinstance(mp, str) and mp.strip().startswith("{"):
            try:
                meta = json.loads(mp)
            except json.JSONDecodeError:
                meta = None
            if isinstance(meta, dict) and meta.get("name") is not None:
                self._apply_metadata(res, meta)
                return meta
        for field in ("name", "username", "uri"):
            res.setdefault(field, res.get(field) or "")
        return None

    # ── users and groups ──

    def get_current_user(self):
        self._check_auth()
        r = self.session.get(f"{self.base_url}/users/me.json")
        if r.status_code != 200:
            raise RuntimeError("get_current_user failed: HTTP %d" % r.status_code)
        return r.json().get("body", {})

    def list_users(self):
        self._check_auth()
        r = self.session.get(f"{self.base_url}/users.json")
        if r.status_code != 200:
            raise RuntimeError("list_users failed: HTTP %d" % r.status_code)
        return r.json().get("body", []) or []

    def list_groups(self):
        self._check_auth()
        r = self.session.get(f"{self.base_url}/groups.json")
        if r.status_code != 200:
            raise RuntimeError("list_groups failed: HTTP %d" % r.status_code)
        return r.json().get("body", []) or []

    def get_group(self, group_id):
        """One group with its member rows. Each row carries 'is_admin' (True
        for a manager) and, with the user contain, the member's username."""
        self._check_auth()
        group_id = _require_uuid(group_id, "group id")
        r = self.session.get(f"{self.base_url}/groups/{group_id}.json",
                             params={"contain[groups_users]": "1",
                                     "contain[groups_users.user]": "1"})
        if r.status_code != 200:
            raise RuntimeError("get_group failed: HTTP %d" % r.status_code)
        body = r.json().get("body", {})
        if isinstance(body, list):  # an unknown id answers a (possibly empty) list
            body = next((g for g in body if g.get("id") == group_id), None)
        if not isinstance(body, dict) or not body.get("id"):
            raise RuntimeError("group-members: no group matches %r — resolve "
                               "it with `list-groups` first" % group_id)
        return body

    def resolve_user(self, user):
        """Find a user by UUID, username or email. Returns the user dict.

        Accepts either a plain id/name/email string OR an already-resolved
        user dict (passing the dict through avoids a second lookup).
        """
        if isinstance(user, dict):
            if not user.get("id"):
                raise RuntimeError("user dict has no id")
            return user
        for u in self.list_users():
            if not isinstance(u, dict):
                continue
            if user.lower() in (str(u.get("id", "")).lower(),
                                str(u.get("username", "")).lower(),
                                str(u.get("email", "")).lower()):
                return u
        raise RuntimeError("no user matches %r" % user)

    def user_gpg_key(self, user):
        """The user's current public key as Passbolt has it: dict with
        'fingerprint' and 'armored_key'."""
        uid = user["id"] if isinstance(user, dict) else self.resolve_user(user)["id"]
        r = self.session.get(f"{self.base_url}/users/{uid}.json",
                             params={"contain[gpgkey]": "1"})
        if r.status_code != 200:
            raise RuntimeError("could not read user %s: HTTP %d" % (uid, r.status_code))
        key = (r.json().get("body", {}) or {}).get("gpgkey") or {}
        if not key.get("armored_key"):
            raise RuntimeError("user %s has no public key on the server yet "
                               "(account setup not completed)" % uid)
        return key

    def recipient_fingerprint(self, user):
        """Import the recipient's public key into the keyring and return its
        fingerprint as computed locally (not as the server states it)."""
        armored = self.user_gpg_key(user)["armored_key"]
        result = self.gpg.import_keys(armored)
        fps = result.fingerprints
        if not fps:
            raise RuntimeError("could not import the recipient's public key")
        return fps[0].upper()

    def create_group(self, name):
        """Create a group with the acting account as its manager.

        A group needs a manager row at creation; there is no group without
        one. Other members are added afterwards with group_add(). Returns
        the new group dict (with 'id').
        """
        self._check_auth()
        r = self.session.post(
            f"{self.base_url}/groups.json",
            json={"name": name,
                  "groups_users": [{"user_id": self.user_id, "is_admin": True}]},
            headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("create_group failed (HTTP %d): %s"
                               % (r.status_code, r.text[:300]))
        group = r.json().get("body", {})
        if not group.get("id"):
            raise RuntimeError("create_group: the server answered 200 without a group id")
        return group

    def _group_resources_for_add(self, group_id, user_id):
        """(resource_id, user already holds a row) for every resource this
        account can see that carries a permission row for the group."""
        self._check_auth()
        r = self.session.get(
            f"{self.base_url}/resources.json",
            params={"contain[permissions]": "1", "contain[permissions.group]": "1"})
        if r.status_code != 200:
            raise RuntimeError("adding a member: could not read the group's "
                               "permissions (HTTP %d)" % r.status_code)
        rows = []
        for res in r.json().get("body", []) or []:
            group_row = user_row = False
            for p in res.get("permissions") or []:
                if p.get("aro") == "Group" and p.get("aro_foreign_key") == group_id:
                    group_row = True
                elif p.get("aro") == "User" and p.get("aro_foreign_key") == user_id:
                    user_row = True
            if group_row:
                rows.append((res["id"], user_row))
        return rows

    def group_add(self, group_id, user, manager=False):
        """Add a user (id, username or email) to a group, optionally as
        manager. Run by a manager of the group: the server silently ignores
        additions requested by a plain member.

        When the group holds resources the new member has no row on, those
        secrets are re-encrypted to the member's current key and sent in the
        same request — the server refuses the add without them (400 "Some
        required secrets are missing."). Returns (username, secrets sent)."""
        self._check_auth()
        group_id = _require_uuid(group_id, "group id")
        target = self.resolve_user(user)
        uid = target["id"]
        if uid == self.user_id:
            raise RuntimeError("that user is the one this client logs in as")
        group = self.get_group(group_id)
        if uid in [m.get("user_id") for m in group.get("groups_users", []) or []]:
            raise RuntimeError("the user is already member of this group")
        payload = {"groups_users": [{"user_id": uid, "is_admin": bool(manager)}]}
        sent = 0
        for rid, already_holds in self._group_resources_for_add(group_id, uid):
            if already_holds:
                continue
            secret = self.get_secret(rid)
            enc = self.gpg.encrypt(json.dumps(secret),
                                   recipients=self.recipient_fingerprint(target),
                                   always_trust=True)
            if not enc.ok:
                raise RuntimeError("re-encrypting the secret of resource %s for "
                                   "the new member failed: %s" % (rid, enc.status))
            payload.setdefault("secrets", []).append(
                {"resource_id": rid, "user_id": uid, "data": str(enc)})
            sent += 1
        r = self.session.put(f"{self.base_url}/groups/{group_id}.json",
                             json=payload, headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("group_add failed (HTTP %d): %s"
                               % (r.status_code, r.text[:300]))
        if uid not in [m.get("user_id")
                       for m in self.get_group(group_id).get("groups_users", []) or []]:
            raise RuntimeError("group_add answered 200 but the member is not in "
                               "the group (the server ignores additions from a "
                               "non-manager)")
        return target.get("username") or uid, sent

    def group_remove(self, group_id, user):
        """Remove a member (id, username or email) from a group by their
        existing row, marked for deletion — the update call is the only way;
        there is no delete route for a groups_users row. Removing the last
        manager is refused by the server ("Cannot delete the last group
        manager."). Returns the member's username."""
        self._check_auth()
        group_id = _require_uuid(group_id, "group id")
        target = self.resolve_user(user)
        uid = target["id"]
        row = next((m.get("id") for m in self.get_group(group_id).get("groups_users", []) or []
                    if m.get("user_id") == uid), None)
        if row is None:
            raise RuntimeError("the user is not a member of this group")
        r = self.session.put(f"{self.base_url}/groups/{group_id}.json",
                             json={"groups_users": [{"id": row, "delete": True}]},
                             headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("group_remove failed (HTTP %d): %s"
                               % (r.status_code, r.text[:300]))
        if uid in [m.get("user_id")
                   for m in self.get_group(group_id).get("groups_users", []) or []]:
            raise RuntimeError("group_remove answered 200 but the row is still there")
        return target.get("username") or uid

    # ── CSRF ──

    def csrf_headers(self):
        """Headers for any write. The token comes from the csrfToken cookie,
        which the server sets on a GET first."""
        self._check_auth()
        token = self.session.cookies.get("csrfToken")
        if not token:
            self.session.get(f"{self.base_url}/resources.json")
            token = self.session.cookies.get("csrfToken")
        if not token:
            raise RuntimeError("no csrfToken cookie; the server did not set it")
        return {"X-CSRF-Token": token, "Accept": "application/json",
                "Content-Type": "application/json"}

    # ── resources ──

    def list_resources(self, decrypt_names=True):
        """All resources visible to this user. Names come out blank only for
        v5 resources whose session key this account does not hold yet (run one
        Go CLI read to fetch session keys, then they decrypt)."""
        self._check_auth()
        r = self.session.get(f"{self.base_url}/resources.json")
        if r.status_code != 200:
            raise RuntimeError("list_resources failed: HTTP %d" % r.status_code)
        resources = r.json().get("body", []) or []
        if decrypt_names:
            self._get_session_keys()
            for res in resources:
                self._resolve_metadata_field(res)
        return resources

    def search_resources(self, query, include_descriptions=False):
        """Search names, usernames and URIs. With include_descriptions=True the
        secret of each unnamed/undescription-matched resource is decrypted to
        search its description too, which puts secret text in memory."""
        self._check_auth()
        q = query.lower()
        results = []
        for res in self.list_resources():
            for field in ("name", "username", "uri"):
                if q in (res.get(field) or "").lower():
                    results.append({**res, "match_reason": field})
                    break
            else:
                if not include_descriptions:
                    continue
                try:
                    desc = self.get_secret(res["id"]).get("description", "")
                except Exception:
                    continue
                if q in desc.lower():
                    results.append({**res, "match_reason": "description"})
        return results

    def find_by_name(self, title):
        """Resources whose name equals `title` (exact) or contains it."""
        exact, partial = [], []
        for res in self.list_resources():
            name = res.get("name") or ""
            if name == title:
                exact.append(res)
            elif title.lower() in name.lower():
                partial.append(res)
        return exact, partial

    def get_resource(self, resource_id, include_secret=False):
        self._check_auth()
        resource_id = _require_uuid(resource_id)
        r = self.session.get(f"{self.base_url}/resources/{resource_id}.json",
                             params={"contain[secret]": "1"} if include_secret else None)
        if r.status_code != 200:
            raise RuntimeError("get_resource failed: HTTP %d" % r.status_code)
        return r.json().get("body", {})

    def get_secret(self, resource_id):
        """Decrypt and return the secret object of one resource, a dict with
        'password' and 'description'. Meant for the ONE secret you are about to
        use, in the same process that uses it."""
        self._check_auth()
        resource_id = _require_uuid(resource_id)
        r = self.session.get(f"{self.base_url}/secrets/resource/{resource_id}.json")
        if r.status_code != 200:
            raise RuntimeError("get_secret failed: HTTP %d" % r.status_code)
        body = r.json().get("body", {})
        pgp_data = body.get("data") if isinstance(body, dict) else body
        return json.loads(self.decrypt_pgp(pgp_data))

    def get_resource_with_secret(self, resource_id):
        resource = self.get_resource(resource_id, include_secret=True)
        self._resolve_metadata_field(resource, resource_id)
        secrets = resource.get("secrets") or []
        if secrets:
            resource["decrypted_secret"] = json.loads(self.decrypt_pgp(secrets[0]["data"]))
        return resource

    MAX_NAME_LENGTH = 255  # the Go CLI's jsonschema maxLength for `name`

    def shared_metadata_key(self):
        """The server's shared metadata key, asking twice: an empty 200 reply
        has been seen once and was gone on the next call."""
        for _ in (1, 2):
            r = self.session.get(f"{self.base_url}/metadata/keys.json")
            rows = (r.json().get("body") or []) if r.status_code == 200 else []
            if rows:
                return rows[0]
            time.sleep(1)
        raise RuntimeError(
            "no shared metadata key in the server's reply (asked twice) — "
            "a fresh install that skipped the browser wizard has none. "
            "Bootstrap it per ../passbolt-server/server/README.md "
            "'Bootstrap a fresh server'.")

    def create_resource(self, name, password, username="", uri="", description=""):
        """Create a password resource with SHARED metadata, so it can be
        shared later. Returns the new resource dict (with 'id')."""
        self._check_auth()
        if len(name) > self.MAX_NAME_LENGTH:
            raise RuntimeError(
                "name is %d characters; creation refuses names over %d on "
                "CE 5.18 (the server itself answers 400 for one) — a longer "
                "name reaches the server only through a raw PUT update, and "
                "such a row then makes every `passbolt list resource` read "
                "of the vault fail (jsonschema maxLength: want %d) — use a "
                "shorter name" % (len(name), self.MAX_NAME_LENGTH,
                                  self.MAX_NAME_LENGTH))
        metadata_key = self.shared_metadata_key()
        imported = self.gpg.import_keys(metadata_key["armored_key"])
        meta_fp = imported.fingerprints[0] if imported.fingerprints else None
        if not meta_fp:
            raise RuntimeError("could not import the shared metadata key")

        metadata_obj = {"object_type": "PASSBOLT_RESOURCE_METADATA", "name": name,
                        "username": username, "uris": [uri] if uri else [],
                        "resource_type_id": RESOURCE_TYPE_PASSWORD_V5}
        enc_meta = self.gpg.encrypt(json.dumps(metadata_obj), recipients=meta_fp,
                                    always_trust=True)
        if not enc_meta.ok:
            raise RuntimeError("metadata encryption failed: %s" % enc_meta.status)

        secret_obj = {"object_type": "PASSBOLT_SECRET_DATA", "password": password,
                      "description": description}
        enc_secret = self.gpg.encrypt(json.dumps(secret_obj),
                                      recipients=self.fingerprint, always_trust=True)
        if not enc_secret.ok:
            raise RuntimeError("secret encryption failed: %s" % enc_secret.status)

        payload = {"metadata": str(enc_meta), "metadata_key_id": metadata_key["id"],
                   "metadata_key_type": "shared_key",
                   "resource_type_id": RESOURCE_TYPE_PASSWORD_V5,
                   "secrets": [{"user_id": self.user_id, "data": str(enc_secret)}]}
        r = self.session.post(f"{self.base_url}/resources.json", json=payload,
                              headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("create_resource failed (HTTP %d): %s"
                               % (r.status_code, r.text[:300]))
        return r.json().get("body", {})

    def delete_resource(self, resource_id):
        """Delete a resource. Create and verify the replacement first."""
        self._check_auth()
        resource_id = _require_uuid(resource_id)
        r = self.session.delete(f"{self.base_url}/resources/{resource_id}.json",
                                headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("delete_resource failed (HTTP %d): %s"
                               % (r.status_code, r.text[:300]))
        return True

    # ── permissions: read, share, unshare ──

    def get_permissions(self, resource_id):
        """Permission rows of one resource, each with 'aro', 'aro_foreign_key',
        'type' and 'id'."""
        self._check_auth()
        resource_id = _require_uuid(resource_id)
        r = self.session.get(f"{self.base_url}/permissions/resource/{resource_id}.json",
                             params={"contain[user]": "1", "contain[group]": "1"})
        if r.status_code != 200:
            raise RuntimeError("get_permissions failed (HTTP %d)" % r.status_code)
        return r.json().get("body", []) or []

    def user_has_access(self, resource_id, user_id, at_least=PERM_READ):
        return any(p.get("aro") == "User" and p.get("aro_foreign_key") == user_id
                   and p.get("type", 0) >= at_least
                   for p in self.get_permissions(resource_id))

    def share_resource(self, resource_id, user, perm_type=PERM_OWNER):
        """Share one resource with a user.

        The secret must be re-encrypted to the recipient's key and sent along
        with the permission; a permission without a decryptable secret is an
        "invisible share" (200, but the recipient cannot see the resource).

        Resources with shared metadata (the kind create_resource() makes)
        share directly. A legacy v4 row (metadata_key_type NULL, what the
        Go CLI's create resource makes) shares too, once the server is
        bootstrapped. Resources with user_key metadata are refused — by the
        guard below and by the server (400 "Resource metadata key type is
        invalid"); migrate them first. See references/sharing.md.
        """
        resource_id = _require_uuid(resource_id)

        if perm_type not in PERM_NAMES:
            raise ValueError("perm_type must be 1 (Read), 7 (Update) or 15 (Owner)")
        target = self.resolve_user(user)
        uid = target["id"]
        if uid == self.user_id:
            raise RuntimeError("that user is the one this client logs in as")
        key_type = self.get_resource(resource_id).get("metadata_key_type")
        if key_type and key_type != "shared_key":
            raise RuntimeError(
                "resource %s uses %s metadata; the server refuses raw shares on it. "
                "See references/sharing.md." % (resource_id, key_type))
        fp = self.recipient_fingerprint(target)

        # Re-encrypt the secret exactly as it was decrypted.
        secret = self.get_secret(resource_id)
        enc = self.gpg.encrypt(json.dumps(secret), recipients=fp, always_trust=True)
        if not enc.ok:
            raise RuntimeError("encrypting the secret for the recipient failed: %s"
                               % enc.status)

        payload = {"permissions": [{"aro": "User", "aro_foreign_key": uid,
                                    "aco_foreign_key": resource_id, "type": perm_type}],
                   "secrets": [{"user_id": uid, "data": str(enc)}]}
        r = self.session.put(f"{self.base_url}/share/resource/{resource_id}.json",
                             json=payload, headers=self.csrf_headers())
        if r.status_code != 200:
            # ONE line, bounded well past the error entries: the already-shared
            # 400 carries permission_unique at ~315 chars, which a short cut
            # would hide mid-field.
            detail = " ".join(r.text.split())
            raise RuntimeError("share failed (HTTP %d): %s"
                               % (r.status_code, detail[:2000]))
        if not self.user_has_access(resource_id, uid):
            raise RuntimeError("share returned 200 but no permission row appeared")
        return perm_type

    def unshare_resource(self, resource_id, user):
        """Remove a user's access.

        There is no DELETE route for a permission. Access is removed by sending
        the share request again with the EXISTING permission row and
        "delete": true. Leaving a permission out of the payload does nothing.
        """
        resource_id = _require_uuid(resource_id)

        target = self.resolve_user(user)
        uid = target["id"]
        creator = self.get_resource(resource_id).get("created_by")
        if creator and creator == uid:
            raise RuntimeError(
                "refusing to unshare %s: that user created this resource, so the "
                "permission is their own, not a share to withdraw. To hand it "
                "over, share it to someone else first; otherwise delete the "
                "resource." % (target.get("username") or user))
        perm = next((p for p in self.get_permissions(resource_id)
                     if p.get("aro") == "User" and p.get("aro_foreign_key") == uid), None)
        if perm is None:
            return False  # already gone
        payload = {"permissions": [{"id": perm["id"], "aro": "User",
                                    "aco": "Resource", "aco_foreign_key": resource_id,
                                    "aro_foreign_key": uid, "type": perm["type"],
                                    "is_new": False, "delete": True}]}
        r = self.session.put(f"{self.base_url}/share/resource/{resource_id}.json",
                             json=payload, headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("unshare failed (HTTP %d): %s" % (r.status_code, r.text[:300]))
        if self.user_has_access(resource_id, uid):
            raise RuntimeError("unshare returned 200 but the permission is still there")
        return True

    def audit_access(self, user):
        """Which resources carry a permission row for a user directly, and which do
        not. Returns (shared, not_shared) lists of resource dicts. Every visible
        resource is checked. Access through a group is not counted: a resource in
        not_shared may still be readable by the user through a group."""
        target = self.resolve_user(user)
        uid = target["id"]
        resources = self.list_resources(decrypt_names=False)
        shared, not_shared = [], []
        for res in resources:
            try:
                has = self.user_has_access(res["id"], uid)
            except RuntimeError:
                has = None
            (shared if has else not_shared).append(res)
        return shared, not_shared

    # ── shared metadata key repair ──

    def metadata_private_key_rows(self):
        """The shared metadata key's private-key rows the server answers with
        to the logged-in account — normally only its own (dicts with
        metadata_key_id, user_id, data). The data is encrypted to the named
        user's key, not readable by the caller."""
        self._check_auth()
        r = self.session.get(f"{self.base_url}/metadata/keys.json",
                             params={"contain[metadata_private_keys]": "1"})
        if r.status_code != 200:
            raise RuntimeError("reading the metadata keys failed (HTTP %d)" % r.status_code)
        rows = []
        for key in r.json().get("body", []) or []:
            rows.extend(key.get("metadata_private_keys") or [])
        return rows

    def metadata_key_envelope_for(self, user, metadata_key_id=None):
        """Build the payload that gives a user a copy of the shared metadata
        private key, encrypted to the user's CURRENT key.

        For a recipient who cannot decrypt shared resources ("doesn't have the
        metadata private key"): either the share never minted a copy for them,
        or their copy is encrypted to an old key after a key rotation.

        Flow: call this, delete the recipient's stale rows in the server's
        metadata_private_keys table (see references/sharing.md), then POST the
        returned list to /metadata/keys/privates.json (post=True does that).
        """
        self._check_auth()
        target = self.resolve_user(user)
        fp = self.recipient_fingerprint(target)

        r = self.session.get(f"{self.base_url}/metadata/keys.json",
                             params={"contain[metadata_private_keys]": "1"})
        keys = r.json().get("body", []) or []
        key = next((k for k in keys
                    if metadata_key_id is None or k.get("id") == metadata_key_id), None)
        if key is None:
            raise RuntimeError("no shared metadata key%s on this server"
                               % ("" if metadata_key_id is None else " with that id"))
        mine = [row for row in key.get("metadata_private_keys", []) or []
                if row.get("user_id") == self.user_id]
        if not mine:
            raise RuntimeError("this account has no copy of the shared metadata "
                               "private key; a key holder must run this")
        # Decrypt my copy and re-encrypt the whole envelope unchanged.
        envelope = self.decrypt_pgp(mine[0]["data"])
        json.loads(envelope)  # must be JSON; fail here rather than after posting
        enc = self.gpg.encrypt(envelope, recipients=fp, always_trust=True)
        if not enc.ok:
            raise RuntimeError("encrypting the metadata key copy failed: %s" % enc.status)
        return [{"metadata_key_id": key["id"], "user_id": target["id"], "data": str(enc)}]

    def post_metadata_private_keys(self, payload):
        r = self.session.post(f"{self.base_url}/metadata/keys/privates.json", json=payload,
                              headers=self.csrf_headers())
        if r.status_code != 200:
            raise RuntimeError("posting the metadata key copy failed (HTTP %d): %s"
                               % (r.status_code, r.text[:300]))
        return r.json().get("body", {})


# ── command line ──

def _print_resource(res, show_secret=False):
    print("ID: %s" % res.get("id", "N/A"))
    print("  Name: %s" % (res.get("name") or "[encrypted: no session key; use the Go CLI]"))
    for field in ("username", "uri"):
        if res.get(field):
            print("  %s: %s" % (field.capitalize(), res[field]))
    if res.get("match_reason"):
        print("  Matched by: %s" % res["match_reason"])
    if show_secret and res.get("decrypted_secret"):
        sec = res["decrypted_secret"]
        print("  Password: %s" % sec.get("password", ""))
        if sec.get("description"):
            print("  Description: %s" % sec["description"])


def _check_secret(client, args):
    """Compare a stored password with an expected one in-process. Prints the
    result of the comparison only: neither password reaches the output."""
    if bool(args.expect_file) == bool(args.expect_stdin):
        raise SystemExit("error: give exactly one of --expect-file, --expect-stdin")
    if args.expect_stdin:
        expected = sys.stdin.buffer.read()
    else:
        with open(os.path.expanduser(args.expect_file), "rb") as fh:
            expected = fh.read()
    if not expected:
        raise SystemExit("error: the expected password you gave is empty (zero bytes)")
    stored = (client.get_resource_with_secret(args.resource_id).get("decrypted_secret") or {}).get("password", "")
    stored_bytes = stored.encode("utf-8", "surrogateescape")
    if stored_bytes == expected:
        print("match: the stored password equals the expected one (%d byte(s))" % len(expected))
        return
    print("NO MATCH: the stored password differs from the expected one "
          "(stored %d byte(s), expected %d byte(s))" % (len(stored_bytes), len(expected)))
    raise SystemExit(1)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="passbolt_api.py", add_help=True)
    sub = parser.add_subparsers(dest="cmd")
    p = sub.add_parser("me", help="who am I")
    p = sub.add_parser("list", help="list resources (names may be blank)")
    p = sub.add_parser("search", help="search names, usernames, URIs")
    p.add_argument("query")
    p = sub.add_parser("get", help="decrypt one resource (prints the password)")
    p.add_argument("resource_id")
    p = sub.add_parser(
        "check-secret",
        help="compare the stored password with one you hold, without printing either")
    p.add_argument("resource_id")
    p.add_argument("--expect-file", metavar="FILE",
                   help="a file holding the expected password (read whole, byte-exact)")
    p.add_argument("--expect-stdin", action="store_true",
                   help="read the expected password from stdin to EOF (byte-exact)")
    p = sub.add_parser("create", help="create a password resource (shared metadata)")
    p.add_argument("name")
    p.add_argument("password", nargs="?", default=None,
                   help="the password — better: --generate, or --password-file/--password-stdin "
                        "(an argument lands in shell history and the process list)")
    p.add_argument("--generate", action="store_true",
                   help="generate the password in-process and never print it")
    p.add_argument("--length", type=int, default=20, help="generated length (default 20)")
    p.add_argument("--password-file", help="read the password from this whole file, byte-exact (multi-line fine)")
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin to EOF, byte-exact (multi-line fine)")
    p.add_argument("--username", default="")
    p.add_argument("--uri", default="")
    p.add_argument("--description", "--desc", dest="description", default="")
    p = sub.add_parser("delete", help="delete a resource")
    p.add_argument("resource_id")
    sub.add_parser("users", help="list users")
    sub.add_parser("list-groups", help="list groups")
    sub.add_parser("list-folders", help="list folders")
    p = sub.add_parser("folder-perms", help="permissions of a folder")
    p.add_argument("folder_id")
    p = sub.add_parser("permissions", help="permission rows of a resource")
    p.add_argument("resource_id")
    p = sub.add_parser("group-members", help="members of a group (managers marked)")
    p.add_argument("group_id")
    p = sub.add_parser("create-group", help="create a group (acting account as manager)")
    p.add_argument("name")
    p = sub.add_parser("group-add", help="add a member (id, username or email) to a group")
    p.add_argument("group_id")
    p.add_argument("user")
    p.add_argument("--manager", "-m", action="store_true",
                   help="add the member as a manager of the group")
    p = sub.add_parser("group-remove", help="remove a member (id, username or email)")
    p.add_argument("group_id")
    p.add_argument("user")
    sub.add_parser("import-key", help="import PASSBOLT_KEY_FILE into the keyring")
    args = parser.parse_args(argv)

    if not args.cmd:
        parser.print_help()
        return 2
    try:
        load_config()
        if args.cmd == "import-key":
            client = PassboltClient()
            client.import_key()
            print("key %s is in the keyring" % client.fingerprint)
            return 0

        client = PassboltClient()
        if not client.key_is_present():
            print("the key %s is not in the GPG keyring. Run "
                  "'passbolt_api.py import-key' first (or gpg --import <key file>)."
                  % client.fingerprint, file=sys.stderr)
            return 1
        client.login()
    except (ConfigError, RuntimeError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    try:
        return _dispatch(client, args)
    except (ConfigError, RuntimeError, OSError) as exc:
        # Every command failure prints ONE line and exits 1 — never a traceback.
        print("error: %s" % exc, file=sys.stderr)
        return 1


def generate_password(length=20):
    """A password from an alphabet that is inert on its own: letters, digits
    and - _ . + : @ , — no quotes, backslash, dollar, percent, space, angle
    brackets or the shell's active symbols (& ( ) * ! ^ ~), so the value is
    as safe unquoted as a value can be and breaks neither YAML nor URLs."""
    import secrets, string
    if length < 12:
        raise RuntimeError("refusing to generate a password shorter than 12 characters")
    classes = [string.ascii_lowercase, string.ascii_uppercase,
               string.digits, "-_.+:@,"]
    pool = "".join(classes)
    chars = [secrets.choice(c) for c in classes]          # one of each class
    chars += [secrets.choice(pool) for _ in range(length - len(classes))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _password_for_create(args):
    """Exactly one source for the password of a new credential, stored
    byte-exact: stdin is read to EOF, a file whole — newlines included,
    nothing stripped."""
    sources = [s for s, on in (("argument", args.password is not None),
                              ("--generate", args.generate),
                              ("--password-file", bool(args.password_file)),
                              ("--password-stdin", args.password_stdin)) if on]
    if len(sources) != 1:
        raise RuntimeError("give exactly ONE password source to create: "
                           "--generate, --password-file, --password-stdin, "
                           "or a plain argument (got: %s)" % (", ".join(sources) or "none"))
    if args.generate:
        return generate_password(args.length), "generated in-process (%d characters)" % args.length
    if args.password_file or args.password_stdin:
        path = args.password_file
        if path:
            with open(os.path.expanduser(path), "rb") as fh:
                raw = fh.read()
            how = "file %s" % path
        else:
            raw = sys.stdin.buffer.read()
            how = "stdin"
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            # Sources are read whole as UTF-8 text and stored byte-exact;
            # anything else is an input error, and must be a one-line error
            # like every other command failure, never a traceback.
            raise RuntimeError(
                "%s is not UTF-8 text; this client stores passwords as "
                "text, so a binary password cannot be stored through it"
                % (("--password-file %s" % path) if path else "--password-stdin")
            ) from None
        if value:
            return value, how
    if args.password:
        return args.password, "argument"
    raise RuntimeError("the password source you gave was empty")


def _require_uuid(value, what="resource id"):
    """A Passbolt id is a UUID. Anything else (empty, a name, a short
    reference) sent to the API comes back as a list or a 404 and used to
    surface as a traceback."""
    if not re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
                       value or ""):
        raise RuntimeError("%s must be a full UUID, got %r — resolve it with "
                           "`list` or `search` first" % (what, value))
    return value.lower()


def _dispatch(client, args):
    if args.cmd == "me":
        me = client.get_current_user()
        print("User: %s (id %s)" % (me.get("username", "?"), me.get("id", "?")))
        print("Fingerprint: %s" % client.fingerprint)
    elif args.cmd == "list":
        resources = client.list_resources()
        print("%d resource(s):" % len(resources))
        for res in resources:
            print()
            _print_resource(res)
    elif args.cmd == "search":
        results = client.search_resources(args.query)
        print("%d match(es) for %r:" % (len(results), args.query))
        for res in results:
            print()
            _print_resource(res)
    elif args.cmd == "get":
        _print_resource(client.get_resource_with_secret(args.resource_id), show_secret=True)
    elif args.cmd == "check-secret":
        _check_secret(client, args)
    elif args.cmd == "create":
        password, how = _password_for_create(args)
        res = client.create_resource(args.name, password, username=args.username,
                                     uri=args.uri, description=args.description)
        password = None
        # stdout stays exactly "Created. ID: <uuid>"; the note goes to stderr
        if how != "argument":
            print("Password source: %s (not printed, not on the command line)." % how,
                  file=sys.stderr)
        print("Created. ID: %s" % res.get("id"))
    elif args.cmd == "delete":
        client.delete_resource(args.resource_id)
        print("Deleted %s" % args.resource_id)
    elif args.cmd == "users":
        for u in client.list_users():
            print("  %s - %s (%s)" % (u.get("username", "?"), u.get("id", "?"),
                                     u.get("email", "")))
    elif args.cmd == "list-groups":
        for g in client.list_groups():
            print("  %s - %s" % (g.get("name", "?"), g.get("id", "?")))
    elif args.cmd == "list-folders":
        r = client.session.get(f"{client.base_url}/folders.json")
        if r.status_code != 200:
            raise RuntimeError("list-folders failed (HTTP %d)" % r.status_code)
        for f in (r.json().get("body", []) or []):
            print("  %s - %s (parent: %s)" % (f.get("name", "?"), f.get("id", "?"),
                                              f.get("folder_parent_id") or "root"))
    elif args.cmd == "folder-perms":
        args.folder_id = _require_uuid(args.folder_id, "folder id")
        r = client.session.get(f"{client.base_url}/folders/{args.folder_id}.json",
                               params={"contain[permission]": "1",
                                       "contain[permissions.user.profile]": "1",
                                       "contain[permissions.group]": "1"})
        if r.status_code != 200:
            raise RuntimeError("folder-perms failed (HTTP %d)" % r.status_code)
        folder = r.json()["body"]
        print("Folder: %s" % folder.get("name", "?"))
        for perm in folder.get("permissions", []) or []:
            ptype = PERM_NAMES.get(perm.get("type"), perm.get("type"))
            who = ((perm.get("user") or {}).get("username")
                   or (perm.get("group") or {}).get("name") or "?")
            print("  %s: %s -> %s (perm id %s)" % (perm.get("aro"), who, ptype,
                                                  perm.get("id")))
    elif args.cmd == "permissions":
        for perm in client.get_permissions(args.resource_id):
            ptype = PERM_NAMES.get(perm.get("type"), perm.get("type"))
            who = ((perm.get("user") or {}).get("username")
                   or (perm.get("group") or {}).get("name")
                   or perm.get("aro_foreign_key") or "?")
            print("  %s: %s -> %s (perm id %s)" % (perm.get("aro"), who, ptype,
                                                   perm.get("id")))
    elif args.cmd == "group-members":
        group = client.get_group(_require_uuid(args.group_id, "group id"))
        print("Group: %s" % group.get("name", "?"))
        for member in group.get("groups_users", []) or []:
            who = ((member.get("user") or {}).get("username")
                   or member.get("user_id") or "?")
            print("  %s%s" % (who, " (manager)" if member.get("is_admin") else ""))
    elif args.cmd == "create-group":
        group = client.create_group(args.name)
        print("Created group. ID: %s" % group.get("id"))
    elif args.cmd == "group-add":
        username, sent = client.group_add(args.group_id, args.user, manager=args.manager)
        if sent:
            print("Re-encrypted %d resource secret(s) for the new member." % sent,
                  file=sys.stderr)
        print("Added %s to group %s (%s)" % (username, args.group_id,
                                             "manager" if args.manager else "member"))
    elif args.cmd == "group-remove":
        username = client.group_remove(args.group_id, args.user)
        print("Removed %s from group %s" % (username, args.group_id))
    return 0


if __name__ == "__main__":
    sys.exit(main())

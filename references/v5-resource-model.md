# The v5 resource model

How a resource is stored on a Passbolt v5 server, and the JSON shapes the raw
API expects. Examples use placeholders only.

## Two encrypted layers

**Metadata** (name, username, URIs) is encrypted once, to the server's
**shared metadata key**, and travels as the resource's `metadata` field. The
envelope inside:

```json
{
  "object_type": "PASSBOLT_RESOURCE_METADATA",
  "name": "Service login",
  "username": "svc-user",
  "uris": ["https://service.example.com"],
  "resource_type_id": "dd1f723d-0d1e-513f-8218-4055dc0530d0"
}
```

- `object_type` and `resource_type_id` are both required. A client silently
  hides a resource whose metadata lacks `resource_type_id`, even though the
  server accepts it.
- `resource_type_id` for "password and description (v5)" is the same on every
  Passbolt installation: `dd1f723d-0d1e-513f-8218-4055dc0530d0`.

**Secrets** (password, description) are encrypted once per user who has
access, to that user's own OpenPGP key, and travel as the `secrets` list. The
envelope:

```json
{
  "object_type": "PASSBOLT_SECRET_DATA",
  "password": "<the password>",
  "description": "<free text; the description lives here, not in metadata>"
}
```

Anything stored next to a password, such as a TOTP seed, goes in
`description`. Generate the current code with a TOTP library:

```python
import pyotp   # pip install pyotp, only needed for this
totp = pyotp.TOTP("<BASE32SEED>")
code = totp.now()
```

The seed must be valid base32, the standard shape being whole 8-character
base32 groups (16 or 32 characters; `pyotp.random_base32()` returns a valid
32-character one). Nothing here validates it first: a malformed seed
surfaces pyotp's raw exception at first use — at the `pyotp.TOTP(...)` call
itself, before any `totp.now()` — which one depends on the malformation: a
pad-misaligned seed answers `Error: Incorrect padding`, an invalid character
answers `Error: Non-base32 digit found`, and a seed that decodes to fewer
than 80 bits answers `ValueError: Secrets must be at least 80 bits after
decoding`.

## Shared metadata and personal metadata

| `metadata_key_type` | Created by | Shareable through the raw share call |
|---|---|---|
| `shared_key` | the browser extension, or `passbolt_api.py create` | yes |
| `user_key` | older CLI/client flows on v5 servers | no: the server answers 400 "Resource metadata key type is invalid" |
| *(`metadata_key_type` and `metadata` both NULL; name/username/uri in the legacy columns; `resource_type_id` is the v4 type `a28a04cd-…`)* | the Go CLI's `create resource` on CE 5.18 | raw share: 200 once the server is bootstrapped, `400 Could not validate resource data.` before; the Go CLI's own `share resource`: yes in both states |

Which shape your Go CLI produces depends on the server version, and how a
shape shares on the bootstrap state: probe `metadata_key_type`, the
`metadata` column and the bootstrap before predicting. Create resources that
must be shareable by construction with `passbolt_api.py create`.

Personal metadata (`user_key`) is not permanent: the official client
libraries migrate it to shared metadata in place on share, and the resource
keeps its id and history. Create new resources with shared metadata from the
start.

## Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/auth/login.json` | POST | two-stage OpenPGP login |
| `/users/me.json` | GET | the logged-in user |
| `/users/{id}.json?contain[gpgkey]=1` | GET | a user and their current public key |
| `/resources.json` | GET | list resources (also sets the CSRF cookie) |
| `/resources/{id}.json` | GET, DELETE | read one resource; delete it |
| `/resources.json` | POST | create a resource |
| `/resources/{id}.json` | PUT | update a resource |
| `/secrets/resource/{id}.json` | GET | this user's encrypted secret for a resource |
| `/permissions/resource/{id}.json` | GET | permission rows of a resource |
| `/share/resource/{id}.json` | PUT | add or remove permissions, with encrypted secrets |
| `/metadata/keys.json` | GET | the shared metadata key, with the caller's private copy when asked |
| `/metadata/keys/privates.json` | POST | store a user's copy of the shared metadata private key |
| `/metadata/session-keys.json` | GET | per-resource session keys, encrypted to the caller |

## Creating a resource (shared metadata)

The server refuses a create that names several users' secrets: create with
the owner's secret only, share afterwards. The example imports
`scripts/passbolt_api.py`, so run it with that directory importable —
from the client skill's folder: `PYTHONPATH=scripts`, with the client's
virtual-environment interpreter (`references/client-setup.md`).

```python
import json, subprocess, gnupg
from passbolt_api import PassboltClient, load_config

load_config()  # fills the PASSBOLT_* env from ~/.config/hermes-passbolt/env; real environment variables override the file
c = PassboltClient(); c.login()
g = c.gpg
h = c.csrf_headers()

meta_key = c.session.get(f"{c.base_url}/metadata/keys.json").json()["body"][0]
meta_fp = g.import_keys(meta_key["armored_key"]).fingerprints[0]

meta = {"object_type": "PASSBOLT_RESOURCE_METADATA", "name": "Service login",
        "username": "svc-user", "uris": ["https://service.example.com"],
        "resource_type_id": "dd1f723d-0d1e-513f-8218-4055dc0530d0"}
enc_meta = g.encrypt(json.dumps(meta), recipients=meta_fp, always_trust=True)

secret = {"object_type": "PASSBOLT_SECRET_DATA", "password": "<the password>",
          "description": "notes"}
enc_secret = g.encrypt(json.dumps(secret), recipients=c.fingerprint, always_trust=True)

payload = {"metadata": str(enc_meta), "metadata_key_id": meta_key["id"],
           "metadata_key_type": "shared_key",
           "resource_type_id": "dd1f723d-0d1e-513f-8218-4055dc0530d0",
           "secrets": [{"user_id": c.user_id, "data": str(enc_secret)}]}
r = c.session.post(f"{c.base_url}/resources.json", json=payload, headers=h)
assert r.status_code == 200, r.text[:300]
```

`scripts/passbolt_api.py create` does exactly this.

## Reading a resource back

1. `GET /resources/{id}.json` gives the encrypted metadata.
2. Find the resource's session key in `GET /metadata/session-keys.json`. Each
   entry is an OpenPGP message in the row's **`data`** field (not
   `armored_key`) that decrypts, with your key, to JSON
   `{"object_type", "session_keys": [...]}`; each item is
   `{foreign_id, foreign_model, modified, session_key}` — the key field is
   **`session_key`** (not `key`). Match `foreign_id` to the resource id.
3. Decrypt the metadata with that session key:

   ```bash
   SESSION_KEY=...   # the item's session_key value from step 2 above
   gpg --batch --yes --pinentry-mode loopback \
       --override-session-key "$SESSION_KEY" --decrypt metadata.pgp
   ```

   GPG exits non-zero when the message carries a signature from an untrusted
   key (the metadata signing key); the decrypted JSON is still written to
   stdout — use it and ignore the exit status.
4. `GET /secrets/resource/{id}.json` gives your encrypted secret; decrypt it
   with your key.

Resources without a session key for this account come back with an empty
name: normal for a resource this account created through the raw API, and for
a shared resource whose session key was never delivered. Use the Go CLI or
the UUID. One `passbolt list resource` run as this account fetches the
session keys (`Saved N session keys…`), and the names decrypt in the Python
client after that (`SKILL.md`, Tools).

## Updating a resource

`PUT /resources/{id}.json` replaces. Send:

- the full metadata envelope, encrypted to the shared metadata key, as above;
- `metadata_key_id` and `metadata_key_type`;
- `resource_type_id` at the top level as well as inside the envelope;
- `secrets[]` re-encrypted for every user who has access: read the current
  permission list from `/permissions/resource/{id}.json` and give each user,
  yourself included, its own encrypted secret. Each holder's key comes from
  `GET /users/{id}.json?contain[gpgkey]=1`; import it and encrypt that
  holder's secret to the imported key's fingerprint, as the create example
  does for the metadata and the owner. Encrypting to key material instead of
  a fingerprint, or skipping a holder's key import, fails the PUT with
  `400 Could not validate resource data.` naming `secrets[0].data._empty`.

Read the current secret and description first and write them back unchanged,
except for the field being changed. Rebuild the metadata envelope from the
resource's current encrypted metadata, not from memory: decrypt it first
(see "Reading a resource back" above) and carry its `username` and `uris`
into the new envelope unchanged. An envelope that leaves them out is
accepted — the PUT answers 200 with no error — and the resource is then
stored with an empty username and no URIs: those fields are lost silently.
After the update the Python client shows the placeholder name in place of
the name until one `passbolt list resource` run as the account that made
the change, as after a create.

## Deleting a resource

```python
r = c.session.delete(f"{c.base_url}/resources/{id}.json", headers=c.csrf_headers())
```

A 403 means the CSRF token was missing or expired. Confirm with a follow-up
GET: it must return 404.

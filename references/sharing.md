# Sharing

How access to a resource is given, checked and taken back. Permission types:
**15 Owner**, **7 Update**, **1 Read**.

The short form is `scripts/passbolt_share.py`; this page covers its behaviour
and the cases it does not.

## What a working share needs

Three things, or the recipient sees nothing or cannot read:

1. A permission row for the user on the resource.
2. The resource's secret encrypted to the user's **current** public key.
3. For a resource with shared metadata, the user's copy of the shared metadata
   private key, also encrypted to their current key.

```bash
~/.venvs/passbolt/bin/python scripts/passbolt_share.py resolve <user>            # id, name, current key
~/.venvs/passbolt/bin/python scripts/passbolt_share.py share --user <user> --type 15 <resource-id>   # more than one id: space-separated
```

The script reads the secret, re-encrypts it to the recipient's key as
decrypted, sends it with the permission, then checks the permission row
exists. Share type 15 ("Owner") only when the recipient must reshare;
1 ("Read") is enough for most automation. Delete is not owner-only on CE
5.18: a type-7 ("Update") holder can delete the resource, with either
client, so give 7 only where deletion by that user is acceptable.

Wire form of a share:

```json
PUT /share/resource/<resource-id>.json
{
  "permissions": [
    {"aro": "User", "aro_foreign_key": "<user-id>",
     "aco_foreign_key": "<resource-id>", "type": 15}
  ],
  "secrets": [
    {"user_id": "<user-id>", "data": "<secret, encrypted to the user's key>"}
  ]
}
```

- `aro_foreign_key` must be present (it is the id of the user or group being
  shared with). Without it the server answers 400 "Could not validate resource
  data.", and the body's `permissions[0].aro_foreign_key._empty` field says "The
  identifier of the access request object should not be empty."
- A payload with a permission but no secret is refused (400, body field
  `secrets.secrets_provided`: "The secrets of all the users having access to the
  resource are required."); a server that accepts it leaves an invisible share.

## When the raw share call refuses

A refusal depends on the resource's metadata shape and the server state, so
probe before assuming a resource cannot be shared
(`references/v5-resource-model.md` has the shapes):

- **Legacy v4 (metadata NULL)** — what the Go CLI's `create resource` makes
  on CE 5.18. `passbolt_share.py share` works on it once the server is
  bootstrapped (`../passbolt-server/server/README.md`); before that it answers `400 Could not
  validate resource data.`. The Go CLI's own `passbolt share resource --id
  <full-uuid> --user <uuid> --type 15` works either way; a repeat run prints
  `Error: sharing Resource: … permission … is already Type 15` and exits 1:
  already shared.
- **`user_key` (v5, per-user metadata)** — two ways forward:

**Migrate in place** with the official client library (the Go SDK behind the
CLI): sharing through it moves the resource to shared metadata and keeps its
id and history. When it asks whether to trust a metadata key, accept only
your server's metadata key fingerprint, compared case-insensitively; any
other key defeats the check.

**Or create a replacement**: create a new resource with shared metadata
(`passbolt_api.py create`), copy the secret over, share the new one, verify,
then delete the old resource.

## Sharing many resources

1. List every resource id: `passbolt list resource -j` or
   `passbolt_api.py list`; check it is not empty first. A `-j` run that also
   saves session keys prints `Saved N session keys to server` on stderr after
   the array — a merged capture (`2>&1`) then breaks `json.load` with
   `Extra data`: keep stderr separate (`2>/dev/null`) or run a plain
   `passbolt list resource` once first, so the `-j` run has nothing left to
   save.
2. Share each id with `passbolt_share.py share`; a failing id is reported
   and the run continues. A re-run over ids the user already has a row for
   is refused with `400 Could not validate resource data.`, whose body names
   an existing permission under `permission_unique` ("A permission already
   exists for the given access control object and access request object.").
   That refusal is how an already-shared id looks, not a server problem —
   an id with no row yet still shares on the same server. Treat a refused id
   as done (the audit below proves it) and only `unshare` + share again when
   its type must change. A server that refuses every share is not
   bootstrapped ("When the raw share call refuses" above). Both refusals
   presuppose the actor may reshare at all: the actor's own permission row
   gates the call first, and a holder without type 15 answers 403 "You are
   not authorized to share this resource." before the recipient check — even
   for a recipient who already holds a row — so the 400 above is a type-15
   holder's already-shared reply.
3. Audit:

   ```bash
   ~/.venvs/passbolt/bin/python scripts/passbolt_share.py audit --user <user>
   ```

   Confirm shared plus not-shared equals the number of resources the acting
   account sees (the audit header's `X of N` is exactly that count; the
   same rows `passbolt list resource` prints): a sweep that silently
   skipped ids still prints a clean summary, so the arithmetic is the proof.

Folders do not pass permissions to the resources inside them: every resource
must still be shared on its own.

## Taking access back

There is no route for deleting a permission: send the share call again with
the user's **existing** permission row, marked for deletion:

```json
PUT /share/resource/<resource-id>.json
{
  "permissions": [
    {"id": "<existing permission id>", "aro": "User", "aco": "Resource",
     "aco_foreign_key": "<resource-id>", "aro_foreign_key": "<user-id>",
     "type": 15, "is_new": false, "delete": true}
  ]
}
```

Leaving a permission out changes nothing: withdrawal removes only the rows
it names — every other row on the resource, and each of those holders' own
secret, stay untouched, so a recipient of an earlier share keeps reading
through their own row once someone else is unshared. Check afterwards
that the user has no row left and the other holders are intact:
`passbolt_api.py permissions <resource-id>` prints the rows.

```bash
~/.venvs/passbolt/bin/python scripts/passbolt_share.py unshare --user <user> <resource-id>   # more than one id: space-separated
```

`unshare` refuses to withdraw a user's own resource (one they created):
"that user created this resource, so the permission is their own, not a
share to withdraw". That refusal is the script's guard, not a server rule
— the server does not protect the creator's row: the same
`delete: true` payload sent raw by a type-15 holder removes even the
creator's row and answers 200 (the guard only fires where the caller can
even see the resource; a private one invisible to the caller fails with
that read's 404 instead). The guard runs before any request, so it fires
whatever the caller's own row holds: a type-15 sharer asking for the
creator's row gets the same refusal, and the server's type gate never runs
for that row. The creator's row therefore leaves only with the creator — a
creator who keeps their account keeps their row. To end a creator's access
while the resource stays alive for its other holders: share it to its next
holder as type 15, then delete the creator's account, whose own permission
rows are purged with it (`../passbolt-server/server/admin.md`, "Users").
Do not send the raw payload to break the guard: give up
ownership the documented way — share it to its next holder first, or
delete it (`SKILL.md`, "Withdraw").

## Sharing with a group

`passbolt_share.py` handles user rows only, in both directions. Share **to**
a group with the Go CLI
(`passbolt share resource --id <resource-id> --group <group-id> --type 1`;
silent on success, so check the exit status); `unshare` cannot do it: it
only matches permission rows with `"aro": "User"` and resolves its `--user`
argument against users, so it fails on a group with `no user matches
'<group-name>'`. Taking group access back is the same idea, again with no
`passbolt_share.py` form: send the group's existing permission row, marked
for deletion, with `"aro": "Group"`:

```json
PUT /share/resource/<resource-id>.json
{
  "permissions": [
    {"id": "<existing permission id>", "aro": "Group", "aco": "Resource",
     "aco_foreign_key": "<resource-id>", "aro_foreign_key": "<group-id>",
     "type": <the row's type>, "is_new": false, "delete": true}
  ]
}
```

The group's members lose access; every other row is untouched. Groups are
created and maintained with `passbolt_api.py`: `create-group <name>` makes
the acting account the group's manager (on CE 5.18 group creation is an
admin operation: a non-admin's create-group answers a bare HTTP 403),
`group-add <group-id> <user>
[--manager]` adds a member (id, username or email; it re-encrypts the
secrets of the resources the group holds that the member has no row on), and
`[--manager]` gives that role to the member being ADDED — it cannot change
the role of a member who is already in the group (that answers
`error: the user is already member of this group`, exit 1); promote an
existing member with the Go CLI's
`passbolt update group --id <group-id> --manager <user-id>`
(`references/client-quirks.md`, "Groups"),
`group-remove <group-id> <user>` takes a member out, `group-members <group-id>` reads the rows back. A 400 `Could not validate group data.` on `group-add`, with nothing changed, was seen when the group holds a resource at update permission (type 7) and the member still carries a secret row for it from a share that was withdrawn; the same call succeeds when the group holds that resource at read (type 1), or the member has no leftover row. The Go CLI's own membership flags work
the same way (`references/client-quirks.md`, "Groups" carries every form
and error string). The group is deleted with the Go CLI: `passbolt delete
group --id <group-id> -y` — a group MANAGER may run it too, not only an
admin (exit 0, silent on success). Deleting a group is
itself a withdrawal: the group's permission rows on resources go with it —
the members lose access, and the resource survives for its other rows.

## Four refusals a share or an update meets

- **The recipient is the account this client signs in as.** `passbolt_share.py
  share` answers `that user is the one this client logs in as` in one line and
  exits 1. Nothing needs sharing with the account that made it.
- **The signed-in account holds no permission row for the resource.** The
  server answers 404 as if the resource did not exist: the Go CLI prints
  `API error (code 404): The resource does not exist.`, the Python client
  `get_resource failed: HTTP 404`. Check the id, then which account holds a
  row.
- **The recipient already holds a row.** The refusal's distinguishing entry
  is nested: `body.permissions[0].aco_foreign_key.permission_unique`, not a
  field beside them, and it reads "A permission already exists for the given
  access control object and access request object.".
- **The resource is held with Read only (type 1) and is being updated.**
  403 `You are not allowed to update this resource.` A holder of type 7
  (Update) changes it, and can also delete it (see "What a working share
  needs"). A type-1 holder's DELETE is refused with 403 `You do not have
  the permission to delete this resource.` — the same message from both
  clients. This refusal comes for a complete body only. An incomplete
  body is refused as well: 400 `Could not validate resource data.` when
  the owner sends it. A holder without update rights gets the 403 above
  first, whatever the body holds.

## When a recipient cannot decrypt

Symptom A: the client says the user does not have the metadata private key.
Symptom B: the Python client lists resources with no names. Different
mechanisms:

- **A** is the `metadata_private_keys` row, the user's copy of the shared
  metadata private key: missing, or encrypted to an old key after a key
  change. Sharing a resource does not create that copy.
- **B** is session keys: the Python client decrypts each name with a cached
  session key. With the row present but no session key the Python client shows a
  placeholder in place of each name; a
  client that already holds session keys keeps its names even after the row
  is deleted. One `passbolt list resource` run as that account fetches them
  (`Saved N session keys…`); signing in again does not, and
  `passbolt share resource` fetches nothing.

Repair for symptom A, run by someone who holds a current copy:

```bash
~/.venvs/passbolt/bin/python scripts/passbolt_share.py fix-metadata-key --user <user> --out repaired.json
```

This writes a fresh copy of the shared metadata private key, encrypted to the
recipient's current key. Then:

1. On the server, remove the recipient's stale rows for that key from the
   `metadata_private_keys` table (`../passbolt-server/server/admin.md` shows how to reach the
   database):

   ```sql
   SELECT id, metadata_key_id, user_id FROM metadata_private_keys WHERE user_id = '<user-id>';
   DELETE FROM metadata_private_keys WHERE user_id = '<user-id>' AND metadata_key_id = '<metadata-key-id>';
   ```

   Look before deleting: the rows listed must belong to the recipient.
2. Post the new copy:

   ```bash
   ~/.venvs/passbolt/bin/python scripts/passbolt_share.py fix-metadata-key --user <user> --post
   ```

3. The recipient signs in again, then runs `passbolt list resource` as
   their own account so the Python client's names come back too (symptom B).

To see which key a stored copy was encrypted to, run `gpg --list-packets` on
the row's data. An encrypted packet is addressed to an encryption subkey, so
its key id is one of the recipient's current key ids — primary or subkey:
check both with `gpg --list-keys --with-subkey-fingerprints <fingerprint>`
instead of expecting the primary fingerprint's own key id.

## After any bulk run

Remove what the run left behind: decrypted key copies, passphrase files,
credential dumps, helper scripts, including anything in `/dev/shm` and in the
process's `$TMPDIR` — `mktemp` and `tempfile` honour `$TMPDIR`, not
`/dev/shm`. List both afterwards and confirm they are empty:

```bash
ls -A /dev/shm
ls -A "${TMPDIR:-/tmp}"
```

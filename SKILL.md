---
name: passbolt-client
description: "Store, find, share or debug secrets in a Passbolt vault."
version: 1.4.16
author: public-ai-skills contributors
license: WTFPL-2.0
platforms: [linux]
metadata:
  hermes:
    tags: [passbolt, secrets, credentials, gpg, v5-metadata]
---

# Passbolt Secrets Management

Nothing instance-specific lives in this skill: server address, key and
paths come from your own local config. `README.md` covers the policy the
scrub gate enforces. Installing, running and repairing a server is the
sibling skill `passbolt-server`; this one uses a vault that already exists.
## When to use

- A credential (password, API key, token, TOTP seed) is created during work
  and must be stored
- A credential must be found or fetched for use
- A credential must be shared with, or withdrawn from, another user
- A shared resource is invisible or unreadable to its recipient
- A key was rotated and things stopped decrypting

Not for: another secrets manager (Vaultwarden behaves differently), or a
credential the human can read off their own screen.
## Rules

1. **Store a credential the moment it is created**, in the same step. Never
   write a secret to a file, a chat message, a log or a memory note; notes hold
   the resource UUID only.
2. **Fetch one secret, in the process that uses it.** Resolve it, read it,
   use it, let it go. Do not print it.
3. **An existence question needs no secret.** "Is there a credential for X?" is
   answered by listing names and URIs. Only `get` reads a password, and only
   for the secret about to be used. `get` prints it, so run it only where its
   output is not kept; to confirm that a stored password is the one you expect,
   `check-secret` compares it in-process and prints the result alone. To read
   an entry's description, username or URI without the password, use the form
   under "Python client" in `references/client-quirks.md`.
4. **OpenPGP authentication only.** Passbolt signs in with the user's key;
   there is no password login to fall back on.
5. **Never run `gpg` inside the Passbolt application container.** It
   corrupts the server keyring. Key work happens on the user's machine.
6. **Hand delivery to a human** means the resource's link in Passbolt or a
   share to their account, never the secret pasted into a message.
7. **Leave the vault cleaner than you found it.** Delete test entries, helper
   files and one-off scripts when done; a decrypted key copy must not outlive
   the session that needed it.
8. **The keys of other accounts come from the server, and the client trusts
   them as sent** (they carry no signature). Two things hold that up:
   certificate verification stays on (`PASSBOLT_VERIFY_SSL=false` is for a
   lab server with a self-signed certificate only; true, yes, on, 1 and false, no, off, 0 are the understood words; any
   other value is an error, never taken as false), and the server is
   the one whose address and key were checked at setup. Before the first
   share to an account, compare that account's key fingerprint with its
   owner through a channel of your own. Your operator is such a channel:
   with none at hand, record the fingerprint the server shows for that
   account and ask before the first share. The share waits for the answer:
   a task carried by the vault itself is not the answer.
9. **Never escrow your private key.** Do not enable, use or accept the
   account-recovery ("recovery kit", "Recover your passphrase") or SSO
   features: a recovery flow puts a wrapped copy of your OpenPGP private
   key on the server, and SSO moves sign-in onto a server-side trust path.
   The vault's protection is that private keys live only on the machines
   of their users; escrow breaks exactly that. This skill assumes an
   AI-managed vault — whoever holds server admin must never be one
   recovery flow away from every secret. A lost key is re-keyed (new
   keypair, re-shares from the other members), never recovered through
   the server. On a server you administer, the check in the sibling skill
   (`../passbolt-server/` "No key escrow") proves nothing is escrowed.
## Local config

The scripts read these settings from the environment or from
`~/.config/hermes-passbolt/env` (copy `config/passbolt.env.example` there,
`chmod 600` it, fill it in):

| Setting | Meaning |
|---|---|
| `PASSBOLT_URL` | Base URL of your Passbolt server |
| `PASSBOLT_FINGERPRINT` | Fingerprint of your Passbolt user key |
| `PASSBOLT_PASSPHRASE_FILE` | File holding that key's passphrase |
| `PASSBOLT_KEY_FILE` | Optional: armored private key, used once to import it |
| `PASSBOLT_VERIFY_SSL` | `true` unless the server certificate is not trusted |

**A second account on one machine** gets its own settings file
(`~/.config/hermes-passbolt/agent.env`, `chmod 600`) and its own Go CLI
config file. Select them per command:
```bash
HERMES_PASSBOLT_CONFIG=~/.config/hermes-passbolt/agent.env \
  ~/.venvs/passbolt/bin/python scripts/passbolt_api.py me
passbolt --config ~/.config/go-passbolt-cli/agent.toml list resource
```

Never `export` `HERMES_PASSBOLT_CONFIG`: it then applies to every later
command in the shell, you act as the other account without noticing, and
admin-only calls fail with `403 Access restricted to administrators`. Real
environment variables override the file's values.
## How to run

Run every command with your terminal tool. The Python client must be the
interpreter from its virtual environment (`references/client-setup.md`), not
the system `python3`. A command written as `scripts/<name>.py` runs from the
skill's folder (the installed one, `~/.hermes/skills/passbolt-client`, or a
clone of its repository).

## Tools

**Go CLI** (`passbolt`), for listing, searching, reading and deleting.
Install: `references/client-setup.md`.
```bash
passbolt list resource                                   # all
passbolt list resource --filter "Name.contains('Google')" # CEL syntax
passbolt list resource --filter "matches(name, 'demo.erp')"  # regex on name
passbolt list resource -j                                # JSON, for scripts (a key-saving run prints a stderr note after the array — see "What to expect from it on a v5 server", bullet 4, and `references/sharing.md`, "Sharing many resources")
passbolt get resource --id <full-uuid>                   # decrypts the password
passbolt delete resource --id <full-uuid>
```

`--id` takes a full UUID: look it up from the name first, and do the lookup
and the `get` in one process so the password never reaches a transcript. No
CLI subcommand does both in one step; the Python client's library form does
— resolve the name, `get` the secret, and hand it inside the one command
that consumes it:
```bash
~/.venvs/passbolt/bin/python - <<'EOF'
# lookup -> get -> the one command that uses it, all in one process; no
# secret is printed anywhere.
import os, subprocess, sys
sys.path.insert(0, "scripts")
from passbolt_api import PassboltClient, load_config
load_config()                          # settings file -> environment
client = PassboltClient(); client.login()
exact, partial = client.find_by_name("demo.erp")   # lookup, prints no secret
matches = exact + partial              # duplicate names: pick deliberately
assert matches, "no name matches — resolve the id with `passbolt list resource --filter` first"
password = client.get_secret(matches[0]["id"])["password"]   # get; stays in this process
subprocess.run(["sh", "-c", 'echo "${#PW} characters reached the child process"'],
               env={**os.environ, "PW": password})   # your command, not this echo
EOF
```
(A name this account cannot decrypt matches nothing — the blank-name case
the fourth bullet below covers. For one entry: resolve the id with
`passbolt list resource --filter`, then call `get_secret("<uuid>")` in the
same one process. The fourth bullet's own remedy is to fetch the session
keys with `passbolt list resource`.)

What to expect from it on a v5 server:

- Its `create resource` does not make shareable metadata. Create with
  `scripts/passbolt_api.py create`, which always encrypts metadata to the
  shared key. Which metadata shape the CLI makes, and how each shape shares,
  depends on the server version and on whether the server is bootstrapped:
  `references/v5-resource-model.md`.
- Its own `share resource` works on the resources it created. A repeat run
  prints `Error: … is already Type 15` and exits 1: that means already shared.
- It has no unshare command; use `scripts/passbolt_share.py unshare`.
- The Python client's `list`/`search` show a placeholder name only for v5
  resources this account has no session key for. A session-key-fetching read **run as
  that account** fixes it: `passbolt list resource` prints
  `Saved N session keys…`, after which the Python client decrypts the same
  names. It needs the shared metadata private key, which a new account only has after
  `references/agent-onboarding.md` §5. `passbolt share resource` fetches
  nothing. On `-j` output the same save also prints `Saved N session keys
  to server` — on **stderr**, after the JSON array — so a capture that
  merges stderr (`2>&1`) is not pure JSON and `json.load` fails with
  `Extra data`: parse with stderr kept separate (`2>/dev/null`), or run a
  plain `passbolt list resource` first so the `-j` run has nothing left to
  save. Details: `references/sharing.md`, symptom B.

**Python client** (`scripts/passbolt_api.py`, `scripts/passbolt_share.py`):
everything the Go CLI lacks — shareable creates, sharing, unsharing,
permission audits, metadata-key repair.
```bash
P=~/.venvs/passbolt/bin/python
$P scripts/passbolt_api.py me | list | search <query> | get <id> | delete <id>
$P scripts/passbolt_api.py check-secret <id> --expect-file <file> | --expect-stdin   # compare in-process: match (exit 0) / NO MATCH (exit 1); neither password printed
$P scripts/passbolt_api.py users | list-groups | list-folders | folder-perms <folder-id>
$P scripts/passbolt_api.py permissions <resource-id> | group-members <group-id>
$P scripts/passbolt_api.py create-group <name>          # acting account as manager — group creation is admin-only on CE 5.18: a non-admin answers a bare HTTP 403
$P scripts/passbolt_api.py group-add <group-id> <user> [--manager]   # [--manager] gives the role to the member being ADDED; it cannot change one already in the group (error: the user is already member of this group, exit 1) — promote an existing member with the Go CLI's passbolt update group --id <group-id> --manager <user-id> (`references/client-quirks.md`, "Groups")
$P scripts/passbolt_api.py group-remove <group-id> <user>
$P scripts/passbolt_api.py import-key
$P scripts/passbolt_api.py create <name> --generate [--length N] [--username u --uri U --description D]
$P scripts/passbolt_api.py create <name> --password-file F | --password-stdin [--username u ...]
$P scripts/passbolt_share.py resolve <user>
$P scripts/passbolt_share.py share   --user <user> --type <1|7|15> <resource-id>   # more than one id: space-separated
$P scripts/passbolt_share.py unshare --user <user> <resource-id>   # more than one id: space-separated
$P scripts/passbolt_share.py audit   --user <user>
$P scripts/passbolt_share.py has-metadata-key        # this account's copy? yes <id> | no
$P scripts/passbolt_share.py fix-metadata-key --user <user> --out FILE [--post]
```

## How a v5 resource is built

A resource has two encrypted layers: **metadata** (name, username, URIs)
under the shared metadata key, and **secrets** (password, description)
encrypted to each user who has access. A user sees and reads it only with a
permission row, a secret encrypted to their current key, and — for shared
metadata — their copy of the shared metadata private key. JSON shapes and
endpoints: `references/v5-resource-model.md`.
## Everyday operations

**Find.** List or search by name or URI, resolve the UUID, then `get` it in
the process that uses it. Record the UUID, with the live name beside it,
because a lookup by display name breaks when the name changes. Duplicate
names are allowed: a search for one returns every matching row with only
the ids (and usernames/URIs in the same output) to tell them apart, and
`passbolt_share.py resolve` resolves USERS, not resources. If `search`
finds nothing, confirm with `passbolt list resource --filter` before
concluding the credential does not exist: the Python client cannot show a
name it cannot decrypt. To hand a secret to a command without printing
it, set an environment variable to `passbolt://<resource-id>` and run the
command through `passbolt exec -- <command>`: the Go CLI puts the secret into
that one process and the shell keeps only the reference. Only an exported
variable reaches the child — a plain `REF=…` assignment without `export`
leaves it empty: the child sees an empty value, the run exits 0 and prints
nothing about it.

**Create.** `create <name> --generate` makes the password in-process and
never prints it. To store an existing one, use `--password-file` or
`--password-stdin`: a password given as a command argument lands in shell
history and the process list. Give exactly one source — two, or none, is
one error line and exit 1, and so is an empty source with zero bytes
(`the password source you gave was empty`); a source that cannot be read
or is not UTF-8 text is refused the same one-line way. The whole source
is stored byte-exact: `--password-stdin` takes everything to EOF and
`--password-file` the whole file, newlines included and nothing stripped,
so a multi-line password stores exactly as fed — feed it with
`printf '%s' "$PW"` when the trailing newline `echo` or `printf '%s\n'`
adds is not part of the password. A stored password has no minimum; only
`--generate` has the 12-character floor (shorter refuses in one line, and
a non-integer `--length` value fails argparse with exit 2) and no ceiling
of its own: any length is stored as asked (1,000 was accepted on CE
5.18). The script also accepts a password as a plain argument after the
name; never use that form, for the shell-history reason above. Read the
entry back once to confirm. On a v5 server a Python read of a just-created
entry shows its name as `[encrypted: no session key; use the Go CLI]`:
`create` mints no session-key row for the creator, the blank-name
mechanism the Tools section documents. Read the entry via the
Go CLI once: that run prints `Saved N session keys…` and saves the session
key, and the Python read-back then matches.

The entry is yours alone, also when you move it into a folder that others
hold: a folder's rows cover the folder, not what is inside it. To hand an
entry to someone else, share it by id (`Share` below), and do the same with
an answer you write back, or the other side reads it as not existing (404).
**Share.** `share --user <user> <resource-id>   # more than one id: space-separated` re-encrypts the secret to
the recipient's current key and checks that the permission row exists.
Types: 15 Owner, 7 Update, 1 Read — and note a 7 holder can also DELETE the
resource on CE 5.18, so 7 is not "read-like"; share it only where deletion
by the recipient is acceptable. To share everything: list every id, share
each, then `audit --user <user>` and confirm shared plus not-shared equals
the number of resources the acting account sees. A re-run over
already-shared ids answers the 400 explained under "When something is
wrong": share again only the ids the audit still lists under "not shared".
Folder shares do not give access to the resources inside the folder. Groups
are shared with the Go CLI
(`passbolt share resource --id <id> --group <group-id> --type <n>`) and
taken back with the raw payload marked `"aro": "Group"` — `unshare`
handles user rows only. Group membership itself is maintained with
`passbolt_api.py` (`create-group`, `group-add [--manager]`,
`group-remove`; the Go CLI's `update group` flags can do it too — both
carry the new member's missing resource secrets in the same call):
`references/sharing.md`, "Sharing with a group".
Workflow and limits: `references/sharing.md`.
`--type <n>` is part of every share: the tool refuses one without it.

**Withdraw.** `unshare --user <user> <resource-id>   # more than one id: space-separated`. Passbolt has no
delete route for a permission; the existing row is resubmitted with
`delete: true`. `unshare` refuses a user's own resource (one they created):
that permission is theirs, not a share. That refusal is the script's own
guard: it runs in the script before any request, so it fires whatever the
caller's own permission type is — a type-15 sharer asking for the creator's
row gets the same refusal, and the server's own type gate is never reached
for that row. The server itself does not protect the creator's row: a raw
`delete: true` payload from a type-15 holder can remove even that row
(`references/sharing.md`, "Taking access back"). The guard also only fires
where the caller can see the resource: for one private to its owner,
`unshare` fails with that underlying read's 404 instead of the guard. The
creator's row therefore leaves only with the creator: to end a creator's
access while the resource stays alive for its other holders, share it to
its next holder as type 15, then delete the creator's account — the
deletion purges that account's own permission rows
(`../passbolt-server/server/admin.md`, "Users"); a creator who keeps their
account keeps their row. To hand a resource over, share it to someone else
first, then delete it if it should no longer exist — the delete is global
and removes the resource for the new holder too (Verification 3: the entry is deleted, and a follow-up read returns 404), so hand over without
deleting when it must keep existing.

**Rotate.** Create the new entry, verify it, move the share to it, then
delete the old one: `passbolt_api.py create <name> --generate`, then
`passbolt_api.py get <new-id>` (it decrypts), then
`passbolt_share.py share --user <user> --type <n> <new-id>`, then
`passbolt_api.py delete <old-id>` (follow-up GET 404). Never delete first.
That rotates one resource's secret VALUE. Re-keying an account's IDENTITY
(new keypair, delete + re-register, re-shares) is a different procedure:
`references/re-key.md`.
The new entry is created at the top level whatever folder the old one was
in: move it when it must stay there (`references/client-quirks.md`,
"Folders", has the move). To change only the password and keep the entry, the Go tool cannot
update (`references/client-quirks.md`); the request to send is written out
in `references/v5-resource-model.md`, "Updating a resource".

**Delete.** `delete <id>` or `passbolt delete resource --id <full-uuid>`.
A follow-up GET must return 404. Deleting another account's resource needs
Update (type 7) or more on it: a type-1 holder is refused with 403 `You do
not have the permission to delete this resource.` (both clients), and an
account with no permission row gets the 404 above
(`references/sharing.md`, "Four refusals a share or an update meets").

## When something is wrong

- `no shared metadata key on this server` from `create`, or `400 Resource
  creation/modification with encrypted metadata not allowed.` from the API:
  the server has no organisation metadata key, or v5 creation is off. This is
  the normal state of a server whose first user was set up without the browser
  wizard. Fix: `../passbolt-server/server/README.md`, "Bootstrap a fresh server".
- A share answers `400 Could not validate resource data.`: the server has not
  been bootstrapped (see above), or the recipient already has a permission
  row for this resource — re-shares are refused while other shares still
  succeed, and the entry under `body.permissions[0].aco_foreign_key` named
  `permission_unique` then reads "A permission already exists for the given
  access control object and access request object." An id the audit lists under "shared" is done: skip it, or
  `unshare` first when its type must change. On an unbootstrapped server
  every share is refused. If it persists afterwards, share through the
  Go CLI. A share refused with 403 `You are not authorized to share this
  resource.` is different: the actor's own permission row gates resharing
  first, and only a type-15 holder gets as far as the already-shared 400
  above (`references/sharing.md`, "Sharing many resources").
- `no metadata private key for user`, or the placeholder name `[encrypted: no session key; use the Go CLI]`
  in the Python client: the account lacks the shared metadata private key (a new account, or
  one whose key changed) or its session keys. `references/sharing.md`,
  `references/invisible-resources.md`.
- A metadata envelope without `resource_type_id` is accepted and then hidden
  by clients while permissions and secrets look fine.
- A share that adds a permission without an encrypted secret returns 200 and
  leaves the resource invisible to the recipient.
- Secrets for several users cannot be sent at creation (400). Create, then
  share.
- The Go CLI answers `x509: certificate signed by unknown authority`: it
  does not trust the server's certificate. For a lab with a self-signed
  certificate, pass `--tlsSkipVerify` (or give it to `passbolt configure`);
  otherwise add the certificate to the system trust store
  (`references/client-setup.md`, the trust-store row). A lab server has no
  CA file to hand you: take its certificate from the server itself with
  `openssl s_client -connect <server>:443 </dev/null 2>/dev/null | openssl x509 > passbolt-lab.crt`
  and import that file; verification then stays on. A Go CLI settings file
  that already holds the skip flag keeps it: set its `tlsskipverify` line
  to `false`.
- Client and API details — avatar upload, folders, groups, users, permission
  calls: `references/client-quirks.md`.
- Own server: install, accounts, backups, restore, keyring recovery and
  TLS are the sibling skill `passbolt-server` (`../passbolt-server/SKILL.md`).

Every write needs the `X-CSRF-Token` header, taken from the `csrfToken`
cookie that any GET sets. Encrypting to Passbolt-generated keys needs GPG
trust relaxed (`always_trust` in python-gnupg, `--trust-model always` on the
command line). `passbolt list resource --filter` takes CEL, not SQL.

## Verification

Do not report success without each check's criterion.

1. **Config loads:** `~/.venvs/passbolt/bin/python scripts/passbolt_api.py me`
   prints your username and exits 0. Exit 1 with one `error:` line means
   config, not auth.
2. **Both clients authenticate:** `passbolt list resource | head -3` prints
   the resource table, not an auth error.
3. **Round trip:** create a throwaway resource from a file
   (`create <name> --password-file <file>`), then run
   `check-secret <id> --expect-file <the same file>` (or `--expect-stdin`,
   which reads what is piped in to its end): it compares the stored
   password with the file in-process and prints the result alone (`match`,
   exit 0, with one length; `NO MATCH`, exit 1, with the stored and the
   expected length), so neither password is printed. Change one byte of the file and confirm `NO MATCH`; delete the
   entry; reading it again must return 404. `get` also prints the password,
   on a `Password:` line, and is for the moment a secret is used, not for
   checking: when the entry has a description, a `Description:` line follows
   the password, and the Go CLI's `get` prints a multi-line password on one
   line, each newline shown as U+FFFD, so it cannot prove a multi-line value.
4. **Share is real:** after a share, `passbolt_share.py audit --user <user>`
   lists the resource under "shared", after an unshare under "not shared",
   and shared plus not-shared equals the visible resource count.
5. **Gate is clean:** `python3 scripts/scrub_check.py`, run in this skill's
   folder, prints `SCRUB CLEAN` before anything is committed or handed to
   another person.

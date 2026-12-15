# Agent onboarding: a Passbolt account for an agent

How a server admin gives an agent (or any script) its own Passbolt account,
then sets up the agent's machine. An agent gets its own user and key — never
a person's key.

Steps marked **admin** run on the Passbolt server; the rest on the agent's
machine.

## 1. Generate the agent's key (agent machine)

Browser setup refuses a private key with an expiry date, so generate one
with no expiry. The key needs an encryption-capable subkey:

```bash
umask 077
set -e
ACCT=agent   # this account's name: a second account sets its own here
mkdir -pm 700 ~/.config/hermes-passbolt
mkdir -pm 700 ~/.config/hermes-passbolt/"$ACCT"   # this account's own subdir
# a passphrase file, one line. Generate it with a password manager or:
head -c 48 /dev/urandom | base64 | tr -d '\n' > ~/.config/hermes-passbolt/"$ACCT"/passphrase.txt
gpg --batch --pinentry-mode loopback \
  --passphrase-file ~/.config/hermes-passbolt/"$ACCT"/passphrase.txt \
  --quick-generate-key "agent-name (agent account) <agent@example.com>" rsa3072 sign,cert 0
# extract the NEW key's fingerprint with the FULL uid, never the bare email:
# the email alone matches every older key the keyring still holds for this
# address — after a §7 restore the deleted account's old key is one of them,
# and this one-liner takes the FIRST match (then --quick-add-key fails with
# "Key generation failed: Bad passphrase" and the export leaves a 0-byte
# private-key.asc). Give <agent-name> a fresh value on every §1 run — a §7
# restore included — so the full uid below names exactly one key:
FPR=$(gpg --list-secret-keys --with-colons \
  "=agent-name (agent account) <agent@example.com>" | awk -F: '/^fpr/{print $10; exit}')
gpg --batch --pinentry-mode loopback \
  --passphrase-file ~/.config/hermes-passbolt/"$ACCT"/passphrase.txt \
  --quick-add-key "$FPR" rsa3072 encr 0

gpg --batch --pinentry-mode loopback \
  --passphrase-file ~/.config/hermes-passbolt/"$ACCT"/passphrase.txt \
  --armor --export-secret-keys "$FPR" > ~/.config/hermes-passbolt/"$ACCT"/private-key.asc
chmod 600 ~/.config/hermes-passbolt/"$ACCT"/private-key.asc
gpg --batch --pinentry-mode loopback \
  --passphrase-file ~/.config/hermes-passbolt/"$ACCT"/passphrase.txt \
  --armor --export "$FPR" > /tmp/"$ACCT"-public-key.asc    # only this half leaves the machine
[ ${#FPR} -eq 40 ] || { echo "no key was made — a step above failed"; exit 1; }
echo "$FPR"    # 40 hex characters; goes into PASSBOLT_FINGERPRINT
```


Notes:

- Every gpg line above carries `--batch --pinentry-mode loopback
  --passphrase-file`: without them an export asks a terminal that does not
  exist (`Inappropriate ioctl for device`), exits non-zero and leaves a
  0-byte key file.
- The paths use a **subdirectory** (`~/.config/hermes-passbolt/agent/`):
  the flat defaults (`~/.config/hermes-passbolt/passphrase.txt`,
  `private-key.asc`) belong to this machine's FIRST account, and an agent's
  key written over them destroys the working account. Give each account its
  own directory and settings file (`agent.env`), selected per command with
  `HERMES_PASSBOLT_CONFIG` (`SKILL.md`, "Local config").
- If a key already has an expiry date, remove it with the same flags as
  the block above (without them the command stops at `Inappropriate ioctl
  for device` when no terminal is attached), once for the key and once for
  its subkeys, because `0 '*'` reaches only the subkeys:
  `gpg --batch --pinentry-mode loopback --passphrase-file <passphrase file> --quick-set-expire <fpr> 0`
  and then the same command ending in `0 '*'`. The fingerprint stays the
  same.
- Use a passphrase different from every other password the agent uses; the
  string that opens the vault should not also be a login password.
- A key handed to you instead of generated here: read its fingerprint from the
  key file, which needs no keyring (the value goes into `PASSBOLT_FINGERPRINT`):

```bash
gpg --show-keys --with-colons ~/.config/hermes-passbolt/agent/private-key.asc | awk -F: '/^fpr/{print $10; exit}'
```

## 2. Create the account (admin)

Someone with an admin account registers the user. The command, the setup
link it prints and the checks are in the server skill:
`../passbolt-server/references/accounts.md`, "Register an account". Steps
3 to 5 below need three things from that step: the setup link, the new
account's id, and the admin's one-time hand-off of the shared metadata
key (§5).

The token at the end of the setup link is UUID-shaped (dashes included):
parse it with a full-UUID pattern or split on the literal
`/setup/start/<user-id>/` markers — a pattern that stops at the first dash
yields a truncated token, and the setup POST then fails with a bare 4xx
that names nothing useful.

## 3. Finish setup — plain HTTP, no browser needed

The account is "pending" until setup completes. The browser extension flow
works but is NOT required: `POST
/setup/complete/{userId}` accepts the same JSON payload the extension builds,
from any HTTP client. Afterwards the user's `active` flag is 1, a `gpgkeys`
row appears, the register token is consumed, and the account logs in through
the normal OpenPGP flow.

The server's name must resolve from this machine before any request can
reach it (`getent hosts <server name>`); otherwise every curl below stops
at `curl: (6) Could not resolve host`. Get the server's address from whoever
runs the server, and never guess it. When the name has no DNS entry, add one
line to `/etc/hosts`: `<address> <server name>`. (The machine that hosts the
server itself needs the same line; `../passbolt-server/server/README.md`,
"First start", step 5 says so in its status-URL note.)

```bash
# 1. The key must exist first: generate per §1 (no expiry), then:
#    export the public half to a file, the private half stays local.

# Base URL for the curl lines below: it lives in the config file, so read it
# from there (a fresh shell has no PASSBOLT_URL variable at all). Every
# account on a server uses the same URL, so read whichever config exists —
# the agent's own file first, then the machine's flat config:
# Neither file exists yet? The client install step creates the flat one
# (README.md step 2, or references/client-setup.md §2, second block): run that
# block first. Only the PASSBOLT_URL line is read here, so its other values
# can be filled in after setup.
PASSBOLT_URL=$(grep -h '^PASSBOLT_URL=' ~/.config/hermes-passbolt/agent.env \
  ~/.config/hermes-passbolt/env 2>/dev/null | head -1 | cut -d= -f2-)
test -n "$PASSBOLT_URL" || { echo "PASSBOLT_URL not found in the passbolt config files"; exit 1; }

# 2. Start (optional, but proves the token): returns 200 with the pending user
#    -k accepts a self-signed lab certificate; drop it behind real TLS.
curl -sk -H 'Accept: application/json' \
  "$PASSBOLT_URL/setup/start/<user-id>/<token>" -o /dev/null -w '%{http_code}\n'

# 3. Complete it
python3 - <<'EOF'
import json
json.dump({"authentication_token": {"token": "<token>"},
           "gpgkey": {"armored_key": open("<public-key-file>").read()}},
          open("/tmp/setup_complete.json", "w"))
EOF
curl -sk -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -X POST --data-binary @/tmp/setup_complete.json \
  "$PASSBOLT_URL/setup/complete/<user-id>"
# -> 200 {"header":{"status":"success","message":"The setup was completed successfully."},"body":null}
```

Verify before trusting it:

```bash
# On the server host (`../passbolt-server/server/admin.md`, "Users" for the cake command,
# "Database access" for the SQL).
# 1. The account left the pending state: users_index shows its row as
#    Active yes / Deleted no (the listing includes tombstones of deleted
#    accounts — a deleted row is not a completed setup).
docker exec passbolt-passbolt-1 su -s /bin/bash www-data -c \
  '/usr/share/php/passbolt/bin/cake passbolt users_index' | grep "<new-account email>"

# 2. The register token was consumed. In the authentication_tokens table
#    (NOT the user's own account row — that one goes to active 1 at
#    setup) the token row for <user-id> reads active 1 while the setup
#    is pending; after the POST above it reads active 0 — the
#    consumption mark (the row itself stays on the server).
docker exec passbolt-db-1 sh -c \
  'mysql -upassbolt -p"$MYSQL_PASSWORD" passbolt \
     -e "SELECT user_id, active FROM authentication_tokens WHERE type=\"register\" AND user_id=\"<user-id>\";"'
```

The login proof for THIS account comes after §4, not here: no config file
selects it yet, so a bare `me` now would silently log in as the machine's
EXISTING account (typically the admin's) and "pass" on the wrong identity.
After §4:

```bash
HERMES_PASSBOLT_CONFIG=~/.config/hermes-passbolt/agent.env \
  ~/.venvs/passbolt/bin/python scripts/passbolt_api.py me
# must print the agent's username and id — not your own
```

(`cake passbolt --help` has no finish-setup command — the JSON API is the
only path. Use `-k`/`PASSBOLT_VERIFY_SSL=false` for a self-signed lab
certificate. Remove `/tmp/setup_complete.json` afterwards: it holds the
public key, not a secret, but is still account material.)

The browser path: open the printed link in a browser with the Passbolt
extension, choose the existing private key, enter the passphrase. Use it
when a person does the setup.

## 4. Set up the agent's machine

Follow `client-setup.md` for the mechanics, but give THIS account its own
files: the flat defaults belong to the machine's first account (§1).

- **Settings file:** `~/.config/hermes-passbolt/agent.env`, laid out like
  `config/passbolt.env.example`, with `PASSBOLT_KEY_FILE` /
  `PASSBOLT_PASSPHRASE_FILE` pointing into `…/agent/`. Select it per command
  with `HERMES_PASSBOLT_CONFIG=~/.config/hermes-passbolt/agent.env`
  (`SKILL.md`, "Local config").
- **Go CLI:** it has a global `--config` flag, so the second account gets its
  own file instead of overwriting `~/.config/go-passbolt-cli/go-passbolt-cli.toml`.
  Create the folder first (`mkdir -p ~/.config/go-passbolt-cli`): the tool
  does not create it, and `configure` then fails with `Error: writing
  Config: … no such file or directory`.
  A `--config` path that does not exist is not an error of its own: the
  command then fails with `Error: serverAddress is not defined`. Check the
  path:

  ```bash
  ACCT=agent   # this block's account: the name its key generation block used
  passbolt --config ~/.config/go-passbolt-cli/agent.toml configure \
    --serverAddress https://your-server.example.com \
    --userPrivateKeyFile ~/.config/hermes-passbolt/"$ACCT"/private-key.asc \
    --userPassword "$(cat ~/.config/hermes-passbolt/"$ACCT"/passphrase.txt)"
    # For a server with a self-signed certificate ADD --tlsSkipVerify to
    # the line above. It is kept in the settings file, so later calls need
    # no flag. On a fresh settings file, leaving it out writes
    # tlsskipverify = false, so the list resource line below fails with
    # x509: certificate signed by unknown authority. Leave the flag out
    # when the system store trusts your server's certificate
    # (client-setup.md, §1). A file that already holds tlsskipverify = true
    # keeps it when configure runs again without the flag: change that line
    # to false (or remove the file and configure again) once the store trusts
    # the certificate.
    # The Go tool takes the passphrase only as an argument: it is in the
    # process list for this one command, then kept in cleartext in its
    # settings file (mode 0600) — run this on the agent's own machine.
    # The CLI derives the user from the key file — configure has no
    # --user/--userFingerprint flag.
  chmod 600 ~/.config/go-passbolt-cli/agent.toml
  # every call for this account names the same settings file:
  passbolt --config ~/.config/go-passbolt-cli/agent.toml list resource
  ```
- **Keyring:** both accounts' keys can share one keyring; the client picks
  by fingerprint at login.

## 5. Verify, then store the first secrets

Log in AS THE AGENT, with its config file selected per command:

```bash
HERMES_PASSBOLT_CONFIG=~/.config/hermes-passbolt/agent.env \
  ~/.venvs/passbolt/bin/python scripts/passbolt_api.py me
# must print the agent's username and id
passbolt --config ~/.config/go-passbolt-cli/agent.toml --debug list resource 2>&1 | \
  grep -m1 -oE '"keyid":"[0-9a-f]{40}"'
# the id printed is the key the settings file holds: this account's fingerprint in lower case.
# Another id means the file holds another account's key — configure it again with this
# account's key file and passphrase
```

**Give the agent the shared metadata key (admin, once per agent).** A
brand-new v5 account holds no copy of the organisation's metadata key: once
a shared v5 resource exists for it, its `passbolt list resource` fails with
`no metadata private key for user` and the Python client shows a
placeholder, `encrypted: no session key`, in place of each shared name. On an empty vault that same run is silent about the gap —
it exits 0 and prints only the empty table header — so a quiet list does
not prove the copy exists.

The hand-off is one-shot: the server keeps one private-key copy per account
and metadata key, so a `--post` on an account that already holds a valid
copy answers `400 The metadata private keys could not be created.` with an
`_isUnique` complaint — never re-run the pair blindly. Check first, as the
agent (the server shows an account only its own private-key row, so no other
account can check for it):

```bash
HERMES_PASSBOLT_CONFIG=~/.config/hermes-passbolt/agent.env \
  ~/.venvs/passbolt/bin/python scripts/passbolt_share.py has-metadata-key
# "yes <metadata-key-id>": the account already holds a copy — stop here,
# nothing to hand over. (An empty Go CLI table proves nothing either way:
# it succeeds whether or not the copy exists.)
# "no": continue with the hand-off.
```

Only when the check printed `no`, give it a copy. Run this with a key holder's
config before sharing anything v5 to it. When the machine's default settings
file is another account's, select the key holder's for the command
(`HERMES_PASSBOLT_CONFIG=~/.config/hermes-passbolt/<account>.env`, `SKILL.md`,
"Local config"). This includes the machine's first account when it was set
up before the server was bootstrapped — the check says `no` for it too:

```bash
~/.venvs/passbolt/bin/python scripts/passbolt_share.py fix-metadata-key --user <agent> --out repaired.json
~/.venvs/passbolt/bin/python scripts/passbolt_share.py fix-metadata-key --user <agent> --post   # builds the copy again itself
shred -u repaired.json
```

A `yes` answer covers a copy that no longer decrypts too (the account's key
was rotated after the copy was made). Replacing it is the repair in
`references/sharing.md`, not this hand-off: `--post` stays refused until the
account's stale rows have been removed on the server (that repair flow shows
the SQL step), after which the same `--post` works. The account signs in
again afterwards.

Then, as the agent, one `passbolt --config ~/.config/go-passbolt-cli/agent.toml
list resource` succeeds. The vault is still empty, so the run prints only the
empty table header — no rows and no `Saved N session keys…` line. That line
first appears on a later `list resource`, once shared resources exist for it
to fetch session keys for (`references/sharing.md`, symptom B).

A new agent's vault starts empty. Decide what it may see:

- **Its own vault only.** It stores and reads what it creates; shares to
  people are deliberate, one resource at a time.
- **Shared entries.** Share specific resources to it with the minimum
  permission needed (`references/sharing.md`).

Store each new credential the moment it is created (`SKILL.md`, Rules).

## 6. Offboarding

- Withdraw access resource by resource:
  `~/.venvs/passbolt/bin/python scripts/passbolt_share.py unshare --user <agent> <resource-id>...`
- Delete the account when it should no longer exist: as an admin,
  `passbolt delete user --id <user-id> -y` or `DELETE /users/<user-id>.json`
  (`../passbolt-server/server/admin.md`, "Users"). Two things to know before that call:

  - The user's PRIVATE resources are deleted outright with the account
    (API-true — the server's database keeps a soft-deleted tombstone still
    carrying the encrypted metadata; `../passbolt-server/server/admin.md`, "Users");
    resources shared with other users survive for the holders that still
    have rows for them. Export or share anything that must survive first.
  - A user who is the sole owner of content shared with anyone else cannot
    be deleted: the call answers 400 "The user cannot be deleted. The user
    should not be sole owner of shared content, transfer the ownership to
    other users." Give a second user ownership first — share the resource
    to that user as type 15, sent by an account that already holds type 15
    on that content (the user being deleted, usually; a sender holding only
    type 7 gets 403 "You are not authorized to share this resource.")
    (`../passbolt-server/server/admin.md`, "Users", has the detail) —
    then delete the account.
  - After the delete, the account's own clients cannot sign in from its
    config: the Python client answers `error: Stage 1 failed: HTTP 400.
    Check PASSBOLT_URL, the fingerprint, and that the user account is set
    up.` and the Go CLI `API error (code 400): There is no user associated
    with this key. User not found.` — both exit 1. Treat that pair as
    "this account is gone" before suspecting the machine's config, and
    confirm with `users_index` (`../passbolt-server/server/admin.md`,
    "Users").

- Remove the key and passphrase files from the agent's machine, and drop
  the key from the GPG keyring: `gpg --batch --yes
  --delete-secret-and-public-keys <fingerprint>` (a plain `--delete-keys`
  refuses while the secret key is still there).

## 7. Restoring a deleted account

The sign-in failure that sends you here: the Python client's
`error: Stage 1 failed: HTTP 400…` and the Go CLI's `API error (code 400):
There is no user associated with this key. User not found.` (both exit 1;
§6).

`register_user` (§2, same command) accepts the deleted account's email
address again: the server creates a fresh pending account with a NEW user
id. Completing that setup has one requirement: generate a NEW key per §1.
That requirement comes from the server SURVIVING the deletion: its
`gpgkeys` tombstone keeps the old fingerprint reserved. If the whole
SERVER was wiped instead (`../passbolt-server/server/admin.md`, "Reset to a fresh server"),
the fresh server has no memory of any key: re-register the same email
(§2), complete setup (§3) with the account's EXISTING key, keep the local
files — no new key (skip §1) and no Go CLI reconfigure (§4) are needed:
`agent.env` and the Go CLI config bind the account to its unchanging key
fingerprint, not to a user id, and the server-side check that reserved
the fingerprint (the tombstone) is gone with the database. §5's
metadata-key hand-off is required again: a fresh server's
`metadata_private_keys` table is empty, so `has-metadata-key` prints
`no` for the same account that already held a copy before the wipe.
Bootstrap the wiped server first (`../passbolt-server/server/README.md`, "Bootstrap a fresh
server") — the hand-off needs the organisational metadata key.

- Completing setup with the deleted account's OLD key answers 400 "The
  OpenPGP key data is not valid.", with `fingerprint: {_isUnique: "This
  value is already in use"}` in the body: the deleted account's `gpgkeys`
  row stays behind on the server and keeps the fingerprint reserved
  (`../passbolt-server/server/admin.md`, "Database access" — removing that row is the manual
  alternative to generating a new key).
- Everything the old account held is already gone with it: private
  resources were deleted with the account (§6), and every share and
  permission row that pointed at the old user id no longer applies. Share
  what the new account needs again.
- The new key means a new fingerprint: set it in the settings file
  (§4, `PASSBOLT_FINGERPRINT`), and re-run the Go CLI `configure` for that
  account. The account is brand-new to §5 too: `has-metadata-key` prints
  `no`, so hand off a copy of the shared metadata key once more.

Restoration per §1–§5 with the NEW key: register (§2), complete setup
(§3, with the new public key), configure the machine (§4), verify and retry
the §5 hand-off.

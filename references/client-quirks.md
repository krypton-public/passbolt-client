# Client quirks

Facts about the tools and the API on Passbolt CE v5 servers. Re-check
anything that matters on your version.

## Python client (`scripts/passbolt_api.py`)

- It reads settings from the environment or `~/.config/hermes-passbolt/env`
  and starts only with the server address, fingerprint and passphrase; it
  prints what is missing.
- TLS verification is on by default. `PASSBOLT_VERIFY_SSL=false` is for a lab
  server with a self-signed certificate only.
- The Python client's httpx verifies against certifi's own CA bundle, not the
  system store: on a server whose certificate comes from a private or
  intermediate CA (one that curl already trusts), it can answer
  `CERTIFICATE_VERIFY_FAILED` anyway. Point it at the system bundle with
  `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` — one more `KEY=VALUE`
  line in `~/.config/hermes-passbolt/env` loads it into the environment.
- The `register_user` setup link carries a UUID-shaped token, and a parse
  that stops at the first dash truncates it: the setup POST then fails
  with a bare 4xx that names nothing useful. The parse that works is in
  `references/agent-onboarding.md` §2.
- `list` shows a placeholder name for a resource this account has no session key
  for: expected, not corruption. Use the Go CLI or the UUID. The Go CLI's
  own `list` can leave such rows out altogether, with no `Saved N session
  keys` line (seen once): a Python `list` run as that account read them,
  and the next Go CLI list showed them too.
- Of this client's commands, only `get` prints a password (the Go CLI's
  `get` prints the password the same way). `search` matches names,
  usernames and URIs, not descriptions, so that searching never decrypts
  anything. To read a description, username or URI without printing the
  password, use the one-process library form (`SKILL.md`, "Tools") and
  print only those fields of what `get_secret` returned. A search's match
  is a plain substring (no regex, no quoting).
- `passbolt_share.py audit` prints ids with the placeholder `[no name]`: it
  does not decrypt metadata names, so match its rows by id.
- `create` takes a single `--uri`. The raw envelope takes a whole list under
  `uris` and the server stores them all; this client's `uri` field shows the
  first one only, and so does the Go CLI's row.
- A password source is stored byte-exact: `--password-stdin` reads to EOF
  and `--password-file` reads the whole file, newlines included and
  nothing stripped, so a multi-line password stores exactly as fed
  (`printf 'line1\nline2\n' | … --password-stdin`); its `get` block prints
  it split over several lines, like the multi-line name below. `echo` and
  `printf '%s\n'` append a trailing newline that then becomes part of the
  stored value — feed `printf '%s'` when it is not wanted. A source with
  zero bytes is refused (`the password source you gave was empty`).
- `--password-file` refuses a file that does not exist
  (`error: [Errno 2] No such file or directory: …`) and a file that is not
  UTF-8 text, each as a one-line `error:` with exit 1 — a binary password
  cannot be stored as text through it, and `--password-stdin` answers the
  same refusal.
- A name containing a newline stores byte-exact: `get` prints it split
  over several lines, and `passbolt list resource -j` keeps it as the
  two-character escape.
- Neither `list` nor the Go CLI's `list resource` paginates: everything
  visible comes back in one go (checked at 30 and at 55 resources on CE
  5.18).
- A key that is absent from the GPG keyring, both halves, is refused before
  login with a message that names `import-key`. A key whose secret half is
  gone (the public half still present) gets further and fails at login with
  a decryption error (`NO_SECKEY` on the encryption subkey). In both cases run
  `passbolt_api.py import-key` first. After any key or fingerprint CHANGE
  (an identity re-key: `references/re-key.md`), run `import-key` again
  before the next secret operation: python-gnupg keeps serving the old
  subkey set until the keyring refreshes, and `check-secret` and decrypt
  then fail `NO_SECKEY` on the NEW encryption subkey even though the key
  files are correct.
- Database dumps of OpenPGP data show the line breaks as literal `\n`
  sequences. Turn them back into real line breaks before parsing.

## Go CLI (go-passbolt-cli)

- Its config file (`~/.config/go-passbolt-cli/go-passbolt-cli.toml`) holds
  the private key and passphrase in plaintext. Protect it accordingly.
- `create resource` makes legacy v4 rows on CE 5.18 (`metadata_key_type`
  NULL, `metadata` column NULL), not `user_key` resources. Create resources
  you need shareable with `passbolt_api.py create`. Shapes and how each shape
  shares: `references/v5-resource-model.md`.
- Its own `share resource` works on the resources it created (`SKILL.md`,
  Tools). "Key Pinned but the new one is not trusted" — the `update`
  variant reads "metadata Key has changed, … There is a Key Pinned but the
  new one is not trusted" — is NOT proof of personal metadata: on CE 5.18
  (go-passbolt-cli 0.5.3) it fires on `user_key` resources (those have
  personal metadata — migrate them: `references/sharing.md`) and equally on
  shared-metadata resources created with `passbolt_api.py create`, which
  this CLI simply cannot update at all. Update a v5 resource through the
  raw `PUT /resources/{id}.json` request
  (`references/v5-resource-model.md`, "Updating a resource") or recreate
  it.
- A resource name longer than 255 characters is refused on creation on CE
  5.18 (checked at the boundary: 255 characters create fine, 256 answer
  `400 Could not validate resource data.`); `passbolt_api.py create`
  refuses names over 255 characters up front. A name over 255 reaches the
  server only through a raw call made without that check, the PUT update or
  the raw create (`references/v5-resource-model.md`, "Creating a resource"
  and "Updating a resource"), so keep names to 255 characters or fewer
  there too; such a row breaks `passbolt list resource` for
  the WHOLE vault — `list` exits 1 with a jsonschema error
  (`at '/name': maxLength: got <n>, want 255`) and no output. The failing
  run still saves the session keys of the rows it read (`Saved N session
  keys to server`, on stderr), so newer resources are not left nameless by
  it.  Once such a row exists: shorten its name with the raw PUT
  (`references/v5-resource-model.md`, "Updating a resource") or delete the
  resource, then `passbolt list resource` works again. A name that is
  **null** in the stored metadata breaks `list` the same way with
  `at '/name': got null, want string` — repair it with the same raw PUT,
  carrying a real name.
- `list resource --filter` takes CEL expressions such as
  `Name.contains('x')` or `matches(name, 'x')`. CEL takes no SQL-style
  quote doubling (`'it''s'` is a parser error: `Syntax error: extraneous
  input ''s'' expecting ')'`). Regex metacharacters pass into the pattern
  unescaped, and the refusal then comes from the regexp engine, not the
  CEL parser: a well-formed `matches(name, '.*[](')` answers `Error:
  error parsing regexp: missing closing ]: `[](`` (a call left
  unbalanced, as a metacharacter can leave it, fails CEL parsing first
  with `Syntax error: missing ')' …`). For names with metacharacters or
  quotes, search with `passbolt_api.py search` instead: its match is a
  plain substring.
- A resource id must be a full UUID. A short note-style reference such as
  "PB 1a2b3c4d" is a lookup hint for a person, not an id.
- Its commands cover four things — `resource`, `folder`, `group` and `user`
  — as `passbolt <verb> <thing>`: `list`, `get`, `create`, `delete` and
  `update` for all four; `move` and `share` for `resource` and `folder`.
  `share resource` takes `-u/--user` and `-g/--group`; on groups it is the
  only share the skill offers (`references/sharing.md`, "Sharing with a
  group").
  Examples: `passbolt create folder --name <name>`,
  `passbolt delete folder --id <full-uuid>`, and, as an admin,
  `passbolt delete user --id <full-uuid>`. Deleting a user or a group asks
  for confirmation and `-y` answers yes; `delete resource` and `delete folder`
  delete at once, so check the id before either.
- `passbolt exec -- <command>` runs one command with secrets: any environment
  variable holding `passbolt://<resource-id>` is replaced with that secret
  inside the command's process only. The shell keeps the reference.
- `passbolt export keepass -f <file.kdbx> -p <password>` exports the vault
  to a KeePass file; it writes every secret to disk, so delete the file
  when done. Without `-p` the command tries to read that password from its
  input: with none at all it exits at once (`Error: reading KeePass Password:
  EOF`), with an open idle one it waits forever. Either way there is no
  export. The
  CLI takes the password only there or on the command line, where the
  shell history and the process list can see it (`SKILL.md`, "Create"): use a throwaway one and remove the file at once.

## The API

- Every write needs `X-CSRF-Token`: the `csrfToken` cookie any GET sets; a
  403 on a write means it was missing or expired.
- Passbolt-generated keys, the server's shared metadata key included, need
  GPG trust relaxed: `always_trust=True` in python-gnupg, `--trust-model
  always` on the command line (`SKILL.md`).
- Complex quoting through `ssh` then `docker exec` breaks: copy the script
  into the container with `docker cp` and run it there.

## Uploading a user avatar

The user update call rejects multipart form data on a PUT with 400 "Bad Request", and an empty
or id-only JSON body with 400 "Some user data should be provided.". Send the same data as a POST with curl, using
the session cookie and CSRF token from a logged-in client:

```bash
curl -s -X POST \
  -H "X-CSRF-Token: $CSRF" \
  -H "Accept: application/json" \
  -b "passbolt_session=$SESSION; csrfToken=$CSRF" \
  -F "id=<user-id>" \
  -F "profile[first_name]=First" \
  -F "profile[last_name]=Last" \
  -F "profile[avatar][file]=@avatar.png;type=image/png" \
  "https://passbolt.example.com/users/<user-id>.json"
```

- The `id` field must be in the body, with at least one profile field beyond
  the avatar; the cookie header needs both the session cookie and the CSRF
  cookie. The image is resized by the server.

## Folders

- `passbolt share folder --id <folder-id> --user <user-id> --type 15` shares a
  folder. It prints nothing on success; check the exit status.
- A folder share never gives access to the resources inside it (`SKILL.md`);
  each resource is shared on its own. A nested child folder needs its own
  row to be visible too: with only the parent shared, the child stays
  invisible even though it sits inside the shared parent.
- Folders: `POST /folders.json {"name": "…"}` creates (200), as does
  `passbolt create folder --name <name>`; nest one folder inside another
  with `passbolt create folder --name <name> --folderParentID
  <parent-folder-id>` — this works as an account that holds a row on the
  parent folder. When the acting account cannot see the parent (or the id
  names no folder), the CLI form and the raw call both answer 400
  `Could not validate folder data.`; nest as an account with a row on the
  parent, or share the parent first. A non-UUID parent fails the same
  way.
  `DELETE /folders/<folder-id>.json` (`passbolt delete folder … -y`) answers
  200: resources still inside are NOT deleted — they survive, and the delete
  moves them back to the root (their parent relation in `folders_relations` is removed; the `resources` table has no parent column). Move them out
  first when they must stay nested. `passbolt_api.py list-folders` and
  `folder-perms <folder-id>` list folders and their permissions.
- Moving a resource into a folder: `passbolt move resource --id
  <resource-id> --folderParentID <folder-id>` and the raw call it makes,
  `PUT /move/resource/<resource-id>.json` with
  `{"folder_parent_id": "<folder-id>"}` (200; `null` moves it back to the
  root), move a resource the account holds rows for into a folder it can
  see. Corner cases the raw call answers: a destination that is not a UUID,
  or a UUID that names no folder, answers 400 `Could not validate move
  data.`; a resource already inside the destination folder answers 200
  (the move is simply applied again).
  The route `PUT /resources/<resource-id>/folders.json` returns
  **404 Not Found** on CE 5.18.
- The raw folder share is `PUT /share/folder/<folder-id>.json` with the
  same permission payload as a resource share.
- Two accounts in one folder: an entry made or moved there is seen only by
  its holder until it is shared by id with each other holder of the folder.
  Nothing tells the other side that an entry is new; read the folder afresh.
- What sits in a folder: no call lists a folder's contents (the route
  `/folders/<folder-id>/resources.json` answers 404). List resources as an
  account that holds them (`GET /resources.json`; each row carries
  `folder_parent_id`) and compare against the folder's id. An account that
  cannot see the folder still receives that id from the API, but the Go
  CLI's `folder_parent_id` column prints blank for it: a blank there does
  not mean the entry is outside the folder.

## Groups

- Creating a group needs the manager flag: `--user` without `--manager` is
  refused outright (`required flag(s) "manager" not set`, exit 1). The
  form that works is
  `passbolt create group --name <name> --manager <your-user-id>` (creates
  the group with your account as its manager) and, to add a member at
  creation, `passbolt create group --name <name> --manager <your-user-id>
  --user <member-id>` — member ids go to `-u/--user`, manager ids to
  `-m/--manager`. The ids are carried as given, one `groups_users` row per
  id: the `--debug` output's `[go-passbolt] Raw Request:` line shows the
  body, each row `"user_id": "<the given id>"`. Naming the same user twice
  in one call (in `--manager` and `--user`, or the same flag twice) answers
  400 `Could not validate group data.`, exit 1; give each id once and let
  the script add the rest afterwards. `--users` is not a flag on this CLI
  (`unknown flag: --users`). `passbolt_api.py create-group <name>` is the
  script form: the acting account becomes the group's manager, and members
  are added afterwards with `group-add`. Group CREATION is an admin operation
  on CE 5.18: the same call from a non-admin account answers a bare HTTP 403
  (header message "You are not authorized to access that location.").
- Rename is an ADMIN operation: `passbolt update group --id <group-id>
  --name <new-name>` from a group manager answers exit 0 and silently
  changes nothing on CE 5.18 (0.5.3) — check with `passbolt_api.py
  list-groups` instead of trusting the exit status.
- Membership is changed as a manager of the group: a call from a plain
  member (no manager row in the group) answers 403 "You are not authorized
  to access that location." One check answers before that one: when the
  target already holds exactly the role the call asks for, the answer is
  `membership for User <user-id> already Exists with Same Role`, whoever
  makes the call. A manager may remove ANOTHER manager —
  the only removal refusal is the last-manager one below. Read the rows
  back with `passbolt_api.py group-members <group-id>` after each step. The Go CLI
  form works: `passbolt update group --id <group-id> --user <user-id>`
  adds a member, `--manager <user-id>` makes a member a manager, `-d
  --user <user-id>` removes one. `--manager` on an id that is already a
  manager is refused with `membership for User <user-id> already Exists
  with Same Role`, exit 1. `--user` on an id that already holds a row can
  instead be a silent no-op (exit 0, the row unchanged — seen for an
  existing manager), so read the rows back rather than trusting the exit
  status. The id in any message is the one the CLI was given, not an
  acting-account id.
  `passbolt_api.py group-add <group-id> <user> [--manager]` does the add
  for a user given as id, username or email: it re-encrypts the secrets of
  every resource the group holds that the member has no row on and sends
  them in the same call, and answers one `error:` line with exit 1 on
  every refusal. `group-remove <group-id> <user>` takes a member out the
  same way.
  The raw form, for scripts that bypass both clients: create with
  `POST /groups.json` body `{"name": "<name>", "groups_users":
  [{"user_id": "<your-user-id>", "is_admin": true}]}`; change membership
  with `PUT /groups/<group-id>.json` body `{"groups_users": [ … ]}` where
  each row is exactly one of `{"user_id": "<user-id>", "is_admin":
  <true|false>}` (add), `{"id": "<existing row id>", "is_admin": true}`
  (make a member a manager) or `{"id": "<existing row id>", "delete":
  true}` (remove). All of these answer 200 on success. Rule: a member
  added to a group that holds resources must receive those secrets in the
  same call — `"secrets": [{"resource_id": "<resource-id>", "user_id":
  "<user-id>", "data": "<secret encrypted to the member's key>"}]`, one
  row per resource they have no row on — otherwise the add answers 400
  with `groups_users[0].secrets.all_missing` "Some required secrets are
  missing." (a `secrets` row missing `resource_id` is refused the same
  way). `group-remove` does NOT leave the member's secret rows behind: it
  deletes the member's secrets rows for the resources the group holds (SQL
  on the `secrets` table: the row is gone, and the member's read answers
  404), so a later re-add of the same person needs the secrets again — the
  script re-encrypts and sends them in the same re-add call, and the raw
  re-add without `secrets` answers the `groups_users[0].secrets.all_missing`
  400 above. Removing the last manager is refused with 400 "Could not validate
group data." and the row is kept
- `passbolt delete group --id <group-id> -y` deletes the group; a group
  manager may run it too — deletion is not admin-only (exit 0, silent on
  success; confirm with `passbolt_api.py list-groups` or a re-read).
- `passbolt share resource -g/--group <group-id> --type <1|7|15>` gives the
  group access; taking it back needs the raw call with `"aro": "Group"`
  (`references/sharing.md`, "Sharing with a group"); `passbolt_share.py
  unshare` handles user rows only.

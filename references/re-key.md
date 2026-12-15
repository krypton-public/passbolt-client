# Re-keying an agent's identity

When an account's private key or passphrase has transited somewhere it should
not have (a transcript, a ticket, a screen share), when a key is suspected
compromised, or on scheduled hygiene: give the account a NEW keypair. This is
different from `SKILL.md`'s **Rotate.** (which rotates one resource's secret
VALUE). Here the IDENTITY changes.

The policy (Rule 9): a new keypair and re-shares from the other members. Never
account recovery, never SSO — a lost or exposed key is re-keyed, not recovered
through the server. Examples here use reserved documentation values only.

## What CE 5.18 does and does not allow

There is no sanctioned way to point an existing account at a different key:
the `gpgkeys` row cannot be swapped through any client or `cake` command, and
a `PUT` cannot carry one. The working path is **delete + re-register**, which
mints a NEW user id. Know what that costs before starting:

- The account's **private resources are deleted with it**. Export, or share
  over and re-vault, anything that must survive (`references/agent-onboarding.md`, §6).
- A user who is the **sole owner of shared content cannot be deleted** — the
  call answers `400 The user cannot be deleted…`. Transfer ownership first
  (share the resource to another user as type 15: `references/agent-onboarding.md`, §6).
- Every share and permission row pointed at the old id **stops applying**.
  Re-share everything the account needs (`references/sharing.md`).
- Resources the account OWNS in someone else's vault listing (its own
  entries) die with it; it re-creates them under the new id afterwards.

## Procedure

Run R1–R2 on the agent's machine, R3–R6 as the server admin, R7–R9 on the
agent's machine again.

**R1. New keypair (agent machine).** `references/agent-onboarding.md` §1,
with two non-negotiables: the key has **no expiry** and an **encryption
subkey**, and the uid label is **fresh** (a value never used before) so its
fingerprint lookups name exactly one key. Write it to a NEW directory —
never over the old account's files.

**R2. Pre-delete checklist (agent machine).** Export or move anything the
account owns that must survive; run `passbolt_share.py audit` and save the
share list (it is the R6 work order). The audit lists resources only, and
the old id's other rows go with it too, so record them here as well: every
folder the account holds a row on (`passbolt_api.py list-folders`, then
`folder-perms <folder-id>` for each) and every group it belongs to
(`passbolt_api.py list-groups`, then `group-members <group-id>` for each).
Note the old user id and fingerprint for the R9 comparison.

**R3. Delete + re-register (admin).**

```bash
passbolt delete user --id <old-user-id> -y
docker exec passbolt-passbolt-1 su -s /bin/bash www-data -c \
  '/usr/share/php/passbolt/bin/cake passbolt register_user \
   -u agent@example.com -f Agent -l Name -r user'
```

The block is labelled `(admin)`: when the shell's default Go CLI config is
not an administrator's, select one with `--config
~/.config/go-passbolt-cli/<admin>.toml` on that line
(`references/client-setup.md`, a second account).

The command prints a `setup/start/<new-user-id>/<token>` link; the token is
UUID-shaped (the parsing note: `references/agent-onboarding.md` §2). Save the
NEW user id — it is not the old one.

**R4. Complete setup (admin).** `references/agent-onboarding.md` §3 with the
NEW public key. Verify: `users_index` shows the new row Active and the old
row Deleted, and the register token reads `active 0`.

**R5. Shared-metadata-key handoff (admin).** As the agent — through a
settings file for the NEW account, not the live one: the live file still
names the deleted account until R7, and a login with it answers `Stage 1
failed: HTTP 400`. Point a second file at the new key directory and the new
fingerprint (`references/agent-onboarding.md` §4, selected per command with
`HERMES_PASSBOLT_CONFIG`).
`passbolt_share.py has-metadata-key` must print `no` for a new account; then
`fix-metadata-key --user <email> --out file` + `--post` (one-shot — a second
`--post` answers `400 … could not be created` with an `_isUnique` complaint).
If it prints `yes` but shared names stay blank, that is the stale-copy repair
in `references/sharing.md`, not this hand-off.

**R6. Re-shares (admin).** Every resource from the R2 list, minimum
permission each; each recorded folder again by its id (`passbolt share
folder --id <folder-id> --user <new-user-id> --type <n>`,
`references/client-quirks.md`); the new account re-added to each recorded
group (`passbolt_api.py group-add <group-id> <user> [--manager]`). If any
secret VALUES also transited, rotate them after this
(`SKILL.md`, **Rotate.**) — re-keying makes the old ACCOUNT unreachable but
changes no stored value.

**R7. Client flip (agent machine).** Point the settings file at the new key
file and the new fingerprint (`references/client-setup.md`, "1. Go CLI (go-passbolt-cli)", for the first account; `references/agent-onboarding.md`, "4. Set up the agent's machine", for a second one), then:

- **Re-run `passbolt_api.py import-key`.** python-gnupg keeps serving the
  old subkey set until the keyring refreshes; until it does, `check-secret`
  and decrypt fail `NO_SECKEY` on the NEW encryption subkey even though the
  files are correct.
- **Re-run the Go CLI `configure`** (the block under `references/agent-onboarding.md`, "4. Set up the agent's machine"). Its toml caches the old key material —
  expect a stale toml to keep failing after the fingerprint flips until the
  configure runs again.

**R8. Sequencing.** R3–R6 first, R7 only after the admin confirms — never
the other way round. A runtime credential (a gateway bearer, say) keeps
working across the flip: it is independent of the vault identity, which is
what makes the lane survive the re-key. If the runtime holds vault READS by
old copy, those go dark at R3 — that is expected and is why the values are
rotated or re-fetched after R6.

**R9. Verify and clean up.** `me` prints the NEW user id and fingerprint; one
re-shared secret decrypts; the old account shows Deleted in `users_index`.
On the admin machine, shred any staging copy of the new key or setup
material — the private key never travels to the admin (Rule 9), and the
public half and token are still account material.

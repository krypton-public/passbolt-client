# passbolt-client

> **This skill contains no secrets or private identifiers.** Everything
> instance-specific comes from your own local config file, which you create
> and never commit.

Store, find, share and rotate secrets in a Passbolt vault from an agent.
This skill is its own repository; installing and running a server is the
sibling skill `passbolt-server`, a separate repository installed beside
this one.
Installing and running a server is the sibling skill `passbolt-server`; an
account on the server is created by an admin (`references/agent-onboarding.md`).

| Path | What it is for |
|---|---|
| `SKILL.md` | The skill: what an agent must and must not do with Passbolt |
| `references/` | Client setup, onboarding, sharing, the resource model, troubleshooting |
| `scripts/passbolt_api.py` | Python client: sign in, list, search, get, create, delete, users, groups, folders |
| `scripts/passbolt_share.py` | Share, unshare, audit and the metadata-key repair |
| `scripts/scrub_check.py` | Keeps secrets and private identifiers out of the skill |
| `config/passbolt.env.example` | Template for your local config; copy it, fill it in, keep it private |

## Install the skill (you already have a Passbolt account)

1. Put the skill where your agent loads skills (run from this folder):

   ```bash
   mkdir -p ~/.hermes/skills/passbolt-client
   cp -r README.md SKILL.md LICENSE references scripts config ~/.hermes/skills/passbolt-client/
   ```

2. Create your local config and protect it:

   ```bash
   mkdir -pm 700 ~/.config/hermes-passbolt   # the -m applies to the LAST
   # component only: a newly created parent ~/.config keeps the default 755
   # (harmless — the files inside are 600 in a 700 dir — or chmod 700 ~/.config)
   cp config/passbolt.env.example ~/.config/hermes-passbolt/env
   chmod 600 ~/.config/hermes-passbolt/env
   ```

   This step and the two after it are for this machine's FIRST account. An
   agent account handed its own key, or any second account, is set up by
   `references/agent-onboarding.md` instead (sections 3 and 4).

   Fill in every `<...>` placeholder in that file. An agent's terminal has no
   tty, where an editor blocks, so write the values without one (two of the
   settings shown; set the rest the same way):

   ```bash
   sed -i -e 's|^PASSBOLT_URL=.*|PASSBOLT_URL=https://your-server.example.com|' \
          -e 's|^PASSBOLT_FINGERPRINT=.*|PASSBOLT_FINGERPRINT=<40 hex characters>|' \
     ~/.config/hermes-passbolt/env
   ```

   At a real terminal you can review the file in your editor instead; an
   agent without a tty has nothing to run here:

   ```bash
   if test -t 0; then ${EDITOR:-vi} ~/.config/hermes-passbolt/env; fi
   ```

3. Install the two client tools. Both read the same account key:
   `references/client-setup.md`.

4. Smoke test, read-only (use the Python that has the client's libraries;
   system `python3` has no `gnupg` module):

   ```bash
   passbolt list resource | head -3
   ~/.venvs/passbolt/bin/python scripts/passbolt_api.py me
   ```

   Both should answer without an auth error once client-setup §3 has run
   with a real account and key. On a fresh install, before
   `passbolt configure`, the Go CLI answers `Error: serverAddress is not
   defined` and the Python client names its first unmet prerequisite — a
   config value it could not read, or `the key <fingerprint> is not in the
   GPG keyring. Run 'passbolt_api.py import-key' first` once the config is
   filled. Those mean the tools ran and your config was parsed, nothing is
   broken.

No account for the agent on your server yet? The admin follows
`references/agent-onboarding.md`.

## What was exercised, and what was not

Install, client setup, the onboarding of a second account, create, read,
share, unshare, groups, folders, rotation and the troubleshooting pages were
each run as written on a clean machine, session by session, against a lab
server and checked by their stated results, in the form this repository has.
A second agent, on a machine of its own given only this skill and one
account's key, installed the tooling, signed in and worked in a folder it
holds with another account.

After an outside review of the scripts, the fixes were checked on the same
server: `check-secret` (match, no match, one changed byte), a share without
a type given, the id checks and the folder commands.

Not run: a group member add that re-encrypts secrets; a share to many
accounts at once; any server other than the lab server (CE 5.18, a
self-signed certificate).

## Rules for anything contributed to this skill

- No hostnames, IP addresses, UUIDs, fingerprints, email addresses, key
  material or passwords belonging to a real installation — yours or anyone
  else's.
- Use reserved documentation values in examples: `example.com`-style names
  and `192.0.2.x` addresses.
- Put the server address, key fingerprint and file paths in your own
  `~/.config/hermes-passbolt/env`, never in a file in this skill.

## Security notes

- Your local config, private key file and Go CLI config
  (`~/.config/go-passbolt-cli/go-passbolt-cli.toml`) hold your private key or
  passphrase in plaintext. Treat them like passwords: mode 600, never copied,
  printed or committed.
- Check them: `references/client-setup.md`, "Where secrets live on this
  machine" has the check — its `stat` line must read 600 for every file and
  its `find` line must print nothing.
- `SKILL.md` sets out the rules: one secret per process, resource UUIDs
  only in notes or transcripts.

## License

WTFPL-2.0 (Do What The Fuck You Want To Public License). See `LICENSE`.

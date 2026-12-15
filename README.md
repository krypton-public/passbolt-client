# passbolt-client

> **This skill contains no secrets or private identifiers.** Everything
> instance-specific comes from your own local config file, which you create
> and never commit.

Store, find, share and rotate secrets in a Passbolt vault from an agent.

Hermes Agent is one such agent framework (its "skills" are markdown
procedure packs loaded from a skills directory at run time); nothing here is
tied to it — the scripts are plain Python 3 (the
`~/.venvs/passbolt/bin/python` in the examples is just an interpreter with
the client's `gnupg`/`httpx` libraries; any Python 3 with those works,
and `passbolt` is the separately installed go-passbolt-cli).
This skill is its own repository. Installing and running a server is the
sibling skill `passbolt-server`, a separate repository installed beside
this one; an account on the server is created by an admin
(`references/agent-onboarding.md`).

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

   Or `git clone <this-repo> ~/.hermes/skills/passbolt-client` instead and
   `git pull` for updates — the copy list above is for installs without git,
   and a clone sidesteps the list going stale as the tree grows.

2. Create your local config and protect it:

   ```bash
   mkdir -pm 700 ~/.config/hermes-passbolt   # the -m applies to the LAST
   # component only: a newly created parent ~/.config keeps its default mode (755 or 775, by umask)
   # (harmless — the files inside are 600 in a 700 dir — or chmod 700 ~/.config)
   cp -n config/passbolt.env.example ~/.config/hermes-passbolt/env   # -n: a settings file that already exists is kept
   chmod 600 ~/.config/hermes-passbolt/env
   ```

   This step and the two after it are for this machine's FIRST account. An
   agent account handed its own key, or any second account, is set up by
   `references/agent-onboarding.md` instead (sections 3 and 4).

   Fill in every `<...>` placeholder in that file. A file that came already
   filled (an operator delivered it) has none: skip this step, because the
   lines below would replace a working value with the placeholder. An agent's
   terminal has no tty, where an editor blocks, so write the values without
   one (two of the settings shown; set the rest the same way):

   ```bash
   sed -i -e 's|^PASSBOLT_URL=.*|PASSBOLT_URL=https://your-server.example.com|' \
          -e 's|^PASSBOLT_FINGERPRINT=.*|PASSBOLT_FINGERPRINT=<40 hex characters>|' \
     ~/.config/hermes-passbolt/env
   ```

   At a real terminal you can review the file in your editor instead; the
   editor would block an agent that has no tty, so the check below skips
   it for them:

   ```bash
   if test -t 0; then ${EDITOR:-vi} ~/.config/hermes-passbolt/env; fi
   ```

3. Install the two client tools. Both read the same account key:
   `references/client-setup.md`.

4. Smoke test, read-only (use the Python that has the client's libraries;
   system `python3` has no `gnupg` module). `scripts/doctor.py` runs these
   checks and the scrub gate in one shot, adding the create/get/delete
   round trip only with `--write`; `--write --share USER` adds the share
   check, and `--go-config FILE` names the Go CLI config file of a second
   account:

   ```bash
   passbolt list resource | head -3
   ~/.venvs/passbolt/bin/python scripts/passbolt_api.py me
   ```

   Both should answer without an auth error once client-setup §1–§2 have put
   the account key in the keyring and the config is filled (on an account
   completed through `references/agent-onboarding.md` §3). On a fresh install, before
   `passbolt configure`, the Go CLI answers `Error: serverAddress is not
   defined` and the Python client names its first unmet prerequisite — a
   config value it could not read, or `the key <fingerprint> is not in the
   GPG keyring. Run 'passbolt_api.py import-key' first` once the config is
   filled. Those mean the tools ran and your config was parsed, nothing is
   broken.

No account for the agent on your server yet? The admin follows
`references/agent-onboarding.md`.

## What was exercised, and what was not

In a clean-room validation loop (one clean machine, session by session,
every page run as written and checked by its stated results) against a
lab server — Passbolt CE 5.18.0, image `5.18.0-1-ce`, self-signed
certificate — these ran clean: install, client setup, the onboarding of
second and third accounts, create, read, search, share, unshare, groups,
folders, rotation, the identity re-key (`references/re-key.md`) and the
troubleshooting pages. That covers every refusal the pages name and every password source
except the `printf` pipe forms (listed below as not run), `check-secret` down to a one-byte difference, a share
without a type given, the CEL parsers, `exec` with and without an exported
variable, group adds that re-encrypt secrets, bulk shares and shares to
several accounts, the metadata-key repair cycle, and every configuration
key set, observed and unset again. The scrub gate was clean at the end of
every session.

Not run in that loop: the KeePass export without its flags (it cannot read
its password without them; `references/client-quirks.md` gives the flags), the avatar
upload, the TOTP examples (they need `pyotp`, which was not installed), the
`printf` pipe forms of the password transfer, and any server other than
the lab server.

## Rules for anything contributed to this skill

- No hostnames, IP addresses, UUIDs, fingerprints, email addresses, key
  material or passwords belonging to a real installation — yours or anyone
  else's.
- Use reserved documentation values in examples: `example.com`-style names
  and `192.0.2.x` addresses.
- Put the server address, key fingerprint and file paths in your own
  `~/.config/hermes-passbolt/env`, never in a file in this skill.

## Security notes

- TLS verification stays on. For a server whose certificate comes from a
  private or intermediate CA — the normal case for a self-hosted install,
  not a lab — import that CA into the system trust store (Debian-style:
  `/usr/local/share/ca-certificates/*.crt` + `update-ca-certificates`) and
  point the Python client at the system bundle with
  `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`
  (`references/client-setup.md`, the trust-store row). `--tlsSkipVerify`
  and `PASSBOLT_VERIFY_SSL=false` are for lab servers with self-signed
  certificates only.
- Your local config, private key file and Go CLI config
  (`~/.config/go-passbolt-cli/go-passbolt-cli.toml`) hold your private key or
  passphrase in plaintext. Treat them like passwords: mode 600, never copied,
  printed or committed.
- Check them: `references/client-setup.md`, "Where secrets live on this
  machine" has the check — its `stat` line must read 600 for every file and
  its `find` line must print nothing.
- `SKILL.md` sets out the rules: one secret per process, resource UUIDs
  only in notes or transcripts.

## Exercised in anger

Outside that loop, the everyday flows were driven against a working CE
5.18 server whose certificate comes from a private intermediate CA (the
normal case for a self-hosted install; the lab server above is not that
server). A second agent, on a machine of its own given only this skill and
one account's key, installed the tooling, signed in and worked in a folder
it holds with another account. The same use covered a full agent identity
re-key with re-shares (`references/re-key.md`), changing a held entry's
secret in place (`references/v5-resource-model.md`, "Updating a
resource"), and the metadata hand-off — with the scrub gate clean at every
step.

## License

WTFPL-2.0 (Do What The Fuck You Want To Public License). See `LICENSE`.

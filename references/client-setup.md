# Client setup

How to install the two Passbolt client tools. Both use the same account key.
Examples use reserved names; put your real values in
`~/.config/hermes-passbolt/env`.

Prerequisites for both:

- A Passbolt user account that finished setup (the server knows its public
  key).
- The account's private key, armored, and its passphrase.
- System packages: `gnupg`, `curl`, `tar`. Python 3.11 or newer for the
  Python client, with its venv module: on Debian and Ubuntu that is the
  `python3-venv` package — `python3 -m venv` fails without it.

## 1. Go CLI (go-passbolt-cli)

The command is `passbolt`. Download a release from the upstream releases
page (`github.com/passbolt/go-passbolt-cli`), verify it, and put it on your
PATH. Check the latest version there before using the version below.

Run this as one block, from any directory: it works in a temporary directory
and leaves nothing behind.

```bash
VERSION=0.5.3            # check the releases page for the current one
tmp=$(mktemp -d) && cd "$tmp"
curl -fsSLO "https://github.com/passbolt/go-passbolt-cli/releases/download/v${VERSION}/go-passbolt-cli_${VERSION}_linux_amd64.tar.gz"
curl -fsSLO "https://github.com/passbolt/go-passbolt-cli/releases/download/v${VERSION}/checksums.txt"
grep "linux_amd64.tar.gz" checksums.txt | sha256sum -c -
mkdir -p ~/.local/bin
tar xzf "go-passbolt-cli_${VERSION}_linux_amd64.tar.gz" passbolt
mv passbolt ~/.local/bin/ && chmod 755 ~/.local/bin/passbolt
cd / && rm -rf "$tmp"
passbolt --version
```

A `.deb` is published alongside if you prefer packages. Debian's default
`~/.profile` puts `~/.local/bin` on PATH for login shells; if the command is
not found, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile.

Configure once; it writes `~/.config/go-passbolt-cli/go-passbolt-cli.toml`
holding your private key and passphrase in plaintext. A SECOND account on
the same machine must not overwrite it: give `configure` its own path with
the global `--config` flag and carry it on every call for that account
(`agent-onboarding.md` §4):

```bash
mkdir -p ~/.config/go-passbolt-cli      # the tool does not create it
passbolt configure \
  --serverAddress https://passbolt.example.com \
  --userPrivateKeyFile ~/.config/hermes-passbolt/private-key.asc \
  --userPassword "$(cat ~/.config/hermes-passbolt/passphrase.txt)"
  # The Go tool takes the passphrase only as an argument: for the moment of
  # this command it is in the process list, and it is then kept in cleartext
  # in the settings file (mode 0600). Run this on the account's own machine.
chmod 600 ~/.config/go-passbolt-cli/go-passbolt-cli.toml
```

- Omit `--tlsSkipVerify` when the system store trusts your server's
  certificate; use it only for a self-signed lab certificate, or after
  importing the signing CA into the system store.
- `--userPrivateKeyFile` takes the armored key file; a key pasted with
  `--userPrivateKey` is replaced by the file form when both are given.
- TOTP enforced for this user? `passbolt configure` already wrote
  `mfamode` and `mfatotptoken` lines: set them to `mfamode = 'noninteractive-totp'`
  and `mfatotptoken = '<base32 seed>'`. Do not add a second pair — two copies of
  a key make the file unreadable (`Error: serverAddress is not defined`).
  Keep `interactive-totp` on a terminal a person sits at; check
  `passbolt --help` for per-command MFA flags on your version.

## 2. Python client

The client is `scripts/passbolt_api.py`, with `scripts/passbolt_share.py`
next to it. It needs two Python packages (`httpx` and `python-gnupg`; add
`pyotp` only to generate TOTP codes as `references/v5-resource-model.md`
shows) and a GPG keyring that holds your key:

```bash
sudo apt install -y gnupg python3-venv                       # or your system's equivalent
python3 -m venv ~/.venvs/passbolt               # keep it out of the system Python
~/.venvs/passbolt/bin/pip install httpx python-gnupg
```

Create the local config, then import the key into the keyring:

```bash
mkdir -pm 700 ~/.config/hermes-passbolt
cp -n config/passbolt.env.example ~/.config/hermes-passbolt/env   # -n: a settings file that already exists is kept
chmod 600 ~/.config/hermes-passbolt/env
# Fill in every <...> placeholder first (README step 2 has the no-editor
# form); at a real terminal you can use the editor instead:
if test -t 0; then ${EDITOR:-vi} ~/.config/hermes-passbolt/env; fi
~/.venvs/passbolt/bin/python scripts/passbolt_api.py import-key
```

`import-key` reads `PASSBOLT_KEY_FILE` and is safe to re-run. Using Hermes'
own Python instead of a separate venv? Install the packages there
(`pip install httpx python-gnupg`, plus `pyotp` only for the TOTP example)
and run the scripts with that interpreter.

## 3. Smoke test (read-only)

```bash
passbolt list resource >/dev/null && echo "Go CLI: signed in"
passbolt --debug list resource 2>&1 | grep -m1 -oE '"keyid":"[0-9a-f]{40}"'   # the key the settings file holds
~/.venvs/passbolt/bin/python scripts/passbolt_api.py me
```

Both must answer without an auth prompt. The second line prints the id of the
key in the settings file: it is this account's fingerprint in lower case;
another id means the file holds another account's key.

| Symptom | Cause and fix |
|---|---|
| `The virtual environment was not created successfully because ensurepip is not available` | The system Python has no venv module. On Debian and Ubuntu: `sudo apt install -y python3-venv` (the `-y` matters: without a terminal the install prompt aborts the install), remove the half-made `~/.venvs/passbolt`, and re-run the `python3 -m venv` line. |
| `400 There is no user associated with this key. User not found.` | The account exists but setup was not completed, or the wrong key was configured. Finish setup first, over plain HTTP with no browser (`references/agent-onboarding.md`, §3). |
| `Stage 1 failed: HTTP 500` | The server cannot use its own key. Server-side problem: `../passbolt-server/server/keyring-recovery.md`. |
| Certificate error from one tool but not the other | The tools use different trust stores. Import the server certificate's signing CA into the system store (Debian-style: copy the CA into `/usr/local/share/ca-certificates/` as a `.crt`, run `update-ca-certificates`) — that fixes curl and the Go CLI. The Python client does NOT follow it: httpx trusts its own bundle (certifi), so point it at the system bundle with `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`, which can sit as one more line in `~/.config/hermes-passbolt/env` (every `KEY=VALUE` line there loads into the environment). Turning verification off is a last resort for a lab server. |
| Prompted for a passphrase each run | GPG agent is not caching it. Set `default-cache-ttl` in `~/.gnupg/gpg-agent.conf`, or keep using the passphrase file the scripts read. |
| `PASSBOLT_FINGERPRINT is not set`, or `PASSBOLT_URL is not set and the Go CLI config has no server address.` | The settings file is missing or not at `~/.config/hermes-passbolt/env`. With no file, the scripts fall back to the Go CLI toml: with that file in place the server address comes from it and the first error is the fingerprint; without it, the address. |

## Where secrets live on this machine

Everything named in this section lives OUTSIDE the skill: the config
directory, the Python environment holding the client's libraries, the GPG
keyring entry, and any imported system CA. A recreated container or rebuilt
runtime loses all four, and a box missing any of them fails `me`
cryptically. Rebuild in this order: re-install the client libraries first
(`passbolt_api.py` imports them before it can do anything, `import-key`
included), then re-import the key (`passbolt_api.py import-key`), re-import
the CA (`update-ca-certificates`), then confirm `~/.config/hermes-passbolt/env`
still has its values — it sits under `~/.config/`, which most rebuilds leave
alone, but verify rather than assume. Last, confirm the server's name still
resolves (`getent hosts <server name>`): a rebuilt machine loses its
`/etc/hosts` line as well (`references/agent-onboarding.md`, §3).

| File | Holds | Protect it |
|---|---|---|
| `~/.config/hermes-passbolt/env` | server address, fingerprint, file paths | `chmod 600` |
| `~/.config/hermes-passbolt/private-key.asc` | your private key | `chmod 600` |
| `~/.config/hermes-passbolt/passphrase.txt` | your passphrase | `chmod 600` |
| `~/.config/go-passbolt-cli/go-passbolt-cli.toml` | private key and passphrase, again | `chmod 600` |
| `~/.gnupg` | the imported private key | default permissions |

Check them (the `find` must print nothing):

```bash
stat -c '%a %n' ~/.config/hermes-passbolt/env \
  ~/.config/hermes-passbolt/private-key.asc ~/.config/hermes-passbolt/passphrase.txt \
  ~/.config/go-passbolt-cli/go-passbolt-cli.toml
find ~/.config/hermes-passbolt ~/.config/go-passbolt-cli -perm /o+r
```

The key and passphrase that open the vault are the one secret kept outside
the vault: out of every other file, and backed up somewhere encrypted.

# Invisible or unreadable resources

A resource exists but a user cannot see it, cannot see its name, or cannot
read the password. Work down this list in order. Run the calls as a user who
can see the resource, or on the server.

## 1. Is there a permission row?

```bash
~/.venvs/passbolt/bin/python scripts/passbolt_share.py audit --user <user>
```

or directly `GET /permissions/resource/<resource-id>.json`. No row for the
user means nothing was shared with them directly: a `Group: <name> -> <permission>`
line means they read it through that group, so share it
(`references/sharing.md`) only when the page shows neither.

## 2. Is there a secret for them?

`GET /secrets/resource/<resource-id>.json` as that user. An error here, with
a permission row present, means the share carried a permission but no secret:
share again so the encrypted secret is sent.

## 3. Was the secret encrypted to their current key?

A key change leaves the secret encrypted to the old key: the user holds one
they cannot decrypt. Fetch the user's current key (`passbolt_share.py resolve
<user>` shows its fingerprint) and, on the server, compare it with the key id
in the stored secret (`gpg --list-packets` on the row's data). An encrypted
packet is addressed to the recipient's encryption SUBKEY, so its key id never
equals the primary key's id: list every id of the recipient's current key
with `gpg --list-keys --with-subkey-fingerprints <fingerprint>` — that
command prints 40-hex fingerprints; the packet's 16-hex key id must equal
the trailing 16 characters of one of the printed fingerprints (the id
belongs to the encryption subkey). None matching means the share went to an
old key: share the resource again with the current key; if the stale entry
survives, withdraw the share and share again.

## 4. Is the metadata envelope complete?

A resource whose metadata lacks `resource_type_id` is hidden by clients while
everything else looks healthy. Decrypt the metadata with the resource's
session key (`references/v5-resource-model.md`, "Reading a resource back")
and check `object_type` and `resource_type_id` are present. (Decrypting
with the shared metadata key instead would also need that key's
passphrase.) If one is missing, create a replacement with
a complete envelope and delete the broken one.

## 5. Does the user hold the shared metadata private key?

"No metadata private key for user" means the user holds no valid copy of the
shared metadata private key: the repair is `references/sharing.md`, symptom
A. Blank NAMES are a different mechanism (session keys, symptom B): one
`passbolt list resource` run as that user fetches them. Check which you have
before deleting anything.

## 6. Is the user looking at the right server?

An account on one Passbolt server does not exist on another. Check the server
address in the user's client config against the one in their browser — or,
when the user runs CLI clients only and there is no browser, against the
acting account's own client config (the `PASSBOLT_URL` setting in its
settings file; `serveraddress` in the Go CLI toml). Two servers in one team
is the usual reason a share "never arrives".

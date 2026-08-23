# Signing keys

`melange.rsa.pub` is the existing North-Lab/builds melange **public** key.
It is not a new keypair. apk verifies `.SIGN.RSA.<pubkey-filename>` inside
`APKINDEX.tar.gz`, so this file must keep the basename `melange.rsa.pub`
and is served at `/os/melange.rsa.pub`.

The matching **private** key is the builds Actions secret
`MELANGE_SIGNING_KEY` (on-disk name `melange.rsa`). CI uses that key to
sign the published index. The apk-repo host does not need it.

Source of the public key (private repo; use `gh` if raw GitHub is 404):

https://raw.githubusercontent.com/North-Lab/builds/main/keys/melange.rsa.pub

The server copies the public key to `os/melange.rsa.pub` in the Store on
first start if missing.

The signature is inside `APKINDEX.tar.gz`; there are no sidecar
`.SIGN.RSA.*` files on disk.

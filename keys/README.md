# Signing keys

`melange.rsa.pub` is the existing North-Lab/builds melange **public** key.
It is not a new keypair. apk verifies `.SIGN.RSA.<pubkey-filename>` inside
`APKINDEX.tar.gz`, so this file must keep the basename `melange.rsa.pub`
and is served at `/os/melange.rsa.pub`.

The matching **private** key is the builds Actions secret
`MELANGE_SIGNING_KEY` (on-disk name `melange.rsa`). This server uses that
same key to sign the published index after each `.apk` PUT or DELETE.
Mount it at `$SIGNING_KEY` (compose: `/secrets/melange.rsa`). Never commit
the private key.

PKCS#1 PEM is what builds writes. PKCS#8 is converted to PKCS#1 the same
way as builds' `write-melange-key.sh`. Encrypted keys are rejected.

Source of the public key (private repo; use `gh` if raw GitHub is 404):

https://raw.githubusercontent.com/North-Lab/builds/main/keys/melange.rsa.pub

The server copies the public key to `$DATA_DIR/os/melange.rsa.pub` on first
start if the data volume does not already have one.

The signature is inside `APKINDEX.tar.gz`; there are no sidecar
`.SIGN.RSA.*` files on disk.

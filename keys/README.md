# Signing public key

This is the existing North-Lab/builds melange **public** key
(`keys/melange.rsa.pub`). It is not a new keypair. apk verifies
`.SIGN.RSA.<pubkey-filename>` inside `APKINDEX.tar.gz`, so this file must
keep the basename `melange.rsa.pub` and is served at `/os/melange.rsa.pub`.

The matching private key stays in the builds Actions secret
`MELANGE_SIGNING_KEY` and must never be copied onto this host.

Source (private repo; use `gh` if raw GitHub is 404):

https://raw.githubusercontent.com/North-Lab/builds/main/keys/melange.rsa.pub

The server copies this file to `$DATA_DIR/os/melange.rsa.pub` on first start
if the data volume does not already have one. Operators can also drop the
same file there by hand.

This server never needs the private signing key. CI signs `.apk` files and
rebuilds `APKINDEX.tar.gz` before upload. The signature is inside that
tarball; there are no sidecar `.SIGN.RSA.*` files on disk.

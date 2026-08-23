# Signing public key

This is the existing North-Lab/builds melange **public** key. It is not a new
keypair. The matching private key stays in the builds Actions secret
`MELANGE_SIGNING_KEY` and must never be copied onto this host.

Source (private repo; use `gh` if raw GitHub is 404):

https://raw.githubusercontent.com/North-Lab/builds/main/keys/melange.rsa.pub

The server copies this file to `$DATA_DIR/melange.rsa.pub` on first start if
the data volume does not already have one. Operators can also drop the same
file into the data directory by hand.

This server never needs the private signing key. CI signs `.apk` files and
rebuilds `APKINDEX.tar.gz` before upload.

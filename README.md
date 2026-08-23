# apk-repo

Self-hosted Wolfi-style APK repository for [North-Lab/builds](https://github.com/North-Lab/builds) custom packages.

This is a dumb HTTP file store. CI owns signing and `melange index --signing-key`. The server never sees `MELANGE_SIGNING_KEY` and never runs `apk index` / `melange index` / `abuild-sign`.

Operational model follows [Creating an Alpine Linux Repository](https://www.erianna.com/creating-a-alpine-linux-repository/) (arch directory + signed `APKINDEX.tar.gz` next to the `.apk` files, public key in the webroot, client repo line is the **base URL without arch**). Adapted for Wolfi/melange:

- No Alpine version channels (`/v3.6/main/…`). Wolfi-flat: `/os/$arch/`.
- Index+sign happens in builds CI (`melange index --signing-key`), not a PHP latest-version picker or an on-server `apk index`.
- Package identity is melange's `$name-$version-r$epoch.apk`, not `$ver~$arch`.
- Same filename + different bytes is forbidden (409). Replace by bumping epoch. Keep old files.

Wolfi and Alpine share **APKv2** (same `.apk` / `APKINDEX.tar.gz` format) but they are **not ABI-compatible worlds**. Do not mix this repo with Alpine `main`. Consumers keep `https://packages.wolfi.dev/os` for Wolfi deps and add this repo for North-Lab custom packages.

## Layout

Matches Wolfi (`https://packages.wolfi.dev/os`). Clients add the base without arch (`https://host/os`) and fetch `$base/$arch/APKINDEX.tar.gz`.

```text
/os/<arch>/*.apk
/os/<arch>/APKINDEX.tar.gz
/os/melange.rsa.pub
```

The public key basename **must** match the signer inside `APKINDEX.tar.gz` (`.SIGN.RSA.melange.rsa.pub`). That is the existing builds key `keys/melange.rsa.pub` — not a new name or keypair.

The signature lives **inside** `APKINDEX.tar.gz` (gzip prefix). This server does not write sidecar `.SIGN.RSA.*` files.

v0 architecture is `x86_64` (builds is linux/amd64 today). Other arch directories are accepted if uploaded (`aarch64`, …).

## Run

```bash
cp .env.example .env
# set PUBLISH_TOKEN to a long random string
docker compose up --build
```

That serves an empty repo on `http://127.0.0.1:8080`. Persist packages in the `apk-data` volume.

Put Caddy or nginx in front for TLS (the blog used nginx `autoindex` over the repo tree). This process is that webroot: public GET, token PUT. Do not use `--allow-untrusted`; clients install `melange.rsa.pub`.

| Variable | Purpose |
| --- | --- |
| `PORT` | Host port (default `8080`) |
| `PUBLISH_TOKEN` | Bearer token for writes. Empty token → all writes 401 |
| `DATA_DIR` | On-disk tree (default `/data` in the container) |

No secrets belong in git. Keep this GitHub repository private.

### Public key

[`keys/melange.rsa.pub`](keys/melange.rsa.pub) is the **existing** public key from builds. The private key stays in the builds Actions secret `MELANGE_SIGNING_KEY`.

On first start the server copies it to `$DATA_DIR/os/melange.rsa.pub` if missing. Operators can also drop the same file there by hand:

```bash
# builds is private — use gh if raw.githubusercontent.com 404s
gh api repos/North-Lab/builds/contents/keys/melange.rsa.pub \
  --jq .content | base64 -d > /path/to/volume/os/melange.rsa.pub
```

## HTTP API

Public (no auth):

- `GET /` — tiny status page
- `GET /healthz`
- `GET /os/melange.rsa.pub` (`GET /melange.rsa.pub` redirects here)
- `GET /os/` and `GET /os/<arch>/` — listings
- `GET /os/<arch>/<filename>` — `.apk` and `APKINDEX.tar.gz`

`APKINDEX.tar.gz` is served with `Cache-Control: no-store`. `.apk` files are `public, max-age=31536000, immutable`.

Authenticated (`Authorization: Bearer $PUBLISH_TOKEN`):

- `PUT /os/<arch>/<filename>` — `.apk` or `APKINDEX.tar.gz`
- `DELETE /os/<arch>/<filename>`
- `POST /publish` — tar, tar.gz, or zip of `packages/<arch>/` (or `<arch>/`, or files at the archive root with `?arch=x86_64`)

Writes reject path traversal, sidecar `.SIGN.*` names, and anything that is not `*.apk` or `APKINDEX.tar.gz`. Putting an existing `.apk` name with **different bytes** returns **409**; identical bytes are idempotent (200). `APKINDEX.tar.gz` may be replaced (CI rebuilds it).

## Publish from CI

After builds produces `packages/x86_64/*.apk` and a signed `packages/x86_64/APKINDEX.tar.gz`:

```bash
export REPO_URL=https://apk.example.com
export PUBLISH_TOKEN=...   # store as an Actions secret, not MELANGE_SIGNING_KEY
./scripts/publish.sh packages
```

`publish.sh` PUTs `.apk` files first, then `APKINDEX.tar.gz`. It does not upload `.SIGN.*` sidecars.

Example later step for North-Lab/builds (do not put the token in the workflow file):

```yaml
- name: Publish APK repo
  if: github.ref == 'refs/heads/main'
  env:
    REPO_URL: ${{ secrets.APK_REPO_URL }}
    PUBLISH_TOKEN: ${{ secrets.APK_REPO_TOKEN }}
  run: ./scripts/publish.sh packages
```

If you ever rebuild an index off-box, a dockerized Alpine/melange `melange index --signing-key` is the equivalent of the blog's `apk index` + `abuild-sign` container. Prefer the CI-produced signed index uploaded as a file. This server still does not hold the private key.

## Consume

Point apk/apko at **this** repo for custom packages **and** keep Wolfi for the rest. Clients add the base without arch.

### apko YAML

```yaml
contents:
  keyring:
    - https://packages.wolfi.dev/os/wolfi-signing.rsa.pub
    - https://apk.example.com/os/melange.rsa.pub
  repositories:
    - https://packages.wolfi.dev/os
    - https://apk.example.com/os
  packages:
    - unrar
    - wolfi-base
```

Until this remote exists, builds still uses the local tree (`@local ./packages` plus `./keys/melange.rsa.pub`), which is the same files this server stores.

### apk on a machine or image

```sh
echo "https://apk.example.com/os" >> /etc/apk/repositories
wget -O /etc/apk/keys/melange.rsa.pub https://apk.example.com/os/melange.rsa.pub
apk update
apk add unrar
```

Do not pass `--allow-untrusted`. The key filename in `/etc/apk/keys/` must stay `melange.rsa.pub` so it matches `.SIGN.RSA.melange.rsa.pub` inside the index.

## What this is not

- Not a signing service
- Not an Alpine CDN, Alpine `main` mirror, or Wolfi cache
- Not a package builder (see North-Lab/builds)
- Not a version-picker script: keep files, bump epoch to replace

## Develop

```bash
go test ./...
PUBLISH_TOKEN=dev DATA_DIR=./data PORT=8080 go run .
```

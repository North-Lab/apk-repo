# apk-repo

Self-hosted Wolfi-style APK repository for [North-Lab/builds](https://github.com/North-Lab/builds) custom packages.

This is a dumb HTTP file store. CI owns signing and `melange index`. The server never sees `MELANGE_SIGNING_KEY` and never runs `apk index` / `melange index`.

Wolfi and Alpine `.apk` files share a format, but they are **not interchangeable worlds**. This repo is for North-Lab/builds (Wolfi-style) packages consumed **alongside** `https://packages.wolfi.dev/os`, not as a replacement Alpine mirror.

## Layout

Matches Wolfi (`https://packages.wolfi.dev/os`) with the public key at the repo root:

```text
/os/<arch>/*.apk
/os/<arch>/APKINDEX.tar.gz
/melange.rsa.pub
```

v0 architecture is `x86_64` (builds is linux/amd64 today). Other arch directories are accepted if uploaded (`aarch64`, …).

## Run

```bash
cp .env.example .env
# set PUBLISH_TOKEN to a long random string
docker compose up --build
```

That serves an empty repo on `http://127.0.0.1:8080`. Persist packages in the `apk-data` volume.

| Variable | Purpose |
| --- | --- |
| `PORT` | Host port (default `8080`) |
| `PUBLISH_TOKEN` | Bearer token for writes. Empty token → all writes 401 |
| `DATA_DIR` | On-disk tree (default `/data` in the container) |

No secrets belong in git. Keep this GitHub repository private.

### Public key

The file at [`keys/melange.rsa.pub`](keys/melange.rsa.pub) is the **existing** public key from builds (`keys/melange.rsa.pub`). It is not a new keypair. The private key stays in the builds Actions secret `MELANGE_SIGNING_KEY`.

On first start the server copies the bundled public key into `$DATA_DIR/melange.rsa.pub` if the volume does not already have one. If you prefer to supply it yourself:

```bash
# builds is private — use gh if raw.githubusercontent.com 404s
gh api repos/North-Lab/builds/contents/keys/melange.rsa.pub \
  --jq .content | base64 -d > /path/to/volume/melange.rsa.pub
```

## HTTP API

Public (no auth):

- `GET /` — tiny status page
- `GET /healthz`
- `GET /melange.rsa.pub`
- `GET /os/` and `GET /os/<arch>/` — listings
- `GET /os/<arch>/<filename>` — `.apk`, `APKINDEX.tar.gz`, `.SIGN.*`

Authenticated (`Authorization: Bearer $PUBLISH_TOKEN`):

- `PUT /os/<arch>/<filename>`
- `DELETE /os/<arch>/<filename>`
- `POST /publish` — tar, tar.gz, or zip of `packages/<arch>/` (or `<arch>/`, or files at the archive root with `?arch=x86_64`)

Writes reject path traversal and any name that is not `*.apk`, `APKINDEX.tar.gz`, or `.SIGN.*`.

## Publish from CI

After builds produces `packages/x86_64/*.apk` and `packages/x86_64/APKINDEX.tar.gz`:

```bash
export REPO_URL=https://apk.example.com
export PUBLISH_TOKEN=...   # store as an Actions secret, not MELANGE_SIGNING_KEY
./scripts/publish.sh packages
```

`publish.sh` PUTs every allowed file. Apks go up first, `APKINDEX.tar.gz` last.

Example later step for North-Lab/builds (do not put the token in the workflow file):

```yaml
- name: Publish APK repo
  if: github.ref == 'refs/heads/main'
  env:
    REPO_URL: ${{ secrets.APK_REPO_URL }}
    PUBLISH_TOKEN: ${{ secrets.APK_REPO_TOKEN }}
  run: ./scripts/publish.sh packages
```

Checkout this repo (or copy `scripts/publish.sh`) from the builds workflow when you wire it up.

## Consume

Point apk/apko at **this** repo for custom packages **and** keep Wolfi for the rest.

### apko YAML

```yaml
contents:
  keyring:
    - https://packages.wolfi.dev/os/wolfi-signing.rsa.pub
    - https://apk.example.com/melange.rsa.pub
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
wget -O /etc/apk/keys/melange.rsa.pub https://apk.example.com/melange.rsa.pub
apk update
apk add unrar
```

Replace `apk.example.com` with the host you reverse-proxy this service behind. GET of `/os/**` and `/melange.rsa.pub` is unauthenticated so apk/apko can fetch them.

## What this is not

- Not a signing service
- Not an Alpine CDN or a Wolfi cache
- Not a package builder (see North-Lab/builds)

## Develop

```bash
go test ./...
PUBLISH_TOKEN=dev DATA_DIR=./data PORT=8080 go run .
```

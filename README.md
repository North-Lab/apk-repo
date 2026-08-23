# apk-repo

Self-hosted Wolfi-style APK repository for [North-Lab/builds](https://github.com/North-Lab/builds) custom packages.

CI signs each `.apk` and the published `APKINDEX.tar.gz`. This host is store + serve: it does not merge or sign the index. After a successful main package build, CI PUTs the new `.apk` files, GETs the current `APKINDEX.tar.gz` (404 if none), merges new package records locally, signs with the builds key (`.SIGN.RSA.melange.rsa.pub`), and PUTs the CI-signed index.

A per-job index of only that build's packages would wipe the arch. The server **rejects** an index replace that drops any existing package identity (`P:` + `V:`, i.e. `$name-$version-r$epoch.apk`). First upload (no existing index) is OK.

Operational model follows [Creating an Alpine Linux Repository](https://www.erianna.com/creating-a-alpine-linux-repository/) (arch directory + signed `APKINDEX.tar.gz` next to the `.apk` files, public key in the webroot, client repo line is the **base URL without arch**). Adapted for Wolfi/melange:

- No Alpine version channels (`/v3.6/main/…`). Wolfi-flat: `/os/$arch/`.
- CI owns merge+sign (same key as North-Lab/builds). The host does not run `melange index`.
- Package identity is `$name-$version-r$epoch.apk`, not `$ver~$arch`.
- Same apk filename + different bytes is a hard **409**. Do not overwrite. Increment `package.epoch` and publish `$name-$version-r$newEpoch.apk`. Keep the old file.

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

That serves an empty repo on `http://127.0.0.1:8080` through **in-process Caddy** (one binary). GET/PUT/DELETE `/os` go through the app Store — Caddy does not `file_server` `DATA_DIR`.

Compose’s default backend is **MinIO** (`STORE=s3`, path-style). To keep packages on the local volume instead:

```bash
STORE=fs docker compose up --build --scale minio=0 --scale minio-init=0
```

To point at an existing MinIO/Garage/R2/Ceph/AWS bucket, set `S3_ENDPOINT` (empty = AWS), `S3_BUCKET`, `S3_PATH_STYLE`, and credentials. **Single-writer:** the in-process per-arch lock is not shared across replicas — do not run two apk-repo instances against one bucket yet.

Local/dev is HTTP-only (`AUTO_HTTPS=off`). For TLS, set `DOMAIN`, `AUTO_HTTPS=on`, and `CLOUDFLARE_API_TOKEN` so Caddy obtains a certificate with the **Cloudflare DNS-01** challenge (works when the zone is proxied and `:80` is not public). Without a token, automatic HTTPS falls back to HTTP-01. Do not use `--allow-untrusted`; clients install `melange.rsa.pub`.

| Variable | Purpose |
| --- | --- |
| `PORT` | When `AUTO_HTTPS` is off, the HTTP listen port (default `8080`). When `AUTO_HTTPS` is on, plaintext `/healthz` only (default `8080`, in-container; do not publish). Public clients use `:443`. |
| `PUBLISH_TOKEN` | Bearer token for writes. Empty token → all writes 401 |
| `DATA_DIR` | Local scratch / Caddy state (default `/data`). Package objects live in Store |
| `STORE` | `s3` (default when `S3_BUCKET` is set) or `fs`. Tests and compose-without-MinIO use `fs` |
| `S3_BUCKET` | Bucket name. Required for `STORE=s3` |
| `S3_PREFIX` | Optional key prefix inside the bucket |
| `S3_ENDPOINT` | S3 API URL (empty = AWS). MinIO/Garage/R2/Ceph set this |
| `S3_REGION` | Region (default `us-east-1`). Also accepts `AWS_REGION` / `AWS_DEFAULT_REGION` |
| `S3_PATH_STYLE` | `true` for MinIO and most self-hosted S3 |
| `AWS_ACCESS_KEY_ID` | Access key. Alias: `AWS_ACCESS_ID`. With secret, passed as static SDK credentials |
| `AWS_SECRET_ACCESS_KEY` | Secret key. Never commit |
| `AWS_SESSION_TOKEN` | Optional session token |
| `AWS_PROFILE` | Shared-config profile when no static key+secret |
| `AWS_SHARED_CREDENTIALS_FILE` | Path to a credentials file (or default chain / IRSA / instance role) |
| `AWS_CONFIG_FILE` | Path to an AWS config file |

Every S3/AWS setting above also accepts Docker/K8s secret files. For a logical name `FOO`: `FOO` (non-empty env) wins, then `FOO_FILE`, then `FOO__FILE`. The file is read and a trailing newline is trimmed. A missing file is a startup error. Empty file is an empty value. File contents are never logged.

```bash
# Compose / K8s secret mount
AWS_SECRET_ACCESS_KEY_FILE=/run/secrets/aws_secret
# Joe's alternate form
AWS_SECRET_ACCESS_KEY__FILE=/run/secrets/aws_secret
```

If access key + secret resolve (env or file), they are passed as static credentials so they do not need to be in the process environment. Otherwise the default AWS chain is used (IRSA, instance role, shared config).

| Variable | Purpose |
| --- | --- |
| `SIGNING_KEY` | Optional. Not required in production. CI has `MELANGE_SIGNING_KEY`; the apk-repo host does not |
| `DOMAIN` | Hostname for automatic HTTPS (empty for local HTTP) |
| `AUTO_HTTPS` | `on` / `off`. Default `on` when `DOMAIN` is set, `off` otherwise. Compose sets `off`. `on` without `DOMAIN` stays off. |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API token with **Zone.Zone:Read** and **Zone.DNS:Edit** on the zone. Enables DNS-01. Never commit. |
| `CF_API_TOKEN` | Alias for `CLOUDFLARE_API_TOKEN` (name used in the caddy-dns/cloudflare README) |

No secrets belong in git. Keep this GitHub repository private.

### Public key

[`keys/melange.rsa.pub`](keys/melange.rsa.pub) is the **existing** public key from builds. The matching private key is the builds Actions secret `MELANGE_SIGNING_KEY` (filename `melange.rsa`).

On first start the server Puts the bundled public key to `os/melange.rsa.pub` in the Store if missing. With `STORE=fs` that is `$DATA_DIR/os/melange.rsa.pub`. Operators can also put the same object by hand.

```bash
# builds is private — use gh if raw.githubusercontent.com 404s
gh api repos/North-Lab/builds/contents/keys/melange.rsa.pub \
  --jq .content | base64 -d > /path/to/volume/os/melange.rsa.pub
```

### Signing key

`MELANGE_SIGNING_KEY` lives in North-Lab/builds CI. The apk-repo host does **not** need the private key. Public filename stays `melange.rsa.pub` so `.SIGN.RSA.melange.rsa.pub` inside the CI-signed index matches.

`SIGNING_KEY` on this host is optional (admin helper only). Do not invent a new keypair.

## Caddy

`apk-repo` imports [`github.com/caddyserver/caddy/v2`](https://github.com/caddyserver/caddy) and starts it from `main` with `caddy.Run`. A small `http.handlers.apk_repo` module serves the existing mux (GET `/os/**`, PUT/DELETE, auth). [`github.com/caddy-dns/cloudflare`](https://github.com/caddy-dns/cloudflare) is compiled in (`import _`) — the library equivalent of `xcaddy build --with github.com/caddy-dns/cloudflare`. There is no separate `caddy`/`nginx` container.

| Mode | Env | Listen / challenge |
| --- | --- | --- |
| Local / compose | `AUTO_HTTPS=off` (default when `DOMAIN` is empty) | `:${PORT}` (8080) HTTP (full repo) |
| Production TLS + token | `DOMAIN=apk.example.com` `AUTO_HTTPS=on` `CLOUDFLARE_API_TOKEN=…` | `:443` HTTPS (repo, **DNS-01** via Cloudflare) plus `:${PORT}` HTTP (`/healthz` only) |
| Production TLS, no token | `DOMAIN` + `AUTO_HTTPS=on` only | `:443` HTTPS (repo, HTTP-01 on `:80`) plus `:${PORT}` HTTP (`/healthz` only) |

When the token is set, the generated config is the JSON form of:

```caddyfile
tls {
	dns cloudflare {env.CLOUDFLARE_API_TOKEN}
}
```

HTTP-01 and TLS-ALPN are disabled in that path so issuance works behind a Cloudflare proxy. Certificates persist under `$DATA_DIR/caddy`. The token is an env/secret — never commit it.

When `AUTO_HTTPS` is on, Caddy runs **two HTTP servers in the same process**:

- **Repo** on `:443` with a host matcher of `DOMAIN` (GET/PUT `/os`, publish, etc.).
- **Health** on `:${PORT}` (default `8080`) with `automatic_https` disabled, **no host matcher** (so `127.0.0.1` works), and a route for `/healthz` only. PUT/publish are not served on this port.

Compose / TrueNAS healthchecks can stay `wget http://127.0.0.1:8080/healthz`. That is an in-container probe; **do not publish 8080**.

For client traffic, publish **host 20443 → container 443** (or host 443 → 443). Mapping `20443:8080` is wrong once TLS is on — the repo is not on 8080. Publish `80` only if you are not using DNS-01.

## HTTP API

Public (no auth):

- `GET /` — tiny status page
- `GET /healthz` — also on plaintext `PORT` when `AUTO_HTTPS` is on (health listener only; no `/os` or writes)
- `GET /os/melange.rsa.pub` (`GET /melange.rsa.pub` redirects here)
- `GET /os/` and `GET /os/<arch>/` — listings
- `GET /os/<arch>/<filename>` — `.apk` and `APKINDEX.tar.gz`

`.apk` GET honors HTTP `Range` (`Accept-Ranges: bytes`) and returns **206 Partial Content** with `Content-Range` so Bazel/rules_apko can hash the data tarball slice (`data.checksum`) instead of the whole signed file. A full GET is still **200** with the complete signed apk. `APKINDEX.tar.gz` Range is also honored when the store can serve it.

`APKINDEX.tar.gz` is served with `Cache-Control: no-store`. `.apk` files are `public, max-age=31536000, immutable`.

Authenticated (`Authorization: Bearer $PUBLISH_TOKEN`):

- `PUT /os/<arch>/<name>.apk` — store an apk (no reindex)
- `PUT /os/<arch>/APKINDEX.tar.gz` — store a CI-signed index (token required; drop-guard)
- `DELETE /os/<arch>/<name>.apk` — remove an apk (does not rewrite the index)
- `POST /publish` — tar, tar.gz, or zip of `packages/<arch>/*.apk` (or `<arch>/`, or files at the archive root with `?arch=x86_64`). `APKINDEX.tar.gz` members are ignored; PUT the index separately

Writes reject path traversal, sidecar `.SIGN.*` names, and anything that is not a plausible APKv2 `*.apk` (concatenated gzip with `.PKGINFO`). Junk is **400** and is not stored.

**PUT `APKINDEX.tar.gz`** must look like a signed index (`APKINDEX` member; lab-key signer `.SIGN.RSA.melange.rsa.pub`, `.SIGN.RSA256.melange.rsa.pub`, or `.SIGN.RSA256.melange.rsa` if a signature member is present). The new package set must be a **superset** of the existing catalog. A one-package index over a two-package catalog is **409** (JSON lists `dropped`). First upload (no existing index) is accepted.

Same apk `name-version-epoch` filename + **different contents** is a hard **409** (JSON: filename, existing/uploaded sha256, hint to increment `package.epoch`). Identical apk bytes are 200. `publish.sh` prints the 409 body and exits; it does not retry.

`SIGNING_KEY` is **not** required. GET, apk PUT, and index PUT work without it.

The per-arch mutex is in-process only: **do not run two replicas against one bucket**.

## How the index is published

CI owns merge+sign. After a successful main package build:

1. PUT only the new signed `.apk` files
2. GET current `APKINDEX.tar.gz` (tiny; 404 if none)
3. Merge new package records into that catalog locally, sign with the builds key (`.SIGN.RSA.melange.rsa.pub`)
4. PUT the CI-signed `APKINDEX.tar.gz`

The host stores and serves those objects. It does not download other `.apk` files and does not run `melange index`.

Alpine `apk index` + `abuild-sign` would also produce a valid APKv2 index; this repo prefers `melange` to match North-Lab/builds.

## Publish from CI

After builds produces `packages/x86_64/*.apk` (each job may only have its own apk):

```bash
export REPO_URL=https://apk.example.com
export PUBLISH_TOKEN=...   # store as an Actions secret
./scripts/publish.sh packages
```

`publish.sh` PUTs `*.apk` first, then `APKINDEX.tar.gz` if present. CI must merge and sign the index (builds has `MELANGE_SIGNING_KEY`) before upload. A job-local index of only that job's packages is rejected by the drop-guard.

Local image builds can still index `./packages` for apko. That local tree is not what this server serves.

Example later step for North-Lab/builds (do not put the token in the workflow file):

```yaml
- name: Publish APK repo
  if: github.ref == 'refs/heads/main'
  env:
    REPO_URL: ${{ secrets.APK_REPO_URL }}
    PUBLISH_TOKEN: ${{ secrets.APK_REPO_TOKEN }}
  run: ./scripts/publish.sh packages
```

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

Until this remote exists, builds still uses the local tree (`@local ./packages` plus `./keys/melange.rsa.pub`).

### apk on a machine or image

```sh
echo "https://apk.example.com/os" >> /etc/apk/repositories
wget -O /etc/apk/keys/melange.rsa.pub https://apk.example.com/os/melange.rsa.pub
apk update
apk add unrar
```

Do not pass `--allow-untrusted`. The key filename in `/etc/apk/keys/` must stay `melange.rsa.pub` so it matches `.SIGN.RSA.melange.rsa.pub` inside the index.

## What this is not

- Not a package builder (see North-Lab/builds)
- Not an Alpine CDN, Alpine `main` mirror, or Wolfi cache
- Not a version-picker script: keep files, bump epoch to replace
- Not a package index signer: CI owns merge+sign; the host stores the result

## Develop

```bash
go test -tags=nobadger,nomysql,nopgx ./...
PUBLISH_TOKEN=dev DATA_DIR=./data PORT=8080 AUTO_HTTPS=off go run .
```

Unit tests cover apk PUT without reindex, drop-guard (one-package index over a two-package catalog is 409), and startup without `SIGNING_KEY`.

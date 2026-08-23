# apk-repo

Self-hosted Wolfi-style APK repository for [North-Lab/builds](https://github.com/North-Lab/builds) custom packages.

CI signs each `.apk`. This server is the source of truth for the **published** `APKINDEX.tar.gz`: after every successful `.apk` PUT or DELETE it rebuilds a full signed index from every `os/<arch>/*.apk` currently in the Store. Do not upload `APKINDEX.tar.gz` from CI — a per-job index would wipe every other package from that arch.

Operational model follows [Creating an Alpine Linux Repository](https://www.erianna.com/creating-a-alpine-linux-repository/) (arch directory + signed `APKINDEX.tar.gz` next to the `.apk` files, public key in the webroot, client repo line is the **base URL without arch**). Adapted for Wolfi/melange:

- No Alpine version channels (`/v3.6/main/…`). Wolfi-flat: `/os/$arch/`.
- The server runs `melange index` (same tool as builds). CI does not run `melange index` for the remote repo. Local image builds can still index `./packages` for apko.
- Package identity is melange's `$name-$version-r$epoch.apk`, not `$ver~$arch`.
- Same filename + different bytes is a hard **409**. Do not overwrite. Increment melange `package.epoch` and publish `$name-$version-r$newEpoch.apk`. Keep the old file.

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
# place the builds private key at secrets/melange.rsa (see Signing key)
mkdir -p secrets
# copy MELANGE_SIGNING_KEY / melange.rsa onto the host; do not commit it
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
| `PORT` | Host port (default `8080`) |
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
| `SIGNING_KEY` | Path to the builds RSA private key (PKCS#1 PEM). Required for PUT/DELETE. Empty or missing → **503** on writes; GET still works |
| `SIGNING_KEY_FILE` | Host path compose bind-mounts at `/secrets/melange.rsa` (default `./secrets/melange.rsa`) |
| `MELANGE_BIN` | `melange` binary used to rebuild the index (default `/usr/bin/melange` in the image) |
| `DOMAIN` | Hostname for automatic HTTPS (empty for local HTTP) |
| `AUTO_HTTPS` | `on` / `off`. Default `on` when `DOMAIN` is set, `off` otherwise. Compose sets `off`. `on` without `DOMAIN` stays off. |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API token with **Zone.Zone:Read** and **Zone.DNS:Edit** on the zone. Enables DNS-01. Never commit. |
| `CF_API_TOKEN` | Alias for `CLOUDFLARE_API_TOKEN` (name used in the caddy-dns/cloudflare README) |

No secrets belong in git. Keep this GitHub repository private. Never commit `secrets/melange.rsa`.

Create `secrets/melange.rsa` **before** `docker compose up`. Compose bind-mounts that path; a missing source is created as a directory and `SIGNING_KEY` will not be a PEM file.

### Public key

[`keys/melange.rsa.pub`](keys/melange.rsa.pub) is the **existing** public key from builds. The matching private key is the builds Actions secret `MELANGE_SIGNING_KEY` (filename `melange.rsa`).

On first start the server Puts the bundled public key to `os/melange.rsa.pub` in the Store if missing. With `STORE=fs` that is `$DATA_DIR/os/melange.rsa.pub`. Operators can also put the same object by hand.

```bash
# builds is private — use gh if raw.githubusercontent.com 404s
gh api repos/North-Lab/builds/contents/keys/melange.rsa.pub \
  --jq .content | base64 -d > /path/to/volume/os/melange.rsa.pub
```

### Signing key

The server signs `APKINDEX.tar.gz` with the **same** RSA key builds uses. Public filename stays `melange.rsa.pub` so `.SIGN.RSA.melange.rsa.pub` matches.

Mount the private key via compose (read-only volume). Do not invent a new keypair. PKCS#1 PEM is what builds writes (`write-melange-key.sh`). PKCS#8 is accepted and converted to PKCS#1 the same way. Encrypted keys are rejected.

## Caddy

`apk-repo` imports [`github.com/caddyserver/caddy/v2`](https://github.com/caddyserver/caddy) and starts it from `main` with `caddy.Run`. A small `http.handlers.apk_repo` module serves the existing mux (GET `/os/**`, PUT/DELETE, auth, reindex). [`github.com/caddy-dns/cloudflare`](https://github.com/caddy-dns/cloudflare) is compiled in (`import _`) — the library equivalent of `xcaddy build --with github.com/caddy-dns/cloudflare`. There is no separate `caddy`/`nginx` container.

| Mode | Env | Listen / challenge |
| --- | --- | --- |
| Local / compose | `AUTO_HTTPS=off` (default when `DOMAIN` is empty) | `:${PORT}` (8080) HTTP |
| Production TLS + token | `DOMAIN=apk.example.com` `AUTO_HTTPS=on` `CLOUDFLARE_API_TOKEN=…` | `:443` HTTPS, **DNS-01** via Cloudflare |
| Production TLS, no token | `DOMAIN` + `AUTO_HTTPS=on` only | `:443` HTTPS, HTTP-01 on `:80` |

When the token is set, the generated config is the JSON form of:

```caddyfile
tls {
	dns cloudflare {env.CLOUDFLARE_API_TOKEN}
}
```

HTTP-01 and TLS-ALPN are disabled in that path so issuance works behind a Cloudflare proxy. Certificates persist under `$DATA_DIR/caddy`. Publish `443` (and `80` if you are not using DNS-01) on the host when using TLS. The token is an env/secret — never commit it.

## HTTP API

Public (no auth):

- `GET /` — tiny status page
- `GET /healthz`
- `GET /os/melange.rsa.pub` (`GET /melange.rsa.pub` redirects here)
- `GET /os/` and `GET /os/<arch>/` — listings
- `GET /os/<arch>/<filename>` — `.apk` and `APKINDEX.tar.gz`

`APKINDEX.tar.gz` is served with `Cache-Control: no-store`. `.apk` files are `public, max-age=31536000, immutable`.

Authenticated (`Authorization: Bearer $PUBLISH_TOKEN`):

- `PUT /os/<arch>/<name>.apk` — store an apk, then rebuild that arch's full signed index
- `DELETE /os/<arch>/<name>.apk` — remove an apk, then rebuild
- `POST /publish` — tar, tar.gz, or zip of `packages/<arch>/*.apk` (or `<arch>/`, or files at the archive root with `?arch=x86_64`). `APKINDEX.tar.gz` members are ignored

Writes reject path traversal, sidecar `.SIGN.*` names, and anything that is not a plausible APKv2 `*.apk` (concatenated gzip with `.PKGINFO`). Junk is **400** and is not stored. **PUT of `APKINDEX.tar.gz` is rejected** (400) with an error that the server owns the index.

Same `name-version-epoch` filename + **different contents** is a hard **409** (JSON: filename, existing/uploaded sha256, hint to increment `package.epoch`). That is how CI learns a toolchain/dep rebuild needs a new epoch. Identical bytes are idempotent (200) and still trigger a rebuild. `publish.sh` prints the 409 body and exits; it does not retry.

A new apk is written through Store, then the index is rebuilt and Put only on success. If validate or reindex fails for a **new** file, that object is deleted and the previous `APKINDEX.tar.gz` is left untouched so one poison package cannot 500 every later publish on that arch.

PUT/DELETE without a configured `SIGNING_KEY` return **503**. GET is unaffected. `SIGNING_KEY` stays on a local secret mount — it is never stored in S3.

Concurrent publishes of the same arch take a per-arch mutex around write + `melange index`. That lock is in-process only: **do not run two replicas against one bucket**.

## How the index is rebuilt

Reindex is incremental so a publish does not pull the whole arch tree onto the VM.

**PUT:** scratch gets only the new `.apk` plus the current `os/<arch>/APKINDEX.tar.gz` (if any). Then:

```bash
# first package for the arch
melange index -o APKINDEX.tar.gz -a <arch> --signing-key $SIGNING_KEY new.apk

# later publishes
melange index -o APKINDEX.tar.gz -a <arch> --signing-key $SIGNING_KEY --merge --source APKINDEX.tar.gz new.apk
```

**DELETE:** download the current index only, drop that filename from `APKINDEX`, and re-sign with `melange sign-index --signing-key $SIGNING_KEY --force APKINDEX.tar.gz`. Other `.apk` objects stay in the Store and are not downloaded.

Scratch is removed afterwards. Index objects get `Cache-Control: no-store`; `.apk` objects are immutable. A full-tree List+download is a logged fallback only if the installed `melange` cannot `--merge` (old binary).

The image copies `melange` from `cgr.dev/chainguard/melange`. `scripts/reindex.sh` is an operator full-tree repair for a local directory — not the default publish path.

Alpine `apk index` + `abuild-sign` would also produce a valid APKv2 index; this repo prefers `melange` to match North-Lab/builds.

## Publish from CI

After builds produces `packages/x86_64/*.apk` (each job may only have its own apk):

```bash
export REPO_URL=https://apk.example.com
export PUBLISH_TOKEN=...   # store as an Actions secret
./scripts/publish.sh packages
```

`publish.sh` PUTs `*.apk` only. It does not upload `APKINDEX.tar.gz` or `.SIGN.*` sidecars. Do not run `melange index` in CI for the remote repo — a job-local index would list only that job's packages.

Local image builds can still run `melange index` over `./packages` for apko. That local tree is not what this server serves.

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
- Not a place to upload a CI-built `APKINDEX.tar.gz`

## Develop

```bash
go test -tags=nobadger,nomysql,nopgx ./...
PUBLISH_TOKEN=dev SIGNING_KEY=./secrets/melange.rsa DATA_DIR=./data PORT=8080 AUTO_HTTPS=off go run .
```

Unit tests inject a fake indexer that writes a deterministic listing of every apk basename. `MelangeIndexArgs` and `scripts/reindex.sh` pin the real `melange index` command.

# arvan-s3-nexus-metafix

A small S3 re-signing gateway (stdlib Python, no dependencies) that lets
Nexus Repository S3 blobstores work on Arvan Object Storage by working around a
store-side bug. It is not Nexus-specific: any S3 client that sends dotted
`x-amz-meta-*` header names hits the same bug and can use it.

## The problem

Arvan Object Storage (S3-compatible, e.g. `s3.<region>.arvanstorage.ir`)
answers `403 SignatureDoesNotMatch` for any PutObject whose **signed**
`x-amz-meta-*` header name contains a dot. Nexus Repository sends
`x-amz-meta-BlobStore.temporary-blob: true` on every temp-blob upload, so no
blob can be written.

Reproduction (prose only): a correctly signed PutObject carrying
`x-amz-meta-a.b: 1` returns 403 SignatureDoesNotMatch; the identical request
with `x-amz-meta-a-b: 1` returns 200. The bug is on the store side; this
gateway is a workaround, not a fix. Drop it once the store handles dotted
names.

**Image tags below 0.1.1 are broken (the container cannot start as non-root); use 0.1.1 or newer.**

## What it does

```
S3 client --http, SigV4 ignored--> gateway --https, re-signed--> object store
```

- Renames dotted `x-amz-meta-*` header names (dots to hyphens; case kept).
- Decodes `aws-chunked` bodies and streams them (no whole-object buffering),
  using `x-amz-decoded-content-length` as the upstream Content-Length.
- Drops the client's Authorization, `x-amz-date`, `x-amz-content-sha256`,
  `x-amz-checksum-*`, trailer and `Expect` headers, then re-signs with SigV4 and
  `UNSIGNED-PAYLOAD` using its own credentials. Integrity relies on TLS and ETags.
- Serves only `/<bucket>[/...]` for the one configured bucket. Other buckets,
  ListBuckets, `..`/empty/encoded-slash paths and bucket-level PUT/DELETE get
  `403 AccessDenied`; bucket PUT/DELETE is allowed only for `?lifecycle` and
  `?tagging`.
- `GET /_gateway/health` answers 200 locally (used by the healthcheck).
- Logs method, path (no query), status and body bytes only.

## Configuration (environment variables)

| Variable | Required | Meaning |
| --- | --- | --- |
| `S3GW_UPSTREAM` | yes | Upstream endpoint, `https://host[:port]` (`http://` also accepted) |
| `S3GW_REGION` | yes | SigV4 region used for signing |
| `S3GW_BUCKET` | yes | The one bucket served (`[a-z0-9][a-z0-9.-]{1,61}`) |
| `S3GW_ACCESS_KEY` | yes | Real access key used to re-sign |
| `S3GW_SECRET_KEY` | yes | Real secret key used to re-sign |
| `S3GW_PORT` | no | Listen port, default `9000` (listens on `0.0.0.0`) |

Missing or invalid configuration exits at start with the exception class only.

## Deployment (compose, no published port)

```yaml
services:
  s3-gateway:
    image: <dockerhub-user>/arvan-s3-nexus-metafix:0.1.1
    restart: unless-stopped
    init: true                    # see "Stopping" below
    user: "65534:65534"
    env_file:
      - ./s3-gateway.env          # S3GW_ACCESS_KEY / S3GW_SECRET_KEY, chmod 0600
    environment:
      S3GW_UPSTREAM: "https://s3.<region>.arvanstorage.ir"
      S3GW_REGION: "<region>"
      S3GW_BUCKET: "<bucket>"
    # no "ports:": reachable only from the compose network
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/_gateway/health', timeout=3)"]
      interval: 10s
      timeout: 5s
      retries: 6
      start_period: 5s
```

Point the client's S3 endpoint at `http://s3-gateway:9000` (path-style
addressing) with placeholder keys; the gateway ignores the client signature.
The image already contains the same healthcheck; the compose one is shown for
setups that override it.

## Stopping

The gateway installs no SIGTERM handler, so as PID 1 it ignores SIGTERM and a
plain `docker stop` waits 10 s before SIGKILL. Run it with an init process:
`init: true` in compose, `docker run --init ...`, or tini in your own image.
The stop is then immediate.

## Limits

- Client to gateway is plain HTTP.
- No authentication on the listener: anyone who can reach it can read and write
  the configured bucket with the real keys. **Never publish its port**; keep it
  on a private container network.
- The keys are container environment variables, visible to anyone who can run
  `docker inspect` on the host.
- One bucket per instance; plain `Transfer-Encoding: chunked` request bodies are
  rejected (400); `UNSIGNED-PAYLOAD` means no payload-hash signing upstream.
- The renamed header is stored under the hyphenated name.

## Development

```
python3 -m unittest discover -s tests
docker build -t arvan-s3-nexus-metafix .
```

CI runs the tests, builds the image and smoke-tests it with dummy env. Pushing a
plain tag `vX.Y.Z` (the workflow filter excludes prerelease tags such as
`v1.0.0-rc.1`, so `latest` and `X.Y` never move for a prerelease) runs
`release.yml`, which publishes a multi-arch
(`linux/amd64`, `linux/arm64`) image to Docker Hub as `X.Y.Z`, `X.Y` and
`latest`. Required repository secrets: `DOCKERHUB_USERNAME`,
`DOCKERHUB_TOKEN`. Secrets are used only on tag pushes, never on pull requests.

## License

MIT, see [LICENSE](LICENSE).

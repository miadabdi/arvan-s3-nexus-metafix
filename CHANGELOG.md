# Changelog

## 0.1.1

- Fix: `/app` was created non-traversable (mode 0644) by BuildKit's
  `COPY --chmod`, so the 0.1.0 image failed to start as non-root
  ("Permission denied" opening the script). **The 0.1.0 image is broken; do not
  use it.** `/app` is now created by `WORKDIR` (0755).
- The release pipeline now builds and smoke-tests the image (uid 65534,
  `/app` traversable, script readable, healthcheck) before publishing.

## v0.1.0

- Initial release: SigV4 re-signing gateway for Arvan Object Storage that
  renames dotted `x-amz-meta-*` header names (dots to hyphens), decodes
  `aws-chunked` bodies, streams, and re-signs with `UNSIGNED-PAYLOAD` over
  HTTPS. Confined to one configured bucket.
- Container image (`python:3.12.12-slim`, uid 65534, built-in healthcheck).

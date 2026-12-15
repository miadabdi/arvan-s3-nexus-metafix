# Changelog

## v0.1.0

- Initial release: SigV4 re-signing gateway for Arvan Object Storage that
  renames dotted `x-amz-meta-*` header names (dots to hyphens), decodes
  `aws-chunked` bodies, streams, and re-signs with `UNSIGNED-PAYLOAD` over
  HTTPS. Confined to one configured bucket.
- Container image (`python:3.12.12-slim`, uid 65534, built-in healthcheck).

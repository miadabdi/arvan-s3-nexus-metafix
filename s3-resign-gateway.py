#!/usr/bin/env python3
"""S3 re-signing gateway between Nexus and Arvan Object Storage.

Arvan answers 403 SignatureDoesNotMatch for any SIGNED x-amz-meta-* header
whose name contains a dot; Nexus 3.98.1 sends `x-amz-meta-BlobStore.temporary-blob`
on every temp-blob PutObject. This gateway rewrites the dots to hyphens and
re-signs the request with the real credentials:

    Nexus ──SigV4 (ignored)──▶ gateway ──SigV4, UNSIGNED-PAYLOAD, https──▶ Arvan

- The incoming signature is NOT verified: expose the port only on the compose
  network.
- aws-chunked request bodies are decoded and streamed (never buffered) with
  x-amz-decoded-content-length as the upstream Content-Length.
- Logs method, path (no query), status and body bytes only.

Only /<S3GW_BUCKET>[/...] is served; bucket-level create/delete is refused.

Env: S3GW_UPSTREAM (https://host), S3GW_REGION, S3GW_PORT, S3GW_BUCKET,
S3GW_ACCESS_KEY, S3GW_SECRET_KEY.
"""
import datetime
import hashlib
import hmac
import http.client
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, unquote_plus, urlsplit

META_PREFIX = "x-amz-meta-"
HEALTH_PATH = "/_gateway/health"
UNSIGNED = "UNSIGNED-PAYLOAD"
STREAMING_PREFIX = "STREAMING-"
CHUNKED_ENCODING = "aws-chunked"
COPY_SIZE = 64 * 1024
MAX_LINE = 8192
MAX_SIZE_DIGITS = 8
SIZE_FIELD = re.compile(rb"[0-9a-fA-F]+")
BUCKET_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}")
SOCKET_TIMEOUT = 60  # per socket operation: streaming uploads are unaffected
LISTEN_BACKLOG = 64
# Bucket-level PUT/DELETE Nexus needs (lifecycle expiry); everything else
# (create/delete bucket, policy, acl, ...) is refused.
BUCKET_WRITE_SUBRESOURCES = frozenset(["lifecycle", "tagging"])
UPSTREAM_TIMEOUT = 300
BODY_METHODS = ("PUT", "POST")

# Never forwarded: re-signed, re-framed, or hop-by-hop.
DROP_HEADERS = frozenset([
    "authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-trailer",
    "x-amz-sdk-checksum-algorithm", "x-amz-decoded-content-length",
    "x-amz-security-token", "expect", "host", "content-length", "connection",
    "keep-alive", "proxy-connection", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade",
])
DROP_PREFIXES = ("x-amz-checksum-",)
SIGNED_PLAIN = frozenset(["content-type", "content-md5"])
RESPONSE_DROP = frozenset([
    "connection", "keep-alive", "transfer-encoding", "proxy-connection",
    "te", "trailer", "upgrade", "date", "server",
])


# --- header handling ----------------------------------------------------------

def rename_meta(name):
    """Dots -> hyphens in x-amz-meta-* names only; case is kept."""
    if name.lower().startswith(META_PREFIX):
        return name.replace(".", "-")
    return name


def _strip_aws_chunked(value):
    tokens = [t.strip() for t in value.split(",")]
    kept = [t for t in tokens if t and t.lower() != CHUNKED_ENCODING]
    return ", ".join(kept)


def forward_headers(items):
    """Client headers -> upstream headers (drop list, encoding, meta rename)."""
    out = []
    for name, value in items:
        low = name.lower()
        if low in DROP_HEADERS or low.startswith(DROP_PREFIXES):
            continue
        if low == "content-encoding":
            value = _strip_aws_chunked(value)
            if not value:
                continue
        out.append((rename_meta(name), value.strip()))
    return out


# --- aws-chunked body ---------------------------------------------------------

def decode_aws_chunked(rfile, limit=None):
    """Yield payload bytes of an aws-chunked body, signed or unsigned, with or
    without trailers. Chunk extensions (`;chunk-signature=...`) are ignored.
    limit: max total payload bytes (declared decoded length)."""
    total = 0
    while True:
        line = rfile.readline(MAX_LINE + 1)
        if not line.endswith(b"\n"):
            raise ValueError("truncated chunk header")
        field = line.split(b";", 1)[0].strip()
        # Strict hex: int(x, 16) would also take -5, +3 and 0x3.
        if not SIZE_FIELD.fullmatch(field) or len(field) > MAX_SIZE_DIGITS:
            raise ValueError("bad chunk size")
        size = int(field, 16)
        total += size
        if limit is not None and total > limit:
            raise ValueError("body longer than declared")
        if size == 0:
            break
        remaining = size
        while remaining:
            data = rfile.read(min(remaining, COPY_SIZE))
            if not data:
                raise ValueError("truncated chunk")
            remaining -= len(data)
            yield data
        if rfile.readline(3) != b"\r\n":
            raise ValueError("missing chunk terminator")
    # Trailer lines (if any) up to the blank line.
    while True:
        line = rfile.readline(MAX_LINE + 1)
        if line in (b"", b"\r\n", b"\n"):
            return


def _read_exact(rfile, length):
    remaining = length
    while remaining:
        data = rfile.read(min(remaining, COPY_SIZE))
        if not data:
            raise ValueError("truncated body")
        remaining -= len(data)
        yield data


def _checked(chunks, length):
    total = 0
    for piece in chunks:
        total += len(piece)
        if total > length:
            raise ValueError("body longer than declared")
        yield piece
    if total != length:
        raise ValueError("body shorter than declared")


# --- SigV4 --------------------------------------------------------------------

def canonical_path(path):
    return quote(unquote(path) or "/", safe="/")


def canonical_query(query):
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        name, _, value = part.partition("=")
        pairs.append((quote(unquote_plus(name), safe=""),
                      quote(unquote_plus(value), safe="")))
    pairs.sort()
    return "&".join("%s=%s" % pair for pair in pairs)


def _sha256_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _hmac(key, text):
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def authorization(method, path, query, headers, amzdate, creds, payload_hash=UNSIGNED):
    """SigV4 Authorization value. headers: lowercase name -> value, all signed.
    creds: (access_key, secret_key, region)."""
    access, secret, region = creds
    names = sorted(headers)
    canon_headers = "".join(
        "%s:%s\n" % (n, " ".join(headers[n].split())) for n in names)
    signed = ";".join(names)
    canonical = "\n".join([
        method, canonical_path(path), canonical_query(query),
        canon_headers, signed, payload_hash,
    ])
    datestamp = amzdate[:8]
    scope = "%s/%s/s3/aws4_request" % (datestamp, region)
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, _sha256_hex(canonical)])
    key = ("AWS4" + secret).encode()
    for part in (datestamp, region, "s3", "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        access, scope, signed, signature)


# --- confinement --------------------------------------------------------------

def check_request(method, raw_path, query, bucket):
    """None when the request may be forwarded, else the refusal reason."""
    prefix = "/" + bucket
    if raw_path != prefix and not raw_path.startswith(prefix + "/"):
        return "outside bucket"
    decoded = unquote(raw_path)
    segments = decoded[len(prefix):].split("/")[1:]
    # `..`/`.`/empty segments (also via %2e, %2F) could climb out of the prefix.
    if decoded != prefix and any(s in ("", ".", "..") for s in segments[:-1]):
        return "bad path"
    if segments and segments[-1] in (".", ".."):
        return "bad path"
    if decoded == prefix or decoded == prefix + "/":
        if method in ("PUT", "DELETE"):
            names = {pair.split("=", 1)[0] for pair in query.split("&") if pair}
            names = {unquote_plus(n) for n in names}
            if not names or not names <= BUCKET_WRITE_SUBRESOURCES:
                return "bucket write"
    return None


# --- proxy --------------------------------------------------------------------

class Gateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    cfg = None  # set by main(): scheme, netloc, region, bucket, access, secret
    timeout = SOCKET_TIMEOUT

    def log_message(self, *_args):
        # Stock logging prints the query string; we log our own line.
        return

    def _plain(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _deny(self):
        body = (b'<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code>'
                b"<Message>Access Denied</Message></Error>")
        self.send_response(403)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _body(self):
        """(length, iterator) of the request payload; (None, None) = no body."""
        decoded = self.headers.get("x-amz-decoded-content-length")
        encoding = self.headers.get("content-encoding", "").lower()
        sha = self.headers.get("x-amz-content-sha256", "")
        if sha.startswith(STREAMING_PREFIX) or CHUNKED_ENCODING in encoding:
            if decoded is None:
                raise ValueError("aws-chunked without decoded length")
            length = int(decoded)
            return length, _checked(decode_aws_chunked(self.rfile, length), length)
        if "chunked" in self.headers.get("transfer-encoding", "").lower():
            raise ValueError("plain chunked bodies unsupported")
        length = int(self.headers.get("content-length") or 0)
        if length == 0 and self.command not in BODY_METHODS:
            return None, None
        return length, _checked(_read_exact(self.rfile, length), length)

    def _upstream_headers(self, path, query, length):
        cfg = self.cfg
        amzdate = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        forwarded = forward_headers(self.headers.items())
        to_sign = {"host": cfg.netloc, "x-amz-date": amzdate,
                   "x-amz-content-sha256": UNSIGNED}
        for name, value in forwarded:
            low = name.lower()
            if low.startswith("x-amz-") or low in SIGNED_PLAIN:
                to_sign[low] = to_sign[low] + ", " + value if low in to_sign else value
        auth = authorization(self.command, path, query, to_sign, amzdate,
                             (cfg.access, cfg.secret, cfg.region))
        out = [("Host", cfg.netloc), ("x-amz-date", amzdate),
               ("x-amz-content-sha256", UNSIGNED), ("Authorization", auth)]
        out.extend(forwarded)
        if length is not None:
            out.append(("Content-Length", str(length)))
        return out

    def _relay(self, path, query):
        cfg = self.cfg
        length, chunks = self._body()
        target = canonical_path(path)
        canon_query = canonical_query(query)
        if canon_query:
            target += "?" + canon_query
        conn_cls = (http.client.HTTPSConnection if cfg.scheme == "https"
                    else http.client.HTTPConnection)
        conn = conn_cls(cfg.netloc, timeout=UPSTREAM_TIMEOUT)
        try:
            conn.putrequest(self.command, target, skip_host=True,
                            skip_accept_encoding=True)
            for name, value in self._upstream_headers(path, query, length):
                conn.putheader(name, value)
            conn.endheaders()
            for piece in chunks or ():
                conn.send(piece)
            return self._respond(conn.getresponse())
        finally:
            conn.close()

    def _respond(self, resp):
        self.send_response(resp.status, resp.reason)
        self.responded = True
        has_length = False
        for name, value in resp.getheaders():
            low = name.lower()
            if low in RESPONSE_DROP:
                continue
            if low == "content-length":
                has_length = True
            self.send_header(name, value)
        body = (self.command != "HEAD"
                and resp.status not in (204, 304) and resp.status >= 200)
        if body and not has_length:
            # Upstream chunked: relay until EOF on a closing connection.
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        sent = 0
        while body:
            data = resp.read(COPY_SIZE)
            if not data:
                break
            self.wfile.write(data)
            sent += len(data)
        return resp.status, sent

    def proxy(self):
        path, _, query = self.path.partition("?")
        if self.command == "GET" and path == HEALTH_PATH:
            self._plain(200, b"ok")
            return
        self.responded = False
        status, sent = 0, 0
        if check_request(self.command, path, query, self.cfg.bucket):
            self.close_connection = True  # unread body would desync keepalive
            self._deny()
            sys.stderr.write("%s %s 403 0\n" % (self.command, path))
            sys.stderr.flush()
            return
        try:
            status, sent = self._relay(path, query)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            # Class name only: messages may carry request detail.
            self.close_connection = True
            if not self.responded:
                status = 400 if isinstance(exc, ValueError) else 502
                self._plain(status, type(exc).__name__.encode())
        sys.stderr.write("%s %s %s %s\n" % (self.command, path, status, sent))
        sys.stderr.flush()

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = proxy


class Config:
    def __init__(self, env):
        parts = urlsplit(env["S3GW_UPSTREAM"])
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("S3GW_UPSTREAM must be http(s)://host[:port]")
        self.scheme = parts.scheme
        self.netloc = parts.netloc
        self.region = env["S3GW_REGION"]
        self.bucket = env["S3GW_BUCKET"]
        if not BUCKET_NAME.fullmatch(self.bucket):
            raise ValueError("bad S3GW_BUCKET")
        self.access = env["S3GW_ACCESS_KEY"]
        self.secret = env["S3GW_SECRET_KEY"]
        self.port = int(env.get("S3GW_PORT", "9000"))


class Server(ThreadingHTTPServer):
    request_queue_size = LISTEN_BACKLOG


def main():
    try:
        cfg = Config(os.environ)
    except (KeyError, ValueError) as exc:
        sys.exit("s3-resign-gateway: bad configuration (%s)" % type(exc).__name__)
    Gateway.cfg = cfg
    # Compose-network-only service: the role publishes no host port.
    Server(("0.0.0.0", cfg.port), Gateway).serve_forever()


if __name__ == "__main__":
    main()

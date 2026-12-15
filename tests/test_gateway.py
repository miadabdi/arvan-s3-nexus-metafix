"""S3 re-signing gateway: pure helpers, SigV4 vector, end-to-end against a fake upstream."""
import http.client
import http.server
import importlib.util
import io
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "s3_resign_gateway", ROOT / "s3-resign-gateway.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)

DOC_ACCESS = "AKIAIOSFODNN7EXAMPLE"
DOC_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class HeaderTest(unittest.TestCase):
    def test_rename_meta_only_dotted_meta(self):
        self.assertEqual(gw.rename_meta("x-amz-meta-BlobStore.temporary-blob"),
                         "x-amz-meta-BlobStore-temporary-blob")
        self.assertEqual(gw.rename_meta("X-Amz-Meta-A.B.C"), "X-Amz-Meta-A-B-C")
        self.assertEqual(gw.rename_meta("x-amz-meta-plain"), "x-amz-meta-plain")
        self.assertEqual(gw.rename_meta("x-amz-copy-source"), "x-amz-copy-source")
        self.assertEqual(gw.rename_meta("content.type"), "content.type")

    def test_forward_headers_drops_and_renames(self):
        out = dict(gw.forward_headers([
            ("Authorization", "x"), ("x-amz-date", "x"), ("X-Amz-Content-Sha256", "x"),
            ("x-amz-checksum-crc32", "x"), ("x-amz-trailer", "x"),
            ("x-amz-sdk-checksum-algorithm", "CRC32"), ("Expect", "100-continue"),
            ("Host", "h"), ("Content-Length", "5"), ("x-amz-decoded-content-length", "3"),
            ("Content-Encoding", "aws-chunked"), ("Range", "bytes=0-9"),
            ("x-amz-meta-BlobStore.temporary-blob", "true"),
            ("x-amz-tagging", "a=b"),
        ]))
        self.assertEqual(out, {
            "Range": "bytes=0-9",
            "x-amz-meta-BlobStore-temporary-blob": "true",
            "x-amz-tagging": "a=b",
        })

    def test_content_encoding_keeps_other_tokens(self):
        out = dict(gw.forward_headers([("Content-Encoding", "gzip, aws-chunked")]))
        self.assertEqual(out, {"Content-Encoding": "gzip"})


class ChunkedTest(unittest.TestCase):
    def decode(self, raw):
        return b"".join(gw.decode_aws_chunked(io.BytesIO(raw)))

    def test_signed_multi_chunk(self):
        raw = (b"5;chunk-signature=aa\r\nhello\r\n"
               b"6;chunk-signature=bb\r\n world\r\n"
               b"0;chunk-signature=cc\r\n\r\n")
        self.assertEqual(self.decode(raw), b"hello world")

    def test_unsigned_trailer(self):
        raw = (b"A\r\n0123456789\r\n0\r\n"
               b"x-amz-checksum-crc32:AAAAAA==\r\n\r\n")
        self.assertEqual(self.decode(raw), b"0123456789")

    def test_signed_trailer_leaves_stream_at_end(self):
        stream = io.BytesIO(
            b"3;chunk-signature=a\r\nabc\r\n0;chunk-signature=b\r\n"
            b"x-amz-checksum-crc32:AA==\r\nx-amz-trailer-signature:cc\r\n\r\nNEXT")
        self.assertEqual(b"".join(gw.decode_aws_chunked(stream)), b"abc")
        self.assertEqual(stream.read(), b"NEXT")

    def test_malformed_sizes_rejected(self):
        for size in (b"-5", b"+3", b"0x3", b"", b" ", b"ffffffffff", b"g1", b"1_0"):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    self.decode(size + b"\r\nabc\r\n0\r\n\r\n")

    def test_limit_stops_oversized_chunk(self):
        with self.assertRaises(ValueError):
            b"".join(gw.decode_aws_chunked(io.BytesIO(b"ffff\r\n"), limit=10))

    def test_truncated_raises(self):
        with self.assertRaises(ValueError):
            self.decode(b"5\r\nhel")


class SignerTest(unittest.TestCase):
    def test_aws_get_object_vector(self):
        headers = {
            "host": "examplebucket.s3.amazonaws.com",
            "range": "bytes=0-9",
            "x-amz-content-sha256": EMPTY_SHA,
            "x-amz-date": "20130524T000000Z",
        }
        auth = gw.authorization("GET", "/test.txt", "", headers, "20130524T000000Z",
                                (DOC_ACCESS, DOC_SECRET, "us-east-1"), EMPTY_SHA)
        self.assertEqual(auth, (
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/"
            "aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        ).replace(",SignedHeaders", ", SignedHeaders").replace(",Signature", ", Signature"))

    def test_canonical_query_sorted_and_encoded(self):
        self.assertEqual(
            gw.canonical_query("uploads&prefix=a b/c&list-type=2&marker=x%2By+z"),
            "list-type=2&marker=x%2By%20z&prefix=a%20b%2Fc&uploads=")
        self.assertEqual(gw.canonical_query(""), "")
        self.assertEqual(gw.canonical_query("partNumber=2&uploadId=A%3DB"),
                         "partNumber=2&uploadId=A%3DB")

    def test_canonical_path(self):
        self.assertEqual(gw.canonical_path("/b/a%20b/c:d"), "/b/a%20b/c%3Ad")
        self.assertEqual(gw.canonical_path(""), "/")


class FakeUpstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, *_args):
        return

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        FakeUpstream.seen.append((self.command, self.path, self.headers, body))
        payload = b"<ok/>"
        self.send_response(206 if self.headers.get("Range") else 200)
        self.send_header("ETag", '"abc"')
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = _handle


class EndToEndTest(unittest.TestCase):
    CREDS = ("AKTESTACCESS", "test-secret", "ir-central1")

    @classmethod
    def setUpClass(cls):
        cls.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cfg = type("Cfg", (), {})()
        cfg.scheme, cfg.netloc = "http", "127.0.0.1:%d" % cls.up.server_address[1]
        cfg.region, cfg.access, cfg.secret = cls.CREDS[2], cls.CREDS[0], cls.CREDS[1]
        cfg.bucket = "bkt"
        handler = type("H", (gw.Gateway,), {"cfg": cfg})
        cls.gw = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=cls.gw.serve_forever, daemon=True).start()
        cls.cfg = cfg

    @classmethod
    def tearDownClass(cls):
        cls.gw.shutdown()
        cls.gw.server_close()
        cls.up.shutdown()
        cls.up.server_close()

    def request(self, method, target, headers=None, body=None):
        FakeUpstream.seen.clear()
        conn = http.client.HTTPConnection("127.0.0.1", self.gw.server_address[1])
        conn.request(method, target, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data, FakeUpstream.seen[0]

    def assertSigned(self, method, upstream):
        _cmd, target, headers, _body = upstream
        path, _, query = target.partition("?")
        auth = headers["Authorization"]
        signed = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
        to_sign = {name: headers[name] for name in signed}
        self.assertEqual(headers["x-amz-content-sha256"], "UNSIGNED-PAYLOAD")
        self.assertEqual(auth, gw.authorization(
            method, path, query, to_sign, headers["x-amz-date"], self.CREDS))
        self.assertIn("Credential=AKTESTACCESS/", auth)

    def test_streaming_put_dotless_meta_and_length(self):
        payload = b"x" * 70000
        chunked = (b"%x;chunk-signature=ab\r\n" % 65536 + payload[:65536] + b"\r\n"
                   + b"%x;chunk-signature=cd\r\n" % 4464 + payload[65536:] + b"\r\n"
                   + b"0;chunk-signature=ef\r\n\r\n")
        resp, data, up = self.request("PUT", "/bkt/content/vol-1/a.properties", {
            "Authorization": "AWS4-HMAC-SHA256 Credential=dummy",
            "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            "x-amz-decoded-content-length": str(len(payload)),
            "Content-Encoding": "aws-chunked",
            "x-amz-meta-BlobStore.temporary-blob": "true",
            "x-amz-date": "20200101T000000Z",
        }, chunked)
        self.assertEqual((resp.status, data), (200, b"<ok/>"))
        self.assertEqual(resp.getheader("ETag"), '"abc"')
        _cmd, target, headers, body = up
        self.assertEqual(body, payload)
        self.assertEqual(headers["Content-Length"], str(len(payload)))
        self.assertEqual(headers["x-amz-meta-BlobStore-temporary-blob"], "true")
        self.assertNotIn("x-amz-meta-BlobStore.temporary-blob", [k for k in headers])
        self.assertIsNone(headers["Content-Encoding"])
        self.assertIsNone(headers["x-amz-decoded-content-length"])
        self.assertNotIn("dummy", headers["Authorization"])
        self.assertNotEqual(headers["x-amz-date"], "20200101T000000Z")
        self.assertSigned("PUT", up)

    def test_get_range_with_query(self):
        resp, data, up = self.request(
            "GET", "/bkt/a%20b?versions&prefix=x/y&max-keys=5",
            {"Range": "bytes=0-9", "Authorization": "dummy"})
        self.assertEqual(resp.status, 206)
        self.assertEqual(up[1], "/bkt/a%20b?max-keys=5&prefix=x%2Fy&versions=")
        self.assertSigned("GET", up)

    def test_head_and_empty_post(self):
        resp, data, up = self.request("HEAD", "/bkt/k")
        self.assertEqual((resp.status, data), (200, b""))
        self.assertSigned("HEAD", up)
        resp, _data, up = self.request("POST", "/bkt/k?uploads")
        self.assertEqual(up[2]["Content-Length"], "0")
        self.assertSigned("POST", up)

    def test_plain_content_length_body(self):
        resp, _data, up = self.request(
            "POST", "/bkt?delete", {"Content-Type": "application/xml"}, b"<Delete/>")
        self.assertEqual(up[3], b"<Delete/>")
        self.assertIn("content-type", up[2]["Authorization"])
        self.assertSigned("POST", up)

    def test_malformed_chunk_size_is_400_not_hang(self):
        for size in (b"-5", b"+3", b"0x3", b"", b"ffffffffffffffff"):
            with self.subTest(size=size):
                FakeUpstream.seen.clear()
                conn = http.client.HTTPConnection(
                    "127.0.0.1", self.gw.server_address[1], timeout=10)
                conn.request("PUT", "/bkt/k", body=size + b"\r\nabc\r\n0\r\n\r\n", headers={
                    "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
                    "x-amz-decoded-content-length": "3",
                    "Content-Encoding": "aws-chunked"})
                self.assertEqual(conn.getresponse().status, 400)
                conn.close()
                # The aborted upstream request is logged late; drain it so it
                # cannot leak into the next test's `seen`.
                for _ in range(40):
                    if FakeUpstream.seen:
                        break
                    time.sleep(0.05)

    def test_handler_limits(self):
        self.assertEqual(gw.Gateway.timeout, 60)
        self.assertEqual(gw.Server.request_queue_size, 64)

    def test_denied_requests_never_reach_upstream(self):
        for method, target in (
                ("GET", "/"), ("GET", "/other/k"), ("PUT", "/bkt"), ("DELETE", "/bkt"),
                ("PUT", "/bkt/"), ("PUT", "/bkt?policy"), ("DELETE", "/bkt?lifecycle&acl"),
                ("GET", "/bkt/../other/k"), ("GET", "/bkt/%2e%2e/other"),
                ("GET", "/bkt/a%2F..%2F..%2Fother"), ("GET", "/bkt%2Fk"), ("GET", "/bktx/k")):
            with self.subTest(method=method, target=target):
                FakeUpstream.seen.clear()
                conn = http.client.HTTPConnection(
                    "127.0.0.1", self.gw.server_address[1], timeout=10)
                conn.request(method, target)
                resp = conn.getresponse()
                self.assertEqual(resp.status, 403)
                self.assertIn(b"AccessDenied", resp.read())
                conn.close()
                self.assertEqual(FakeUpstream.seen, [])

    def test_bucket_subresources_allowed(self):
        for method, target in (
                ("GET", "/bkt?list-type=2&prefix=a"), ("HEAD", "/bkt"), ("GET", "/bkt/"),
                ("GET", "/bkt?lifecycle"), ("PUT", "/bkt?lifecycle"),
                ("DELETE", "/bkt?lifecycle"), ("PUT", "/bkt?tagging"),
                ("POST", "/bkt?delete"), ("GET", "/bkt/a/b/"), ("PUT", "/bkt/a%20b/c")):
            with self.subTest(method=method, target=target):
                self.assertEqual(self.request(method, target)[0].status, 200)

    def test_health_is_local(self):
        FakeUpstream.seen.clear()
        conn = http.client.HTTPConnection("127.0.0.1", self.gw.server_address[1])
        conn.request("GET", gw.HEALTH_PATH)
        self.assertEqual(conn.getresponse().status, 200)
        self.assertEqual(FakeUpstream.seen, [])


if __name__ == "__main__":
    unittest.main()

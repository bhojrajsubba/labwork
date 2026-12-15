#!/usr/bin/env python3
"""Synthetic private S3 bucket for the blind XXE lab.

The bucket validates the stolen access key and session token from the mock
IMDS service, then returns the lab flag. It is intentionally not a complete S3
implementation: the goal is to prove that captured temporary credentials grant
access to private data.

No real AWS endpoint is contacted.
"""

import hashlib
import json
import os
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
PORT = int(os.environ.get("S3_PORT", "9000"))

BUCKET = os.environ.get("S3_BUCKET", "hireflow-resumes")
ACCESS_KEY_ID = os.environ.get("MOCK_ACCESS_KEY_ID", "ASIAQ7XK2M9P4R6T8V0W2")
SESSION_TOKEN = os.environ.get(
    "MOCK_SESSION_TOKEN",
    "IQoJb3JpZ2luX2VjEH8aCXVzLWVhc3QtMSJHMEUCIQDx7mK2pR9uHf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aG"
    "H7uK2pR9uHf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aGH7uK2pR9uHf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aG",
)

FLAG = "FLAG{xxe_d0cx_1md5_cr3ds}"

OBJECTS = {
    "private/offer-letters/2026/flag.txt": {
        "body": (
            "HIREFLOW CONFIDENTIAL\n"
            "2026 Offer Letter — Staff Backend Engineer\n"
            "Prepared for: Priya Nair\n"
            "Compensation band: E6\n\n"
            "This file is stored in the private compensation bucket and is only\n"
            "available to the resume-renderer role.\n\n"
            f"{FLAG}\n"
        ),
        "content_type": "text/plain; charset=utf-8",
        "classification": "confidential",
    },
    "private/compensation/2026/engineering-bands.csv": {
        "body": (
            "level,min_base,max_base,equity\n"
            "E4,135000,165000,0.02\n"
            "E5,170000,205000,0.04\n"
            "E6,210000,255000,0.08\n"
        ),
        "content_type": "text/csv; charset=utf-8",
        "classification": "confidential",
    },
    "private/candidates/2026/shortlist.csv": {
        "body": (
            "candidate,role,stage,score\n"
            "Priya Nair,Backend Engineer,Interview,88\n"
            "Avery Walker,Senior Product Designer,Applied,92\n"
            "Elena Sokolova,Data Analyst,Offer,95\n"
        ),
        "content_type": "text/csv; charset=utf-8",
        "classification": "confidential",
    },
    "public/brand/hireflow-brand.txt": {
        "body": "HireFlow brand assets are managed by the design team.\n",
        "content_type": "text/plain; charset=utf-8",
        "classification": "public",
    },
}


def http_date(value=None):
    value = value or datetime.now(timezone.utc)
    return value.strftime("%a, %d %b %Y %H:%M:%S GMT")


def xml_escape(value):
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def request_id():
    return hashlib.sha256(os.urandom(16)).hexdigest()[:16].upper()


def error_xml(code, message, status):
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Error>"
        f"<Code>{xml_escape(code)}</Code>"
        f"<Message>{xml_escape(message)}</Message>"
        f"<RequestId>{request_id()}</RequestId>"
        "<HostId>hireflow-mock-s3</HostId>"
        "</Error>\n"
    )
    return status, body, "application/xml"


def list_buckets_xml():
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<Owner><ID>hireflow-lab</ID><DisplayName>hireflow-lab</DisplayName></Owner>"
        "<Buckets><Bucket>"
        f"<Name>{xml_escape(BUCKET)}</Name>"
        "<CreationDate>2026-01-05T09:00:00.000Z</CreationDate>"
        "</Bucket></Buckets>"
        "</ListAllMyBucketsResult>\n"
    )


def list_objects_xml(prefix=""):
    keys = sorted(key for key in OBJECTS if key.startswith(prefix))
    contents = []
    for key in keys:
        body = OBJECTS[key]["body"].encode("utf-8")
        etag = hashlib.md5(body).hexdigest()
        contents.append(
            "<Contents>"
            f"<Key>{xml_escape(key)}</Key>"
            "<LastModified>2026-12-14T18:20:00.000Z</LastModified>"
            f'<ETag>"{etag}"</ETag>'
            f"<Size>{len(body)}</Size>"
            "<StorageClass>STANDARD</StorageClass>"
            "</Contents>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<Name>{xml_escape(BUCKET)}</Name>"
        f"<Prefix>{xml_escape(prefix)}</Prefix>"
        f"<KeyCount>{len(keys)}</KeyCount>"
        "<MaxKeys>1000</MaxKeys>"
        "<IsTruncated>false</IsTruncated>"
        + "".join(contents)
        + "</ListBucketResult>\n"
    )


class S3Handler(BaseHTTPRequestHandler):
    server_version = "HireFlowS3"
    sys_version = ""

    def log_message(self, fmt, *args):
        print(f"[s3] {self.address_string()} {fmt % args}", flush=True)

    def _send(self, status, body, content_type="application/xml", extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("x-amz-request-id", request_id())
        self.send_header("x-amz-id-2", "hireflow-mock-s3")
        self.send_header("Server", "AmazonS3")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _auth(self):
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query,
            keep_blank_values=True,
        )
        token = self.headers.get("x-amz-security-token")
        if token is None:
            token = (query.get("X-Amz-Security-Token") or [""])[0]

        authorization = self.headers.get("Authorization", "")
        presigned_credential = (query.get("X-Amz-Credential") or [""])[0]

        access_key_present = ACCESS_KEY_ID in authorization or presigned_credential.startswith(
            f"{ACCESS_KEY_ID}/"
        )
        return access_key_present and token == SESSION_TOKEN

    def do_HEAD(self):
        self.do_GET()

    def do_PUT(self):
        self._send(*error_xml("MethodNotAllowed", "This mock bucket is read-only.", 405))

    def do_POST(self):
        self._send(*error_xml("MethodNotAllowed", "This mock bucket is read-only.", 405))

    def do_DELETE(self):
        self._send(*error_xml("MethodNotAllowed", "This mock bucket is read-only.", 405))

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)

        if path == "/healthz":
            self._send(
                200,
                json.dumps(
                    {
                        "ok": True,
                        "service": "hireflow-mock-s3",
                        "bucket": BUCKET,
                        "objects": len(OBJECTS),
                    }
                ),
                content_type="application/json",
            )
            return

        if not self._auth():
            status, body, content_type = error_xml(
                "AccessDenied",
                "Access Denied",
                403,
            )
            self._send(status, body, content_type)
            return

        if path in {"", "/"}:
            self._send(200, list_buckets_xml())
            return

        parts = path.lstrip("/").split("/", 1)
        bucket = parts[0]
        key = parts[1] if len(parts) == 2 else ""

        if bucket != BUCKET:
            self._send(*error_xml("NoSuchBucket", "The specified bucket does not exist.", 404))
            return

        if not key:
            prefix = (urllib.parse.parse_qs(parsed.query).get("prefix") or [""])[0]
            self._send(200, list_objects_xml(prefix=prefix))
            return

        obj = OBJECTS.get(key)
        if obj is None:
            self._send(*error_xml("NoSuchKey", "The specified key does not exist.", 404))
            return

        body = obj["body"].encode("utf-8")
        etag = hashlib.md5(body).hexdigest()
        self._send(
            200,
            body,
            content_type=obj["content_type"],
            extra_headers={
                "ETag": f'"{etag}"',
                "Last-Modified": http_date(),
                "x-amz-version-id": "hireflow-v1",
                "x-amz-meta-classification": obj["classification"],
                "Accept-Ranges": "bytes",
            },
        )


def main():
    server = ThreadingHTTPServer((HOST, PORT), S3Handler)
    print(
        f"[s3] mock private bucket listening on {HOST}:{PORT} "
        f"bucket={BUCKET} objects={len(OBJECTS)}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()

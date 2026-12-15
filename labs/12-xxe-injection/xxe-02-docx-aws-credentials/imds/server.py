#!/usr/bin/env python3
"""Synthetic EC2 instance metadata service for the blind XXE lab.

The service mirrors the small part of the real IMDS that matters to the lab:

    /latest/meta-data/iam/security-credentials/
    /latest/meta-data/iam/security-credentials/<role>

It deliberately allows IMDSv1 by default, which is the misconfiguration the lab
demonstrates. Set REQUIRE_IMDSV2=true to require the token header instead.

No real AWS credentials are used. Every value is generated for the lab.
"""

import json
import os
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
PORT = int(os.environ.get("IMDS_PORT", "80"))

ROLE_NAME = os.environ.get("IMDS_ROLE_NAME", "resume-renderer-role")
ACCESS_KEY_ID = os.environ.get("MOCK_ACCESS_KEY_ID", "ASIAQ7XK2M9P4R6T8V0W2")
SECRET_ACCESS_KEY = os.environ.get(
    "MOCK_SECRET_ACCESS_KEY", "Hf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aGH7uK2pR9"
)
SESSION_TOKEN = os.environ.get(
    "MOCK_SESSION_TOKEN",
    "IQoJb3JpZ2luX2VjEH8aCXVzLWVhc3QtMSJHMEUCIQDx7mK2pR9uHf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aG"
    "H7uK2pR9uHf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aGH7uK2pR9uHf3kQ9mZ2rT7xW1pL6vN8cB4dY5sJ0aG",
)
REGION = os.environ.get("IMDS_REGION", "us-east-1")
AZ = os.environ.get("IMDS_AZ", "us-east-1c")
INSTANCE_ID = os.environ.get("IMDS_INSTANCE_ID", "i-0af3c9d2b7e14a6f8")
INSTANCE_TYPE = os.environ.get("IMDS_INSTANCE_TYPE", "c7g.large")
REQUIRE_IMDSV2 = os.environ.get("REQUIRE_IMDSV2", "false").strip().lower() in {
    "1",
    "true",
    "yes",
}
IMDSV2_TOKEN = "hireflow-mock-imdsv2-token"


def utf8(value):
    return value.encode("utf-8")


def now_utc():
    return datetime.now(timezone.utc)


def credentials_document():
    now = now_utc()
    payload = {
        "Code": "Success",
        "LastUpdated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Type": "AWS-HMAC",
        "AccessKeyId": ACCESS_KEY_ID,
        "SecretAccessKey": SECRET_ACCESS_KEY,
        "Token": SESSION_TOKEN,
        "Expiration": (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return json.dumps(payload, indent=2) + "\n"


def identity_document():
    payload = {
        "accountId": "123456789012",
        "architecture": "arm64",
        "availabilityZone": AZ,
        "instanceId": INSTANCE_ID,
        "instanceType": INSTANCE_TYPE,
        "privateIp": "169.254.169.254",
        "region": REGION,
        "version": "2017-09-30",
    }
    return json.dumps(payload, indent=2) + "\n"


class MetadataHandler(BaseHTTPRequestHandler):
    server_version = "EC2ws"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Keep the lab log readable; credentials are never logged.
        print(f"[imds] {self.address_string()} {fmt % args}", flush=True)

    def _send(self, status, body, content_type="text/plain; charset=utf-8", extra_headers=None):
        if isinstance(body, str):
            body = utf8(body)
        self.send_response(status)
        self.send_header("Server", "EC2ws")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _authorized(self):
        if not REQUIRE_IMDSV2:
            return True
        return self.headers.get("X-aws-ec2-metadata-token") == IMDSV2_TOKEN

    def do_PUT(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/latest/api/token":
            self._send(
                200,
                IMDSV2_TOKEN,
                extra_headers={
                    "X-aws-ec2-metadata-token-ttl-seconds": self.headers.get(
                        "X-aws-ec2-metadata-token-ttl-seconds", "21600"
                    )
                },
            )
            return
        self._send(404, "Not Found")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)

        if path == "/healthz":
            self._send(200, "ok")
            return

        if not self._authorized():
            self._send(
                401,
                "Unauthorized",
                extra_headers={"X-aws-ec2-metadata-token-required": "true"},
            )
            return

        if path == "/latest/meta-data/":
            self._send(
                200,
                "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nplacement/\n"
                "public-ipv4\nsecurity-groups\n",
            )
            return

        if path == "/latest/meta-data/hostname":
            self._send(200, f"ip-169-254-169-254.{REGION}.compute.internal\n")
            return

        if path == "/latest/meta-data/instance-id":
            self._send(200, f"{INSTANCE_ID}\n")
            return

        if path == "/latest/meta-data/instance-type":
            self._send(200, f"{INSTANCE_TYPE}\n")
            return

        if path == "/latest/meta-data/placement/availability-zone":
            self._send(200, f"{AZ}\n")
            return

        if path == "/latest/meta-data/placement/region":
            self._send(200, f"{REGION}\n")
            return

        if path == "/latest/meta-data/iam/":
            self._send(200, "info/\nsecurity-credentials/\n")
            return

        if path == "/latest/meta-data/iam/info":
            body = {
                "Code": "Success",
                "LastUpdated": now_utc().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "InstanceProfileArn": (
                    f"arn:aws:iam::123456789012:instance-profile/{ROLE_NAME}"
                ),
                "InstanceProfileId": "AIPAEXAMPLE1234567890",
            }
            self._send(
                200,
                json.dumps(body, indent=2) + "\n",
                content_type="application/json",
            )
            return

        if path == "/latest/meta-data/iam/security-credentials/":
            self._send(200, ROLE_NAME)
            return

        prefix = "/latest/meta-data/iam/security-credentials/"
        if path.startswith(prefix):
            requested_role = path[len(prefix):].strip("/")
            if requested_role == ROLE_NAME:
                self._send(
                    200,
                    credentials_document(),
                    content_type="application/json",
                )
                return
            self._send(404, "Not Found")
            return

        if path == "/latest/dynamic/instance-identity/document":
            self._send(200, identity_document(), content_type="application/json")
            return

        self._send(404, "Not Found")


def main():
    server = ThreadingHTTPServer((HOST, PORT), MetadataHandler)
    print(
        f"[imds] mock metadata service listening on {HOST}:{PORT} "
        f"role={ROLE_NAME} imdsv2_required={REQUIRE_IMDSV2}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()

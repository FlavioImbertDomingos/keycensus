"""A BIG-IP that answers iControl REST just enough for the Ansible playbook's CI run: it accepts one user and
password, and serves one 1024-bit key. It writes "ok" or "refused" to the file given, so CI can check that the
password the inventory holds reached keycensus through the environment, not through the config file.

    python tests/integration/ansible_f5_mock.py 8099 login.txt auditor s3cret
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT, RECORD, USER, PASSWORD = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
KEY = {"name": "shop.key", "partition": "Common", "fullPath": "/Common/shop.key", "keyType": "rsa-private",
       "keySize": 1024, "securityType": "normal"}  # fmt: skip


class BigIp(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802 - the http.server interface
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        ok = body.get("username") == USER and body.get("password") == PASSWORD
        with open(RECORD, "w") as fh:
            fh.write("ok" if ok else "refused")
        self._send(200, {"token": {"token": "T"}}) if ok else self._send(401, {"code": 401})

    def do_GET(self):  # noqa: N802
        if self.headers.get("X-F5-Auth-Token") != "T":
            return self._send(401, {"code": 401})
        return self._send(200, {"items": [KEY] if self.path.split("?")[0].endswith("/ssl-key") else []})


HTTPServer(("127.0.0.1", PORT), BigIp).serve_forever()

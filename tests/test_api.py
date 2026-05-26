import json
import tempfile
import threading
import unittest
from base64 import b64encode
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from liteipam.api import MAX_BODY_BYTES, ApiServer
from liteipam.store import IpamStore


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = IpamStore(Path(self.tmp.name) / "liteipam.db")
        self.store.init()
        self.store.add_subnet("prod", "10.9.0.0/29")
        self.server = ApiServer(("127.0.0.1", 0), self.store, "test-token")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, path: str, method: str = "GET", body: dict[str, object] | None = None) -> dict[str, object]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = Request(
            self.base_url + path,
            data=data,
            method=method,
            headers={
                "Authorization": "Bearer test-token",
                "Content-Type": "application/json",
            },
        )
        with urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))

    def test_auth_required(self) -> None:
        request = Request(self.base_url + "/v1/subnets")
        with self.assertRaises(HTTPError) as raised:
            urlopen(request, timeout=5)
        self.assertEqual(raised.exception.code, 401)

    def test_list_subnets(self) -> None:
        payload = self.request("/v1/subnets")
        self.assertEqual(payload[0]["name"], "prod")

    def test_allocate(self) -> None:
        payload = self.request(
            "/v1/allocations",
            method="POST",
            body={"subnet": "prod", "hostname": "app01", "owner": "api", "reuse_existing": True},
        )
        self.assertEqual(payload["ip"], "10.9.0.1")
        self.assertEqual(payload["hostname"], "app01")

    def test_allocate_next_subnet(self) -> None:
        payload = self.request(
            "/v1/subnets/next",
            method="POST",
            body={"name": "branch-a", "parent_cidr": "10.20.0.0/24", "prefix": 26},
        )
        self.assertEqual(payload["cidr"], "10.20.0.0/26")
        self.assertEqual(payload["parent_cidr"], "10.20.0.0/24")

    def test_bad_token_rejected(self) -> None:
        request = Request(
            self.base_url + "/v1/subnets",
            headers={"Authorization": "Bearer wrong-token"},
        )
        with self.assertRaises(HTTPError) as raised:
            urlopen(request, timeout=5)
        self.assertEqual(raised.exception.code, 401)

    def test_malformed_json_returns_bad_request(self) -> None:
        request = Request(
            self.base_url + "/v1/allocations",
            data=b"{bad json",
            method="POST",
            headers={
                "Authorization": "Bearer test-token",
                "Content-Type": "application/json",
            },
        )
        with self.assertRaises(HTTPError) as raised:
            urlopen(request, timeout=5)
        self.assertEqual(raised.exception.code, 400)
        payload = json.loads(raised.exception.read().decode("utf-8"))
        self.assertEqual(payload["error"], "request body must be valid JSON")

    def test_wrong_content_type_returns_bad_request(self) -> None:
        request = Request(
            self.base_url + "/v1/allocations",
            data=b"subnet=prod",
            method="POST",
            headers={
                "Authorization": "Bearer test-token",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        with self.assertRaises(HTTPError) as raised:
            urlopen(request, timeout=5)
        self.assertEqual(raised.exception.code, 400)

    def test_oversized_body_returns_bad_request(self) -> None:
        request = Request(
            self.base_url + "/v1/allocations",
            data=b" " * (MAX_BODY_BYTES + 1),
            method="POST",
            headers={
                "Authorization": "Bearer test-token",
                "Content-Type": "application/json",
            },
        )
        with self.assertRaises(HTTPError) as raised:
            urlopen(request, timeout=5)
        self.assertEqual(raised.exception.code, 400)

    def test_ui_uses_basic_auth(self) -> None:
        token = b64encode(b"liteipam:test-token").decode("ascii")
        request = Request(
            self.base_url + "/ui",
            headers={"Authorization": f"Basic {token}"},
        )
        with urlopen(request, timeout=5) as response:
            body = response.read().decode("utf-8")
        self.assertIn("<title>LiteIPAM</title>", body)
        self.assertIn("prod", body)


if __name__ == "__main__":
    unittest.main()

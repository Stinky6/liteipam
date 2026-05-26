from __future__ import annotations

import base64
import hmac
import html
import json
import ssl
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .store import ConflictError, IpamError, IpamStore, NotFoundError


MAX_BODY_BYTES = 64 * 1024


class ApiServer(ThreadingHTTPServer):
    def __init__(self, address: tuple[str, int], store: IpamStore, token: str) -> None:
        super().__init__(address, ApiHandler)
        self.store = store
        self.token = token


class ApiHandler(BaseHTTPRequestHandler):
    server: ApiServer

    def do_GET(self) -> None:
        self._handle(self._route_get)

    def do_POST(self) -> None:
        self._handle(self._route_post)

    def do_DELETE(self) -> None:
        self._handle(self._route_delete)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _handle(self, router: Any) -> None:
        try:
            if not self._authorized():
                self._send({"error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
            router()
        except NotFoundError as exc:
            self._send({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except ConflictError as exc:
            self._send({"error": str(exc)}, HTTPStatus.CONFLICT)
        except IpamError as exc:
            self._send({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except json.JSONDecodeError:
            self._send({"error": "request body must be valid JSON"}, HTTPStatus.BAD_REQUEST)
        except ValueError as exc:
            self._send({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception:
            self._send({"error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def _route_get(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if path == "/health":
            self._send({"status": "ok"})
        elif path in {"/", "/ui"}:
            subnet = self._one(query, "subnet")
            self._send_ui(subnet)
        elif path == "/v1/subnets":
            self._send(self.server.store.list_subnets())
        elif path == "/v1/allocations":
            subnet = self._one(query, "subnet")
            self._send(self.server.store.list_allocations(subnet))
        elif path.startswith("/v1/allocations/ip/"):
            ip = unquote(path.removeprefix("/v1/allocations/ip/"))
            self._send(self.server.store.get_allocation_by_ip(ip))
        elif path.startswith("/v1/allocations/host/"):
            hostname = unquote(path.removeprefix("/v1/allocations/host/"))
            self._send(self.server.store.get_allocation_by_hostname(hostname))
        elif path == "/v1/audit":
            limit = int(self._one(query, "limit") or "50")
            if limit < 1:
                raise IpamError("limit must be greater than 0")
            self._send(self.server.store.audit(limit))
        else:
            self._send({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _route_post(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        body = self._json_body()

        if path == "/v1/subnets":
            result = self.server.store.add_subnet(
                self._required(body, "name"),
                self._required(body, "cidr"),
                body.get("description", ""),
                body.get("actor", ""),
            )
            self._send(result, HTTPStatus.CREATED)
        elif path == "/v1/subnets/next":
            result = self.server.store.allocate_subnet(
                self._required(body, "name"),
                self._required(body, "parent_cidr"),
                self._required_int(body, "prefix"),
                body.get("description", ""),
                body.get("actor", ""),
            )
            self._send(result, HTTPStatus.CREATED)
        elif path == "/v1/allocations":
            result = self.server.store.allocate(
                self._required(body, "subnet"),
                body.get("hostname", ""),
                body.get("owner", ""),
                body.get("description", ""),
                body.get("actor", ""),
                bool(body.get("reuse_existing", False)),
            )
            self._send(result, HTTPStatus.CREATED)
        elif path == "/v1/reservations":
            result = self.server.store.reserve(
                self._required(body, "subnet"),
                self._required(body, "ip"),
                body.get("hostname", ""),
                body.get("owner", ""),
                body.get("description", ""),
                body.get("actor", ""),
            )
            self._send(result, HTTPStatus.CREATED)
        else:
            self._send({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _route_delete(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if path.startswith("/v1/allocations/"):
            ip = unquote(path.removeprefix("/v1/allocations/"))
            self._send(self.server.store.release(ip, self._one(query, "actor") or ""))
        else:
            self._send({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _authorized(self) -> bool:
        if self.path.startswith("/health"):
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            expected = f"Bearer {self.server.token}"
            return hmac.compare_digest(header, expected)
        if header.startswith("Basic "):
            return self._basic_authorized(header)
        return False

    def _basic_authorized(self, header: str) -> bool:
        try:
            decoded = base64.b64decode(header.removeprefix("Basic "), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        _, separator, password = decoded.partition(":")
        if not separator:
            return False
        return hmac.compare_digest(password, self.server.token)

    def _json_body(self) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "")
        if "application/json" not in content_type:
            raise ValueError("Content-Type must be application/json")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length must be an integer") from exc
        if length > MAX_BODY_BYTES:
            raise ValueError("request body is too large")
        if length < 0:
            raise ValueError("Content-Length cannot be negative")
        if length == 0:
            return {}
        raw_body = self.rfile.read(length)
        try:
            decoded = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("request body must be UTF-8") from exc
        payload = json.loads(decoded)
        if not isinstance(payload, dict):
            raise ValueError("JSON request body must be an object")
        return payload

    def _send(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        if status == HTTPStatus.UNAUTHORIZED:
            self.send_header("WWW-Authenticate", 'Basic realm="LiteIPAM"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_ui(self, subnet: str | None) -> None:
        subnets = self.server.store.list_subnets()
        allocations = self.server.store.list_allocations(subnet)
        body = self._render_ui(subnets, allocations, subnet).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _render_ui(
        self,
        subnets: list[dict[str, Any]],
        allocations: list[dict[str, Any]],
        selected_subnet: str | None,
    ) -> str:
        subnet_options = "\n".join(
            self._option(row["name"], selected_subnet == row["name"])
            for row in subnets
        )
        allocation_rows = "\n".join(self._allocation_row(row) for row in allocations)
        subnet_rows = "\n".join(self._subnet_row(row) for row in subnets)
        selected_text = html.escape(selected_subnet or "all")
        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>LiteIPAM</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1f2933; background: #f7f8fa; }}
    header {{ display: flex; justify-content: space-between; gap: 1rem; align-items: end; margin-bottom: 1.5rem; }}
    h1 {{ margin: 0; font-size: 1.6rem; }}
    h2 {{ margin-top: 2rem; font-size: 1.1rem; }}
    table {{ width: 100%; border-collapse: collapse; background: white; border: 1px solid #d8dee4; }}
    th, td {{ padding: .55rem .7rem; border-bottom: 1px solid #e5e9ef; text-align: left; font-size: .92rem; }}
    th {{ background: #eef2f6; font-weight: 650; }}
    tr:last-child td {{ border-bottom: 0; }}
    select, button {{ padding: .4rem .55rem; }}
    .muted {{ color: #64748b; }}
    .status {{ font-weight: 650; }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>LiteIPAM</h1>
      <div class="muted">Allocated IPs for {selected_text}</div>
    </div>
    <form method="get" action="/ui">
      <select name="subnet">
        <option value="">All subnets</option>
        {subnet_options}
      </select>
      <button type="submit">Filter</button>
    </form>
  </header>

  <h2>Allocations</h2>
  <table>
    <thead>
      <tr><th>Subnet</th><th>IP</th><th>Hostname</th><th>Owner</th><th>Status</th><th>Description</th><th>Created</th></tr>
    </thead>
    <tbody>
      {allocation_rows or '<tr><td colspan="7" class="muted">No allocations found.</td></tr>'}
    </tbody>
  </table>

  <h2>Subnets</h2>
  <table>
    <thead>
      <tr><th>Name</th><th>CIDR</th><th>Used</th><th>Usable</th><th>Description</th></tr>
    </thead>
    <tbody>
      {subnet_rows or '<tr><td colspan="5" class="muted">No subnets found.</td></tr>'}
    </tbody>
  </table>
</body>
</html>"""

    def _option(self, value: str, selected: bool) -> str:
        marker = " selected" if selected else ""
        escaped = html.escape(value)
        return f'<option value="{escaped}"{marker}>{escaped}</option>'

    def _allocation_row(self, row: dict[str, Any]) -> str:
        cells = [
            row.get("subnet", ""),
            row.get("ip", ""),
            row.get("hostname", ""),
            row.get("owner", ""),
            row.get("status", ""),
            row.get("description", ""),
            row.get("created_at", ""),
        ]
        rendered = "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells)
        return f"<tr>{rendered}</tr>"

    def _subnet_row(self, row: dict[str, Any]) -> str:
        cells = [
            row.get("name", ""),
            row.get("cidr", ""),
            row.get("used", ""),
            row.get("usable", ""),
            row.get("description", ""),
        ]
        rendered = "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells)
        return f"<tr>{rendered}</tr>"

    def _required(self, body: dict[str, Any], key: str) -> str:
        value = body.get(key)
        if not isinstance(value, str) or not value.strip():
            raise IpamError(f"{key} is required")
        return value.strip()

    def _required_int(self, body: dict[str, Any], key: str) -> int:
        value = body.get(key)
        if isinstance(value, bool):
            raise IpamError(f"{key} must be an integer")
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip():
            try:
                return int(value)
            except ValueError as exc:
                raise IpamError(f"{key} must be an integer") from exc
        raise IpamError(f"{key} is required")

    def _one(self, query: dict[str, list[str]], key: str) -> str | None:
        values = query.get(key)
        if not values:
            return None
        return values[0]


def serve(store: IpamStore, host: str, port: int, token: str, cert_file: str = "", key_file: str = "") -> None:
    store.init()
    server = ApiServer((host, port), store, token)
    if not cert_file or not key_file:
        server.server_close()
        raise IpamError("HTTPS requires both cert_file and key_file")
    cert_path = Path(cert_file).expanduser()
    key_path = Path(key_file).expanduser()
    if not cert_path.exists():
        server.server_close()
        raise IpamError(f"TLS certificate file not found: {cert_path}")
    if not key_path.exists():
        server.server_close()
        raise IpamError(f"TLS private key file not found: {key_path}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()

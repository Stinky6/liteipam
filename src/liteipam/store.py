from __future__ import annotations

import contextlib
import csv
import ipaddress
import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class IpamError(Exception):
    """Base exception for expected IPAM failures."""


class NotFoundError(IpamError):
    """Raised when a requested object does not exist."""


class ConflictError(IpamError):
    """Raised when an object already exists or an address is unavailable."""


@dataclass(frozen=True)
class Subnet:
    id: int
    name: str
    cidr: str
    description: str


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class FileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.handle: Any | None = None

    def __enter__(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.path.open("a+", encoding="utf-8")
        self.handle.seek(0)
        if os.name == "nt":
            msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.handle is not None:
            if os.name == "nt":
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            self.handle.close()


class IpamStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser()
        self.lock_path = self.db_path.with_suffix(self.db_path.suffix + ".lock")

    def init(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE IF NOT EXISTS subnets (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    cidr TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS allocations (
                    id INTEGER PRIMARY KEY,
                    subnet_id INTEGER NOT NULL REFERENCES subnets(id) ON DELETE CASCADE,
                    ip TEXT NOT NULL UNIQUE,
                    hostname TEXT NOT NULL DEFAULT '',
                    owner TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK(status IN ('allocated', 'reserved')),
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_allocations_subnet_id
                    ON allocations(subnet_id);
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
        self._secure_permissions()

    def add_subnet(self, name: str, cidr: str, description: str = "", actor: str = "") -> dict[str, Any]:
        network = self._network(cidr)
        self._validate_subnet_name(name)
        with self._locked(), self._connect() as conn:
            self._ensure_no_overlapping_subnet(conn, network)
            try:
                conn.execute(
                    "INSERT INTO subnets (name, cidr, description, created_at) VALUES (?, ?, ?, ?)",
                    (name, str(network), description, utcnow()),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(f"subnet already exists: {name} or {network}") from exc
            subnet = self.get_subnet(name, conn)
            self._audit(conn, "subnet.add", actor, {"name": name, "cidr": str(network)})
            return self._subnet_dict(subnet)

    def allocate_subnet(
        self,
        name: str,
        parent_cidr: str,
        prefix: int,
        description: str = "",
        actor: str = "",
    ) -> dict[str, Any]:
        self._validate_subnet_name(name)
        parent = self._network(parent_cidr)
        if prefix < parent.prefixlen or prefix > parent.max_prefixlen:
            raise IpamError(f"prefix must be between {parent.prefixlen} and {parent.max_prefixlen}")
        with self._locked(), self._connect() as conn:
            existing = [
                self._network(row["cidr"])
                for row in conn.execute("SELECT cidr FROM subnets")
            ]
            for candidate in parent.subnets(new_prefix=prefix):
                if not any(candidate.version == subnet.version and candidate.overlaps(subnet) for subnet in existing):
                    try:
                        conn.execute(
                            "INSERT INTO subnets (name, cidr, description, created_at) VALUES (?, ?, ?, ?)",
                            (name, str(candidate), description, utcnow()),
                        )
                    except sqlite3.IntegrityError as exc:
                        raise ConflictError(f"subnet already exists: {name} or {candidate}") from exc
                    subnet = self.get_subnet(name, conn)
                    result = self._subnet_dict(subnet)
                    result["parent_cidr"] = str(parent)
                    result["prefix"] = prefix
                    self._audit(conn, "subnet.allocate", actor, result)
                    return result
        raise ConflictError(f"no available /{prefix} subnets in parent: {parent}")

    def list_subnets(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.name, s.cidr, s.description, COUNT(a.id) AS used
                FROM subnets s
                LEFT JOIN allocations a ON a.subnet_id = s.id
                GROUP BY s.id
                ORDER BY s.name
                """
            ).fetchall()
        return [
            {
                "name": row["name"],
                "cidr": row["cidr"],
                "description": row["description"],
                "used": row["used"],
                "usable": self._usable_count(row["cidr"]),
            }
            for row in rows
        ]

    def allocate(
        self,
        subnet_name: str,
        hostname: str = "",
        owner: str = "",
        description: str = "",
        actor: str = "",
        reuse_existing: bool = False,
    ) -> dict[str, Any]:
        with self._locked(), self._connect() as conn:
            subnet = self.get_subnet(subnet_name, conn)
            if reuse_existing:
                existing = self._existing_allocation(conn, subnet, hostname, owner)
                if existing is not None:
                    return existing
            network = self._network(subnet.cidr)
            used = {
                ipaddress.ip_address(row["ip"])
                for row in conn.execute("SELECT ip FROM allocations WHERE subnet_id = ?", (subnet.id,))
            }
            for ip in network.hosts():
                if ip not in used:
                    return self._insert_allocation(
                        conn, subnet, str(ip), hostname, owner, description, "allocated", actor
                    )
        raise ConflictError(f"no available addresses in subnet: {subnet_name}")

    def reserve(
        self,
        subnet_name: str,
        ip: str,
        hostname: str = "",
        owner: str = "",
        description: str = "",
        actor: str = "",
    ) -> dict[str, Any]:
        address = self._address(ip)
        with self._locked(), self._connect() as conn:
            subnet = self.get_subnet(subnet_name, conn)
            network = self._network(subnet.cidr)
            if address not in network or self._is_unusable_ipv4_edge(address, network):
                raise IpamError(f"IP {address} is not a usable host in subnet {subnet.name}")
            return self._insert_allocation(
                conn, subnet, str(address), hostname, owner, description, "reserved", actor
            )

    def release(self, ip: str, actor: str = "") -> dict[str, Any]:
        address = str(self._address(ip))
        with self._locked(), self._connect() as conn:
            row = conn.execute(
                """
                SELECT a.ip, a.hostname, a.owner, a.status, s.name AS subnet
                FROM allocations a
                JOIN subnets s ON s.id = a.subnet_id
                WHERE a.ip = ?
                """,
                (address,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"allocation not found: {address}")
            conn.execute("DELETE FROM allocations WHERE ip = ?", (address,))
            result = dict(row)
            self._audit(conn, "allocation.release", actor, result)
            return result

    def list_allocations(self, subnet_name: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            params: tuple[Any, ...] = ()
            where = ""
            if subnet_name:
                where = "WHERE s.name = ?"
                params = (subnet_name,)
            rows = conn.execute(
                f"""
                SELECT s.name AS subnet, a.ip, a.hostname, a.owner, a.description, a.status, a.created_at
                FROM allocations a
                JOIN subnets s ON s.id = a.subnet_id
                {where}
                ORDER BY s.name, a.id
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_allocation_by_ip(self, ip: str) -> dict[str, Any]:
        address = str(self._address(ip))
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.name AS subnet, s.cidr, a.ip, a.hostname, a.owner, a.description, a.status, a.created_at
                FROM allocations a
                JOIN subnets s ON s.id = a.subnet_id
                WHERE a.ip = ?
                """,
                (address,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"allocation not found: {address}")
        return dict(row)

    def get_allocation_by_hostname(self, hostname: str) -> dict[str, Any]:
        if not hostname:
            raise IpamError("hostname is required")
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.name AS subnet, s.cidr, a.ip, a.hostname, a.owner, a.description, a.status, a.created_at
                FROM allocations a
                JOIN subnets s ON s.id = a.subnet_id
                WHERE a.hostname = ?
                ORDER BY a.id
                LIMIT 1
                """,
                (hostname,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"allocation not found for hostname: {hostname}")
        return dict(row)

    def audit(self, limit: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT action, actor, details, created_at FROM audit ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "action": row["action"],
                "actor": row["actor"],
                "details": json.loads(row["details"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def import_csv(self, csv_path: str | Path, actor: str = "", dry_run: bool = False) -> dict[str, Any]:
        rows = self._read_import_csv(csv_path)
        summary: dict[str, Any] = {
            "source": str(Path(csv_path).expanduser()),
            "dry_run": dry_run,
            "subnets_created": 0,
            "allocations_created": 0,
            "skipped_existing": 0,
            "rows": len(rows),
        }
        with self._locked(), self._connect() as conn:
            try:
                for row in rows:
                    subnet = self._ensure_import_subnet(conn, row, actor, summary)
                    ip = row.get("ip", "")
                    if not ip:
                        continue
                    if self._allocation_exists(conn, ip):
                        summary["skipped_existing"] += 1
                        continue
                    self._validate_import_ip(subnet, ip)
                    if not dry_run:
                        self._insert_allocation(
                            conn,
                            subnet,
                            str(self._address(ip)),
                            row.get("hostname", ""),
                            row.get("owner", ""),
                            row.get("description", ""),
                            row.get("status", "reserved") or "reserved",
                            actor,
                        )
                    summary["allocations_created"] += 1
                if dry_run:
                    conn.rollback()
            except Exception:
                conn.rollback()
                raise
        return summary

    def get_subnet(self, name: str, conn: sqlite3.Connection) -> Subnet:
        row = conn.execute(
            "SELECT id, name, cidr, description FROM subnets WHERE name = ?",
            (name,),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"subnet not found: {name}")
        return Subnet(row["id"], row["name"], row["cidr"], row["description"])

    def _read_import_csv(self, csv_path: str | Path) -> list[dict[str, str]]:
        path = Path(csv_path).expanduser()
        if not path.exists():
            raise NotFoundError(f"CSV file not found: {path}")
        with path.open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise IpamError("CSV file must include a header row")
            rows = []
            for index, raw_row in enumerate(reader, start=2):
                row = {self._clean_column(key): (value or "").strip() for key, value in raw_row.items() if key}
                if not any(row.values()):
                    continue
                self._validate_import_row(row, index)
                rows.append(row)
        return rows

    def _validate_import_row(self, row: dict[str, str], index: int) -> None:
        if not row.get("subnet") and not row.get("cidr"):
            raise IpamError(f"CSV row {index} must include subnet or cidr")
        if row.get("cidr"):
            self._network(row["cidr"])
        if row.get("ip"):
            self._address(row["ip"])
        status = row.get("status", "reserved") or "reserved"
        if status not in {"allocated", "reserved"}:
            raise IpamError(f"CSV row {index} has invalid status: {status}")

    def _ensure_import_subnet(
        self,
        conn: sqlite3.Connection,
        row: dict[str, str],
        actor: str,
        summary: dict[str, Any],
    ) -> Subnet:
        name = row.get("subnet") or row["cidr"]
        found = conn.execute(
            "SELECT id, name, cidr, description FROM subnets WHERE name = ? OR cidr = ?",
            (name, row.get("cidr", "")),
        ).fetchone()
        if found is not None:
            return Subnet(found["id"], found["name"], found["cidr"], found["description"])
        if not row.get("cidr"):
            raise NotFoundError(f"subnet not found and no cidr provided: {name}")
        network = self._network(row["cidr"])
        if not summary["dry_run"]:
            self._ensure_no_overlapping_subnet(conn, network)
        if not summary["dry_run"]:
            conn.execute(
                "INSERT INTO subnets (name, cidr, description, created_at) VALUES (?, ?, ?, ?)",
                (name, str(network), row.get("subnet_description", ""), utcnow()),
            )
            self._audit(conn, "subnet.import", actor, {"name": name, "cidr": str(network)})
            found = conn.execute(
                "SELECT id, name, cidr, description FROM subnets WHERE name = ?",
                (name,),
            ).fetchone()
            if found is None:
                raise IpamError(f"failed to import subnet: {name}")
            subnet = Subnet(found["id"], found["name"], found["cidr"], found["description"])
        else:
            subnet = Subnet(-1, name, str(network), row.get("subnet_description", ""))
        summary["subnets_created"] += 1
        return subnet

    def _allocation_exists(self, conn: sqlite3.Connection, ip: str) -> bool:
        return conn.execute("SELECT 1 FROM allocations WHERE ip = ?", (str(self._address(ip)),)).fetchone() is not None

    def _validate_import_ip(self, subnet: Subnet, ip: str) -> None:
        address = self._address(ip)
        network = self._network(subnet.cidr)
        if address not in network or self._is_unusable_ipv4_edge(address, network):
            raise IpamError(f"IP {address} is not a usable host in subnet {subnet.name}")

    def _clean_column(self, value: str) -> str:
        cleaned = value.strip().lower().replace(" ", "_").replace("-", "_")
        aliases = {
            "subnet_name": "subnet",
            "network": "cidr",
            "prefix": "cidr",
            "ip_address": "ip",
            "address": "ip",
            "host": "hostname",
            "device": "hostname",
            "reserved_by": "owner",
            "notes": "description",
            "comment": "description",
            "comments": "description",
        }
        return aliases.get(cleaned, cleaned)

    def _insert_allocation(
        self,
        conn: sqlite3.Connection,
        subnet: Subnet,
        ip: str,
        hostname: str,
        owner: str,
        description: str,
        status: str,
        actor: str,
    ) -> dict[str, Any]:
        try:
            conn.execute(
                """
                INSERT INTO allocations
                    (subnet_id, ip, hostname, owner, description, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (subnet.id, ip, hostname, owner, description, status, utcnow()),
            )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"IP already allocated or reserved: {ip}") from exc
        result = {
            "subnet": subnet.name,
            "cidr": subnet.cidr,
            "ip": ip,
            "hostname": hostname,
            "owner": owner,
            "description": description,
            "status": status,
        }
        self._audit(conn, f"allocation.{status}", actor, result)
        return result

    def _existing_allocation(
        self,
        conn: sqlite3.Connection,
        subnet: Subnet,
        hostname: str,
        owner: str,
    ) -> dict[str, Any] | None:
        if not hostname:
            raise IpamError("--reuse-existing requires --hostname")
        row = conn.execute(
            """
            SELECT ip, hostname, owner, description, status
            FROM allocations
            WHERE subnet_id = ? AND hostname = ? AND owner = ?
            ORDER BY id
            LIMIT 1
            """,
            (subnet.id, hostname, owner),
        ).fetchone()
        if row is None:
            return None
        return {
            "subnet": subnet.name,
            "cidr": subnet.cidr,
            "ip": row["ip"],
            "hostname": row["hostname"],
            "owner": row["owner"],
            "description": row["description"],
            "status": row["status"],
            "reused": True,
        }

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        with FileLock(self.lock_path):
            yield

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _secure_permissions(self) -> None:
        if os.name == "posix":
            os.chmod(self.db_path, 0o600)
            if self.lock_path.exists():
                os.chmod(self.lock_path, 0o600)

    def _audit(self, conn: sqlite3.Connection, action: str, actor: str, details: dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO audit (action, actor, details, created_at) VALUES (?, ?, ?, ?)",
            (action, actor or self._default_actor(), json.dumps(details, sort_keys=True), utcnow()),
        )

    def _default_actor(self) -> str:
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"

    def _validate_subnet_name(self, name: str) -> None:
        if not name or any(ch.isspace() for ch in name):
            raise IpamError("subnet name is required and cannot contain whitespace")

    def _ensure_no_overlapping_subnet(
        self,
        conn: sqlite3.Connection,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    ) -> None:
        for row in conn.execute("SELECT name, cidr FROM subnets"):
            existing = self._network(row["cidr"])
            if existing.version == network.version and existing.overlaps(network):
                raise ConflictError(f"subnet overlaps existing subnet {row['name']}: {existing}")

    def _subnet_dict(self, subnet: Subnet) -> dict[str, Any]:
        return {
            "name": subnet.name,
            "cidr": subnet.cidr,
            "description": subnet.description,
            "usable": self._usable_count(subnet.cidr),
        }

    def _usable_count(self, cidr: str) -> int:
        network = self._network(cidr)
        if network.version == 4 and network.prefixlen < 31:
            return max(network.num_addresses - 2, 0)
        return network.num_addresses

    def _is_unusable_ipv4_edge(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    ) -> bool:
        return (
            network.version == 4
            and network.prefixlen < 31
            and (address == network.network_address or address == network.broadcast_address)
        )

    def _network(self, cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        try:
            return ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise IpamError(str(exc)) from exc

    def _address(self, ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        try:
            return ipaddress.ip_address(ip)
        except ValueError as exc:
            raise IpamError(str(exc)) from exc

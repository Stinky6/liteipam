from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .api import serve
from .config import load_config
from .store import ConflictError, IpamError, IpamStore, NotFoundError


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
        apply_config(args, config)
        store = IpamStore(args.db)
        result = run(args, store)
    except NotFoundError as exc:
        return fail(str(exc), 4, getattr(args, "json", False))
    except ConflictError as exc:
        return fail(str(exc), 3, getattr(args, "json", False))
    except IpamError as exc:
        return fail(str(exc), 2, getattr(args, "json", False))
    except KeyboardInterrupt:
        return 130

    if result is not None:
        emit(result, getattr(args, "json", False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="liteipam", description="Lightweight command-line IPAM")
    parser.add_argument("--config", help="Config file path")
    parser.add_argument("--db", help="SQLite database path")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    about = subparsers.add_parser("about", help="Show LiteIPAM version and branding")
    about.set_defaults(handler=cmd_about)

    init = subparsers.add_parser("init", help="Initialize the database")
    init.set_defaults(handler=cmd_init)

    subnet = subparsers.add_parser("subnet", help="Manage subnets")
    subnet_sub = subnet.add_subparsers(dest="subcommand", required=True)
    subnet_add = subnet_sub.add_parser("add", help="Add a subnet")
    subnet_add.add_argument("name")
    subnet_add.add_argument("cidr")
    subnet_add.add_argument("--description", default="")
    subnet_add.add_argument("--json", action="store_true")
    subnet_add.set_defaults(handler=cmd_subnet_add)
    subnet_allocate = subnet_sub.add_parser("allocate", help="Create the next available child subnet")
    subnet_allocate.add_argument("name")
    subnet_allocate.add_argument("parent_cidr")
    subnet_allocate.add_argument("--prefix", type=int, required=True)
    subnet_allocate.add_argument("--description", default="")
    subnet_allocate.add_argument("--actor", default="")
    subnet_allocate.add_argument("--json", action="store_true")
    subnet_allocate.set_defaults(handler=cmd_subnet_allocate)

    allocate = subparsers.add_parser("allocate", help="Allocate the next available IP")
    add_allocation_args(allocate)
    allocate.set_defaults(handler=cmd_allocate)

    reserve = subparsers.add_parser("reserve", help="Reserve a specific IP")
    reserve.add_argument("subnet")
    reserve.add_argument("ip")
    add_metadata_args(reserve)
    reserve.add_argument("--json", action="store_true")
    reserve.set_defaults(handler=cmd_reserve)

    release = subparsers.add_parser("release", help="Release an IP")
    release.add_argument("ip")
    release.add_argument("--actor", default="")
    release.add_argument("--json", action="store_true")
    release.set_defaults(handler=cmd_release)

    list_parser = subparsers.add_parser("list", help="List inventory")
    list_sub = list_parser.add_subparsers(dest="target", required=True)
    list_subnets = list_sub.add_parser("subnets", help="List subnets")
    list_subnets.add_argument("--json", action="store_true")
    list_subnets.set_defaults(handler=cmd_list_subnets)
    list_allocations = list_sub.add_parser("allocations", help="List allocations")
    list_allocations.add_argument("--subnet")
    list_allocations.add_argument("--json", action="store_true")
    list_allocations.set_defaults(handler=cmd_list_allocations)

    get_parser = subparsers.add_parser("get", help="Fetch one inventory record")
    get_sub = get_parser.add_subparsers(dest="target", required=True)
    get_ip = get_sub.add_parser("ip", help="Fetch an allocation by IP")
    get_ip.add_argument("ip")
    get_ip.add_argument("--json", action="store_true")
    get_ip.set_defaults(handler=cmd_get_ip)
    get_host = get_sub.add_parser("host", help="Fetch an allocation by hostname")
    get_host.add_argument("hostname")
    get_host.add_argument("--json", action="store_true")
    get_host.set_defaults(handler=cmd_get_host)

    audit = subparsers.add_parser("audit", help="Show audit events")
    audit.add_argument("--limit", type=int, default=50)
    audit.add_argument("--json", action="store_true")
    audit.set_defaults(handler=cmd_audit)

    import_parser = subparsers.add_parser("import", help="Import inventory data")
    import_sub = import_parser.add_subparsers(dest="source", required=True)
    import_csv = import_sub.add_parser("csv", help="Import subnets and IPs from a CSV spreadsheet export")
    import_csv.add_argument("path")
    import_csv.add_argument("--actor", default="")
    import_csv.add_argument("--dry-run", action="store_true")
    import_csv.add_argument("--json", action="store_true")
    import_csv.set_defaults(handler=cmd_import_csv)

    serve_parser = subparsers.add_parser("serve", help="Run the optional HTTPS API server")
    serve_parser.add_argument("--host")
    serve_parser.add_argument("--port", type=int)
    serve_parser.add_argument("--token")
    serve_parser.add_argument("--cert-file", help="TLS certificate chain file for HTTPS")
    serve_parser.add_argument("--key-file", help="TLS private key file for HTTPS")
    serve_parser.set_defaults(handler=cmd_serve)

    return parser


def apply_config(args: argparse.Namespace, config: Any) -> None:
    if args.db is None:
        args.db = config.db
    if args.command == "serve":
        if args.host is None:
            args.host = config.api_host
        if args.port is None:
            args.port = config.api_port
        if args.token is None:
            args.token = config.api_token
        if args.cert_file is None:
            args.cert_file = config.api_cert_file
        if args.key_file is None:
            args.key_file = config.api_key_file


def add_metadata_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--hostname", default="")
    parser.add_argument("--owner", default="")
    parser.add_argument("--description", default="")
    parser.add_argument("--actor", default="")


def add_allocation_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("subnet")
    add_metadata_args(parser)
    parser.add_argument("--reuse-existing", action="store_true", help="Return an existing subnet/hostname/owner allocation")
    parser.add_argument("--json", action="store_true")


def run(args: argparse.Namespace, store: IpamStore) -> Any:
    return args.handler(args, store)


def cmd_about(args: argparse.Namespace, store: IpamStore) -> None:
    print(banner())
    print(f"LiteIPAM {__version__}")
    print("Lightweight IP address manager for CLI, API, and automation workflows.")
    return None


def cmd_init(args: argparse.Namespace, store: IpamStore) -> dict[str, str]:
    store.init()
    return {"database": str(Path(args.db).expanduser()), "status": "initialized"}


def cmd_subnet_add(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.add_subnet(args.name, args.cidr, args.description)


def cmd_subnet_allocate(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.allocate_subnet(args.name, args.parent_cidr, args.prefix, args.description, args.actor)


def cmd_allocate(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.allocate(
        args.subnet,
        args.hostname,
        args.owner,
        args.description,
        args.actor,
        args.reuse_existing,
    )


def cmd_reserve(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.reserve(args.subnet, args.ip, args.hostname, args.owner, args.description, args.actor)


def cmd_release(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.release(args.ip, args.actor)


def cmd_list_subnets(args: argparse.Namespace, store: IpamStore) -> list[dict[str, Any]]:
    store.init()
    return store.list_subnets()


def cmd_list_allocations(args: argparse.Namespace, store: IpamStore) -> list[dict[str, Any]]:
    store.init()
    return store.list_allocations(args.subnet)


def cmd_get_ip(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.get_allocation_by_ip(args.ip)


def cmd_get_host(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.get_allocation_by_hostname(args.hostname)


def cmd_audit(args: argparse.Namespace, store: IpamStore) -> list[dict[str, Any]]:
    store.init()
    if args.limit < 1:
        raise IpamError("--limit must be greater than 0")
    return store.audit(args.limit)


def cmd_import_csv(args: argparse.Namespace, store: IpamStore) -> dict[str, Any]:
    store.init()
    return store.import_csv(args.path, args.actor, args.dry_run)


def cmd_serve(args: argparse.Namespace, store: IpamStore) -> None:
    if not args.token:
        raise IpamError("API token is required; set LITEIPAM_API_TOKEN or pass --token")
    if not args.cert_file or not args.key_file:
        raise IpamError("HTTPS is required; set cert_file and key_file or pass --cert-file and --key-file")
    serve(store, args.host, args.port, args.token, args.cert_file, args.key_file)
    return None


def emit(result: Any, json_output: bool) -> None:
    if json_output:
        print(json.dumps(result, sort_keys=True))
        return
    if isinstance(result, list):
        print_table(result)
    elif isinstance(result, dict):
        for key, value in result.items():
            print(f"{key}: {value}")
    else:
        print(result)


def print_table(rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    headers = list(rows[0].keys())
    widths = {
        header: max(len(header), *(len(str(row.get(header, ""))) for row in rows))
        for header in headers
    }
    print("  ".join(header.ljust(widths[header]) for header in headers))
    print("  ".join("-" * widths[header] for header in headers))
    for row in rows:
        print("  ".join(str(row.get(header, "")).ljust(widths[header]) for header in headers))


def fail(message: str, code: int, json_output: bool) -> int:
    payload = {"error": message, "code": code}
    if json_output:
        print(json.dumps(payload, sort_keys=True), file=sys.stderr)
    else:
        print(f"{paint('error', 'red')}: {message}", file=sys.stderr)
    return code


def banner() -> str:
    art = r"""
 _     _ _       ___ ____   _    __  __
| |   (_) |_ ___|_ _|  _ \ / \  |  \/  |
| |   | | __/ _ \| || |_) / _ \ | |\/| |
| |___| | ||  __/| ||  __/ ___ \| |  | |
|_____|_|\__\___|___|_| /_/   \_\_|  |_|
""".strip("\n")
    return paint(art, "cyan")


def paint(value: str, color: str) -> str:
    if not sys.stderr.isatty() and not sys.stdout.isatty():
        return value
    if os.environ.get("NO_COLOR"):
        return value
    colors = {
        "cyan": "36",
        "red": "31",
    }
    code = colors.get(color)
    if code is None:
        return value
    return f"\033[{code}m{value}\033[0m"

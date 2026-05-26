from __future__ import annotations

import configparser
import os
from dataclasses import dataclass
from pathlib import Path

from .store import IpamError


DEFAULT_CONFIG = "/etc/liteipam/liteipam.conf"
DEFAULT_DB = "~/.local/share/liteipam/liteipam.db"


@dataclass(frozen=True)
class AppConfig:
    path: str
    db: str
    api_host: str
    api_port: int
    api_token: str
    api_cert_file: str
    api_key_file: str


def load_config(path: str | None) -> AppConfig:
    config_path = path or os.environ.get("LITEIPAM_CONFIG", DEFAULT_CONFIG)
    parser = configparser.ConfigParser()
    expanded = Path(config_path).expanduser()
    if expanded.exists():
        parser.read(expanded)

    db = _value(parser, "database", "path", DEFAULT_DB)
    api_host = _value(parser, "api", "host", "127.0.0.1")
    api_port = _int_value(parser, "api", "port", 8443)
    api_token = _token_value(parser)
    api_cert_file = _value(parser, "api", "cert_file", "")
    api_key_file = _value(parser, "api", "key_file", "")

    db = os.environ.get("LITEIPAM_DB", db)
    api_host = os.environ.get("LITEIPAM_API_HOST", api_host)
    api_port = _int_env("LITEIPAM_API_PORT", api_port)
    api_token = os.environ.get("LITEIPAM_API_TOKEN", api_token)
    api_cert_file = os.environ.get("LITEIPAM_API_CERT_FILE", api_cert_file)
    api_key_file = os.environ.get("LITEIPAM_API_KEY_FILE", api_key_file)

    return AppConfig(
        path=str(expanded),
        db=db,
        api_host=api_host,
        api_port=api_port,
        api_token=api_token,
        api_cert_file=api_cert_file,
        api_key_file=api_key_file,
    )


def _value(parser: configparser.ConfigParser, section: str, key: str, default: str) -> str:
    if parser.has_option(section, key):
        return parser.get(section, key).strip()
    return default


def _int_value(parser: configparser.ConfigParser, section: str, key: str, default: int) -> int:
    if not parser.has_option(section, key):
        return default
    try:
        return parser.getint(section, key)
    except ValueError as exc:
        raise IpamError(f"config value [{section}] {key} must be an integer") from exc


def _int_env(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError as exc:
        raise IpamError(f"environment variable {name} must be an integer") from exc


def _token_value(parser: configparser.ConfigParser) -> str:
    token = _value(parser, "api", "token", "")
    token_file = _value(parser, "api", "token_file", "")
    if token:
        return token
    if not token_file:
        return ""
    path = Path(token_file).expanduser()
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8").strip()

#!/usr/bin/env python3
"""
TDOX v43 — universal, read-only OSINT checks with an identity card.

Targets: username, email, discord id, phone, ip, domain, wallet and url.
A profile counts as a hit only when the username appears in the page's own
identity fields (title, h1, og:title, twitter:title) or JSON body, no
negative signal contradicts it, and two made-up usernames do not also match.
Every miss is stored with a reason. The tool sends HTTP
probes, keeps cases in local SQLite and exports JSON, CSV, Markdown or HTML.

Registries: bundled list, maigret, and WhatsMyName (CC BY-SA 4.0).
Single modules run with --tool NAME; list them with --list-tools.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import contextlib
import contextvars
import csv
import difflib
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import signal
import sqlite3
import ssl
import struct
import sys
import time
import unicodedata
from email.utils import parsedate_to_datetime
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, unquote, urlencode, urlparse

try:
    import aiohttp
except ImportError:  # pragma: no cover - import guard
    sys.exit("Tdox needs aiohttp: pip install -r requirements.txt "
             "(or pip install -e .)")

try:  # optional: offline phone parsing, carrier and timezone data
    import phonenumbers
    from phonenumbers import carrier as _pn_carrier
    from phonenumbers import timezone as _pn_timezone
    from phonenumbers import number_type as _pn_type
    from phonenumbers import PhoneNumberFormat as _PN_FORMAT
except ImportError:  # pragma: no cover - optional dependency
    phonenumbers = None

VERSION = "44.0"
BUILD = "2026-12-20T22:00:00Z"

# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------


CONFIG_PATH = Path.home() / ".tdox" / "config.json"

_CONFIG_FIELDS = {
    "top": int,
    "full": bool,
    "no_bundle": bool,
    "concurrency": int,
    "per_host": int,
    "rate": float,
    "timeout": float,
    "retries": int,
    "cache_ttl": float,
    "quiet": bool,
    "no_color": bool,
    "fast": bool,
    "no_banner": bool,
    "only_failed": bool,
    "diff": bool,
    "fail_on_hit": bool,
    "refresh": bool,
    "watch": float,
    "data_dir": str,
    "offline": bool,
    "verbose": bool,
    "keep_cases": int,
    "fail_on_change": bool,
    "variants": int,
    "webhook": str,
    "audit": int,
    "no_wmn": bool,
    "strict": bool,
    "tool": str,
    "trace": bool,
    "depth": int,
    "deep": bool,
    "phone_region": str,
    "proxy": str,
    "user_agent": str,
    "categories": list,
    "include": list,
    "exclude": list,
    "github_token": str,
    "hibp_api_key": str,
    "urlscan_api_key": str,
    "emailrep_api_key": str,
    "steam_api_key": str,
    "riot_api_key": str,
}

_ENV_FIELDS = {
    "TDOX_CONCURRENCY": ("concurrency", int),
    "TDOX_PER_HOST": ("per_host", int),
    "TDOX_RATE": ("rate", float),
    "TDOX_TIMEOUT": ("timeout", float),
    "TDOX_RETRIES": ("retries", int),
    "TDOX_CACHE_TTL": ("cache_ttl", float),
    "TDOX_PROXY": ("proxy", str),
    "TDOX_USER_AGENT": ("user_agent", str),
    "TDOX_CATEGORIES": ("categories", list),
    "TDOX_INCLUDE": ("include", list),
    "TDOX_EXCLUDE": ("exclude", list),
    "TDOX_QUIET": ("quiet", bool),
    "TDOX_FAST": ("fast", bool),
    "TDOX_DATA_DIR": ("data_dir", str),
    "TDOX_OFFLINE": ("offline", bool),
    "TDOX_VERBOSE": ("verbose", bool),
    "TDOX_WEBHOOK": ("webhook", str),
    "TDOX_PHONE_REGION": ("phone_region", str),
    "TDOX_STRICT": ("strict", bool),
    "TDOX_TRACE": ("trace", bool),
    "TDOX_DEPTH": ("depth", int),
    "TDOX_DEEP": ("deep", bool),
}


@dataclass
class Config:
    target: Optional[str] = None
    target_type: Optional[str] = None
    top: int = 0
    full: bool = False
    no_bundle: bool = False
    token: Optional[str] = None
    json_out: Optional[str] = None
    csv_out: Optional[str] = None
    html_out: Optional[str] = None
    md_out: Optional[str] = None
    concurrency: int = 16
    per_host: int = 4
    rate: float = 4.0
    timeout: float = 12.0
    retries: int = 2
    cache_ttl: float = 900.0
    no_color: bool = False
    quiet: bool = False
    fast: bool = False
    no_banner: bool = False
    proxy: Optional[str] = None
    user_agent: Optional[str] = None
    categories: List[str] = field(default_factory=list)
    include: List[str] = field(default_factory=list)
    exclude: List[str] = field(default_factory=list)
    sites_file: Optional[str] = None
    input_file: Optional[str] = None
    only_failed: bool = False
    diff: bool = False
    watch: Optional[float] = None
    fail_on_hit: bool = False
    refresh: bool = False
    data_dir: Optional[str] = None
    offline: bool = False
    verbose: bool = False
    list_sites: bool = False
    keep_cases: int = 20
    fail_on_change: bool = False
    variants: int = 0
    webhook: Optional[str] = None
    audit: int = 0
    no_wmn: bool = False
    tool: Optional[str] = None
    list_tools: bool = False
    phone_region: Optional[str] = None
    config_path: str = ""
    strict: bool = True
    find_token: bool = False
    save_token: Optional[str] = None
    forget_token: bool = False
    doctor: bool = False
    dossier: bool = False
    trace: bool = False
    depth: int = 2
    deep: bool = False
    all_hits: bool = False
    replay: Optional[str] = None
    db_stats: bool = False
    compact_db: bool = False
    update: bool = False
    check_update: bool = False
    auto_update: Optional[str] = None
    github_token: Optional[str] = None
    hibp_api_key: Optional[str] = None
    urlscan_api_key: Optional[str] = None
    emailrep_api_key: Optional[str] = None
    steam_api_key: Optional[str] = None
    riot_api_key: Optional[str] = None


CFG = Config()

# API keys: environment first, then the matching config.json field.
API_KEY_ENV = {
    "github": ("GITHUB_TOKEN", "github_token"),
    "hibp": ("HIBP_API_KEY", "hibp_api_key"),
    "urlscan": ("URLSCAN_API_KEY", "urlscan_api_key"),
    "emailrep": ("EMAILREP_API_KEY", "emailrep_api_key"),
    "steam": ("STEAM_API_KEY", "steam_api_key"),
    "riot": ("RIOT_API_KEY", "riot_api_key"),
}


def api_key(service: str) -> str:
    """A service key from the environment first, then config.json.

    config.json is ~/.tdox/config.json (or --config / TDOX_CONFIG). Keys
    are never printed by the tool.
    """
    env_name, field_name = API_KEY_ENV.get(str(service or "").lower(),
                                           ("", ""))
    if not env_name:
        return ""
    value = str(os.environ.get(env_name) or "").strip()
    if value:
        return value
    value = str(getattr(CFG, field_name, None) or "").strip()
    if value.lower() in ("none", "null"):
        return ""
    return value

# Network and parse errors that a lookup may ignore. Program bugs such as
# KeyError or AttributeError are not in these tuples, so they stay visible.
NET_ERRORS = (aiohttp.ClientError, asyncio.TimeoutError, OSError,
              http.client.HTTPException)
PARSE_ERRORS = (ValueError, TypeError)
NET_PARSE_ERRORS = NET_ERRORS + PARSE_ERRORS
B64_ERRORS = (ValueError, TypeError, binascii.Error)
NET_B64_ERRORS = NET_ERRORS + B64_ERRORS
FILE_ERRORS = (OSError, UnicodeError, ValueError, TypeError)
FETCH_ERRORS = NET_ERRORS + (ValueError, TypeError, UnicodeError)
UPDATE_ERRORS = NET_PARSE_ERRORS + (KeyError,)


def _is_cert_error(exc: BaseException) -> bool:
    """True for TLS handshake failures, which have a safe GET fallback."""
    for attr in ("ClientConnectorCertificateError",
                 "ClientConnectorSSLError"):
        cert_cls = getattr(aiohttp, attr, None)
        if cert_cls is not None and isinstance(exc, cert_cls):
            return True
    name = type(exc).__name__.lower()
    if "certificate" in name or "sslcert" in name or "sslerror" in name:
        return True
    cause = getattr(exc, "__cause__", None)
    if cause is not None and cause is not exc:
        cname = type(cause).__name__.lower()
        if "certificate" in cname or "sslcert" in cname or "sslerror" in cname:
            return True
        if isinstance(cause, ssl.SSLError):
            return True
    return False


def _allows_insecure_retry(headers: Optional[dict]) -> bool:
    """Only anonymous public GETs may retry without certificate checks."""
    hdrs = headers or HEADERS
    for key, value in hdrs.items():
        low = str(key).lower()
        if low in ("authorization", "proxy-authorization", "x-api-key",
                   "x-auth-token"):
            return False
        if low == "cookie" and str(value) != str(HEADERS.get("Cookie", "")):
            return False
    return True
UPDATE_DOWNLOAD_ERRORS = NET_B64_ERRORS + (KeyError,)


def debug_log(context: str, exc: BaseException) -> None:
    """Log a swallowed error only with --verbose. Never raises."""
    if not CFG.verbose:
        return
    try:
        sys.stderr.write(f"  debug: {context}: {type(exc).__name__}: {exc}\n")
    except OSError:
        pass


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _coerce(value: Any, kind: type) -> Any:
    if kind is bool:
        return _as_bool(value)
    if kind is list:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, (list, tuple)):
            return [str(item) for item in value if str(item).strip()]
        return []
    if kind is int:
        return int(value)
    if kind is float:
        return float(value)
    return str(value)


def _read_config(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError) as exc:
        sys.stderr.write(f"  config ignored: {exc}\n")
        return {}
    if not isinstance(data, dict):
        sys.stderr.write("  config ignored: root must be an object\n")
        return {}
    return data


def _split_values(values: Iterable[str]) -> List[str]:
    out: List[str] = []
    for value in values or []:
        for item in str(value).split(","):
            item = item.strip()
            if item and item not in out:
                out.append(item)
    return out


def _defaults() -> Dict[str, Any]:
    return {
        "target_type": None,
        "top": 0, "full": False, "no_bundle": False, "token": None,
        "json_out": None, "csv_out": None, "html_out": None, "md_out": None,
        "concurrency": 16, "per_host": 4, "rate": 4.0, "timeout": 12.0,
        "retries": 2, "cache_ttl": 900.0, "no_color": False, "quiet": False,
        "fast": False, "no_banner": False, "proxy": None, "user_agent": None,
        "categories": [], "include": [], "exclude": [],
        "sites_file": None, "input_file": None, "only_failed": False,
        "diff": False, "watch": None, "fail_on_hit": False,
        "refresh": False, "data_dir": None, "offline": False,
        "verbose": False, "list_sites": False, "keep_cases": 20,
        "fail_on_change": False, "variants": 0, "webhook": None,
        "audit": 0, "no_wmn": False, "tool": None, "list_tools": False,
        "doctor": False, "dossier": False,
        "trace": False, "depth": 2, "deep": False,
        "all_hits": False, "replay": None, "db_stats": False,
        "compact_db": False,
        "update": False, "check_update": False, "auto_update": None,
        "phone_region": None, "config_path": "", "strict": True,
        "find_token": False, "save_token": None, "forget_token": False,
        "github_token": None, "hibp_api_key": None,
        "urlscan_api_key": None, "emailrep_api_key": None,
        "steam_api_key": None, "riot_api_key": None,
    }


def parse_args(argv: Optional[Iterable[str]] = None) -> Config:
    parser = argparse.ArgumentParser(
        prog="tdox",
        description=f"TDOX {VERSION} — structural username and identity checks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  tdox alice\n"
            "  tdox alice --top 40 --html report.html\n"
            "  tdox alice --diff --watch 3600\n"
            "  tdox --input targets.txt --json - --fail-on-hit\n"
            "  tdox example.com --type domain --csv out.csv\n"
            "  tdox alice --only-failed --top 30\n"
            "  tdox +14155550100 --type phone\n"
            "  tdox bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\n"
            "  tdox alice --tool github\n"
            "  tdox alice --trace             follow profile -> email -> IP\n"
            "  tdox alice --dossier\n"
            "  tdox --update                 install the latest Tdox.py\n"
            "  tdox --auto-update on         daily self-update check\n"
            "  tdox --list-tools\n"
            "\nconfiguration precedence: command line > environment > "
            "~/.tdox/config.json\n"
        ),
    )
    parser.add_argument("target", nargs="?",
                        help="username, email, discord id, phone, ip, domain, "
                             "wallet, url, steam or roblox")
    parser.add_argument("--type", dest="target_type",
                        choices=("username", "email", "discord_id", "phone",
                                 "ip", "domain", "wallet", "url", "steam",
                                 "roblox", "name"),
                        help="force the target type (name = full-name search)")
    parser.add_argument("--phone-region", dest="phone_region", metavar="XX",
                        default=None,
                        help="ISO region for local phone numbers (default US)")
    parser.add_argument("--tool", metavar="NAME", default=None,
                        help="run one module only; see --list-tools")
    parser.add_argument("--list-tools", dest="list_tools",
                        action="store_true", default=None,
                        help="print the module toolbox and exit")
    parser.add_argument("--dossier", action="store_true", default=None,
                        help="identity card only: real name, location, "
                             "email, phone and links")
    parser.add_argument("--trace", action="store_true", default=None,
                        help="follow the chain: username -> Telegram -> "
                             "email -> domain -> IP")
    parser.add_argument("--depth", type=int, default=None, metavar="N",
                        help="trace depth 1-4 (default 2, --deep uses 3)")
    parser.add_argument("--deep", action="store_true", default=None,
                        help="advanced scan: deeper pivots, more sources "
                             "and more results")
    parser.add_argument("--top", type=int, default=None, metavar="N",
                        help="check only the first N sites")
    parser.add_argument("--full", action="store_true", default=None,
                        help="merge the full maigret site registry")
    parser.add_argument("--no-bundle", action="store_true", default=None,
                        help="use only sites loaded from the registries")
    parser.add_argument("--no-wmn", dest="no_wmn", action="store_true",
                        default=None,
                        help="skip the WhatsMyName registry on --full runs")
    parser.add_argument("--variants", type=int, default=None, metavar="N",
                        help="also scan N username variants (0-6, default 0)")
    parser.add_argument("--token", metavar="TOKEN", default=None,
                        help="discord user token; prefer DISCORD_USER_TOKEN")
    parser.add_argument("--save-token", dest="save_token", nargs="?",
                        const="", default=None, metavar="TOKEN",
                        help="check and save a Discord token (hidden prompt "
                             "when no value is given)")
    parser.add_argument("--find-token", dest="find_token",
                        action="store_true", default=None,
                        help="find a token in the local Discord app, check it "
                             "and save it")
    parser.add_argument("--forget-token", dest="forget_token",
                        action="store_true", default=None,
                        help="delete the saved Discord token")
    parser.add_argument("--loose", dest="strict", action="store_false",
                        default=None,
                        help="skip the catch-all control probes; faster but "
                             "more false hits")
    parser.add_argument("--json", dest="json_out", nargs="?", const="-",
                        metavar="PATH", help="write JSON to PATH or stdout")
    parser.add_argument("--csv", dest="csv_out", nargs="?", const="-",
                        metavar="PATH", help="write CSV to PATH or stdout")
    parser.add_argument("--html", dest="html_out", nargs="?", const="-",
                        metavar="PATH", help="write a standalone HTML report")
    parser.add_argument("--md", dest="md_out", nargs="?", const="-",
                        metavar="PATH", help="write a Markdown report")
    parser.add_argument("--concurrency", type=int, default=None, metavar="N",
                        help="total parallel requests (default 16)")
    parser.add_argument("--per-host", type=int, default=None, metavar="N",
                        help="parallel requests per host (default 4)")
    parser.add_argument("--rate", type=float, default=None, metavar="RPS",
                        help="max requests per second per host (default 4)")
    parser.add_argument("--timeout", type=float, default=None, metavar="SEC",
                        help="request timeout in seconds (default 12)")
    parser.add_argument("--retries", type=int, default=None, metavar="N",
                        help="retries for transient failures (default 2)")
    parser.add_argument("--cache-ttl", type=float, default=None, metavar="SEC",
                        help="HTTP cache lifetime (default 900, 0 disables)")
    parser.add_argument("--refresh", action="store_true", default=None,
                        help="ignore cached responses for this run")
    parser.add_argument("--proxy", metavar="URL", default=None,
                        help="HTTP proxy, e.g. http://127.0.0.1:8080")
    parser.add_argument("--user-agent", metavar="STR", default=None,
                        help="override the User-Agent header")
    parser.add_argument("--category", "--categories", dest="category",
                        action="append", metavar="LIST",
                        help="only scan these categories (repeatable)")
    parser.add_argument("--include", action="append", metavar="TEXT",
                        help="only sites whose name contains TEXT")
    parser.add_argument("--exclude", action="append", metavar="TEXT",
                        help="skip sites whose name contains TEXT")
    parser.add_argument("--sites", dest="sites_file", metavar="PATH",
                        default=None, help="extra site registry in JSON format")
    parser.add_argument("--input", dest="input_file", metavar="PATH",
                        default=None, help="batch file with one target per line")
    parser.add_argument("--only-failed", action="store_true", default=None,
                        help="recheck only sites that missed last time")
    parser.add_argument("--diff", action="store_true", default=None,
                        help="compare the result with the previous case")
    parser.add_argument("--watch", type=float, default=None, metavar="SEC",
                        help="repeat the scan every SEC seconds")
    parser.add_argument("--webhook", metavar="URL", default=None,
                        help="POST a JSON alert to URL when hits change")
    parser.add_argument("--audit", type=int, default=None, metavar="N",
                        help="audit N WhatsMyName entries with their canaries")
    parser.add_argument("--fail-on-hit", action="store_true", default=None,
                        help="exit with code 3 when a hit is found")
    parser.add_argument("--fast", action="store_true", default=None,
                        help="site grid only; skip enrichment and pivots")
    parser.add_argument("--no-color", action="store_true", default=None,
                        help="disable ANSI color")
    parser.add_argument("--no-banner", action="store_true", default=None,
                        help="skip the banner and screen clear")
    parser.add_argument("--quiet", "-q", action="store_true", default=None,
                        help="suppress progress output")
    parser.add_argument("--data-dir", dest="data_dir", metavar="PATH",
                        default=None,
                        help="data directory (default ~/.tdox)")
    parser.add_argument("--offline", action="store_true", default=None,
                        help="use only cached responses; no network calls")
    parser.add_argument("--verbose", action="store_true", default=None,
                        help="log every request with status and timing")
    parser.add_argument("--list-sites", dest="list_sites", action="store_true",
                        default=None, help="print the active site registry and exit")
    parser.add_argument("--keep-cases", dest="keep_cases", type=int,
                        default=None, metavar="N",
                        help="keep N cases per target (default 20, 0 keeps all)")
    parser.add_argument("--fail-on-change", dest="fail_on_change",
                        action="store_true", default=None,
                        help="exit with code 4 when hits or fields change")
    parser.add_argument("--config", metavar="PATH", default=None,
                        help="config file (default ~/.tdox/config.json)")
    parser.add_argument("--doctor", action="store_true", default=None,
                        help="check the install, data dir, tokens and endpoints")
    parser.add_argument("--all", dest="all_hits", action="store_true",
                        default=None,
                        help="show every hit on the board (no per-source cap)")
    parser.add_argument("--replay", metavar="CASE_ID", default=None,
                        help="re-render a saved case offline (no network)")
    parser.add_argument("--db-stats", dest="db_stats", action="store_true",
                        default=None,
                        help="show case database size and table counts")
    parser.add_argument("--compact-db", dest="compact_db",
                        action="store_true", default=None,
                        help="prune expired cache and VACUUM the case database")
    parser.add_argument("--update", action="store_true", default=None,
                        help="install the latest Tdox.py from GitHub and exit")
    parser.add_argument("--check-update", dest="check_update",
                        action="store_true", default=None,
                        help="check GitHub for a newer Tdox.py and exit")
    parser.add_argument("--auto-update", dest="auto_update", nargs="?",
                        const="on", default=None, metavar="on|off",
                        help="turn the self-updater (runs on every start) on or off")
    parser.add_argument("--version", action="version", version=f"tdox {VERSION}")

    ns = parser.parse_args(list(argv) if argv is not None else None)
    config_path = ns.config or os.environ.get("TDOX_CONFIG") or CONFIG_PATH
    values = _defaults()
    raw = _read_config(Path(config_path))
    for key, kind in _CONFIG_FIELDS.items():
        if key in raw and raw[key] is not None:
            try:
                values[key] = _coerce(raw[key], kind)
            except (TypeError, ValueError):
                pass
    for env, (key, kind) in _ENV_FIELDS.items():
        raw_value = os.environ.get(env)
        if raw_value:
            try:
                values[key] = _coerce(raw_value, kind)
            except (TypeError, ValueError):
                pass
    for key in list(values):
        if hasattr(ns, key):
            value = getattr(ns, key)
            if value is not None:
                values[key] = value
    if getattr(ns, "category", None):
        values["categories"] = _split_values(ns.category)
    values["categories"] = _split_values(values.get("categories") or [])
    values["include"] = _split_values(values.get("include") or [])
    values["exclude"] = _split_values(values.get("exclude") or [])
    values["config_path"] = str(config_path)
    if values.get("deep") and getattr(ns, "depth", None) is None:
        values["depth"] = 3

    if values["concurrency"] < 1:
        parser.error("--concurrency must be at least 1")
    if values["per_host"] < 1:
        parser.error("--per-host must be at least 1")
    if values["rate"] <= 0:
        parser.error("--rate must be greater than 0")
    if values["top"] < 0:
        parser.error("--top must be 0 or more")
    if not 1.0 <= values["timeout"] <= 120.0:
        parser.error("--timeout must be between 1 and 120 seconds")
    if not 0 <= values["retries"] <= 5:
        parser.error("--retries must be between 0 and 5")
    if values["cache_ttl"] < 0:
        parser.error("--cache-ttl must be 0 or more")
    if values["watch"] is not None and values["watch"] < 10:
        parser.error("--watch must be 10 seconds or more")
    out_streams = [values[k] for k in ("json_out", "csv_out", "html_out",
                                       "md_out") if values[k] == "-"]
    if len(out_streams) > 1:
        parser.error("only one of --json, --csv, --html, --md can use stdout")
    if values["keep_cases"] < 0:
        parser.error("--keep-cases must be 0 or more")
    if values["offline"] and values["refresh"]:
        parser.error("--offline cannot be combined with --refresh")
    if values["proxy"] and not _is_http_url(values["proxy"]):
        parser.error("--proxy must be an http or https URL")
    if values["webhook"] and not _is_http_url(values["webhook"]):
        parser.error("--webhook must be an http or https URL")
    if not 0 <= values["variants"] <= 6:
        parser.error("--variants must be between 0 and 6")
    if not 1 <= values["depth"] <= 4:
        parser.error("--depth must be between 1 and 4")
    if values["trace"] and values["tool"]:
        parser.error("--trace and --tool cannot be combined")
    if values["trace"] and values["input_file"]:
        parser.error("--trace needs a single target")
    if values["trace"] and values["dossier"]:
        parser.error("--trace and --dossier cannot be combined")
    if values["trace"] and values["fast"]:
        parser.error("--trace needs the enrichment pass; drop --fast")
    if values["replay"] and (ns.target or values["input_file"]):
        parser.error("--replay does not take a target")
    if values["replay"] and values["tool"]:
        parser.error("--replay cannot be combined with --tool")
    if values["deep"] and values["fast"]:
        parser.error("--deep and --fast cannot be combined")
    token_commands = [values["find_token"], values["save_token"] is not None,
                      values["forget_token"]]
    if sum(bool(item) for item in token_commands) > 1:
        parser.error("use only one of --find-token, --save-token, "
                     "--forget-token")
    update_commands = [values["update"], values["check_update"],
                       values["auto_update"] is not None]
    if sum(bool(item) for item in update_commands) > 1:
        parser.error("use only one of --update, --check-update, --auto-update")
    if any(update_commands) and (ns.target or values["input_file"]):
        parser.error("--update, --check-update and --auto-update do not "
                     "take a target")
    if getattr(ns, "audit", None) is not None \
            and not 1 <= values["audit"] <= 200:
        parser.error("--audit must be between 1 and 200")
    if not 0 <= values["audit"] <= 200:
        parser.error("audit in the config must be between 0 and 200")
    if values["phone_region"]:
        values["phone_region"] = str(values["phone_region"]).upper()
        if not re.fullmatch(r"[A-Z]{2}", values["phone_region"]):
            parser.error("--phone-region must be a two-letter region code")

    return Config(target=ns.target, **values)


DISCORD_TOKEN_RE = re.compile(
    r"(?:mfa\.[A-Za-z0-9_-]{70,}|[A-Za-z0-9_-]{20,34}"
    r"\.[A-Za-z0-9_-]{5,10}\.[A-Za-z0-9_-]{25,60})")

_TOKEN_WARNINGS: List[str] = []


def _clean_token(value: Any) -> Optional[str]:
    """Strip quotes, spaces and a Bot/Bearer prefix from a token."""
    if not value:
        return None
    text = str(value).strip().strip("\"'").strip()
    low = text.lower()
    if low.startswith("bot ") or low.startswith("bearer "):
        text = text.split(None, 1)[1].strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    return text


KEYRING_SERVICE = "tdox"
KEYRING_USERNAME = "discord-token"


def _keyring_module():
    """The optional keyring module, or None when it is not installed."""
    try:
        import keyring  # type: ignore
    except ImportError:
        return None
    return keyring


def _keyring_get_token() -> Optional[str]:
    module = _keyring_module()
    if module is None:
        return None
    try:
        return _clean_token(module.get_password(KEYRING_SERVICE,
                                               KEYRING_USERNAME))
    except Exception as exc:
        debug_log("keyring read", exc)
        return None


def _keyring_set_token(token: str) -> bool:
    module = _keyring_module()
    if module is None:
        return False
    try:
        module.set_password(KEYRING_SERVICE, KEYRING_USERNAME, token)
        return True
    except Exception as exc:
        debug_log("keyring write", exc)
        return False


def _keyring_delete_token() -> bool:
    module = _keyring_module()
    if module is None:
        return False
    try:
        if module.get_password(KEYRING_SERVICE, KEYRING_USERNAME) is None:
            return False
        module.delete_password(KEYRING_SERVICE, KEYRING_USERNAME)
        return True
    except Exception as exc:
        debug_log("keyring delete", exc)
        return False


def _read_token_file() -> Optional[str]:
    try:
        return _clean_token(TOKEN_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeError):
        return None


def _read_saved_token() -> Optional[str]:
    """Saved token: OS keyring first, then the private file."""
    return _keyring_get_token() or _read_token_file()


def discord_token() -> Optional[str]:
    """Token from --token, DISCORD_USER_TOKEN, the OS keyring or the file."""
    return (_clean_token(CFG.token)
            or _clean_token(os.environ.get("DISCORD_USER_TOKEN"))
            or _read_saved_token())


def discord_token_source() -> str:
    if _clean_token(CFG.token):
        return "flag"
    if _clean_token(os.environ.get("DISCORD_USER_TOKEN")):
        return "env"
    if _keyring_get_token():
        return "keyring"
    if _read_token_file():
        return "file"
    return ""


def mask_token(token: str) -> str:
    if len(token) <= 16:
        return token[:4] + "…"
    return token[:10] + "…" + token[-4:]


def _keyring_usable() -> bool:
    """True only when a real keyring backend is active, not the fail/null one."""
    module = _keyring_module()
    if module is None:
        return False
    getter = getattr(module, "get_keyring", None)
    if not callable(getter):
        return True
    try:
        backend = getter()
    except Exception as exc:
        debug_log("keyring backend", exc)
        return False
    if backend is None:
        return False
    name = f"{type(backend).__module__}.{type(backend).__name__}".lower()
    return "fail" not in name and "null" not in name


def save_discord_token(token: str) -> Path:
    """Keep the token in the OS keyring when possible, else a 0600 file."""
    ensure_data_dir()
    token = token.strip()
    if _keyring_set_token(token):
        # Do not keep a plaintext copy when the keyring took the token.
        try:
            TOKEN_FILE.unlink()
        except OSError:
            pass
        return TOKEN_FILE
    tmp = TOKEN_FILE.with_name(TOKEN_FILE.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, TOKEN_FILE)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    return TOKEN_FILE


def discord_token_storage() -> str:
    return "keyring" if _keyring_usable() else "file"


def forget_discord_token() -> bool:
    removed = _keyring_delete_token()
    try:
        TOKEN_FILE.unlink()
        removed = True
    except FileNotFoundError:
        pass
    except OSError as exc:
        debug_log("forget discord token", exc)
    return removed


async def _discord_whoami(session, token: str) -> Optional[dict]:
    try:
        async with session.get(
                "https://discord.com/api/v10/users/@me",
                headers={"Authorization": token, "User-Agent": UA},
                timeout=NORMAL) as r:
            if r.status != 200:
                return None
            data = await r.json()
    except NET_PARSE_ERRORS as exc:
        debug_log("discord whoami", exc)
        return None
    if not isinstance(data, dict) or not data.get("id"):
        return None
    return data


def discord_leveldb_dirs() -> List[Path]:
    """Local Discord (Electron) storage folders for this OS."""
    home = Path.home()
    dirs: List[Path] = []
    appdata = os.environ.get("APPDATA")
    clients = ("discord", "discordptb", "discordcanary",
               "discorddevelopment")
    if appdata:
        for client in clients:
            dirs.append(Path(appdata) / client / "Local Storage" / "leveldb")
            dirs.append(Path(appdata) / client / "sessionData" /
                        "Local Storage" / "leveldb")
    for client in clients:
        dirs.append(home / "Library" / "Application Support" / client /
                    "Local Storage" / "leveldb")
        dirs.append(home / ".config" / client / "Local Storage" / "leveldb")
    dirs.append(home / ".var" / "app" / "com.discordapp.Discord" /
                "config" / "discord" / "Local Storage" / "leveldb")
    return [path for path in dirs if path.is_dir()]


def _find_tokens_in_text(text: str) -> List[str]:
    return [token for token in DISCORD_TOKEN_RE.findall(text)
            if 40 <= len(token) <= 140]


def _linux_local_storage_tokens(blob: bytes) -> List[str]:
    """Decrypt Chromium OSCrypt v10 values on Linux (key 'peanuts')."""
    try:
        from Crypto.Cipher import AES  # type: ignore
    except ImportError:
        if "pycryptodome" not in " ".join(_TOKEN_WARNINGS):
            _TOKEN_WARNINGS.append(
                "encrypted tokens need pycryptodome: pip install pycryptodome")
        return []
    key = hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, 16)
    data = blob[3:]
    data = data[:len(data) - (len(data) % 16)]
    if not data:
        return []
    try:
        plain = AES.new(key, AES.MODE_CBC, b" " * 16).decrypt(data)
    except (ValueError, KeyError, TypeError) as exc:
        debug_log("discord decrypt", exc)
        return []
    return _find_tokens_in_text(plain.decode("utf-8", "ignore"))


def _dpapi_unprotect(data: bytes) -> Optional[bytes]:
    if not sys.platform.startswith("win"):
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = Blob(len(data),
                       ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = Blob()
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0x1,
            ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        debug_log("dpapi", exc)
        return None


def _windows_master_key(leveldb_dir: Path) -> Optional[bytes]:
    state = leveldb_dir.parent.parent / "Local State"
    try:
        data = json.loads(state.read_text(encoding="utf-8"))
        blob = base64.b64decode(data["os_crypt"]["encrypted_key"])
    except (OSError, ValueError, TypeError, KeyError) as exc:
        debug_log("windows master key", exc)
        return None
    if blob.startswith(b"DPAPI"):
        blob = blob[5:]
    return _dpapi_unprotect(blob)


def _windows_local_storage_tokens(blob: bytes, key: bytes) -> List[str]:
    try:
        from Crypto.Cipher import AES  # type: ignore
    except ImportError:
        if "pycryptodome" not in " ".join(_TOKEN_WARNINGS):
            _TOKEN_WARNINGS.append(
                "encrypted tokens need pycryptodome: pip install pycryptodome")
        return []
    nonce = blob[3:15]
    body = blob[15:]
    for size in range(24, min(len(body) - 16, 140) + 1):
        ciphertext = body[:size]
        tag = body[size:size + 16]
        if len(tag) < 16:
            break
        try:
            plain = AES.new(key, AES.MODE_GCM, nonce=nonce) \
                .decrypt_and_verify(ciphertext, tag)
        except (ValueError, KeyError, TypeError):
            continue
        found = _find_tokens_in_text(plain.decode("utf-8", "ignore"))
        if found:
            return found
    return []


def find_local_discord_tokens() -> Tuple[List[str], List[str]]:
    """Scan Discord LevelDB folders for a user token. Read-only."""
    tokens: List[str] = []
    notes: List[str] = []
    dirs = discord_leveldb_dirs()
    if not dirs:
        return tokens, ["no local Discord install found; paste a token instead"]
    for folder in dirs:
        master_key = None
        if sys.platform.startswith("win"):
            master_key = _windows_master_key(folder)
        files = sorted(folder.glob("*.ldb")) + sorted(folder.glob("*.log"))
        for path in files[-40:]:
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            raw = raw[-8 * 1024 * 1024:]
            text = raw.decode("utf-8", "ignore")
            tokens.extend(_find_tokens_in_text(text))
            for match in re.finditer(b"v10", raw):
                blob = raw[match.start():match.start() + 400]
                if sys.platform.startswith("win"):
                    if master_key:
                        tokens.extend(
                            _windows_local_storage_tokens(blob, master_key))
                elif sys.platform.startswith("linux"):
                    tokens.extend(_linux_local_storage_tokens(blob))
        notes.append(str(folder))
    unique: List[str] = []
    for token in tokens:
        if token not in unique:
            unique.append(token)
    return unique[:12], notes


def find_token_command() -> int:
    """Discover local tokens, validate them and save the first good one."""
    tokens, notes = find_local_discord_tokens()
    if not tokens:
        print("  no local discord token found")
        for note in notes[:6]:
            print(f"  scanned: {note}")
        for warning in _TOKEN_WARNINGS[:3]:
            print(f"  note: {warning}")
        print("\n  easiest path: copy the token from Discord (Ctrl+Shift+I →\n"
              "  Application → Local Storage → https://discord.com → token)\n"
              "  then run: tdox --save-token")
        return 1

    async def probe():
        good = []
        async with aiohttp.ClientSession() as session:
            for token in tokens:
                user = await _discord_whoami(session, token)
                if user:
                    good.append((token, user))
        return good

    good = asyncio.run(probe())
    if not good:
        print(f"  found {len(tokens)} token-shaped values, none are valid now")
        for token in tokens[:5]:
            print(f"   · {mask_token(token)}")
        print("  the app may have rotated the token; paste a fresh one: "
              "tdox --save-token")
        return 1
    for token, user in good:
        print(f"  token ok: {user.get('username', '?')} "
              f"(id {user.get('id', '?')}) · {mask_token(token)}")
    save_discord_token(good[0][0])
    if _keyring_get_token():
        print("  saved to the system keyring")
    else:
        print(f"  saved to {TOKEN_FILE} (mode 600)")
    print("  discord id checks, Spotify links and leak pivots now work")
    return 0


def save_token_command(value: Optional[str]) -> int:
    token = _clean_token(value)
    if not token:
        try:
            import getpass
            token = _clean_token(getpass.getpass(
                "  discord token (hidden, enter to cancel) › "))
        except (EOFError, KeyboardInterrupt):
            return 130
    if not token:
        sys.stderr.write("  error: empty token\n")
        return 2

    async def probe():
        async with aiohttp.ClientSession() as session:
            return await _discord_whoami(session, token)

    user = asyncio.run(probe())
    if not user:
        sys.stderr.write("  error: Discord rejected this token (401)\n"
                         "  copy it again from the app; do not add 'Bot '\n")
        return 2
    path = save_discord_token(token)
    print(f"  token saved for {user.get('username', '?')} "
          f"(id {user.get('id', '?')}) · {mask_token(token)}")
    if _keyring_get_token():
        print("  stored in: system keyring (owner session)")
    else:
        print(f"  file: {path} (owner only)")
    print("  next: tdox 123456789012345678 --type discord_id")
    return 0


def forget_token_command() -> int:
    if not (TOKEN_FILE.exists() or _keyring_get_token()):
        print("  no saved token")
        return 0
    forget_discord_token()
    print("  removed the saved Discord token")
    return 0

# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
      "AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0.0.0 Safari/537.36")
HEADERS = {
    "User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
    "Cookie": "CONSENT=YES+cb; SOCS=CAI",
}


def apply_runtime_headers() -> None:
    global UA
    if CFG.user_agent:
        UA = CFG.user_agent
    HEADERS["User-Agent"] = UA

# Legacy timeouts used by the per-service lookups.
FAST = aiohttp.ClientTimeout(total=10)
GRID_TIMEOUT = aiohttp.ClientTimeout(total=12)
NORMAL = aiohttp.ClientTimeout(total=20)
SLOW = aiohttp.ClientTimeout(total=40)
MAIGRET_TIMEOUT = aiohttp.ClientTimeout(total=180)
REGISTRY_MAX_BYTES = 32 * 1024 * 1024

MAX_BODY = 512 * 1024
YOUTUBE_BODY_CAP = 2 * 1024 * 1024
RETRY_STATUS = {429, 500, 502, 503, 504}

OUTDIR = Path.home() / ".tdox"
CASE_DB = OUTDIR / "cases.db"
TOKEN_FILE = OUTDIR / "discord_token"
SPOTIFY_KEY_FILE = OUTDIR / "spotify_key.json"
SPOTIFY_TOKEN_FILE = OUTDIR / "spotify_token.json"
MAIGRET_CACHE = OUTDIR / "maigret_data.json"
MAIGRET_CACHE_TTL = 86400
WMN_URL = ("https://raw.githubusercontent.com/WebBreacher/WhatsMyName/"
           "main/wmn-data.json")
WMN_CACHE = OUTDIR / "wmn_data.json"
WMN_CACHE_TTL = 7 * 86400
WMN_ATTRIBUTION = "WhatsMyName by Micah Hoffman, CC BY-SA 4.0"


def apply_data_dir() -> None:
    global OUTDIR, CASE_DB, TOKEN_FILE, SPOTIFY_KEY_FILE, SPOTIFY_TOKEN_FILE
    global MAIGRET_CACHE, WMN_CACHE
    global _CACHE_CONN, _CACHE_PATH
    if CFG.data_dir:
        base = Path(CFG.data_dir).expanduser()
    else:
        base = Path.home() / ".tdox"
    existing = globals().get("_CACHE_CONN")
    if existing is not None:
        try:
            existing.close()
        except sqlite3.Error:
            pass
    OUTDIR = base
    CASE_DB = base / "cases.db"
    TOKEN_FILE = base / "discord_token"
    SPOTIFY_KEY_FILE = base / "spotify_key.json"
    SPOTIFY_TOKEN_FILE = base / "spotify_token.json"
    MAIGRET_CACHE = base / "maigret_data.json"
    WMN_CACHE = base / "wmn_data.json"
    _CACHE_CONN = None
    _CACHE_PATH = None


def ensure_data_dir() -> None:
    OUTDIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(OUTDIR, 0o700)
    except OSError:
        pass


# --------------------------------------------------------------------------
# self updater
# --------------------------------------------------------------------------

SELF_PATH = Path(__file__).resolve()
UPDATER_REPO = "flepo-hack/Dox2live"
UPDATER_INTERVAL = 86400.0
MAX_UPDATE_BYTES = 2_000_000

def updater_paths() -> Tuple[Path, Path]:
    """State file and backup folder, both inside the active data dir."""
    return OUTDIR / "updater.json", OUTDIR / "backups"


def read_updater_state() -> dict:
    path, _ = updater_paths()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    try:
        interval = float(data.get("interval") or UPDATER_INTERVAL)
    except (TypeError, ValueError):
        interval = UPDATER_INTERVAL
    try:
        last_check = float(data.get("last_check") or 0.0)
    except (TypeError, ValueError):
        last_check = 0.0
    return {"enabled": bool(data.get("enabled", True)),
            "interval": max(3600.0, interval),
            "last_check": last_check,
            "last_sha": str(data.get("last_sha") or ""),
            "last_error": str(data.get("last_error") or ""),
            "backup": str(data.get("backup") or "")}


def write_updater_state(state: dict) -> None:
    ensure_data_dir()
    path, _ = updater_paths()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    os.replace(tmp, path)


def _update_repo() -> str:
    return (os.environ.get("TDOX_UPDATE_REPO", "").strip()
            or UPDATER_REPO)


def _update_api_url() -> str:
    override = os.environ.get("TDOX_UPDATE_API", "").strip()
    if override:
        return override
    return f"https://api.github.com/repos/{_update_repo()}/commits/main"


def _update_raw_url(sha: str) -> str:
    override = os.environ.get("TDOX_UPDATE_URL", "").strip()
    if override:
        return override.format(ref=sha) if "{ref}" in override else override
    return (f"https://raw.githubusercontent.com/{_update_repo()}/"
            f"{sha}/Tdox.py")


def _version_tuple(value: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", str(value or ""))
    return tuple(int(part) for part in parts[:4]) or (0,)


def _parse_iso(value: str) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _remote_is_newer(commit_date: str) -> bool:
    """A commit older than this build must not replace a newer local file."""
    remote = _parse_iso(commit_date)
    local = _parse_iso(BUILD)
    if remote is None or local is None:
        return True
    return remote > local


def _update_is_newer(remote_version: str, remote_date: str) -> bool:
    """A higher version always wins; equal versions compare build dates."""
    remote = _version_tuple(remote_version)
    local = _version_tuple(VERSION)
    if remote > local:
        return True
    if remote < local:
        return False
    return _remote_is_newer(remote_date)


def _update_open(request, timeout: float):
    """urlopen, honouring CFG.proxy; plain urlopen stays easy to mock."""
    if CFG.proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": CFG.proxy, "https": CFG.proxy}))
        return opener.open(request, timeout=timeout)
    return urllib.request.urlopen(request, timeout=timeout)


def fetch_latest_release(timeout: float = 8.0) -> Optional[dict]:
    """The newest published GitHub release that has a Tdox.py asset."""
    override = os.environ.get("TDOX_UPDATE_RELEASE_API", "").strip()
    url = override or (f"https://api.github.com/repos/{_update_repo()}/"
                       "releases/latest")
    if not _is_secure_update_url(url):
        raise ValueError("update release URL must use HTTPS")
    request = urllib.request.Request(
        url, headers={"User-Agent": f"tdox/{VERSION}",
                      "Accept": "application/vnd.github+json"})
    try:
        with _update_open(request, timeout) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    if not isinstance(data, dict):
        return None
    if data.get("draft") or data.get("prerelease"):
        return None
    assets = {str(asset.get("name") or ""): asset
              for asset in (data.get("assets") or [])
              if isinstance(asset, dict)}
    source = assets.get("Tdox.py") or {}
    source_url = str(source.get("browser_download_url") or "").strip()
    if not _is_secure_update_url(source_url):
        return None
    tag = str(data.get("tag_name") or data.get("name") or "release").strip()
    if not tag:
        return None
    return {"sha": tag[:40],
            "date": str(data.get("published_at") or ""),
            "message": str(data.get("name") or tag).splitlines()[0][:160],
            "url": str(data.get("html_url") or ""),
            "source_url": source_url, "release": True}


def fetch_latest_commit(timeout: float = 8.0) -> dict:
    """Newest release with a Tdox.py asset, else the newest commit on main."""
    if (os.environ.get("TDOX_UPDATE_RELEASE_API")
            or not os.environ.get("TDOX_UPDATE_API")):
        try:
            release = fetch_latest_release(timeout)
        except NET_ERRORS + (ValueError,) as exc:
            debug_log("update release check", exc)
            release = None
        if release:
            return release
    url = _update_api_url()
    if not _is_secure_update_url(url):
        raise ValueError("update URL must use HTTPS")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"tdox/{VERSION}",
                 "Accept": "application/vnd.github+json"})
    with _update_open(request, timeout) as response:
        data = json.loads(response.read().decode("utf-8", "replace"))
    if not isinstance(data, dict):
        raise ValueError("update check returned no commit")
    sha = str(data.get("sha") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        raise ValueError("update check returned no valid sha")
    commit = data.get("commit") if isinstance(data.get("commit"), dict) else {}
    committer = commit.get("committer") if isinstance(
        commit.get("committer"), dict) else {}
    lines = str(commit.get("message") or "").splitlines()
    return {"sha": sha,
            "date": str(committer.get("date") or ""),
            "message": lines[0][:160] if lines else "",
            "url": str(data.get("html_url") or ""),
            "release": False}


def validate_update_source(source: str) -> str:
    """Compile a downloaded file and return its version. No partial writes."""
    if not isinstance(source, str) or len(source) < 2000:
        raise ValueError("update file is too small")
    try:
        compile(source, "Tdox.py", "exec")
    except SyntaxError as exc:
        raise ValueError(f"update has a syntax error: {exc}") from exc
    match = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', source, re.M)
    if not match:
        raise ValueError("update has no VERSION line")
    if "def main(" not in source:
        raise ValueError("update is not a Tdox program")
    remote = match.group(1).strip()
    if _version_tuple(remote) < _version_tuple(VERSION):
        raise ValueError(f"update version {remote} is older than {VERSION}")
    return remote


def download_update(sha: str, timeout: float = 15.0,
                    source_url: Optional[str] = None) -> Tuple[str, str]:
    """Download Tdox.py and compile it before returning the source."""
    url = source_url or _update_raw_url(sha)
    if not _is_secure_update_url(url):
        raise ValueError("update URL must use HTTPS")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"tdox/{VERSION}",
                 "Cache-Control": "no-cache"})
    with _update_open(request, timeout) as response:
        raw = response.read(MAX_UPDATE_BYTES + 1)
    if len(raw) > MAX_UPDATE_BYTES:
        raise ValueError("update file is too large")
    source = raw.decode("utf-8")
    return source, validate_update_source(source)


def apply_update(source: str, target: Optional[Path] = None,
                 backup_dir: Optional[Path] = None) -> Path:
    """Back up the old file, then replace it atomically. Returns the backup."""
    validate_update_source(source)
    dest = Path(target) if target is not None else SELF_PATH
    if not dest.exists():
        raise FileNotFoundError(str(dest))
    _, default_backup = updater_paths()
    folder = Path(backup_dir) if backup_dir is not None else default_backup
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = folder / f"{dest.stem}-{stamp}{dest.suffix}"
    counter = 1
    while backup.exists():
        backup = folder / f"{dest.stem}-{stamp}-{counter}{dest.suffix}"
        counter += 1
    backup.write_bytes(dest.read_bytes())
    tmp = dest.with_name(dest.name + ".update.tmp")
    try:
        tmp.write_bytes(source.encode("utf-8"))
        try:
            os.chmod(tmp, dest.stat().st_mode & 0o777)
        except OSError:
            pass
        os.replace(tmp, dest)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    return backup


def self_update_command(check_only: bool = False) -> int:
    """Check GitHub and install the newest Tdox.py when it is safe."""
    if CFG.offline:
        sys.stderr.write("  --update needs network access; drop --offline\n")
        return 2
    state = read_updater_state()
    now = time.time()
    try:
        latest = fetch_latest_commit()
    except UPDATE_ERRORS as exc:
        state["last_check"] = now
        state["last_error"] = f"{type(exc).__name__}: {exc}"
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        sys.stderr.write(f"  update check failed: {state['last_error']}\n")
        return 1
    state["last_check"] = now
    state["last_error"] = ""
    try:
        source, remote_version = download_update(
            latest["sha"], source_url=latest.get("source_url"))
    except UPDATE_DOWNLOAD_ERRORS as exc:
        state["last_error"] = f"{type(exc).__name__}: {exc}"
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        sys.stderr.write(f"  update failed: {state['last_error']}\n")
        return 1
    try:
        current = SELF_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        current = ""
    if source == current:
        state["last_sha"] = latest["sha"]
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        print(f"  tdox {VERSION} is up to date ({latest['sha'][:7]})")
        return 0
    if not _update_is_newer(remote_version, latest.get("date", "")):
        state["last_sha"] = latest["sha"]
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        print(f"  tdox {VERSION} is up to date (local build is newer)")
        return 0
    if check_only:
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        print(f"  tdox {VERSION} · update available: {remote_version} "
              f"({latest['sha'][:7]}) {latest['message']}")
        print("  run: tdox --update")
        return 0
    try:
        backup = apply_update(source)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        state["last_error"] = f"{type(exc).__name__}: {exc}"
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        sys.stderr.write(f"  update failed: {state['last_error']}\n")
        return 1
    state["last_sha"] = latest["sha"]
    state["backup"] = str(backup)
    try:
        write_updater_state(state)
    except (OSError, ValueError, TypeError) as exc:
        debug_log("updater state", exc)
        pass
    print(f"  updated tdox {VERSION} → {remote_version} "
          f"({latest['sha'][:7]})")
    print(f"  backup: {backup}")
    return 0


def _reexec_self() -> bool:
    """Restart the updated file so the new code runs in this same start."""
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except OSError:
        pass
    argv = [sys.executable, str(SELF_PATH)] + list(sys.argv[1:])
    try:
        os.execv(sys.executable, argv)
    except OSError as exc:
        debug_log("reexec after update", exc)
        return False
    return True


def maybe_auto_update() -> bool:
    """Check for a newer file on every start and install it. Never fatal.
    Returns True only when a new file was installed."""
    if CFG.offline or os.environ.get("TDOX_NO_AUTO_UPDATE"):
        return False
    state = read_updater_state()
    if not state.get("enabled"):
        return False
    now = time.time()
    try:
        latest = fetch_latest_commit(timeout=4.0)
    except UPDATE_ERRORS as exc:
        state["last_check"] = now
        state["last_error"] = f"{type(exc).__name__}: {exc}"
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        return False
    state["last_check"] = now
    state["last_error"] = ""
    if latest["sha"] == state.get("last_sha"):
        try:
            write_updater_state(state)
        except (OSError, ValueError, TypeError) as exc:
            debug_log("updater state", exc)
            pass
        return False
    applied = False
    try:
        source, remote_version = download_update(
            latest["sha"], timeout=8.0,
            source_url=latest.get("source_url"))
        current = SELF_PATH.read_text(encoding="utf-8", errors="replace")
        if (source != current
                and _update_is_newer(remote_version, latest.get("date", ""))):
            backup = apply_update(source)
            state["backup"] = str(backup)
            applied = True
            if not CFG.quiet:
                sys.stderr.write(
                    f"  auto-update: tdox {VERSION} → {remote_version} "
                    f"({latest['sha'][:7]}); backup {backup}\n")
        state["last_sha"] = latest["sha"]
    except UPDATE_DOWNLOAD_ERRORS as exc:
        state["last_error"] = f"{type(exc).__name__}: {exc}"
        if not CFG.quiet:
            sys.stderr.write(f"  auto-update skipped: {state['last_error']}\n")
    try:
        write_updater_state(state)
    except (OSError, ValueError, TypeError) as exc:
        debug_log("updater state", exc)
        pass
    return applied


def auto_update_command(value: str) -> int:
    mode = str(value or "on").strip().lower()
    state = read_updater_state()
    if mode in ("on", "enable", "enabled", "yes", "1", "true"):
        state["enabled"] = True
        state["last_check"] = 0.0
        try:
            write_updater_state(state)
        except OSError as exc:
            sys.stderr.write(f"  cannot save updater state: {exc}\n")
            return 1
        print("  auto-update: on · checks on every start and installs a "
              "newer update")
        maybe_auto_update()
        state = read_updater_state()
        if state.get("last_error"):
            print(f"  first check: {state['last_error']}")
        return 0
    if mode in ("off", "disable", "disabled", "no", "0", "false"):
        state["enabled"] = False
        try:
            write_updater_state(state)
        except OSError as exc:
            sys.stderr.write(f"  cannot save updater state: {exc}\n")
            return 1
        print("  auto-update: off")
        return 0
    if mode in ("status", "show"):
        last = (datetime.fromtimestamp(state["last_check"]).strftime(
            "%Y-%m-%d %H:%M") if state.get("last_check") else "never")
        print(f"  auto-update: {'on' if state.get('enabled') else 'off'}")
        print(f"  last check: {last}")
        print(f"  last sha:   {state.get('last_sha') or '-'}")
        if state.get("last_error"):
            print(f"  last error: {state['last_error']}")
        return 0
    sys.stderr.write("  --auto-update takes on or off\n")
    return 2


SNOWFLAKE_RE = re.compile(r"^\d{17,20}$")
STEAM_ID_RE = re.compile(r"^7656119\d{10}$")
ROBLOX_ID_RE = re.compile(r"^[1-9]\d{0,11}$")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{5,20}$")
BTC_RE = re.compile(
    r"^(?:(?i:bc1[02-9ac-hj-np-z]{11,71})|[13][1-9A-HJ-NP-Za-km-z]{25,34})$")
ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
URL_RE = re.compile(r"^https?://[^\s]{4,2040}$", re.I)
PHONE_TYPES = {
    0: "fixed-line", 1: "mobile", 2: "fixed-line or mobile", 3: "toll-free",
    4: "premium", 5: "shared-cost", 6: "voip", 7: "personal number",
    8: "pager", 9: "uan", 10: "voicemail", 27: "unknown",
}
# Dialling prefixes for a readable fallback when phonenumbers is missing.
DIAL_CODES = {
    "1": "US/CA", "7": "RU/KZ", "20": "EG", "27": "ZA", "30": "GR",
    "31": "NL", "32": "BE", "33": "FR", "34": "ES", "36": "HU",
    "39": "IT", "40": "RO", "41": "CH", "43": "AT", "44": "GB",
    "45": "DK", "46": "SE", "47": "NO", "48": "PL", "49": "DE",
    "51": "PE", "52": "MX", "54": "AR", "55": "BR", "56": "CL",
    "57": "CO", "60": "MY", "61": "AU", "62": "ID", "63": "PH",
    "64": "NZ", "65": "SG", "66": "TH", "81": "JP", "82": "KR",
    "84": "VN", "86": "CN", "90": "TR", "91": "IN", "92": "PK",
    "95": "MM", "98": "IR", "212": "MA", "213": "DZ", "216": "TN",
    "218": "LY", "234": "NG", "254": "KE", "256": "UG", "351": "PT",
    "353": "IE", "358": "FI", "370": "LT", "371": "LV", "372": "EE",
    "380": "UA", "381": "RS", "385": "HR", "420": "CZ", "421": "SK",
    "972": "IL", "971": "AE", "966": "SA", "880": "BD", "886": "TW",
}
DISCORD_INVITE_RE = re.compile(
    r"discord(?:app)?\.(?:gg|com/invite)/([a-zA-Z0-9-]{2,32})", re.I)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,62})$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$")
FILE_TLDS = {
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "avif",
    "css", "js", "json", "map", "woff", "woff2", "ttf", "eot", "mp4",
    "mp3", "webm", "pdf", "xml", "txt",
}

MAIGRET_URLS = [
    "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json",
    "https://api.github.com/repos/soxoj/maigret/contents/maigret/resources/data.json",
]
MASTODON_INSTANCES = [
    "mastodon.social", "fosstodon.org", "hachyderm.io", "mstdn.social",
    "infosec.exchange", "mastodon.online", "techhub.social",
    "mastodon.world", "mas.to", "toot.community",
]

TRUST_404_ONLY = {
    "github", "gitlab", "bitbucket", "codeberg", "gitea",
    "huggingface", "npm", "pypi", "rubygems", "crates", "packagist",
    "reddit",
}

# JSON APIs that echo the account name. A 200 from them is trustworthy only
# when the body contains the handle. Everything else needs an identity echo.
JSON_ECHO_SITES = {
    "reddit", "crates", "npm", "pypi", "rubygems", "packagist",
    "huggingface", "bitbucket",
}

# Pages that answer 200 for every path still fail these checks.
BOT_WALL_STRONG = (
    "just a moment", "cf-chl", "_cf_chl_opt", "cf-browser-verification",
    "client challenge", "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "checking if the site connection is secure",
    "checking your browser", "ddos-guard", "px-captcha",
    "incapsula incident", "request unsuccessful. incapsula",
    "making sure you're not a bot",
)
BOT_WALL_WEAK = (
    "verify you are human", "bot verification", "captcha", "access denied",
    "request blocked", "unusual traffic", "too many requests",
    "human verification",
)

# Phrases only trusted in the page identity fields. Body-wide matching
# produced false negatives on pages that mention "unavailable" or "oops".
SOFT_404_TITLE = (
    "user not found", "profile not found", "account not found", "no such user",
    "this user doesn't exist", "this user does not exist",
    "this account doesn't exist", "this account does not exist",
    "profile does not exist", "no profile found", "user unknown",
    "this page could not be found", "this page isn't available",
    "this page is not available", "page you requested could not be found",
    "content is no longer available", "this content is not available",
    "couldn't find that user", "could not find that user",
    "we couldn't find that page", "the page you're looking for",
    "undefined",
)
SOFT_404_WEAK = (
    "not available", "unavailable", "no longer available", "nothing here",
    "no longer exists", "doesn't have an account", "does not have an account",
)
# Specific phrases that mean the handle is free or has no profile. Checked
# against visible text even on long pages with navigation menus.
SOFT_404_VISIBLE = (
    "this page is up for grabs", "this handle is yours for the taking",
    "this user has not registered", "does not have a profile to view",
    "does not have a profile", "sorry, such user does not exist",
)

LOGIN_MARKERS = (
    "sign in to continue", "log in to continue", "sign in to view",
    "log in to view", "login required", "sign in required",
    "must be logged in", "please sign in", "please log in",
)

NEG_TITLE = (
    "not found", "doesn't exist", "does not exist", "no such user",
    "page not found", "profile not found", "account not found", "404",
)

COLOR = False


def c(code: str, text: str) -> str:
    if not COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def init_color() -> None:
    global COLOR
    out_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    err_tty = bool(getattr(sys.stderr, "isatty", lambda: False)())
    COLOR = (out_tty and err_tty and not CFG.no_color
             and not os.environ.get("NO_COLOR"))


def _clip(text: object, width: int) -> str:
    """Cut text at a word boundary and mark the cut with an ellipsis."""
    value = " ".join(str(text or "").split())
    if width <= 1 or len(value) <= width:
        return value[:max(0, width)]
    cut = value[:width - 1]
    space = cut.rfind(" ")
    if space >= max(10, width // 2):
        cut = cut[:space]
    return cut.rstrip(" ,;:·-") + "…"


def _plural(count: int, one: str, many: Optional[str] = None) -> str:
    """Pick the singular or plural form for a count."""
    return one if count == 1 else (many or one + "s")


def _stdio_setup() -> None:
    if hasattr(signal, "SIGPIPE"):
        try:
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        except (ValueError, OSError):
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------


def _atomic_write_text(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _expand_url(tpl: str, url_main: str, username: str) -> str:
    if not tpl:
        return ""
    u = tpl
    if "{urlMain}" in u:
        u = u.replace("{urlMain}", (url_main or "").rstrip("/"))
    if not u.startswith("http") and url_main:
        u = (url_main or "").rstrip("/") + "/" + u.lstrip("/")
    safe = quote(username, safe="")
    return u.replace("{username}", safe).replace("{u}", safe)


def _is_http_url(url: str) -> bool:
    try:
        p = urlparse(url)
    except ValueError:
        return False
    return p.scheme in ("http", "https") and bool(p.netloc)


def _is_secure_update_url(url: str) -> bool:
    """Updates use HTTPS. Plain HTTP is allowed only for loopback tests."""
    if not _is_http_url(url):
        return False
    p = urlparse(url)
    if (p.scheme or "").lower() == "https":
        return True
    return (p.hostname or "").lower() in ("localhost", "127.0.0.1", "::1")


def _host_key(netloc: str) -> str:
    host = (netloc or "").split("@")[-1].split(":")[0].lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def _url_key(url: str) -> str:
    p = urlparse(url or "")
    return f"{_host_key(p.netloc)}{p.path.rstrip('/') or '/'}"


SEARCH_ENGINE_HOSTS = {"google.com", "bing.com", "duckduckgo.com",
                       "search.brave.com", "yandex.com", "yandex.ru",
                       "baidu.com", "ask.com"}


def _is_search_or_api_url(url: str) -> bool:
    """True for search-result or raw API URLs, which are not profile pages."""
    parsed = urlparse(url or "")
    host = _host_key(parsed.hostname or "")
    path = (parsed.path or "").lower()
    if not host:
        return False
    if host in SEARCH_ENGINE_HOSTS or host.startswith("google."):
        return True
    if path.rstrip("/").endswith("/search") or "/search/" in path:
        return True
    if host.startswith("api.") or "/api/" in path or path.startswith("/graphql"):
        return True
    return False


@lru_cache(maxsize=512)
def _username_re(username: str) -> "re.Pattern[str]":
    return re.compile(
        rf"(?<![0-9A-Za-z]){re.escape(username)}(?![0-9A-Za-z])", re.I)


def _name_in(username: str, text: str) -> bool:
    if not username or not text:
        return False
    return bool(_username_re(username).search(text))


def _contains_any(text: str, needles: Iterable[str]) -> bool:
    low = (text or "").lower()
    return any(str(n).lower() in low for n in needles if n)


def _json_error(body: str) -> bool:
    if not body:
        return False
    stripped = body.strip()
    if not stripped or stripped[0] not in "{[":
        return False
    try:
        data = json.loads(stripped)
    except PARSE_ERRORS:
        return False
    if isinstance(data, list):
        return len(data) == 0
    if not isinstance(data, dict):
        return False
    for key in ("error", "message", "detail", "msg", "status", "statusCode",
                "errorMessage", "error_description"):
        v = data.get(key)
        if v is None:
            continue
        if v is False or v == 0:
            # {"error": false} and {"error": 0} mean success, not an error.
            continue
        if key == "error" and isinstance(v, str) \
                and v.strip().lower() in ("", "false", "0", "none", "null"):
            continue
        if v in (404, 410) or v is True:
            return True
        s = str(v).lower()
        if any(m in s for m in ("not found", "not exist", "no such user",
                                 "unknown user", "no user")):
            return True
    for key in ("data", "results", "items", "users", "matches", "nodes"):
        v = data.get(key)
        if isinstance(v, list) and len(v) == 0:
            return True
        if isinstance(v, dict) and not v:
            return True
    return False


def _retry_delay(attempt: int, retry_after: str) -> float:
    try:
        ra = float(retry_after)
    except (TypeError, ValueError):
        ra = 0.0
    base = min(4.0, 0.4 * (2 ** attempt)) + random.uniform(0.0, 0.25)
    return min(8.0, ra) if ra > 0 else base


def detect_target_type(value: str) -> str:
    v = (value or "").strip()
    if URL_RE.fullmatch(v):
        return "url"
    if STEAM_ID_RE.fullmatch(v):
        return "steam"
    if SNOWFLAKE_RE.fullmatch(v):
        return "discord_id"
    if EMAIL_RE.fullmatch(v):
        return "email"
    if ETH_RE.fullmatch(v) or BTC_RE.fullmatch(v):
        return "wallet"
    # A bare number needs an explicit plus sign. A national number that
    # starts with 0 is a phone only when the user set --phone-region.
    if PHONE_RE.fullmatch(v) and (v.startswith("+") or
                                  (v.startswith("0") and CFG.phone_region)):
        return "phone"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if DOMAIN_RE.fullmatch(v):
        return "domain"
    return "username"


def normalize_phone(value: str, region: Optional[str] = None) -> dict:
    """Parse a phone number offline. Uses phonenumbers when it is installed."""
    raw = (value or "").strip()
    region = (region or CFG.phone_region or "US").upper()
    info = {"input": raw, "e164": "", "valid": False, "region": region,
            "country": "", "carrier": "", "line_type": "",
            "timezones": [], "note": ""}
    if phonenumbers is not None:
        try:
            parsed = phonenumbers.parse(raw, region)
        except phonenumbers.NumberParseException:
            parsed = None
        if parsed is not None:
            info["valid"] = bool(phonenumbers.is_valid_number(parsed))
            info["e164"] = phonenumbers.format_number(
                parsed, _PN_FORMAT.E164)
            info["country"] = phonenumbers.region_code_for_number(parsed) or ""
            info["carrier"] = _pn_carrier.name_for_number(parsed, "en") or ""
            info["timezones"] = list(_pn_timezone.time_zones_for_number(parsed))
            kind = _pn_type(parsed)
            info["line_type"] = PHONE_TYPES.get(int(kind), "") if kind else ""
            if parsed.country_code:
                info["region"] = info["country"] or region
            if not info["valid"]:
                info["note"] = "number fails the libphonenumber validity rules"
            return info
    digits = re.sub(r"[^0-9+]", "", raw)
    if digits.startswith("+"):
        e164 = "+" + digits[1:]
    else:
        e164 = "+" + digits
    info["e164"] = e164
    core = re.sub(r"\D", "", e164)
    info["valid"] = 7 <= len(core) <= 15
    for size in (3, 2, 1):
        code = core[:size]
        if code in DIAL_CODES:
            info["country"] = DIAL_CODES[code]
            info["region"] = info["country"].split("/")[0]
            break
    info["note"] = ("install phonenumbers for carrier, line type and "
                    "timezone data")
    return info


def validate_target(value: str, target_type: str) -> str:
    v = (value or "").strip()
    if target_type == "username":
        if not USERNAME_RE.fullmatch(v):
            raise ValueError(
                "username must be 1-64 characters of A-Z, a-z, 0-9, "
                "dot, dash or underscore")
    elif target_type == "email":
        if not EMAIL_RE.fullmatch(v):
            raise ValueError("invalid email address")
    elif target_type == "steam":
        if not (STEAM_ID_RE.fullmatch(v) or USERNAME_RE.fullmatch(v)):
            raise ValueError("steam target must be a 17-digit id64 or vanity")
    elif target_type == "roblox":
        if not (ROBLOX_ID_RE.fullmatch(v) or USERNAME_RE.fullmatch(v)):
            raise ValueError("roblox target must be a user id or username")
    elif target_type == "discord_id":
        if not SNOWFLAKE_RE.fullmatch(v):
            raise ValueError("discord id must be a 17-20 digit snowflake")
    elif target_type == "ip":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError as exc:
            raise ValueError("invalid IP address") from exc
        if not ip.is_global:
            raise ValueError("IP is private, reserved or loopback")
    elif target_type == "domain":
        if not DOMAIN_RE.fullmatch(v):
            raise ValueError("invalid domain name")
    elif target_type == "phone":
        info = normalize_phone(v)
        if not info["valid"]:
            raise ValueError("invalid phone number; use +country code digits")
        v = info["e164"]
    elif target_type == "wallet":
        if not (ETH_RE.fullmatch(v) or BTC_RE.fullmatch(v)):
            raise ValueError("wallet must be a BTC or ETH address")
    elif target_type == "url":
        if not URL_RE.fullmatch(v) or not _is_http_url(v):
            raise ValueError("url must start with http:// or https://")
    elif target_type == "name":
        if not 2 <= len(v) <= 80 or not re.fullmatch(r"[\w .,'\-]+", v):
            raise ValueError(
                "name must be 2-80 characters of letters, spaces and . , ' -")
        if not re.search(r"[^\W\d_]", v):
            raise ValueError("name needs at least one letter")
    else:
        raise ValueError(f"unknown target type: {target_type}")
    return v


def extract_emails(text: str) -> List[str]:
    out: List[str] = []
    for match in EMAIL_RE.finditer(text or ""):
        addr = match.group(0).strip(".").lower()
        local, _, domain = addr.partition("@")
        tld = domain.rsplit(".", 1)[-1]
        if not local or tld in FILE_TLDS:
            continue
        if any(x in addr for x in ("noreply", "no-reply", "donotreply",
                                   "@example.", "example.com", "sentry.io")):
            continue
        if addr not in out:
            out.append(addr)
    return out


EMAIL_GENERIC_LOCAL = {
    "info", "admin", "administrator", "support", "contact", "sales",
    "security", "team", "hello", "office", "jobs", "careers", "privacy",
    "abuse", "postmaster", "noreply", "no-reply", "donotreply", "webmaster",
    "billing", "press", "marketing", "dev", "developer", "mail", "me",
    "github", "git", "root", "hostmaster", "help", "feedback", "service",
    "enquiries", "inquiries", "legal", "newsletter", "notifications",
    "ops", "it", "hr", "finance", "accounts", "orders", "shop", "store",
    "media", "social", "events", "research", "recruiting", "payments",
}


def email_local_handles(email: str) -> List[str]:
    """The name before @ when it can stand as a handle on other sites."""
    local = str(email or "").strip().lower().split("@")[0]
    local = local.split("+")[0]
    if not local or local in EMAIL_GENERIC_LOCAL:
        return []
    out: List[str] = []
    for candidate in (local, local.replace(".", ""),
                      local.replace(".", "_")):
        if len(candidate) < 3 or candidate in out:
            continue
        if USERNAME_RE.fullmatch(candidate):
            out.append(candidate)
    return out[:2]


def extract_ips(text: str) -> List[str]:
    out: List[str] = []
    for match in IPV4_RE.finditer(text or ""):
        try:
            ip = ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        if ip.is_global and str(ip) not in out:
            out.append(str(ip))
    return out


# --------------------------------------------------------------------------
# html signals
# --------------------------------------------------------------------------


@dataclass
class PageSignals:
    title: str = ""
    h1: str = ""
    meta: Dict[str, str] = field(default_factory=dict)
    visible: str = ""
    has_password: bool = False


class _SignalParser(HTMLParser):
    _SKIP = {"script", "style", "noscript", "template", "svg"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: List[str] = []
        self.h1_parts: List[str] = []
        self.meta: Dict[str, str] = {}
        self.text_parts: List[str] = []
        self._skip_depth = 0
        self._title_depth = 0
        self._h1_depth = 0
        self.has_password = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in self._SKIP:
            self._skip_depth += 1
        elif tag == "title":
            self._title_depth += 1
        elif tag == "h1":
            self._h1_depth += 1
        elif tag == "meta":
            key = (a.get("property") or a.get("name") or "").lower()
            content = a.get("content", "")
            if key and content and key not in self.meta:
                self.meta[key] = content
        elif tag == "link" and a.get("rel", "").lower() == "canonical":
            self.meta.setdefault("canonical", a.get("href", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.has_password = True

    def handle_startendtag(self, tag: str,
                           attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._SKIP:
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag == "title":
            self._title_depth = max(0, self._title_depth - 1)
        elif tag == "h1":
            self._h1_depth = max(0, self._h1_depth - 1)

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._title_depth:
            self.title_parts.append(data)
        elif self._h1_depth:
            self.h1_parts.append(data)
        else:
            self.text_parts.append(data)


def _clean_text(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def parse_signals(body: str) -> PageSignals:
    parser = _SignalParser()
    try:
        parser.feed(body or "")
        parser.close()
    except (ValueError, UnicodeError) as exc:
        debug_log("parse_signals", exc)
    meta = {k: _clean_text(v) for k, v in parser.meta.items()}
    return PageSignals(
        title=_clean_text("".join(parser.title_parts)),
        h1=_clean_text("".join(parser.h1_parts)),
        meta=meta,
        visible=_clean_text(" ".join(parser.text_parts))[:20000],
        has_password=parser.has_password,
    )


def _get_title(body: str) -> str:
    return parse_signals(body).title


def _get_h1(body: str) -> str:
    return parse_signals(body).h1


def _get_meta(body: str, prop: str) -> str:
    return parse_signals(body).meta.get(prop.lower(), "")


def bio_from_signals(signals: PageSignals) -> str:
    """The page bio from an already parsed signal set."""
    for key in ("og:description", "description"):
        value = signals.meta.get(key, "")
        if value:
            return value[:300]
    return ""


def extract_bio(body: str) -> str:
    return bio_from_signals(parse_signals(body))


def scan_json_object(text: str, start: int) -> Optional[str]:
    """Return the balanced JSON object that starts at text[start] == '{'."""
    if start < 0 or start >= len(text) or text[start] != "{":
        return None
    depth = 0
    in_str = False
    escape = False
    for index in range(start, len(text)):
        ch = text[index]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    return None


def parse_embedded_json(text: str, marker: str,
                        start_at: int = 0) -> Optional[Any]:
    """Parse the first JSON object after a marker such as ytInitialData =
    or a script tag. Handles quotes and braces inside string values."""
    if not text:
        return None
    for match in re.finditer(marker, text[start_at:], re.S):
        pos = start_at + match.end()
        brace = text.find("{", pos)
        if brace < 0:
            continue
        block = scan_json_object(text, brace)
        if not block:
            continue
        try:
            return json.loads(block)
        except ValueError as exc:
            debug_log("parse_embedded_json", exc)
            continue
    return None


def iter_dicts(value: Any, depth: int = 0):
    """Yield every dict in a nested JSON value, breadth first."""
    if depth > 14:
        return
    queue = [(value, depth)]
    head = 0
    seen = 0
    while head < len(queue) and seen < 20000:
        item, level = queue[head]
        head += 1
        seen += 1
        if isinstance(item, dict):
            yield item
            if level < 14:
                queue.extend((child, level + 1)
                             for child in item.values())
        elif isinstance(item, list):
            if level < 14:
                queue.extend((child, level + 1)
                             for child in item[:200])


_HIDDEN_TAGS_RE = re.compile(
    r"<(script|style|noscript|template)\b[^>]*>.*?</\1\s*>",
    re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def bot_wall(body: str, content_type: str = "") -> str:
    """Return the bot-wall marker when a page is a challenge, not a profile.

    Weak markers such as "captcha" are checked against visible text only.
    Normal profile pages often load reCAPTCHA scripts, and those must not
    turn a real profile into a bot wall.
    """
    if not body:
        return ""
    low = body[:20000].lower()
    for marker in BOT_WALL_STRONG:
        if marker in low:
            return marker
    if len(body) < 20000:
        visible = _HIDDEN_TAGS_RE.sub(" ", body)
        visible = html.unescape(_HTML_TAG_RE.sub(" ", visible)).lower()
        for marker in BOT_WALL_WEAK:
            if marker in visible:
                return marker
    return ""


# --------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------


def _is_home_redirect(target: Any, final: Any) -> bool:
    tpath = target.path.rstrip("/") or "/"
    fpath = final.path.rstrip("/") or "/"
    if tpath == fpath:
        return False
    homes = {"", "/", "/home", "/index", "/login", "/signin", "/signup",
             "/register", "/account/login", "/account/signin"}
    return fpath in homes


def _json_value_matches(data: Any, username: str) -> bool:
    """True when a JSON scalar value (not a key) is the handle."""
    wanted = str(username or "").strip().lstrip("@").lower()
    if not wanted:
        return False
    stack = [data]
    seen = 0
    while stack and seen < 5000:
        item = stack.pop()
        seen += 1
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item[:200])
        elif isinstance(item, str):
            value = item.strip().lstrip("@").lower()
            if value == wanted:
                return True
        elif isinstance(item, (int, float)):
            if str(item) == wanted:
                return True
    return False


def _json_echoes_handle(body: str, username: str) -> bool:
    """Trust-404 JSON bodies must parse and contain the handle as a value."""
    try:
        data = json.loads(str(body or "").strip())
    except PARSE_ERRORS:
        return False
    return _json_value_matches(data, username)


def _wmn_handle_proof(body: str, username: str) -> bool:
    """Proof for short WMN markers: identity field or JSON value match."""
    username = str(username or "").strip()
    if not username:
        return False
    stripped = str(body or "").strip()
    if stripped[:1] in ("{", "["):
        try:
            if _json_value_matches(json.loads(stripped), username):
                return True
        except PARSE_ERRORS:
            pass
    signals = parse_signals(body or "")
    # Canonical URLs are not proof: many generic shells echo the requested
    # path there (for example Kwai and Spotify login pages).
    identity = " ".join((
        signals.title, signals.h1,
        signals.meta.get("og:title", ""),
        signals.meta.get("twitter:title", ""),
        signals.meta.get("profile:username", ""),
    ))
    return _name_in(username, identity)


def verify_profile(body: str, username: str, target_url: str,
                   final_url: str, name: str,
                   content_type: str) -> Tuple[bool, str, int]:
    """Return (verified, reason, confidence)."""
    ok, reason, confidence, _signals = verify_profile_signals(
        body, username, target_url, final_url, name, content_type)
    return ok, reason, confidence


def verify_profile_signals(body: str, username: str, target_url: str,
                           final_url: str, name: str, content_type: str
                           ) -> Tuple[bool, str, int, PageSignals]:
    """Return (verified, reason, confidence, parsed page signals).

    The signals travel with the verdict, so the caller can read the bio
    without parsing the whole HTML document a second time.
    """
    if not body:
        return False, "empty-body", 0, PageSignals()

    signals = parse_signals(body)
    wall = bot_wall(body, content_type)
    if wall:
        return False, "bot-wall", 0, signals

    identity = " ".join(part for part in (
        signals.title, signals.h1,
        signals.meta.get("og:title", ""),
        signals.meta.get("twitter:title", ""),
    ) if part).strip()
    identity_low = identity.lower()

    if _contains_any(identity_low, SOFT_404_TITLE):
        return False, "soft-404", 0, signals
    canonical_low = str(signals.meta.get("canonical") or "").lower()
    if "/undefined" in canonical_low or "/null" in canonical_low:
        return False, "soft-404", 0, signals
    if _contains_any(signals.visible, SOFT_404_VISIBLE):
        return False, "soft-404", 0, signals

    target = urlparse(target_url)
    final = urlparse(final_url or target_url)
    if target.netloc and final.netloc \
            and _host_key(target.netloc) != _host_key(final.netloc):
        return False, "redirect-domain", 0, signals
    if _is_home_redirect(target, final):
        return False, "redirect-home", 0, signals

    if _contains_any(identity_low, LOGIN_MARKERS) \
            and not _name_in(username, identity):
        return False, "login-wall", 0, signals

    if "json" in (content_type or "") and _json_error(body):
        return False, "json-error", 0, signals

    # These platforms answer 404 for unknown users, so a 200 is meaningful.
    # A 200 still needs the handle in the identity fields or the JSON body.
    if name in TRUST_404_ONLY:
        if name in JSON_ECHO_SITES:
            if _json_echoes_handle(body, username) \
                    or _name_in(username, identity):
                return True, "trust-404", 88, signals
            return False, "no-echo", 0, signals
        if _name_in(username, identity):
            return True, "trust-404", 88, signals
        return False, "no-echo", 0, signals

    # JSON APIs often return a short object such as {"username": "alice"}.
    # The exact value is strong evidence even when there is no HTML title.
    # Catch-all probes still guard the route.
    if "json" in (content_type or "").lower():
        if _contains_any(identity_low, NEG_TITLE):
            return False, "negative-title", 0, signals
        if _json_echoes_handle(body, username):
            confidence = 76
            if _name_in(username, target.path):
                confidence += 6
            return True, "json-value", min(95, confidence), signals

    title_ok = _name_in(username, signals.title)
    h1_ok = _name_in(username, signals.h1)
    og_ok = _name_in(username, signals.meta.get("og:title", ""))
    tw_ok = _name_in(username, signals.meta.get("twitter:title", ""))
    # The handle is also proof when the service puts it in the subdomain
    # (user.tumblr.com), the canonical URL, the path or a long visible text.
    # A negative title still wins, so an error page is not accepted.
    negative = _contains_any(identity_low, NEG_TITLE)
    final_host = _host_key(final.netloc)
    subdomain_ok = bool(username) and not negative \
        and final_host == _host_key(target.netloc) \
        and final_host.startswith(username.lower() + ".")
    canonical_ok = not negative and _name_in(
        username, signals.meta.get("canonical", ""))
    path_ok = not negative and _name_in(username, final.path) \
        and len(signals.visible) >= 200
    text_ok = not negative and len(signals.visible) >= 400 \
        and _name_in(username, signals.visible[:4000])

    if not (title_ok or h1_ok or og_ok or tw_ok or subdomain_ok
            or canonical_ok or path_ok or text_ok):
        if not identity_low and len(signals.visible) < 200:
            return False, "no-identity", 0, signals
        return False, "no-identity-signal", 0, signals

    if title_ok and _contains_any(signals.title, NEG_TITLE):
        title_ok = False
    if h1_ok and _contains_any(signals.h1, NEG_TITLE):
        h1_ok = False
    if og_ok and _contains_any(signals.meta.get("og:title", ""), NEG_TITLE):
        og_ok = False
    if tw_ok and _contains_any(signals.meta.get("twitter:title", ""), NEG_TITLE):
        tw_ok = False

    if not (title_ok or h1_ok or og_ok or tw_ok or subdomain_ok
            or canonical_ok or path_ok or text_ok):
        return False, "negative-title", 0, signals

    if len(signals.visible) < 600 and _contains_any(signals.visible, SOFT_404_WEAK):
        return False, "soft-404", 0, signals

    confidence = 45
    confidence += 25 if title_ok else 0
    confidence += 12 if h1_ok else 0
    confidence += 10 if og_ok else 0
    confidence += 6 if tw_ok else 0
    if _name_in(username, target.path):
        confidence += 6
    if subdomain_ok or canonical_ok:
        confidence += 10
    elif path_ok:
        confidence += 5
    if text_ok:
        confidence += 4
    description = signals.meta.get("description", "") + " " + \
        signals.meta.get("og:description", "")
    if _name_in(username, signals.visible) or _name_in(username, description):
        confidence += 8
    if len(body) < 1200:
        confidence -= 10
    confidence = max(35, min(99, confidence))
    return True, "ok", confidence, signals

BUNDLED_SITES = """github|https://github.com/{u}|code
gitlab|https://gitlab.com/{u}|code
bitbucket|https://bitbucket.org/{u}|code
codeberg|https://codeberg.org/{u}|code
sourceforge|https://sourceforge.net/u/{u}/profile|code
gitea|https://gitea.com/{u}|code
huggingface|https://huggingface.co/{u}|code
npm|https://www.npmjs.com/~{u}|code
pypi|https://pypi.org/user/{u}/|code
rubygems|https://rubygems.org/profiles/{u}|code
crates|https://crates.io/api/v1/users/{u}|code
devto|https://dev.to/{u}|code
hashnode|https://hashnode.com/@{u}|code
replit|https://replit.com/@{u}|code
codepen|https://codepen.io/{u}|code
codesandbox|https://codesandbox.io/u/{u}|code
stackblitz|https://stackblitz.com/@{u}|code
kaggle|https://www.kaggle.com/{u}|code
hackerrank|https://www.hackerrank.com/{u}|code
leetcode|https://leetcode.com/u/{u}|code
codewars|https://www.codewars.com/users/{u}|code
exercism|https://exercism.org/profiles/{u}|code
topcoder|https://www.topcoder.com/members/{u}|code
codechef|https://www.codechef.com/users/{u}|code
hackerearth|https://www.hackerearth.com/@{u}/|code
reddit|https://www.reddit.com/user/{u}/about.json|social
keybase|https://keybase.io/{u}|social
pinterest|https://www.pinterest.com/{u}/|social
tumblr|https://{u}.tumblr.com|social
vk|https://vk.com/{u}|social
okru|https://ok.ru/{u}|social
weibo|https://weibo.com/{u}|social
naver|https://blog.naver.com/{u}|social
snapchat|https://www.snapchat.com/add/{u}|social
aboutme|https://about.me/{u}|social
linktree|https://linktr.ee/{u}|social
beacons|https://beacons.ai/{u}|social
carrd|https://{u}.carrd.co|social
truth|https://truthsocial.com/@{u}|social
gab|https://gab.com/{u}|social
minds|https://www.minds.com/{u}|social
gettr|https://gettr.com/user/{u}|social
rumble|https://rumble.com/user/{u}|social
locals|https://locals.com/member/{u}|social
substack|https://{u}.substack.com|social
medium|https://medium.com/@{u}|social
buymeacoffee|https://www.buymeacoffee.com/{u}|social
kofi|https://ko-fi.com/{u}|social
patreon|https://www.patreon.com/{u}|social
gumroad|https://{u}.gumroad.com|social
soundcloud|https://soundcloud.com/{u}|music
lastfm|https://www.last.fm/user/{u}|music
bandcamp|https://bandcamp.com/{u}|music
mixcloud|https://www.mixcloud.com/{u}/|music
audiomack|https://audiomack.com/{u}|music
discogs|https://www.discogs.com/user/{u}|music
musicbrainz|https://musicbrainz.org/user/{u}|music
genius|https://genius.com/{u}|music
beatstars|https://www.beatstars.com/{u}|music
reverbnation|https://www.reverbnation.com/{u}|music
deezer|https://www.deezer.com/profile/{u}|music
steam|https://steamcommunity.com/id/{u}|gaming
itch|https://itch.io/profile/{u}|gaming
osu|https://osu.ppy.sh/users/{u}|gaming
lichess|https://lichess.org/@{u}|gaming
chesscom|https://www.chess.com/member/{u}|gaming
roblox|https://www.roblox.com/user.aspx?username={u}|gaming
faceit|https://www.faceit.com/en/players/{u}|gaming
twitch|https://www.twitch.tv/{u}|video
tiktok|https://www.tiktok.com/@{u}|video
kick|https://kick.com/{u}|video
dlive|https://dlive.tv/{u}|video
trovo|https://trovo.live/s/{u}|video
opgg|https://www.op.gg/summoners/na/{u}|gaming
dotabuff|https://www.dotabuff.com/players/{u}|gaming
youtube|https://www.youtube.com/@{u}|video
vimeo|https://vimeo.com/{u}|video
dailymotion|https://www.dailymotion.com/{u}|video
odysee|https://odysee.com/@{u}|video
behance|https://www.behance.net/{u}|art
dribbble|https://dribbble.com/{u}|art
deviantart|https://www.deviantart.com/{u}|art
artstation|https://www.artstation.com/{u}|art
newgrounds|https://{u}.newgrounds.com|art
sketchfab|https://sketchfab.com/{u}|art
pixiv|https://www.pixiv.net/en/users/{u}|art
blogger|https://{u}.blogspot.com|blog
wordpress|https://{u}.wordpress.com|blog
ghost|https://{u}.ghost.io|blog
writeas|https://write.as/{u}|blog
imgur|https://imgur.com/user/{u}|other
disqus|https://disqus.com/by/{u}/|other
trakt|https://trakt.tv/users/{u}|other
myanimelist|https://myanimelist.net/profile/{u}|other
anilist|https://anilist.co/user/{u}|other
letterboxd|https://letterboxd.com/{u}/|other
goodreads|https://www.goodreads.com/{u}|other
strava|https://www.strava.com/athletes/{u}|other
duolingo|https://www.duolingo.com/profile/{u}|other
wattpad|https://www.wattpad.com/user/{u}|other
wikipedia|https://en.wikipedia.org/wiki/User:{u}|other
fandom|https://www.fandom.com/u/{u}|other
archiveorg|https://archive.org/details/@{u}|other
hackerone|https://hackerone.com/{u}|other
bugcrowd|https://bugcrowd.com/{u}|other
tryhackme|https://tryhackme.com/p/{u}|other
hackthebox|https://app.hackthebox.com/users/{u}|other
rootme|https://www.root-me.org/{u}|other
douban|https://www.douban.com/people/{u}|other
zhihu|https://www.zhihu.com/people/{u}|other
asks|https://ask.fm/{u}|social
ello|https://ello.co/{u}|social
vsco|https://vsco.co/{u}/gallery|social
twitcasting|https://twitcasting.tv/{u}|video
nicovideo|https://www.nicovideo.jp/user/{u}|video
note|https://note.com/{u}|blog
qiita|https://qiita.com/{u}|code
zenn|https://zenn.dev/{u}|code
scrapbox|https://scrapbox.io/{u}/|code
connpass|https://connpass.com/user/{u}/|social
hatena|https://{u}.hatenablog.com|blog
ameblo|https://ameblo.jp/{u}/|blog
livedoor|https://{u}.blog.jp|blog
gist|https://gist.github.com/{u}|code
pastebin|https://pastebin.com/u/{u}|other
fosstodon|https://fosstodon.org/@{u}|social
hachyderm|https://hachyderm.io/@{u}|social
mstdn|https://mstdn.social/@{u}|social
infosec|https://infosec.exchange/@{u}|social
techhub|https://techhub.social/@{u}|social
mas-to|https://mas.to/@{u}|social
toot-community|https://toot.community/@{u}|social
lemmy|https://lemmy.ml/u/{u}|social
pixelfed|https://pixelfed.social/{u}|social
hackernews|https://news.ycombinator.com/user?id={u}|social
lobsters|https://lobste.rs/~{u}|social
boardgamegeek|https://boardgamegeek.com/user/{u}|other
wikidata|https://www.wikidata.org/wiki/User:{u}|other
commons|https://commons.wikimedia.org/wiki/User:{u}|other
mediawiki|https://www.mediawiki.org/wiki/User:{u}|other
osm|https://www.openstreetmap.org/user/{u}|other
geocaching|https://www.geocaching.com/profile/?u={u}|other
untappd|https://untappd.com/user/{u}|other
vivino|https://www.vivino.com/users/{u}|other
"""


def load_bundled():
    sites = []
    for line in BUNDLED_SITES.strip().split("\n"):
        parts = line.strip().split("|")
        if len(parts) != 3:
            continue
        name, url, cat = parts
        sites.append({
            "name": name, "url_tpl": url, "url_main": "",
            "probe_tpl": "", "check": "status",
            "presence": [], "absence": [], "category": cat,
            "method": "GET", "headers": {}, "payload": {},
        })
    return sites


BUNDLED = load_bundled()


@dataclass
class Hit:
    source: str
    kind: str
    title: str
    detail: str = ""
    url: str = ""
    confidence: int = 0
    extra: dict = field(default_factory=dict)
    # The node chain that led to this hit ("steam 7656… → steam-pivot"),
    # and how close the record is to the target: target, linked or handle.
    via: str = ""
    scope: str = ""


@dataclass
class Entity:
    type: str
    value: str
    first_seen: str = ""
    sources: list = field(default_factory=list)


@dataclass
class Case:
    case_id: str
    target: str
    target_type: str
    created: str
    notes: str = ""
    pins: list = field(default_factory=list)
    entities: dict = field(default_factory=dict)
    graph: dict = field(default_factory=dict)
    hits: list = field(default_factory=list)
    site_results: dict = field(default_factory=dict)
    clusters: list = field(default_factory=list)
    dossier: dict = field(default_factory=dict)
    exposure: dict = field(default_factory=dict)
    trace: list = field(default_factory=list)


def db_init(path: Optional[Path] = None):
    db_path = Path(path) if path else CASE_DB
    db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("""CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY, target TEXT, target_type TEXT,
        created TEXT, notes TEXT, pins TEXT, entities TEXT, graph TEXT,
        clusters TEXT, dossier TEXT, exposure TEXT, trace TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS hits (
        case_id TEXT, source TEXT, kind TEXT, title TEXT,
        detail TEXT, url TEXT, confidence INTEGER, extra TEXT)""")
    hit_cols = [row[1] for row in conn.execute("PRAGMA table_info(hits)")]
    if "via" not in hit_cols:
        conn.execute("ALTER TABLE hits ADD COLUMN via TEXT DEFAULT ''")
    if "scope" not in hit_cols:
        conn.execute("ALTER TABLE hits ADD COLUMN scope TEXT DEFAULT ''")
    conn.execute("""CREATE TABLE IF NOT EXISTS site_results (
        case_id TEXT, name TEXT, ok INTEGER, reason TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS site_stats (
        name TEXT PRIMARY KEY, checked INTEGER DEFAULT 0,
        hits INTEGER DEFAULT 0, last_reason TEXT, last_checked TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS http_cache (
        key TEXT PRIMARY KEY, status INTEGER, body TEXT,
        final_url TEXT, content_type TEXT, fetched_at REAL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_hits_case_id ON hits(case_id)")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_site_results_case
        ON site_results(case_id)""")
    case_cols = [row[1] for row in conn.execute("PRAGMA table_info(cases)")]
    for column in ("clusters", "dossier", "exposure", "trace"):
        if column not in case_cols:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {column} TEXT")
    conn.commit()
    return conn


def _j(d, default):
    if d is None:
        return default
    try:
        return json.loads(d)
    except PARSE_ERRORS:
        return default


def _cols(conn, table):
    try:
        return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    except sqlite3.Error:
        return []


def _safe_extra(extra):
    out = {}
    for k, v in (extra or {}).items():
        if isinstance(v, (str, int, float, bool, list, dict, type(None))):
            try:
                json.dumps(v)
                out[k] = v
            except (TypeError, ValueError, OverflowError):
                out[k] = str(v)
        else:
            out[k] = str(v)
    return out


CASE_UPSERT_SQL = (
    "INSERT INTO cases (case_id, target, target_type, created, notes, pins, "
    "entities, graph, clusters, dossier, exposure, trace) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT(case_id) DO UPDATE SET target=excluded.target, "
    "target_type=excluded.target_type, created=excluded.created, "
    "notes=excluded.notes, pins=excluded.pins, entities=excluded.entities, "
    "graph=excluded.graph, clusters=excluded.clusters, "
    "dossier=excluded.dossier, exposure=excluded.exposure, "
    "trace=excluded.trace")
HIT_INSERT_SQL = (
    "INSERT INTO hits (case_id, source, kind, title, detail, url, "
    "confidence, extra, via, scope) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
CASE_SELECT_SQL = (
    "SELECT case_id, target, target_type, created, notes, pins, entities, "
    "graph, clusters, dossier, exposure, trace FROM cases "
    "ORDER BY created DESC")
HIT_SELECT_SQL = (
    "SELECT source, kind, title, detail, url, confidence, extra, via, "
    "scope FROM hits WHERE case_id=?")


def save_case(conn, case):
    """Write one case with explicit column lists, never SELECT * ordering."""
    with conn:
        conn.execute(CASE_UPSERT_SQL, (
            case.case_id, case.target, case.target_type, case.created,
            case.notes, json.dumps(case.pins, default=str),
            json.dumps({k: asdict(v) for k, v in case.entities.items()},
                       default=str),
            json.dumps(case.graph, default=str),
            json.dumps(case.clusters, default=str),
            json.dumps(case.dossier or {}, default=str),
            json.dumps(case.exposure or {}, default=str),
            json.dumps(case.trace or [], default=str)))
        conn.execute("DELETE FROM hits WHERE case_id=?", (case.case_id,))
        for h in case.hits:
            conn.execute(HIT_INSERT_SQL, (
                case.case_id, h.source, h.kind, h.title, h.detail, h.url,
                h.confidence, json.dumps(_safe_extra(h.extra)),
                getattr(h, "via", "") or "",
                getattr(h, "scope", "") or ""))
        conn.execute("DELETE FROM site_results WHERE case_id=?",
                     (case.case_id,))
        for name, reason in (case.site_results or {}).items():
            conn.execute(
                "INSERT INTO site_results (case_id, name, ok, reason) "
                "VALUES (?,?,?,?)",
                (case.case_id, name, 1 if reason == "ok" else 0, reason))


def load_cases(conn):
    cases = []
    try:
        rows = list(conn.execute(CASE_SELECT_SQL))
    except sqlite3.OperationalError as exc:
        debug_log("load_cases", exc)
        return []
    for (case_id, target, target_type, created, notes, pins, entities,
            graph, clusters, dossier, exposure, trace) in rows:
        ents = {}
        for k, v in _j(entities, {}).items():
            try:
                ents[k] = Entity(**v)
            except (TypeError, ValueError) as exc:
                debug_log("load_cases entity", exc)
        case = Case(
            case_id=case_id or "", target=target or "",
            target_type=target_type or "", created=created or "",
            notes=notes or "", pins=_j(pins, []), entities=ents,
            graph=_j(graph, {}), clusters=_j(clusters, []),
            dossier=_j(dossier, {}), exposure=_j(exposure, {}),
            trace=_j(trace, []),
        )
        try:
            hit_rows = conn.execute(HIT_SELECT_SQL, (case.case_id,))
            for (source, kind, title, detail, url, confidence, extra,
                    via, scope) in hit_rows:
                case.hits.append(Hit(
                    source=source or "", kind=kind or "", title=title or "",
                    detail=detail or "", url=url or "",
                    confidence=int(confidence or 0), extra=_j(extra, {}),
                    via=via or "", scope=scope or ""))
        except sqlite3.OperationalError as exc:
            debug_log("load_cases hits", exc)
        try:
            result_rows = conn.execute(
                "SELECT name, reason FROM site_results WHERE case_id=?",
                (case.case_id,))
            case.site_results = {name: reason for name, reason in result_rows}
        except sqlite3.Error as exc:
            debug_log("load_cases site_results", exc)
        cases.append(case)
    return cases

_CACHE_CONN = None
_CACHE_PATH: Optional[str] = None


def _cache_conn():
    global _CACHE_CONN, _CACHE_PATH
    if _CACHE_CONN is None or _CACHE_PATH != str(CASE_DB):
        if _CACHE_CONN is not None:
            try:
                _CACHE_CONN.close()
            except sqlite3.Error:
                pass
        _CACHE_CONN = sqlite3.connect(str(CASE_DB))
        _CACHE_CONN.execute("PRAGMA busy_timeout=5000")
        _CACHE_CONN.execute("""CREATE TABLE IF NOT EXISTS http_cache (
            key TEXT PRIMARY KEY, status INTEGER, body TEXT,
            final_url TEXT, content_type TEXT, fetched_at REAL)""")
        _CACHE_PATH = str(CASE_DB)
    return _CACHE_CONN


def cache_get(key: str, ttl: float):
    if ttl <= 0 or CFG.refresh:
        return None
    try:
        conn = _cache_conn()
        row = conn.execute(
            "SELECT status, body, final_url, content_type, fetched_at "
            "FROM http_cache WHERE key=?", (key,)).fetchone()
    except sqlite3.Error:
        return None
    if not row or time.time() - float(row[4]) > ttl:
        return None
    return Page(int(row[0]), row[1], row[2] or "", row[3] or "",
                "", 0.0, True)


CACHE_STORE_MAX_BODY = 64 * 1024


def cache_put(key: str, page: Page) -> None:
    if not key or page.status not in (200, 404, 410):
        return
    if page.status == 200 and not page.body:
        return
    # Full pages are still parsed for this run, but only small answers are
    # kept on disk. A 512 KB body per site filled the case database.
    if len(page.body) > CACHE_STORE_MAX_BODY:
        return
    try:
        conn = _cache_conn()
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO http_cache "
                "(key, status, body, final_url, content_type, fetched_at) "
                "VALUES (?,?,?,?,?,?)",
                (key, page.status, page.body, page.final_url,
                 page.content_type, time.time()))
    except sqlite3.Error:
        pass


def load_site_stats(conn) -> Dict[str, dict]:
    stats: Dict[str, dict] = {}
    try:
        rows = conn.execute(
            "SELECT name, checked, hits, last_reason, last_checked "
            "FROM site_stats")
    except sqlite3.Error:
        return stats
    for name, checked, hits, reason, checked_at in rows:
        stats[name] = {"checked": int(checked or 0),
                       "hits": int(hits or 0),
                       "last_reason": reason or "",
                       "last_checked": checked_at or ""}
    return stats


def record_site_stats(conn, case) -> None:
    if not case.site_results:
        return
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with conn:
        for name, reason in case.site_results.items():
            ok = 1 if reason == "ok" else 0
            conn.execute(
                "INSERT INTO site_stats (name, checked, hits, last_reason, "
                "last_checked) VALUES (?, 1, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET "
                "checked = checked + 1, hits = hits + excluded.hits, "
                "last_reason = excluded.last_reason, "
                "last_checked = excluded.last_checked",
                (name, ok, reason, now))


def persist_case(conn, case, stream) -> None:
    case.site_results = dict(stream.site_results)
    save_case(conn, case)
    record_site_stats(conn, case)
    prune_cases(conn, CFG.keep_cases)
    prune_cache(max_age=max(3600.0, CFG.cache_ttl * 2))


def load_last_case(conn, target: str):
    try:
        cases = load_cases(conn)
    except sqlite3.Error:
        return None
    for case in cases:
        if case.target == target:
            return case
    return None


def load_failed_sites(conn, target: str) -> Optional[set]:
    case = load_last_case(conn, target)
    if case is None:
        return None
    if not case.site_results:
        return None
    return {name for name, reason in case.site_results.items()
            if reason != "ok"}


BLOCKED_REASONS = {"http-401", "http-403", "http-429", "blocked",
                   "forbidden", "wmn-inconclusive"}
DEAD_SITE_MIN_CHECKS = 4
DEAD_SITE_RETRY_DAYS = 7
DEAD_SITE_REASONS = BLOCKED_REASONS | {
    "bot-wall", "catch-all", "timeout", "TimeoutError",
    "ClientConnectorError", "ServerDisconnectedError",
    "ClientConnectorCertificateError", "ClientPayloadError",
    "ClientOSError"}


def dead_site_reason(name: str, stats: Optional[Dict[str, dict]],
                     now: Optional[datetime] = None) -> str:
    """Reason to skip a site with a long record of blocks and zero hits.

    A site is skipped only after DEAD_SITE_MIN_CHECKS failures in a row (the
    stats keep a cumulative hit count, so any hit keeps it in the grid) and
    only for a recent block. After DEAD_SITE_RETRY_DAYS it is tried again.
    """
    stat = (stats or {}).get(name)
    if not stat:
        return ""
    try:
        checked = max(0, int(stat.get("checked") or 0))
        hits = max(0, int(stat.get("hits") or 0))
    except (TypeError, ValueError):
        return ""
    reason = str(stat.get("last_reason") or "")
    if checked < DEAD_SITE_MIN_CHECKS or hits > 0:
        return ""
    if reason not in DEAD_SITE_REASONS and not reason.startswith("http-5"):
        return ""
    last = str(stat.get("last_checked") or "")
    if last:
        try:
            age = (now or datetime.now()) - datetime.strptime(
                last, "%Y-%m-%d %H:%M:%S")
            if age.days >= DEAD_SITE_RETRY_DAYS:
                return ""
        except ValueError:
            pass
    return reason


def order_sites(sites: List[dict], stats: Dict[str, dict]) -> List[dict]:
    def score(item):
        index, site = item
        # The curated WhatsMyName list carries the high-value social checks
        # (Discord, Snapchat and others). Run it first so real hits appear
        # early while the long maigret tail continues in the background.
        group = 0 if site.get("registry") == "wmn" else 1
        stat = stats.get(site.get("name", ""))
        if not stat:
            return (group, 0.0, index)
        checked = max(1, int(stat.get("checked", 0)))
        hits = int(stat.get("hits", 0))
        if checked < 3:
            return (group, 0.0, index)
        rate = hits / checked
        if stat.get("last_reason") in BLOCKED_REASONS:
            rate -= 0.25
        return (group, -rate, index)
    return [site for _, site in sorted(enumerate(sites), key=score)]


def dedupe_sites(sites: Iterable[dict]) -> List[dict]:
    """Drop duplicate URL templates, keeping the most reliable registry.

    A WMN registry entry can share its public profile URL with another WMN
    check (Docker Hub user/org, WordPress public/private/deleted). Those are
    distinct checks, so WMN entries only dedupe by name, while still taking
    priority over maigret/bundle entries with the same URL.
    """
    priority = {"wmn": 3, "bundle": 2, "maigret": 1}
    items = list(sites)
    wmn_url_keys = {
        _site_url_key(site) for site in items
        if site.get("registry") == "wmn" and _site_url_key(site)
    }
    out: List[dict] = []
    seen_wmn_names = set()
    index_by_key: Dict[str, int] = {}
    score_by_key: Dict[str, int] = {}
    for site in items:
        key = _site_url_key(site)
        if site.get("registry") == "wmn":
            name_key = _site_name_key(site)
            if name_key:
                if name_key in seen_wmn_names:
                    continue
                seen_wmn_names.add(name_key)
            out.append(site)
            continue
        if not key:
            out.append(site)
            continue
        if key in wmn_url_keys:
            continue
        score = priority.get(str(site.get("registry") or ""), 0)
        if key in index_by_key:
            if score > score_by_key.get(key, -1):
                out[index_by_key[key]] = site
                score_by_key[key] = score
            continue
        index_by_key[key] = len(out)
        score_by_key[key] = score
        out.append(site)
    return out


def filter_sites(sites: Iterable[dict]) -> List[dict]:
    categories = {c.lower() for c in CFG.categories}
    include = [x.lower() for x in CFG.include]
    exclude = [x.lower() for x in CFG.exclude]
    out = []
    for site in sites:
        name = (site.get("name") or "").lower()
        if categories and (site.get("category") or "").lower() not in categories:
            continue
        if include and not any(text in name for text in include):
            continue
        if exclude and any(text in name for text in exclude):
            continue
        out.append(site)
    return out


def _custom_text_list(value) -> List[str]:
    if isinstance(value, str):
        return [value] if value else []
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str) and v]


def load_custom_sites(path: str) -> List[dict]:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except FILE_ERRORS as exc:
        sys.stderr.write(f"  sites file ignored: {exc}\n")
        return []
    if isinstance(data, dict):
        data = data.get("sites", [])
    if not isinstance(data, list):
        return []
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        tpl = item.get("url_tpl")
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(tpl, str) or not tpl.strip():
            continue
        name, tpl = name.strip(), tpl.strip()
        if "{username}" not in tpl and "{u}" not in tpl:
            continue
        raw_headers = item.get("headers")
        raw_payload = item.get("payload")
        headers = ({str(k): str(v) for k, v in raw_headers.items()
                    if k is not None and v is not None}
                   if isinstance(raw_headers, dict) else {})
        out.append({
            "name": name,
            "url_tpl": tpl,
            "url_main": str(item.get("url_main") or ""),
            "probe_tpl": str(item.get("probe_tpl") or ""),
            "check": str(item.get("check") or "status"),
            "presence": _custom_text_list(item.get("presence")),
            "absence": _custom_text_list(item.get("absence")),
            "category": str(item.get("category") or "other"),
            "method": str(item.get("method") or "GET").upper(),
            "headers": headers,
            "payload": raw_payload if isinstance(raw_payload, dict) else {},
        })
    return out


def diff_hits(previous: Iterable[Hit], current: Iterable[Hit]) -> Tuple[List[Hit], List[Hit]]:
    def key(hit: Hit):
        return (hit.source, hit.kind, hit.title, hit.url)
    old = {key(hit) for hit in previous}
    new = {key(hit) for hit in current}
    added = [hit for hit in current if key(hit) not in old]
    gone = [hit for hit in previous if key(hit) not in new]
    return added, gone


def load_target_file(path: str) -> List[str]:
    try:
        text = Path(path).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"  input file error: {exc}\n")
        return []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line not in out:
            out.append(line)
    return out


DIFF_FIELDS = (
    "name", "display_name", "full_name", "bio", "followers", "follows",
    "posts", "public_repos", "repos", "karma", "reputation", "location",
    "company", "organization", "blog", "website", "email", "created",
    "created_at", "joined", "country", "avatar_hash", "verified",
)


def _flat_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


def field_changes(previous: Iterable[Hit],
                  current: Iterable[Hit]) -> List[dict]:
    before = {(h.source, h.kind, h.title): h for h in previous}
    out: List[dict] = []
    for hit in current:
        old = before.get((hit.source, hit.kind, hit.title))
        if old is None:
            continue
        for key_name in DIFF_FIELDS:
            was = (old.extra or {}).get(key_name)
            now = (hit.extra or {}).get(key_name)
            if was is None and now is None:
                continue
            if _flat_value(was) == _flat_value(now):
                continue
            out.append({"source": hit.source, "title": hit.title,
                        "field": key_name, "before": was, "after": now})
    return out


def prune_cases(conn, keep: int) -> int:
    if keep <= 0:
        return 0
    try:
        targets = [row[0] for row in
                   conn.execute("SELECT DISTINCT target FROM cases")]
    except sqlite3.Error:
        return 0
    removed = 0
    with conn:
        for target in targets:
            ids = [row[0] for row in conn.execute(
                "SELECT case_id FROM cases WHERE target=? "
                "ORDER BY created DESC, rowid DESC", (target,))]
            for case_id in ids[keep:]:
                conn.execute("DELETE FROM hits WHERE case_id=?", (case_id,))
                conn.execute("DELETE FROM site_results WHERE case_id=?",
                             (case_id,))
                conn.execute("DELETE FROM cases WHERE case_id=?", (case_id,))
                removed += 1
    return removed


def prune_cache(days: float = 7,
                max_age: Optional[float] = None) -> int:
    removed = 0
    try:
        conn = _cache_conn()
        span = float(max_age) if max_age is not None else float(days) * 86400
        cutoff = time.time() - span
        with conn:
            cur = conn.execute(
                "DELETE FROM http_cache WHERE fetched_at < ? OR "
                "length(body) > ?", (cutoff, CACHE_STORE_MAX_BODY))
            removed = max(0, int(cur.rowcount or 0))
    except sqlite3.Error:
        pass
    return removed


def format_bytes(value: Any) -> str:
    try:
        size = float(value or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return (f"{int(size)} {unit}" if unit == "B"
                    else f"{size:.1f} {unit}")
        size /= 1024.0
    return f"{size:.1f} GB"


def db_stats(conn) -> dict:
    """Row counts and stored bytes per table, plus the SQLite file size."""
    stats: Dict[str, Any] = {"path": str(CASE_DB), "size_bytes": 0,
                             "tables": {}, "freelist_pages": 0,
                             "page_size": 0, "page_count": 0}
    try:
        stats["size_bytes"] = CASE_DB.stat().st_size if CASE_DB.exists() else 0
    except OSError:
        pass
    try:
        stats["page_size"] = int(
            conn.execute("PRAGMA page_size").fetchone()[0])
        stats["page_count"] = int(
            conn.execute("PRAGMA page_count").fetchone()[0])
        stats["freelist_pages"] = int(
            conn.execute("PRAGMA freelist_count").fetchone()[0])
    except sqlite3.Error:
        pass
    for table in ("cases", "hits", "http_cache", "site_results",
                  "site_stats"):
        try:
            rows = int(conn.execute(
                f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            cols = [row[1] for row in
                    conn.execute(f"PRAGMA table_info({table})")]
            total = 0
            for col in cols:
                value = conn.execute(
                    f"SELECT SUM(length(CAST({col} AS BLOB))) "
                    f"FROM {table}").fetchone()[0]
                total += int(value or 0)
            stats["tables"][table] = {"rows": rows, "bytes": total}
        except sqlite3.Error:
            stats["tables"][table] = {"rows": 0, "bytes": 0}
    return stats


def compact_db() -> dict:
    """Prune expired/oversized cache rows and old cases, then VACUUM."""
    global _CACHE_CONN, _CACHE_PATH
    before = 0
    if CASE_DB.exists():
        try:
            before = CASE_DB.stat().st_size
        except OSError:
            before = 0
    if _CACHE_CONN is not None:
        try:
            _CACHE_CONN.close()
        except sqlite3.Error:
            pass
        _CACHE_CONN = None
        _CACHE_PATH = None
    conn = db_init()
    removed_cache = 0
    removed_cases = 0
    try:
        try:
            cur = conn.execute(
                "DELETE FROM http_cache WHERE fetched_at < ? OR "
                "length(body) > ?",
                (time.time() - max(3600.0, CFG.cache_ttl * 2),
                 CACHE_STORE_MAX_BODY))
            removed_cache = max(0, int(cur.rowcount or 0))
        except sqlite3.Error:
            pass
        removed_cases = prune_cases(conn, CFG.keep_cases)
        conn.commit()
        try:
            conn.execute("VACUUM")
        except sqlite3.Error:
            pass
        stats = db_stats(conn)
    finally:
        conn.close()
    stats["freed_bytes"] = max(0, before - int(stats.get("size_bytes", 0)))
    stats["removed_cache_rows"] = removed_cache
    stats["removed_cases"] = removed_cases
    return stats


SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

BANNER = [
    "   ████████╗██████╗  ██████╗ ██╗  ██╗",
    "   ╚══██╔══╝██╔══██╗██╔═══██╗╚██╗██╔╝",
    "      ██║   ██║  ██║██║   ██║ ╚███╔╝ ",
    "      ██║   ██║  ██║██║   ██║ ██╔██╗ ",
    "      ██║   ██████╔╝╚██████╔╝██╔╝ ██╗",
    "      ╚═╝   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝",
    f"       investigation engine v{VERSION}",
]


def clear_screen(force: bool = False) -> None:
    if CFG.quiet or (CFG.no_banner and not force):
        return
    if not getattr(sys.stderr, "isatty", lambda: False)():
        return
    if os.name == "nt" and not os.environ.get("WT_SESSION"):
        os.system("cls")
        return
    sys.stderr.write("\033[2J\033[H")
    sys.stderr.flush()


def boot() -> None:
    if CFG.quiet or CFG.no_banner:
        return
    clear_screen()
    for line in BANNER:
        print(c("36", line), file=sys.stderr)
    print(file=sys.stderr)
    mode = ("full (maigret + wmn)" if CFG.full
            else f"bundle ({len(BUNDLED)})")
    if CFG.no_bundle:
        mode = "registries only"
    subs = [
        ("case database", "sqlite (wal)"),
        ("site registry", mode),
        ("verification", "title/h1/og + negative evidence"),
        ("discord", "token" if discord_token() else "not set"),
        ("retries", f"{CFG.retries} · {CFG.timeout:g}s timeout"),
        ("parallelism", f"{CFG.concurrency} total · {CFG.per_host} per host"),
    ]
    for name, note in subs:
        print(f"  {c('32', '✓')}  {name:<18} {c('90', note)}", file=sys.stderr)
    print("\n  " + c("36", "armed. strict structural verify.") + "\n",
          file=sys.stderr)


class Stream:
    """Progress display and per-reason statistics. All UI goes to stderr."""

    def __init__(self) -> None:
        self.n = 0
        self.checked = 0
        self.scanned = 0
        self.total = 0
        self.phase = "boot"
        self.hits: list = []
        self.reject_reasons: Dict[str, int] = {}
        self.failures: Dict[str, str] = {}
        self.skipped: Dict[str, str] = {}
        self.health_skipped: List[str] = []
        self.site_results: Dict[str, str] = {}
        self.diff_new: List[Hit] = []
        self.diff_gone: List[Hit] = []
        self.previous_target = ""
        self.changes: List[dict] = []
        self.started = time.monotonic()
        self.duration = 0.0
        # Created in the running loop. Python 3.9 binds primitives at creation.
        self._stop: Optional[asyncio.Event] = None
        self._lock: Optional[asyncio.Lock] = None
        self._last_ui = 0.0
        self.silent = False

    def _stop_event(self) -> asyncio.Event:
        if self._stop is None:
            self._stop = asyncio.Event()
        return self._stop

    def _emit_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _write(self, text: str) -> None:
        if CFG.quiet or self.silent:
            return
        try:
            sys.stderr.write(text)
            sys.stderr.flush()
        except OSError:
            pass

    def skip(self, module: str, reason: str) -> None:
        """Record a check that could not run, so coverage stays honest."""
        name = str(module or "").strip()
        if name and name not in self.skipped:
            self.skipped[name] = str(reason or "not run")

    def note(self, text: str, color: str = "") -> None:
        """One status line through the Stream, so the progress bar stays clean."""
        if CFG.quiet or self.silent:
            return
        self._clear_line()
        line = f"  {c(color, text)}" if color else f"  {text}"
        try:
            print(line, file=sys.stderr)
        except OSError:
            pass

    def _clear_line(self) -> None:
        self._write("\r" + " " * 110 + "\r")

    async def emit(self, h) -> None:
        async with self._emit_lock():
            self.n += 1
            self.hits.append(h)
            self._clear_line()
            if not CFG.quiet and not self.silent:
                detail = _clip(h.detail, 70)
                line = (f"  {c('36', 'FOUND')} [{self.n}] "
                        f"{c('1', h.source.upper())} — "
                        f"{_clip(h.title, 50)}")
                if detail:
                    line += f"  {c('90', '— ' + detail)}"
                print(line, file=sys.stderr)
            self._prog(force=True)

    async def site_done(self, name: str, reason: str = "ok",
                        elapsed: float = 0.0) -> None:
        self.checked += 1
        self.scanned += 1
        if reason == "ok" or name not in self.site_results:
            self.site_results[name] = reason
        if reason != "ok":
            self.reject_reasons[reason] = self.reject_reasons.get(reason, 0) + 1
            self.failures[name] = reason
        else:
            self.failures.pop(name, None)
        self._prog(force=True)

    def _prog(self, force: bool = False) -> None:
        if CFG.quiet or self.silent:
            return
        now = time.monotonic()
        if not force and now - self._last_ui < 0.08:
            return
        self._last_ui = now
        i = int((now - self.started) * 10) % len(SPIN)
        if self.phase == "grid" and self.total:
            pct = 100 * self.checked // self.total
            msg = (f"{SPIN[i]} [{self.checked}/{self.total} {pct:>3}%] "
                   f"hits={self.n} {now - self.started:.0f}s")
        else:
            msg = f"{SPIN[i]} {self.phase}  hits={self.n} {now - self.started:.0f}s"
        self._write(f"\r  {c('90', msg)}" + " " * 40)

    async def spin(self) -> None:
        stop = self._stop_event()
        while not stop.is_set():
            self._prog()
            try:
                await asyncio.wait_for(stop.wait(), timeout=0.15)
            except asyncio.TimeoutError:
                pass
        self._clear_line()

    def start(self) -> "asyncio.Task":
        return asyncio.create_task(self.spin())

    async def stop(self) -> None:
        self._stop_event().set()


def _skip_module(stream, module: str, reason: str) -> None:
    fn = getattr(stream, "skip", None)
    if callable(fn):
        fn(module, reason)


def coverage_summary(stream: Optional[Stream] = None) -> dict:
    """What ran, what was blocked and what was skipped because of a key."""
    if stream is None:
        return {}
    checked = int(stream.scanned or stream.checked or 0)
    total = int(getattr(stream, "total", 0) or 0)
    skipped_sites = list(getattr(stream, "health_skipped", []) or [])
    skipped = dict(getattr(stream, "skipped", {}) or {})
    reasons = dict(sorted((stream.reject_reasons or {}).items(),
                          key=lambda item: (-item[1], item[0])))
    return {
        "sites_total": total,
        "sites_checked": checked,
        "sites_skipped_dead": len(skipped_sites),
        "site_reject_reasons": reasons,
        "modules_skipped": skipped,
    }


def render_coverage(stream: Optional[Stream] = None,
                    summary: Optional[dict] = None) -> None:
    """Print the coverage block: site grid outcome and key-gated skips."""
    data = summary if summary is not None else coverage_summary(stream)
    if not data:
        return
    skipped = data.get("modules_skipped") or {}
    checked = int(data.get("sites_checked") or 0)
    total = int(data.get("sites_total") or 0)
    dead = int(data.get("sites_skipped_dead") or 0)
    reasons = data.get("site_reject_reasons") or {}
    if total:
        bits = [f"{checked}/{total} sites checked"]
        blockers = [(name, count) for name, count in reasons.items()
                    if name not in ("miss", "ok")][:4]
        if blockers:
            bits.append("blocked: " + ", ".join(
                f"{name} x{count}" for name, count in blockers))
        if dead:
            bits.append(f"{dead} dead sites skipped (health)")
        print(f"  {c('36', 'COVERAGE')}  {c('90', ' · '.join(bits))}")
    if skipped:
        items = [f"{name} ({reason})" for name, reason in skipped.items()]
        print(f"  {c('36', 'NOT RUN')}   "
              f"{c('90', _clip(', '.join(items), 140))}")


async def fetch_maigret_data(session, stream):
    cached = None
    cache_age = None
    if MAIGRET_CACHE.exists():
        try:
            cache_age = time.time() - MAIGRET_CACHE.stat().st_mtime
            data = json.loads(MAIGRET_CACHE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "sites" in data:
                cached = data
        except (OSError, ValueError, TypeError) as exc:
            debug_log("maigret cache", exc)

    if cached is not None and not CFG.refresh and cache_age is not None \
            and cache_age < MAIGRET_CACHE_TTL:
        if stream is not None:
            stream.note("✓ maigret cache hit", "32")
        return cached

    if CFG.offline:
        if cached is not None:
            return cached
        if CFG.verbose:
            sys.stderr.write("  registry: offline, no cached copy\n")
        return None

    for url in MAIGRET_URLS:
        try:
            async with session.get(url, headers=HEADERS,
                                   timeout=MAIGRET_TIMEOUT) as r:
                if r.status != 200:
                    continue
                raw = await _read_capped(r.content, REGISTRY_MAX_BYTES)
                if not raw:
                    continue
                text = raw.decode("utf-8", errors="ignore")

                if "api.github.com" in url:
                    try:
                        obj = json.loads(text)
                        if isinstance(obj, dict) and "content" in obj:
                            text = base64.b64decode(obj["content"]).decode(
                                "utf-8", errors="ignore")
                    except B64_ERRORS:
                        continue

                data = json.loads(text)
                if not isinstance(data, dict) or "sites" not in data:
                    continue
                try:
                    _atomic_write_text(MAIGRET_CACHE, text)
                except OSError:
                    pass
                return data
        except NET_B64_ERRORS as exc:
            if CFG.verbose:
                sys.stderr.write(f"  registry fetch failed: "
                                 f"{type(exc).__name__}: {exc}\n")
            continue
    # GitHub can be rate-limited or unreachable. A stale local registry is
    # still far better than silently scanning only the small bundle.
    if cached is not None:
        if CFG.verbose:
            sys.stderr.write("  registry: using stale maigret cache\n")
        return cached
    return None


WMN_CATEGORY_MAP = {
    "coding": "code", "tech": "code", "social": "social",
    "gaming": "gaming", "art": "art", "music": "music",
    "video": "video", "blog": "blog", "news": "blog",
    "images": "art", "business": "other", "finance": "other",
    "shopping": "other", "health": "other", "hobby": "other",
    "misc": "other", "political": "other", "search": "other",
    "archived": "other", "dating": "other", "xx NSFW xx": "other",
}


def _int_or(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def wmn_sites_from_data(data: Any) -> List[dict]:
    """Map the WhatsMyName schema onto the internal site dict."""
    if not isinstance(data, dict):
        return []
    entries = data.get("sites")
    if not isinstance(entries, list):
        return []
    out: List[dict] = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("valid") is False:
            continue
        name = str(entry.get("name") or "").strip()
        check_tpl = str(entry.get("uri_check") or "").strip()
        if not name or not check_tpl:
            continue
        pretty = str(entry.get("uri_pretty") or "").strip()
        url_tpl = pretty or check_tpl
        url_tpl = url_tpl.replace("{account}", "{u}")
        check_tpl = check_tpl.replace("{account}", "{u}")
        body_tpl = str(entry.get("post_body") or "")
        headers = entry.get("headers")
        headers = headers if isinstance(headers, dict) else {}
        known = entry.get("known")
        known = [str(x) for x in known] if isinstance(known, list) else []
        protection = entry.get("protection")
        protection = ([str(x) for x in protection]
                      if isinstance(protection, list) else [])
        category = str(entry.get("cat") or "other").lower()
        out.append({
            "name": name,
            "url_tpl": url_tpl,
            "url_main": "",
            "probe_tpl": check_tpl,
            "check": "wmn",
            "presence": [],
            "absence": [],
            "category": WMN_CATEGORY_MAP.get(category, "other"),
            "method": "POST" if body_tpl else "GET",
            "headers": headers,
            "payload": {},
            "body_tpl": body_tpl,
            "e_code": _int_or(entry.get("e_code")),
            "e_string": str(entry.get("e_string") or ""),
            "m_code": _int_or(entry.get("m_code")),
            "m_string": str(entry.get("m_string") or ""),
            "strip_bad_char": str(entry.get("strip_bad_char") or ""),
            "known": known,
            "protection": protection,
            "registry": "wmn",
        })
    return out


def _read_json_cache(path: Path) -> Optional[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _site_name_key(site: dict) -> str:
    return str(site.get("name") or "").strip().lower()


def _site_url_key(site: dict) -> str:
    """Dedupe key for a site template, independent of {u}/{username}."""
    tpl = str(site.get("url_tpl") or site.get("probe_tpl") or "").strip().lower()
    return tpl.replace("{username}", "{u}").replace("{account}", "{u}")


async def fetch_wmn_data(session, stream):
    """Return the WhatsMyName registry, cached for seven days."""
    if WMN_CACHE.exists() and not CFG.refresh:
        age = time.time() - WMN_CACHE.stat().st_mtime
        if age < WMN_CACHE_TTL:
            data = _read_json_cache(WMN_CACHE)
            if data and isinstance(data.get("sites"), list):
                if CFG.verbose:
                    sys.stderr.write("  wmn: cache hit\n")
                return data
    if CFG.offline:
        data = _read_json_cache(WMN_CACHE) if WMN_CACHE.exists() else None
        if data is None and CFG.verbose:
            sys.stderr.write("  wmn: offline, no cached copy\n")
        return data
    if session is None:
        return _read_json_cache(WMN_CACHE) if WMN_CACHE.exists() else None
    try:
        async with session.get(WMN_URL, headers=HEADERS,
                               timeout=MAIGRET_TIMEOUT) as response:
            if response.status == 200:
                raw = await _read_capped(response.content, 8 * 1024 * 1024)
                text = raw.decode("utf-8", errors="ignore")
                data = json.loads(text)
                if isinstance(data, dict) and isinstance(data.get("sites"), list):
                    try:
                        _atomic_write_text(WMN_CACHE, text)
                    except OSError:
                        pass
                    return data
    except NET_B64_ERRORS as exc:
        if CFG.verbose:
            sys.stderr.write(f"  wmn fetch failed: "
                             f"{type(exc).__name__}: {exc}\n")
    return _read_json_cache(WMN_CACHE) if WMN_CACHE.exists() else None


async def load_sites(session, stream, full=False, no_bundle=False):
    """Load the site registry with the curated WMN contract taking priority.

    The WhatsMyName list is small and maintained. Its checks replace older
    maigret and simple bundled entries with the same name or URL, so its
    markers, headers and probe URLs are really used. Without this, dedupe
    silently threw away most WMN checks.
    """
    sites: List[dict] = []
    by_name: Dict[str, int] = {}
    by_url: Dict[str, int] = {}

    def forget(index: int) -> None:
        old = sites[index]
        name_key = _site_name_key(old)
        url_key = _site_url_key(old)
        if name_key and by_name.get(name_key) == index:
            del by_name[name_key]
        if url_key and by_url.get(url_key) == index:
            del by_url[url_key]

    def remember(index: int, site: dict) -> None:
        name_key = _site_name_key(site)
        url_key = _site_url_key(site)
        if name_key:
            by_name[name_key] = index
        if url_key:
            by_url[url_key] = index

    def find_existing(site: dict) -> Optional[int]:
        name_key = _site_name_key(site)
        url_key = _site_url_key(site)
        if name_key and name_key in by_name:
            return by_name[name_key]
        if url_key and url_key in by_url:
            return by_url[url_key]
        return None

    if not no_bundle:
        for entry in BUNDLED:
            site = dict(entry)
            site.setdefault("registry", "bundle")
            remember(len(sites), site)
            sites.append(site)
    if full or no_bundle:
        data = await fetch_maigret_data(session, stream)
        if data:
            engines = data.get("engines", {}) or {}
            ms = data.get("sites", {}) or {}
            if isinstance(ms, dict):
                added = 0
                for name, info in ms.items():
                    if not isinstance(info, dict):
                        continue
                    if info.get("disabled", False):
                        continue
                    engine_name = info.get("engine", "")
                    engine = engines.get(engine_name, {}) if engine_name else {}
                    if not isinstance(engine, dict):
                        engine = {}
                    merged = {**engine, **info}
                    protocol = str(merged.get("protocol") or "http").strip().lower()
                    if protocol != "http":
                        # DNS, Tor and I2P probes are not profile pages; the
                        # HTTP site check can only mark them bad-url.
                        continue
                    url_main = merged.get("urlMain", "") or ""
                    url_tpl = merged.get("url", "") or ""
                    if not url_tpl or "{username}" not in url_tpl:
                        continue
                    probe = merged.get("urlProbe", "") or ""
                    ct_raw = merged.get("checkType", "status_code")
                    presence = merged.get("presenceStrs", []) or []
                    absence = merged.get("absenceStrs", []) or []
                    if not isinstance(presence, list):
                        presence = [presence] if presence else []
                    if not isinstance(absence, list):
                        absence = [absence] if absence else []
                    ct = "message" if ct_raw == "message" else ("response_url" if ct_raw == "response_url" else "status")
                    cat = "other"
                    tags = merged.get("tags", []) or []
                    if not isinstance(tags, list):
                        tags = []
                    if "coding" in tags: cat = "code"
                    elif "social" in tags: cat = "social"
                    elif "gaming" in tags: cat = "gaming"
                    method = merged.get("requestMethod", "GET") or "GET"
                    site_headers = merged.get("headers", {}) or {}
                    if not isinstance(site_headers, dict):
                        site_headers = {}
                    payload = merged.get("requestPayload", {}) or {}
                    if not isinstance(payload, dict):
                        payload = {}
                    candidate = {
                        "name": name, "url_tpl": url_tpl, "url_main": url_main,
                        "probe_tpl": probe, "check": ct,
                        "presence": presence, "absence": absence, "category": cat,
                        "method": method, "headers": site_headers, "payload": payload,
                        "registry": "maigret",
                    }
                    if find_existing(candidate) is not None:
                        continue
                    remember(len(sites), candidate)
                    sites.append(candidate)
                    added += 1
                if not CFG.quiet:
                    print(f"  {c('32', '✓')} maigret: +{added}",
                          file=sys.stderr)
    if (full or no_bundle) and not CFG.no_wmn:
        data = await fetch_wmn_data(session, stream)
        if data:
            added = 0
            replaced = 0
            for site in wmn_sites_from_data(data):
                index = find_existing(site)
                if index is not None:
                    old = sites[index]
                    if old.get("registry") == "wmn":
                        if _site_name_key(old) == _site_name_key(site):
                            continue
                        # Same public URL, different WMN contract (user/org
                        # or public/private/deleted). Keep both checks.
                        remember(len(sites), site)
                        sites.append(site)
                        added += 1
                        continue
                    forget(index)
                    sites[index] = site
                    remember(index, site)
                    replaced += 1
                    continue
                remember(len(sites), site)
                sites.append(site)
                added += 1
            if not CFG.quiet:
                extra = f" ({replaced} replace)" if replaced else ""
                print(f"  {c('32', '✓')} wmn: +{added}{extra}",
                      file=sys.stderr)
    stream.total = len(sites)
    return sites


@dataclass
class Page:
    status: int = 0
    body: str = ""
    final_url: str = ""
    content_type: str = ""
    error: str = ""
    elapsed: float = 0.0
    cached: bool = False


class _NullAsync:
    async def __aenter__(self):
        return None

    async def __aexit__(self, *exc):
        return False


class HostLimiter:
    """Per-host parallelism plus a minimum interval between requests."""

    def __init__(self, per_host: int = 4, rate: float = 0.0) -> None:
        self.per_host = max(1, per_host)
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._sems: Dict[str, asyncio.Semaphore] = {}
        self._next: Dict[str, float] = {}
        self._pace: Optional[asyncio.Lock] = None

    def _pace_lock(self) -> asyncio.Lock:
        if self._pace is None:
            self._pace = asyncio.Lock()
        return self._pace

    def slot(self, url: str):
        host = (urlparse(url).netloc or "-").lower()
        sem = self._sems.get(host)
        if sem is None:
            sem = asyncio.Semaphore(self.per_host)
            self._sems[host] = sem
        return sem

    async def wait(self, url: str) -> None:
        if self.interval <= 0:
            return
        host = (urlparse(url).netloc or "-").lower()
        async with self._pace_lock():
            now = time.monotonic()
            ready = self._next.get(host, 0.0)
            delay = ready - now
            self._next[host] = max(now, ready) + self.interval
        if delay > 0:
            await asyncio.sleep(delay)


async def _read_capped(content, limit: int) -> bytes:
    chunks = []
    total = 0
    async for chunk in content.iter_chunked(65536):
        remaining = limit - total
        if remaining <= 0:
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total = limit
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _request_log(method: str, url: str, page: Page) -> None:
    if not CFG.verbose:
        return
    status = page.status if page.status else page.error or "failed"
    cached = " cached" if page.cached else ""
    sys.stderr.write(f"  {method:<5} {url} -> {status} "
                     f"{page.elapsed * 1000:.0f}ms{cached}\n")
    sys.stderr.flush()


def http_cache_key(method: str, url: str,
                   params: Optional[dict] = None,
                   headers: Optional[dict] = None) -> str:
    suffix = ""
    if params:
        suffix = " " + json.dumps(params, sort_keys=True, default=str)
    sensitive = {}
    for key, value in (headers or {}).items():
        name = str(key).lower()
        if name in ("authorization", "cookie", "proxy-authorization",
                    "x-api-key", "x-auth-token"):
            sensitive[name] = str(value)
    if sensitive:
        digest = hashlib.sha256(json.dumps(
            sensitive, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        suffix += f" h={digest}"
    return f"{method.upper()} {url}{suffix}"


def _urlopen_page(method: str, url: str, *, headers=None, data=None,
                  params=None, json_body=None, timeout=None,
                  max_bytes: Optional[int] = None,
                  insecure: bool = False) -> Page:
    """Blocking urllib fallback for hosts that stall aiohttp."""
    if params:
        url = f"{url}{'&' if '?' in url else '?'}{urlencode(params)}"
    hdrs = dict(headers or HEADERS)
    payload = data
    if json_body is not None:
        payload = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    cap = max(1, min(int(max_bytes), 4 * 1024 * 1024)) if max_bytes \
        else MAX_BODY
    req = urllib.request.Request(url, data=payload, headers=hdrs,
                                 method=method)
    context = None
    if insecure:
        # Some public profile sites have broken chains. fetch_page only
        # enables this for GET requests with no secret headers.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        if CFG.proxy:
            handlers: List[Any] = [urllib.request.ProxyHandler(
                {"http": CFG.proxy, "https": CFG.proxy})]
            if context is not None:
                handlers.append(urllib.request.HTTPSHandler(context=context))
            opener = urllib.request.build_opener(*handlers)
            response = opener.open(req, timeout=timeout or CFG.timeout)
        elif context is not None:
            response = urllib.request.urlopen(
                req, timeout=timeout or CFG.timeout, context=context)
        else:
            response = urllib.request.urlopen(req,
                                              timeout=timeout or CFG.timeout)
        with response as r:
            raw = r.read(cap)
            charset = r.headers.get_content_charset() or "utf-8"
            try:
                body = raw.decode(charset, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")
            return Page(r.status, body, r.geturl(),
                        (r.headers.get("Content-Type") or "").lower(), "", 0.0)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(cap)
        except FETCH_ERRORS as read_exc:
            debug_log("fetch_page", read_exc)
            return Page(error=type(read_exc).__name__, elapsed=0.0)
        return Page(exc.code, raw.decode("utf-8", errors="replace"), url,
                    (exc.headers.get("Content-Type") or "").lower(), "", 0.0)
    except FETCH_ERRORS as exc:
        debug_log("fetch_page", exc)
        return Page(error=type(exc).__name__, elapsed=0.0)


def _timeout_pair(timeout) -> Tuple[aiohttp.ClientTimeout, float]:
    """Accept seconds or a ready ClientTimeout; always return seconds too."""
    if isinstance(timeout, aiohttp.ClientTimeout):
        return timeout, float(timeout.total or CFG.timeout)
    secs = float(timeout or CFG.timeout)
    return aiohttp.ClientTimeout(total=secs), secs


async def fetch_page(session, method: str, url: str, *,
                     headers: Optional[dict] = None,
                     data: Any = None,
                     params: Optional[dict] = None,
                     json_body: Optional[dict] = None,
                     limiter: Optional[HostLimiter] = None,
                     retries: Optional[int] = None,
                     timeout: Optional[float] = None,
                     use_cache: bool = True,
                     max_bytes: Optional[int] = None) -> Page:
    retries = CFG.retries if retries is None else retries
    limit = (max(1, min(int(max_bytes), 4 * 1024 * 1024))
             if max_bytes else MAX_BODY)
    # Callers pass either seconds or a ready aiohttp.ClientTimeout. The
    # urllib fallback below needs plain seconds in both cases.
    timeout_cfg, timeout_secs = _timeout_pair(timeout)
    method = method.upper()
    if method != "GET":
        retries = 0
    # Query strings are part of the identity of a response. Without them a
    # cached ?handle=alice response leaks into a ?handle=bob request.
    cache_key = ""
    if method == "GET" and use_cache:
        cache_key = http_cache_key(method, url, params, headers)
        if limit != MAX_BODY:
            cache_key += f" cap={limit}"
    if cache_key and CFG.cache_ttl > 0 and not CFG.refresh:
        cached = cache_get(cache_key, CFG.cache_ttl)
        if cached is not None:
            _request_log(method, url, cached)
            return cached

    if CFG.offline:
        page = Page(error="offline-miss", elapsed=0.0)
        _request_log(method, url, page)
        return page

    started = time.monotonic()
    attempt = 0
    last_error = ""
    verify_ssl = True

    while attempt <= retries:
        retry_after = ""
        try:
            slot = limiter.slot(url) if limiter is not None else _NullAsync()
            async with slot:
                if limiter is not None:
                    await limiter.wait(url)
                request_kwargs: Dict[str, Any] = {
                    "headers": headers or HEADERS, "data": data,
                    "params": params, "json": json_body,
                    "timeout": timeout_cfg, "allow_redirects": True,
                    "max_redirects": 5, "proxy": CFG.proxy,
                }
                if not verify_ssl:
                    request_kwargs["ssl"] = False
                async with session.request(method, url, **request_kwargs) as r:
                    status = r.status
                    final_url = str(r.url)
                    ctype = (r.headers.get("Content-Type") or "").lower()
                    retry_after = r.headers.get("Retry-After", "")
                    raw = await _read_capped(r.content, limit)
                    charset = r.charset or "utf-8"
                    try:
                        body = raw.decode(charset, errors="replace")
                    except LookupError:
                        body = raw.decode("utf-8", errors="replace")
            page = Page(status, body, final_url, ctype, "",
                        time.monotonic() - started)
            if status not in RETRY_STATUS:
                if cache_key and status in (200, 404, 410):
                    cache_put(cache_key, page)
                _request_log(method, url, page)
                return page
            last_error = f"http-{status}"
            if attempt >= retries:
                _request_log(method, url, page)
                return page
        except asyncio.CancelledError:
            raise
        except NET_ERRORS as exc:
            if method == "GET" and verify_ssl and _is_cert_error(exc) \
                    and _allows_insecure_retry(headers):
                # Retry the same anonymous GET without certificate checks.
                # Many old profile sites have expired or incomplete chains.
                verify_ssl = False
                continue
            last_error = type(exc).__name__
            if attempt >= retries:
                fallback_args: Dict[str, Any] = {
                    "headers": headers, "data": data, "params": params,
                    "json_body": json_body, "timeout": timeout_secs,
                }
                if limit != MAX_BODY:
                    fallback_args["max_bytes"] = limit
                if not verify_ssl:
                    fallback_args["insecure"] = True
                try:
                    fallback = await asyncio.to_thread(
                        _urlopen_page, method, url, **fallback_args)
                except NET_ERRORS as fallback_exc:
                    debug_log("fetch_page fallback", fallback_exc)
                    return Page(error=type(fallback_exc).__name__,
                                elapsed=time.monotonic() - started)
                if not fallback.error:
                    if cache_key and fallback.status in (200, 404, 410):
                        cache_put(cache_key, fallback)
                    _request_log(method, url, fallback)
                    return fallback
                return Page(error=last_error,
                            elapsed=time.monotonic() - started)
        await asyncio.sleep(_retry_delay(attempt, retry_after))
        attempt += 1

    return Page(error=last_error or "request-failed",
                elapsed=time.monotonic() - started)


async def fetch_image_hash(session, url: str,
                           limiter: Optional[HostLimiter] = None):
    """Return (sha256, size) for a small https image, or (\"\", 0)."""
    if CFG.offline:
        return "", 0
    if not _is_http_url(url) or not url.startswith("https://"):
        return "", 0
    try:
        slot = limiter.slot(url) if limiter is not None else _NullAsync()
        async with slot:
            if limiter is not None:
                await limiter.wait(url)
            async with session.get(url, headers=HEADERS, timeout=FAST,
                                   allow_redirects=True, max_redirects=3,
                                   proxy=CFG.proxy) as r:
                if r.status != 200:
                    return "", 0
                ctype = (r.headers.get("Content-Type") or "").lower()
                if not ctype.startswith("image/"):
                    return "", 0
                raw = await _read_capped(r.content, 2 * 1024 * 1024)
    except NET_ERRORS:
        return "", 0
    if not raw or len(raw) < 256:
        return "", 0
    return hashlib.sha256(raw).hexdigest(), len(raw)


async def tryhackme_check(session, username: str,
                          limiter: Optional[HostLimiter] = None):
    page = await fetch_page(
        session, "GET", f"https://tryhackme.com/api/v2/users/@{quote(username, safe='')}",
        limiter=limiter, timeout=10)
    if page.error or page.status != 200:
        return None
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return None
    if not isinstance(data, dict) or not data or data.get("error"):
        return None
    payload = data.get("data") if isinstance(data.get("data"), dict) \
        else data
    handle_keys = ("username", "handle", "uniqueId", "login", "slug",
                   "user")
    found_handles: List[str] = []
    for item in iter_dicts(payload):
        for key in handle_keys:
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                found_handles.append(value.strip().lstrip("@"))
    if not any(value.lower() == username.lower()
               for value in found_handles):
        return None
    bio = ""
    for container in (payload, data):
        if isinstance(container, dict):
            value = container.get("bio")
            if isinstance(value, str) and value.strip():
                bio = value.strip()
                break
    return Hit("tryhackme", "profile:other", username,
               detail=bio or "profile exists",
               url=f"https://tryhackme.com/p/{username}",
               confidence=85, extra={"bio": bio})


def parse_tiktok(body: str, username: str = "") -> dict:
    """Public TikTok fields from the embedded JSON, not fragile regexes."""
    body = body or ""
    data = None
    for marker in (r'<script[^>]+id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>',
                   r'<script[^>]+id="SIGI_STATE"[^>]*>'):
        match = re.search(marker, body, re.I)
        if match:
            data = parse_embedded_json(body, marker)
        if data is not None:
            break
    if data is None:
        data = parse_embedded_json(
            body, r'"__DEFAULT_SCOPE__"\s*:')
    if not isinstance(data, (dict, list)):
        return {}

    user = None
    for item in iter_dicts(data):
        uid = item.get("uniqueId")
        if isinstance(uid, str) and uid and (
                not username or uid.lower() == username.lower()):
            user = item
            break
    if user is None:
        return {}
    def _nearby_stats(value: Any, level: int = 0) -> Optional[dict]:
        """Stats next to the matched user, never from another account."""
        if level > 14:
            return None
        if isinstance(value, dict):
            candidate = value.get("stats")
            if isinstance(candidate, dict) \
                    and any(key in candidate for key in
                            ("followerCount", "heartCount", "videoCount",
                             "followingCount")):
                if value.get("user") is user or user in value.values():
                    return candidate
            for child in value.values():
                found = _nearby_stats(child, level + 1)
                if found is not None:
                    return found
        elif isinstance(value, list):
            for child in value[:200]:
                found = _nearby_stats(child, level + 1)
                if found is not None:
                    return found
        return None

    stats: dict = _nearby_stats(data) or {}
    for key in ("followerCount", "followingCount", "videoCount",
                "heartCount", "likeCount"):
        if stats.get(key) is None and isinstance(user.get(key), int):
            stats[key] = user[key]
    verified = user.get("verified")
    return {"username": str(user.get("uniqueId") or ""),
            "nickname": str(user.get("nickname") or ""),
            "bio": str(user.get("signature") or ""),
            "verified": bool(verified) if isinstance(verified, bool)
            else str(verified).lower() == "true",
            "followers": stats.get("followerCount"),
            "following": stats.get("followingCount"),
            "videos": stats.get("videoCount"),
            "likes": stats.get("heartCount", stats.get("likeCount"))}


async def tiktok_check(session, username: str,
                       limiter: Optional[HostLimiter] = None):
    """Public TikTok profile from its embedded page JSON."""
    page = await fetch_page(
        session, "GET", f"https://www.tiktok.com/@{quote(username, safe='')}",
        headers={**HEADERS, "Accept-Language": "en-US,en;q=0.9"},
        limiter=limiter, timeout=20)
    if page.error or page.status != 200:
        return None
    info = parse_tiktok(page.body, username)
    if not info or info["username"].lower() != username.lower():
        return None
    parts = []
    for label, value in (("followers", info["followers"]),
                         ("following", info["following"]),
                         ("videos", info["videos"]), ("likes", info["likes"])):
        if value is not None:
            parts.append(f"{label}={int(value):,}")
    if info["verified"]:
        parts.append("verified")
    bio = info["bio"]
    if bio:
        parts.append(f"bio={bio[:80]}")
    extra = {"bio": bio, "followers": info["followers"],
             "following": info["following"], "videos": info["videos"],
             "likes": info["likes"], "verified": info["verified"],
             "username": username}
    return Hit("tiktok", "profile:video",
               info["nickname"] or username,
               detail="  ".join(parts) or "profile exists",
               url=f"https://www.tiktok.com/@{username}",
               confidence=90, extra=extra)


async def tiktok_lookup(session, username, stream, limiter=None):
    hit = await tiktok_check(session, username, limiter)
    if hit is None:
        return []
    await stream.emit(hit)
    return [hit]


def evidence_of(page: Page, reason: str) -> dict:
    body = page.body or ""
    raw = body.encode("utf-8", "ignore")
    return {
        "status": page.status,
        "final_url": page.final_url or "",
        "sha256": hashlib.sha256(raw).hexdigest()[:16],
        "bytes": len(raw),
        "retrieved_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "cached": bool(page.cached),
        "verify": reason,
    }


def wmn_verdict(page: Page, site: dict,
                username: str = "") -> Tuple[bool, str, int]:
    """Apply the WhatsMyName contract: status plus a unique string.

    Status alone is never enough. Short markers such as '"id":' appear on
    every page and caused false hits, so they are refused here.
    """
    body = page.body or ""
    e_code = _int_or(site.get("e_code"))
    m_code = _int_or(site.get("m_code"))
    e_string = str(site.get("e_string") or "")
    m_string = str(site.get("m_string") or "")
    # A 404 page that embeds a captcha or analytics script is still a miss.
    # Check the absent contract before treating the page as a challenge.
    if m_code and page.status == m_code:
        if not m_string or m_string in body:
            return False, "wmn-absent", 0
    if bot_wall(body):
        return False, "bot-wall", 0
    if e_code and page.status == e_code:
        if not e_string:
            return False, "wmn-no-marker", 0
        if e_string not in body:
            return False, "wmn-inconclusive", 0
        if len(e_string) < 8:
            # Short markers such as '"id":' match almost any JSON page. Keep
            # one only when an identity field shows the handle or a JSON
            # value equals it. The catch-all probes still guard the path.
            if username and _wmn_handle_proof(body, username):
                return True, "wmn-weak-marker", 45
            return False, "wmn-weak-marker", 0
        confidence = 55
        confidence += 20
        if m_code == 404:
            confidence += 10
        if site.get("protection"):
            confidence -= 5
        return True, "wmn-match", max(40, min(95, confidence))
    return False, "wmn-inconclusive", 0


_CANARY: Dict[str, Optional[bool]] = {}


def canary_usernames(username: str) -> List[str]:
    """Two impossible handles that match the normal username shape."""
    seed = hashlib.sha1(username.encode("utf-8")).hexdigest()[:12]
    return [f"zz{seed}xq", f"qq{seed}wz"]


def _page_verdict(page: Page, site: dict, probe_user: str,
                  target_url: str) -> Tuple[bool, str, int]:
    """Same verdict rules as check_site, reused for control probes."""
    if page.error:
        return False, page.error, 0
    if site.get("check") == "wmn":
        found, reason, confidence = wmn_verdict(page, site, probe_user)
        if not found and reason == "wmn-inconclusive" \
                and 200 <= page.status < 300 \
                and _wmn_handle_proof(page.body or "", probe_user):
            return True, "wmn-signal", 58
        return found, reason, confidence
    if page.status in (404, 410):
        return False, "not-found", 0
    if page.status in (401, 403):
        return False, f"http-{page.status}", 0
    if not 200 <= page.status < 300:
        return False, f"http-{page.status}", 0
    if site.get("check") == "response_url" \
            and _url_key(page.final_url) != _url_key(target_url):
        return False, "redirect", 0
    check = site.get("check") or "status"
    if check == "message":
        if page.final_url:
            target_parsed = urlparse(target_url)
            final_parsed = urlparse(page.final_url)
            if target_parsed.netloc and final_parsed.netloc \
                    and _host_key(target_parsed.netloc) \
                    != _host_key(final_parsed.netloc):
                return False, "redirect-domain", 0
            if _is_home_redirect(target_parsed, final_parsed):
                return False, "redirect-home", 0
        body_low = page.body.lower()
        presence = [p for p in (site.get("presence") or []) if p]
        absence = [a for a in (site.get("absence") or []) if a]
        if presence or absence:
            if absence and any(a.lower() in body_low for a in absence):
                return False, "absence-match", 0
            if presence and not any(p.lower() in body_low for p in presence):
                return False, "no-presence", 0
            signals = parse_signals(page.body)
            identity = " ".join(part for part in (
                signals.title, signals.h1,
                signals.meta.get("og:title", ""),
                signals.meta.get("twitter:title", ""),
            ) if part).lower()
            if _contains_any(identity, SOFT_404_TITLE + NEG_TITLE) \
                    or _contains_any(signals.visible, SOFT_404_VISIBLE):
                return False, "soft-404", 0
            if not presence and not (
                    _name_in(probe_user, identity)
                    or _name_in(probe_user,
                                signals.meta.get("canonical", ""))
                    or _name_in(probe_user, signals.visible[:4000])):
                return False, "no-identity-signal", 0
            return True, "message", 72
    return verify_profile(page.body, probe_user, target_url,
                          page.final_url, site["name"], page.content_type)


async def site_catch_all(session, site: dict, username: str, limiter,
                         sem) -> bool:
    """True when the site reports a made-up username as a real profile.

    Some sites answer 200 for every path and echo the path in the title.
    Two control probes catch those catch-all pages. The answer is cached
    per run so each site is probed once.
    """
    key = str(site.get("name") or "")
    if key in _CANARY:
        return bool(_CANARY[key])
    result: Optional[bool] = None
    for probe in canary_usernames(username):
        strip_chars = site.get("strip_bad_char") or ""
        probe_user = (probe.translate({ord(ch): None for ch in str(strip_chars)})
                      if strip_chars else probe)
        target_url = _expand_url(site["url_tpl"], site.get("url_main", ""),
                                 probe_user)
        request_url = target_url
        if site.get("probe_tpl"):
            request_url = _expand_url(site["probe_tpl"],
                                      site.get("url_main", ""), probe_user)
        if not _is_http_url(request_url):
            return False
        req_headers = {**HEADERS, **(site.get("headers") or {})}
        method = (site.get("method") or "GET").upper()
        payload: Any = None
        if method == "POST" and site.get("body_tpl"):
            payload = (str(site["body_tpl"])
                       .replace("{account}", probe_user)
                       .replace("{username}", probe_user)
                       .replace("{u}", probe_user))
        async with sem:
            page = await fetch_page(session, method, request_url,
                                    headers=req_headers, data=payload,
                                    limiter=limiter)
        if page.error:
            continue
        found, _reason, _confidence = _page_verdict(page, site, probe_user,
                                                    target_url)
        result = bool(found)
        if found:
            break
    if result is None:
        return False
    _CANARY[key] = result
    return result


async def check_site(session, site: dict, username: str, sem,
                     stream, limiter: Optional[HostLimiter] = None):
    name = site["name"]
    probe_user = username
    strip_chars = site.get("strip_bad_char") or ""
    if strip_chars:
        probe_user = username.translate(
            {ord(ch): None for ch in str(strip_chars)})

    if name.lower() == "tryhackme":
        async with sem:
            hit = await tryhackme_check(session, username, limiter)
        await stream.site_done(name, "ok" if hit else "miss")
        if hit:
            await stream.emit(hit)
        return hit

    if name.lower() == "tiktok":
        async with sem:
            hit = await tiktok_check(session, username, limiter)
        await stream.site_done(name, "ok" if hit else "miss")
        if hit:
            await stream.emit(hit)
        return hit

    target_url = _expand_url(site["url_tpl"], site.get("url_main", ""),
                             probe_user)
    probe_url = ""
    if site.get("probe_tpl"):
        probe_url = _expand_url(site["probe_tpl"], site.get("url_main", ""),
                                probe_user)
    request_url = probe_url or target_url
    if not _is_http_url(request_url):
        await stream.site_done(name, "bad-url")
        return None

    req_headers = {**HEADERS, **(site.get("headers") or {})}
    method = (site.get("method") or "GET").upper()
    payload: Any = None
    if method == "POST" and site.get("body_tpl"):
        payload = (str(site["body_tpl"])
                   .replace("{account}", probe_user)
                   .replace("{username}", probe_user)
                   .replace("{u}", probe_user))
    elif method == "POST" and site.get("payload"):
        payload = {}
        for key, value in site["payload"].items():
            if isinstance(value, str):
                payload[key] = (value.replace("{username}", probe_user)
                                .replace("{u}", probe_user))
            else:
                payload[key] = value

    async with sem:
        page = await fetch_page(session, method, request_url,
                                headers=req_headers, data=payload,
                                limiter=limiter)

    if page.error:
        await stream.site_done(name, page.error)
        return None
    if site.get("check") == "wmn":
        found, reason, confidence = wmn_verdict(page, site, probe_user)
        home_redirect = bool(
            page.final_url
            and _is_home_redirect(urlparse(request_url),
                                  urlparse(page.final_url)))
        if home_redirect:
            await stream.site_done(name, "redirect-home")
            return None
        if not found and reason == "wmn-inconclusive" \
                and 200 <= page.status < 300 \
                and _wmn_handle_proof(page.body, probe_user):
            # The published marker can change while the profile still has
            # the handle in its title, canonical URL or JSON value. Accept
            # that strong signal and let the catch-all probes guard it.
            found, reason, confidence = True, "wmn-signal", 58
        if not found:
            await stream.site_done(name, reason)
            return None
        if CFG.strict and await site_catch_all(
                session, site, username, limiter, sem):
            await stream.site_done(name, "catch-all")
            return None
        signals = parse_signals(page.body)
        bio = bio_from_signals(signals)
        search_only = _is_search_or_api_url(target_url)
        extra = {"bio": bio, "verify": reason, "registry": "wmn",
                 "evidence": evidence_of(page, reason)}
        if search_only:
            kind = "presence"
            detail = ("presence check via search or API endpoint "
                      "(not a profile page)")
            confidence = min(int(confidence or 0), 45)
            extra.update({"search_only": True, "weak_link": True})
        else:
            kind = f"profile:{site.get('category', 'other')}"
            detail = bio or "profile exists"
        await stream.site_done(name, "ok")
        hit = Hit(name, kind, username, detail=detail,
                  url=target_url, confidence=confidence, extra=extra)
        await stream.emit(hit)
        return hit

    if page.status == 404 or page.status == 410:
        await stream.site_done(name, "not-found")
        return None
    if page.status in (401, 403):
        await stream.site_done(name, f"http-{page.status}")
        return None
    if not 200 <= page.status < 300:
        await stream.site_done(name, f"http-{page.status}")
        return None

    check = site.get("check") or "status"
    if check == "response_url" and _url_key(page.final_url) != _url_key(target_url):
        await stream.site_done(name, "redirect")
        return None

    if check == "message":
        if page.final_url:
            target_parsed = urlparse(request_url)
            final_parsed = urlparse(page.final_url)
            if target_parsed.netloc and final_parsed.netloc \
                    and _host_key(target_parsed.netloc) \
                    != _host_key(final_parsed.netloc):
                await stream.site_done(name, "redirect-domain")
                return None
            if _is_home_redirect(target_parsed, final_parsed):
                await stream.site_done(name, "redirect-home")
                return None
        body_low = page.body.lower()
        presence = [p for p in (site.get("presence") or []) if p]
        absence = [a for a in (site.get("absence") or []) if a]
        if presence or absence:
            if absence and any(a.lower() in body_low for a in absence):
                await stream.site_done(name, "absence-match")
                return None
            if presence and not any(p.lower() in body_low for p in presence):
                await stream.site_done(name, "no-presence")
                return None
            signals = parse_signals(page.body)
            identity = " ".join(part for part in (
                signals.title, signals.h1,
                signals.meta.get("og:title", ""),
                signals.meta.get("twitter:title", ""),
            ) if part).lower()
            if _contains_any(identity, SOFT_404_TITLE + NEG_TITLE) \
                    or _contains_any(signals.visible, SOFT_404_VISIBLE):
                await stream.site_done(name, "soft-404")
                return None
            if not presence and not (
                    _name_in(username, identity)
                    or _name_in(username, signals.meta.get("canonical", ""))
                    or _name_in(username, signals.visible[:4000])):
                await stream.site_done(name, "no-identity-signal")
                return None
            if CFG.strict and await site_catch_all(
                    session, site, username, limiter, sem):
                await stream.site_done(name, "catch-all")
                return None
            bio = bio_from_signals(signals)
            await stream.site_done(name, "ok")
            hit = Hit(name, f"profile:{site.get('category', 'other')}",
                      username, detail=bio or "presence match",
                      url=target_url, confidence=72,
                      extra={"bio": bio, "verify": "message",
                             "evidence": evidence_of(page, "message")})
            await stream.emit(hit)
            return hit
        # A message check with no rule strings falls back to signal checks.

    ok, reason, confidence, signals = verify_profile_signals(
        page.body, username, target_url, page.final_url,
        name, page.content_type)
    if not ok:
        await stream.site_done(name, reason)
        return None

    if CFG.strict and await site_catch_all(
            session, site, username, limiter, sem):
        await stream.site_done(name, "catch-all")
        return None

    bio = bio_from_signals(signals)
    await stream.site_done(name, "ok")
    hit = Hit(name, f"profile:{site.get('category', 'other')}", username,
              detail=bio or "profile exists", url=target_url,
              confidence=confidence,
              extra={"bio": bio, "verify": reason,
                     "evidence": evidence_of(page, reason)})
    await stream.emit(hit)
    return hit


async def username_grid(session, username: str, sem, stream,
                        limiter: Optional[HostLimiter] = None,
                        full: bool = False, no_bundle: bool = False,
                        top: int = 0, stats: Optional[Dict[str, dict]] = None,
                        only: Optional[set] = None):
    stream.phase = "grid"
    sites = await load_sites(session, stream, full=full, no_bundle=no_bundle)
    if CFG.sites_file:
        known = {site["name"] for site in sites}
        for site in load_custom_sites(CFG.sites_file):
            if site["name"] not in known:
                sites.append(site)
                known.add(site["name"])
    sites = dedupe_sites(filter_sites(sites))
    if only is not None:
        sites = [site for site in sites if site["name"] in only]
    elif stats and not CFG.only_failed:
        kept = []
        skipped_names: List[str] = []
        for site in sites:
            if dead_site_reason(str(site.get("name") or ""), stats):
                skipped_names.append(str(site.get("name") or ""))
            else:
                kept.append(site)
        sites = kept
        try:
            stream.health_skipped = list(
                getattr(stream, "health_skipped", []) or []) + skipped_names
        except AttributeError:
            pass
    sites = order_sites(sites, stats or {})
    if top and len(sites) > top:
        sites = sites[:top]
    stream.total = len(sites)
    stream.checked = 0
    if not sites:
        return []
    coros = [check_site(session, site, username, sem, stream, limiter)
             for site in sites]
    results = await asyncio.gather(*coros, return_exceptions=True)
    hits = []
    for site, result in zip(sites, results):
        if isinstance(result, Hit):
            hits.append(result)
        elif isinstance(result, BaseException):
            if isinstance(result, asyncio.CancelledError):
                raise result
            name = str(site.get("name") or "")
            if name:
                await stream.site_done(name, "internal-error")
            else:
                stream.reject_reasons["internal-error"] = \
                    stream.reject_reasons.get("internal-error", 0) + 1
    return hits


def _find_key(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            f = _find_key(v, key)
            if f is not None:
                return f
    elif isinstance(obj, list):
        for item in obj:
            f = _find_key(item, key)
            if f is not None:
                return f
    return None


def _str_field(obj, key):
    v = obj.get(key) if isinstance(obj, dict) else None
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        if "simpleText" in v:
            return v["simpleText"]
        if "content" in v:
            return v["content"]
        runs = v.get("runs")
        if isinstance(runs, list):
            text = "".join(str(run.get("text") or "")
                           for run in runs if isinstance(run, dict))
            if text:
                return text
        if isinstance(v.get("text"), str):
            return v["text"]
    return ""


def parse_youtube_about(body: str) -> dict:
    """Channel about fields from the ytInitialData JSON block."""
    data = parse_embedded_json(body, r'ytInitialData"?\s*[:=]\s*')
    about: dict = {}
    if isinstance(data, dict):
        about = _find_key(data, "aboutChannelViewModel") or {}
        if not about:
            about = _find_key(data, "channelAboutFullMetadataRenderer") or {}
    if not isinstance(about, dict) or not about:
        return {}
    out = {"bio": "", "subs": "", "videos": "", "views": "",
           "country": "", "joined": ""}
    out["bio"] = _str_field(about, "description")
    out["subs"] = _str_field(about, "subscriberCountText")
    vc_text = _str_field(about, "videoCountText")
    if vc_text and ("video" in vc_text.lower()
                    or "subscriber" not in vc_text.lower()):
        out["videos"] = vc_text
    if not out["subs"] and "subscriber" in vc_text.lower():
        out["subs"] = vc_text
    out["views"] = _str_field(about, "viewCountText")
    out["joined"] = _str_field(about, "joinedDateText")
    out["country"] = _str_field(about, "country")
    if not any(out.values()):
        return {}
    return out


async def youtube_about(session, username: str, stream: Stream,
                        limiter=None):
    ident = str(username or "").strip().lstrip("@")
    if not ident:
        return []
    if ident.startswith("UC") and len(ident) >= 20:
        url = ("https://www.youtube.com/channel/"
               f"{quote(ident, safe='')}/about")
    else:
        url = f"https://www.youtube.com/@{quote(ident, safe='')}/about"
    page = await fetch_page(
        session, "GET", url, headers=HEADERS, limiter=limiter,
        timeout=NORMAL, max_bytes=YOUTUBE_BODY_CAP)
    if page.error or page.status != 200:
        return []
    body = page.body or ""
    if bot_wall(body, page.content_type):
        return []
    signals = parse_signals(body)
    identity_low = " ".join((
        signals.title, signals.h1,
        signals.meta.get("og:title", ""),
        signals.meta.get("twitter:title", ""),
        signals.meta.get("canonical", ""),
    )).lower()
    if _contains_any(identity_low, SOFT_404_TITLE + NEG_TITLE):
        return []
    handle_ok = False
    if not (ident.startswith("UC") and len(ident) >= 20):
        wanted_handle = ("/@" + ident).lower()
        canonical = _json_string_field(body, "canonicalBaseUrl")
        vanity = _json_string_field(body, "vanityChannelUrl")
        handle_ok = (
            canonical.strip().rstrip("/").lower() == wanted_handle
            or vanity.strip().rstrip("/").lower().endswith(wanted_handle))
    if ident.lower() not in identity_low and not handle_ok:
        return []
    info = parse_youtube_about(body)
    if not info:
        return []
    bio, subs, videos = info["bio"], info["subs"], info["videos"]
    views, joined, country = info["views"], info["joined"], info["country"]
    parts = []
    if bio: parts.append(f"bio: {bio[:100]}")
    if subs: parts.append(f"subs: {subs}")
    if videos: parts.append(f"videos: {videos}")
    if views: parts.append(f"views: {views}")
    if country: parts.append(f"country: {country}")
    if joined: parts.append(f"joined: {joined}")

    hits = []
    if parts:
        h = Hit("youtube-about", "profile:video", ident,
                detail="  ".join(parts), url=url, confidence=95,
                extra={"bio": bio, "subs": subs, "videos": videos,
                       "views": views, "country": country, "joined": joined})
        await stream.emit(h)
        hits.append(h)
    for m in DISCORD_INVITE_RE.finditer(bio):
        h = Hit("youtube-about", "discord-invite",
                f"discord.gg/{m.group(1)}",
                detail="in youtube about",
                url=f"https://discord.gg/{m.group(1)}", confidence=90)
        await stream.emit(h)
        hits.append(h)
    return hits


def _steam_tag(xml: str, tag: str) -> str:
    match = re.search(
        rf"<{tag}>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</{tag}>",
        str(xml or ""), re.S)
    return strip_tags(match.group(1)).strip() if match else ""


STEAM_LINKFILTER_RE = re.compile(
    r"https?://steamcommunity\.com/linkfilter/\?u=([^\"'<>\s&]+)")
STEAM_COMMENT_BLOCK_RE = re.compile(
    r'<div[^>]*class="commentthread_comment(?:\s[^"]*)?"[^>]*>(.*?)'
    r'(?=<div[^>]*class="commentthread_comment(?:\s[^"]*)?"|\Z)', re.S)
STEAM_COMMENT_AUTHOR_RE = re.compile(
    r'<a\b[^>]*?(?:'
    r'class="[^"]*commentthread_author_link[^"]*"[^>]*?href="([^"]+)"'
    r'|href="([^"]+)"[^>]*?class="[^"]*commentthread_author_link[^"]*"'
    r')[^>]*>\s*<bdi>(.*?)</bdi>', re.S)
STEAM_COMMENT_TEXT_RE = re.compile(
    r'<div[^>]*class="[^"]*\bcommentthread_comment_text\b[^"]*"[^>]*>'
    r'(.*?)</div>', re.S)


def _steam_clean_name(value: Any) -> str:
    """Drop the placeholders and broken runs that Steam stores as names."""
    name = " ".join(strip_tags(html.unescape(str(value or ""))).split())
    if not name or len(name) > 40:
        return ""
    if "%s" in name or "%1$s" in name or "\ufffd" in name:
        return ""
    if len(set(name)) == 1:
        return ""
    return name


def parse_steam_aliases(data: Any) -> List[dict]:
    """Old Steam display names from the public ajaxaliases JSON."""
    out: List[dict] = []
    seen = set()
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        name = _steam_clean_name(row.get("newname"))
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append({"name": name[:60],
                    "changed": str(row.get("timechanged") or "")[:40]})
        if len(out) >= 20:
            break
    return out


def parse_steam_groups(xml: Any) -> List[dict]:
    """Public Steam groups from the profile XML. No key is needed."""
    out: List[dict] = []
    for block in re.findall(r"<group\b.*?</group>", str(xml or ""), re.S):
        group_id = _steam_tag(block, "groupID64")
        name = _steam_clean_name(_steam_tag(block, "groupName"))
        if not group_id or not name:
            continue
        vanity = _steam_tag(block, "groupURL")
        path = vanity if USERNAME_RE.fullmatch(vanity) else group_id
        out.append({"id": group_id, "name": name, "vanity": vanity,
                    "url": "https://steamcommunity.com/groups/" + path,
                    "members": _steam_tag(block, "memberCount")})
        if len(out) >= 12:
            break
    return out


def parse_steam_games(xml: Any) -> List[dict]:
    """Most played games when the XML carries them."""
    out: List[dict] = []
    for block in re.findall(r"<mostPlayedGame>.*?</mostPlayedGame>",
                            str(xml or ""), re.S):
        name = _steam_clean_name(_steam_tag(block, "gameName"))
        if not name:
            continue
        hours = (_steam_tag(block, "hoursOnRecord")
                 or _steam_tag(block, "hoursPlayed"))
        out.append({"name": name, "hours": hours})
        if len(out) >= 8:
            break
    return out


def steam_bio_links(text: Any, limit: int = 8) -> List[str]:
    """Real links in a Steam bio. linkfilter wraps every external URL."""
    body = html.unescape(str(text or ""))
    out: List[str] = []
    for raw in STEAM_LINKFILTER_RE.findall(body):
        url = unquote(raw).strip()
        if URL_RE.fullmatch(url) and url not in out:
            out.append(url)
    for url in re.findall(r"https?://[^\s<>\"')]+", body):
        url = url.rstrip(".,;")
        if "linkfilter" in url or url in out:
            continue
        if URL_RE.fullmatch(url):
            out.append(url)
    return out[:limit]


def parse_steam_comments(body: Any, limit: int = 20) -> List[dict]:
    """Comment authors on a public Steam profile, without a login."""
    rows: List[dict] = []
    seen = set()
    for block in STEAM_COMMENT_BLOCK_RE.findall(str(body or "")):
        author = STEAM_COMMENT_AUTHOR_RE.search(block)
        if not author:
            continue
        link = html.unescape(author.group(1) or author.group(2) or "").strip()
        commenter_name = author.group(3)
        if link.startswith("/"):
            link = "https://steamcommunity.com" + link
        if not link.startswith("https://steamcommunity.com/"):
            continue
        if link in seen:
            continue
        seen.add(link)
        match = STEAM_COMMENT_TEXT_RE.search(block)
        text = (" ".join(strip_tags(html.unescape(match.group(1))).split())
                if match else "")
        stamp = re.search(r'data-timestamp="(\d+)"', block)
        date = ""
        if stamp:
            try:
                date = datetime.fromtimestamp(
                    int(stamp.group(1)), timezone.utc).strftime("%Y-%m-%d")
            except (ValueError, OverflowError, OSError):
                date = ""
        parts = [part for part in urlparse(link).path.split("/") if part]
        steam_id = ""
        vanity = ""
        if len(parts) >= 2 and parts[0] == "profiles" \
                and STEAM_ID_RE.fullmatch(parts[1]):
            steam_id = parts[1]
        elif len(parts) >= 2 and parts[0] == "id":
            vanity = parts[1]
        if not steam_id and not vanity:
            continue
        rows.append({"name": _steam_clean_name(commenter_name),
                     "profile": link, "steam_id": steam_id,
                     "vanity": vanity, "text": text[:300], "date": date})
        if len(rows) >= limit:
            break
    return rows


def parse_steam_players(data: Any) -> List[dict]:
    """Player summaries from the Steam Web API, without the key."""
    if not isinstance(data, dict):
        return []
    response = data.get("response")
    rows = (response.get("players") or []) if isinstance(response, dict) \
        else []
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not row.get("steamid"):
            continue
        out.append({
            "steam_id": str(row.get("steamid")),
            "persona": str(row.get("personaname") or ""),
            "realname": str(row.get("realname") or ""),
            "profile": str(row.get("profileurl") or ""),
            "country": str(row.get("loccountrycode") or ""),
            "state": str(row.get("personastate") or ""),
            "avatar": str(row.get("avatarfull") or ""),
        })
    return out


async def steam_profile_page(session, target: str, limiter=None):
    """The public XML profile. A vanity name is resolved by Steam."""
    target = str(target or "").strip()
    kind = "profiles" if STEAM_ID_RE.fullmatch(target) else "id"
    page = await fetch_page(
        session, "GET",
        f"https://steamcommunity.com/{kind}/{quote(target, safe='')}/?xml=1",
        headers=HEADERS, limiter=limiter, timeout=20)
    if page.error or page.status != 200 or "<profile" not in page.body:
        return {}, {"xml": page.body, "status": page.status,
                    "error": page.error}
    tags = ("steamID64", "steamID", "realname", "location", "summary",
            "onlineState", "stateMessage", "privacyState", "memberSince",
            "vacBanned", "tradeBanState", "isLimitedAccount", "customURL",
            "avatarFull")
    info = {tag: _steam_tag(page.body, tag) for tag in tags}
    info["groups"] = parse_steam_groups(page.body)
    info["games"] = parse_steam_games(page.body)
    # The text form has no hrefs, so keep the raw bio for its links.
    summary_match = re.search(r"<summary>(.*?)</summary>", page.body, re.S)
    if summary_match:
        info["summary_html"] = summary_match.group(1).strip()
    return info, {"xml": page.body, "status": page.status,
                  "error": page.error}


def _steam_note(message: str,
                stream: Optional[Stream] = None) -> None:
    """Say why Steam returned nothing, through the Stream when available."""
    if stream is not None:
        stream.note(f"steam: {message}")
    elif not CFG.quiet:
        sys.stderr.write(f"  steam: {message}\n")


async def _steam_friend_hits(session, players: List[dict], stream,
                             limiter=None) -> List[Hit]:
    """Friend rows become hits, plus any email in a friend profile."""
    hits: List[Hit] = []
    for row in players:
        parts = []
        if row["realname"]:
            parts.append(f"realname={row['realname']}")
        if row["country"]:
            parts.append(f"location={row['country']}")
        if row["persona"]:
            parts.append(f"persona={row['persona']}")
        hit = Hit("steam-friend", "connection", row["persona"] or row["steam_id"],
                  detail="  ".join(parts) or "steam friend",
                  url=row["profile"] or (
                      "https://steamcommunity.com/profiles/" + row["steam_id"]),
                  confidence=80,
                  extra={"steam_id": row["steam_id"],
                         "person": row["realname"],
                         "location": row["country"],
                         "usernames": ([row["persona"]]
                                       if USERNAME_RE.fullmatch(row["persona"])
                                       else []),
                         "links": [row["profile"]] if row["profile"] else [],
                         "avatar": row["avatar"]})
        await stream.emit(hit)
        hits.append(hit)
    # A public friend profile can publish a contact address in its summary.
    for row in players[:3]:
        info, _meta = await steam_profile_page(session, row["steam_id"],
                                               limiter)
        emails = extract_emails(" ".join((info.get("realname", ""),
                                          info.get("summary", ""))))
        if not emails:
            continue
        hit = Hit("steam-friend-contact", "contact",
                  row["persona"] or row["steam_id"],
                  detail="email=" + ", ".join(emails[:2]) + "  in friend profile",
                  url=row["profile"], confidence=80,
                  extra={"emails": emails[:5], "steam_id": row["steam_id"],
                         "related": True,
                         "person": row["persona"] or row["steam_id"],
                         "links": [row["profile"]] if row["profile"] else []})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def steam_friends(session, steam_id: str, stream, limiter=None):
    """Friends need STEAM_API_KEY. Without it Steam keeps the list private."""
    key = api_key("steam")
    if not key:
        return []
    data = await _json_page(
        session, "https://api.steampowered.com/IPlayerService/"
                 "GetFriendList/v1/",
        params={"key": key, "steamid": steam_id, "relationship": "friend"},
        limiter=limiter, timeout=20, use_cache=False)
    rows = (((data.get("friendslist") or {}).get("friends") or [])
            if isinstance(data, dict) else [])
    friend_ids: List[str] = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            value = str(row.get("steamid") or "")
            if STEAM_ID_RE.fullmatch(value) and value not in friend_ids:
                friend_ids.append(value)
    limit = 12 if CFG.deep else 6
    friend_ids = friend_ids[:limit]
    if not friend_ids:
        return []
    summaries = await _json_page(
        session, "https://api.steampowered.com/ISteamUser/"
                 "GetPlayerSummaries/v2/",
        params={"key": key, "steamids": ",".join(friend_ids)},
        limiter=limiter, timeout=20, use_cache=False)
    players = parse_steam_players(summaries)
    return await _steam_friend_hits(session, players, stream, limiter)


async def steam_friends_public(session, steam_id: str, stream, limiter=None):
    """Friends without a Web API key: the user's own steamcommunity cookie.

    Steam shows the friends page to a logged-in browser. Set STEAM_COOKIE to
    that browser cookie value and the page lists the same friend ids. The
    request is never cached, so the session never leaks into the cache.
    """
    cookie = os.environ.get("STEAM_COOKIE", "").strip()
    if not cookie:
        return []
    page = await fetch_page(
        session, "GET",
        f"https://steamcommunity.com/profiles/{steam_id}/friends/",
        headers={**HEADERS, "Cookie": cookie}, limiter=limiter, timeout=20,
        use_cache=False)
    if page.error or page.status != 200:
        return []
    friend_ids: List[str] = []
    for pattern in (r'data-steamid="(7656119\d{10})"',
                    r'/profiles/(7656119\d{10})'):
        for match in re.finditer(pattern, page.body):
            value = match.group(1)
            if value != steam_id and value not in friend_ids:
                friend_ids.append(value)
    if not friend_ids:
        return []
    limit = 12 if CFG.deep else 6
    players: List[dict] = []
    for friend_id in friend_ids[:limit]:
        info, _meta = await steam_profile_page(session, friend_id, limiter)
        if not info:
            continue
        players.append({
            "steam_id": friend_id,
            "persona": str(info.get("steamID") or ""),
            "realname": str(info.get("realname") or ""),
            "profile": f"https://steamcommunity.com/profiles/{friend_id}",
            "country": str(info.get("location") or ""),
            "state": str(info.get("onlineState") or ""),
            "avatar": str(info.get("avatarFull") or ""),
        })
    return await _steam_friend_hits(session, players, stream, limiter)


async def steam_comments(session, steam_id: str, stream, limiter=None):
    """Public profile comments name the accounts that talk to the target."""
    page = await fetch_page(
        session, "GET",
        f"https://steamcommunity.com/comment/Profile/render/{steam_id}/-1/",
        params={"start": 0, "count": 20}, headers=HEADERS,
        limiter=limiter, timeout=20)
    if page.error or page.status != 200:
        return []
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    if not isinstance(data, dict):
        return []
    rows = parse_steam_comments(data.get("comments_html") or "")
    limit = 12 if CFG.deep else 8
    hits: List[Hit] = []
    for row in rows[:limit]:
        extra: Dict[str, Any] = {
            "person": row["name"], "note": row["text"],
            "links": [row["profile"]],
            "usernames": ([row["vanity"]]
                          if USERNAME_RE.fullmatch(row["vanity"]) else []),
        }
        if row["steam_id"]:
            extra["steam_id"] = row["steam_id"]
        emails = extract_emails(row["text"])
        if emails:
            extra["emails"] = emails[:3]
        detail = row["text"] or "profile comment"
        if row["date"]:
            detail = f"{row['date']} · {detail}"
        hit = Hit("steam-comment", "connection",
                  row["name"] or row["profile"], detail=_clip(detail, 100),
                  url=row["profile"], confidence=72, extra=extra)
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def steam_full(session, target, stream, limiter=None):
    """Profile, old names, friends and any public email on Steam."""
    target = str(target or "").strip()
    if not target:
        return []
    info, meta = await steam_profile_page(session, target, limiter)
    if not info:
        status = meta.get("status")
        if status == 429:
            _steam_note("HTTP 429 rate limit; wait a minute, then retry", stream)
        elif status in (401, 403):
            _steam_note(f"HTTP {status}; Steam blocks this network, use --proxy",
                        stream)
        elif status == 404:
            _steam_note("no such Steam profile", stream)
        elif meta.get("error"):
            _steam_note("profile request failed: " + str(meta.get("error")),
                        stream)
        else:
            _steam_note("no public profile XML; bad vanity or private profile",
                        stream)
        return []
    steam_id = str(info.get("steamID64") or "")
    if not STEAM_ID_RE.fullmatch(steam_id):
        return []
    persona = str(info.get("steamID") or "")
    real = str(info.get("realname") or "")
    vanity = str(info.get("customURL") or "")
    location = str(info.get("location") or "")
    summary = str(info.get("summary") or "")
    groups = info.get("groups") if isinstance(info.get("groups"), list) else []
    games = info.get("games") if isinstance(info.get("games"), list) else []
    profile_url = f"https://steamcommunity.com/profiles/{steam_id}"
    emails = extract_emails(" ".join((real, summary,
                                      str(info.get("stateMessage") or ""))))
    links = [profile_url]
    if vanity and USERNAME_RE.fullmatch(vanity):
        vanity_url = f"https://steamcommunity.com/id/{vanity}"
        if vanity_url not in links:
            links.append(vanity_url)
    for link in steam_bio_links(info.get("summary_html") or summary):
        if link not in links:
            links.append(link)
    handles = []
    for name in (persona, vanity):
        if name and USERNAME_RE.fullmatch(name) and name not in handles:
            handles.append(name)
    parts = []
    if persona:
        parts.append(f"persona={persona}")
    if real:
        parts.append(f"realname={real}")
    if vanity and vanity != persona:
        parts.append(f"vanity={vanity}")
    if location:
        parts.append(f"location={location}")
    if info.get("memberSince"):
        parts.append("member since " + str(info["memberSince"]))
    if str(info.get("vacBanned") or "") == "1":
        parts.append("VAC ban")
    trade = str(info.get("tradeBanState") or "")
    if trade and trade.lower() not in ("none", "0"):
        parts.append("trade ban=" + trade)
    if str(info.get("isLimitedAccount") or "") == "1":
        parts.append("limited account")
    if groups:
        parts.append(f"groups={len(groups)}")
    if games:
        parts.append("games: " + ", ".join(
            row["name"] for row in games[:4] if row.get("name")))
    if summary:
        parts.append("summary=" + _clip(summary, 90))
    if info.get("privacyState"):
        parts.append("privacy=" + str(info["privacyState"]))
    extra = {"bio": summary, "name": real, "location": location,
             "steam_id": steam_id, "steam_vanity": vanity,
             "usernames": handles, "links": links, "emails": emails,
             "avatar": info.get("avatarFull"),
             "vac_banned": info.get("vacBanned"),
             "trade_ban": info.get("tradeBanState"),
             "groups": groups, "games": games}
    hit = Hit("steam-pivot", "profile:gaming", persona or real or steam_id,
              detail="  ".join(parts) or "steam profile",
              url=profile_url, confidence=92, extra=extra)
    await stream.emit(hit)
    hits = [hit]

    for group in groups[:6]:
        detail = group["name"]
        if group.get("members"):
            detail += f"  members={group['members']}"
        group_hit = Hit("steam-group", "affiliation", group["name"],
                        detail=detail, url=group["url"], confidence=68,
                        extra={"group_id": group["id"],
                               "group": group["name"],
                               "links": [group["url"]]})
        await stream.emit(group_hit)
        hits.append(group_hit)

    alias_page = await fetch_page(
        session, "GET",
        f"https://steamcommunity.com/profiles/{steam_id}/ajaxaliases/",
        headers=HEADERS, limiter=limiter, timeout=15)
    aliases: List[dict] = []
    if alias_page.status == 200:
        try:
            aliases = parse_steam_aliases(json.loads(alias_page.body))
        except PARSE_ERRORS:
            aliases = []
    if aliases:
        names = [row["name"] for row in aliases[:6]]
        alias_hit = Hit("steam-alias", "identity", persona or steam_id,
                        detail="old names=" + ", ".join(names),
                        url=profile_url + "/", confidence=85,
                        extra={"steam_id": steam_id, "aliases": aliases,
                               "usernames": [row["name"] for row in aliases[:6]
                                             if USERNAME_RE.fullmatch(row["name"])]})
        await stream.emit(alias_hit)
        hits.append(alias_hit)
        extra["aliases"] = aliases
    hits.extend(await steam_comments(session, steam_id, stream, limiter))
    friends = await steam_friends(session, steam_id, stream, limiter)
    if not friends:
        friends = await steam_friends_public(session, steam_id, stream,
                                             limiter)
    if not friends and not (api_key("steam")
                            or os.environ.get("STEAM_COOKIE")):
        _steam_note("friend list needs STEAM_API_KEY or STEAM_COOKIE; "
                    "the rest of the profile is public", stream)
        _skip_module(stream, "steam-friends",
                     "no key (STEAM_API_KEY or STEAM_COOKIE not set)")
    hits.extend(friends)
    return hits


async def steam_lookup(session, steamid, stream):
    return await steam_full(session, steamid, stream)


def parse_roblox_groups(data: Any) -> List[dict]:
    """Group name, role and member count from the public groups endpoint."""
    rows = data.get("data") if isinstance(data, dict) else None
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        group = row.get("group") if isinstance(row.get("group"), dict) else {}
        role = row.get("role") if isinstance(row.get("role"), dict) else {}
        name = str(group.get("name") or "").strip()
        if not name:
            continue
        group_id = group.get("id")
        members = group.get("memberCount")
        out.append({"name": name,
                    "role": str(role.get("name") or "").strip(),
                    "members": members if isinstance(members, int) else 0,
                    "owner": role.get("rank") == 255,
                    "url": (f"https://www.roblox.com/groups/{group_id}"
                            if group_id else "")})
    out.sort(key=lambda row: (not row["owner"], -row["members"]))
    return out


async def roblox_groups(session, userid: str, stream, limiter=None):
    """Public group roles. A failed call is silent; the card stays useful."""
    page = await fetch_page(
        session, "GET",
        f"https://groups.roblox.com/v1/users/{userid}/groups/roles",
        limiter=limiter, timeout=10, retries=0)
    if page.error or page.status != 200:
        return []
    try:
        rows = parse_roblox_groups(json.loads(page.body))
    except PARSE_ERRORS:
        return []
    hits: List[Hit] = []
    for row in rows[:8]:
        detail = row["role"] or "member"
        if row["owner"]:
            detail += "  owner"
        if row["members"]:
            detail += f"  members={row['members']}"
        hit = Hit("roblox-group", "affiliation", row["name"], detail=detail,
                  url=row["url"], confidence=65,
                  extra={"group": row["name"], "role": row["role"],
                         "members": row["members"],
                         "links": [row["url"]] if row["url"] else []})
        await stream.emit(hit)
        hits.append(hit)
    return hits


def parse_roblox_history(data: Any) -> List[str]:
    """Previous Roblox usernames from the public username-history endpoint."""
    rows = data.get("data") if isinstance(data, dict) else None
    out: List[str] = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            name = str(row.get("name") or row.get("username") or "").strip()
        else:
            name = str(row or "").strip()
        if name and USERNAME_RE.fullmatch(name) and name not in out:
            out.append(name)
    return out[:20]


async def roblox_lookup(session, userid, stream, limiter=None):
    hits = []
    page = await fetch_page(
        session, "GET", f"https://users.roblox.com/v1/users/{userid}",
        limiter=limiter, timeout=10, retries=0)
    if page.error or page.status != 200:
        return hits
    try:
        d = json.loads(page.body)
    except PARSE_ERRORS:
        return hits
    if not isinstance(d, dict):
        return hits
    name = d.get("name", "")
    display = d.get("displayName", "")
    desc = d.get("description", "") or ""
    created = d.get("created", "") or ""
    profile_url = f"https://www.roblox.com/users/{userid}/profile"
    h = Hit("roblox-pivot", "profile:gaming", name or userid,
            detail=f"display={display}  created={created[:10]}  bio={desc[:60]}",
            url=profile_url, confidence=90,
            extra={"bio": desc, "display": display, "created": created,
                   "roblox_id": str(userid), "name": display,
                   "usernames": [name] if USERNAME_RE.fullmatch(name) else [],
                   "links": [profile_url]})
    await stream.emit(h)
    hits.append(h)
    hist_page = await fetch_page(
        session, "GET",
        f"https://users.roblox.com/v1/users/{userid}/username-history",
        params={"limit": 20}, limiter=limiter, timeout=10, retries=0)
    if not hist_page.error and hist_page.status == 200:
        try:
            old_names = parse_roblox_history(json.loads(hist_page.body))
        except PARSE_ERRORS:
            old_names = []
        if old_names:
            hist_hit = Hit("roblox-history", "identity",
                           f"{len(old_names)} old username(s)",
                           detail="old names=" + ", ".join(old_names[:6]),
                           url=profile_url, confidence=75,
                           extra={"roblox_id": str(userid),
                                  "usernames": old_names[:10],
                                  "aliases": old_names[:10]})
            await stream.emit(hist_hit)
            hits.append(hist_hit)
    hits.extend(await roblox_groups(session, str(userid), stream, limiter))
    return hits


SPOTIFY_STATE_RE = re.compile(
    r'<script[^>]+id="initialState"[^>]*>(.*?)</script>', re.S | re.I)
SPOTIFY_BROWSER_HEADERS = {
    **HEADERS,
    "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
               "image/avif,image/webp,*/*;q=0.8"),
    "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none", "Upgrade-Insecure-Requests": "1",
}


def spotify_counts(body: str) -> dict:
    out = {}
    for key, pattern in (
        ("playlists", r"([\d,.]+)\s*(?:Public\s+)?Playlists?"),
        ("followers", r"([\d,.]+)\s*Followers?"),
        ("following", r"([\d,.]+)\s*Following"),
    ):
        match = re.search(pattern, body, re.I)
        if match:
            out[key] = match.group(1).strip()
    return out


def spotify_initial_state(body: str, userid: str) -> dict:
    """Decode the SSR state blob when Spotify sends a rendered page."""
    match = SPOTIFY_STATE_RE.search(body)
    if not match:
        return {}
    raw = match.group(1).strip()
    try:
        decoded = base64.b64decode(raw + "=" * (-len(raw) % 4))
        data = json.loads(decoded.decode("utf-8", "ignore"))
    except PARSE_ERRORS:
        return {}
    if not isinstance(data, dict):
        return {}
    entities = data.get("entities")
    if not isinstance(entities, dict):
        return {}
    items = entities.get("items")
    if not isinstance(items, dict):
        return {}
    entity = items.get(f"spotify:user:{userid}") or {}
    return entity if isinstance(entity, dict) else {}


def _fmt_count(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value or "")


def spotify_detail(info: dict) -> str:
    parts = []
    if info.get("name"):
        parts.append(f"name={info['name']}")
    if info.get("verified"):
        parts.append("verified")
    for key in ("followers", "following", "playlists"):
        if info.get(key) not in (None, ""):
            parts.append(f"{key}={_fmt_count(info[key])}")
    names = info.get("playlist_names") or []
    if names:
        parts.append("playlists: " + ", ".join(names[:3]))
    artists = info.get("artists") or []
    if artists:
        parts.append("artists: " + ", ".join(artists[:5]))
    if info.get("country"):
        parts.append(f"country={info['country']}")
    return "  ".join(parts)


SPOTIFY_TOKEN_URL = "https://open.spotify.com/api/token"
SPOTIFY_PROFILE_URL = ("https://spclient.wg.spotify.com/user-profile-view/v3/"
                       "profile/")
SPOTIFY_BUNDLE_RE = re.compile(
    r"https://open\.spotifycdn\.com/cdn/build/web-player/"
    r"web-player\.[a-f0-9]+\.js")
SPOTIFY_SECRET_RE = re.compile(r'secret:"([^"]+)",version:(\d+)')
SPOTIFY_KEY_TTL = 7 * 86400


def _spotify_key_bytes(secret: str) -> bytes:
    """Spotify obfuscates the TOTP secret with a rolling XOR."""
    return "".join(str(ord(char) ^ (index % 33 + 9))
                   for index, char in enumerate(secret)).encode("ascii")


def _spotify_totp(key: bytes, timestamp: float, digits: int = 6,
                  step: int = 30) -> str:
    counter = int(timestamp) // step
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def _read_private_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_private_json(path: Path, data: dict) -> None:
    ensure_data_dir()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _spotify_cached_key():
    data = _read_private_json(SPOTIFY_KEY_FILE)
    secret = data.get("secret")
    try:
        version = int(data.get("version"))
        fetched = float(data.get("fetched") or 0)
    except (TypeError, ValueError):
        return None
    if not isinstance(secret, str) or not secret:
        return None
    if time.time() - fetched > SPOTIFY_KEY_TTL:
        return None
    return secret, version


def _spotify_cached_token() -> Optional[str]:
    data = _read_private_json(SPOTIFY_TOKEN_FILE)
    token = data.get("access_token")
    try:
        expires = float(data.get("expires_at") or 0)
    except (TypeError, ValueError):
        expires = 0.0
    if isinstance(token, str) and token and expires > time.time() + 60:
        return token
    return None


def _clear_spotify_token() -> None:
    try:
        SPOTIFY_TOKEN_FILE.unlink()
    except FileNotFoundError:
        pass


def _spotify_fetch_sync(url: str, limit: int = 8 * 1024 * 1024,
                        timeout: float = 40.0):
    """Fetch with urllib. Spotify serves the desktop bundle only to a
    non-aiohttp client, so this request cannot use the shared session."""
    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9",
               "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
    request = urllib.request.Request(url, headers=headers)
    if CFG.proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": CFG.proxy,
                                         "https": CFG.proxy}))
    else:
        opener = urllib.request.build_opener()
    with opener.open(request, timeout=timeout) as response:
        raw = response.read(limit + 1)[:limit]
        return response.status, raw, response.headers.get("Date", "")


async def _spotify_home(session):
    try:
        status, raw, date = await asyncio.to_thread(
            _spotify_fetch_sync, "https://open.spotify.com/")
    except (OSError, ValueError, TypeError):
        return "", time.time()
    if status != 200 or not raw:
        return "", time.time()
    try:
        server_time = parsedate_to_datetime(date).timestamp()
    except (TypeError, ValueError):
        server_time = time.time()
    return raw.decode("utf-8", "ignore"), server_time


async def _spotify_bundle_secret(session, bundle_url: str):
    """Read the newest TOTP secret from the web-player bundle."""
    try:
        status, raw, _date = await asyncio.to_thread(
            _spotify_fetch_sync, bundle_url, 8 * 1024 * 1024, 60.0)
    except (OSError, ValueError, TypeError):
        return None
    if status != 200 or not raw:
        return None
    text = raw.decode("utf-8", "ignore")
    matches = SPOTIFY_SECRET_RE.findall(text)
    if not matches:
        return None
    try:
        secret, version = max(matches, key=lambda row: int(row[1]))
        version_int = int(version)
    except (TypeError, ValueError):
        return None
    _write_private_json(SPOTIFY_KEY_FILE,
                        {"secret": secret, "version": version_int,
                         "fetched": time.time()})
    return secret, version_int


async def _spotify_token_request(session, key: bytes, version: int,
                                 server_time: float) -> Optional[dict]:
    code = _spotify_totp(key, server_time)
    params = {"reason": "transport", "productType": "web-player",
              "totp": code, "totpServer": code, "totpVer": str(version)}
    headers = {**SPOTIFY_BROWSER_HEADERS, "Accept": "application/json",
               "Referer": "https://open.spotify.com/",
               "App-Platform": "WebPlayer"}
    try:
        async with session.get(SPOTIFY_TOKEN_URL, params=params,
                               headers=headers, timeout=NORMAL) as r:
            if r.status != 200:
                return None
            data = await r.json(content_type=None)
    except NET_PARSE_ERRORS:
        return None
    if not isinstance(data, dict) or not data.get("accessToken"):
        return None
    return data


async def spotify_anonymous_token(session, force: bool = False) -> Optional[dict]:
    """Mint the web player's anonymous token. No account is used."""
    if not force:
        cached = _spotify_cached_token()
        if cached:
            return {"accessToken": cached}
    else:
        _clear_spotify_token()
    body, server_time = await _spotify_home(session)
    if not body:
        # The homepage can be blocked while the token endpoint still works.
        server_time = time.time()
    bundle = SPOTIFY_BUNDLE_RE.search(body) if body else None
    candidates: List[Tuple[str, int]] = []

    def add(item) -> None:
        if not item:
            return
        secret, version = item
        if secret and (secret, int(version)) not in candidates:
            candidates.append((secret, int(version)))

    if not force:
        add(_spotify_cached_key())
    if bundle:
        add(await _spotify_bundle_secret(session, bundle.group(0)))

    data = None
    for secret, version in candidates[:3]:
        data = await _spotify_token_request(
            session, _spotify_key_bytes(secret), version, server_time)
        if data is not None:
            break
    if data is None:
        return None
    try:
        expires_at = float(data["accessTokenExpirationTimestampMs"]) / 1000.0
    except (KeyError, TypeError, ValueError):
        expires_at = time.time() + 1800
    _write_private_json(SPOTIFY_TOKEN_FILE,
                        {"access_token": data["accessToken"],
                         "expires_at": expires_at})
    return data


async def _spotify_profile_json(session, userid: str, token: str):
    headers = {"Authorization": f"Bearer {token}", "User-Agent": UA,
               "app-platform": "WebPlayer", "Accept": "application/json"}
    params = {"playlist_limit": "10", "artist_limit": "10",
              "episode_limit": "0", "market": "US"}
    url = SPOTIFY_PROFILE_URL + quote(userid, safe="")
    try:
        async with session.get(url, headers=headers, params=params,
                               timeout=NORMAL) as r:
            if r.status != 200:
                return r.status, None
            data = await r.json(content_type=None)
    except NET_PARSE_ERRORS:
        return 0, None
    return 200, data if isinstance(data, dict) else None


def spotify_parse_profile(data: dict) -> dict:
    if not isinstance(data, dict):
        return {}
    playlists = []
    raw_playlists = data.get("public_playlists")
    if not isinstance(raw_playlists, list):
        raw_playlists = []
    for row in raw_playlists[:10]:
        if isinstance(row, dict) and row.get("name"):
            playlists.append(str(row["name"])[:60])
    image = str(data.get("image_url") or "")
    if image.startswith("spotify:image:"):
        image = "https://i.scdn.co/image/" + image.split(":")[-1]
    elif not image.startswith("https://"):
        image = ""
    info = {
        "name": str(data.get("name") or "")[:80],
        "verified": bool(data.get("is_verified")),
        "followers": data.get("followers_count"),
        "following": data.get("following_count"),
        "playlists": data.get("total_public_playlists_count"),
        "playlist_names": playlists,
        "image": image,
        "uri": data.get("uri") or "",
        "account_id": data.get("account_id") or "",
        "allows_follow": bool(data.get("allow_follows", True)),
        "has_image": bool(data.get("has_spotify_image")),
        "artists": [],
        "country": "",
    }
    if not (info["name"] or info["uri"] or info["account_id"]
            or info["playlist_names"] or info["image"]
            or info["followers"] is not None
            or info["following"] is not None
            or info["playlists"] is not None
            or info["verified"] or info["has_image"]):
        return {}
    return info


def spotify_userid(value: str) -> str:
    text = (value or "").strip()
    if text.startswith("spotify:user:"):
        return text.split(":", 2)[-1].strip()
    marker = "open.spotify.com/user/"
    if marker in text:
        text = text.split(marker, 1)[1]
        text = text.split("?", 1)[0].split("/", 1)[0]
    return text.strip().strip("/")


async def spotify_lookup(session, userid, stream):
    """Read a public Spotify profile with an anonymous web-player token.

    Spotify keeps bio, country and email private. The profile JSON gives
    name, image, followers, following, playlist count, playlist names and
    verified state. An unknown id returns 404, so it is a clean miss.
    """
    hits: List[Hit] = []
    userid = spotify_userid(userid)
    if not userid:
        return hits
    url = f"https://open.spotify.com/user/{quote(userid, safe='')}"
    data = None
    status = 0
    token = _clean_token(os.environ.get("SPOTIFY_TOKEN"))
    if token:
        status, data = await _spotify_profile_json(session, userid, token)
    if data is None and status not in (404, 410):
        for attempt in range(2):
            auth = await spotify_anonymous_token(session, force=attempt == 1)
            if not auth:
                break
            status, data = await _spotify_profile_json(
                session, userid, auth["accessToken"])
            if data is not None or status in (404, 410, 429):
                break

    info: dict = {}
    source = "web-player"
    if data is not None:
        info = spotify_parse_profile(data)
    elif status not in (404, 410):
        # Last resort: a server-rendered page, when Spotify sends one.
        try:
            async with session.get(url, headers=SPOTIFY_BROWSER_HEADERS,
                                   params={"locale": "en-US"},
                                   timeout=NORMAL) as r:
                body = (await r.text(errors="ignore")
                        if r.status == 200 else "")
        except NET_PARSE_ERRORS:
            body = ""
        entity = spotify_initial_state(body, userid) if body else {}
        counts = spotify_counts(body) if body else {}
        if entity or counts:
            playlists = entity.get("publicPlaylistsV2")
            if not isinstance(playlists, dict):
                playlists = {}
            info = {
                "name": str(entity.get("name") or "")[:80],
                "followers": counts.get("followers", ""),
                "following": counts.get("following", ""),
                "playlists": (playlists.get("totalCount")
                              or counts.get("playlists", "")),
                "playlist_names": [], "verified": False, "image": "",
                "artists": [], "country": "",
            }
            source = "page"

    if not info:
        if CFG.verbose:
            sys.stderr.write(
                "  spotify: no public profile for this id "
                f"(status {status or 'error'})\n")
        return hits

    detail = spotify_detail(info)
    h = Hit("spotify-pivot", "profile:music", info.get("name") or userid,
            detail=detail or "spotify profile", url=url, confidence=95,
            extra={**info, "source": source,
                   "note": "spotify keeps bio, country and email private"})
    await stream.emit(h)
    hits.append(h)
    return hits


INSTAGRAM_HANDLE_RE = re.compile(r"^[A-Za-z0-9._]{1,30}$")
TWITTER_HANDLE_RE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
FACEBOOK_HANDLE_RE = re.compile(r"^[A-Za-z0-9.]{4,60}$")
INSTAGRAM_RESERVED = {
    "about", "accounts", "activity", "api", "blog", "business", "challenge",
    "creators", "developer", "developers", "direct", "download", "emails",
    "explore", "graphql", "help", "igtv", "invites", "legal", "lite",
    "login", "nametag", "p", "press", "privacy", "reel", "reels", "session",
    "shop", "signup", "stories", "t", "tv", "web", "your_activity",
}
TWITTER_RESERVED = {
    "explore", "home", "i", "intent", "login", "privacy", "search",
    "settings", "share", "signup", "tos",
}
FACEBOOK_RESERVED = {
    "about", "ads", "bookmarks", "business", "crisis", "developers",
    "events", "feeds", "friends", "fundraisers", "games", "gaming",
    "groups", "hashtag", "help", "home", "jobs", "latest", "legal",
    "live", "live_videos", "login", "login.php", "marketplace", "memories",
    "messages", "notes", "notifications", "offers", "onthisday", "pages",
    "pay", "people", "photo", "photo.php", "photos", "places", "polls",
    "posts", "privacy", "profile.php", "public", "questions",
    "recommendations", "reel", "reels", "register", "reviews", "saved",
    "search", "settings", "share", "sharer", "signup", "stories", "story",
    "terms", "topics", "video", "videos", "watch", "weather",
}
INSTAGRAM_HEADERS = dict(HEADERS, **{
    "x-ig-app-id": "936619743392459",
    "Referer": "https://www.instagram.com/",
    "Accept": "*/*",
})
FACEBOOK_HEADERS = dict(HEADERS, **{
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "https://www.facebook.com/",
})
SCRAPIER_IG_TOOL_URL = "https://scrapier.io/api/tools/instagram-profile/"
SCRAPIER_FB_TOOL_URL = "https://scrapier.io/api/tools/facebook-page/"
PICMANY_PROFILE_URL = "https://picmany.com/"
SCRAPIER_HEADERS = dict(HEADERS, **{
    "Accept": "application/json",
    "Content-Type": "application/json",
    "Origin": "https://scrapier.io",
})
TRUESCRAPE_TOOL_URL = "https://truescrape.com/api/tools/run"
TRUESCRAPE_HEADERS = dict(HEADERS, **{
    "Accept": "application/json",
    "Content-Type": "application/json",
    "Origin": "https://truescrape.com",
})


def _social_count(value: Any) -> str:
    """A follower or post count from a number or a nested dict."""
    if isinstance(value, dict):
        value = value.get("count")
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        return str(int(value)) if value >= 0 else ""
    return str(value).strip()[:24]


def _social_emails(*values: Any, limit: int = 4) -> List[str]:
    """Public contact emails from bio or profile fields, filtered."""
    out: List[str] = []
    for value in values:
        items = (list(value) if isinstance(value, (list, tuple, set))
                 else [value])
        for item in items:
            text = str(item or "").strip()
            if not text:
                continue
            candidates = list(extract_emails(text))
            cleaned = text
            if cleaned.lower().startswith("mailto:"):
                cleaned = cleaned[7:]
            cleaned = cleaned.strip(" <>\"',;")
            if EMAIL_RE.fullmatch(cleaned):
                low = cleaned.lower()
                if low not in candidates:
                    candidates.insert(0, low)
            for email in candidates:
                email = email.strip().lower()
                if not EMAIL_RE.fullmatch(email) or email in out:
                    continue
                if any(skip in email for skip in IDENTITY_EMAIL_SKIP):
                    continue
                local = email.split("@", 1)[0]
                if local.split("+", 1)[0] in IDENTITY_ROLE_EMAILS:
                    continue
                out.append(email)
                if len(out) >= limit:
                    return out
    return out


def _social_links(*values: Any, skip_hosts: Tuple[str, ...] = ()) -> List[str]:
    """http(s) links from strings, lists or dict rows, deduplicated."""
    out: List[str] = []
    for value in values:
        items = (value if isinstance(value, (list, tuple, set))
                 else [value])
        for item in items:
            if isinstance(item, dict):
                item = (item.get("url") or item.get("href")
                        or item.get("lynx_url") or item.get("link") or "")
            text = str(item or "").strip()
            if not text:
                continue
            if text.startswith("//"):
                text = "https:" + text
            elif text.startswith("www."):
                text = "https://" + text
            if not _is_http_url(text):
                continue
            parsed = urlparse(text)
            host = _host_key(parsed.netloc)
            if host == "l.instagram.com":
                match = re.search(r"(?:^|[?&])u=([^&]+)", parsed.query)
                if match:
                    target = unquote(match.group(1))
                    if _is_http_url(target):
                        text = target
                        parsed = urlparse(text)
                        host = _host_key(parsed.netloc)
            if any(host == skip or host.endswith("." + skip)
                   for skip in skip_hosts):
                continue
            if text not in out:
                out.append(text)
    return out


def _json_string_field(body: str, key: str) -> str:
    """First JSON string value for a key inside an HTML page."""
    match = re.search(r'"' + re.escape(key)
                      + r'"\s*:\s*("(?:\\.|[^"\\])*")', body or "")
    if not match:
        return ""
    try:
        value = json.loads(match.group(1))
    except PARSE_ERRORS:
        return ""
    return value.strip() if isinstance(value, str) else ""


def instagram_username(value: Any) -> str:
    """A handle from an Instagram URL, @handle or plain username."""
    text = str(value or "").strip()
    low = text.lower()
    if "instagram.com" in low or "instagr.am" in low:
        raw = text if "://" in text else "https://" + text
        parsed = urlparse(raw)
        host = _platform_base_host(parsed.hostname or "")
        if host not in ("instagram.com", "instagr.am"):
            return ""
        parts = [part for part in parsed.path.split("/") if part]
        if not parts:
            return ""
        text = parts[0]
    text = text.strip().strip("/").lstrip("@")
    if not INSTAGRAM_HANDLE_RE.fullmatch(text):
        return ""
    if text.lower() in INSTAGRAM_RESERVED or text.endswith(".") \
            or ".." in text:
        return ""
    return text


def parse_instagram_user(data: Any, username: str = "") -> dict:
    """Instagram web_profile_info JSON: name, bio, links, counts."""
    if not isinstance(data, dict):
        return {}
    payload = data.get("data")
    user = payload.get("user") if isinstance(payload, dict) else None
    if not isinstance(user, dict):
        user = data.get("user") if isinstance(data.get("user"), dict) else data
    if not isinstance(user, dict):
        return {}
    handle = str(user.get("username") or "").strip().lstrip("@")
    if not handle or not INSTAGRAM_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    full_name = str(user.get("full_name") or "").strip()
    bio = str(user.get("biography") or "").strip()
    raw_links: List[Any] = []
    if user.get("external_url"):
        raw_links.append(user.get("external_url"))
    bio_links = user.get("bio_links")
    if isinstance(bio_links, list):
        raw_links.extend(bio_links)
    elif isinstance(bio_links, (str, dict)):
        raw_links.append(bio_links)
    links = _social_links(raw_links, skip_hosts=("instagram.com",
                                                 "instagr.am", "facebook.com"))
    emails = _social_emails(bio, user.get("business_email"),
                            user.get("public_email"))
    followers = _social_count(user.get("edge_followed_by")
                              or user.get("follower_count"))
    following = _social_count(user.get("edge_follow")
                              or user.get("following_count"))
    posts = _social_count(user.get("edge_owner_to_timeline_media")
                          or user.get("media_count"))
    avatar = str(user.get("profile_pic_url_hd")
                 or user.get("profile_pic_url") or "")
    return {
        "username": handle,
        "name": full_name or handle,
        "full_name": full_name,
        "bio": bio[:300],
        "links": links[:6],
        "emails": emails,
        "followers": followers,
        "following": following,
        "posts": posts,
        "verified": bool(user.get("is_verified")),
        "private": bool(user.get("is_private")),
        "category": str(user.get("category_name") or ""),
        "avatar": avatar,
        "id": str(user.get("id") or ""),
    }


def parse_instagram_page(body: str, username: str = "") -> dict:
    """Instagram profile page meta and embedded profile fields."""
    signals = parse_signals(body)
    if signals.has_password:
        return {}
    title = (signals.meta.get("og:title") or signals.title or "").strip()
    desc = (signals.meta.get("og:description")
            or signals.meta.get("description") or "").strip()
    low_title = title.lower()
    if not title or "log in" in low_title or "login" in low_title \
            or low_title in ("instagram", "instagram photos and videos"):
        return {}
    handle = ""
    name = ""
    match = re.match(r"^(.+?)\s*\(@([A-Za-z0-9._]+)\)", title)
    if match:
        name = match.group(1).strip()
        handle = match.group(2)
        if name.lower() in ("instagram", "log in", "sign up"):
            name = ""
    if not handle:
        match = re.match(r"^@?([A-Za-z0-9._]+)\s*(?:\u2022|-|\u00b7|\|)",
                         title)
        if match:
            handle = match.group(1)
    if not handle:
        canonical = (signals.meta.get("og:url")
                     or signals.meta.get("canonical") or "")
        if "instagram.com" in canonical:
            handle = _handle_from_url(canonical)
    if not handle:
        match = re.search(r"\(@([A-Za-z0-9._]+)\)", desc)
        if match:
            handle = match.group(1)
    if not handle or not INSTAGRAM_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    if not name:
        name = (signals.h1 or "").strip()
    if not name:
        name = _json_string_field(body, "full_name")
    bio = ""
    quoted = re.search(r'on Instagram:\s*"(.+?)"', desc, re.S)
    if quoted:
        bio = html.unescape(quoted.group(1)).strip()
    if not bio:
        bio = _json_string_field(body, "biography")
    external = _json_string_field(body, "external_url")
    links = _social_links(external, skip_hosts=("instagram.com",
                                               "instagr.am", "facebook.com"))
    followers = following = posts = ""
    for label, key in (("Followers", "followers"),
                       ("Following", "following"), ("Posts", "posts")):
        found = re.search(r"([\d.,]+[KMB]?)\s+" + label, desc, re.I)
        if found:
            if key == "followers":
                followers = found.group(1)
            elif key == "following":
                following = found.group(1)
            else:
                posts = found.group(1)
    emails = _social_emails(bio, desc)
    if not any((name, bio, followers, links, emails)):
        return {}
    return {
        "username": handle,
        "name": name or handle,
        "full_name": name,
        "bio": bio[:300],
        "links": links[:6],
        "emails": emails,
        "followers": followers,
        "following": following,
        "posts": posts,
        "verified": False,
        "private": False,
        "category": "",
        "avatar": signals.meta.get("og:image", ""),
        "id": "",
    }


def _picmany_count(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if re.fullmatch(r"[\d,]+", text):
        return text.replace(",", "")
    return text[:24]


def _picmany_before_sections(body: str) -> str:
    text = str(body or "")
    cut = re.search(r"Story highlights|Latest Instagram posts|##\s+About\b",
                    text, re.I)
    return text[:cut.start()] if cut else text


def _picmany_bio_links(body: str) -> List[str]:
    head = _picmany_before_sections(body)
    raw = re.findall(
        r'<a\b[^>]*href=["\']([^"\']+)["\']', head, re.I)
    return _social_links(
        raw, skip_hosts=("instagram.com", "instagr.am", "facebook.com",
                         "fb.com", "picmany.com", "threads.com",
                         "threads.net"))


def _parse_picmany_markdown(body: str, wanted: str) -> dict:
    title = ""
    for line in str(body or "").splitlines():
        if line.startswith("Title:"):
            title = line.split(":", 1)[1].strip()
            break
    match = re.match(r"^(.+?)\s*\(@([A-Za-z0-9._]+)\)", title)
    if not match:
        match = re.search(r"^#\s*(.+?)@([A-Za-z0-9._]+)\s*$",
                          str(body or ""), re.M)
    if not match:
        return {}
    name, handle = match.group(1).strip(), match.group(2)
    if not name or not handle or not INSTAGRAM_HANDLE_RE.fullmatch(handle):
        return {}
    if wanted and handle.lower() != wanted.lower():
        return {}
    stats = {"posts": "", "followers": "", "following": ""}
    for value, label in re.findall(
            r"\*\*([\d.,]+[KMB]?)\*\*\s*(Posts|Followers|Following)",
            str(body or "")):
        stats[label.lower()] = _picmany_count(value)
    about = re.search(
        r"has\s+([\d,]+)\s+followers on Instagram,\s*follows\s+"
        r"([\d,]+)\s+accounts?\s+and\s+has\s+(?:about\s+)?"
        r"([\d.,]+[KMB]?)\s+posts", str(body or ""), re.I)
    if about:
        stats["followers"] = _picmany_count(about.group(1))
        stats["following"] = _picmany_count(about.group(2))
        stats["posts"] = _picmany_count(about.group(3))
    bio = ""
    lines = str(body or "").splitlines()
    for index, line in enumerate(lines):
        if re.fullmatch(r"\*\*[\d.,]+[KMB]?\*\*\s*Following", line.strip()):
            chunk: List[str] = []
            for nxt in lines[index + 1:index + 12]:
                text = nxt.strip()
                if not text:
                    if chunk:
                        break
                    continue
                if text.startswith(("[", "##", "!", "**")):
                    break
                chunk.append(text)
            bio = " ".join(chunk).strip()
            break
    links = _social_links(
        re.findall(r"\[[^\]]*\]\((https?://[^)\s]+)\)",
                 _picmany_before_sections(body)),
        skip_hosts=("instagram.com", "instagr.am", "facebook.com",
                    "fb.com", "picmany.com", "threads.com", "threads.net"))
    emails = _social_emails(bio)
    verified = "Instagram shows the account as verified" in str(body or "")
    private = bool(re.search(r"\bprivate account\b|\baccount is private\b",
                             str(body or ""), re.I))
    if not any((name, bio, stats["followers"], stats["posts"], links, emails)):
        return {}
    return {
        "username": handle,
        "name": name or handle,
        "full_name": name,
        "bio": bio[:300],
        "links": links[:6],
        "emails": emails,
        "followers": stats["followers"],
        "following": stats["following"],
        "posts": stats["posts"],
        "verified": verified,
        "private": private,
        "category": "",
        "avatar": "",
        "id": "",
    }


def parse_picmany_profile(body: str, username: str = "") -> dict:
    """Public Instagram profile from PicMany, as HTML or Markdown."""
    body = str(body or "")
    if not body:
        return {}
    wanted = str(username or "").strip().lstrip("@")
    low = body[:4000].lower()
    if any(marker in low for marker in (
            "temporarily unavailable", "profile not found",
            "couldn't find @", "could not be loaded",
            "instagram did not answer", "service unavailable", "page not found")):
        return {}
    if "<html" not in low and "<h1" not in low and "<body" not in low:
        return _parse_picmany_markdown(body, wanted)
    node: dict = {}
    for item in _jsonld_objects(body):
        graph = item.get("@graph") if isinstance(item.get("@graph"), list) \
            else [item]
        for row in graph:
            if not isinstance(row, dict):
                continue
            kind = row.get("@type")
            kinds = kind if isinstance(kind, list) else [kind]
            if "Person" in kinds:
                node = row
                break
        if node:
            break
    signals = parse_signals(body)
    name = str(node.get("name") or "").strip()
    handle = str(node.get("alternateName") or "").strip().lstrip("@")
    if not handle or not name:
        fragment = re.search(
            r'<h1[^>]*>.*?<span[^>]*dir=["\']auto["\'][^>]*>(.*?)</span>'
            r'\s*<span[^>]*h1-handle[^>]*>@([A-Za-z0-9._]+)', body, re.S)
        if fragment:
            name = name or strip_tags(fragment.group(1))
            handle = handle or fragment.group(2)
    if not handle:
        title = (signals.meta.get("og:title") or signals.title or "").strip()
        match = re.match(r"^(.+?)\s*\(@([A-Za-z0-9._]+)\)", title)
        if match:
            name = name or match.group(1).strip()
            handle = match.group(2)
    if not handle or not INSTAGRAM_HANDLE_RE.fullmatch(handle):
        return {}
    if wanted and handle.lower() != wanted.lower():
        return {}
    bio = str(node.get("description") or "").strip()
    ident = node.get("identifier")
    user_id = str(ident.get("value") or "").strip() \
        if isinstance(ident, dict) else ""
    avatar = str(node.get("image") or "").strip()
    links = _picmany_bio_links(body)
    if not links:
        were = node.get("sameAs")
        links = _social_links(
            were if isinstance(were, list) else [],
            skip_hosts=("instagram.com", "instagr.am", "facebook.com",
                        "fb.com", "picmany.com", "threads.com",
                        "threads.net"))
    stats = {"posts": "", "followers": "", "following": ""}
    for value, label in re.findall(
            r'<b[^>]*title="([^"]+)"[^>]*>[^<]*</b>\s*<span>\s*'
            r'(Posts|Followers|Following)\s*</span>', body, re.I):
        stats[label.lower()] = _picmany_count(html.unescape(value))
    desc_meta = (signals.meta.get("og:description")
                 or signals.meta.get("description") or "")
    if not stats["followers"]:
        found = re.search(r"([\d.,]+[KMB]?)\s+followers", desc_meta, re.I)
        if found:
            stats["followers"] = _picmany_count(found.group(1))
    if not stats["posts"]:
        found = re.search(r"([\d.,]+[KMB]?)\s+posts", desc_meta, re.I)
        if found:
            stats["posts"] = _picmany_count(found.group(1))
    if not bio and desc_meta:
        found = re.match(r"^.+?\(@[^)]+\)\s+on Instagram:\s*(.*)$",
                         desc_meta, re.S)
        if found:
            bio = re.split(r"\s+·\s+(?:[\d.,]+[KMB]?\s+followers|posts)",
                           found.group(1), maxsplit=1)[0].strip()
    if not name:
        name = handle
    emails = _social_emails(bio)
    verified = ('aria-label="Verified"' in body
                or "Instagram shows the account as verified" in body)
    private = bool(re.search(
        r"\bprivate account\b|\baccount is private\b",
        signals.visible or "", re.I))
    if not any((name, bio, stats["followers"], stats["posts"], links, emails)):
        return {}
    return {
        "username": handle,
        "name": name or handle,
        "full_name": name,
        "bio": bio[:300],
        "links": links[:6],
        "emails": emails,
        "followers": stats["followers"],
        "following": stats["following"],
        "posts": stats["posts"],
        "verified": verified,
        "private": private,
        "category": "",
        "avatar": avatar,
        "id": user_id,
    }


def _truescrape_social_payload(data: Any, platform: str) -> dict:
    """The profile object inside a TrueScrape free-tool response."""
    if not isinstance(data, dict) or data.get("success") is False:
        return {}
    payload = data.get("data")
    if not isinstance(payload, dict):
        return {}
    got = str(payload.get("platform") or "").strip().lower()
    if got and got != platform:
        return {}
    return payload


def parse_instagram_truescrape(data: Any, username: str = "") -> dict:
    """TrueScrape free-tool JSON for a public Instagram profile."""
    payload = _truescrape_social_payload(data, "instagram")
    if not payload:
        return {}
    handle = str(payload.get("handle") or payload.get("username")
                   or "").strip().lstrip("@")
    if not handle or not INSTAGRAM_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    full_name = str(payload.get("displayName") or payload.get("fullName")
                    or payload.get("full_name") or "").strip()
    bio = str(payload.get("bio") or payload.get("biography") or "").strip()
    raw_links = payload.get("externalLinks")
    if not isinstance(raw_links, list):
        raw_links = payload.get("externalUrls") or []
    links = _social_links(raw_links, skip_hosts=("instagram.com",
                                                 "instagr.am", "facebook.com"))
    emails = _social_emails(bio, payload.get("email"),
                            payload.get("publicEmail"),
                            payload.get("businessEmail"))
    followers = _social_count(payload.get("followerCount")
                              if payload.get("followerCount") is not None
                              else payload.get("followersCount"))
    following = _social_count(payload.get("followingCount")
                              if payload.get("followingCount") is not None
                              else payload.get("followsCount"))
    posts = _social_count(payload.get("postCount")
                          if payload.get("postCount") is not None
                          else payload.get("postsCount"))
    avatar = str(payload.get("avatarUrl")
                 or payload.get("profilePicUrl") or "")
    return {
        "username": handle,
        "name": full_name or handle,
        "full_name": full_name,
        "bio": bio[:300],
        "links": links[:6],
        "emails": emails,
        "followers": followers,
        "following": following,
        "posts": posts,
        "verified": bool(payload.get("verified")
                         or payload.get("is_verified")),
        "private": bool(payload.get("isPrivate")
                        or payload.get("is_private")),
        "category": str(payload.get("category")
                        or payload.get("businessCategoryName") or ""),
        "avatar": avatar,
        "id": str(payload.get("id") or ""),
    }


def parse_instagram_scrapier(data: Any, username: str = "") -> dict:
    """Public Scrapier tool JSON for an Instagram profile."""
    if not isinstance(data, dict) or data.get("ok") is False:
        return {}
    payload = data.get("data")
    if isinstance(payload, dict) and isinstance(payload.get("profile"), dict):
        payload = payload["profile"]
    if not isinstance(payload, dict):
        return {}
    handle = str(payload.get("username") or "").strip().lstrip("@")
    if not handle or not INSTAGRAM_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    full_name = str(payload.get("fullName")
                    or payload.get("full_name") or "").strip()
    bio = str(payload.get("biography") or payload.get("bio") or "").strip()
    raw_links: List[Any] = []
    for key in ("externalUrls", "bioLinks", "bio_links"):
        value = payload.get(key)
        if isinstance(value, list):
            raw_links.extend(value)
        elif isinstance(value, (str, dict)):
            raw_links.append(value)
    links = _social_links(raw_links, skip_hosts=("instagram.com",
                                                 "instagr.am", "facebook.com"))
    emails = _social_emails(bio, payload.get("businessEmail"),
                            payload.get("publicEmail"), payload.get("email"))
    followers = _social_count(payload.get("followersCount")
                              if payload.get("followersCount") is not None
                              else payload.get("follower_count"))
    following = _social_count(payload.get("followsCount")
                              if payload.get("followsCount") is not None
                              else payload.get("following_count"))
    posts = _social_count(payload.get("postsCount")
                          if payload.get("postsCount") is not None
                          else payload.get("media_count"))
    avatar = str(payload.get("profilePicUrl")
                 or payload.get("profile_pic_url") or "")
    return {
        "username": handle,
        "name": full_name or handle,
        "full_name": full_name,
        "bio": bio[:300],
        "links": links[:6],
        "emails": emails,
        "followers": followers,
        "following": following,
        "posts": posts,
        "verified": bool(payload.get("verified")
                         or payload.get("is_verified")),
        "private": bool(payload.get("private")
                        or payload.get("is_private")),
        "category": str(payload.get("businessCategoryName")
                        or payload.get("category") or ""),
        "avatar": avatar,
        "id": str(payload.get("id") or ""),
    }


async def instagram_lookup(session, username, stream, limiter=None):
    """Read a public Instagram profile from the web profile API or page."""
    handle = instagram_username(username)
    if not handle:
        return []
    data = await _json_page(
        session,
        "https://www.instagram.com/api/v1/users/web_profile_info/",
        headers=INSTAGRAM_HEADERS, params={"username": handle},
        limiter=limiter, timeout=15)
    info = parse_instagram_user(data, handle)
    confidence = 90 if info else 0
    used_fallback = ""
    if not info:
        page = await fetch_page(
            session, "GET",
            f"https://www.instagram.com/{quote(handle, safe='')}/",
            headers=INSTAGRAM_HEADERS, limiter=limiter, timeout=15)
        if not page.error and page.status == 200 and not bot_wall(
                page.body or "", getattr(page, "content_type", "")):
            info = parse_instagram_page(page.body or "", handle)
            if info:
                confidence = 86
    if not info:
        try:
            picmany_url = PICMANY_PROFILE_URL + quote(handle, safe="")
            jina = await fetch_page(
                session, "GET", JINA_READER_URL + picmany_url,
                headers=dict(HEADERS, **{"X-Return-Format": "html"}),
                limiter=limiter, timeout=35)
            if not jina.error and jina.status == 200:
                info = parse_picmany_profile(jina.body or "", handle)
                if info:
                    confidence = 82
                    used_fallback = "picmany"
        except Exception as exc:
            debug_log("instagram picmany fallback", exc)
    if not info:
        fallbacks = (
            ("truescrape", TRUESCRAPE_TOOL_URL, TRUESCRAPE_HEADERS,
             "https://truescrape.com/tools/instagram-profile-viewer",
             {"tool": "instagram-profile-viewer",
              "endpoint": "instagram.profile",
              "params": {"handle": handle}},
             parse_instagram_truescrape, 84),
            ("scrapier", SCRAPIER_IG_TOOL_URL, SCRAPIER_HEADERS,
             "https://scrapier.io/tools/instagram-profile-viewer",
             {"handle": handle}, parse_instagram_scrapier, 84),
        )
        for resolver, url, base_headers, referer, body, parser, score in (
                fallbacks):
            try:
                payload = await _post_json(
                    session, url, body,
                    headers=dict(base_headers, Referer=referer),
                    limiter=limiter, timeout=20)
                info = parser(payload, handle)
                if info:
                    confidence = score
                    used_fallback = resolver
                    break
            except Exception as exc:
                debug_log(f"instagram {resolver} fallback", exc)
    if not info:
        return []
    uname = info["username"]
    url = f"https://www.instagram.com/{quote(uname, safe='')}/"
    parts: List[str] = []
    if info.get("followers"):
        parts.append(f"followers={info['followers']}")
    if info.get("following"):
        parts.append(f"following={info['following']}")
    if info.get("posts"):
        parts.append(f"posts={info['posts']}")
    if info.get("bio"):
        parts.append("bio=" + _clip(info["bio"], 70))
    if info.get("emails"):
        parts.append("email=" + ", ".join(info["emails"][:2]))
    if info.get("links"):
        parts.append("link=" + str(info["links"][0])[:80])
    if info.get("private"):
        parts.append("private")
    extra = {
        "username": uname,
        "usernames": [uname],
        "name": info.get("name") or uname,
        "display_name": info.get("name") or "",
        "full_name": info.get("full_name") or "",
        "bio": info.get("bio") or "",
        "links": info.get("links") or [],
        "emails": info.get("emails") or [],
        "followers": info.get("followers") or "",
        "following": info.get("following") or "",
        "posts": info.get("posts") or "",
        "verified": bool(info.get("verified")),
        "private": bool(info.get("private")),
        "category": info.get("category") or "",
        "avatar": info.get("avatar") or "",
        "id": info.get("id") or "",
        "platform": "instagram",
        "profile_url": url,
    }
    if used_fallback:
        extra["resolver"] = used_fallback
    hit = Hit("instagram", "profile:social", info.get("name") or uname,
              detail="  ".join(parts) or "instagram profile", url=url,
              confidence=confidence, extra=extra)
    await stream.emit(hit)
    return [hit]


def twitter_username(value: Any) -> str:
    """A handle from an X/Twitter URL, @handle or plain username."""
    text = str(value or "").strip()
    low = text.lower()
    if "x.com" in low or "twitter.com" in low:
        raw = text if "://" in text else "https://" + text
        parsed = urlparse(raw)
        host = _platform_base_host(parsed.hostname or "")
        if host not in ("x.com", "twitter.com"):
            return ""
        parts = [part for part in parsed.path.split("/") if part]
        if not parts or parts[0].lower() in TWITTER_RESERVED \
                or parts[0].lower() in ("hashtag", "following", "followers"):
            return ""
        text = parts[0]
    text = text.strip().strip("/").lstrip("@")
    if not TWITTER_HANDLE_RE.fullmatch(text):
        return ""
    if text.lower() in TWITTER_RESERVED:
        return ""
    return text


def parse_fxtwitter(data: Any, username: str = "") -> dict:
    """Public FxTwitter JSON user object: name, bio, counts, links."""
    if not isinstance(data, dict):
        return {}
    user = data.get("user")
    if not isinstance(user, dict):
        user = data
    handle = str(user.get("screen_name") or user.get("username")
                 or user.get("screenname") or "").strip().lstrip("@")
    if not handle or not TWITTER_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    name = str(user.get("name") or "").strip()
    bio = str(user.get("description") or user.get("bio") or "").strip()
    website = str(user.get("website") or user.get("url") or "").strip()
    links = _social_links(website, extract_bio_urls(bio),
                          skip_hosts=("x.com", "twitter.com", "t.co"))
    emails = _social_emails(bio)
    followers = _social_count(user.get("followers")
                              if user.get("followers") is not None
                              else user.get("followers_count"))
    following = _social_count(user.get("following")
                              if user.get("following") is not None
                              else user.get("friends_count"))
    joined_raw = str(user.get("joined") or user.get("created_at")
                     or "").strip()
    joined = ""
    if joined_raw:
        found = re.search(r"(\d{4})-(\d{2})-(\d{2})", joined_raw)
        if found:
            joined = found.group(0)
        else:
            month_text = day_text = year_text = ""
            found = re.search(
                r"[A-Z][a-z]{2} ([A-Z][a-z]{2}) (\d{1,2}) "
                r"\d{2}:\d{2}:\d{2} [+-]\d{4} (\d{4})", joined_raw)
            if found:
                month_text, day_text, year_text = (
                    found.group(1), found.group(2), found.group(3))
            else:
                found = re.search(
                    r"([A-Z][a-z]{2}) (\d{1,2}),? (\d{4})", joined_raw)
                if found:
                    month_text, day_text, year_text = (
                        found.group(1), found.group(2), found.group(3))
            months = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5,
                      "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10,
                      "Nov": 11, "Dec": 12}
            if month_text[:3] in months:
                joined = "%s-%02d-%02d" % (
                    year_text, months[month_text[:3]], int(day_text))
    avatar = str(user.get("avatar_url")
                 or user.get("profile_image_url_https") or "")
    if not any((name, bio, links, followers)):
        return {}
    return {
        "username": handle,
        "name": name or handle,
        "bio": bio[:300],
        "location": str(user.get("location") or "").strip()[:80],
        "followers": followers,
        "following": following,
        "joined": joined,
        "verified": bool(user.get("verified")),
        "protected": bool(user.get("protected")),
        "links": links[:6],
        "emails": emails,
        "avatar": avatar,
        "id": str(user.get("id") or user.get("id_str") or ""),
    }


def parse_twitter_page(body: str, username: str = "") -> dict:
    """X profile page meta: display name, bio and counts."""
    signals = parse_signals(body)
    if signals.has_password:
        return {}
    title = (signals.meta.get("og:title") or signals.title or "").strip()
    desc = (signals.meta.get("og:description")
            or signals.meta.get("description") or "").strip()
    match = re.match(r"^(.+?)\s*\(@([A-Za-z0-9_]{1,15})\)", title)
    if not match:
        return {}
    name = match.group(1).strip()
    handle = match.group(2)
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    if not name or name.lower() in ("x", "twitter", "log in", "sign up"):
        return {}
    low_desc = desc.lower()
    bio = desc
    if low_desc.startswith("the latest tweets from") \
            or "log in to x" in low_desc or "sign up" in low_desc \
            or "don't miss what's happening" in low_desc:
        bio = ""
    links = _social_links(extract_bio_urls(desc),
                          skip_hosts=("x.com", "twitter.com", "t.co"))
    emails = _social_emails(bio)
    followers = following = ""
    found = re.search(r"([\d.,]+[KMB]?)\s+Followers", desc, re.I)
    if found:
        followers = found.group(1)
    found = re.search(r"([\d.,]+[KMB]?)\s+Following", desc, re.I)
    if found:
        following = found.group(1)
    return {
        "username": handle,
        "name": name,
        "bio": bio[:300],
        "location": "",
        "followers": followers,
        "following": following,
        "joined": "",
        "verified": False,
        "protected": False,
        "links": links[:6],
        "emails": emails,
        "avatar": signals.meta.get("og:image", ""),
        "id": "",
    }


async def twitter_lookup(session, username, stream, limiter=None):
    """Read a public X profile through FxTwitter JSON or the page meta."""
    handle = twitter_username(username)
    if not handle:
        return []
    data = await _json_page(
        session, f"https://api.fxtwitter.com/{quote(handle, safe='')}",
        limiter=limiter, timeout=15)
    info = parse_fxtwitter(data, handle)
    confidence = 90 if info else 0
    if not info:
        page = await fetch_page(
            session, "GET", f"https://x.com/{quote(handle, safe='')}",
            limiter=limiter, timeout=15)
        if not page.error and page.status == 200 and not bot_wall(
                page.body or "", getattr(page, "content_type", "")):
            info = parse_twitter_page(page.body or "", handle)
            if info:
                confidence = 84
    if not info:
        return []
    uname = info["username"]
    url = f"https://x.com/{quote(uname, safe='')}"
    parts: List[str] = []
    if info.get("followers"):
        parts.append(f"followers={info['followers']}")
    if info.get("following"):
        parts.append(f"following={info['following']}")
    if info.get("location"):
        parts.append("place=" + _clip(info["location"], 40))
    if info.get("bio"):
        parts.append("bio=" + _clip(info["bio"], 70))
    if info.get("links"):
        parts.append("link=" + str(info["links"][0])[:80])
    if info.get("emails"):
        parts.append("email=" + ", ".join(info["emails"][:2]))
    extra = {
        "username": uname,
        "usernames": [uname],
        "login": uname,
        "name": info.get("name") or uname,
        "display_name": info.get("name") or "",
        "bio": info.get("bio") or "",
        "location": info.get("location") or "",
        "followers": info.get("followers") or "",
        "following": info.get("following") or "",
        "joined": info.get("joined") or "",
        "verified": bool(info.get("verified")),
        "protected": bool(info.get("protected")),
        "links": info.get("links") or [],
        "emails": info.get("emails") or [],
        "avatar": info.get("avatar") or "",
        "id": info.get("id") or "",
        "platform": "twitter",
        "profile_url": url,
    }
    hit = Hit("twitter", "profile:social", info.get("name") or uname,
              detail="  ".join(parts) or "x profile", url=url,
              confidence=confidence, extra=extra)
    await stream.emit(hit)
    return [hit]


def facebook_username(value: Any) -> str:
    """A username or numeric profile id from a Facebook URL or handle."""
    text = str(value or "").strip()
    low = text.lower()
    if "facebook.com" in low or "fb.com" in low:
        raw = text if "://" in text else "https://" + text
        parsed = urlparse(raw)
        host = _platform_base_host(parsed.hostname or "")
        if host != "facebook.com":
            return ""
        parts = [part for part in parsed.path.split("/") if part]
        first = parts[0].lower() if parts else ""
        if first == "profile.php":
            found = re.search(r"(?:^|&)id=(\d{5,})", parsed.query)
            return found.group(1) if found else ""
        if first == "people" and len(parts) >= 3 and parts[2].isdigit():
            return parts[2]
        if not parts or first in FACEBOOK_RESERVED:
            return ""
        text = parts[0]
    text = text.strip().strip("/").lstrip("@")
    if not FACEBOOK_HANDLE_RE.fullmatch(text):
        return ""
    if text.lower() in FACEBOOK_RESERVED or text.startswith(".") \
            or text.endswith(".") or ".." in text:
        return ""
    return text


def parse_facebook_page(body: str, username: str = "") -> dict:
    """Facebook public page meta: name, intro, followers and links."""
    signals = parse_signals(body)
    title = (signals.meta.get("og:title") or signals.title or "").strip()
    desc = (signals.meta.get("og:description")
            or signals.meta.get("description") or "").strip()
    canonical = (signals.meta.get("og:url")
                 or signals.meta.get("canonical") or "").strip()
    profile_id = ""
    for key in ("al:android:url", "al:ios:url", "al:iphone:url"):
        value = signals.meta.get(key, "")
        found = re.search(r"fb://(?:profile|page)/(\d+)", value)
        if found:
            profile_id = found.group(1)
            break
    if not profile_id:
        found = re.search(
            r'"(?:userID|profile_id|pageID|entity_id)"\s*:\s*"?(\d{5,})',
            body or "")
        if found:
            profile_id = found.group(1)
    if not profile_id and canonical:
        found = re.search(r"[?&]id=(\d{5,})", canonical)
        if found:
            profile_id = found.group(1)
    name = re.sub(r"\s*[|\-\u2013]\s*Facebook\s*$", "", title,
                  flags=re.I).strip()
    low_name = name.lower()
    if not name or low_name in ("facebook", "log in", "login", "sign up",
                                "redirecting...") \
            or "log in" in low_name or "log into" in low_name \
            or "sign up" in low_name or "content not found" in low_name \
            or "page not found" in low_name or "isn't available" in low_name \
            or "not available" in low_name:
        return {}
    handle = ""
    if canonical and "facebook.com" in canonical.lower():
        parsed = urlparse(canonical if "://" in canonical
                          else "https://" + canonical)
        parts = [part for part in parsed.path.split("/") if part]
        first = parts[0].lower() if parts else ""
        if parts and first not in ("profile.php", "people", "pages",
                                   "groups", "login.php"):
            handle = parts[0]
        if first == "people" and len(parts) >= 3 and parts[2].isdigit():
            profile_id = profile_id or parts[2]
        if not profile_id:
            found = re.search(r"(?:^|&)id=(\d{5,})", parsed.query)
            if found:
                profile_id = found.group(1)
    wanted = str(username or "").strip().lstrip("@")
    if wanted:
        want = wanted.lower()
        matched = bool(handle and handle.lower() == want)
        if profile_id and profile_id.lower() == want:
            matched = True
        if not matched and not canonical:
            if re.search(r'"username"\s*:\s*"' + re.escape(wanted) + r'"',
                         body or "", re.I) \
                    or ("facebook.com/" + want) in (body or "").lower():
                matched = True
        if not matched:
            return {}
    bio = desc
    low_desc = bio.lower()
    generic = ("join facebook", "log in", "log into", "sign up",
               "see posts, photos and more", "create an account",
               "facebook helps you", "connect with")
    if not bio or any(bit in low_desc for bit in generic):
        bio = ""
    bio = bio[:300]
    location = ""
    found = re.search(r"(?:Lives in|From)\s+([^.|\u00b7\n]+)", desc, re.I)
    if found:
        location = found.group(1).strip()[:80]
    followers = ""
    found = re.search(r"([\d.,]+[KMB]?)\s+followers", desc, re.I)
    if found:
        followers = found.group(1)
    links = _social_links(_json_string_field(body, "website"),
                          skip_hosts=("facebook.com", "fb.com", "fbcdn.net",
                                      "facebook.net"))
    emails = _social_emails(bio, desc if not generic else "")
    if not any((name, bio, followers, links, emails, profile_id)):
        return {}
    return {
        "username": handle or wanted or profile_id,
        "name": name,
        "bio": bio,
        "location": location,
        "followers": followers,
        "links": links[:6],
        "emails": emails,
        "avatar": signals.meta.get("og:image", ""),
        "id": profile_id,
    }


def _facebook_profile_url(handle: str) -> str:
    if str(handle).isdigit():
        return f"https://www.facebook.com/profile.php?id={handle}"
    return f"https://www.facebook.com/{quote(str(handle), safe='')}"


def _facebook_canonical_matches(wanted: str, uname: str, pid: str,
                                canonical: str) -> bool:
    """True when a fallback page belongs to the requested handle or id."""
    if not wanted:
        return True
    want = wanted.lower()
    if uname and uname.lower() == want:
        return True
    if pid and pid == wanted:
        return True
    if canonical:
        parsed = urlparse(canonical if "://" in canonical
                          else "https://" + canonical)
        host = _platform_base_host(parsed.hostname or "")
        if host == "facebook.com":
            parts = [part for part in parsed.path.split("/") if part]
            first = parts[0] if parts else ""
            if first.lower() == "profile.php":
                found = re.search(r"(?:^|&)id=(\d{5,})", parsed.query)
                if found and found.group(1) == wanted:
                    return True
            elif first.lower() == "people" and len(parts) >= 3 \
                    and parts[2] == wanted:
                return True
            elif first and first.lower() == want:
                return True
    return False


def parse_facebook_truescrape(data: Any, username: str = "") -> dict:
    """TrueScrape free-tool JSON for a public Facebook Page or profile."""
    page = _truescrape_social_payload(data, "facebook")
    if not page:
        return {}
    wanted = str(username or "").strip().lstrip("@")
    uname = str(page.get("handle") or page.get("username")
                or "").strip().lstrip("@")
    pid = str(page.get("id") or "").strip()
    canonical = str(page.get("url") or "").strip()
    if not _facebook_canonical_matches(wanted, uname, pid, canonical):
        return {}
    name = str(page.get("displayName") or page.get("name") or "").strip()
    low_name = name.lower()
    if not name or low_name in ("facebook", "log in", "login", "sign up") \
            or "log in" in low_name:
        return {}
    bio = str(page.get("bio") or page.get("intro")
              or page.get("description") or "").strip()[:300]
    low_bio = bio.lower()
    if any(bit in low_bio for bit in (
            "join facebook", "log in", "log into", "sign up",
            "see posts, photos and more", "create an account",
            "facebook helps you", "connect with")):
        bio = ""
    raw_links = page.get("externalLinks")
    raw_links = list(raw_links) if isinstance(raw_links, list) else []
    websites = page.get("websites")
    if isinstance(websites, list):
        raw_links.extend(websites)
    elif isinstance(websites, str):
        raw_links.append(websites)
    site = str(page.get("website") or "").strip()
    if site:
        raw_links.append(site if "://" in site else "https://" + site)
    links = _social_links(raw_links, skip_hosts=("facebook.com", "fb.com",
                                                "fbcdn.net", "facebook.net"))
    emails = _social_emails(bio, page.get("email"))
    followers = _social_count(page.get("followerCount")
                              if page.get("followerCount") is not None
                              else page.get("followers"))
    handle = uname or (wanted if wanted and not wanted.isdigit() else "") or pid
    if not handle or not FACEBOOK_HANDLE_RE.fullmatch(handle):
        return {}
    return {
        "username": handle,
        "name": name,
        "bio": bio,
        "location": str(page.get("location") or page.get("address")
                        or "").strip()[:80],
        "followers": followers,
        "links": links[:6],
        "emails": emails,
        "avatar": str(page.get("avatarUrl") or page.get("avatar") or ""),
        "id": pid,
        "category": str(page.get("category") or ""),
    }


def parse_facebook_scrapier(data: Any, username: str = "") -> dict:
    """Public Scrapier page-viewer JSON for a Facebook Page or profile."""
    if not isinstance(data, dict) or data.get("ok") is False:
        return {}
    payload = data.get("data")
    if isinstance(payload, dict) and isinstance(payload.get("page"), dict):
        page = payload["page"]
    elif isinstance(payload, dict):
        page = payload
    elif isinstance(data.get("page"), dict):
        page = data["page"]
    else:
        return {}
    if not isinstance(page, dict):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    uname = str(page.get("username") or "").strip().lstrip("@")
    pid = str(page.get("id") or "").strip()
    canonical = str(page.get("url") or "").strip()
    if not _facebook_canonical_matches(wanted, uname, pid, canonical):
        return {}
    name = str(page.get("name") or "").strip()
    low_name = name.lower()
    if not name or low_name in ("facebook", "log in", "login", "sign up") \
            or "log in" in low_name:
        return {}
    bio = str(page.get("intro") or page.get("description") or "").strip()[:300]
    raw_links: List[Any] = []
    websites = page.get("websites")
    if isinstance(websites, list):
        raw_links.extend(websites)
    elif isinstance(websites, str):
        raw_links.append(websites)
    site = str(page.get("website") or "").strip()
    if site:
        raw_links.append(site if "://" in site else "https://" + site)
    links = _social_links(raw_links, skip_hosts=("facebook.com", "fb.com",
                                                "fbcdn.net", "facebook.net"))
    emails = _social_emails(bio, page.get("email"))
    followers = _social_count(page.get("followers")
                              if page.get("followers") is not None
                              else page.get("followers_count"))
    handle = uname or (wanted if wanted and not wanted.isdigit() else "") or pid
    if not handle or not FACEBOOK_HANDLE_RE.fullmatch(handle):
        return {}
    return {
        "username": handle,
        "name": name,
        "bio": bio,
        "location": str(page.get("address") or page.get("location")
                        or "").strip()[:80],
        "followers": followers,
        "links": links[:6],
        "emails": emails,
        "avatar": str(page.get("avatar") or page.get("profile_picture_url")
                      or ""),
        "id": pid,
        "category": str(page.get("category") or ""),
    }


def parse_facebook_oembed(data: Any, username: str = "") -> dict:
    """Official Facebook oEmbed page card: confirms the page and its name."""
    if not isinstance(data, dict):
        return {}
    if str(data.get("provider_name") or "").strip().lower() != "facebook" \
            and "facebook.com" not in str(data.get("provider_url") or ""):
        return {}
    raw = html.unescape(str(data.get("html") or ""))
    match = re.search(
        r'<a[^>]+href="(https?://(?:www\.|m\.)?facebook\.com/[^"]+)"'
        r'[^>]*>(.*?)</a>', raw, re.I | re.S)
    if match:
        link = html.unescape(match.group(1)).strip()
        name = strip_tags(match.group(2))
    else:
        link_match = re.search(
            r'(?:data-href|cite)="(https?://(?:www\.|m\.)?'
            r'facebook\.com/[^"]+)"', raw, re.I)
        if not link_match:
            return {}
        link = html.unescape(link_match.group(1)).strip()
        name = ""
    wanted = str(username or "").strip().lstrip("@")
    parsed = urlparse(link)
    if _platform_base_host(parsed.hostname or "") != "facebook.com":
        return {}
    parts = [part for part in parsed.path.split("/") if part]
    uname = ""
    pid = ""
    if parts and parts[0].lower() == "profile.php":
        found = re.search(r"(?:^|&)id=(\d{5,})", parsed.query)
        if found:
            pid = found.group(1)
    elif parts and parts[0].lower() not in (
            "people", "pages", "groups", "login.php", "sharer",
            "plugins"):
        uname = parts[0]
    elif parts and parts[0].lower() == "people" and len(parts) >= 3 \
            and parts[2].isdigit():
        pid = parts[2]
    if not _facebook_canonical_matches(wanted, uname, pid, link):
        return {}
    low_name = name.lower()
    if not name or low_name in ("facebook", "log in", "login", "sign up",
                                "redirecting...") \
            or "log in" in low_name or "log into" in low_name \
            or "sign up" in low_name:
        return {}
    handle = uname or pid or wanted
    if not handle:
        return {}
    return {
        "username": handle,
        "name": name[:120],
        "bio": "",
        "location": "",
        "followers": "",
        "links": [],
        "emails": [],
        "avatar": "",
        "id": pid,
        "category": "",
    }


async def facebook_lookup(session, username, stream, limiter=None):
    """Read a public Facebook page from the site or the mobile mirror."""
    handle = facebook_username(username)
    if not handle:
        return []
    encoded = quote(handle, safe="")
    urls = [
        _facebook_profile_url(handle),
        (f"https://m.facebook.com/profile.php?id={encoded}" if handle.isdigit()
         else f"https://m.facebook.com/{encoded}"),
    ]
    info: dict = {}
    confidence = 0
    used_fallback = ""
    for index, url in enumerate(urls):
        page = await fetch_page(session, "GET", url, headers=FACEBOOK_HEADERS,
                                limiter=limiter, timeout=15)
        if page.error or page.status != 200:
            continue
        final = page.final_url or url
        parsed = urlparse(final)
        host = _platform_base_host(parsed.hostname or "")
        path_low = (parsed.path or "").lower()
        if host != "facebook.com" or any(part in path_low for part in
                                         ("login", "checkpoint", "recover")):
            continue
        if bot_wall(page.body or "", getattr(page, "content_type", "")):
            continue
        info = parse_facebook_page(page.body or "", handle)
        if info:
            confidence = 88 if index == 0 else 84
            break
    if not info:
        page_url = _facebook_profile_url(handle)
        fallbacks = (
            ("truescrape", TRUESCRAPE_TOOL_URL, TRUESCRAPE_HEADERS,
             "https://truescrape.com/tools/facebook-profile-viewer",
             {"tool": "facebook-profile-viewer",
              "endpoint": "facebook.profile",
              "params": {"url": page_url}},
             parse_facebook_truescrape, 84),
            ("scrapier", SCRAPIER_FB_TOOL_URL, SCRAPIER_HEADERS,
             "https://scrapier.io/tools/facebook-profile-viewer",
             {"page": page_url}, parse_facebook_scrapier, 82),
        )
        for resolver, url, base_headers, referer, body, parser, score in (
                fallbacks):
            try:
                payload = await _post_json(
                    session, url, body,
                    headers=dict(base_headers, Referer=referer),
                    limiter=limiter, timeout=20)
                info = parser(payload, handle)
                if info:
                    confidence = score
                    used_fallback = resolver
                    break
            except Exception as exc:
                debug_log(f"facebook {resolver} fallback", exc)
    if not info:
        try:
            payload = await _json_page(
                session, "https://graph.facebook.com/v20.0/oembed_page",
                headers=HEADERS, limiter=limiter, timeout=15,
                params={"url": _facebook_profile_url(handle)})
            info = parse_facebook_oembed(payload, handle)
            if info:
                confidence = 78
                used_fallback = "oembed"
        except Exception as exc:
            debug_log("facebook oembed fallback", exc)
    if not info:
        return []
    uname = info.get("username") or handle
    url = _facebook_profile_url(uname)
    parts: List[str] = []
    if info.get("followers"):
        parts.append(f"followers={info['followers']}")
    if info.get("location"):
        parts.append("place=" + _clip(info["location"], 40))
    if info.get("bio"):
        parts.append("bio=" + _clip(info["bio"], 70))
    if info.get("links"):
        parts.append("link=" + str(info["links"][0])[:80])
    if info.get("emails"):
        parts.append("email=" + ", ".join(info["emails"][:2]))
    extra = {
        "username": uname,
        "usernames": ([uname] if USERNAME_RE.fullmatch(uname) else []),
        "name": info.get("name") or uname,
        "display_name": info.get("name") or "",
        "bio": info.get("bio") or "",
        "location": info.get("location") or "",
        "followers": info.get("followers") or "",
        "links": info.get("links") or [],
        "emails": info.get("emails") or [],
        "avatar": info.get("avatar") or "",
        "id": info.get("id") or "",
        "platform": "facebook",
        "profile_url": url,
    }
    if used_fallback:
        extra["resolver"] = used_fallback
    hit = Hit("facebook", "profile:social", info.get("name") or uname,
              detail="  ".join(parts) or "facebook profile", url=url,
              confidence=confidence, extra=extra)
    await stream.emit(hit)
    return [hit]


async def discord_lookup(session, value, stream, limiter=None):
    """Read a Discord profile (and its visible links) from a user id or URL."""
    text = str(value or "").strip()
    did = ""
    low = text.lower()
    if text.startswith(("http://", "https://")) or "discord.com/" in low \
            or "discordapp.com/" in low:
        did = _discord_from_url(text if "://" in text else "https://" + text)
    elif SNOWFLAKE_RE.fullmatch(text):
        did = text
    if not did:
        return []
    hits: List[Hit] = []
    if discord_token():
        try:
            hits.extend(await discord_profile_full(session, did, stream,
                                                   scope=""))
        except Exception as exc:
            debug_log("discord lookup profile", exc)
        hits = [hit for hit in hits
                if isinstance(hit, Hit) and hit.source != "snowflake"]
    public_user: dict = {}
    if not any(hit.source in ("discord-profile", "discord-lookup")
               for hit in hits):
        public_user, public_hits = await discord_public_lookup(
            session, did, stream, scope="")
        hits.extend(public_hits)
    if not any(hit.source == "discord-connection" for hit in hits):
        try:
            connections, link_hits = await discord_public_connections(
                session, did, stream)
        except Exception as exc:
            debug_log("discord lookup connections", exc)
            connections, link_hits = [], []
        hits.extend(link_hits)
        for conn in connections if isinstance(connections, list) else []:
            if not isinstance(conn, dict):
                continue
            try:
                found = await _lookup_connection(
                    session, conn.get("type"), conn.get("name"),
                    conn.get("id"), stream)
            except Exception as exc:
                debug_log("discord connection", exc)
                continue
            hits.extend(_tag_connection_results(
                found, conn.get("type"), conn.get("name"),
                _as_bool(conn.get("verified"))))
    current = ""
    for hit in hits:
        if hit.source in ("discord-profile", "discord-lookup"):
            current = str((hit.extra or {}).get("username") or "")
            break
    try:
        hits.extend(await discord_username_history(
            session, did, stream, current=current))
    except Exception as exc:
        debug_log("discord lookup history", exc)
    guild_user = public_user if discord_primary_guild(public_user) else None
    if guild_user is None:
        for hit in hits:
            if isinstance(hit.extra, dict) and (
                    isinstance(hit.extra.get("clan"), dict)
                    or isinstance(hit.extra.get("primary_guild"), dict)):
                guild_user = {"clan": hit.extra.get("clan")
                              or hit.extra.get("primary_guild")}
                break
    if guild_user:
        try:
            hits.extend(await discord_public_guild(
                session, guild_user, did, stream))
        except Exception as exc:
            debug_log("discord lookup guild", exc)
    return dedupe_hits(hit for hit in hits if isinstance(hit, Hit))


def parse_riot_connection(name, cid="") -> dict:
    """Split a Discord Riot/League connection name into game name and tag."""
    raw = str(name or "").strip()
    if "#" in raw:
        game, tag = raw.rsplit("#", 1)
    else:
        game, tag = raw, ""
    game = game.strip()
    tag = tag.strip()
    out = {"game_name": game, "tag_line": tag,
           "riot_id": (game + "#" + tag) if game and tag else game,
           "puuid": str(cid or "").strip()}
    return out


async def riot_connection_lookup(session, ctype, name, cid, stream,
                                  limiter=None):
    """Public Riot ID from a Discord connection. Uses RIOT_API_KEY if set."""
    info = parse_riot_connection(name, cid)
    game, tag = info["game_name"], info["tag_line"]
    key = api_key("riot")
    if not key and game and tag:
        _skip_module(stream, "riot-api",
                     "no key (RIOT_API_KEY not set)")
    if key and game and tag:
        regions = []
        for region in (os.environ.get("RIOT_REGION", "europe"),
                       "europe", "americas", "asia"):
            region = str(region or "").strip().lower()
            if region and region not in regions:
                regions.append(region)
        for region in regions:
            data = await _json_page(
                session,
                f"https://{region}.api.riotgames.com/riot/account/v1/"
                f"accounts/by-riot-id/{quote(game, safe='')}/"
                f"{quote(tag, safe='')}",
                headers={**HEADERS, "X-Riot-Token": key},
                limiter=limiter, timeout=15)
            if not isinstance(data, dict) or not data.get("puuid"):
                continue
            gname = str(data.get("gameName") or game).strip()
            tline = str(data.get("tagLine") or tag).strip()
            puuid = str(data.get("puuid") or "").strip()
            extra = {"type": ctype, "name": name, "id": cid,
                     "riot_id": (gname + "#" + tline
                                 if gname and tline else gname),
                     "game_name": gname, "tag_line": tline,
                     "riot_puuid": puuid, "display_name": gname,
                     "links": []}
            handle = _clean_handle(gname)
            if handle:
                extra["username"] = handle
                extra["usernames"] = [handle]
            hit = Hit("riot", "profile:gaming",
                      (gname + "#" + tline) if gname and tline else gname,
                      detail=(f"riot_id={extra['riot_id']}  "
                              f"puuid={puuid[:12]}"),
                      confidence=88, extra=extra)
            await stream.emit(hit)
            return [hit]
    link = connection_url(ctype, name, cid)
    extra = {"type": ctype, "name": name, "id": cid,
             "riot_id": info["riot_id"], "game_name": game,
             "tag_line": tag, "connection_id": info["puuid"],
             "display_name": game, "links": [link] if link else []}
    handle = _clean_handle(game)
    if handle:
        extra["username"] = handle
        extra["usernames"] = [handle]
    hit = Hit("discord-link", "social", f"{ctype}: {name}",
              detail=f"linked via discord  riot_id={info['riot_id']}  id={cid}",
              url=link, confidence=80, extra=extra)
    await stream.emit(hit)
    return [hit]


async def _lookup_connection(session, ctype, name, cid, stream,
                              limiter=None):
    hits = []
    tl = (ctype or "").lower()
    if tl == "github":
        hits.extend(await github_full(session, name, stream))
        try:
            # GitHub publish commit emails, GPG emails and social links here.
            hits.extend(await github_identity(session, name, stream))
        except Exception as exc:
            debug_log("discord github identity", exc)
    elif tl == "steam":
        hits.extend(await steam_lookup(session, cid or name, stream))
    elif tl == "reddit":
        hits.extend(await reddit_full(session, name, stream))
    elif tl == "roblox":
        hits.extend(await roblox_any(session, cid or name, stream))
    elif tl == "spotify":
        # The connection name is the display name; the id is the profile id.
        hits.extend(await spotify_lookup(session, cid or name, stream))
    elif tl == "youtube":
        # Prefer the stable channel id; the connection name is a display name.
        target = str(cid or "").strip()
        if not target.startswith("UC"):
            target = name
        hits.extend(await youtube_about(session, target, stream))
    elif tl in ("twitter", "x"):
        handle = twitter_username(name)
        if not handle:
            return hits
        try:
            hits.extend(await twitter_lookup(session, handle, stream))
        except Exception as exc:
            debug_log("discord twitter lookup", exc)
        if not hits:
            h = Hit("discord-link", "social", f"twitter: @{handle}",
                    detail="linked via discord",
                    url=f"https://twitter.com/{handle}", confidence=85)
            await stream.emit(h)
            hits.append(h)
    elif tl == "instagram":
        handle = instagram_username(name)
        if not handle:
            return hits
        try:
            hits.extend(await instagram_lookup(session, handle, stream))
        except Exception as exc:
            debug_log("discord instagram lookup", exc)
        if not hits:
            link = connection_url(ctype, name, cid)
            h = Hit("discord-link", "social", f"{ctype}: {name}",
                    detail=f"linked via discord  id={cid}", url=link,
                    confidence=80,
                    extra={"type": ctype, "name": name,
                           "links": [link] if link else []})
            await stream.emit(h)
            hits.append(h)
    elif tl == "facebook":
        handle = facebook_username(name) or facebook_username(cid)
        if not handle:
            return hits
        try:
            hits.extend(await facebook_lookup(session, handle, stream))
        except Exception as exc:
            debug_log("discord facebook lookup", exc)
        if not hits:
            link = connection_url(ctype, name, cid)
            h = Hit("discord-link", "social", f"{ctype}: {name}",
                    detail=f"linked via discord  id={cid}", url=link,
                    confidence=80,
                    extra={"type": ctype, "name": name,
                           "links": [link] if link else []})
            await stream.emit(h)
            hits.append(h)
    elif tl == "twitch":
        handle = str(name or "").strip().lstrip("@")
        if not handle or not USERNAME_RE.fullmatch(handle):
            return hits
        try:
            hits.extend(await twitch_full(session, handle, stream))
        except Exception as exc:
            debug_log("discord twitch lookup", exc)
        if not hits:
            h = Hit("discord-link", "social", f"twitch: {handle}",
                    detail="linked via discord",
                    url=f"https://twitch.tv/{handle}", confidence=85,
                    extra={"type": ctype, "name": handle,
                           "links": [f"https://twitch.tv/{handle}"]})
            await stream.emit(h)
            hits.append(h)
    elif tl == "bluesky":
        handle = str(name or "").strip().lstrip("@")
        if not handle or not USERNAME_RE.fullmatch(handle):
            return hits
        probe = (handle[:-len(".bsky.social")]
                 if handle.lower().endswith(".bsky.social") else handle)
        try:
            if probe and USERNAME_RE.fullmatch(probe):
                hits.extend(await bluesky(session, probe, stream,
                                          limiter=limiter))
        except Exception as exc:
            debug_log("discord bluesky lookup", exc)
        if not hits:
            link = connection_url(ctype, handle, cid)
            if not link:
                return hits
            h = Hit("discord-link", "social", f"bluesky: {handle}",
                    detail="linked via discord", url=link, confidence=85,
                    extra={"type": ctype, "name": handle,
                           "links": [link] if link else []})
            await stream.emit(h)
            hits.append(h)
    elif tl == "tiktok":
        handle = str(name or "").strip().lstrip("@")
        if not handle or not USERNAME_RE.fullmatch(handle):
            return hits
        try:
            hits.extend(await tiktok_lookup(session, handle, stream,
                                            limiter=limiter))
        except Exception as exc:
            debug_log("discord tiktok lookup", exc)
        if not hits:
            link = connection_url(ctype, handle, cid)
            h = Hit("discord-link", "social", f"tiktok: {handle}",
                    detail=f"linked via discord  id={cid}", url=link,
                    confidence=80,
                    extra={"type": ctype, "name": handle,
                           "links": [link] if link else []})
            await stream.emit(h)
            hits.append(h)
    elif tl in ("leagueoflegends", "riot"):
        hits.extend(await riot_connection_lookup(
            session, ctype, name, cid, stream, limiter))
    elif tl in ("xbox", "playstation", "battlenet", "epicgames",
                "crunchyroll"):
        link = connection_url(ctype, name, cid)
        h = Hit("discord-link", "social", f"{ctype}: {name}",
                detail=f"linked via discord  id={cid}", url=link,
                confidence=80,
                extra={"type": ctype, "name": name,
                       "links": [link] if link else []})
        await stream.emit(h)
        hits.append(h)
    else:
        # A domain connection or an unknown service is still a public page.
        # Read it instead of dropping the clue.
        link = connection_url(ctype, name, cid)
        if link:
            h = Hit("discord-link", "social", f"{ctype}: {name}",
                    detail="linked via discord", url=link, confidence=85,
                    extra={"type": ctype, "name": name, "links": [link]})
            await stream.emit(h)
            hits.append(h)
            if tl == "domain" or _is_bio_host(_host_of(link)) \
                    or tl not in DISCORD_HANDLED_TYPES:
                linked = await bio_link_lookup(session, link, stream)
                for hit in linked:
                    if not hit.via:
                        hit.via = f"discord connection {ctype}: {name}"
                    hit.scope = "linked"
                hits.extend(linked)
    return hits


def snowflake_created(user_id: str) -> Optional[datetime]:
    try:
        stamp = (int(user_id) >> 22) + 1420070400000
        return datetime.fromtimestamp(stamp / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


DISCORD_CONNECTION_URLS = {
    "github": "https://github.com/{}",
    "twitter": "https://x.com/{}",
    "steam": "https://steamcommunity.com/profiles/{}",
    "youtube": "https://youtube.com/{}",
    "twitch": "https://twitch.tv/{}",
    "tiktok": "https://tiktok.com/@{}",
    "reddit": "https://reddit.com/user/{}",
    "facebook": "https://facebook.com/{}",
    "instagram": "https://instagram.com/{}",
    "bluesky": "https://bsky.app/profile/{}",
}
DISCORD_SEARCH_TYPES = {"github", "twitter", "tiktok", "twitch", "youtube",
                        "reddit", "instagram", "facebook"}
DISCORD_HANDLED_TYPES = {"github", "steam", "reddit", "roblox", "spotify",
                         "youtube", "twitter", "x", "twitch", "xbox",
                         "playstation", "battlenet", "epicgames",
                         "facebook", "tiktok", "instagram", "crunchyroll",
                         "leagueoflegends", "bluesky"}


def _connection_web_url(value: str) -> str:
    """A domain or URL from a Discord connection, or empty."""
    text = str(value or "").strip().strip("\"'")
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        return text if _is_http_url(text) else ""
    text = text.strip("/")
    if DOMAIN_RE.fullmatch(text.lower()) \
            or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[^\s]+", text):
        return "https://" + text
    return ""


def connection_url(ctype: str, name: str, cid: str = "") -> str:
    """The public profile page behind a linked Discord account."""
    kind = str(ctype or "").strip().lower()
    template = DISCORD_CONNECTION_URLS.get(kind)
    if not template:
        # Discord also exposes a "domain" connection for a verified site.
        # Some clients put the site in id, others in name.
        for candidate in (cid, name):
            link = _connection_web_url(candidate)
            if link:
                return link
        return ""
    value = str(name or "").strip().lstrip("@")
    if kind == "steam":
        value = str(cid or "").strip() or value
        if not re.fullmatch(r"\d{17,19}", value):
            value = ""
    if not value or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", value):
        return ""
    return template.format(value)


def discord_handles(hits: Iterable[Hit]) -> List[str]:
    """Names on a Discord account: current name, old names, connections."""
    items = [hit for hit in hits if isinstance(hit, Hit)]
    out: List[str] = []
    seen = set()

    def add(value: Any) -> None:
        name = str(value or "").strip()
        key = name.lower()
        if name and USERNAME_RE.fullmatch(name) and key not in seen:
            seen.add(key)
            out.append(name)

    for hit in items:
        if hit.source in ("discord-profile", "discord-lookup"):
            extra = hit.extra or {}
            add(extra.get("username") or hit.title)
    for hit in items:
        extra = hit.extra or {}
        if hit.source == "discord-history" \
                and extra.get("history_type") == "username":
            add(extra.get("username") or hit.title)
    for hit in items:
        if hit.source != "discord-connection":
            continue
        extra = hit.extra or {}
        kind = str(extra.get("type") or "").strip().lower()
        name = str(extra.get("name") or "").strip().lstrip("@")
        if kind in DISCORD_SEARCH_TYPES:
            add(name)
    return out[:6]


def _tag_connection_results(hits, ctype, name, verified: bool) -> List[Hit]:
    """A verified Discord connection is a linked record; others are leads."""
    out: List[Hit] = []
    label = f"discord connection {ctype}: {name}"
    for hit in hits if isinstance(hits, list) else []:
        if not isinstance(hit, Hit):
            continue
        if not hit.via:
            hit.via = label
        if verified:
            if not hit.scope:
                hit.scope = "linked"
        else:
            if hit.scope != "target":
                hit.scope = "handle"
            hit.extra = dict(hit.extra or {})
            hit.extra["weak_link"] = True
        out.append(hit)
    return out


async def discord_profile_full(session, user_id, stream,
                               state: Optional[dict] = None,
                               scope: str = "target"):
    token = discord_token()
    if not token:
        return []
    hits = []
    headers = {"Authorization": token, "User-Agent": UA}

    created = snowflake_created(user_id)
    if created is not None:
        snow_hit = Hit("snowflake", "discord", "account created",
                       detail=created.strftime("%Y-%m-%d %H:%M:%S UTC"),
                       confidence=100,
                       extra={"iso": created.isoformat(),
                              "age_days": (datetime.now(timezone.utc)
                                           - created).days})
        await stream.emit(snow_hit)
        hits.append(snow_hit)

    profile = None
    for ep in (f"https://discord.com/api/v9/users/{user_id}/profile",
               f"https://discord.com/api/v10/users/{user_id}/profile"):
        try:
            async with session.get(ep, headers=headers, timeout=NORMAL) as r:
                if r.status == 200:
                    profile = await r.json()
                    break
                if r.status == 401:
                    stream.note("! discord token invalid", "33")
                    return hits
                if r.status == 429:
                    await asyncio.sleep(2)
        except NET_PARSE_ERRORS as exc:
            debug_log("discord profile", exc)
            continue
    if not isinstance(profile, dict) or not profile:
        return hits

    raw_user = profile.get("user")
    user = raw_user if isinstance(raw_user, dict) else {}
    uname = str(user.get("username") or user_id or "")
    gname = str(user.get("global_name") or "")
    user_profile = profile.get("user_profile")
    if not isinstance(user_profile, dict):
        user_profile = {}
    bio = str(user_profile.get("bio") or "")
    pronouns = str(user_profile.get("pronouns") or "")
    raw_badges = profile.get("badges")
    badges = []
    if isinstance(raw_badges, list):
        for badge in raw_badges:
            if not isinstance(badge, dict):
                continue
            description = str(badge.get("description") or "").strip()
            if description:
                badges.append(description)
    raw_guilds = profile.get("mutual_guilds")
    mutual_guilds = raw_guilds if isinstance(raw_guilds, list) else []
    parts = [f"global_name={gname}" if gname else "",
             f"bio={bio[:60]}" if bio else "",
             f"pronouns={pronouns}" if pronouns else "",
             f"badges={', '.join(badges[:4])}" if badges else ""]
    hit = Hit("discord-profile", "discord", uname,
              detail="  ".join(part for part in parts if part)
              or "discord profile",
              url=f"https://discord.com/users/{user_id}",
              confidence=95, scope=scope,
              extra={"id": user_id, "username": uname,
                     "usernames": [uname] if USERNAME_RE.fullmatch(uname)
                     else [], "global_name": gname, "bio": bio,
                     "links": extract_bio_urls(bio),
                     "pronouns": pronouns, "badges": badges,
                     "premium_since": profile.get("premium_since"),
                     "mutual_guilds": len(mutual_guilds),
                     "mutual_friends": profile.get("mutual_friends_count"),
                     "avatar_decoration": bool(
                         user.get("avatar_decoration_data"))})
    await stream.emit(hit)
    hits.append(hit)

    raw_connections = profile.get("connected_accounts")
    connections = ([conn for conn in raw_connections
                    if isinstance(conn, dict)]
                   if isinstance(raw_connections, list) else [])
    if state is not None:
        state["profile"] = profile
        state["user"] = user
        state["connections"] = connections
    for conn in connections:
        ctype = conn.get("type", "?")
        name = conn.get("name", "?")
        verified = _as_bool(conn.get("verified", False))
        link = connection_url(ctype, name, str(conn.get("id") or ""))
        hit2 = Hit("discord-connection", "connection", f"{ctype}: {name}",
                   detail=f"verified={verified}  id={conn.get('id', '?')}",
                   url=link, confidence=95 if verified else 85,
                   scope="linked" if verified else "handle",
                   extra={"type": ctype, "name": name,
                          "id": conn.get("id"), "verified": verified,
                          "weak_link": not verified,
                          "links": [link] if link else []})
        await stream.emit(hit2)
        hits.append(hit2)

    for conn in connections:
        try:
            found = await _lookup_connection(
                session, conn.get("type"), conn.get("name"),
                conn.get("id"), stream)
        except Exception as exc:
            debug_log("discord connection", exc)
            continue
        hits.extend(_tag_connection_results(
            found, conn.get("type"), conn.get("name"),
            _as_bool(conn.get("verified", False))))

    seen = set()
    out = []
    for hit in hits:
        key = (hit.source, hit.title)
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
    return out


async def discord_username_search(session, username, stream):
    token = discord_token()
    if not token:
        return []
    headers = {"Authorization": token, "User-Agent": UA}
    try:
        async with session.get("https://discord.com/api/v10/users/@me/guilds",
                               headers=headers, timeout=NORMAL) as r:
            if r.status != 200:
                return []
            guilds = await r.json()
    except NET_PARSE_ERRORS:
        return []
    if not isinstance(guilds, list):
        return []
    needle = str(username or "").strip().lower()
    for guild in guilds[:50]:
        if not isinstance(guild, dict) or not guild.get("id"):
            continue
        try:
            async with session.get(
                    f"https://discord.com/api/v10/guilds/{guild['id']}/members/search",
                    params={"query": username, "limit": 10},
                    headers=headers, timeout=FAST) as r:
                if r.status == 429:
                    await asyncio.sleep(float(r.headers.get("Retry-After", 2)))
                    continue
                if r.status != 200:
                    continue
                members = await r.json()
        except NET_PARSE_ERRORS:
            continue
        if not isinstance(members, list):
            continue
        for member in members:
            if not isinstance(member, dict):
                continue
            user = member.get("user")
            if not isinstance(user, dict):
                continue
            uname = user.get("username")
            if not isinstance(uname, str) or uname.lower() != needle:
                continue
            user_id = user.get("id")
            if not user_id:
                continue
            state: dict = {}
            found = await discord_profile_full(
                session, user_id, stream, state)
            found.extend(await discord_risk_pass(
                session, user_id, state.get("user") or user,
                state.get("connections") or [],
                snowflake_created(user_id), stream))
            return found
    return []

def discord_risk_flags(user: dict, connections: List[dict],
                       created: Optional[datetime]) -> List[Tuple[str, int, str]]:
    """Public risk signals. Each tuple is (name, weight, detail)."""
    flags: List[Tuple[str, int, str]] = []
    if not isinstance(user, dict):
        user = {}
    if not isinstance(connections, list):
        connections = []
    unverified = [c for c in connections
                  if isinstance(c, dict)
                  and not _as_bool(c.get("verified"))]
    if unverified:
        flags.append(("unverified-links", min(20, 5 * len(unverified)),
                      f"{len(unverified)} connected account(s) not verified"))
    if not user:
        # The profile is missing: unknown avatar or display name must not be
        # reported as a fact. Only connection evidence is known.
        return flags
    if created is not None:
        age_days = max(0, (datetime.now(timezone.utc) - created).days)
        if age_days < 30:
            flags.append(("new-account", 25, f"account is {age_days} days old"))
        elif age_days < 180:
            flags.append(("young-account", 10,
                          f"account is {age_days} days old"))
    if user.get("bot"):
        flags.append(("bot-account", 15, "account is a bot"))
    if "avatar" in user and not user.get("vaultcord") \
            and not user.get("avatar"):
        # The VaultCord fallback has no avatar field; unknown is not default.
        flags.append(("default-avatar", 10, "no custom avatar"))
    if not user.get("global_name"):
        flags.append(("no-display-name", 5, "no global display name"))
    if not connections:
        flags.append(("no-links", 5, "no connected accounts visible"))
    return flags


def _vaultcord_current_user(data: Any, user_id: str) -> dict:
    """Read the current Discord name and display name from VaultCord history."""
    if not isinstance(data, dict) or not data.get("success"):
        return {}

    def current_name(rows: Any) -> str:
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict) or not _as_bool(row.get("current")):
                continue
            name = str(row.get("username") or "").strip()
            if name:
                return name
        return ""

    username = current_name(data.get("history"))
    if not username or not USERNAME_RE.fullmatch(username):
        return {}
    display = current_name(data.get("display_name_history"))
    return {"id": str(user_id), "username": username,
            "global_name": display if display and display != username else "",
            "vaultcord": True}


async def discord_vaultcord_lookup(session, user_id, stream,
                                   scope: str = "target") -> Tuple[dict, List[Hit]]:
    """Current Discord name from VaultCord's public history endpoint."""
    did = str(user_id or "").strip()
    if not SNOWFLAKE_RE.fullmatch(did) or CFG.offline:
        return {}, []
    data = await _json_page(
        session,
        f"https://api.vaultcord.com/webhooks/username-history/{did}",
        headers={**HEADERS, "Accept": "application/json"}, timeout=15)
    user = _vaultcord_current_user(data, did)
    if not user:
        return {}, []
    username = str(user.get("username") or "")
    gname = str(user.get("global_name") or "")
    detail = "username from VaultCord public index"
    if gname:
        detail += f"  global_name={gname}"
    hit = Hit("discord-lookup", "discord", username,
              detail=detail, url=f"https://discord.com/users/{did}",
              confidence=88, scope=scope,
              extra={"id": did, "username": username,
                     "usernames": [username], "global_name": gname,
                     "bio": "", "links": [], "bot": False,
                     "created_at": None, "flags": None, "tag": None,
                     "clan": None, "avatar": None, "public_flags": None,
                     "public_source": "vaultcord"})
    await stream.emit(hit)
    return user, [hit]


async def discord_public_lookup(session, user_id, stream,
                                scope: str = "target") -> Tuple[dict, List[Hit]]:
    """Token-free public user lookup. japi.rest mirrors the public user."""
    url = f"https://japi.rest/discord/v1/user/{user_id}"
    data = await _json_page(session, url)
    user = data.get("data") if isinstance(data, dict) else None
    if not isinstance(user, dict) or not user.get("id") \
            or str(user.get("id")).strip() != str(user_id).strip():
        # japi.rest can return a cached rate-limit payload with no matching
        # id. VaultCord's public history still has the current username.
        return await discord_vaultcord_lookup(session, user_id, stream, scope)
    detail = "  ".join(part for part in (
        f"global_name={user.get('global_name')}" if user.get("global_name")
        else "",
        f"bot={bool(user.get('bot'))}" if user.get("bot") else "",
        f"created={str(user.get('createdAt') or '')[:10]}"
        if user.get("createdAt") else "",
        f"tag={user.get('tag')}" if user.get("tag") else "",
        f"badges={', '.join(map(str, user.get('public_flags_array') or []))}"
        if user.get("public_flags_array") else "",
    ) if part) or "public discord user"
    hit = Hit("discord-lookup", "discord", user.get("username", user_id),
              detail=detail, url=f"https://discord.com/users/{user_id}",
              confidence=90, scope=scope,
              extra={"id": user_id, "username": user.get("username"),
                     "usernames": ([str(user.get("username"))]
                                   if USERNAME_RE.fullmatch(
                                       str(user.get("username") or ""))
                                   else []),
                     "global_name": user.get("global_name"),
                     "bio": user.get("bio") or "",
                     "links": extract_bio_urls(str(user.get("bio") or "")),
                     "bot": bool(user.get("bot")),
                     "created_at": user.get("createdAt"),
                     "flags": user.get("public_flags_array"),
                     "tag": user.get("tag"),
                     "clan": user.get("clan"),
                     "avatar": user.get("avatar"),
                     "public_flags": user.get("public_flags")})
    await stream.emit(hit)
    return user, [hit]


async def discord_username_history(session, user_id, stream,
                                   current: str = ""):
    """Past Discord usernames and display names from VaultCord's history."""
    did = str(user_id or "").strip()
    if not SNOWFLAKE_RE.fullmatch(did) or CFG.offline:
        return []
    data = await _json_page(
        session,
        f"https://api.vaultcord.com/webhooks/username-history/{did}",
        headers={**HEADERS, "Accept": "application/json"}, timeout=15)
    if not isinstance(data, dict) or not data.get("success"):
        return []
    seen = {str(current or "").strip().lower()}
    hits: List[Hit] = []

    def history_hit(row: Any, kind: str) -> Optional[Hit]:
        if not isinstance(row, dict) or _as_bool(row.get("current")):
            return None
        name = str(row.get("username") or "").strip()
        if not name or len(name) > 64 or name.lower() in seen:
            return None
        if kind == "username" and not USERNAME_RE.fullmatch(name):
            return None
        seen.add(name.lower())
        changed = str(row.get("changed_at") or "").strip()[:10]
        last = str(row.get("last_seen") or "").strip()[:10]
        label = "username" if kind == "username" else "display name"
        parts = [f"previous discord {label}"]
        if changed:
            parts.append(f"changed={changed}")
        if last:
            parts.append(f"last_seen={last}")
        extra = {"discord_id": did, "history_type": kind,
                 "changed_at": str(row.get("changed_at") or ""),
                 "last_seen": str(row.get("last_seen") or ""),
                 "platform": "discord", "history_source": "vaultcord"}
        if kind == "username":
            extra["username"] = name
            extra["usernames"] = [name]
        else:
            extra["display_name"] = name
        return Hit("discord-history", "identity", name,
                   detail="  ".join(parts),
                   url=f"https://discord.com/users/{did}",
                   confidence=88 if kind == "username" else 82,
                   scope="target", extra=extra)

    for key, kind in (("history", "username"),
                      ("display_name_history", "display_name")):
        rows = data.get(key)
        for row in rows if isinstance(rows, list) else []:
            found = history_hit(row, kind)
            if found is not None:
                hits.append(found)
    for hit in hits:
        await stream.emit(hit)
    return hits


DISCORD_INVITE_RE = re.compile(
    r"discord(?:app)?\.(?:com/invite|gg)/([A-Za-z0-9-]{2,64})", re.I)


def discord_primary_guild(user: Any) -> dict:
    """The guild tag shown on a public Discord profile, if one is set."""
    if not isinstance(user, dict):
        return {}
    clan = user.get("clan")
    if not isinstance(clan, dict):
        clan = user.get("primary_guild")
    if not isinstance(clan, dict):
        return {}
    if clan.get("identity_enabled") is False:
        return {}
    guild_id = str(clan.get("identity_guild_id")
                   or clan.get("id") or "").strip()
    if not SNOWFLAKE_RE.fullmatch(guild_id):
        return {}
    tag = str(clan.get("tag") or "").strip()
    return {"id": guild_id, "tag": tag[:40]}


async def discord_public_guild(session, user, user_id, stream):
    """Resolve the guild badge on a profile with Discord's public widget
    and invite endpoints. The badge is profile data, not proof of membership."""
    guild = discord_primary_guild(user)
    if not guild or CFG.offline:
        return []
    guild_id = guild["id"]
    tag = guild["tag"]
    headers = {**HEADERS, "Accept": "application/json"}
    widget = await _json_page(
        session,
        f"https://discord.com/api/v10/guilds/{guild_id}/widget.json",
        headers=headers, timeout=15)
    name = ""
    invite = ""
    presence: Optional[int] = None
    if isinstance(widget, dict) and str(widget.get("id") or "") == guild_id:
        name = str(widget.get("name") or "").strip()
        raw_invite = str(widget.get("instant_invite") or "").strip()
        if DISCORD_INVITE_RE.search(raw_invite):
            invite = raw_invite
        raw_presence = widget.get("presence_count")
        try:
            if raw_presence is not None:
                presence = int(raw_presence)
        except (TypeError, ValueError):
            presence = None
    if not name:
        if not tag:
            return []
        hit = Hit("discord-guild", "community", f"guild {guild_id}",
                  detail=(f"profile guild tag={tag}  guild_id={guild_id}  "
                          "server info not public (widget off)"),
                  url=(f"https://discord.com/users/{user_id}"
                       if user_id else ""),
                  confidence=75, scope="target",
                  extra={"guild_id": guild_id, "clan_tag": tag,
                         "discord_id": user_id, "guild_widget": False,
                         "note": "guild tag on the profile; "
                                 "membership not proven"})
        await stream.emit(hit)
        return [hit]
    code = ""
    match = DISCORD_INVITE_RE.search(invite)
    if match:
        code = match.group(1)
    description = ""
    members: Optional[int] = None
    vanity = ""
    if code:
        data = await _json_page(
            session,
            "https://discord.com/api/v10/invites/"
            f"{quote(code, safe='')}?with_counts=true",
            headers=headers, timeout=15)
        if isinstance(data, dict):
            info = (data.get("guild")
                    if isinstance(data.get("guild"), dict) else {})
            if str(info.get("id") or "") == guild_id:
                name = str(info.get("name") or name).strip() or name
                description = str(info.get("description") or "").strip()[:160]
                vanity = str(info.get("vanity_url_code") or "").strip()
                invite = f"https://discord.com/invite/{code}"
                raw_members = data.get("approximate_member_count")
                if raw_members is not None:
                    try:
                        members = int(raw_members)
                    except (TypeError, ValueError):
                        members = None
                raw_online = data.get("approximate_presence_count")
                if raw_online is not None:
                    try:
                        presence = int(raw_online)
                    except (TypeError, ValueError):
                        pass
    parts = []
    if tag:
        parts.append(f"profile guild tag={tag}")
    parts.append(f"guild={_clip(name, 80)}")
    parts.append(f"guild_id={guild_id}")
    if members is not None:
        parts.append(f"members~{members}")
    if presence is not None:
        parts.append(f"online~{presence}")
    if invite:
        parts.append("invite=" + invite.replace("https://", ""))
    if vanity:
        parts.append(f"vanity=discord.gg/{vanity}")
    if description:
        parts.append("desc=" + _clip(description, 90))
    hit = Hit("discord-guild", "community", name,
              detail="  ".join(parts),
              url=invite or (f"https://discord.com/users/{user_id}"
                             if user_id else ""),
              confidence=82, scope="target",
              extra={"guild_id": guild_id, "guild_name": name,
                     "clan_tag": tag, "guild_invite": invite,
                     "vanity_url": vanity, "member_count": members,
                     "presence_count": presence,
                     "description": description, "discord_id": user_id,
                     "guild_widget": True,
                     "note": "public guild tag on this profile; "
                             "server data from Discord widget/invite, "
                             "not proof of identity"})
    await stream.emit(hit)
    return [hit]


async def discord_username_lookup(session, username, stream, limiter=None):
    """Exact Discord username -> user id from VaultCord's public index."""
    name = str(username or "").strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.]{2,32}", name) or CFG.offline:
        return []
    data = await _json_page(
        session,
        "https://api.vaultcord.com/webhooks/username-lookup/"
        + quote(name, safe=""),
        headers={**HEADERS, "Accept": "application/json"},
        limiter=limiter, timeout=15)
    if not isinstance(data, dict) or not data.get("success"):
        return []
    rows = data.get("matches")
    hits: List[Hit] = []
    seen_ids = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        did = str(row.get("id") or "").strip()
        matched = str(row.get("matched") or "").strip()
        current = str(row.get("current_username") or "").strip()
        if not SNOWFLAKE_RE.fullmatch(did) or did in seen_ids:
            continue
        if matched.lower() != name.lower():
            continue
        is_current = _as_bool(row.get("is_current"))
        last = str(row.get("last_seen") or "").strip()[:10]
        display = current or matched or did
        parts = [f"discord_id={did}", f"matched={matched}"]
        if current and current.lower() != matched.lower():
            parts.append(f"current={current}")
        if not is_current:
            parts.append("old username match")
        if last:
            parts.append(f"last_seen={last}")
        parts.append("username match, not proof")
        extra = {"discord_id": did, "discord_user_id": did,
                 "matched_username": matched,
                 "current_username": current,
                 "is_current": is_current,
                 "last_seen": str(row.get("last_seen") or "")}
        handle_value = current or matched
        if re.fullmatch(r"[A-Za-z0-9_.]{2,32}", handle_value):
            extra["username"] = handle_value
            extra["usernames"] = [handle_value]
        hit = Hit("discord-user", "discord", display,
                  detail="  ".join(parts),
                  url=f"https://discord.com/users/{did}",
                  confidence=88 if is_current else 80, scope="handle",
                  extra=extra)
        seen_ids.add(did)
        await stream.emit(hit)
        hits.append(hit)
        if len(hits) >= 3:
            break
    return hits


def _without_self_discord_name(hits, target_id: str) -> List[Hit]:
    """Drop a Discord username hit that points back to the target id."""
    target = str(target_id or "").strip()
    out: List[Hit] = []
    for hit in hits or []:
        if hit.source == "discord-user":
            extra = hit.extra or {}
            did = str(extra.get("discord_id")
                      or extra.get("discord_user_id") or "").strip()
            if did and did == target:
                continue
        out.append(hit)
    return out


def account_handles(hits: Iterable[Hit], sources: Iterable[str]) -> List[str]:
    """Current handles from the account's own profile hits, in order."""
    allowed = {str(source) for source in sources}
    out: List[str] = []
    seen = set()
    for hit in hits:
        if not isinstance(hit, Hit) or hit.source not in allowed:
            continue
        extra = hit.extra or {}
        values: List[Any] = []
        for key in ("username", "usernames"):
            value = extra.get(key)
            if isinstance(value, list):
                values.extend(value)
            elif value:
                values.append(value)
        for value in values:
            handle = _clean_handle(value)
            key = handle.lower()
            if handle and key not in seen:
                seen.add(key)
                out.append(handle)
    return out


def history_handles(hits: Iterable[Hit]) -> List[str]:
    """Old usernames from Discord and Roblox account history hits."""
    out: List[str] = []
    seen = set()
    for hit in hits:
        if not isinstance(hit, Hit):
            continue
        if hit.source not in ("discord-history", "roblox-history"):
            continue
        extra = hit.extra or {}
        if hit.source == "discord-history" \
                and extra.get("history_type") != "username":
            continue
        values = extra.get("usernames")
        names = values if isinstance(values, list) else [extra.get("username")]
        for value in names:
            handle = _clean_handle(value)
            key = handle.lower()
            if handle and key not in seen:
                seen.add(key)
                out.append(handle)
    return out


def _mark_searched_handles(hits: Iterable[Hit], names: Iterable[str]) -> None:
    """Remember which handles already went through the site scan."""
    wanted = {str(name or "").strip().lower() for name in names}
    wanted.discard("")
    if not wanted:
        return
    for hit in hits:
        if not isinstance(hit, Hit):
            continue
        extra = dict(hit.extra or {})
        values: List[Any] = []
        for key in ("username", "usernames"):
            value = extra.get(key)
            if isinstance(value, list):
                values.extend(value)
            elif value:
                values.append(value)
        done = [str(value) for value in values
                if str(value or "").strip().lower() in wanted]
        if not done:
            continue
        searched = list(extra.get("searched_usernames") or [])
        for value in done:
            if value not in searched:
                searched.append(value)
        extra["searched_usernames"] = searched
        hit.extra = extra


async def handle_site_pass(session, handles: Iterable[str], sem, stream,
                           limiter=None, *, full=False, no_bundle=False,
                           top=0, stats=None, only=None, target="",
                           target_type="", source="discord",
                           label="Discord name", old_names=(),
                           skip=()) -> List[Hit]:
    """Search handles on the site grid and the identity modules, in order.

    The current handle goes first and old names follow. Every result stays
    a same-handle lead: hits carry `via` and one <source>-pivot summary
    counts them. `old_names` marks which handles are historical names.
    """
    old = {str(name or "").strip().lower() for name in old_names}
    done = {str(name or "").strip().lower() for name in skip}
    origin = f"{target_type} {target}".strip() if target else ""
    hits: List[Hit] = []
    for raw in handles:
        name = _clean_handle(raw)
        key = name.lower()
        if not name or key in done:
            continue
        done.add(key)
        is_old = key in old
        stream.phase = f"{source}-name:{name}"
        stream.note(f"⟳ {source} name={name}", "33")
        batch: List[Hit] = []
        batch.extend(await username_grid(
            session, name, sem, stream, limiter, full, no_bundle, top,
            stats, only))
        batch.extend(await identity_pass(session, name, stream, limiter))
        if target_type == "discord_id":
            batch = _without_self_discord_name(batch, target)
        for hit in batch:
            if not isinstance(hit, Hit):
                continue
            if hit.extra is None:
                hit.extra = {}
            hit.extra["via"] = f"{source}:{name}"
            if not hit.via:
                where = f"old username {name}" if is_old else f"username {name}"
                hit.via = (f"{origin} → {where}" if origin else where)
            if not hit.scope:
                hit.scope = "handle"
        hits.extend(hit for hit in batch if isinstance(hit, Hit))
        summary = Hit(
            f"{source}-pivot", "pivot", f"searched '{name}' on other sites",
            detail=(f"{len(batch)} hit(s) from the "
                    + ("old username" if is_old else label)),
            confidence=85,
            extra={"username": name, "usernames": [name],
                   **({"old_username": True} if is_old else {})})
        await stream.emit(summary)
        hits.append(summary)
    return hits


async def discord_public_connections(session, user_id,
                                      stream) -> Tuple[List[dict], List[Hit]]:
    url = f"https://japi.rest/discord/v1/user/{user_id}/connections"
    try:
        async with session.get(url, headers=HEADERS, timeout=NORMAL) as r:
            if r.status != 200:
                return [], []
            data = await r.json()
    except NET_PARSE_ERRORS:
        return [], []
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return [], []
    out: List[Hit] = []
    connections = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        owner_mismatch = False
        for key in ("owner", "user"):
            owner = row.get(key)
            if isinstance(owner, dict) and owner.get("id"):
                if str(owner.get("id")).strip() != str(user_id).strip():
                    owner_mismatch = True
            elif isinstance(owner, (str, int)) and str(owner).strip().isdigit():
                if str(owner).strip() != str(user_id).strip():
                    owner_mismatch = True
        if owner_mismatch:
            continue
        ctype = str(row.get("type") or "?")
        name = str(row.get("name") or "?")
        verified = _as_bool(row.get("verified"))
        link = connection_url(ctype, name, str(row.get("id") or ""))
        hit = Hit("discord-connection", "connection", f"{ctype}: {name}",
                  detail=f"verified={verified}  id={row.get('id', '?')}",
                  url=link, confidence=95 if verified else 85,
                  scope="linked" if verified else "handle",
                  extra={"type": ctype, "name": name,
                         "id": row.get("id"), "verified": verified,
                         "weak_link": not verified,
                         "links": [link] if link else []})
        await stream.emit(hit)
        out.append(hit)
        connections.append(row)
    return connections, out


async def discord_risk_pass(session, user_id, user, connections, created,
                            stream) -> List[Hit]:
    """Score public risk and sniff leaks for a Discord id."""
    hits: List[Hit] = []
    user = user if isinstance(user, dict) else {}
    if isinstance(connections, list):
        connections = [conn for conn in connections if isinstance(conn, dict)]
    else:
        connections = []
    if not user and not connections:
        # No profile and no links means there is nothing to score. Emitting
        # default-avatar or no-links here turned missing accounts into hits.
        return hits
    is_bot = bool(user.get("bot"))
    flags = discord_risk_flags(user, connections, created)
    if is_bot:
        flags = [flag for flag in flags if flag[0] == "bot-account"]
    for name, weight, detail in flags:
        hit = Hit("discord-risk", "risk", name, detail=detail,
                  confidence=80,
                  extra={"weight": weight,
                         "severity": "medium" if weight >= 15 else "low"})
        await stream.emit(hit)
        hits.append(hit)

    username = str(user.get("username") or "")
    breach_hits: List[Hit] = []
    weak_attribution = False
    if username and not is_bot and len(username) >= 5:
        # A shared handle is a lead, not proof. Mark it and cap the weight.
        weak_attribution = True
        rows = await hudson_rock_username(session, username, stream)
        rows.extend(await leakcheck(session, username, stream))
        for conn in connections:
            linked = str(conn.get("name") or "")
            if linked and linked.lower() != username.lower() \
                    and len(linked) >= 5:
                rows.extend(await hudson_rock_username(session, linked, stream))
        for hit in rows:
            hit.confidence = min(hit.confidence, 65)
            hit.extra["attribution"] = "weak"
            hit.extra["same_handle"] = True
            if "same handle" not in hit.detail:
                hit.detail = (hit.detail + "  same handle, not proof").strip()
        breach_hits.extend(rows)
    hits.extend(breach_hits)

    breaches = min(2, sum(1 for hit in breach_hits if hit.kind == "breach"))
    stealer = any(hit.kind == "infostealer" for hit in breach_hits)
    score = sum(weight for _name, weight, _detail in flags)
    score += min(16, breaches * 8)
    score += 20 if stealer else 0
    score = min(100, score)
    summary = Hit("discord-audit", "risk", f"risk score {score}/100",
                  detail=(f"{len(flags)} flags · {breaches} breach sources · "
                          f"stealer={'yes' if stealer else 'no'}"
                          + (" · weak username match"
                             if weak_attribution else "")),
                  confidence=90,
                  extra={"score": score, "flags": [f[0] for f in flags],
                         "breaches": breaches, "infostealer": stealer,
                         "id": user_id, "username_match_only": weak_attribution,
                         "note": "public signals only; not a verdict"})
    await stream.emit(summary)
    hits.append(summary)
    return hits


async def discord_id_full(session, user_id, stream):
    """Profile, connections, leaks and risk for a Discord snowflake."""
    hits: List[Hit] = []
    created = snowflake_created(user_id)
    state: dict = {}
    hits.extend(await discord_profile_full(session, user_id, stream, state))
    user = state.get("user") or {}
    connections = state.get("connections") or []

    if not user:
        user, public_hits = await discord_public_lookup(session, user_id,
                                                        stream)
        hits.extend(public_hits)
    try:
        hits.extend(await discord_public_guild(
            session, user, user_id, stream))
    except Exception as exc:
        debug_log("discord guild", exc)
    follow_connections = False
    if not connections:
        connections, link_hits = await discord_public_connections(
            session, user_id, stream)
        hits.extend(link_hits)
        follow_connections = bool(connections)

    try:
        history_hits = await discord_username_history(
            session, user_id, stream,
            current=str((user or {}).get("username") or ""))
    except Exception as exc:
        debug_log("discord history", exc)
        history_hits = []
    hits.extend(history_hits)

    if not user and not connections and not history_hits:
        sys.stderr.write(
            "  discord: no public profile visible. add a token: "
            "tdox --save-token\n")
        return []
    # Token-profile connections were already followed inside profile_full.
    # Public connections are new identifiers, so follow them here at once.
    if follow_connections:
        for conn in connections:
            if not isinstance(conn, dict):
                continue
            try:
                found = await _lookup_connection(
                    session, conn.get("type"), conn.get("name"),
                    conn.get("id"), stream)
            except Exception as exc:
                debug_log("discord connection", exc)
                continue
            hits.extend(_tag_connection_results(
                found, conn.get("type"), conn.get("name"),
                _as_bool(conn.get("verified"))))
    hits.extend(await discord_risk_pass(
        session, user_id, user, connections, created, stream))
    return dedupe_hits(hit for hit in hits if isinstance(hit, Hit))


_GITHUB_BUDGET = {"remaining": None, "at": 0.0}


async def github_budget(session, headers, limiter=None) -> int:
    """Cached core rate-limit budget, so extra calls never burn the last few."""
    now = time.monotonic()
    if _GITHUB_BUDGET["remaining"] is not None \
            and now - _GITHUB_BUDGET["at"] < 120:
        return int(_GITHUB_BUDGET["remaining"])
    data = await _json_page(session, "https://api.github.com/rate_limit",
                            headers=headers, limiter=limiter, timeout=10)
    remaining = 60
    if isinstance(data, dict):
        resources = data.get("resources")
        core = resources.get("core") if isinstance(resources, dict) else None
        if not isinstance(core, dict):
            core = {}
        raw = core.get("remaining")
        try:
            remaining = 60 if raw is None else int(raw)
        except (TypeError, ValueError):
            remaining = 60
    _GITHUB_BUDGET["remaining"] = remaining
    _GITHUB_BUDGET["at"] = now
    return remaining


def _gh_block(body: str, prop: str) -> str:
    for pattern in (rf'<li[^>]*itemprop="{prop}"[^>]*>(.*?)</li>',
                    rf'<span[^>]*itemprop="{prop}"[^>]*>(.*?)</span>'):
        match = re.search(pattern, body or "", re.S)
        if match:
            return match.group(1)
    return ""


async def github_profile_html(session, username, stream, limiter=None):
    """GitHub profile without the API, for when the 60/hour limit is gone."""
    page = await fetch_page(
        session, "GET", f"https://github.com/{quote(username, safe='')}",
        limiter=limiter, timeout=20)
    if page.error or page.status != 200:
        return []
    body = page.body or ""
    if "itemprop=\"name\"" not in body:
        return []
    name = strip_tags(_gh_block(body, "name"))
    company = strip_tags(_gh_block(body, "worksFor"))
    location = strip_tags(_gh_block(body, "homeLocation"))
    blog = ""
    blog_block = _gh_block(body, "url")
    match = re.search(r'href="(https?://[^"]+)"', blog_block)
    if match:
        blog = match.group(1)
    bio_match = re.search(r'<div class="p-note[^"]*"[^>]*>(.*?)</div>',
                          body, re.S)
    bio = strip_tags(bio_match.group(1)) if bio_match else ""
    parts = []
    for label, value in (("name", name), ("company", company),
                         ("location", location), ("blog", blog)):
        if value:
            parts.append(f"{label}={value[:50]}")
    hit = Hit("github", "enriched", username,
              detail="  ".join(parts) or "profile",
              url=f"https://github.com/{username}", confidence=88,
              extra={"name": name, "company": company,
                     "location": location, "blog": blog, "bio": bio,
                     "html_url": f"https://github.com/{username}"})
    await stream.emit(hit)
    return [hit]


async def github_full(session, username, stream, limiter=None):
    gh_headers = {**HEADERS, "Accept": "application/vnd.github+json"}
    gh_token = api_key("github")
    if gh_token:
        gh_headers["Authorization"] = f"Bearer {gh_token}"
    data = await _json_page(
        session, f"https://api.github.com/users/{quote(username, safe='')}",
        headers=gh_headers, limiter=limiter)
    if not isinstance(data, dict) or data.get("message"):
        return await github_profile_html(session, username, stream, limiter)
    login = data.get("login", username)
    parts = []
    for label, key in (("name", "name"), ("company", "company"),
                       ("location", "location"), ("blog", "blog")):
        if data.get(key):
            parts.append(f"{label}={data[key]}")
    for label, key in (("repos", "public_repos"), ("followers", "followers"),
                       ("following", "following")):
        if data.get(key) is not None:
            parts.append(f"{label}={data[key]}")
    if data.get("created_at"):
        parts.append(f"joined={str(data['created_at'])[:10]}")
    if data.get("email"):
        parts.append(f"email={data['email']}")
    extra = {k: data.get(k) for k in
             ("id", "name", "company", "location", "blog", "email", "bio",
              "public_repos", "followers", "following", "created_at",
              "twitter_username", "avatar_url", "html_url")}
    if data.get("avatar_url"):
        extra["avatar"] = data["avatar_url"]
    hit = Hit("github", "enriched", login,
              detail="  ".join(parts) or "profile",
              url=data.get("html_url", ""), confidence=95, extra=extra)
    await stream.emit(hit)
    return [hit]


async def reddit_full(session, username, stream, limiter=None):
    data = await _json_page(
        session,
        f"https://www.reddit.com/user/{quote(username, safe='')}/about.json",
        limiter=limiter)
    if not isinstance(data, dict):
        return []
    d = data.get("data")
    if not isinstance(d, dict) or not d.get("name"):
        return []
    if str(d.get("name")).strip().lower() != str(username).strip().lower():
        return []
    parts = [f"karma={d.get('total_karma')}"]
    if d.get("link_karma") is not None:
        parts.append(f"link={d['link_karma']}")
    if d.get("comment_karma") is not None:
        parts.append(f"comment={d['comment_karma']}")
    if d.get("created_utc"):
        try:
            joined = datetime.fromtimestamp(
                float(d["created_utc"]), tz=timezone.utc).strftime("%Y-%m-%d")
            parts.append(f"joined={joined}")
        except (TypeError, ValueError, OSError):
            pass
    extra = {"id": d.get("id"), "karma": d.get("total_karma"),
             "link_karma": d.get("link_karma"),
             "comment_karma": d.get("comment_karma"),
             "created_utc": d.get("created_utc"),
             "icon_img": d.get("icon_img"), "subreddit": d.get("subreddit")}
    avatar = str(d.get("icon_img") or "").split("?")[0]
    if avatar.startswith("https://"):
        extra["avatar"] = avatar
    hit = Hit("reddit", "enriched", d["name"], detail="  ".join(parts),
              url=f"https://reddit.com/user/{username}", confidence=90,
              extra=extra)
    await stream.emit(hit)
    return [hit]


async def mastodon_webfinger(session, username, stream):
    hits = []
    async def probe(inst):
        try:
            async with session.get(
                f"https://{inst}/.well-known/webfinger",
                params={"resource": f"acct:{username}@{inst}"},
                headers={**HEADERS, "Accept": "application/jrd+json"},
                timeout=FAST) as r:
                if r.status == 200:
                    d = await r.json()
                    if not isinstance(d, dict):
                        return
                    links = d.get("links")
                    if links is not None and not isinstance(links, list):
                        return
                    href = ""
                    for item in links or []:
                        if not isinstance(item, dict):
                            return
                        if item.get("rel") == "http://webfinger.net/rel/profile-page":
                            href = str(item.get("href") or "")
                            break
                    purl = href or f"https://{inst}/@{username}"
                    h = Hit("mastodon", "profile:social",
                            f"@{username}@{inst}",
                            detail=f"instance={inst}",
                            url=purl, confidence=85)
                    await stream.emit(h)
                    hits.append(h)
        except NET_PARSE_ERRORS as exc:
            debug_log("mastodon webfinger", exc)
            pass
    await asyncio.gather(*(probe(i) for i in MASTODON_INSTANCES))
    return hits


async def bluesky(session, username, stream, limiter=None):
    handle = f"{username}.bsky.social"
    data = await _json_page(
        session,
        "https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle",
        params={"handle": handle}, limiter=limiter, timeout=10)
    if not isinstance(data, dict) or not data.get("did"):
        return []
    did = data["did"]
    profile = await _json_page(
        session,
        "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
        params={"actor": did}, limiter=limiter, timeout=10)
    if not isinstance(profile, dict):
        return []
    bio = profile.get("description", "") or ""
    parts = [f"bio={bio[:80]}"] if bio else []
    for label, key in (("followers", "followersCount"),
                       ("follows", "followsCount"), ("posts", "postsCount")):
        if profile.get(key) is not None:
            parts.append(f"{label}={profile[key]}")
    if profile.get("createdAt"):
        parts.append(f"joined={str(profile['createdAt'])[:10]}")
    extra = {"did": did, "display_name": profile.get("displayName"),
             "followers": profile.get("followersCount"),
             "follows": profile.get("followsCount"),
             "posts": profile.get("postsCount"),
             "created_at": profile.get("createdAt"), "bio": bio}
    avatar = profile.get("avatar")
    if isinstance(avatar, str) and avatar.startswith("https://"):
        extra["avatar"] = avatar
    hit = Hit("bluesky", "profile:social", handle,
              detail="  ".join(parts) or f"did={did}",
              url=f"https://bsky.app/profile/{handle}",
              confidence=95, extra=extra)
    await stream.emit(hit)
    return [hit]


KEYBASE_PROOF_HANDLES = {"github", "twitter", "reddit", "hackernews",
                         "gitlab", "mastodon", "discourse", "bitbucket"}


def parse_keybase(data: Any) -> dict:
    """Name, place, bio and the signed proof handles of a Keybase user.

    Keybase is a hub: each proof names another service and the handle there.
    """
    out = {"username": "", "name": "", "location": "", "bio": "",
           "handles": [], "links": [], "proofs": 0}
    them = data.get("them") if isinstance(data, dict) else None
    if not isinstance(them, list) or not them or not isinstance(them[0], dict):
        return out
    user = them[0]
    basics = user.get("basics") or {}
    profile = user.get("profile") or {}
    out["username"] = str(basics.get("username") or "").strip()
    out["name"] = strip_tags(profile.get("full_name") or "")[:60]
    out["location"] = strip_tags(profile.get("location") or "")[:60]
    out["bio"] = strip_tags(profile.get("bio") or "")[:200]
    summary = user.get("proofs_summary") or {}
    proofs = summary.get("all") or []
    for proof in proofs if isinstance(proofs, list) else []:
        if not isinstance(proof, dict):
            continue
        kind = str(proof.get("proof_type") or "").strip().lower()
        nametag = str(proof.get("nametag") or "").strip().lstrip("@")
        service_url = str(proof.get("service_url") or "").strip()
        if not kind:
            continue
        out["proofs"] += 1
        if kind in KEYBASE_PROOF_HANDLES and nametag \
                and USERNAME_RE.fullmatch(nametag) \
                and nametag not in out["handles"]:
            out["handles"].append(nametag)
        if service_url.startswith("http") and service_url not in out["links"]:
            out["links"].append(service_url)
    return out


async def keybase_proofs(session, username, stream):
    """Keybase lists the other services where the user signed a proof."""
    username = str(username or "").strip()
    if not username:
        return []
    data = await _json_page(
        session, "https://keybase.io/_/api/1.0/user/lookup.json",
        params={"usernames": username,
                "fields": "basics,profile,proofs_summary"},
        timeout=20)
    info = parse_keybase(data)
    if not info["username"]:
        return []
    parts = []
    if info["name"]:
        parts.append(f"name={info['name']}")
    if info["location"]:
        parts.append(f"location={info['location']}")
    if info["handles"]:
        parts.append("also=" + ", ".join(info["handles"][:5]))
    if info["proofs"]:
        parts.append(f"proofs={info['proofs']}")
    hit = Hit("keybase", "identity", info["username"],
              detail="  ".join(parts) or "profile",
              url=f"https://keybase.io/{info['username']}", confidence=95,
              extra={"name": info["name"], "location": info["location"],
                     "bio": info["bio"], "usernames": info["handles"],
                     "handles": info["handles"], "links": info["links"],
                     "proofs": info["proofs"],
                     "username": info["username"]})
    await stream.emit(hit)
    hits = [hit]
    for link in info["links"][:5]:
        host = (urlparse(link).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        proof = Hit("keybase-proof", "link", host or "proof",
                    detail="signed proof  " + _clip(link, 80),
                    url=link, confidence=90, extra={"links": [link]})
        await stream.emit(proof)
        hits.append(proof)
    return hits


async def wayback_username(session, username, stream):
    hits = []
    try:
        async with session.get(
            "https://web.archive.org/cdx/search/cdx",
            params={"url": f"*{username}*", "output": "json",
                    "limit": "20", "collapse": "urlkey",
                    "fl": "original,timestamp"},
            headers=HEADERS, timeout=SLOW) as r:
            if r.status != 200:
                return hits
            data = await r.json()
    except NET_PARSE_ERRORS:
        return hits
    if not isinstance(data, list) or len(data) < 2:
        return hits
    for row in data[1:10]:
        if not isinstance(row, list) or len(row) < 2:
            continue
        url, ts = row[0], row[1]
        h = Hit("wayback", "archive", url[:70],
                detail=f"archived {ts[:8]}",
                url=f"https://web.archive.org/web/{ts}/{url}", confidence=70)
        await stream.emit(h)
        hits.append(h)
    return hits


async def xposedornot(session, email, stream):
    data = await _json_page(
        session, "https://api.xposedornot.com/v1/breach-analytics",
        params={"email": email}, timeout=20)
    parsed = parse_xposed(data)
    if not parsed["breaches"] and not parsed["pastes"]:
        return []
    hits: List[Hit] = []
    detail = (f"breaches={len(parsed['breaches'])}  "
              f"pastes={parsed['pastes']}")
    if parsed["risk"]:
        detail += f"  risk={parsed['risk']}"
    summary = Hit("xposedornot", "exposure",
                  f"{len(parsed['breaches'])} breach sources",
                  detail=detail, url="https://xposedornot.com/",
                  confidence=80,
                  extra={"breaches": len(parsed["breaches"]),
                         "pastes": parsed["pastes"],
                         "risk": parsed["risk"]})
    await stream.emit(summary)
    hits.append(summary)
    for row in parsed["breaches"][:15]:
        hit = Hit("xposedornot", "breach", row["name"],
                  detail=_clip(row["details"], 110), confidence=80,
                  extra={"domain": row["domain"]})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def leakcheck(session, term, stream):
    data = await _json_page(session, "https://leakcheck.io/api/public",
                            params={"check": term}, timeout=20)
    parsed = parse_leakcheck(data)
    if not parsed["found"]:
        return []
    hits: List[Hit] = []
    detail = f"records={parsed['found']}"
    if parsed["fields"]:
        detail += "  fields=" + ",".join(parsed["fields"][:8])
    summary = Hit("leakcheck", "exposure",
                  f"{parsed['found']} leaked records", detail=detail,
                  url="https://leakcheck.io/", confidence=70,
                  extra={"records": parsed["found"],
                         "fields": parsed["fields"],
                         "sources": [row["name"]
                                     for row in parsed["sources"]],
                         "term": term})
    await stream.emit(summary)
    hits.append(summary)
    for row in parsed["sources"][:10]:
        hit = Hit("leakcheck", "breach", row["name"],
                  detail=(f"breach date {row['date']}" if row["date"] else ""),
                  confidence=70, extra={"term": term})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def hudson_rock(session, email, stream):
    data = await _json_page(
        session,
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
        "search-by-email", params={"email": email}, timeout=25)
    rows = data.get("stealers") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    hits: List[Hit] = []
    for row in rows[:10]:
        info = stealer_summary(row)
        if info is None:
            continue
        parts = []
        if info["family"]:
            parts.append(f"family={info['family']}")
        if info["os"]:
            parts.append(f"os={info['os']}")
        if info["windows_user"]:
            parts.append(f"windows-user={info['windows_user']}")
        if info["ip"]:
            parts.append(f"ip={info['ip']}")
        if info["services"]:
            parts.append(f"saved-logins={info['services']}")
        if info["date"]:
            parts.append(f"date={info['date']}")
        hit = Hit("hudsonrock", "infostealer",
                  info["computer"] or "infected machine",
                  detail="  ".join(parts) or "infostealer record",
                  confidence=92, extra={"email": email, **info})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def _json_page(session, url, *, headers=None, limiter=None,
                     timeout=None, params=None, use_cache=True):
    page = await fetch_page(session, "GET", url, headers=headers or HEADERS,
                            limiter=limiter, timeout=timeout, params=params,
                            use_cache=use_cache)
    if page.error or page.status != 200:
        return None
    try:
        return json.loads(page.body)
    except PARSE_ERRORS as exc:
        debug_log(f"json {url[:60]}", exc)
        return None


async def _post_json(session, url, payload, *, headers=None, limiter=None,
                     timeout=None):
    """POST a JSON body and parse the JSON answer, or return None."""
    page = await fetch_page(session, "POST", url, headers=headers or HEADERS,
                            json_body=payload, limiter=limiter,
                            timeout=timeout)
    if page.error or page.status != 200:
        return None
    try:
        return json.loads(page.body)
    except PARSE_ERRORS as exc:
        debug_log(f"json {url[:60]}", exc)
        return None


def _profile_parts(info: dict, specs: Iterable[Tuple[str, str]],
                   limit: int = 60) -> List[str]:
    """Map parsed profile fields into 'label=value' detail parts."""
    parts: List[str] = []
    for label, key in specs:
        value = info.get(key)
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        if isinstance(value, (list, dict, tuple, set)) and not value:
            continue
        parts.append(f"{label}={str(value)[:limit]}")
    return parts


async def _emit_profile(stream: Stream, *, source: str, kind: str,
                        username: str, url: str, confidence: int,
                        info: dict, specs: Iterable[Tuple[str, str]],
                        extra: dict, avatar_key: str = "avatar") -> List[Hit]:
    """One shared tail for JSON profile modules: detail, avatar, emit."""
    parts = _profile_parts(info, specs)
    if avatar_key and info.get(avatar_key):
        extra.setdefault("avatar", info[avatar_key])
    hit = Hit(source, kind, username, detail="  ".join(parts) or "profile",
              url=url, confidence=confidence, extra=extra)
    await stream.emit(hit)
    return [hit]


async def gitlab_full(session, username: str, stream: Stream,
                      limiter: Optional[HostLimiter] = None) -> List[Hit]:
    data = await _json_page(
        session,
        "https://gitlab.com/api/v4/users",
        params={"username": username}, limiter=limiter)
    if not isinstance(data, list) or not data:
        return []
    user = next((item for item in data
                 if isinstance(item, dict)
                 and str(item.get("username", "")).lower() == username.lower()),
                None)
    if not user:
        return []
    info = {"name": user.get("name"), "bio": user.get("bio"),
            "location": user.get("location"),
            "organization": user.get("organization"),
            "joined": str(user.get("created_at") or "")[:10],
            "avatar": user.get("avatar_url")}
    extra = {"id": user.get("id"), "name": user.get("name"),
             "bio": user.get("bio"), "location": user.get("location"),
             "organization": user.get("organization"),
             "created_at": user.get("created_at"),
             "avatar_url": user.get("avatar_url")}
    return await _emit_profile(
        stream, source="gitlab", kind="enriched",
        username=user.get("username", username), url=user.get("web_url", ""),
        confidence=92, info=info, extra=extra,
        specs=(("name", "name"), ("bio", "bio"),
               ("location", "location"), ("company", "organization"),
               ("joined", "joined")))


def parse_gitea(data: Any, username: str = "") -> dict:
    """Gitea/Codeberg user JSON: name, bio, place, website and join date."""
    if not isinstance(data, dict) or not data.get("login"):
        return {}
    login = str(data.get("login") or "")
    if username and login.lower() != username.lower():
        return {}
    email = str(data.get("email") or "")
    if "noreply" in email.lower():
        email = ""
    return {"username": login, "name": str(data.get("full_name") or ""),
            "bio": str(data.get("description") or ""),
            "location": str(data.get("location") or ""),
            "website": str(data.get("website") or ""),
            "email": email, "joined": str(data.get("created") or "")[:10],
            "avatar": str(data.get("avatar_url") or "")}


async def codeberg_full(session, username: str, stream: Stream,
                        limiter: Optional[HostLimiter] = None) -> List[Hit]:
    data = await _json_page(
        session, f"https://codeberg.org/api/v1/users/{quote(username, safe='')}",
        limiter=limiter)
    info = parse_gitea(data, username)
    if not info:
        return []
    info["joined"] = str((data or {}).get("created") or "")[:10]
    extra = {"id": (data or {}).get("id"),
             "full_name": (data or {}).get("full_name"),
             "bio": (data or {}).get("description"),
             "location": (data or {}).get("location"),
             "website": (data or {}).get("website"),
             "email": info["email"] or None,
             "avatar_url": (data or {}).get("avatar_url"),
             "created": (data or {}).get("created")}
    return await _emit_profile(
        stream, source="codeberg", kind="enriched", username=info["username"],
        url=f"https://codeberg.org/{info['username']}", confidence=92,
        info=info, extra=extra,
        specs=(("name", "name"), ("bio", "bio"), ("email", "email"),
               ("location", "location"), ("website", "website"),
               ("joined", "joined")))


async def gitea_full(session, username: str, stream: Stream,
                     limiter: Optional[HostLimiter] = None) -> List[Hit]:
    """Public gitea.com profile (same API shape as Codeberg)."""
    data = await _json_page(
        session, f"https://gitea.com/api/v1/users/{quote(username, safe='')}",
        limiter=limiter)
    info = parse_gitea(data, username)
    if not info:
        return []
    extra = {"id": (data or {}).get("id"), "name": info["name"],
             "bio": info["bio"], "location": info["location"],
             "website": info["website"], "email": info["email"],
             "joined": info["joined"]}
    return await _emit_profile(
        stream, source="gitea", kind="profile:code", username=info["username"],
        url=f"https://gitea.com/{info['username']}", confidence=92,
        info=info, extra=extra,
        specs=(("name", "name"), ("bio", "bio"),
               ("location", "location"), ("website", "website"),
               ("joined", "joined")))


async def hackernews_full(session, username, stream, limiter=None):
    data = await _json_page(
        session, f"https://hn.algolia.com/api/v1/users/{quote(username, safe='')}",
        limiter=limiter)
    if not isinstance(data, dict) or not data.get("username"):
        return []
    if str(data.get("username")).strip().lower() != str(username).strip().lower():
        return []
    about = data.get("about") or ""
    parts = [f"karma={data.get('karma', 0)}"]
    if data.get("created_at"):
        parts.append(f"joined={str(data['created_at'])[:10]}")
    if data.get("submitted"):
        parts.append(f"submitted={len(data['submitted'])}")
    if about:
        parts.append(f"about={about[:60]}")
    hit = Hit("hackernews", "profile:social", data["username"],
              detail="  ".join(parts), url=f"https://news.ycombinator.com/user?id={username}",
              confidence=92, extra={"karma": data.get("karma"),
                                    "created_at": data.get("created_at"),
                                    "bio": about})
    await stream.emit(hit)
    return [hit]


async def stackexchange_full(session, username, stream, limiter=None):
    data = await _json_page(
        session, "https://api.stackexchange.com/2.3/users",
        params={"inname": username, "site": "stackoverflow",
                "pagesize": 10, "order": "desc", "sort": "reputation"},
        limiter=limiter)
    if not isinstance(data, dict):
        return []
    items = data.get("items")
    if not isinstance(items, list):
        return []
    user = next((item for item in items
                 if isinstance(item, dict)
                 and str(item.get("display_name", "")).lower() == username.lower()),
                None)
    if not user:
        return []
    parts = [f"rep={user.get('reputation', 0)}"]
    for label, key in (("badges", "badge_counts"), ("location", "location"),
                       ("website", "website_url")):
        if user.get(key):
            parts.append(f"{label}={user[key]}")
    if user.get("creation_date"):
        try:
            joined = datetime.fromtimestamp(
                float(user["creation_date"]), tz=timezone.utc).strftime("%Y-%m-%d")
            parts.append(f"joined={joined}")
        except (TypeError, ValueError, OSError):
            pass
    extra = {"id": user.get("user_id"),
             "reputation": user.get("reputation"),
             "badges": user.get("badge_counts"),
             "created": user.get("creation_date"),
             "avatar_url": user.get("profile_image")}
    if user.get("profile_image"):
        extra["avatar"] = user["profile_image"]
    # inname matches display names too; that is a hint, not proof the handle
    # belongs to the same person.
    extra["note"] = "display name match, not proof"
    extra["username"] = username
    hit = Hit("stackoverflow", "profile:code", user.get("display_name", username),
              detail="display name match, not proof  " + "  ".join(parts),
              url=user.get("link", ""), confidence=68, extra=extra,
              scope="handle")
    await stream.emit(hit)
    return [hit]


async def lichess_full(session, username, stream, limiter=None):
    data = await _json_page(
        session, f"https://lichess.org/api/user/{quote(username, safe='')}",
        limiter=limiter)
    if not isinstance(data, dict) or not data.get("username"):
        return []
    if str(data.get("username")).strip().lower() != str(username).strip().lower():
        return []
    profile = data.get("profile") or {}
    parts = []
    if data.get("title"):
        parts.append(f"title={data['title']}")
    if data.get("createdAt"):
        parts.append(f"joined={str(data['createdAt'])[:10]}")
    for key in ("blitz", "rapid", "classical"):
        perf = (data.get("perfs") or {}).get(key) or {}
        if perf.get("rating"):
            parts.append(f"{key}={perf['rating']}")
    if profile.get("bio"):
        parts.append(f"bio={str(profile['bio'])[:60]}")
    hit = Hit("lichess", "profile:gaming", data["username"],
              detail="  ".join(parts) or "profile",
              url=f"https://lichess.org/@/{username}", confidence=90,
              extra={"created": data.get("createdAt"),
                     "seen": data.get("seenAt"),
                     "bio": profile.get("bio"),
                     "country": profile.get("country")})
    await stream.emit(hit)
    return [hit]


async def chesscom_full(session, username, stream, limiter=None):
    data = await _json_page(
        session, f"https://api.chess.com/pub/player/{quote(username.lower(), safe='')}",
        limiter=limiter)
    if not isinstance(data, dict) or not data.get("username"):
        return []
    if str(data.get("username")).strip().lower() != str(username).strip().lower():
        return []
    parts = []
    for label, key in (("name", "name"), ("followers", "followers"),
                       ("country", "country")):
        if data.get(key):
            parts.append(f"{label}={data[key]}")
    if data.get("joined"):
        try:
            joined = datetime.fromtimestamp(
                float(data["joined"]), tz=timezone.utc).strftime("%Y-%m-%d")
            parts.append(f"joined={joined}")
        except (TypeError, ValueError, OSError):
            pass
    extra = {"player_id": data.get("player_id"), "name": data.get("name"),
             "followers": data.get("followers"),
             "country": data.get("country"), "joined": data.get("joined"),
             "avatar_url": data.get("avatar")}
    if data.get("avatar"):
        extra["avatar"] = data["avatar"]
    hit = Hit("chesscom", "profile:gaming", data["username"],
              detail="  ".join(parts) or "profile",
              url=data.get("url", ""), confidence=88, extra=extra)
    await stream.emit(hit)
    return [hit]


# --------------------------------------------------------------------------
# public profiles: developer, study and social platforms with real fields
# --------------------------------------------------------------------------


def _social_links_from(info: dict) -> List[str]:
    """Website, GitHub, X, LinkedIn or Instagram links from a profile dict."""
    links: List[str] = []
    website = str(info.get("website") or "").strip()
    if website:
        links.append(website if "://" in website
                     else "https://" + website.lstrip("/"))
    for key, template in (("github", "https://github.com/{}"),
                          ("twitter", "https://x.com/{}"),
                          ("linkedin", "{}"), ("instagram", "{}")):
        value = str(info.get(key) or "").strip()
        if not value:
            continue
        url = (value if value.startswith("http")
               else template.format(value.lstrip("@")))
        if url.startswith("http") and url not in links:
            links.append(url)
    return links


def _iso_date(value: Any) -> str:
    """YYYY-MM-DD from an epoch number or an ISO timestamp."""
    text = str(value or "").strip()
    if not text:
        return ""
    if text.isdigit():
        try:
            return datetime.fromtimestamp(
                int(text), tz=timezone.utc).strftime("%Y-%m-%d")
        except (ValueError, OSError, OverflowError):
            return ""
    for fmt in ("%b %d, %Y", "%B %d, %Y"):
        try:
            return datetime.strptime(text, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return text[:10]


def parse_codewars(data: Any, username: str = "") -> dict:
    """Public Codewars user: name, clan, honour, rank and solved katas."""
    if not isinstance(data, dict) or not data.get("username"):
        return {}
    uname = str(data.get("username") or "")
    if username and uname.lower() != username.lower():
        return {}
    ranks = data.get("ranks") if isinstance(data.get("ranks"), dict) else {}
    overall = ranks.get("overall") if isinstance(
        ranks.get("overall"), dict) else {}
    clan = str(data.get("clan") or "")
    if clan.lower() in ("none", "null"):
        clan = ""
    raw_skills = data.get("skills")
    skills = []
    if isinstance(raw_skills, list):
        for skill in raw_skills:
            if isinstance(skill, str) and skill.strip():
                skills.append(skill.strip())
    challenges = data.get("codeChallenges") if isinstance(
        data.get("codeChallenges"), dict) else {}
    return {"username": uname, "name": str(data.get("name") or ""),
            "clan": clan, "honor": data.get("honor"),
            "rank": str(overall.get("name") or ""),
            "leaderboard": data.get("leaderboardPosition"),
            "skills": skills[:8],
            "solved": challenges.get("totalCompleted")}


def parse_devto(data: Any) -> dict:
    """Dev.to user: real name, location, blog, GitHub and X handle."""
    if not isinstance(data, dict) or not data.get("username"):
        return {}
    return {
        "username": str(data.get("username") or ""),
        "name": str(data.get("name") or ""),
        "bio": str(data.get("summary") or ""),
        "location": str(data.get("location") or ""),
        "website": str(data.get("website_url") or ""),
        "twitter": str(data.get("twitter_username") or ""),
        "github": str(data.get("github_username") or ""),
        "joined": _iso_date(data.get("joined_at")),
        "avatar": str(data.get("profile_image") or ""),
    }


async def devto_full(session, username: str, stream: Stream,
                     limiter: Optional[HostLimiter] = None) -> List[Hit]:
    data = await _json_page(
        session, "https://dev.to/api/users/by_username",
        params={"url": username}, limiter=limiter, timeout=15)
    info = parse_devto(data)
    if not info:
        return []
    if info["username"].strip().lower() != str(username).strip().lower():
        return []
    extra = {"name": info["name"] or None, "bio": info["bio"],
             "location": info["location"] or None,
             "website": info["website"] or None,
             "twitter_username": info["twitter"] or None,
             "github_username": info["github"] or None,
             "joined": info["joined"], "links": _social_links_from(info)}
    return await _emit_profile(
        stream, source="devto", kind="profile:code",
        username=info["username"], url=f"https://dev.to/{info['username']}",
        confidence=92, info=info, extra=extra,
        specs=(("name", "name"), ("location", "location"),
               ("website", "website"), ("github", "github"),
               ("twitter", "twitter"), ("joined", "joined")))


def parse_codeforces(data: Any) -> dict:
    """Codeforces user.info: real name, city, country, organisation, rating."""
    if not isinstance(data, dict) or data.get("status") != "OK":
        return {}
    rows = data.get("result")
    row = rows[0] if isinstance(rows, list) and rows else None
    if not isinstance(row, dict) or not row.get("handle"):
        return {}
    name = " ".join(str(part) for part in
                    (row.get("firstName"), row.get("lastName")) if part)
    location = ", ".join(str(part) for part in
                         (row.get("city"), row.get("country")) if part)
    joined = ""
    if row.get("registrationTimeSeconds"):
        try:
            joined = datetime.fromtimestamp(
                float(row["registrationTimeSeconds"]),
                tz=timezone.utc).strftime("%Y-%m-%d")
        except (TypeError, ValueError, OSError):
            joined = ""
    return {
        "username": str(row.get("handle") or ""),
        "name": name.strip(), "location": location,
        "organization": str(row.get("organization") or ""),
        "rating": row.get("rating"), "max_rating": row.get("maxRating"),
        "rank": str(row.get("rank") or ""), "joined": joined,
        "avatar": str(row.get("titlePhoto") or ""),
    }


async def codeforces_full(session, username: str, stream: Stream,
                          limiter: Optional[HostLimiter] = None) -> List[Hit]:
    data = await _json_page(
        session, "https://codeforces.com/api/user.info",
        params={"handles": username}, limiter=limiter, timeout=15)
    info = parse_codeforces(data)
    if not info:
        return []
    if info["username"].strip().lower() != str(username).strip().lower():
        return []
    extra = {"name": info["name"] or None,
             "location": info["location"] or None,
             "organization": info["organization"] or None,
             "rating": info["rating"], "max_rating": info["max_rating"],
             "joined": info["joined"]}
    return await _emit_profile(
        stream, source="codeforces", kind="profile:code",
        username=info["username"],
        url=f"https://codeforces.com/profile/{info['username']}",
        confidence=92, info=info, extra=extra,
        specs=(("name", "name"), ("location", "location"),
               ("org", "organization"), ("rating", "rating"),
               ("max", "max_rating"), ("rank", "rank"),
               ("joined", "joined")))


LEETCODE_QUERY = ("query($u:String!){matchedUser(username:$u){username "
                  "profile{realName userAvatar countryName company school "
                  "aboutMe} githubUrl twitterUrl linkedinUrl}}")


def parse_leetcode(data: Any) -> dict:
    """LeetCode GraphQL profile: real name, country, company, school, links."""
    if not isinstance(data, dict):
        return {}
    body = data.get("data")
    user = body.get("matchedUser") if isinstance(body, dict) else None
    if not isinstance(user, dict) or not user.get("username"):
        return {}
    profile = user.get("profile") if isinstance(user.get("profile"), dict) else {}
    return {
        "username": str(user.get("username") or ""),
        "name": str(profile.get("realName") or ""),
        "location": str(profile.get("countryName") or ""),
        "organization": str(profile.get("company") or ""),
        "school": str(profile.get("school") or ""),
        "bio": str(profile.get("aboutMe") or ""),
        "github": str(user.get("githubUrl") or ""),
        "twitter": str(user.get("twitterUrl") or ""),
        "linkedin": str(user.get("linkedinUrl") or ""),
        "avatar": str(profile.get("userAvatar") or ""),
    }


async def leetcode_full(session, username, stream, limiter=None):
    data = await _post_json(
        session, "https://leetcode.com/graphql",
        {"query": LEETCODE_QUERY, "variables": {"u": username}},
        headers=dict(HEADERS, Referer="https://leetcode.com/",
                     Origin="https://leetcode.com"),
        limiter=limiter, timeout=20)
    info = parse_leetcode(data)
    if not info:
        return []
    if info["username"].strip().lower() != str(username).strip().lower():
        return []
    parts = [f"{label}={value[:60]}" for label, value in
             (("name", info["name"]), ("country", info["location"]),
              ("company", info["organization"]), ("school", info["school"]))
             if value]
    if info["bio"]:
        parts.append(f"about={info['bio'][:60]}")
    extra = {"name": info["name"] or None,
             "location": info["location"] or None,
             "organization": info["organization"] or None,
             "bio": info["bio"],
             "links": _social_links_from(info)}
    if info["avatar"]:
        extra["avatar"] = info["avatar"]
    hit = Hit("leetcode", "profile:code", info["username"],
              detail="  ".join(parts) or "profile",
              url=f"https://leetcode.com/{info['username']}/", confidence=90,
              extra=extra)
    await stream.emit(hit)
    return [hit]


def parse_huggingface(data: Any) -> dict:
    """Hugging Face user overview: full name, orgs and model counts."""
    if not isinstance(data, dict) or not data.get("user"):
        return {}
    raw_orgs = data.get("orgs")
    orgs = [str(row.get("name")) for row in (raw_orgs if isinstance(raw_orgs, list) else [])
            if isinstance(row, dict) and row.get("name")]
    return {
        "username": str(data.get("user") or ""),
        "name": str(data.get("fullname") or ""),
        "orgs": orgs, "models": data.get("numModels"),
        "datasets": data.get("numDatasets"), "spaces": data.get("numSpaces"),
        "followers": data.get("numFollowers"),
        "joined": str(data.get("createdAt") or "")[:10],
        "avatar": str(data.get("avatarUrl") or ""),
    }


def parse_hf_socials(data: Any) -> dict:
    """Social handles from a Hugging Face public profile."""
    handles = data.get("socialHandles") if isinstance(data, dict) else None
    if not isinstance(handles, dict):
        return {}
    out: dict = {}
    for key, value in handles.items():
        text = str(value or "").strip().lstrip("@")
        if text and re.fullmatch(r"[A-Za-z0-9._:/\-]{2,120}", text):
            out[str(key).strip().lower()[:20]] = text
    return out


def hf_social_links(handles: dict) -> List[str]:
    """Profile URLs for the social handles of a Hugging Face account."""
    links: List[str] = []
    if not isinstance(handles, dict):
        return links
    for key, value in handles.items():
        key = str(key or "").strip().lower()
        value = str(value or "").strip()
        if not value:
            continue
        if _is_http_url(value):
            url = value
        elif key in ("twitter", "x"):
            if not USERNAME_RE.fullmatch(value):
                continue
            url = "https://x.com/" + value
        elif key == "github":
            if not USERNAME_RE.fullmatch(value):
                continue
            url = "https://github.com/" + value
        elif key == "linkedin":
            if not USERNAME_RE.fullmatch(value):
                continue
            url = "https://www.linkedin.com/in/" + value
        elif key == "bluesky":
            if not USERNAME_RE.fullmatch(value):
                continue
            url = "https://bsky.app/profile/" + value
        elif key == "instagram":
            if not USERNAME_RE.fullmatch(value):
                continue
            url = "https://www.instagram.com/" + value
        elif key == "youtube":
            if not USERNAME_RE.fullmatch(value):
                continue
            url = "https://www.youtube.com/@" + value
        elif key in ("website", "homepage", "url"):
            if "://" in value or not DOMAIN_RE.fullmatch(
                    value.split("/", 1)[0].lower()):
                continue
            url = "https://" + value
        else:
            continue
        if _is_http_url(url) and url not in links:
            links.append(url[:140])
    return links


async def huggingface_full(session, username, stream, limiter=None):
    data = await _json_page(
        session,
        f"https://huggingface.co/api/users/{quote(username, safe='')}/overview",
        limiter=limiter, timeout=15)
    info = parse_huggingface(data)
    if not info:
        return []
    if info["username"].strip().lower() != str(username).strip().lower():
        return []
    socials = parse_hf_socials(await _json_page(
        session,
        f"https://huggingface.co/api/users/{quote(username, safe='')}/socials",
        limiter=limiter, timeout=12))
    social_links = hf_social_links(socials)
    parts = []
    if info["name"]:
        parts.append(f"name={info['name'][:60]}")
    if info["orgs"]:
        parts.append(f"orgs={','.join(info['orgs'][:4])}")
    if socials:
        parts.append("socials=" + ", ".join(sorted(socials))[:60])
    for label, key in (("models", "models"), ("datasets", "datasets"),
                       ("spaces", "spaces")):
        if info.get(key):
            parts.append(f"{label}={info[key]}")
    if info["joined"]:
        parts.append(f"joined={info['joined']}")
    extra = {"name": info["name"] or None, "orgs": info["orgs"],
             "models": info["models"], "datasets": info["datasets"],
             "spaces": info["spaces"], "joined": info["joined"],
             "links": social_links, "handles": socials}
    if info["avatar"]:
        extra["avatar"] = info["avatar"]
    hit = Hit("huggingface", "profile:code", info["username"],
              detail="  ".join(parts) or "profile",
              url=f"https://huggingface.co/{info['username']}", confidence=90,
              extra=extra)
    await stream.emit(hit)
    return [hit]


def parse_crates(data: Any) -> dict:
    """crates.io user: display name, GitHub login and join date."""
    user = data.get("user") if isinstance(data, dict) else None
    if not isinstance(user, dict) or not user.get("login"):
        return {}
    return {
        "username": str(user.get("login") or ""),
        "name": str(user.get("name") or ""),
        "website": str(user.get("url") or ""),
        "joined": str(user.get("created_at") or "")[:10],
        "avatar": str(user.get("avatar") or ""),
    }


async def crates_full(session, username: str, stream: Stream,
                      limiter: Optional[HostLimiter] = None) -> List[Hit]:
    data = await _json_page(
        session, f"https://crates.io/api/v1/users/{quote(username, safe='')}",
        limiter=limiter, timeout=15)
    info = parse_crates(data)
    if not info:
        return []
    if info["username"].strip().lower() != str(username).strip().lower():
        return []
    info["github"] = info["website"]
    extra = {"name": info["name"] or None,
             "website": info["website"] or None,
             "joined": info["joined"],
             "links": _social_links_from(info)}
    return await _emit_profile(
        stream, source="crates", kind="profile:code",
        username=info["username"], url=f"https://crates.io/users/{info['username']}",
        confidence=90, info=info, extra=extra,
        specs=(("name", "name"), ("github", "github"),
               ("joined", "joined")))


TWITCH_CLIENT_ID = "kimne78kx3ncx6brgo4mv6wki5h1ko"
TWITCH_QUERY = ("query($l:String!){user(login:$l){login displayName "
                "description createdAt followers{totalCount} "
                "profileImageURL(width:300)}}")


def parse_twitch(data: Any) -> dict:
    """Twitch public GQL user: display name, bio, followers, join date."""
    if not isinstance(data, dict):
        return {}
    body = data.get("data")
    user = body.get("user") if isinstance(body, dict) else None
    if not isinstance(user, dict):
        return {}
    login = str(user.get("login") or "").strip()
    display = str(user.get("displayName") or "").strip()
    if not login and not display:
        return {}
    followers = user.get("followers")
    return {
        "username": login or display,
        "name": display or login,
        "bio": str(user.get("description") or ""),
        "followers": (followers or {}).get("totalCount")
        if isinstance(followers, dict) else None,
        "joined": str(user.get("createdAt") or "")[:10],
        "avatar": str(user.get("profileImageURL") or ""),
    }


async def twitch_full(session, username, stream, limiter=None):
    data = await _post_json(
        session, "https://gql.twitch.tv/gql",
        {"query": TWITCH_QUERY, "variables": {"l": username}},
        headers=dict(HEADERS, **{"Client-ID": TWITCH_CLIENT_ID}),
        limiter=limiter, timeout=15)
    info = parse_twitch(data)
    if not info:
        return []
    if info["username"].strip().lower() != str(username).strip().lower():
        return []
    parts = []
    if info["followers"]:
        parts.append(f"followers={info['followers']}")
    if info["joined"]:
        parts.append(f"joined={info['joined']}")
    if info["bio"]:
        parts.append(f"bio={info['bio'][:70]}")
    extra = {"bio": info["bio"], "followers": info["followers"],
             "joined": info["joined"]}
    if info["avatar"]:
        extra["avatar"] = info["avatar"]
    hit = Hit("twitch", "profile:gaming", info["name"] or info["username"],
              detail="  ".join(parts) or "profile",
              url=f"https://www.twitch.tv/{username}", confidence=90,
              extra={**extra, "login": info["username"],
                     "display_name": info["name"]})
    await stream.emit(hit)
    return [hit]


def parse_duolingo(data: Any, username: str = "") -> dict:
    """Duolingo public user: display name, bio, country, streak and courses."""
    users = data.get("users") if isinstance(data, dict) else None
    if not isinstance(users, list) or not users:
        return {}
    rows = [row for row in users if isinstance(row, dict)]
    row = next((item for item in rows
                if str(item.get("username", "")).lower() == username.lower()),
               None)
    if row is None and len(rows) == 1 and not username:
        row = rows[0]
    if not isinstance(row, dict) or not row.get("username"):
        return {}
    courses = [str(course.get("learningLanguage"))
               for course in row.get("courses") or []
               if isinstance(course, dict) and course.get("learningLanguage")]
    country = str(row.get("profileCountry") or "")
    if len(country) <= 1:
        country = ""
    return {
        "username": str(row.get("username") or ""),
        "name": str(row.get("name") or ""),
        "bio": str(row.get("bio") or ""), "location": country,
        "streak": row.get("streak"), "xp": row.get("totalXp"),
        "courses": courses[:6], "joined": _iso_date(row.get("creationDate")),
        "avatar": str(row.get("picture") or ""),
    }


async def duolingo_full(session, username: str, stream: Stream,
                        limiter: Optional[HostLimiter] = None) -> List[Hit]:
    data = await _json_page(
        session, "https://www.duolingo.com/2017-06-30/users",
        params={"username": username}, limiter=limiter, timeout=15)
    info = parse_duolingo(data, username)
    if not info:
        return []
    info["courses_text"] = ",".join(info["courses"][:4])
    extra = {"name": info["name"] or None, "bio": info["bio"],
             "location": info["location"] or None,
             "streak": info["streak"], "xp": info["xp"],
             "joined": info["joined"]}
    return await _emit_profile(
        stream, source="duolingo", kind="profile:social",
        username=info["username"],
        url=f"https://www.duolingo.com/profile/{info['username']}",
        confidence=88, info=info, extra=extra,
        specs=(("name", "name"), ("country", "location"),
               ("courses", "courses_text"), ("streak", "streak"),
               ("xp", "xp"), ("joined", "joined")))


THREADS_TITLE_RE = re.compile(r"^(.+?)\s*\(@([A-Za-z0-9._]+)\)")
THREADS_HANDLE_RE = re.compile(r"^[A-Za-z0-9._]{1,60}$")
JINA_READER_URL = "https://r.jina.ai/"


def parse_threads(body: str, username: str = "") -> dict:
    """Threads page meta: display name, followers, thread count and bio."""
    signals = parse_signals(body)
    title = signals.meta.get("og:title") or signals.title
    match = THREADS_TITLE_RE.match(title.strip())
    if not match:
        return {}
    name, handle = match.group(1).strip(), match.group(2)
    if username and handle.lower() != username.lower():
        return {}
    desc = signals.meta.get("og:description") or ""
    followers = ""
    count = re.search(r"([\d.,]+[KMB]?)\s+Followers", desc, re.I)
    if count:
        followers = count.group(1)
    parts = [part.strip() for part in desc.split("\u2022")]
    bio = " \u2022 ".join(parts[2:]).strip() if len(parts) >= 3 else ""
    bio = re.sub(r"\s*See the latest conversations.*$", "", bio).strip()
    return {"username": handle, "name": name, "bio": bio,
            "followers": followers}


def parse_threads_truescrape(data: Any, username: str = "") -> dict:
    """TrueScrape free-tool JSON for a public Threads profile."""
    payload = _truescrape_social_payload(data, "threads")
    if not payload:
        return {}
    handle = str(payload.get("handle") or payload.get("username")
                   or "").strip().lstrip("@")
    if not handle or not THREADS_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    display = str(payload.get("displayName") or payload.get("name")
                  or "").strip()
    bio = str(payload.get("bio") or "").strip()
    raw_links = payload.get("externalLinks")
    if not isinstance(raw_links, list):
        raw_links = []
    links = _social_links(raw_links, skip_hosts=("threads.net",
                                                 "threads.com"))
    followers = _social_count(payload.get("followerCount"))
    posts = _social_count(payload.get("postCount"))
    avatar = str(payload.get("avatarUrl") or "")
    return {
        "username": handle,
        "name": display or handle,
        "bio": bio[:300],
        "followers": followers,
        "posts": posts,
        "links": links[:6],
        "verified": bool(payload.get("verified")),
        "avatar": avatar,
        "id": str(payload.get("id") or ""),
    }


async def threads_full(session, username, stream, limiter=None):
    """Threads profile from the page, then TrueScrape, then Jina HTML."""
    handle = str(username or "").strip().lstrip("@")
    if not handle or not THREADS_HANDLE_RE.fullmatch(handle):
        return []
    info: dict = {}
    resolver = ""
    confidence = 90
    page = await fetch_page(
        session, "GET", f"https://www.threads.net/@{quote(handle, safe='')}",
        limiter=limiter, timeout=15)
    if not page.error and page.status == 200:
        info = parse_threads(page.body or "", handle)
    if not info:
        try:
            payload = await _post_json(
                session, TRUESCRAPE_TOOL_URL,
                {"tool": "threads-profile-viewer",
                 "endpoint": "threads.profile",
                 "params": {"handle": handle}},
                headers=dict(TRUESCRAPE_HEADERS, Referer=
                             "https://truescrape.com/tools/threads-profile-viewer"),
                limiter=limiter, timeout=20)
            info = parse_threads_truescrape(payload, handle)
            if info:
                resolver, confidence = "truescrape", 84
        except Exception as exc:
            debug_log("threads truescrape fallback", exc)
    if not info:
        try:
            target = f"https://www.threads.com/@{quote(handle, safe='')}"
            jina = await fetch_page(
                session, "GET", JINA_READER_URL + target,
                headers=dict(HEADERS, **{"X-Return-Format": "html"}),
                limiter=limiter, timeout=25)
            if not jina.error and jina.status == 200:
                info = parse_threads(jina.body or "", handle)
                if info:
                    resolver, confidence = "jina", 80
        except Exception as exc:
            debug_log("threads jina fallback", exc)
    if not info:
        return []
    parts = []
    followers = info.get("followers") or ""
    bio = info.get("bio") or ""
    if followers:
        parts.append(f"followers={followers}")
    if bio:
        parts.append(f"bio={bio[:70]}")
    extra = {"name": info["name"], "bio": bio, "followers": followers,
             "username": info.get("username") or handle}
    for key in ("links", "avatar", "id", "posts"):
        value = info.get(key)
        if value:
            extra[key] = value
    if info.get("verified"):
        extra["verified"] = True
    if resolver:
        extra["resolver"] = resolver
    hit = Hit("threads", "profile:social", info["name"],
              detail="  ".join(parts) or "profile",
              url=f"https://www.threads.net/@{info['username']}",
              confidence=confidence, extra=extra)
    await stream.emit(hit)
    return [hit]


def parse_soundcloud(body: str) -> dict:
    """SoundCloud page: display name and any contact email in the bio."""
    signals = parse_signals(body)
    title = (signals.meta.get("og:title") or signals.title).strip()
    if not title or title.lower() == "soundcloud":
        return {}
    desc = signals.meta.get("og:description") or ""
    # Only the published bio field; page chrome carries support addresses.
    emails = []
    for email in extract_emails(desc)[:3]:
        local = email.split("@", 1)[0]
        role = local.split("+", 1)[0]
        if role in IDENTITY_ROLE_EMAILS or any(
                role.startswith(prefix + "-")
                for prefix in IDENTITY_ROLE_EMAILS):
            continue
        if any(skip in email for skip in IDENTITY_EMAIL_SKIP):
            continue
        if email not in emails:
            emails.append(email)
    return {"name": title, "bio": desc[:240], "emails": emails}


async def soundcloud_full(session, username, stream, limiter=None):
    page = await fetch_page(
        session, "GET", f"https://soundcloud.com/{quote(username, safe='')}",
        limiter=limiter, timeout=15)
    if page.error or page.status != 200:
        return []
    info = parse_soundcloud(page.body)
    if not info:
        return []
    parts = []
    if info["emails"]:
        parts.append("email=" + ", ".join(info["emails"][:2]))
    if info["bio"]:
        parts.append(f"bio={info['bio'][:60]}")
    hit = Hit("soundcloud", "profile:social", info["name"],
              detail="  ".join(parts) or "profile",
              url=f"https://soundcloud.com/{username}", confidence=88,
              extra={"name": info["name"], "bio": info["bio"],
                     "emails": info["emails"]})
    await stream.emit(hit)
    return [hit]


SNAPCHAT_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,50}$")


def _snapchat_handle_from_url(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else "https://" + raw)
    if _platform_base_host(parsed.hostname or "") != "snapchat.com":
        return ""
    parts = [part for part in parsed.path.split("/") if part]
    if not parts:
        return ""
    handle = parts[0].lstrip("@")
    if handle.lower() == "add" and len(parts) > 1:
        handle = parts[1].lstrip("@")
    if handle.lower() in ("add", "spotlight", "discover", "stories"):
        return ""
    return handle if SNAPCHAT_HANDLE_RE.fullmatch(handle) else ""


def parse_snapchat(body: str, username: str = "") -> dict:
    """Snapchat public page or Jina HTML: display name and public fields."""
    body = body or ""
    signals = parse_signals(body)
    meta_title = (signals.meta.get("og:title") or "").strip()
    title = meta_title or signals.title.strip()
    name = handle = ""
    match = re.match(r"^(.+?)\s+on Snapchat!?$", title, re.I)
    if match:
        name = match.group(1).strip()
    else:
        page_title = signals.title.strip()
        match = re.search(r"\(@([A-Za-z0-9._-]+)\)", page_title)
        if match and "snapchat" in page_title.lower():
            handle = match.group(1).strip()
            name = re.split(r"\s*\(@", page_title, maxsplit=1)[0].strip()
    if not name or name.lower() in ("snapchat", "someone"):
        return {}
    if not handle:
        handle = (_snapchat_handle_from_url(signals.meta.get("og:url", ""))
                  or _snapchat_handle_from_url(
                      signals.meta.get("canonical", "")))
    wanted = str(username or "").strip().lstrip("@")
    if wanted:
        if handle and handle.lower() != wanted.lower():
            return {}
        if not handle and wanted.lower() not in body.lower():
            return {}
    bio = ""
    found = re.search(
        r'data-testid="profile-bio"[^>]*>(.*?)</(?:p|div|span)>',
        body, re.S)
    if found:
        bio = strip_tags(html.unescape(found.group(1))).strip()
    desc = signals.meta.get("og:description") or ""
    if not bio and desc and not re.match(
            r"^.+ is on Snapchat!?$", desc.strip(), re.I):
        bio = desc.strip()
    if not bio:
        full_desc = signals.meta.get("description") or ""
        pieces = [piece.strip() for piece in full_desc.split("|")]
        for piece in pieces[2:]:
            if piece and not piece.lower().startswith(
                    ("last updated", "see ")):
                bio = piece
                break
    followers = ""
    found = re.search(r'\\?"subscriberCount\\?"\s*:\s*(\d+)', body)
    if found:
        followers = _social_count(int(found.group(1)))
    if not followers:
        full_desc = signals.meta.get("description") or ""
        found = re.search(
            r"\|?\s*([\d.,]+[KMB]?)\s+Subscribers", full_desc, re.I)
        if found:
            followers = found.group(1)
    links: List[str] = []
    found = re.search(
        r'\\?"websiteUrl\\?"\s*:\s*\\?"((?:[^"\\]|\\.)*)\\?"', body)
    if found:
        link = found.group(1).replace('\\"', '"').replace("\\/", "/")
        links = _social_links(link, skip_hosts=("snapchat.com",))
    emails = _social_emails(bio, desc)
    return {"username": handle or wanted, "name": name,
            "bio": bio[:300], "followers": followers,
            "links": links[:6], "emails": emails,
            "avatar": signals.meta.get("og:image", ""),
            "verified": "Verified profile badge" in body}


def parse_snapchat_truescrape(data: Any, username: str = "") -> dict:
    """TrueScrape free-tool JSON for a public Snapchat profile."""
    payload = _truescrape_social_payload(data, "snapchat")
    if not payload:
        return {}
    handle = str(payload.get("handle") or payload.get("username")
                 or "").strip().lstrip("@")
    if not handle or not SNAPCHAT_HANDLE_RE.fullmatch(handle):
        return {}
    wanted = str(username or "").strip().lstrip("@")
    if wanted and handle.lower() != wanted.lower():
        return {}
    display = str(payload.get("displayName") or payload.get("name")
                  or "").strip()
    bio = str(payload.get("bio") or "").strip()
    raw_links = payload.get("externalLinks")
    if not isinstance(raw_links, list):
        raw_links = []
    links = _social_links(raw_links, skip_hosts=("snapchat.com",))
    emails = _social_emails(bio, payload.get("email"))
    followers = _social_count(
        payload.get("followerCount")
        if payload.get("followerCount") is not None
        else payload.get("followers"))
    following = _social_count(payload.get("followingCount"))
    posts = _social_count(payload.get("postCount"))
    return {
        "username": handle,
        "name": display or handle,
        "bio": bio[:300],
        "followers": followers,
        "following": following,
        "posts": posts,
        "links": links[:6],
        "emails": emails,
        "verified": bool(payload.get("verified")),
        "private": bool(payload.get("isPrivate")
                       or payload.get("private")),
        "avatar": str(payload.get("avatarUrl")
                      or payload.get("profilePictureUrl") or ""),
        "id": str(payload.get("id") or ""),
        "location": str(payload.get("location") or "").strip()[:80],
        "created_at": str(payload.get("createdAt") or ""),
    }


async def snapchat_full(session, username, stream, limiter=None):
    """Snapchat profile from the page, then TrueScrape, then Jina HTML."""
    handle = str(username or "").strip().lstrip("@")
    if not handle or not SNAPCHAT_HANDLE_RE.fullmatch(handle):
        return []
    info: dict = {}
    resolver = ""
    confidence = 86
    page = await fetch_page(
        session, "GET",
        f"https://www.snapchat.com/add/{quote(handle, safe='')}",
        limiter=limiter, timeout=15)
    if not page.error and page.status == 200 and not bot_wall(
            page.body or "", getattr(page, "content_type", "")):
        info = parse_snapchat(page.body or "", handle)
    if not info:
        try:
            payload = await _post_json(
                session, TRUESCRAPE_TOOL_URL,
                {"tool": "snapchat-profile-viewer",
                 "endpoint": "snapchat.profile",
                 "params": {"handle": handle}},
                headers=dict(
                    TRUESCRAPE_HEADERS,
                    Referer="https://truescrape.com/tools/"
                            "snapchat-profile-viewer"),
                limiter=limiter, timeout=20)
            info = parse_snapchat_truescrape(payload, handle)
            if info:
                resolver, confidence = "truescrape", 84
        except Exception as exc:
            debug_log("snapchat truescrape fallback", exc)
    if not info:
        try:
            target = ("https://www.snapchat.com/add/"
                      f"{quote(handle, safe='')}")
            jina = await fetch_page(
                session, "GET", JINA_READER_URL + target,
                headers=dict(HEADERS, **{"X-Return-Format": "html"}),
                limiter=limiter, timeout=25)
            if not jina.error and jina.status == 200:
                info = parse_snapchat(jina.body or "", handle)
                if info:
                    resolver, confidence = "jina", 80
        except Exception as exc:
            debug_log("snapchat jina fallback", exc)
    if not info:
        return []
    uname = info.get("username") or handle
    url = f"https://www.snapchat.com/add/{quote(uname, safe='')}"
    parts: List[str] = []
    if info.get("followers"):
        parts.append(f"followers={info['followers']}")
    if info.get("bio"):
        parts.append("bio=" + _clip(info["bio"], 70))
    if info.get("links"):
        parts.append("link=" + str(info["links"][0])[:80])
    if info.get("emails"):
        parts.append("email=" + ", ".join(info["emails"][:2]))
    extra = {
        "username": uname,
        "usernames": ([uname] if USERNAME_RE.fullmatch(uname) else []),
        "name": info.get("name") or uname,
        "display_name": info.get("name") or "",
        "bio": info.get("bio") or "",
        "followers": info.get("followers") or "",
        "following": info.get("following") or "",
        "posts": info.get("posts") or "",
        "links": info.get("links") or [],
        "emails": info.get("emails") or [],
        "avatar": info.get("avatar") or "",
        "verified": bool(info.get("verified")),
        "private": bool(info.get("private")),
        "id": info.get("id") or "",
        "location": info.get("location") or "",
        "platform": "snapchat",
        "profile_url": url,
    }
    if info.get("created_at"):
        extra["created_at"] = info["created_at"]
    if resolver:
        extra["resolver"] = resolver
    hit = Hit("snapchat", "profile:social", info.get("name") or uname,
              detail="  ".join(parts) or "public display name",
              url=url, confidence=confidence, extra=extra)
    await stream.emit(hit)
    return [hit]


def _pgp_packet_body(raw: bytes) -> Tuple[int, bytes]:
    """Tag and body of the first OpenPGP packet, or (0, b'')."""
    if len(raw) < 2 or not raw[0] & 0x80:
        return 0, b""
    tag = raw[0]
    if tag & 0x40:
        tag_id = tag & 0x3f
        first = raw[1]
        pos = 2
        if first < 192:
            length = first
        elif first < 224:
            if len(raw) < 3:
                return 0, b""
            length = ((first - 192) << 8) + raw[2] + 192
            pos = 3
        elif first == 255:
            if len(raw) < 6:
                return 0, b""
            length = int.from_bytes(raw[2:6], "big")
            pos = 6
        else:
            return 0, b""
    else:
        tag_id = (tag >> 2) & 0x0f
        length_type = tag & 3
        if length_type == 0:
            length, pos = raw[1], 2
        elif length_type == 1:
            if len(raw) < 3:
                return 0, b""
            length, pos = int.from_bytes(raw[1:3], "big"), 3
        elif length_type == 2:
            if len(raw) < 5:
                return 0, b""
            length, pos = int.from_bytes(raw[1:5], "big"), 5
        else:
            return 0, b""
    return tag_id, raw[pos:pos + length]


def pgp_fingerprint(armor: str) -> str:
    """SHA-1 fingerprint of a v4 public key block, uppercase hex."""
    text = str(armor or "")
    start = text.find("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    end = text.find("-----END PGP PUBLIC KEY BLOCK-----")
    if start < 0 or end <= start:
        return ""
    lines = text[start:end].splitlines()
    index = 1
    while index < len(lines) and lines[index].strip():
        index += 1
    payload = "".join(line.strip() for line in lines[index:] if line.strip())
    if not payload:
        return ""
    try:
        raw = base64.b64decode(payload, validate=False)
    except B64_ERRORS:
        return ""
    tag, body = _pgp_packet_body(raw)
    if tag != 6 or len(body) < 6 or body[0] != 4:
        return ""
    digest = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big")
                          + body).hexdigest().upper()
    return digest


async def openpgp_check(session, email, stream, limiter=None):
    """keys.openpgp.org publishes only keys whose email the owner verified."""
    if not EMAIL_RE.fullmatch(email):
        return []
    page = await fetch_page(
        session, "GET",
        "https://keys.openpgp.org/vks/v1/by-email/"
        + quote(email, safe="@"),
        headers=dict(HEADERS, Accept="application/pgp-keys"),
        limiter=limiter, timeout=15)
    if page.error or page.status != 200:
        return []
    if "BEGIN PGP PUBLIC KEY BLOCK" not in page.body:
        return []
    fingerprint = pgp_fingerprint(page.body)
    detail = "email verified by a published PGP key"
    if fingerprint:
        detail += f"  fingerprint={fingerprint}"
    hit = Hit("openpgp", "contact", email, detail=detail,
              url="https://keys.openpgp.org/search?q=" + quote(email),
              confidence=90,
              extra={"email": email, "verified_email": email,
                     "fingerprint": fingerprint})
    await stream.emit(hit)
    return [hit]


async def steam_vanity(session, username, stream, limiter=None):
    return await steam_full(session, username, stream, limiter)


async def roblox_username(session, username, stream, limiter=None):
    page = await fetch_page(
        session, "POST", "https://users.roblox.com/v1/usernames/users",
        headers={**HEADERS, "Content-Type": "application/json"},
        json_body={"usernames": [username], "excludeBannedUsers": False},
        limiter=limiter)
    if page.error or page.status != 200:
        return []
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    items = data.get("data") if isinstance(data, dict) else None
    if not items:
        return []
    user = items[0]
    user_id = user.get("id")
    if not user_id:
        return []
    return await roblox_lookup(session, str(user_id), stream, limiter)


async def roblox_any(session, target, stream, limiter=None):
    """A numeric Roblox user id or a public Roblox username."""
    target = str(target or "").strip()
    if ROBLOX_ID_RE.fullmatch(target):
        return await roblox_lookup(session, target, stream, limiter)
    return await roblox_username(session, target, stream, limiter)


async def avatar_correlation(session, hits, stream, limiter=None):
    candidates = []
    for hit in hits:
        url = (hit.extra or {}).get("avatar")
        if isinstance(url, str) and url.startswith("https://"):
            candidates.append((hit, url))
    groups: Dict[str, List[str]] = {}
    hashes: Dict[str, Tuple[str, int]] = {}
    for hit, url in candidates[:6]:
        if url not in hashes:
            hashes[url] = await fetch_image_hash(session, url, limiter)
        digest, size = hashes[url]
        if not digest:
            continue
        extra = hit.extra if isinstance(hit.extra, dict) else {}
        extra["avatar_hash"] = digest
        extra["avatar_size"] = size
        hit.extra = extra
        groups.setdefault(digest, []).append(hit.source)
    out = []
    for digest, sources in groups.items():
        unique = sorted(set(sources))
        if len(unique) < 2:
            continue
        hit = Hit("correlation", "avatar",
                  f"{len(unique)} sources share an avatar",
                  detail=", ".join(unique), confidence=92,
                  extra={"sha256": digest, "sources": unique})
        await stream.emit(hit)
        out.append(hit)
    return out


def parse_dns(data: dict) -> Dict[str, List[str]]:
    names = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
             16: "TXT", 28: "AAAA"}
    out: Dict[str, List[str]] = {}
    if not isinstance(data, dict):
        return out
    for answer in data.get("Answer") or []:
        if not isinstance(answer, dict):
            continue
        try:
            rtype = int(answer.get("type", 0))
        except (TypeError, ValueError):
            continue
        raw_data = answer.get("data")
        value = "" if raw_data is None else str(raw_data).strip()
        if not value:
            continue
        key = names.get(rtype, str(rtype))
        out.setdefault(key, []).append(value)
    return out


async def doh_query(session, name, rtype, limiter=None):
    page = await fetch_page(
        session, "GET", "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": rtype},
        headers={**HEADERS, "Accept": "application/dns-json"},
        limiter=limiter, timeout=10)
    if page.error or page.status != 200:
        return []
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    return parse_dns(data).get(rtype, [])


async def dns_full(session, domain, stream, limiter=None):
    types = ("A", "AAAA", "MX", "NS", "TXT")
    results = await asyncio.gather(
        *(doh_query(session, domain, rtype, limiter) for rtype in types),
        return_exceptions=True)
    records = {}
    for rtype, values in zip(types, results):
        if isinstance(values, list) and values:
            records[rtype] = values[:5]
    if not records:
        return []
    parts = []
    for rtype in types:
        values = records.get(rtype)
        if values:
            parts.append(f"{rtype}={', '.join(values[:2])}")
    hit = Hit("dns", "domain", domain, detail="  ".join(parts)[:160],
              confidence=90, extra=records)
    await stream.emit(hit)
    return [hit]


def parse_dmarc(record: str) -> dict:
    out = {}
    for part in (record or "").split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        if key:
            out[key] = value.strip()
    return out


def parse_spf_ips(record: str) -> List[str]:
    """Authorized sender addresses inside one SPF record."""
    out: List[str] = []
    for token in str(record or "").split():
        low = token.lower()
        if not low.startswith(("ip4:", "ip6:")):
            continue
        candidate = token.split(":", 1)[1].split("/", 1)[0].strip()
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip.is_global and str(ip) not in out:
            out.append(str(ip))
    return out


def spf_includes(record: str) -> List[str]:
    """Domains that one SPF record includes or redirects to."""
    out: List[str] = []
    for token in str(record or "").split():
        low = token.lower()
        if low.startswith("include:"):
            value = token.split(":", 1)[1]
        elif low.startswith("redirect="):
            value = token.split("=", 1)[1]
        else:
            continue
        value = value.strip().rstrip(".").lower()
        # SPF include hosts often start with an underscore (_spf.google.com).
        if value and re.fullmatch(
                r"(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}"
                r"(?:\.[A-Za-z0-9_-]{1,63})+", value) and value not in out:
            out.append(value)
    return out


async def collect_spf_ips(session, record: str, limiter=None, depth: int = 0,
                          seen: Optional[set] = None) -> List[str]:
    """Follow include: up to 3 levels and collect the real sender IPs."""
    ips = parse_spf_ips(record)
    seen = seen if seen is not None else set()
    if depth >= 3:
        return ips[:8]
    for host in spf_includes(record)[:4]:
        if host in seen:
            continue
        seen.add(host)
        for raw in await doh_query(session, host, "TXT", limiter):
            text = str(raw).strip().strip('"')
            if "v=spf1" not in text.lower():
                continue
            for ip in await collect_spf_ips(session, text, limiter,
                                            depth + 1, seen):
                if ip not in ips:
                    ips.append(ip)
            break
        if len(ips) >= 8:
            break
    return ips[:8]


async def email_policy(session, domain, stream, limiter=None):
    """SPF and DMARC records: policy, includes and authorized sender IPs."""
    txt, dmarc = await asyncio.gather(
        doh_query(session, domain, "TXT", limiter),
        doh_query(session, f"_dmarc.{domain}", "TXT", limiter))
    def clean(row: str) -> str:
        return (row or "").strip().strip('"').strip()

    spf = next((clean(row) for row in txt
                if "v=spf1" in clean(row).lower()), "")
    record = next((clean(row) for row in dmarc
                   if clean(row).lower().startswith("v=dmarc1")), "")
    if not spf and not record:
        return []
    policy = parse_dmarc(record)
    spf_all = next((part for part in spf.lower().split()
                    if part.endswith("all")), "")
    parts = []
    if record:
        parts.append(f"dmarc={policy.get('p', '?')}")
        if policy.get("rua"):
            parts.append("rua=yes")
    if spf:
        parts.append(f"spf={spf_all or 'present'}")
    spf_ips = await collect_spf_ips(session, spf, limiter) if spf else []
    if spf_ips:
        parts.append("ips=" + ", ".join(spf_ips[:3]))
    hit = Hit("email-policy", "domain", domain,
              detail="  ".join(parts), confidence=82,
              extra={"dmarc": record, "policy": policy.get("p"),
                     "rua": policy.get("rua"), "spf": spf,
                     "spf_all": spf_all, "A": spf_ips[:6],
                     "spf_ips": spf_ips[:6]})
    await stream.emit(hit)
    hits = [hit]
    for ip in spf_ips[:3]:
        ip_hit = Hit("spf-ip", "ip", ip,
                     detail=(f"authorized email sender IP in {domain} SPF "
                             "(mail infrastructure, not site IP)"),
                     confidence=85,
                     extra={"A": [ip], "ip": ip, "domain": domain,
                            "infra": True, "not_site_ip": True})
        await stream.emit(ip_hit)
        hits.append(ip_hit)
    return hits


def parse_rdap(data: dict) -> dict:
    out = {"registrar": "", "created": "", "expires": "", "updated": "",
           "status": [], "nameservers": []}
    if not isinstance(data, dict):
        return out
    event_keys = {"registration": "created", "expiration": "expires",
                  "last changed": "updated"}
    for event in data.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        key = event_keys.get(action, action)
        value = str(event.get("eventDate", ""))
        if key in out and value:
            out[key] = value
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        if "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray") or []
        if isinstance(vcard, list) and len(vcard) > 1 \
                and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    out["registrar"] = str(item[3])
                    break
    status = data.get("status")
    if isinstance(status, str):
        status = [status]
    out["status"] = [str(s) for s in status or [] if s is not None]
    for nameserver in data.get("nameservers") or []:
        if isinstance(nameserver, dict) and nameserver.get("ldhName"):
            out["nameservers"].append(str(nameserver["ldhName"]).lower())
    return out


def _rdap_vcard(entity: dict) -> Tuple[str, List[str]]:
    """Display name and email addresses from one RDAP vcardArray."""
    name = ""
    emails: List[str] = []
    vcard = entity.get("vcardArray") if isinstance(entity, dict) else None
    if not isinstance(vcard, list) or len(vcard) < 2 \
            or not isinstance(vcard[1], list):
        return name, emails
    for item in vcard[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        key = str(item[0]).lower()
        value = "" if item[3] is None else str(item[3]).strip()
        if key == "fn" and value:
            name = value
        elif key == "email" and "@" in value:
            email = value.lower()
            if email not in emails:
                emails.append(email)
    return name, emails


def _rdap_entity_rows(entities: Any,
                      inherited: Optional[List[str]] = None) -> List[dict]:
    """Flatten the nested RDAP entities, keeping their roles."""
    rows: List[dict] = []
    parent = list(inherited or [])
    for entity in entities if isinstance(entities, list) else []:
        if not isinstance(entity, dict):
            continue
        raw_roles = entity.get("roles")
        if isinstance(raw_roles, str):
            raw_roles = [raw_roles]
        roles = [str(role).lower() for role in (raw_roles or parent)
                 if role is not None and str(role).strip()]
        if not roles:
            roles = list(parent)
        name, emails = _rdap_vcard(entity)
        if name or emails:
            rows.append({"name": name, "emails": emails, "roles": roles,
                         "handle": str(entity.get("handle") or "")})
        rows.extend(_rdap_entity_rows(entity.get("entities"), roles))
    return rows


def parse_ip_rdap(data: Any) -> dict:
    """Network, range, country and abuse mailbox from an IP RDAP answer."""
    out = {"network": "", "handle": "", "range": "", "country": "",
           "cidrs": [], "abuse": [], "org": ""}
    if not isinstance(data, dict):
        return out
    out["network"] = str(data.get("name") or "").strip()
    out["handle"] = str(data.get("handle") or "").strip()
    out["country"] = str(data.get("country") or "").strip()
    start = str(data.get("startAddress") or "").strip()
    end = str(data.get("endAddress") or "").strip()
    if start and end:
        out["range"] = f"{start}-{end}"
    for cidr in data.get("cidr0_cidrs") or []:
        if not isinstance(cidr, dict):
            continue
        prefix = cidr.get("v4prefix") or cidr.get("v6prefix")
        length = cidr.get("length")
        if prefix and length is not None:
            value = f"{prefix}/{length}"
            if value not in out["cidrs"]:
                out["cidrs"].append(value)
    rows = _rdap_entity_rows(data.get("entities"))
    for row in rows:
        if "abuse" not in row["roles"]:
            continue
        for email in row["emails"]:
            if email not in out["abuse"]:
                out["abuse"].append(email)
    # The network owner, not the abuse desk or a technical contact, names
    # the organisation. Prefer registrant/owner roles when present.
    def _org_rank(roles: List[str]) -> int:
        if any(role in roles for role in ("registrant", "owner")):
            return 0
        if any(role in roles for role in ("administrative", "tech",
                                          "technical", "billing")):
            return 2
        if "abuse" in roles:
            return 99
        return 1

    candidates = [row for row in rows
                  if row["name"] and "abuse" not in row["roles"]]
    if candidates:
        candidates.sort(key=lambda row: _org_rank(row["roles"]))
        out["org"] = candidates[0]["name"]
    if not out["network"]:
        out["network"] = out["org"]
    return out


def parse_ipapi_is(data: Any) -> dict:
    """ASN, company, place and proxy flags from ipapi.is."""
    out = {"asn": "", "org": "", "company": "", "city": "",
           "region": "", "country": "", "hostname": "", "flags": []}
    if not isinstance(data, dict) or data.get("error"):
        return out
    asn = data.get("asn")
    if isinstance(asn, dict):
        out["asn"] = str(asn.get("asn") or asn.get("org") or "").strip()
        out["org"] = str(asn.get("org") or "").strip()
    elif asn:
        out["asn"] = str(asn).strip()
    if data.get("company"):
        out["company"] = str(data["company"]).strip()
    if data.get("org"):
        out["org"] = str(data["org"]).strip()
    for key in ("city", "region", "country", "hostname"):
        if data.get(key):
            out[key] = str(data[key]).strip()
    for key in ("is_proxy", "is_datacenter", "is_vpn", "is_tor",
                "is_abuser", "is_bogon"):
        if data.get(key) is True:
            out["flags"].append(key[3:])
    return out


class _TableParser(HTMLParser):
    """Collect table rows as lists of cell text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: List[List[str]] = []
        self._row: Optional[List[str]] = None
        self._cell: Optional[List[str]] = None

    def handle_starttag(self, tag: str,
                        attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        if tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("td", "th") and self._cell is not None:
            if self._row is not None:
                self._row.append(_clean_text("".join(self._cell)))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None
            self._cell = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)


def parse_rapiddns(text: str) -> List[str]:
    """Hostnames from a RapidDNS same-IP table, parsed as HTML."""
    parser = _TableParser()
    try:
        parser.feed(str(text or ""))
        parser.close()
    except (ValueError, UnicodeError) as exc:
        debug_log("parse_rapiddns", exc)
    out: List[str] = []
    for cells in parser.rows:
        if len(cells) < 2:
            continue
        host = cells[0].lower().strip(".")
        if DOMAIN_RE.fullmatch(host) and host not in out:
            out.append(host)
    return out


async def rdap_lookup(session, domain, stream, limiter=None):
    page = await fetch_page(
        session, "GET", f"https://rdap.org/domain/{quote(domain, safe='')}",
        headers={**HEADERS, "Accept": "application/rdap+json"},
        limiter=limiter, timeout=15)
    if page.error or page.status != 200:
        return []
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    info = parse_rdap(data)
    if not any((info["registrar"], info["created"], info["nameservers"])):
        return []
    parts = []
    if info["registrar"]:
        parts.append(f"registrar={info['registrar']}")
    if info["created"]:
        parts.append(f"created={info['created'][:10]}")
    if info["expires"]:
        parts.append(f"expires={info['expires'][:10]}")
    if info["nameservers"]:
        parts.append(f"ns={', '.join(info['nameservers'][:3])}")
    hit = Hit("rdap", "domain", domain, detail="  ".join(parts)[:180],
              confidence=90, extra=info)
    await stream.emit(hit)
    return [hit]


async def ip_rdap(session, ip, stream, limiter=None):
    """Who announces the address, and which abuse mailbox handles it."""
    data = None
    for base in ("https://rdap.org/ip/",
                 "https://rdap.arin.net/bootstrap/ip/"):
        page = await fetch_page(
            session, "GET", base + quote(ip, safe=""),
            headers={**HEADERS, "Accept": "application/rdap+json"},
            limiter=limiter, timeout=15)
        if page.error or page.status != 200:
            continue
        try:
            data = json.loads(page.body)
        except PARSE_ERRORS:
            data = None
        if isinstance(data, dict):
            break
    info = parse_ip_rdap(data)
    if not any((info["network"], info["range"], info["abuse"])):
        return []
    parts = []
    if info["network"]:
        parts.append(f"network={info['network']}")
    if info["range"]:
        parts.append(f"range={info['range']}")
    if info["country"]:
        parts.append(f"country={info['country']}")
    if info["abuse"]:
        parts.append(f"abuse={info['abuse'][0]}")
    hit = Hit("rdap-ip", "ip", ip, detail="  ".join(parts)[:180],
              url=f"https://rdap.org/ip/{ip}", confidence=90, extra=info)
    await stream.emit(hit)
    return [hit]


async def ipapi_is(session, ip, stream, limiter=None):
    """ASN, company and proxy/datacenter flags without a key."""
    data = await _json_page(session, "https://api.ipapi.is/",
                            params={"q": ip}, limiter=limiter, timeout=12)
    info = parse_ipapi_is(data)
    if not any((info["asn"], info["company"], info["city"])):
        return []
    parts = []
    if info["company"]:
        parts.append(f"company={info['company']}")
    if info["asn"]:
        parts.append(f"asn={info['asn']}")
    place = ", ".join(part for part in (info["city"], info["country"])
                      if part)
    if place:
        parts.append(f"place={place}")
    if info["hostname"]:
        parts.append(f"host={info['hostname']}")
    if info["flags"]:
        parts.append("flags=" + ",".join(info["flags"]))
    hit = Hit("ipapi.is", "ip", ip, detail="  ".join(parts)[:180],
              url=f"https://ipapi.is/?q={ip}", confidence=88, extra=info)
    await stream.emit(hit)
    return [hit]


async def reverse_ip_hosts(session, ip, stream, limiter=None):
    """Domains that share the address. Co-hosting is a lead, not ownership."""
    source = "rapiddns"
    page = await fetch_page(
        session, "GET",
        f"https://rapiddns.io/sameip/{quote(ip, safe='')}?full=1",
        limiter=limiter, timeout=20)
    hosts = parse_rapiddns(page.body) if page.status == 200 else []
    if not hosts:
        page = await fetch_page(
            session, "GET", "https://api.hackertarget.com/reverseiplookup/",
            params={"q": ip}, limiter=limiter, timeout=20)
        if page.status == 200 and "error" not in page.body.lower()[:80]:
            source = "hackertarget"
            for raw in page.body.splitlines():
                host = raw.strip().lower().strip(".")
                if host.endswith(".arpa") or not DOMAIN_RE.fullmatch(host):
                    continue
                if host not in hosts:
                    hosts.append(host)
    hosts = hosts[:20]
    if not hosts:
        return []
    hits: List[Hit] = []
    summary = Hit(source, "hosts", f"{len(hosts)} domains on {ip}",
                  detail=("co-hosted, not proof  " + ", ".join(hosts[:5]))[:180],
                  confidence=60,
                  extra={"hosts": hosts, "ip": ip, "co_host": True})
    await stream.emit(summary)
    hits.append(summary)
    for host in hosts[:8]:
        hit = Hit(source, "host", host, detail=f"same address as {ip}",
                  confidence=55, extra={"ip": ip, "co_host": True})
        await stream.emit(hit)
        hits.append(hit)
    return hits


def parse_keyserver_uids(text: str) -> dict:
    """UID names and key ids from a keyserver index page."""
    out = {"uids": [], "names": [], "keyids": []}
    for raw in re.findall(r'uid">([^<]*)', str(text or "")):
        uid = html.unescape(raw).strip()
        if uid and uid not in out["uids"]:
            out["uids"].append(uid)
        match = re.match(r"(.+?)\s*<[^>]+>", uid)
        name = (match.group(1) if match else "").strip()
        if name and name not in out["names"]:
            out["names"].append(name)
    for keyid in re.findall(r"search=0x([0-9A-Fa-f]{8,40})",
                            str(text or "")):
        value = keyid.upper()
        if value not in out["keyids"]:
            out["keyids"].append(value)
    return out


def parse_orcid_search(data: Any) -> List[str]:
    """ORCID iDs from the public search API."""
    out: List[str] = []
    result = data.get("result") if isinstance(data, dict) else None
    for row in result if isinstance(result, list) else []:
        if not isinstance(row, dict):
            continue
        ident = row.get("orcid-identifier") or {}
        value = str((ident or {}).get("path") or "").strip()
        if re.fullmatch(r"\d{4}-\d{4}-\d{4}-\d{3}[\dX]", value) \
                and value not in out:
            out.append(value)
    return out


def parse_orcid_name(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    name = data.get("name") or {}
    given = str((name.get("given-names") or {}).get("value") or "").strip()
    family = str((name.get("family-name") or {}).get("value") or "").strip()
    return " ".join(part for part in (given, family) if part)


def parse_keyserver_mr(text: str) -> dict:
    """Names and key dates from the GnuPG machine-readable index."""
    out = {"uids": [], "names": [], "keyids": [], "created": []}
    for line in str(text or "").splitlines():
        fields = line.split(":")
        if line.startswith("pub:") and len(fields) > 4:
            keyid = fields[1].upper()[-16:] if len(fields[1]) >= 8 else ""
            if keyid and keyid not in out["keyids"]:
                out["keyids"].append(keyid)
            if fields[4].isdigit():
                created = _iso_date(fields[4])
                if created and created not in out["created"]:
                    out["created"].append(created)
        elif line.startswith("uid:") and len(fields) > 1:
            uid = unquote(fields[1]).strip()
            if uid and uid not in out["uids"]:
                out["uids"].append(uid)
            name = uid.split("<", 1)[0].strip().strip('"')
            if name and name not in out["names"]:
                out["names"].append(name)
    return out


async def keyserver_email(session, email, stream, limiter=None):
    """Names in keyserver UIDs. These are not verified; openpgp_check is."""
    if not EMAIL_RE.fullmatch(email):
        return []
    info = {"uids": [], "names": [], "keyids": [], "created": []}
    page = await fetch_page(
        session, "GET", "https://keyserver.ubuntu.com/pks/lookup",
        params={"op": "index", "options": "mr", "search": email},
        limiter=limiter, timeout=20)
    if page.status == 200:
        info = parse_keyserver_mr(page.body)
    if not info["uids"]:
        page = await fetch_page(
            session, "GET", "https://keyserver.ubuntu.com/pks/lookup",
            params={"op": "index", "search": email},
            limiter=limiter, timeout=20)
        if page.status == 200:
            html_info = parse_keyserver_uids(page.body)
            for key in ("uids", "names", "keyids"):
                info[key] = html_info[key]
    names = [name for name in info["names"]
             if _identity_clean(name, email.split("@")[0])]
    if not info["uids"]:
        return []
    detail = "uids=" + " | ".join(info["uids"][:3])
    if info["created"]:
        detail += "  key_created=" + min(info["created"])
    if info["keyids"]:
        detail += "  keyid=" + info["keyids"][0]
    detail = detail[:180] + "  not verified"
    hit = Hit("pgp-keyserver", "identity", names[0] if names else email,
              detail=detail, url="https://keyserver.ubuntu.com/",
              confidence=80,
              extra={"email": email,
                     "name": names[0] if names else "", "names": names[:4],
                     "uids": info["uids"][:6],
                     "keyids": info["keyids"][:3],
                     "created": min(info["created"]) if info["created"] else "",
                     "verified": False})
    await stream.emit(hit)
    return [hit]


async def proton_pks_check(session, email, stream, limiter=None):
    """Proton publishes a key for an address that it hosts."""
    if not EMAIL_RE.fullmatch(email):
        return []
    page = await fetch_page(
        session, "GET", "https://api.protonmail.ch/pks/lookup",
        params={"op": "get", "search": email},
        limiter=limiter, timeout=15)
    if page.error or page.status != 200 \
            or "BEGIN PGP PUBLIC KEY BLOCK" not in page.body:
        return []
    fingerprint = pgp_fingerprint(page.body)
    detail = "Proton-hosted PGP key"
    if fingerprint:
        detail += f"  fingerprint={fingerprint}"
    hit = Hit("proton-pgp", "identity", email, detail=detail,
              url="https://api.protonmail.ch/pks/lookup?op=get&search="
                  + quote(email), confidence=92,
              extra={"email": email, "verified_email": email,
                     "fingerprint": fingerprint, "proton": True})
    await stream.emit(hit)
    return [hit]


async def orcid_email(session, email, stream, limiter=None):
    """ORCID records that publish this address."""
    if not EMAIL_RE.fullmatch(email):
        return []
    data = await _json_page(
        session, "https://pub.orcid.org/v3.0/search/",
        params={"q": f"email:{email}"},
        headers={**HEADERS, "Accept": "application/json"},
        limiter=limiter, timeout=20)
    hits: List[Hit] = []
    for orcid_id in parse_orcid_search(data)[:2]:
        person = await _json_page(
            session, f"https://pub.orcid.org/v3.0/{orcid_id}/person",
            headers={**HEADERS, "Accept": "application/json"},
            limiter=limiter, timeout=15)
        name = parse_orcid_name(person)
        detail = f"orcid={orcid_id}"
        if name:
            detail = f"name={name}  " + detail
        hit = Hit("orcid", "identity", name or orcid_id, detail=detail,
                  url=f"https://orcid.org/{orcid_id}", confidence=88,
                  extra={"orcid": orcid_id, "name": name, "email": email})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def duolingo_email_search(session, email, stream, limiter=None):
    """A Duolingo account that publishes this address."""
    if not EMAIL_RE.fullmatch(email):
        return []
    data = await _json_page(
        session, "https://www.duolingo.com/2017-06-30/users",
        params={"email": email}, limiter=limiter, timeout=15)
    users = data.get("users") if isinstance(data, dict) else None
    row = users[0] if isinstance(users, list) and users \
        and isinstance(users[0], dict) else {}
    username = str(row.get("username") or "").strip()
    name = str(row.get("name") or "").strip()
    country = str(row.get("profileCountry") or "").strip()
    if not username and not name:
        return []
    parts = []
    if username:
        parts.append(f"user={username}")
    if name:
        parts.append(f"name={name}")
    if len(country) > 1:
        parts.append(f"country={country}")
    hit = Hit("duolingo-email", "identity", name or username,
              detail="  ".join(parts),
              url=(f"https://www.duolingo.com/profile/{username}"
                   if username else ""),
              confidence=88,
              extra={"username": username,
                     "usernames": [username] if username else [],
                     "name": name, "location": country if len(country) > 1 else "",
                     "email": email})
    await stream.emit(hit)
    return [hit]


def parse_gravatar_v3(data: Any) -> dict:
    """Gravatar v3 profile: name, place, work and verified accounts."""
    out = {"name": "", "location": "", "bio": "", "accounts": [],
           "links": [], "job_title": "", "company": "", "pronouns": "",
           "profile_url": "", "avatar": ""}
    if not isinstance(data, dict) or not data:
        return {}
    first = str(data.get("first_name") or "").strip()
    last = str(data.get("last_name") or "").strip()
    out["name"] = (" ".join(part for part in (first, last) if part).strip()
                   or str(data.get("display_name") or "").strip())
    avatar = data.get("avatar_url") or data.get("avatar") \
        or data.get("profile_image") or ""
    if isinstance(avatar, dict):
        avatar = avatar.get("url") or avatar.get("src") or ""
    if isinstance(avatar, str) and avatar.startswith("https://"):
        out["avatar"] = avatar.strip()
    out["location"] = str(data.get("location") or "").strip()
    out["bio"] = str(data.get("description") or "").strip()
    out["job_title"] = str(data.get("job_title") or "").strip()
    out["company"] = str(data.get("company") or "").strip()
    out["pronouns"] = str(data.get("pronouns") or "").strip()
    out["profile_url"] = str(data.get("profile_url") or "").strip()
    for row in data.get("verified_accounts") or []:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or "").strip()
        service = str(row.get("service_label") or row.get("service_type")
                      or row.get("service_icon") or "").strip()
        if url.startswith("http") or service:
            out["accounts"].append({
                "site": service or "verified",
                "username": str(row.get("username") or ""),
                "url": url[:140]})
        if url.startswith("http") and url not in out["links"]:
            out["links"].append(url[:140])
    for row in data.get("links") or []:
        value = (str(row.get("url") or row.get("value") or "")
                 if isinstance(row, dict) else str(row or ""))
        value = value.strip()
        if value.startswith("http") and value not in out["links"]:
            out["links"].append(value[:140])
    if not any(out.values()):
        return {}
    return out


async def gravatar_check(session, email, stream, limiter=None):
    """Gravatar profile JSON (legacy MD5 and v3 SHA-256), names and links.

    The legacy endpoint carries display name, place and urls. The v3
    profile adds verified accounts and work fields. Both are public.
    """
    email = str(email or "").strip().lower()
    digest = hashlib.md5(email.encode("utf-8")).hexdigest()
    sha256 = hashlib.sha256(email.encode("utf-8")).hexdigest()
    page = await fetch_page(
        session, "GET", f"https://gravatar.com/{digest}.json",
        limiter=limiter, timeout=10, use_cache=False)
    profile = {}
    if not page.error and page.status == 200:
        try:
            data = json.loads(page.body)
        except PARSE_ERRORS:
            data = {}
        entries = data.get("entry") if isinstance(data, dict) else None
        if isinstance(entries, list) and entries \
                and isinstance(entries[0], dict):
            profile = entries[0]
    v3_page = await fetch_page(
        session, "GET", f"https://api.gravatar.com/v3/profiles/{sha256}",
        limiter=limiter, timeout=10, use_cache=False)
    v3: dict = {}
    if not v3_page.error and v3_page.status == 200:
        try:
            v3 = parse_gravatar_v3(json.loads(v3_page.body))
        except PARSE_ERRORS:
            v3 = {}
    if not profile and not v3:
        return []
    accounts = []
    for account in profile.get("accounts") or []:
        if isinstance(account, dict) and account.get("shortname"):
            accounts.append({"site": account.get("shortname"),
                             "username": account.get("username"),
                             "url": account.get("url")})
    for account in v3.get("accounts") or []:
        if not any((row.get("url") and row.get("url") == account.get("url"))
                   or (row.get("site") == account.get("site")
                       and row.get("username") == account.get("username"))
                   for row in accounts):
            accounts.append(account)
    name_obj = profile.get("name") if isinstance(profile.get("name"), dict) else {}
    name = str(profile.get("displayName")
               or name_obj.get("formatted") or "").strip() \
        or str(v3.get("name") or "").strip()
    about = str(profile.get("aboutMe") or "").strip() \
        or str(v3.get("bio") or "").strip()
    location = str(profile.get("currentLocation") or "").strip() \
        or str(v3.get("location") or "").strip()
    links: List[str] = []
    for row in profile.get("urls") or []:
        value = str((row or {}).get("value") or "").strip() \
            if isinstance(row, dict) else ""
        if value.startswith("http") and value not in links:
            links.append(value[:120])
    for value in v3.get("links") or []:
        if value.startswith("http") and value not in links:
            links.append(value[:140])
    parts = [f"hash={digest[:16]}"]
    if name:
        parts.append(f"name={name}")
    if v3.get("job_title"):
        parts.append(f"job={v3['job_title'][:40]}")
    if v3.get("company"):
        parts.append(f"company={v3['company'][:40]}")
    if location:
        parts.append(f"location={location}")
    if about:
        parts.append(f"bio={about[:80]}")
    if accounts:
        parts.append("accounts=" + ", ".join(
            str(row["site"]) for row in accounts[:6]))
    hit = Hit("gravatar", "enriched", name or email,
              detail="  ".join(parts),
              url=(profile.get("profileUrl") or v3.get("profile_url")
                   or f"https://gravatar.com/{digest}"),
              confidence=90,
              extra={"md5": digest, "sha256": sha256,
                     "display_name": name, "name": name,
                     "location": location, "urls": links,
                     "preferred_username": str(
                         profile.get("preferredUsername") or ""),
                     "bio": about, "accounts": accounts,
                     "job_title": v3.get("job_title", ""),
                     "company": v3.get("company", ""),
                     "pronouns": v3.get("pronouns", ""),
                     "avatar": (profile.get("thumbnailUrl")
                                or v3.get("avatar")
                                or v3.get("avatar_url") or "")})
    await stream.emit(hit)
    return [hit]


def mail_provider_from_mx(mx: Iterable[str], domain: str = "") -> str:
    """Recognise the mailbox provider from the domain and MX records."""
    domain = str(domain or "").strip().lower()
    text = " ".join(str(row).lower() for row in (mx or []))
    checks = (
        ("google", ("gmail.com", "googlemail.com"),
         ("google.com", "googlemail.com", "gmail-smtp-in")),
        ("microsoft", ("outlook.com", "hotmail.com", "live.com", "msn.com"),
         ("protection.outlook.com", "outlook.com")),
        ("proton", ("proton.me", "protonmail.com", "pm.me"),
         ("protonmail.ch", "proton.me", "protonmail.com")),
        ("yahoo", ("yahoo.com", "ymail.com", "rocketmail.com"),
         ("yahoodns.net",)),
        ("icloud", ("icloud.com", "me.com", "mac.com"),
         ("icloud.com", "apple.com")),
        ("gmx", ("gmx.com", "gmx.net", "gmx.de"), ("gmx.net", "gmx.com")),
        ("web.de", ("web.de",), ("web.de",)),
        ("mail.ru", ("mail.ru", "inbox.ru", "list.ru", "bk.ru"),
         ("mail.ru",)),
        ("yandex", ("yandex.com", "yandex.ru", "ya.ru"),
         ("yandex.net", "yandex.ru")),
        ("fastmail", ("fastmail.com", "fastmail.fm"),
         ("messagingengine.com", "fastmail.com")),
        ("zoho", ("zoho.com", "zoho.eu", "zoho.in", "zoho.co.uk"),
         ("zoho.com", "zoho.eu")),
        ("tuta", ("tutanota.com", "tutanota.de", "tuta.com", "tuta.io"),
         ("tutanota.de", "tutanota.com", "tuta.io")),
        ("hey", ("hey.com",), ("hey.com",)),
        ("qq", ("qq.com",), ("qq.com",)),
        ("netease", ("163.com", "126.com", "yeah.net"),
         ("163.com", "126.com")),
        ("posteo", ("posteo.de", "posteo.net"), ("posteo.net",)),
        ("mailbox.org", ("mailbox.org",), ("mailbox.org",)),
        ("disroot", ("disroot.org",), ("disroot.org",)),
    )
    for name, domains, mx_parts in checks:
        if domain in domains or any(part in text for part in mx_parts):
            return name
    return ""


MAIL_PROVIDER_LABELS = {
    "google": "Google Gmail",
    "microsoft": "Microsoft Outlook",
    "proton": "Proton Mail",
    "yahoo": "Yahoo Mail",
    "icloud": "Apple iCloud Mail",
    "gmx": "GMX",
    "web.de": "Web.de",
    "mail.ru": "Mail.ru",
    "yandex": "Yandex Mail",
    "fastmail": "Fastmail",
    "zoho": "Zoho Mail",
    "tuta": "Tuta Mail",
    "hey": "HEY",
    "qq": "QQ Mail",
    "netease": "NetEase Mail",
    "posteo": "Posteo",
    "mailbox.org": "mailbox.org",
    "disroot": "Disroot",
}


async def email_full(session, email, stream, limiter=None):
    """Mail host, policy, Gravatar, PGP names, ORCID and the domain owner."""
    email = str(email or "").strip().lower()
    if not EMAIL_RE.fullmatch(email):
        return []
    domain = email.rsplit("@", 1)[-1]
    hits: List[Hit] = []
    mx = await doh_query(session, domain, "MX", limiter)
    if mx:
        hit = Hit("dns", "mx", domain, detail=f"MX={', '.join(mx[:3])}",
                  confidence=85, extra={"mx": mx, "email": email})
        await stream.emit(hit)
        hits.append(hit)
    provider_key = mail_provider_from_mx(mx, domain)
    if provider_key:
        free = domain in TRACE_FREE_MAIL
        label = MAIL_PROVIDER_LABELS.get(provider_key, provider_key)
        if not free and provider_key == "google":
            label = "Google Workspace"
        elif not free and provider_key == "microsoft":
            label = "Microsoft 365"
        if free:
            note = ("free mailbox · provider servers, not the person · "
                    "address alone gives no IP or location")
        else:
            note = ("mail provider · mail servers are the provider's, "
                    "not the person's device")
        provider_hit = Hit(
            "mail-provider", "provider", label, detail=note,
            confidence=90,
            extra={"provider": label, "domain": domain,
                   "free_mail": free, "infra": True,
                   "mx": mx[:3] if mx else [],
                   "note": "mail infrastructure, not the person"})
        await stream.emit(provider_hit)
        hits.append(provider_hit)
    jobs = [
        gravatar_check(session, email, stream, limiter),
        keyserver_email(session, email, stream, limiter),
        proton_pks_check(session, email, stream, limiter),
        orcid_email(session, email, stream, limiter),
        duolingo_email_search(session, email, stream, limiter),
        email_policy(session, domain, stream, limiter),
    ]
    # A free mailbox says nothing about the person. A company domain does.
    if domain not in TRACE_FREE_MAIL:
        jobs.append(rdap_lookup(session, domain, stream, limiter))
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def mail_exchanger_ips(session, email, stream, limiter=None):
    """Addresses of the mail exchangers. This is mail infrastructure, not
    the person's own IP, and the hit says so."""
    domain = str(email or "").rsplit("@", 1)[-1].lower()
    if not domain or domain in TRACE_FREE_MAIL \
            or not DOMAIN_RE.fullmatch(domain):
        return []
    mx = await doh_query(session, domain, "MX", limiter)
    hits: List[Hit] = []
    for row in mx[:3]:
        host = str(row).split()[-1].rstrip(".").lower()
        if not host or not DOMAIN_RE.fullmatch(host):
            continue
        addresses = await doh_query(session, host, "A", limiter)
        ips: List[str] = []
        for address in addresses:
            try:
                if ipaddress.ip_address(address).is_global \
                        and address not in ips:
                    ips.append(address)
            except ValueError:
                continue
        if not ips:
            continue
        hit = Hit("mail-ip", "ip", ips[0],
                  detail=f"mail host {host}", confidence=75,
                  extra={"A": ips[:5], "mail_host": host})
        await stream.emit(hit)
        hits.append(hit)
    return hits


def parse_security_txt(text: str) -> dict:
    """Fields of a security.txt file (RFC 9116: `Name: value` lines)."""
    out = {"contacts": [], "emails": [], "links": [], "expires": "",
           "policy": "", "languages": []}
    for raw in str(text or "").splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            continue
        if key == "contact":
            if value not in out["contacts"]:
                out["contacts"].append(value[:120])
            emails = extract_emails(value)
            for email in emails:
                if email not in out["emails"]:
                    out["emails"].append(email)
            if not emails and value.lower().startswith("http") \
                    and value not in out["links"]:
                out["links"].append(value[:120])
        elif key == "expires" and not out["expires"]:
            out["expires"] = value[:32]
        elif key == "policy" and not out["policy"]:
            out["policy"] = value[:120]
        elif key == "preferred-languages" and not out["languages"]:
            out["languages"] = [part.strip() for part in value.split(",")
                                if part.strip()][:5]
    return out


async def security_txt(session, domain, stream, limiter=None):
    """The RFC 9116 contact file. A real mailbox on the domain, not a guess."""
    domain = str(domain or "").strip().lower()
    if not DOMAIN_RE.fullmatch(domain):
        return []
    page = await fetch_page(
        session, "GET", f"https://{domain}/.well-known/security.txt",
        limiter=limiter, timeout=15)
    if page.error or page.status != 200:
        return []
    body = page.body or ""
    head = body[:4000].lower()
    if "<html" in head or "<!doctype" in head or "contact:" not in head:
        return []
    parsed = parse_security_txt(body)
    if not parsed["contacts"]:
        return []
    parts = []
    if parsed["emails"]:
        parts.append("email=" + ", ".join(parsed["emails"][:2]))
    if parsed["links"]:
        parts.append(f"web_contacts={len(parsed['links'])}")
    parts.append(f"contacts={len(parsed['contacts'])}")
    if parsed["expires"]:
        parts.append("expires=" + parsed["expires"][:10])
    if parsed["languages"]:
        parts.append("lang=" + ",".join(parsed["languages"][:3]))
    hit = Hit("security-txt", "contact", domain,
              detail="  ".join(parts),
              url=f"https://{domain}/.well-known/security.txt",
              confidence=88,
              extra={"emails": parsed["emails"][:5],
                     "links": parsed["links"][:5],
                     "contacts": parsed["contacts"][:5],
                     "expires": parsed["expires"],
                     "policy": parsed["policy"]})
    await stream.emit(hit)
    return [hit]


def parse_urlscan(data: Any, domain: str = "") -> dict:
    """Page IP, server, ASN and URL of the newest public scans."""
    out = {"scans": 0, "ips": [], "servers": [], "asns": [], "urls": []}
    wanted = str(domain or "").strip().lower().strip(".")
    results = data.get("results") if isinstance(data, dict) else None
    for row in results if isinstance(results, list) else []:
        if not isinstance(row, dict):
            continue
        page = row.get("page")
        if not isinstance(page, dict):
            continue
        task = row.get("task") if isinstance(row.get("task"), dict) else {}
        url = str(task.get("url") or page.get("url") or "").strip()
        page_domain = str(page.get("domain") or "").strip().lower().strip(".")
        url_host = (urlparse(url).hostname or "").lower() if url else ""
        host = page_domain or url_host
        if wanted:
            # A public search for example.dev also returns unrelated scans
            # that merely mention the string. Keep only that domain's rows.
            if not host:
                continue
            if not (host == wanted or host.endswith("." + wanted)):
                continue
        out["scans"] += 1
        ip = str(page.get("ip") or "").strip()
        if ip and ip not in out["ips"] and len(out["ips"]) < 8:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                ip = ""
            if ip:
                out["ips"].append(ip)
        server = str(page.get("server") or "").strip()
        if server and server not in out["servers"] \
                and len(out["servers"]) < 5:
            out["servers"].append(server[:40])
        asn = str(page.get("asnname") or "").strip()
        if asn and asn not in out["asns"] and len(out["asns"]) < 5:
            out["asns"].append(asn[:60])
        if url.startswith("http") and url not in out["urls"] \
                and len(out["urls"]) < 6:
            out["urls"].append(url[:140])
    return out


async def urlscan_domain(session, domain, stream, limiter=None):
    """Public urlscan.io scans: the site address, server and network."""
    domain = str(domain or "").strip().lower()
    if not DOMAIN_RE.fullmatch(domain):
        return []
    headers = HEADERS
    key = api_key("urlscan")
    if key:
        headers = {**HEADERS, "API-Key": key}
    data = await _json_page(
        session, "https://urlscan.io/api/v1/search/",
        params={"q": f"domain:{domain}", "size": 20}, headers=headers,
        limiter=limiter, timeout=25)
    parsed = parse_urlscan(data, domain)
    if not parsed["scans"]:
        return []
    cdn = _edge_network_name(
        "", [{"org": " ".join(parsed["asns"])},
              {"hostname": " ".join(parsed["servers"])}])
    if not cdn:
        cdn = next((_edge_network_name(ip) for ip in parsed["ips"]
                    if _edge_network_name(ip)), "")
    parts = [f"scans={parsed['scans']}"]
    if parsed["servers"]:
        parts.append("server=" + ",".join(parsed["servers"][:2]))
    if parsed["asns"]:
        parts.append("asn=" + parsed["asns"][0][:30])
    if cdn:
        parts.append("cdn=" + cdn)
    extra = {"scans": parsed["scans"],
             "A": [] if cdn else parsed["ips"],
             "servers": parsed["servers"], "asns": parsed["asns"],
             "scanned_urls": parsed["urls"]}
    if cdn:
        extra.update({"cdn": cdn, "edge": True, "origin_hidden": True,
                      "location_is_datacenter": True})
    hit = Hit("urlscan", "scan", domain, detail="  ".join(parts),
              url=f"https://urlscan.io/domain/{domain}", confidence=80,
              extra=extra)
    await stream.emit(hit)
    hits = [hit]
    for ip in parsed["ips"][:4]:
        edge = _edge_network_name(ip)
        if edge or _is_edge_ip(ip):
            # Shared edge addresses are not the site's own IP. Never emit
            # them as individual page-IP hits, but keep non-edge IPs from
            # mixed scan history.
            continue
        ip_hit = Hit("urlscan-ip", "ip", ip,
                     detail=f"page IP in {parsed['scans']} public scan(s)",
                     confidence=75, extra={"A": [ip], "domain": domain})
        await stream.emit(ip_hit)
        hits.append(ip_hit)
    return hits


async def hn_mentions(session, value, stream, limiter=None):
    """Public Hacker News comments that quote the email or handle."""
    query = str(value or "").strip()
    if not query:
        return []
    data = await _json_page(
        session, "https://hn.algolia.com/api/v1/search",
        params={"query": query, "tags": "comment", "hitsPerPage": 10},
        limiter=limiter, timeout=20)
    if not isinstance(data, dict):
        return []
    raw_hits = data.get("hits")
    items = raw_hits if isinstance(raw_hits, list) else []
    authors: List[str] = []
    stories: List[int] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        author = str(item.get("author") or "").strip()
        if author and author not in authors:
            authors.append(author)
        try:
            story = int(item.get("story_id") or 0)
        except (TypeError, ValueError):
            story = 0
        if story > 0 and story not in stories:
            stories.append(story)
    if not authors:
        return []
    try:
        total = int(data.get("nbHits") or 0)
    except (TypeError, ValueError):
        total = 0
    if total < 0:
        total = 0
    mentions = total or len(authors)
    parts = [f"mentions={mentions}",
             "by=" + ", ".join(authors[:4])]
    hit = Hit("hn-mention", "mention", query,
              detail="mention, not proof  " + "  ".join(parts),
              url=f"https://hn.algolia.com/?q={quote(query, safe='')}",
              confidence=55,
              extra={"mentions": mentions,
                     "usernames": authors[:6], "stories": stories[:5],
                     "query": query})
    await stream.emit(hit)
    return [hit]


def parse_github_email_commits(data: Any, email: str) -> dict:
    """The GitHub login whose public commits use this exact author email."""
    out = {"login": "", "name": "", "count": 0, "total": 0, "url": ""}
    want = str(email or "").strip().lower()
    items = data.get("items") if isinstance(data, dict) else None
    if not want or not isinstance(items, list):
        return out
    counts: Dict[str, int] = {}
    names: Dict[str, str] = {}
    urls: Dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        commit = item.get("commit") if isinstance(item.get("commit"), dict) else {}
        author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
        if str(author.get("email") or "").strip().lower() != want:
            continue
        account = item.get("author") if isinstance(item.get("author"), dict) else {}
        login = str(account.get("login") or "").strip()
        if not login or login.lower() in ("web-flow", "invalid-email-address"):
            continue
        name = str(author.get("name") or "").strip()
        if "[bot]" in name.lower() or login.lower().endswith("[bot]"):
            continue
        counts[login] = counts.get(login, 0) + 1
        if name and login not in names:
            names[login] = name
        url = str(item.get("html_url") or "").strip()
        if url.startswith("https://github.com/") and login not in urls:
            urls[login] = url
    if not counts:
        return out
    best = sorted(counts.items(), key=lambda row: (-row[1], row[0].lower()))[0][0]
    out.update({"login": best, "name": names.get(best, ""),
                "count": counts[best], "total": sum(counts.values()),
                "url": urls.get(best, "")})
    return out


async def github_email_commits(session, email, limiter=None) -> dict:
    """Exact author-email matches from GitHub's public commit search."""
    headers = {**HEADERS,
               "Accept": "application/vnd.github.cloak-preview+json"}
    token = api_key("github")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = await _json_page(
        session, "https://api.github.com/search/commits",
        params={"q": f"author-email:{email}", "per_page": 10},
        headers=headers, limiter=limiter)
    return parse_github_email_commits(data, email)


async def github_email_search(session, email, stream, limiter=None):
    """Resolve an email through exact public commits, then the user index."""
    headers = {**HEADERS, "Accept": "application/vnd.github+json"}
    token = api_key("github")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    async def profile_for(login: str) -> dict:
        if not login:
            return {}
        data = await _json_page(
            session,
            "https://api.github.com/users/" + quote(login, safe=""),
            headers=headers, limiter=limiter)
        return data if isinstance(data, dict) else {}

    def profile_fields(profile: dict) -> Tuple[str, str, str, List[str]]:
        name = str(profile.get("name") or "").strip()
        company = str(profile.get("company") or "").strip().lstrip("@")[:40]
        location = str(profile.get("location") or "").strip()[:40]
        links: List[str] = []
        blog = str(profile.get("blog") or "").strip()
        if blog:
            if "://" not in blog:
                blog = "https://" + blog.lstrip("/")
            if blog.startswith("http") and blog not in links:
                links.append(blog)
        twitter = str(profile.get("twitter_username") or "").strip().lstrip("@")
        if twitter:
            links.append("https://x.com/" + twitter)
        return name, company, location, links

    # An exact commit author email is tied to the login GitHub shows, but
    # anyone can set an author email in a commit, so the hit says so.
    match = await github_email_commits(session, email, limiter)
    login = str(match.get("login") or "").strip()
    if login:
        profile = await profile_for(login)
        name, company, location, links = profile_fields(profile)
        name = name or str(match.get("name") or "").strip() or login
        parts = ["commit author email (can be forged, not proof)",
                 f"github={login}", "name=" + name[:40]]
        if company:
            parts.append("company=" + company)
        if location:
            parts.append("location=" + location)
        hit = Hit("github-email", "identity", email, detail="  ".join(parts),
                  url=f"https://github.com/{login}",
                  confidence=84 if profile else 78,
                  extra={"email": email, "usernames": [login],
                         "usernames_all": [login], "name": name,
                         "repos": [], "links": links[:5],
                         "company": company, "location": location,
                         "match": "commit",
                         "commit_count": match.get("count", 0),
                         "commit_url": match.get("url") or "",
                         "unverified_email": True})
        await stream.emit(hit)
        return [hit]

    found = await _json_page(
        session, "https://api.github.com/search/users",
        params={"q": f"{email} in:email", "per_page": 5},
        headers=headers, limiter=limiter)
    found_items = found.get("items") if isinstance(found, dict) else None
    logins: List[str] = []
    for item in found_items if isinstance(found_items, list) else []:
        login = str((item or {}).get("login") or "").strip()
        if login and login not in logins:
            logins.append(login)
    if not logins:
        return []
    org_hit: Optional[Hit] = None
    for candidate in logins[:4]:
        profile = await profile_for(candidate)
        if not profile:
            continue
        kind = str(profile.get("type") or "").strip().lower()
        listed = str(profile.get("email") or "").strip().lower()
        listed_match = bool(listed and listed == email.strip().lower())
        if kind == "organization":
            if listed_match and org_hit is None:
                oname = str(profile.get("name") or candidate).strip()
                # An organization is a contact, not a person: never put its
                # display name into the identity-name fields.
                org_hit = Hit(
                    "github-email", "contact",
                    f"{oname} (GitHub organization)",
                    detail=(f"github={candidate} organization lists email="
                            f"{email} (self-reported, not proof)"),
                    url=f"https://github.com/{candidate}", confidence=65,
                    extra={"email": email, "login": candidate,
                           "organization": oname, "unverified": True})
            continue
        name, company, location, links = profile_fields(profile)
        name = name or candidate
        note = ("email listed on GitHub profile (not proof)"
                if listed_match else
                "GitHub user-index match (email not shown publicly, not proof)")
        parts = [note, f"github={candidate}", "name=" + name[:40]]
        if company:
            parts.append("company=" + company)
        if location:
            parts.append("location=" + location)
        hit = Hit("github-email", "identity", email, detail="  ".join(parts),
                  url=f"https://github.com/{candidate}",
                  confidence=80 if listed_match else 74,
                  extra={"email": email, "usernames": [candidate],
                         "usernames_all": [candidate], "name": name,
                         "repos": [], "links": links[:5],
                         "company": company, "location": location,
                         "match": "profile" if listed_match else "index",
                         "unverified_email": True})
        emitted = [hit]
        if org_hit is not None:
            emitted.insert(0, org_hit)
        for item in emitted:
            await stream.emit(item)
        return emitted
    if org_hit is not None:
        await stream.emit(org_hit)
        return [org_hit]
    return []


async def person_name_search(session, name, stream, limiter=None):
    """Exact full-name GitHub profiles found by public user search.

    A matching name alone is not proof: every hit stays a handle lead.
    """
    wanted = _pivot_person_name(name)
    needle = _normalise_person_name(wanted)
    if not wanted or not needle:
        return []
    headers = {**HEADERS, "Accept": "application/vnd.github+json"}
    token = api_key("github")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = await _json_page(
        session, "https://api.github.com/search/users",
        params={"q": f'"{wanted}" in:full_name', "per_page": 10},
        headers=headers, limiter=limiter)
    items = data.get("items") if isinstance(data, dict) else None
    hits: List[Hit] = []
    for item in (items[:4] if isinstance(items, list) else []):
        login = str((item or {}).get("login") or "").strip()
        if not login:
            continue
        profile = await _json_page(
            session,
            "https://api.github.com/users/" + quote(login, safe=""),
            headers=headers, limiter=limiter)
        if not isinstance(profile, dict):
            continue
        pname = str(profile.get("name") or "").strip()
        if _normalise_person_name(pname) != needle:
            continue
        company = str(profile.get("company") or "").strip().lstrip("@")[:60]
        location = str(profile.get("location") or "").strip()[:60]
        email = str(profile.get("email") or "").strip().lower()
        blog = str(profile.get("blog") or "").strip()
        links: List[str] = []
        if blog:
            if "://" not in blog:
                blog = "https://" + blog.lstrip("/")
            if blog.startswith("http"):
                links.append(blog)
        twitter = str(profile.get("twitter_username") or "").strip().lstrip("@")
        if twitter:
            links.append("https://x.com/" + twitter)
        parts = ["name match on GitHub (lead, not proof)",
                 f"github={login}", "name=" + pname[:40]]
        if company:
            parts.append("company=" + company)
        if location:
            parts.append("location=" + location)
        if email:
            parts.append("email=" + email)
        hit = Hit("github-name", "identity", login, detail="  ".join(parts),
                  url=str(profile.get("html_url")
                          or f"https://github.com/{login}"),
                  confidence=72, scope="handle",
                  extra={"login": login, "username": login,
                         "usernames": [login], "name": pname,
                         "company": company, "location": location,
                         "bio": str(profile.get("bio") or ""),
                         "blog": blog, "email": email, "links": links,
                         "name_match": wanted, "weak_link": True})
        await stream.emit(hit)
        hits.append(hit)
    return hits


OPEN_WEB_NOTE = ("keyless public indexes: Wikipedia, Wikidata, "
                 "DuckDuckGo Instant Answer, GitHub, Bluesky")


def parse_ddg_instant(data: Any) -> List[dict]:
    """Abstract and related topics from the keyless DuckDuckGo IA API."""
    out: List[dict] = []
    if not isinstance(data, dict):
        return out
    seen = set()

    def add(title: str, url: str, text: str) -> None:
        title = strip_tags(str(title or "")).strip()[:120]
        url = str(url or "").strip()
        text = strip_tags(str(text or "")).strip()[:240]
        if not (title or text):
            return
        key = (url or title).casefold()
        if key in seen:
            return
        seen.add(key)
        out.append({"title": title or url, "url": url, "text": text})

    abstract = str(data.get("AbstractText") or "").strip()
    heading = str(data.get("Heading") or "").strip()
    if abstract:
        add(heading or "DuckDuckGo abstract",
            str(data.get("AbstractURL") or "").strip(), abstract)
    for topic in data.get("RelatedTopics") or []:
        if not isinstance(topic, dict):
            continue
        subtopics = topic.get("Topics")
        if isinstance(subtopics, list):
            for sub in subtopics:
                if isinstance(sub, dict):
                    add(str(sub.get("Text") or "").split(" - ")[0],
                        str(sub.get("FirstURL") or ""),
                        str(sub.get("Text") or ""))
        else:
            add(str(topic.get("Text") or "").split(" - ")[0],
                str(topic.get("FirstURL") or ""),
                str(topic.get("Text") or ""))
    return out


def parse_wikipedia_search(data: Any) -> List[dict]:
    rows = (((data or {}).get("query") or {}).get("search")
            if isinstance(data, dict) else None)
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or "").strip()
        if not title:
            continue
        snippet = strip_tags(str(row.get("snippet") or "")).strip()[:200]
        out.append({"title": title, "snippet": snippet,
                    "url": "https://en.wikipedia.org/wiki/"
                           + quote(title.replace(" ", "_"), safe="")})
    return out


def parse_wikidata_search(data: Any) -> List[dict]:
    rows = (data or {}).get("search") if isinstance(data, dict) else None
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        qid = str(row.get("id") or "").strip()
        label = str(row.get("label") or qid).strip()
        if not qid or not label:
            continue
        out.append({"title": label,
                    "snippet": str(row.get("description") or "")[:200],
                    "url": "https://www.wikidata.org/wiki/" + qid,
                    "id": qid})
    return out


def parse_bluesky_actors(data: Any) -> List[dict]:
    rows = data.get("actors") if isinstance(data, dict) else None
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        handle = str(row.get("handle") or "").strip()
        if not handle:
            continue
        out.append({"handle": handle,
                    "name": str(row.get("displayName") or "").strip()[:80],
                    "bio": str(row.get("description") or "").strip()[:160],
                    "followers": row.get("followersCount"),
                    "url": f"https://bsky.app/profile/{handle}"})
    return out


def parse_github_users_search(data: Any) -> List[dict]:
    rows = data.get("items") if isinstance(data, dict) else None
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        login = str(row.get("login") or "").strip()
        if not login:
            continue
        out.append({"login": login,
                    "url": str(row.get("html_url")
                               or f"https://github.com/{login}"),
                    "kind": str(row.get("type") or "").strip()})
    return out


def parse_orcid_name_rows(data: Any) -> List[dict]:
    rows = data.get("expanded-result") if isinstance(data, dict) else None
    out: List[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        oid = str(row.get("orcid-id") or "").strip()
        if not oid:
            continue
        given = str(row.get("given-names") or "").strip()
        family = str(row.get("family-names") or "").strip()
        credit = str(row.get("credit-name") or "").strip()
        name = credit or " ".join(p for p in (given, family) if p)
        inst = [str(item) for item in (row.get("institution-name") or [])
                if isinstance(item, str) and item.strip()][:3]
        out.append({"orcid": oid, "name": name or oid,
                    "institutions": inst,
                    "url": f"https://orcid.org/{oid}"})
    return out


async def web_search_pass(session, query, stream, limiter=None,
                          name_mode: bool = False):
    """Search keyless public indexes for a name or handle.

    General search engines block automated queries without a paid key, so
    TDOX queries the open APIs that answer without one. Every row is a
    public index entry: a lead, never proof that it belongs to the target.
    """
    text = " ".join(str(query or "").split())
    if not text or CFG.offline:
        return []
    github_query = f'"{text}" in:full_name' if name_mode else text
    jobs = [
        ("ddg", _json_page(
            session, "https://api.duckduckgo.com/",
            params={"q": text, "format": "json", "no_html": "1",
                    "skip_disambig": "1"}, limiter=limiter, timeout=15)),
        ("wikipedia", _json_page(
            session, "https://en.wikipedia.org/w/api.php",
            params={"action": "query", "list": "search", "srsearch": text,
                    "format": "json", "srlimit": 8}, limiter=limiter,
            timeout=15)),
        ("wikidata", _json_page(
            session, "https://www.wikidata.org/w/api.php",
            params={"action": "wbsearchentities", "search": text,
                    "language": "en", "format": "json", "limit": 8},
            limiter=limiter, timeout=15)),
        ("bluesky", _json_page(
            session, "https://public.api.bsky.app/xrpc/"
                     "app.bsky.actor.searchActors",
            params={"q": text, "limit": 8}, limiter=limiter, timeout=15)),
        ("github", _json_page(
            session, "https://api.github.com/search/users",
            params={"q": github_query, "per_page": 8},
            headers={**HEADERS, "Accept": "application/vnd.github+json"},
            limiter=limiter, timeout=15)),
    ]
    results = await asyncio.gather(*(job for _, job in jobs),
                                   return_exceptions=True)
    by_name = {name: result for (name, _), result in zip(jobs, results)}
    hits: List[Hit] = []

    async def emit(source, kind, title, detail, url, confidence, extra):
        hit = Hit(source, kind, title, detail=detail, url=url,
                  confidence=confidence,
                  extra={**extra, "search_only": True, "weak_link": True,
                         "query": text})
        await stream.emit(hit)
        hits.append(hit)

    for source, label in (("ddg", "ddg-instant"),
                          ("wikipedia", "wikipedia"),
                          ("wikidata", "wikidata"),
                          ("bluesky", "bluesky-search"),
                          ("github", "github-search")):
        if by_name.get(source) is None:
            _skip_module(stream, label,
                         "no answer (rate limited or blocked)")
    tokens = [part.casefold() for part in re.findall(r"[\w'-]+", text)
              if len(part) >= 3]

    def relevant(*parts: str) -> bool:
        if not tokens:
            return True
        hay = " ".join(str(part or "") for part in parts).casefold()
        return any(token in hay for token in tokens)

    ddg_rows = [row for row in parse_ddg_instant(by_name.get("ddg"))
                if relevant(row["title"], row["text"])]
    for row in ddg_rows[:8]:
        await emit("ddg-instant", "web-result", row["title"],
                   row["text"] or "public index entry (lead, not proof)",
                   row["url"], 60, {"snippet": row["text"]})
    for row in parse_wikipedia_search(by_name.get("wikipedia"))[:6]:
        await emit("wikipedia", "web-result", row["title"],
                   row["snippet"] or "Wikipedia search result",
                   row["url"], 55, {"snippet": row["snippet"]})
    for row in parse_wikidata_search(by_name.get("wikidata"))[:6]:
        await emit("wikidata", "web-result", row["title"],
                   row["snippet"] or "Wikidata entity",
                   row["url"], 55, {"snippet": row["snippet"],
                                    "wikidata": row["id"]})
    actor_rows = parse_bluesky_actors(by_name.get("bluesky"))
    if tokens:
        actor_rows = [row for row in actor_rows
                      if all(token in (row["name"] + " " + row["handle"]
                                       ).casefold() for token in tokens)]
    for row in actor_rows[:6]:
        title = (row["name"] + " (@" + row["handle"] + ")"
                 if row["name"] else "@" + row["handle"])
        await emit("bluesky-search", "web-result", title,
                   row["bio"] or "Bluesky actor search match (not proof)",
                   row["url"], 62, {"handle": row["handle"],
                                    "actor_name": row["name"],
                                    "followers": row["followers"]})
    for row in parse_github_users_search(by_name.get("github"))[:6]:
        await emit("github-search", "web-result", row["login"],
                   "GitHub user search result (lead, not proof)",
                   row["url"], 60, {"login": row["login"],
                                    "account_type": row["kind"]})
    return hits


async def orcid_name_search(session, name, stream, limiter=None):
    """ORCID public registry name search (candidate leads, not proof)."""
    parts = [part for part in re.split(r"[\s,]+", str(name or "").strip())
             if part]
    if not parts:
        return []
    if len(parts) >= 2:
        query = ("family-name:" + quote(parts[-1], safe="")
                 + " AND given-names:"
                 + quote(" ".join(parts[:-1]), safe=""))
    else:
        query = quote(parts[0], safe="")
    data = await _json_page(
        session, "https://pub.orcid.org/v3.0/expanded-search/",
        params={"q": query, "rows": 10},
        headers={**HEADERS, "Accept": "application/json"},
        limiter=limiter, timeout=15)
    wanted = _normalise_person_name(name)
    hits: List[Hit] = []
    for row in parse_orcid_name_rows(data)[:8]:
        if wanted and _normalise_person_name(row["name"]) != wanted:
            continue
        detail = "ORCID name match (lead, not proof)"
        if row["institutions"]:
            detail += "  institution=" + ", ".join(row["institutions"])
        hit = Hit("orcid", "candidate", row["name"], detail=detail,
                  url=row["url"], confidence=65, scope="handle",
                  extra={"orcid": row["orcid"], "name": row["name"],
                         "links": [row["url"]], "weak_link": True})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def name_pass(session, name, stream, limiter=None):
    """Candidate real-world profiles for a full name (leads, not proof)."""
    if CFG.offline:
        return []
    jobs = [
        person_name_search(session, name, stream, limiter),
        orcid_name_search(session, name, stream, limiter),
        web_search_pass(session, name, stream, limiter, name_mode=True),
    ]
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def http_headers(session, url, stream, limiter=None):
    """Status, server, redirects, cookies and security headers of one URL."""
    if not _is_http_url(url):
        return []
    slot = limiter.slot(url) if limiter is not None else _NullAsync()
    try:
        async with slot:
            if limiter is not None:
                await limiter.wait(url)
            async with session.get(url, headers=HEADERS, timeout=NORMAL,
                                   allow_redirects=True, max_redirects=5,
                                   proxy=CFG.proxy) as response:
                status = response.status
                final_url = str(response.url)
                header_map = {key.lower(): value for key, value in
                              response.headers.items()}
                redirects = [str(item.url) for item in response.history][-5:]
                cookies = []
                for cookie in response.cookies.values():
                    flags = []
                    if cookie.get("secure"):
                        flags.append("secure")
                    if cookie.get("httponly") or cookie.get("HttpOnly"):
                        flags.append("httponly")
                    if cookie.get("samesite"):
                        flags.append("samesite=" + str(cookie.get("samesite")))
                    cookies.append({"name": cookie.key, "flags": flags})
                body = (await _read_capped(response.content, MAX_BODY)).decode(
                    "utf-8", errors="replace")
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        return []
    signals = parse_signals(body)
    security = {name: header_map.get(name, "") for name in (
        "strict-transport-security", "content-security-policy",
        "x-frame-options", "x-content-type-options", "referrer-policy",
        "permissions-policy")}
    present = [name for name, value in security.items() if value]
    missing = [name for name, value in security.items() if not value]
    parts = [f"status={status}"]
    if header_map.get("server"):
        parts.append("server=" + _clip(header_map["server"], 40))
    if header_map.get("x-powered-by"):
        parts.append("powered=" + _clip(header_map["x-powered-by"], 30))
    if redirects:
        parts.append(f"redirects={len(redirects)}")
    parts.append(f"security={len(present)}/{len(security)}")
    if cookies:
        parts.append(f"cookies={len(cookies)}")
    hit = Hit("headers", "url", urlparse(final_url).netloc or url[:60],
              detail="  ".join(parts), url=final_url, confidence=92,
              extra={"status": status, "final_url": final_url,
                     "server": header_map.get("server"),
                     "powered_by": header_map.get("x-powered-by"),
                     "redirects": redirects, "security": security,
                     "security_present": present, "security_missing": missing,
                     "cookies": cookies, "title": signals.title})
    await stream.emit(hit)
    hits = [hit]
    if redirects:
        chain = Hit("headers", "redirect", _clip(" → ".join(
            [url] + redirects), 120), detail=f"{len(redirects)} hop(s)",
            confidence=70, extra={"redirects": redirects})
        await stream.emit(chain)
        hits.append(chain)
    return hits


async def domain_full(session, domain, stream, limiter=None):
    hits = []
    results = await asyncio.gather(
        dns_full(session, domain, stream, limiter),
        email_policy(session, domain, stream, limiter),
        rdap_lookup(session, domain, stream, limiter),
        security_txt(session, domain, stream, limiter),
        urlscan_domain(session, domain, stream, limiter),
        return_exceptions=True)
    for result in results:
        if isinstance(result, list):
            hits.extend(result)
    # Only real DNS A records are the site's addresses. SPF sender IPs,
    # mailbox hosts and scan IPs are other infrastructure.
    addresses: List[str] = []
    for hit in hits:
        if hit.source != "dns" or hit.kind != "domain":
            continue
        for value in (hit.extra or {}).get("A") or []:
            try:
                address = str(ipaddress.ip_address(str(value)))
            except ValueError:
                continue
            if address not in addresses:
                addresses.append(address)
    crt_names: List[str] = []
    page = await fetch_page(
        session, "GET",
        f"https://crt.sh/?q=%25.{quote(domain, safe='')}&output=json",
        limiter=limiter, timeout=40)
    if page.status == 200:
        try:
            data = json.loads(page.body)
        except PARSE_ERRORS:
            data = []
        seen = set()
        if isinstance(data, list):
            for cert in data[:60]:
                if not isinstance(cert, dict):
                    continue
                for name in (cert.get("name_value", "") or "").split("\n"):
                    name = name.strip().lower()
                    if not name or name in seen or "*" in name:
                        continue
                    seen.add(name)
                    crt_names.append(name)
                    hit = Hit("crt.sh", "cert", name, url=f"https://{name}",
                              confidence=80)
                    await stream.emit(hit)
                    hits.append(hit)
    for address in addresses[:2]:
        hits.extend(await ip_full(session, address, stream, limiter))
    root_cdn = next(
        (str((hit.extra or {}).get("cdn")) for hit in hits
         if hit.source == "cdn" and (hit.extra or {}).get("cdn")), "")
    if root_cdn:
        hits.extend(await _discover_direct_hosts(
            session, domain, stream, limiter, crt_names, root_cdn))
    return hits


def _norm_place(value: Any) -> str:
    text = unicodedata.normalize("NFKD", str(value or ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9]+", " ", text.casefold()).strip()


_COUNTRY_CODES = {
    "united states": "US", "united states of america": "US", "usa": "US",
    "united kingdom": "GB", "great britain": "GB", "uk": "GB",
    "germany": "DE", "france": "FR", "finland": "FI", "sweden": "SE",
    "norway": "NO", "denmark": "DK", "estonia": "EE", "latvia": "LV",
    "lithuania": "LT", "russia": "RU", "netherlands": "NL",
    "the netherlands": "NL", "canada": "CA", "australia": "AU",
    "japan": "JP", "china": "CN", "india": "IN", "brazil": "BR",
    "poland": "PL", "spain": "ES", "italy": "IT", "ukraine": "UA",
    "switzerland": "CH", "austria": "AT", "belgium": "BE",
    "czechia": "CZ", "czech republic": "CZ", "ireland": "IE",
    "portugal": "PT", "romania": "RO", "greece": "GR", "turkey": "TR",
    "mexico": "MX", "south korea": "KR", "korea": "KR",
    "singapore": "SG", "hong kong": "HK", "israel": "IL",
    "united arab emirates": "AE", "south africa": "ZA",
    "argentina": "AR", "chile": "CL", "new zealand": "NZ",
    "iceland": "IS", "luxembourg": "LU", "bulgaria": "BG",
    "croatia": "HR", "serbia": "RS", "slovakia": "SK", "slovenia": "SI",
    "hungary": "HU", "thailand": "TH", "vietnam": "VN",
    "indonesia": "ID", "malaysia": "MY", "philippines": "PH",
    "pakistan": "PK", "bangladesh": "BD", "nigeria": "NG",
    "kenya": "KE", "egypt": "EG", "morocco": "MA", "saudi arabia": "SA",
    "qatar": "QA", "kuwait": "KW", "colombia": "CO", "peru": "PE",
    "venezuela": "VE", "uruguay": "UY", "taiwan": "TW",
}


def _country_key(row: dict) -> str:
    code = str(row.get("country_code") or "").strip().upper()
    if re.fullmatch(r"[A-Z]{2}", code):
        return code
    name = _norm_place(row.get("country"))
    if not name:
        return ""
    return _COUNTRY_CODES.get(name, name)


_COUNTRY_NAMES: Dict[str, str] = {}
for _country_name, _country_code in _COUNTRY_CODES.items():
    _COUNTRY_NAMES.setdefault(_country_code, _country_name.title())


def _country_display(rows: List[dict], key: str) -> str:
    names: Dict[str, int] = {}
    for row in rows:
        name = str(row.get("country") or "").strip()
        if name:
            names[name] = names.get(name, 0) + 1
    if names:
        return sorted(names, key=lambda name: (-names[name], name))[0]
    if re.fullmatch(r"[A-Z]{2}", key):
        return _COUNTRY_NAMES.get(key, key)
    return key.title()


CLOUDFLARE_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
)
_EDGE_RANGES: List[Tuple[str, Tuple[Any, ...]]] = [
    ("Cloudflare", tuple(ipaddress.ip_network(cidr)
                         for cidr in CLOUDFLARE_RANGES)),
]
_EDGE_NETWORKS = (
    ("Cloudflare", ("cloudflare", "cloudflareinc"), {"13335"}),
    ("Akamai", ("akamai", "akamaiedge", "edgekey", "edgesuite",
                "akamai.net", "akamaitechnologies"),
     {"20940", "16625", "16702"}),
    ("Fastly", ("fastly", "fastlylb"), {"54113"}),
    ("Amazon CloudFront", ("cloudfront", "amazon-cf"), set()),
    ("AWS Global Accelerator", ("awsglobalaccelerator",
                                "globalaccelerator"), set()),
    ("Azure Front Door", ("azurefd", "frontdoor"), set()),
    ("Google Cloud CDN", ("google cloud cdn", "googlecdn"), set()),
    ("Imperva", ("imperva", "incapsula"), set()),
    ("Sucuri", ("sucuri",), set()),
    ("DDoS-Guard", ("ddos-guard", "ddos guard"), set()),
    ("Qrator", ("qrator",), set()),
    ("Bunny CDN", ("bunnycdn", "bunny.net", "b-cdn.net"), set()),
    ("KeyCDN", ("keycdn",), set()),
    ("StackPath", ("stackpath",), set()),
    ("CDN77", ("cdn77",), set()),
    ("Gcore CDN", ("gcore", "gcdn.co"), set()),
    ("Vercel", ("vercel",), set()),
    ("Netlify", ("netlify",), set()),
)

_HOSTING_NETWORKS = (
    ("Amazon AWS", ("amazon", "aws", "amazon technologies"), set()),
    ("Google Cloud", ("google",), set()),
    ("Microsoft Azure", ("microsoft", "azure"), set()),
    ("Cloudflare", ("cloudflare",), {"13335"}),
    ("Akamai", ("akamai",), {"20940", "16625", "16702"}),
    ("Fastly", ("fastly",), {"54113"}),
    ("DigitalOcean", ("digitalocean", "digital ocean"), {"14061"}),
    ("Hetzner", ("hetzner",), {"24940"}),
    ("OVH", ("ovh",), {"16276"}),
    ("Linode", ("linode",), {"63949"}),
    ("Vultr", ("vultr", "constant company"), set()),
    ("Oracle Cloud", ("oracle",), set()),
    ("Contabo", ("contabo",), set()),
    ("Leaseweb", ("leaseweb",), set()),
    ("WorldStream", ("worldstream",), set()),
    ("Scaleway", ("scaleway", "online sas"), set()),
    ("UpCloud", ("upcloud",), set()),
    ("M247", ("m247",), set()),
    ("Alibaba Cloud", ("alibaba", "aliyun"), set()),
    ("Tencent Cloud", ("tencent",), set()),
    ("Huawei Cloud", ("huawei cloud",), set()),
)


def _rows_network_text(rows: Iterable[dict]) -> Tuple[str, set]:
    pieces: List[str] = []
    asns: set = set()
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        for key in ("org", "isp", "asn", "hostname", "company",
                    "network", "ptr", "server", "asnname"):
            value = row.get(key)
            if value:
                pieces.append(str(value))
        found = re.search(r"\d{2,7}", str(row.get("asn") or ""))
        if found:
            asns.add(found.group(0))
    return " ".join(pieces).lower(), asns


def _edge_network_name(ip: Any = "", rows: Iterable[dict] = ()) -> str:
    """Name the CDN when an address is shared edge infrastructure."""
    try:
        address = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        address = None
    if address is not None:
        for name, networks in _EDGE_RANGES:
            if any(address in network for network in networks):
                return name
    text, asns = _rows_network_text(rows)
    for name, needles, asn_values in _EDGE_NETWORKS:
        if any(needle in text for needle in needles) \
                or (asn_values and asns & set(asn_values)):
            return name
    return ""


def _hosting_network_name(rows: Iterable[dict]) -> str:
    """Name a cloud or hosting provider. A server city is not a home."""
    text, asns = _rows_network_text(rows)
    for name, needles, asn_values in _HOSTING_NETWORKS:
        if any(needle in text for needle in needles) \
                or (asn_values and asns & set(asn_values)):
            return name
    return ""


def _is_edge_ip(ip: Any) -> bool:
    return bool(_edge_network_name(str(ip or "")))


def _cdn_ips_from_hits(hits: Iterable[Hit]) -> set:
    """Addresses that a hit already marked as CDN edge infrastructure."""
    out = set()
    for hit in hits:
        if not isinstance(hit, Hit):
            continue
        extra = hit.extra if isinstance(hit.extra, dict) else {}
        if not (extra.get("cdn") or extra.get("edge_network")
                or extra.get("origin_hidden")):
            continue
        values: List[Any] = [hit.title, extra.get("ip")]
        values.extend(extract_ips(hit.detail or ""))
        if isinstance(extra.get("A"), list):
            values.extend(extra["A"])
        for value in values:
            try:
                address = ipaddress.ip_address(str(value or "").strip())
            except ValueError:
                continue
            out.add(str(address))
    return out


def parse_hostsearch(text: str) -> List[dict]:
    """Rows from hackertarget hostsearch: subdomain,public IP."""
    out: List[dict] = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or "," not in line:
            continue
        host, _, value = line.partition(",")
        host = host.strip().lower().rstrip(".")
        value = value.strip()
        if not DOMAIN_RE.fullmatch(host):
            continue
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_global:
            continue
        out.append({"host": host, "ip": str(address)})
    return out


def _direct_page_title(page: Optional[Page]) -> str:
    if page is None or page.error:
        return ""
    signals = parse_signals(page.body or "")
    title = signals.title or signals.meta.get("og:title", "")
    return _clean_text(title)[:120]


def _titles_match(first: str, second: str) -> bool:
    left, right = _norm_place(first), _norm_place(second)
    if not left or not right:
        return False
    if left == right:
        return True
    if min(len(left), len(right)) >= 8 and (left in right or right in left):
        return True
    left_words = set(left.split())
    right_words = set(right.split())
    if len(left_words) >= 2 and len(right_words) >= 2:
        overlap = len(left_words & right_words)
        return overlap / max(len(left_words), len(right_words)) >= 0.8
    return False


def parse_rapiddns_subdomains(text: str, domain: str) -> List[str]:
    """Subdomain names from a RapidDNS subdomain table."""
    wanted = str(domain or "").strip().lower().strip(".")
    out: List[str] = []
    for host in parse_rapiddns(text):
        if host != wanted and host.endswith("." + wanted) \
                and host not in out:
            out.append(host)
    return out


async def _discover_direct_hosts(session, domain: str, stream,
                                 limiter=None, crt_names: Optional[list] = None,
                                 cdn_name: str = "CDN") -> List[Hit]:
    """Find public non-CDN subdomain hosts behind a CDN. No guessing."""
    domain = str(domain or "").strip().lower().strip(".")
    if not DOMAIN_RE.fullmatch(domain):
        return []
    candidates: List[dict] = []
    seen_hosts = set()
    seen_ips = set()

    def add(host: str, ip: str, source: str) -> None:
        host = str(host or "").strip().lower().rstrip(".")
        if not host or host == domain or not host.endswith("." + domain):
            return
        if host in seen_hosts or len(candidates) >= 8:
            return
        try:
            address = str(ipaddress.ip_address(str(ip or "").strip()))
        except ValueError:
            return
        if not ipaddress.ip_address(address).is_global \
                or address in seen_ips or _is_edge_ip(address):
            return
        seen_hosts.add(host)
        seen_ips.add(address)
        candidates.append({"host": host, "ip": address,
                           "source": source})

    page = await fetch_page(
        session, "GET", "https://api.hackertarget.com/hostsearch/",
        params={"q": domain}, limiter=limiter, timeout=20)
    if page.status == 200 and not page.error \
            and "error" not in (page.body or "").lower()[:80]:
        for row in parse_hostsearch(page.body):
            add(row["host"], row["ip"], "hostsearch")

    def name_entries(names: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        for name, source in names:
            name = str(name or "").strip().lower().rstrip(".")
            if name and name != domain and name.endswith("." + domain) \
                    and name not in seen_hosts \
                    and all(name != item[0] for item in out):
                out.append((name, source))
        return out

    async def resolve_names(entries: List[Tuple[str, str]]) -> None:
        picks = entries[:12]
        if not picks:
            return
        results = await asyncio.gather(
            *(doh_query(session, host, "A", limiter)
              for host, _source in picks), return_exceptions=True)
        for (host, source), values in zip(picks, results):
            if not isinstance(values, list):
                continue
            for value in values[:2]:
                add(host, value, f"{source} DNS")

    async def rapiddns_names() -> List[Tuple[str, str]]:
        page = await fetch_page(
            session, "GET",
            f"https://rapiddns.io/subdomain/{quote(domain, safe='')}?full=1",
            limiter=limiter, timeout=20)
        if page.status == 200 and not page.error:
            return [(host, "rapiddns")
                    for host in parse_rapiddns_subdomains(page.body, domain)]
        return []

    async def drop_edge_candidates() -> None:
        nonlocal candidates
        if not candidates:
            return
        ptr_results = await asyncio.gather(
            *(_ptr_query_names(session, row["ip"], limiter)
              for row in candidates), return_exceptions=True)
        direct: List[dict] = []
        for row, values in zip(candidates, ptr_results):
            ptr_names = values if isinstance(values, list) else []
            if _edge_network_name(
                    row["ip"], [{"hostname": name} for name in ptr_names]):
                continue
            direct.append(row)
        candidates = direct[:4]

    names = name_entries((str(name), "crt.sh")
                         for name in (crt_names or []))
    rapiddns_checked = False
    if not candidates:
        rapiddns_checked = True
        names.extend(item for item in name_entries(await rapiddns_names())
                     if all(item[0] != known[0] for known in names))
    await resolve_names(names)
    await drop_edge_candidates()
    if not candidates and not rapiddns_checked:
        # hostsearch/crt.sh hits may all be CDN edges. Try RapidDNS too,
        # so a public direct host is not missed.
        rapiddns_checked = True
        extra_names = [item for item in name_entries(await rapiddns_names())
                       if all(item[0] != known[0] for known in names)]
        await resolve_names(extra_names)
        await drop_edge_candidates()

    if not candidates:
        note = Hit(
            "origin-check", "domain", domain,
            detail=(f"{cdn_name} hides the origin; no public non-CDN "
                    "subdomain host found"),
            confidence=55,
            extra={"domain": domain, "origin_hidden": True,
                   "cdn": cdn_name, "direct_hosts": [],
                   "location_is_datacenter": True})
        await stream.emit(note)
        return [note]

    jobs = [fetch_page(session, "GET", f"https://{domain}/",
                       limiter=limiter, timeout=12, max_bytes=200000)]
    for row in candidates:
        jobs.append(fetch_page(session, "GET", f"https://{row['host']}/",
                               limiter=limiter, timeout=10,
                               max_bytes=200000))
    pages = await asyncio.gather(*jobs, return_exceptions=True)
    target_page = pages[0] if isinstance(pages[0], Page) else None
    target_title = _direct_page_title(target_page) if target_page else ""
    target_ok = bool(target_title) and not (
        target_page and bot_wall(target_page.body or ""))

    hits: List[Hit] = []
    same_page: List[dict] = []
    for index, row in enumerate(candidates):
        host, ip = row["host"], row["ip"]
        page = pages[index + 1] if index + 1 < len(pages) else None
        if isinstance(page, Page) and (page.error or not page.status):
            page = await fetch_page(
                session, "GET", f"http://{host}/", limiter=limiter,
                timeout=8, max_bytes=200000)
        title = _direct_page_title(page) if isinstance(page, Page) else ""
        same = None
        third_party = None
        if target_ok and title:
            same = _titles_match(target_title, title)
            third_party = not same
        if same is True:
            detail = (f"direct host for {host} — same page title as "
                      f"{domain} (likely site host, not proof of origin)")
            confidence = 82
        elif same is False:
            detail = (f"direct host for {host} — different page "
                      f"({title[:50]}), third-party, not site origin")
            confidence = 68
        else:
            detail = (f"direct host for {host} — published DNS address "
                      "(not confirmed origin)")
            confidence = 70
        hit = Hit(
            "direct-host", "ip", ip, detail=detail[:200],
            url=f"https://{host}/", confidence=confidence,
            extra={"domain": domain, "host": host, "A": [ip], "ip": ip,
                   "direct_host": True, "same_page": same,
                   "third_party": third_party,
                   "unconfirmed": same is None,
                   "not_origin_proof": True})
        await stream.emit(hit)
        hits.append(hit)
        if same is True:
            same_page.append(row)

    note = Hit(
        "origin-check", "domain", domain,
        detail=(f"{cdn_name} hides the origin; checked {len(candidates)} "
                f"non-CDN subdomain host(s), {len(same_page)} same-page"),
        confidence=60,
        extra={"domain": domain, "origin_hidden": True, "cdn": cdn_name,
               "direct_hosts": [row["host"] for row in candidates],
               "same_page_hosts": [row["host"] for row in same_page],
               "location_is_datacenter": True})
    await stream.emit(note)
    hits.append(note)

    for row in same_page[:1]:
        hits.extend(await ip_full(session, row["ip"], stream, limiter))
    return hits


def _reverse_pointer(ip: Any) -> str:
    try:
        return ipaddress.ip_address(str(ip or "").strip()).reverse_pointer
    except ValueError:
        return ".".join(reversed(str(ip or "").split("."))) + ".in-addr.arpa"


async def _ptr_query_names(session, ip: Any, limiter=None) -> List[str]:
    values = await doh_query(session, _reverse_pointer(ip), "PTR", limiter)
    out: List[str] = []
    for value in values if isinstance(values, list) else []:
        name = str(value or "").strip().rstrip(".")
        if name and name not in out:
            out.append(name)
    return out


def geo_consensus(rows: Iterable[dict]) -> Optional[dict]:
    """Vote across geo providers. A city is a lead, not a street address."""
    clean: List[dict] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        city = str(row.get("city") or "").strip()
        country = str(row.get("country") or "").strip()
        code = str(row.get("country_code") or "").strip().upper()
        if not (city or country or code):
            continue
        clean.append({**row, "city": city, "country": country,
                      "country_code": code})
    if not clean:
        return None
    country_votes: Dict[str, List[dict]] = {}
    for row in clean:
        key = _country_key(row)
        if key:
            country_votes.setdefault(key, []).append(row)
    country_key = ""
    country_uncertain = False
    if country_votes:
        ranked_countries = sorted(
            country_votes,
            key=lambda key: (-len(country_votes[key]), key))
        top_count = len(country_votes[ranked_countries[0]])
        tied = [key for key in ranked_countries
                if len(country_votes[key]) == top_count]
        if len(tied) == 1:
            country_key = tied[0]
        else:
            # A tie must not pick a country alphabetically.
            country_uncertain = True
    country_rows = country_votes.get(country_key, []) if country_key else []
    country = _country_display(country_rows, country_key) \
        if country_key else ""
    city_rows = [row for row in clean
                 if (not country_key or _country_key(row) == country_key)
                 and row["city"]]
    city_votes: Dict[str, List[dict]] = {}
    for row in city_rows:
        key = _norm_place(row["city"])
        if key:
            city_votes.setdefault(key, []).append(row)
    city = ""
    city_key = ""
    if city_votes:
        city_key = sorted(city_votes,
                          key=lambda key: (-len(city_votes[key]), key))[0]
        spellings: Dict[str, int] = {}
        for row in city_votes[city_key]:
            spellings[row["city"]] = spellings.get(row["city"], 0) + 1
        city = sorted(spellings, key=lambda value: (-spellings[value],
                                                    value))[0]
    city_total = len(city_rows)
    city_agree = len(city_votes.get(city_key, [])) if city_key else 0
    # One provider is a lead, not proof. A city goes on the card only
    # when at least two providers name it and they form a majority.
    show_city = (bool(city) and city_agree >= 2 and city_total >= 2
                 and city_agree / city_total >= 0.5)
    city_uncertain = bool(city_total >= 2 and not show_city)
    city_unconfirmed = bool(city_key and not show_city)
    if not show_city:
        city = ""
    region = ""
    if show_city:
        for row in city_rows:
            if _norm_place(row["city"]) == city_key and row.get("region"):
                region = str(row["region"])
                break
    flags = sorted({str(flag) for row in clean
                    for flag in (row.get("flags") or []) if flag})
    country_total = sum(1 for row in clean if _country_key(row))
    country_agree = len(country_rows)
    confidence = 62
    if country_agree >= 2:
        confidence += 10
    if country_total >= 2 and country_agree / country_total >= 0.6:
        confidence += 4
    if show_city:
        confidence += 8
        if city_agree / max(1, city_total) >= 0.5:
            confidence += 4
    if city_total and city_agree < city_total:
        confidence -= 6
    if country_total and country_agree < country_total:
        confidence -= 6
    if len(clean) == 1:
        confidence = 60
    confidence = max(50, min(92, confidence))
    alternatives: List[str] = []
    for key, group in sorted(city_votes.items(),
                             key=lambda item: (-len(item[1]), item[0])):
        if key == city_key and show_city:
            continue
        alternatives.append(f"{group[0]['city']} ({len(group)})")
    country_alternatives: List[str] = []
    for key, group in sorted(country_votes.items(),
                             key=lambda item: (-len(item[1]), item[0])):
        if key == country_key:
            continue
        country_alternatives.append(
            f"{_country_display(group, key)} ({len(group)})")
    place = ", ".join(part for part in (city, country) if part) \
        or country or city or "unknown"
    summary = (f"{city_agree}/{city_total} city" if city_total
               else "no city")
    summary += f" · {country_agree}/{country_total} country"
    return {"city": city, "region": region, "country": country,
            "country_code": (country_key
                             if re.fullmatch(r"[A-Z]{2}", country_key)
                             else ""),
            "location": place, "confidence": confidence,
            "agreement": {"city": city_agree, "city_total": city_total,
                          "country": country_agree,
                          "country_total": country_total},
            "summary": summary, "alternatives": alternatives,
            "country_alternatives": country_alternatives,
            "city_uncertain": city_uncertain,
            "city_unconfirmed": city_unconfirmed,
            "country_uncertain": country_uncertain,
            "providers": [{"source": row.get("source", ""),
                           "city": row["city"],
                           "region": str(row.get("region") or ""),
                           "country": row["country"],
                           "country_code": row["country_code"]}
                          for row in clean],
            "flags": flags,
            "exit_node": bool(set(flags) & {"proxy", "vpn", "tor",
                                            "hosting", "datacenter",
                                            "abuser"})}


def _geo_row(city: Any = "", region: Any = "", country: Any = "",
             country_code: Any = "", isp: Any = "", org: Any = "",
             asn: Any = None, flags: Optional[List[str]] = None,
             hostname: Any = "", loc: Any = "") -> dict:
    """One normalised geo provider row. Every parser maps into this shape."""
    return {"city": str(city or "").strip(),
            "region": str(region or "").strip(),
            "country": str(country or "").strip(),
            "country_code": str(country_code or "").strip(),
            "isp": str(isp or "").strip(),
            "org": str(org or "").strip(),
            "asn": asn, "hostname": str(hostname or "").strip(),
            "loc": str(loc or "").strip(),
            "flags": [str(flag) for flag in (flags or []) if flag]}


def _geo_mapped(data: Any, mapping: Dict[str, Any],
                required: Tuple[str, ...] = ("city", "country")) -> Optional[dict]:
    """Map provider JSON keys into a geo row, or None when unusable."""
    if not isinstance(data, dict):
        return None
    values = {field: data.get(key) for field, key in mapping.items()
              if field != "flags"}
    row = _geo_row(**values)
    flag_fields = mapping.get("flags") or []
    if isinstance(flag_fields, str):
        flag_fields = (flag_fields,)
    row["flags"] = [name for name in flag_fields
                    if data.get(name) is True]
    if not any(row.get(field) for field in required):
        return None
    return row


def parse_ipwhois_geo(data: Any) -> Optional[dict]:
    if not isinstance(data, dict) or not data.get("success"):
        return None
    conn = data.get("connection") if isinstance(
        data.get("connection"), dict) else {}
    row = _geo_mapped(data, {"city": "city", "region": "region",
                             "country": "country",
                             "country_code": "country_code"})
    if row is None:
        return None
    row.update({"isp": str(conn.get("isp") or ""),
                "org": str(conn.get("org") or ""), "asn": conn.get("asn")})
    return row


def parse_ip_api_geo(data: Any) -> Optional[dict]:
    """Legacy parser kept for imported data. The live lookup uses HTTPS."""
    if not isinstance(data, dict) or data.get("status") != "success":
        return None
    return _geo_mapped(data, {"city": "city", "region": "regionName",
                              "country": "country", "country_code": "countryCode",
                              "isp": "isp", "org": "org", "asn": "as",
                              "flags": ("proxy", "hosting", "mobile")})


def parse_ipinfo_geo(data: Any) -> Optional[dict]:
    if not isinstance(data, dict) or data.get("error"):
        return None
    # ipinfo gives the country code in "country" and no country name.
    row = _geo_mapped(data, {"city": "city", "region": "region",
                             "country_code": "country", "org": "org",
                             "hostname": "hostname", "loc": "loc"},
                      required=("city", "country_code"))
    if row is not None:
        row["country"] = ""
    return row


def parse_ipapi_co_geo(data: Any) -> Optional[dict]:
    if not isinstance(data, dict) or data.get("error"):
        return None
    source = dict(data)
    raw_country = str(source.get("country") or "").strip()
    if not source.get("country_code") and re.fullmatch(
            r"[A-Za-z]{2}", raw_country):
        source["country_code"] = raw_country.upper()
    row = _geo_mapped(source, {"city": "city", "region": "region",
                               "country": "country_name",
                               "country_code": "country_code",
                               "org": "org", "asn": "asn"},
                      required=("city", "country", "country_code"))
    if row is None:
        return None
    if not row["country"] and raw_country and not re.fullmatch(
            r"[A-Za-z]{2}", raw_country):
        row["country"] = raw_country
    return row


def parse_geojs_geo(data: Any) -> Optional[dict]:
    if not isinstance(data, dict):
        return None
    return _geo_mapped(data, {"city": "city", "region": "region",
                              "country": "country", "country_code": "country_code",
                              "org": "organization_name", "asn": "asn"},
                       required=("city", "country", "country_code"))


def parse_ipapi_is_geo(data: Any) -> Optional[dict]:
    info = parse_ipapi_is(data)
    if not any((info["city"], info["country"])):
        return None
    return _geo_row(city=info["city"], region=info["region"],
                    country=info["country"], org=info["org"] or info["company"],
                    asn=info["asn"], flags=info["flags"])


def parse_freeipapi_geo(data: Any) -> Optional[dict]:
    """FreeIPAPI (HTTPS, keyless): city, region, country and proxy flag."""
    if not isinstance(data, dict) or data.get("error"):
        return None
    row = _geo_mapped(data, {"city": "cityName", "region": "regionName",
                             "country": "countryName", "country_code": "countryCode",
                             "asn": "asn", "org": "asnOrganization",
                             "flags": ("isProxy",)})
    if row is not None and "isProxy" in row["flags"]:
        row["flags"] = ["proxy" if flag == "isProxy" else flag
                        for flag in row["flags"]]
    return row


def parse_iplocation_geo(data: Any) -> Optional[dict]:
    """iplocation.net (HTTPS, keyless): country and ISP."""
    if not isinstance(data, dict) or str(data.get("response_code")) != "200":
        return None
    return _geo_mapped(data, {"country": "country_name",
                              "country_code": "country_code2",
                              "isp": "isp"}, required=("country", "country_code"))


def parse_ipguide_geo(data: Any) -> Optional[dict]:
    """ip.guide (HTTPS, keyless): location and announcing ASN."""
    if not isinstance(data, dict) or not data.get("ip"):
        return None
    location = data.get("location") if isinstance(
        data.get("location"), dict) else {}
    network = data.get("network") if isinstance(
        data.get("network"), dict) else {}
    asn_row = network.get("autonomous_system") if isinstance(
        network.get("autonomous_system"), dict) else {}
    loc = ""
    if location.get("latitude") is not None and location.get("longitude") is not None:
        loc = f"{location.get('latitude')},{location.get('longitude')}"
    row = _geo_row(city=location.get("city"), country=location.get("country"),
                   org=asn_row.get("organization") or asn_row.get("name"),
                   asn=asn_row.get("asn"), loc=loc)
    return row if any((row["city"], row["country"])) else None


async def _geo_provider(session, ip, source, url, parser, limiter=None,
                        params=None, emit=True):
    page = await fetch_page(session, "GET", url, params=params,
                            limiter=limiter, timeout=10)
    if page.error or page.status != 200:
        return None, None
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS as exc:
        debug_log(f"geo {source}", exc)
        return None, None
    row = parser(data)
    if not row:
        return None, None
    row["source"] = source
    row["url"] = url
    hit = None
    if emit:
        place = ", ".join(part for part in
                          (row.get("city"),
                           row.get("country") or row.get("country_code"))
                          if part)
        parts = [place] if place else []
        if row.get("isp"):
            parts.append("isp=" + str(row["isp"]))
        if row.get("org"):
            parts.append("org=" + str(row["org"]))
        if row.get("asn"):
            parts.append("asn=" + str(row["asn"]))
        if row.get("flags"):
            parts.append("flags=" + ",".join(row["flags"]))
        hit = Hit(source, "ip", ip, detail="  ".join(parts)[:200],
                  url=url, confidence=85,
                  extra={key: row.get(key) for key in
                         ("city", "region", "country", "country_code",
                          "isp", "org", "asn", "hostname", "loc", "flags")})
    return row, hit


async def ip_full(session, ip, stream, limiter=None):
    hits = []
    # Cloudflare publishes its ranges. A quick static check avoids asking
    # geo providers for a datacenter city that would look like a user's place.
    static_cdn = _edge_network_name(ip)
    if static_cdn:
        hit = Hit(
            "cdn", "ip", ip,
            detail=(f"{static_cdn} CDN edge — shared proxy address, "
                    "not the user's IP; origin not public; no location claimed"),
            url=("https://www.cloudflare.com/ips/"
                 if static_cdn == "Cloudflare" else ""),
            confidence=95,
            extra={"cdn": static_cdn, "edge": True, "network": static_cdn,
                   "asn": "13335" if static_cdn == "Cloudflare" else "",
                   "origin_hidden": True,
                   "location_is_datacenter": True})
        await stream.emit(hit)
        return [hit]
    # Every geo provider below uses HTTPS. No lookup IP travels in cleartext.
    safe_ip = quote(ip, safe='')
    geo_jobs = [
        _geo_provider(session, ip, "ipwhois",
                      f"https://ipwho.is/{safe_ip}",
                      parse_ipwhois_geo, limiter),
        _geo_provider(session, ip, "freeipapi",
                      f"https://freeipapi.com/api/json/{safe_ip}",
                      parse_freeipapi_geo, limiter),
        _geo_provider(session, ip, "ipinfo",
                      f"https://ipinfo.io/{safe_ip}/json",
                      parse_ipinfo_geo, limiter),
        _geo_provider(session, ip, "ipapi.co",
                      f"https://ipapi.co/{safe_ip}/json/",
                      parse_ipapi_co_geo, limiter),
        _geo_provider(
            session, ip, "geojs",
            f"https://get.geojs.io/v1/ip/geo/{safe_ip}.json",
            parse_geojs_geo, limiter),
        _geo_provider(session, ip, "ipapi.is", "https://api.ipapi.is/",
                      parse_ipapi_is_geo, limiter, params={"q": ip},
                      emit=False),
        _geo_provider(session, ip, "ip.guide",
                      f"https://ip.guide/{safe_ip}",
                      parse_ipguide_geo, limiter),
        _geo_provider(session, ip, "iplocation", "https://api.iplocation.net/",
                      parse_iplocation_geo, limiter, params={"ip": ip},
                      emit=False),
    ]
    geo_result, ptr_result = await asyncio.gather(
        asyncio.gather(*geo_jobs, return_exceptions=True),
        _ptr_query_names(session, ip, limiter), return_exceptions=True)
    geo_results = geo_result if isinstance(geo_result, list) else []
    ptr_names = ptr_result if isinstance(ptr_result, list) else []
    geo_rows: List[dict] = []
    geo_hits: List[Hit] = []
    for result in geo_results:
        if not isinstance(result, tuple):
            continue
        row, hit = result
        if row:
            geo_rows.append(row)
        if hit:
            geo_hits.append(hit)
    detect_rows = list(geo_rows) + [{"hostname": name} for name in ptr_names]
    cdn = _edge_network_name(ip, detect_rows)
    hosting = "" if cdn else _hosting_network_name(detect_rows)
    if cdn:
        for hit in geo_hits:
            extra = {key: value for key, value in (hit.extra or {}).items()
                     if key not in ("city", "region", "country",
                                    "country_code", "loc", "location")}
            extra.update({"cdn": cdn, "edge": True,
                          "location_is_datacenter": True,
                          "location_hidden": True})
            hit.extra = extra
            bits = []
            if extra.get("isp"):
                bits.append("isp=" + str(extra["isp"]))
            if extra.get("org"):
                bits.append("org=" + str(extra["org"]))
            if extra.get("asn"):
                bits.append("asn=" + str(extra["asn"]))
            if extra.get("flags"):
                bits.append("flags=" + ",".join(str(flag)
                                                 for flag in extra["flags"]))
            detail = f"{cdn} CDN edge — shared proxy; no user location"
            if bits:
                detail += "  " + "  ".join(bits)
            hit.detail = _clip(detail, 200)
            hit.confidence = min(int(hit.confidence or 0), 65)
    elif hosting:
        for hit in geo_hits:
            hit.extra = {**(hit.extra or {}), "hosting_network": hosting}
            hit.detail = _clip(
                f"hosting/datacenter ({hosting}) · {hit.detail}", 200)
            hit.confidence = min(int(hit.confidence or 0), 80)
    for hit in geo_hits:
        await stream.emit(hit)
        hits.append(hit)
    if cdn:
        cdn_extra = {"cdn": cdn, "edge": True, "network": cdn,
                     "origin_hidden": True,
                     "location_is_datacenter": True}
        if ptr_names:
            cdn_extra["ptr"] = ptr_names[:3]
        cdn_hit = Hit(
            "cdn", "ip", ip,
            detail=(f"{cdn} CDN edge — shared proxy address, not the "
                    "user's IP; origin not public; no location claimed"),
            url=("https://www.cloudflare.com/ips/"
                 if cdn == "Cloudflare" else ""),
            confidence=95, extra=cdn_extra)
        await stream.emit(cdn_hit)
        hits.append(cdn_hit)
    consensus = geo_consensus(geo_rows)
    if consensus:
        if cdn:
            detail = (f"{cdn} CDN edge — shared proxy; datacenter "
                      "geolocation hidden (not a user location)")
            extra = {**consensus, "ip_estimate": True, "cdn": cdn,
                     "edge": True, "location_is_datacenter": True,
                     "location_hidden": True, "city": "", "region": "",
                     "country": "", "country_code": "", "location": "",
                     "summary": "location hidden (CDN edge)",
                     "alternatives": [], "country_alternatives": [],
                     "providers": []}
            confidence = min(int(consensus["confidence"] or 0), 60)
        else:
            detail = consensus["location"]
            if consensus["summary"]:
                detail += "  agree=" + consensus["summary"]
            if consensus["alternatives"]:
                detail += "  other=" + ", ".join(
                    consensus["alternatives"][:3])
            if consensus.get("country_alternatives"):
                detail += "  other_country=" + ", ".join(
                    consensus["country_alternatives"][:2])
            if consensus["flags"]:
                detail += "  flags=" + ",".join(consensus["flags"])
            extra = {**consensus, "ip_estimate": True}
            if hosting:
                extra["hosting_network"] = hosting
                detail += "  hosting=" + hosting
            confidence = consensus["confidence"]
        hit = Hit("geo-consensus", "ip", ip, detail=detail[:220],
                  url=f"https://ipwho.is/{ip}",
                  confidence=confidence, extra=extra)
        await stream.emit(hit)
        hits.append(hit)

    if not cdn:
        page = await fetch_page(session, "GET",
                                f"https://internetdb.shodan.io/{quote(ip, safe='')}",
                                limiter=limiter, timeout=10)
        if page.status == 200:
            try:
                data = json.loads(page.body)
            except PARSE_ERRORS:
                data = None
            if isinstance(data, dict) and (data.get("ports") or data.get("vulns")
                                           or data.get("hostnames")
                                           or data.get("tags")):
                hit = Hit("shodan", "ip", ip,
                          detail=f"ports={data.get('ports', [])}  "
                                 f"hostnames={data.get('hostnames', [])[:3]}  "
                                 f"tags={data.get('tags', [])}  "
                                 f"vulns={data.get('vulns', [])}",
                          confidence=85,
                          extra={"ports": data.get("ports"),
                                 "vulns": data.get("vulns"),
                                 "hostnames": data.get("hostnames"),
                                 "tags": data.get("tags")})
                await stream.emit(hit)
                hits.append(hit)

        page = await fetch_page(
            session, "GET",
            f"https://api.greynoise.io/v3/community/{quote(ip, safe='')}",
            limiter=limiter, timeout=10)
        if page.status == 200:
            try:
                data = json.loads(page.body)
            except PARSE_ERRORS:
                data = None
            # A 404 means GreyNoise never saw the host scan the internet.
            if isinstance(data, dict) and data.get("ip"):
                detail = (f"classification={data.get('classification') or 'unknown'}"
                          f"  noise={data.get('noise')}  riot={data.get('riot')}")
                if data.get("name"):
                    detail += f"  name={data['name']}"
                hit = Hit("greynoise", "ip", ip, detail=detail, confidence=85,
                          extra={"classification": data.get("classification"),
                                 "noise": data.get("noise"),
                                 "riot": data.get("riot"),
                                 "last_seen": data.get("last_seen")})
                await stream.emit(hit)
                hits.append(hit)
    ptr_hits: List[Hit] = []
    if ptr_names and not cdn:
        links = [f"https://{name}" for name in ptr_names[:3]
                 if DOMAIN_RE.fullmatch(name)]
        ptr_hit = Hit("dns", "ptr", ip,
                      detail=f"ptr={', '.join(ptr_names[:3])}",
                      confidence=80,
                      extra={"ptr": ptr_names[:3], "links": links})
        await stream.emit(ptr_hit)
        hits.append(ptr_hit)
        ptr_hits.append(ptr_hit)
    for rdap_hit in await ip_rdap(session, ip, stream, limiter):
        if cdn and isinstance(rdap_hit.extra, dict):
            rdap_hit.extra.update({"cdn": cdn, "edge": True,
                                   "location_is_datacenter": True})
        hits.append(rdap_hit)
    for extra_hit in await ipapi_is(session, ip, stream, limiter):
        if isinstance(extra_hit.extra, dict):
            info = extra_hit.extra
            if cdn:
                bits = []
                if info.get("company"):
                    bits.append(f"company={info['company']}")
                if info.get("asn"):
                    bits.append(f"asn={info['asn']}")
                if info.get("hostname"):
                    bits.append(f"host={info['hostname']}")
                if info.get("flags"):
                    bits.append("flags=" + ",".join(
                        str(flag) for flag in info["flags"]))
                extra_hit.detail = _clip(
                    f"{cdn} CDN edge — shared proxy; no user location"
                    + ("  " + "  ".join(bits) if bits else ""), 200)
                for key in ("city", "region", "country", "country_code",
                            "location"):
                    info.pop(key, None)
                info.update({"cdn": cdn, "edge": True,
                             "location_is_datacenter": True,
                             "location_hidden": True})
                extra_hit.confidence = min(
                    int(extra_hit.confidence or 0), 65)
            elif hosting:
                info["hosting_network"] = hosting
                extra_hit.detail = _clip(
                    f"hosting/datacenter ({hosting}) · {extra_hit.detail}",
                    200)
                extra_hit.confidence = min(
                    int(extra_hit.confidence or 0), 80)
        hits.append(extra_hit)
    if not cdn:
        hits.extend(await reverse_ip_hosts(session, ip, stream, limiter))
    if ptr_hits and not cdn:
        host = str(((ptr_hits[0].extra or {}).get("ptr") or [""])[0])
        if host and DOMAIN_RE.fullmatch(host) and not host.endswith(".arpa"):
            hits.extend(await dns_full(session, host, stream, limiter))
    if not cdn:
        hits.extend(await dnsbl_check(session, ip, stream, limiter))
    return hits


async def ip_lookup(session, target, stream, limiter=None):
    """An IP, or a hostname that resolves to real IP addresses."""
    text = str(target or "").strip()
    if "://" in text:
        text = urlparse(text).hostname or ""
    text = text.strip().rstrip(".")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        return await ip_full(session, str(address), stream, limiter)
    if not DOMAIN_RE.fullmatch(text):
        return []
    rows = await asyncio.gather(
        doh_query(session, text, "A", limiter),
        doh_query(session, text, "AAAA", limiter),
        return_exceptions=True)
    addresses: List[str] = []
    for values in rows:
        for value in values if isinstance(values, list) else []:
            try:
                ip = ipaddress.ip_address(str(value))
            except ValueError:
                continue
            if ip.is_global and str(ip) not in addresses:
                addresses.append(str(ip))
    hits: List[Hit] = []
    for ip in addresses[:2]:
        edge = _edge_network_name(ip)
        resolve_extra: Dict[str, Any] = {"A": addresses[:4], "domain": text}
        if edge:
            detail = f"{text} resolves to {edge} CDN edge (not origin IP)"
            resolve_extra.update({"cdn": edge, "edge": True,
                                  "location_is_datacenter": True})
        else:
            detail = f"{text} resolves here"
        resolve = Hit("resolve", "ip", ip, detail=detail,
                      confidence=90, extra=resolve_extra)
        await stream.emit(resolve)
        hits.append(resolve)
        hits.extend(await ip_full(session, ip, stream, limiter))
    return hits


PIVOT_CAPS = {"email": 5, "name": 3, "person": 2, "ip": 5, "domain": 5,
              "steam": 3, "roblox": 2, "url": 4, "phone": 2,
              "wallet": 1, "discord_id": 2}
PIVOT_IP_SKIP = {"mail-ip", "urlscan-ip", "spf-ip", "dnsbl", "ptr",
                 "rdap", "rdap-ip", "origin-check"}
# Abuse and policy mailboxes are infrastructure, not the target's mailbox.
PIVOT_EMAIL_SKIP = {"rdap-ip", "rdap", "email-policy", "mail-ip", "dns"}
PIVOT_CAPS_DEEP = {"email": 12, "name": 6, "person": 4, "ip": 10,
                   "domain": 8, "steam": 5, "roblox": 5, "url": 8,
                   "phone": 4, "wallet": 3, "discord_id": 4}


def _trace_email_valid(email: Any, allow_role: bool = False) -> str:
    """Validate and normalise an email for trace/pivot use."""
    text = str(email or "").strip().strip(".,;:()[]<>\"'").lower()
    if not 6 <= len(text) <= 80:
        return ""
    if not IDENTITY_EMAIL_RE.fullmatch(text):
        return ""
    local, _, domain = text.partition("@")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return ""
    if domain.rsplit(".", 1)[-1] in IDENTITY_EMAIL_SKIP_TLDS:
        return ""
    # Reserved example domains are kept for trace/pivot (test fixtures and
    # documentation addresses); identity display filters still drop them.
    placeholder_ok = ("example.com", "example.org", "example.net")
    if any(skip in text for skip in IDENTITY_EMAIL_SKIP
           if skip not in placeholder_ok):
        return ""
    role = local.split("+", 1)[0]
    if not allow_role and (role in IDENTITY_ROLE_EMAILS
                           or any(role.startswith(prefix + "-")
                                  for prefix in IDENTITY_ROLE_EMAILS)):
        return ""
    return text


def _pivot_seen_key(kind: str, value: Any) -> str:
    if kind in ("phone", "wallet"):
        return _trace_key(kind, str(value or ""))
    if kind == "url":
        return str(value or "").strip().rstrip("/").lower()
    return str(value or "").strip().lower()


def _hit_is_lead(hit: Hit) -> bool:
    """True when a hit is only a same-handle lead, not a confirmed record."""
    extra = hit.extra if isinstance(hit.extra, dict) else {}
    if hit.scope == "handle":
        return True
    if extra.get("attribution") == "weak" or extra.get("same_handle") \
            or extra.get("weak_link"):
        return True
    return hit.source in ("discord-pivot", "email-pivot", "auto-pivot")


def _pivot_person_name(value: Any, handle: str = "") -> str:
    """A full human name with at least two tokens; single handles are skipped."""
    text = _identity_name(value, handle)
    if not text or not 4 <= len(text) <= 60:
        return ""
    tokens = [tok for tok in text.split() if re.search(r"[^\W\d_]", tok)]
    if not 2 <= len(tokens) <= 5:
        return ""
    if any(tok.lower().strip(".,'") in IDENTITY_SKIP for tok in tokens):
        return ""
    return text


def _normalise_person_name(value: Any) -> str:
    text = re.sub(r"[^\w\s]", " ", str(value or "").casefold())
    return " ".join(text.split())


def _pivot_buckets(hits: Iterable[Hit]) -> dict:
    """Emails, names, IPs, domains and bio links that hits already published."""
    buckets: Dict[str, List[str]] = {"email": [], "name": [], "person": [],
                                     "ip": [], "domain": [], "steam": [],
                                     "roblox": [], "url": [], "phone": [],
                                     "wallet": [], "discord_id": []}
    items = [hit for hit in hits if isinstance(hit, Hit)]
    cdn_ips = _cdn_ips_from_hits(items)
    for hit in items:
        # Commenters, friends and group members are other people.
        if hit.source in TRACE_RELATED_SOURCES:
            continue
        extra = hit.extra or {}
        if extra.get("third_party") or extra.get("infra") \
                or extra.get("unconfirmed"):
            continue
        text = " ".join((hit.detail or "", hit.title or "",
                         str(extra.get("bio") or ""),
                         str(extra.get("note") or ""),
                         str(extra.get("description") or ""),
                         str(extra.get("contact") or "")))
        if hit.source not in PIVOT_EMAIL_SKIP:
            role_allowed = hit.source == "security-txt"
            for email in extract_emails(text):
                clean = _trace_email_valid(email, allow_role=role_allowed)
                if clean and clean not in buckets["email"]:
                    buckets["email"].append(clean)
            for key in ("email", "emails", "post_emails", "commit_emails",
                        "public_email", "contact_email", "business_email",
                        "email_address", "verified_email"):
                values = extra.get(key)
                for email in values if isinstance(values, list) else [values]:
                    if not isinstance(email, str):
                        continue
                    clean = _trace_email_valid(email, allow_role=role_allowed)
                    if clean and clean not in buckets["email"]:
                        buckets["email"].append(clean)
        # Mail servers, public scan IPs and CDN edge addresses are
        # infrastructure, not the target's own hosts. Do not follow them.
        is_cdn_hit = bool(extra.get("cdn") or extra.get("edge_network")
                          or extra.get("origin_hidden"))
        if hit.source not in PIVOT_IP_SKIP and not is_cdn_hit:
            for ip in extract_ips(text):
                if ip in cdn_ips or _is_edge_ip(ip):
                    continue
                if ip not in buckets["ip"]:
                    buckets["ip"].append(ip)
        # A name that already went through the grid is not searched again.
        searched = bool(extra.get("via")) or hit.source.endswith("-pivot")
        raw_searched = extra.get("searched_usernames")
        searched_names = {
            str(item or "").strip().lower()
            for item in (raw_searched if isinstance(raw_searched, list) else [])
            if str(item or "").strip()
        }
        handles: List[str] = []
        if not searched:
            for key in ("username", "usernames"):
                values = extra.get(key)
                for value in values if isinstance(values, list) else [values]:
                    handle = _clean_handle(value)
                    if handle and handle.lower() in searched_names:
                        continue
                    if handle and handle not in buckets["name"]:
                        buckets["name"].append(handle)
                    if handle:
                        handles.append(handle)
        for key in ("name", "full_name", "display_name", "global_name",
                    "realname", "real_name", "names"):
            values = extra.get(key)
            for value in values if isinstance(values, list) else [values]:
                person = _pivot_person_name(
                    value, handles[0] if handles else "")
                if person and person not in buckets["person"]:
                    buckets["person"].append(person)
        ctype_conn = str(extra.get("type") or "").strip().lower()
        if hit.source in ("discord-connection", "discord-link") \
                and ctype_conn in ("leagueoflegends", "riot"):
            raw = str(extra.get("game_name") or extra.get("name") or "").strip()
            if "#" in raw and not extra.get("game_name"):
                raw = raw.split("#", 1)[0]
            handle = _clean_handle(raw)
            if not searched and handle and handle not in buckets["name"]:
                buckets["name"].append(handle)
            person = _pivot_person_name(raw)
            if person and person not in buckets["person"]:
                buckets["person"].append(person)
        for key in ("ip", "ips", "ip_address", "ipaddress", "client_ip"):
            values = extra.get(key)
            for value in values if isinstance(values, list) else [values]:
                if not isinstance(value, str):
                    continue
                raw_ip = value.strip()
                try:
                    if not ipaddress.ip_address(raw_ip).is_global:
                        continue
                except ValueError:
                    continue
                if raw_ip in cdn_ips or _is_edge_ip(raw_ip):
                    continue
                if raw_ip not in buckets["ip"]:
                    buckets["ip"].append(raw_ip)
        for key in ("steam_id", "steamid"):
            value = extra.get(key)
            if isinstance(value, str) and value and value not in buckets["steam"]:
                buckets["steam"].append(value)
        for key in ("roblox_id", "roblox_user_id"):
            value = extra.get(key)
            if isinstance(value, str) and value and value not in buckets["roblox"]:
                buckets["roblox"].append(value)
        for key in ("discord_id", "discord_user_id"):
            value = extra.get(key)
            if isinstance(value, str) and SNOWFLAKE_RE.fullmatch(value.strip()) \
                    and value.strip() not in buckets["discord_id"]:
                buckets["discord_id"].append(value.strip())
        for key in ("phone", "phones", "phone_number", "phone_numbers",
                    "telephone", "telephones", "mobile", "msisdn", "e164"):
            values = extra.get(key)
            for value in values if isinstance(values, list) else [values]:
                if isinstance(value, str) and PHONE_RE.fullmatch(value.strip()):
                    phone = _trace_key("phone", value.strip())
                    if phone and phone not in buckets["phone"]:
                        buckets["phone"].append(phone)
        for phone in extract_phones(text):
            if phone.startswith("+"):
                normalized = _trace_key("phone", phone)
                if normalized and normalized not in buckets["phone"]:
                    buckets["phone"].append(normalized)
        for key in ("wallet", "wallets", "address"):
            values = extra.get(key)
            for value in values if isinstance(values, list) else [values]:
                if isinstance(value, str) and (
                        BTC_RE.fullmatch(value.strip())
                        or ETH_RE.fullmatch(value.strip())):
                    wallet = _trace_key("wallet", value.strip())
                    if wallet and wallet not in buckets["wallet"]:
                        buckets["wallet"].append(wallet)
        for wallet in re.findall(
                r"\b(?:bc1[02-9ac-hj-np-z]{11,71}"
                r"|[13][1-9A-HJ-NP-Za-km-z]{25,34}|0x[a-fA-F0-9]{40})\b",
                text):
            normalized = _trace_key("wallet", wallet)
            if normalized and normalized not in buckets["wallet"]:
                buckets["wallet"].append(normalized)
        links = list(_identity_links(hit))
        for url in re.findall(r"https?://[^\s<>\"')]+", text):
            if url not in links:
                links.append(url)
        for url in links:
            steam = _steam_from_url(url)
            if steam and steam not in buckets["steam"]:
                buckets["steam"].append(steam)
            roblox = _roblox_from_url(url)
            if roblox and roblox not in buckets["roblox"]:
                buckets["roblox"].append(roblox)
            discord = _discord_from_url(url)
            if discord and discord not in buckets["discord_id"]:
                buckets["discord_id"].append(discord)
            handle = _handle_from_url(url)
            if handle and handle not in buckets["name"]:
                buckets["name"].append(handle)
            host = _platform_base_host(urlparse(url).hostname or "")
            if _is_bio_host(host):
                # A bio hub is read as a page, not as a domain to scan.
                if url.startswith("http") and len(url) <= 200 \
                        and url not in buckets["url"]:
                    buckets["url"].append(url)
                continue
            if not host or host in TRACE_PLATFORM_HOSTS or " " in host:
                continue
            if not DOMAIN_RE.fullmatch(host) or host in buckets["domain"]:
                continue
            buckets["domain"].append(host)
    return buckets


def _pivot_weak_values(hits: Iterable[Hit]) -> Dict[str, set]:
    """Pivot values whose only source is a same-handle lead hit."""
    weak: Dict[str, set] = {}
    strong: Dict[str, set] = {}
    for hit in hits:
        if not isinstance(hit, Hit):
            continue
        target = weak if _hit_is_lead(hit) else strong
        for kind, values in _pivot_buckets([hit]).items():
            for value in values:
                target.setdefault(kind, set()).add(
                    _pivot_seen_key(kind, value))
    return {kind: keys - strong.get(kind, set())
            for kind, keys in weak.items()}


async def auto_pivot(session, hits, stream, limiter=None, cap=20, crawl=0,
                     target="", target_type=""):
    """Search every clue the scan already found. Two rounds, bounded.

    An email gives Gravatar, breach sources, GitHub and the mail hosts. A
    name gives the identity sources. An IP gives geo, ports and a PTR domain.
    A domain gives DNS and the security.txt mailbox.
    """
    pivot_hits: List[Hit] = []
    crawled_links: List[str] = []
    if crawl:
        links: List[str] = []
        seen_links = set()
        link_weak: Dict[str, bool] = {}
        for hit in hits:
            parent_weak = _hit_is_lead(hit)
            for link in _identity_links(hit):
                key = _pivot_seen_key("url", link)
                if key in seen_links or not _bio_follow_allowed(link):
                    continue
                seen_links.add(key)
                links.append(link)
                link_weak[key] = parent_weak
        child_scope = "handle" if target_type == "username" else "linked"
        for link in links[:max(0, int(crawl))]:
            key = _pivot_seen_key("url", link)
            weak_link = link_weak.get(key, False)
            stream.phase = "pivot:link"
            stream.note("⟳ pivot link=" + _clip(link, 70), "33")
            crawled_links.append(key)
            new_hits = await bio_link_lookup(session, link, stream, limiter)
            for hit in new_hits:
                hit.extra.setdefault("pivot", True)
                if not hit.via:
                    hit.via = (f"{target_type or detect_target_type(target)} "
                               f"{target} → bio link" if target else "bio link")
                if weak_link:
                    if hit.scope != "target":
                        hit.scope = "handle"
                    hit.extra["weak_chain"] = True
                elif hit.extra.get("weak_link"):
                    if hit.scope != "target":
                        hit.scope = child_scope
                    if child_scope == "handle":
                        hit.extra["weak_chain"] = True
                elif not hit.scope:
                    hit.scope = child_scope
            pivot_hits.extend(new_hits)

    target_low = str(target or "").strip().lower()
    target_url_key = (_pivot_seen_key("url", target)
                      if target_low.startswith(("http://", "https://"))
                      else target_low)
    seen = {"email": {target_low} if "@" in target_low else set(),
            "name": {target_low}, "person": set(),
            "ip": {target_low}, "domain": {target_low},
            "steam": {target_low}, "roblox": {target_low},
            "phone": ({_trace_key("phone", target_low)}
                      if PHONE_RE.fullmatch(str(target or "").strip())
                      else set()),
            "wallet": ({_trace_key("wallet", str(target or "").strip())}
                       if (BTC_RE.fullmatch(str(target or "").strip())
                           or ETH_RE.fullmatch(str(target or "").strip()))
                       else set()),
            "discord_id": ({target_low}
                           if SNOWFLAKE_RE.fullmatch(target_low) else set()),
            "url": set(crawled_links)}
    if target_low.startswith(("http://", "https://")):
        seen["url"].add(target_url_key)
    if "@" in target_low:
        target_domain = target_low.rsplit("@", 1)[-1]
        if (target_domain and target_domain not in TRACE_FREE_MAIL
                and DOMAIN_RE.fullmatch(target_domain)):
            seen["domain"].add(target_domain)
    for name in email_local_handles(target_low):
        seen["name"].add(name.lower())
    # A value that already has its own hit was searched by the scan itself.
    for done in hits:
        value = str(done.title or "").strip().lower()
        if not value:
            continue
        if done.kind == "email":
            seen["email"].add(value)
        elif done.kind == "ip":
            seen["ip"].add(value)
        elif done.kind == "domain":
            seen["domain"].add(value)
        elif done.kind == "steam":
            seen["steam"].add(value)
        elif done.kind == "roblox":
            seen["roblox"].add(value)
        elif done.kind == "phone":
            seen["phone"].add(_trace_key("phone", value))
        elif done.kind == "wallet":
            seen["wallet"].add(_trace_key("wallet", value))
        elif done.kind == "discord_id":
            seen["discord_id"].add(value)
        if done.url and str(done.url).startswith(("http://", "https://")):
            seen["url"].add(_pivot_seen_key("url", done.url))
        # A resolved profile hit already read this account. Its id must not
        # start a second lookup of the same profile.
        for key in ("steam_id", "steamid"):
            seen_id = str(done.extra.get(key) or "").strip().lower()
            if seen_id:
                seen["steam"].add(seen_id)
        for key in ("roblox_id", "roblox_user_id"):
            seen_id = str(done.extra.get(key) or "").strip().lower()
            if seen_id:
                seen["roblox"].add(seen_id)
        # A username-index or history hit only points at the id; the Discord
        # profile itself has not been read yet.
        if done.source not in ("discord-user", "discord-history"):
            for key in ("discord_id", "discord_user_id"):
                seen_id = str(done.extra.get(key) or "").strip().lower()
                if seen_id:
                    seen["discord_id"].add(seen_id)
        ctype = str((done.extra or {}).get("type") or "").lower()
        if done.source == "discord-connection" and ctype in ("steam",
                                                              "roblox"):
            seen_id = str(done.extra.get("id") or "").strip().lower()
            if seen_id:
                seen[ctype].add(seen_id)
        if done.source == "discord-connection" \
                and ctype in DISCORD_HANDLED_TYPES \
                and ctype not in ("leagueoflegends", "riot"):
            seen_handle = _clean_handle(done.extra.get("name"))
            if seen_handle:
                seen["name"].add(seen_handle.lower())
    counts = {"email": 0, "name": 0, "person": 0, "ip": 0, "domain": 0,
              "steam": 0, "roblox": 0, "url": 0, "phone": 0,
              "wallet": 0, "discord_id": 0}
    caps = PIVOT_CAPS_DEEP if CFG.deep else PIVOT_CAPS
    cap_limit = 20 if cap is None else max(0, int(cap))
    origin = (f"{target_type or detect_target_type(target)}"
              f" {target}" if target else "")

    def tag(batch: List[Hit], start: int, label: str, scope: str,
            weak: bool = False) -> None:
        for tagged in batch[start:]:
            if not tagged.via:
                tagged.via = f"{origin} → {label}" if origin else label
            if weak:
                # A value taken from a same-handle lead stays a lead. Its
                # emails and accounts must never become "linked" facts.
                if tagged.scope != "target":
                    tagged.scope = "handle"
                extra = dict(tagged.extra or {})
                extra["weak_chain"] = True
                tagged.extra = extra
                if "same handle" not in (tagged.detail or ""):
                    tagged.detail = ((tagged.detail + "  same handle, "
                                      "not proof").strip()
                                     if tagged.detail
                                     else "same handle, not proof")
            elif not tagged.scope:
                tagged.scope = scope

    current: List[Hit] = list(hits)
    rounds_done = 0
    rounds = 3 if CFG.deep else 2
    # A lead may only share a username or a bio page. Its email, phone,
    # wallet, IP, domain or account id is not evidence about the target.
    weak_kinds = ("name", "url")
    for _round in range(rounds):
        found = _pivot_buckets(current)
        weak_values = _pivot_weak_values(current)
        # An email also yields its local handle and its mail domain.
        for email in found.get("email", []):
            email_key = _pivot_seen_key("email", email)
            if email_key in seen["email"]:
                continue
            if email_key in weak_values.get("email", set()):
                # Do not expand an unverified profile's email at all.
                continue
            local, _, mail_domain = email.partition("@")
            handle = _clean_handle(local)
            if handle and handle not in found["name"]:
                found["name"].append(handle)
            if (mail_domain and mail_domain not in TRACE_FREE_MAIL
                    and DOMAIN_RE.fullmatch(mail_domain)
                    and _platform_base_host(mail_domain)
                    not in TRACE_PLATFORM_HOSTS
                    and mail_domain not in found["domain"]):
                found["domain"].append(mail_domain)
        remaining = cap_limit - sum(counts.values())
        if remaining <= 0:
            break
        work: Dict[str, List[str]] = {}
        weak_work: Dict[str, set] = {}
        for kind, values in found.items():
            if remaining <= 0:
                break
            kind_cap = caps.get(kind, 0)
            if kind_cap <= 0:
                continue
            fresh = []
            for value in values:
                key = _pivot_seen_key(kind, value)
                if key in seen.get(kind, set()):
                    continue
                if key in weak_values.get(kind, set()) \
                        and kind not in weak_kinds:
                    # Keep it unseen: a confirmed hit may reveal the same
                    # value in a later round.
                    continue
                fresh.append(value)
            if not fresh:
                continue
            take = min(len(fresh), kind_cap, remaining)
            if take > 0:
                work[kind] = fresh[:take]
                weak_work[kind] = {
                    _pivot_seen_key(kind, value)
                    for value in fresh[:take]
                    if _pivot_seen_key(kind, value)
                    in weak_values.get(kind, set())}
                remaining -= take
        if not work:
            break

        def is_weak(kind: str, value: str) -> bool:
            return _pivot_seen_key(kind, value) in weak_work.get(kind, set())

        rounds_done += 1
        batch: List[Hit] = []
        for email in work.get("email", []):
            seen["email"].add(_pivot_seen_key("email", email))
            counts["email"] += 1
            stream.phase = "pivot:email"
            stream.note("⟳ pivot email=" + email, "33")
            start = len(batch)
            batch.extend(await identity_pass_email(session, email, stream,
                                                   limiter))
            tag(batch, start, f"email {email}", "linked",
                weak=is_weak("email", email))
        for name in work.get("name", []):
            seen["name"].add(_pivot_seen_key("name", name))
            counts["name"] += 1
            stream.phase = "pivot:name"
            stream.note("⟳ pivot name=" + name, "33")
            start = len(batch)
            batch.extend(await identity_pass(session, name, stream, limiter))
            if target_type == "discord_id":
                kept = _without_self_discord_name(batch[start:], target)
                del batch[start:]
                batch.extend(kept)
            tag(batch, start, f"username {name}", "handle",
                weak=is_weak("name", name))
        for person in work.get("person", []):
            seen["person"].add(_pivot_seen_key("person", person))
            counts["person"] += 1
            stream.phase = "pivot:person"
            stream.note("⟳ pivot full name=" + _clip(person, 50), "33")
            start = len(batch)
            try:
                batch.extend(await person_name_search(session, person,
                                                      stream, limiter))
            except Exception as exc:
                debug_log("person name search", exc)
            tag(batch, start, f"name {person}", "handle",
                weak=is_weak("person", person))
        for ip in work.get("ip", []):
            if _is_edge_ip(ip):
                continue
            seen["ip"].add(_pivot_seen_key("ip", ip))
            counts["ip"] += 1
            stream.phase = "pivot:ip"
            stream.note("⟳ pivot ip=" + ip, "33")
            start = len(batch)
            batch.extend(await ip_full(session, ip, stream, limiter))
            tag(batch, start, f"ip {ip}", "linked",
                weak=is_weak("ip", ip))
        for domain in work.get("domain", []):
            seen["domain"].add(_pivot_seen_key("domain", domain))
            counts["domain"] += 1
            stream.phase = "pivot:domain"
            stream.note("⟳ pivot domain=" + domain, "33")
            start = len(batch)
            batch.extend(await dns_full(session, domain, stream, limiter))
            batch.extend(await security_txt(session, domain, stream, limiter))
            tag(batch, start, f"domain {domain}", "linked",
                weak=is_weak("domain", domain))
        for steam in work.get("steam", []):
            seen["steam"].add(_pivot_seen_key("steam", steam))
            counts["steam"] += 1
            stream.phase = "pivot:steam"
            stream.note("⟳ pivot steam=" + steam, "33")
            start = len(batch)
            batch.extend(await steam_full(session, steam, stream, limiter))
            tag(batch, start, f"steam {steam}", "linked",
                weak=is_weak("steam", steam))
        for roblox in work.get("roblox", []):
            seen["roblox"].add(_pivot_seen_key("roblox", roblox))
            counts["roblox"] += 1
            stream.phase = "pivot:roblox"
            stream.note("⟳ pivot roblox=" + roblox, "33")
            start = len(batch)
            batch.extend(await roblox_any(session, roblox, stream, limiter))
            tag(batch, start, f"roblox {roblox}", "linked",
                weak=is_weak("roblox", roblox))
        for phone in work.get("phone", []):
            seen["phone"].add(_pivot_seen_key("phone", phone))
            counts["phone"] += 1
            stream.phase = "pivot:phone"
            stream.note("⟳ pivot phone=" + phone, "33")
            start = len(batch)
            batch.extend(await phone_full(session, phone, stream, limiter))
            batch.extend(await telegram_search(session, phone, stream,
                                               limiter))
            tag(batch, start, f"phone {phone}", "linked",
                weak=is_weak("phone", phone))
        for wallet in work.get("wallet", []):
            seen["wallet"].add(_pivot_seen_key("wallet", wallet))
            counts["wallet"] += 1
            stream.phase = "pivot:wallet"
            stream.note("⟳ pivot wallet=" + _clip(wallet, 36), "33")
            start = len(batch)
            batch.extend(await wallet_full(session, wallet, stream, limiter))
            tag(batch, start, f"wallet {_clip(wallet, 36)}", "linked",
                weak=is_weak("wallet", wallet))
        for discord_id in work.get("discord_id", []):
            seen["discord_id"].add(_pivot_seen_key("discord_id", discord_id))
            counts["discord_id"] += 1
            stream.phase = "pivot:discord_id"
            stream.note("⟳ pivot discord_id=" + discord_id, "33")
            start = len(batch)
            batch.extend(await discord_id_full(session, discord_id, stream))
            tag(batch, start, f"discord_id {discord_id}", "linked",
                weak=is_weak("discord_id", discord_id))
        for url in work.get("url", []):
            seen["url"].add(_pivot_seen_key("url", url))
            counts["url"] += 1
            stream.phase = "pivot:url"
            stream.note("⟳ pivot bio=" + _clip(url, 70), "33")
            start = len(batch)
            weak_url = is_weak("url", url)
            batch.extend(await bio_link_lookup(session, url, stream, limiter))
            tag(batch, start, f"bio link {_clip(url, 60)}", "linked",
                weak=weak_url)
            if not weak_url and target_type != "username":
                for tagged in batch[start:]:
                    if (tagged.extra or {}).get("weak_link") \
                            and tagged.scope != "target":
                        tagged.scope = "linked"
        for hit in batch:
            if hit.extra is None:
                hit.extra = {}
            hit.extra.setdefault("pivot", True)
        pivot_hits.extend(batch)
        current.extend(batch)
    if not pivot_hits:
        return []
    parts = [f"{kind}={count}" for kind, count in counts.items() if count]
    searched_text = ("searched " + ", ".join(parts) if parts
                     else f"crawled {len(crawled_links)} link(s)")
    summary = Hit("auto-pivot", "pivot",
                  f"{len(pivot_hits)} new hits from found clues",
                  detail=f"{rounds_done} rounds · {searched_text}",
                  confidence=80,
                  extra={"counts": counts, "rounds": rounds_done})
    await stream.emit(summary)
    pivot_hits.append(summary)
    return pivot_hits


async def chain_enrich(session, hits, stream, limiter=None, target="",
                       target_type="", cap=None, crawl=None):
    """Chain every public clue from a lookup into the next lookup."""
    current = [hit for hit in (hits or []) if isinstance(hit, Hit)]
    if not current or CFG.offline or CFG.fast:
        return current
    cap = (60 if CFG.deep else 30) if cap is None else cap
    crawl = (16 if CFG.deep else 8) if crawl is None else crawl
    try:
        stream.phase = "pivot"
        extra = await auto_pivot(
            session, current, stream, limiter, cap=cap, crawl=crawl,
            target=target, target_type=target_type)
    except Exception as exc:
        debug_log("chain enrich", exc)
        extra = []
    return dedupe_hits(list(current) + list(extra or []))


# --------------------------------------------------------------------------
# trace: follow one clue into the next, with the source of every hop
# --------------------------------------------------------------------------

TRACE_NODE_KINDS = ("username", "email", "domain", "ip", "phone", "url",
                    "wallet", "discord_id", "steam", "roblox")
TRACE_TECH_SOURCES = {"dns", "ptr", "dnsbl", "ipwhois", "ip-api",
                      "ipinfo", "shodan", "rdap", "email-policy",
                      "crt.sh", "headers", "wayback", "mail-ip",
                      "security-txt", "urlscan", "urlscan-ip",
                      "telegram-site", "telegram-contact", "rdap-ip",
                      "ipapi.is", "rapiddns", "hackertarget", "resolve",
                      "freeipapi", "iplocation", "ip.guide",
                      "direct-host", "origin-check", "spf-ip"}
TRACE_LIMITS = {"email": (6, 12), "username": (3, 6),
                "domain": (4, 8), "ip": (4, 8), "url": (3, 6),
                "steam": (3, 6), "roblox": (2, 4), "discord_id": (2, 4),
                "phone": (1, 2), "wallet": (1, 3)}
TRACE_KIND_PRIORITY = {"email": 0, "discord_id": 1, "steam": 2,
                       "roblox": 3, "username": 4, "domain": 5,
                       "ip": 6, "url": 7, "wallet": 8, "phone": 9}
TRACE_FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com",
                   "hotmail.com", "live.com", "yahoo.com", "ymail.com",
                   "icloud.com", "me.com", "proton.me", "protonmail.com",
                   "gmx.com", "gmx.de", "mail.com", "zoho.com", "aol.com",
                   "mail.ru", "yandex.ru", "qq.com", "163.com", "126.com"}
TRACE_PLATFORM_HOSTS = {
    "kick.com", "namemc.com", "crafatar.com", "mojang.com",
    "github.com", "gist.github.com", "gitlab.com", "codeberg.org",
    "x.com", "twitter.com", "t.me", "telegram.me", "telegram.org",
    "instagram.com", "facebook.com", "m.facebook.com", "youtube.com",
    "youtu.be", "tiktok.com", "spotify.com", "open.spotify.com",
    "discord.com", "discord.gg", "reddit.com", "medium.com",
    "linkedin.com", "keybase.io", "mastodon.social", "mastodon.online",
    "news.ycombinator.com", "gravatar.com", "en.gravatar.com",
    "steamcommunity.com", "roblox.com", "twitch.tv", "pinterest.com",
    "imgur.com", "archive.org", "web.archive.org", "linktr.ee",
    "beacons.ai", "carrd.co", "about.me", "tinyurl.com", "bit.ly",
    "fragment.com", "telegram.org", "bsky.app", "bsky.social",
    "threads.net", "threads.com", "snapchat.com", "lichess.org",
    "chess.com", "pypi.org", "npmjs.com", "npmjs.org", "hub.docker.com",
    "ycombinator.com", "hn.algolia.com", "urlscan.io", "xposedornot.com",
    "emailrep.io", "hackerone.com", "bugcrowd.com", "spotify.link",
    "dev.to", "codeforces.com", "leetcode.com", "huggingface.co",
    "crates.io", "duolingo.com", "soundcloud.com", "snapchat.com",
    "codewars.com", "gitea.com", "mixcloud.com", "liberapay.com",
}
TRACE_SKIP_NAMES = {"profile", "user", "users", "search", "login",
                    "signin", "signup", "settings", "about", "home",
                    "contact", "privacy", "terms", "help", "support",
                    "share", "intent", "watch", "channel", "joinchat",
                    "addstickers", "s", "i", "u", "p", "explore",
                    "topics", "orgs", "organizations", "marketplace",
                    "features", "pricing", "collections", "trending",
                    "sponsors", "apps", "security", "enterprise", "team",
                    "notifications", "new", "issues", "pulls", "dashboard",
                    "codespaces", "site", "join", "c", "reel", "reels",
                    "videos", "video", "groups", "group", "discover",
                    "blog", "t", "post", "posts", "repo", "repositories",
                    "blob", "tree", "raw", "commits", "releases", "tags",
                    "branches", "wiki", "gists", "directories",
                    "directory", "categories", "browse", "following",
                    "downloads", "clips", "streams", "embed", "status",
                    "statuses", "stories", "highlights", "audio", "playlist",
                    "album", "track", "tracks", "sets", "accounts",
                    "account", "messages", "mobile", "people", "stream",
                    "upload", "you", "stations", "genres", "charts",
                    "pages", "imprint", "jobs", "turbo", "subscriptions",
                    "wallet", "drops", "inventory", "popout", "featured",
                    "category", "community-guidelines", "spotlight",
                    "download", "login", "logout"}

_TRACE_HOST_ALIASES = {
    "music.youtube.com": "youtube.com",
    "m.youtube.com": "youtube.com",
    "old.reddit.com": "reddit.com",
    "api.github.com": "github.com",
    "raw.githubusercontent.com": "github.com",
    "mobile.twitter.com": "twitter.com",
    "mobile.x.com": "x.com",
    "m.facebook.com": "facebook.com",
    "mbasic.facebook.com": "facebook.com",
    "fb.com": "facebook.com",
    "m.instagram.com": "instagram.com",
    "instagr.am": "instagram.com",
    "discordapp.com": "discord.com",
}


def _platform_base_host(host: str) -> str:
    """Lowercase host with www and known platform subdomains normalised."""
    value = _host_key(host)
    return _TRACE_HOST_ALIASES.get(value, value)


def _trace_key(kind: str, value: str) -> str:
    value = str(value or "").strip()
    if kind in ("username", "email", "domain", "steam"):
        return value.lower()
    if kind == "url":
        return value.rstrip("/")
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        return "+" + digits if digits else ""
    if kind == "wallet":
        if value.lower().startswith(("0x", "bc1")):
            return value.lower()
        return value
    return value


def _handle_from_url(url: str) -> str:
    """A username inside a profile URL on a known platform."""
    parsed = urlparse(str(url or ""))
    host = _platform_base_host(parsed.hostname or "")
    parts = [part for part in parsed.path.split("/") if part]
    if not parts:
        return ""
    first = parts[0].lower()
    handle = ""
    if host in ("github.com", "gitlab.com", "codeberg.org", "keybase.io",
                "gitea.com", "mixcloud.com", "liberapay.com"):
        handle = parts[0]
    elif host == "codewars.com":
        handle = parts[1] if first == "users" and len(parts) > 1 else ""
    elif host in ("x.com", "twitter.com"):
        if first in ("i", "intent", "share", "home", "search", "hashtag"):
            return ""
        handle = parts[0]
    elif host == "instagram.com":
        if first in ("reel", "reels", "p", "tv", "explore", "stories",
                     "accounts", "direct", "emails", "developer", "about",
                     "legal", "privacy"):
            return ""
        handle = parts[0].lstrip("@")
    elif host in ("threads.net", "threads.com"):
        if first in ("t", "post", "search", "explore", "login", "accounts",
                     "activity", "settings"):
            return ""
        handle = parts[0].lstrip("@")
    elif host in ("t.me", "telegram.me"):
        if first == "s" and len(parts) > 1:
            handle = parts[1].lstrip("@")
        elif first in ("s", "c", "joinchat", "share", "addstickers",
                       "boost"):
            return ""
        else:
            handle = parts[0].lstrip("@")
    elif host == "twitch.tv":
        if first in ("videos", "video", "directory", "p", "search",
                     "downloads", "settings", "jobs", "turbo",
                     "subscriptions", "following", "browse", "store",
                     "wallet", "drops", "inventory", "popout"):
            return ""
        handle = parts[0]
    elif host == "kick.com":
        if first in ("video", "categories", "browse", "search",
                     "following", "dashboard", "settings", "clips",
                     "featured", "terms", "privacy",
                     "community-guidelines", "category"):
            return ""
        handle = parts[0]
    elif host == "soundcloud.com":
        if first in ("discover", "stream", "upload", "you", "search",
                     "stations", "genres", "charts", "pages", "imprint",
                     "terms", "jobs", "settings", "messages",
                     "notifications", "mobile", "people"):
            return ""
        handle = parts[0]
    elif host == "snapchat.com":
        if first in ("discover", "spotlight", "download", "privacy",
                     "terms"):
            return ""
        handle = parts[1] if first == "add" and len(parts) > 1 else parts[0]
    elif host == "tiktok.com":
        handle = (parts[0].lstrip("@")
                  if parts[0].startswith("@") and len(parts[0]) > 1 else "")
    elif host == "youtube.com":
        if parts[0].startswith("@") and len(parts[0]) > 1:
            handle = parts[0][1:]
        elif first in ("c", "user") and len(parts) > 1:
            handle = parts[1]
        elif first == "channel":
            # UC... is a channel id, not a username.
            return ""
    elif host == "reddit.com":
        if first in ("user", "u") and len(parts) > 1:
            handle = parts[1]
    elif host == "facebook.com":
        if first == "profile.php":
            found = re.search(r"(?:^|&)id=(\d{5,})", parsed.query)
            handle = found.group(1) if found else ""
        elif first == "people" and len(parts) >= 3 and parts[2].isdigit():
            handle = parts[2]
        elif first in ("pages", "groups", "share", "sharer", "watch",
                       "events", "marketplace", "gaming", "reel", "reels",
                       "story", "stories", "people", "profile.php",
                       "login", "help", "privacy", "terms", "policies",
                       "settings", "messages", "notifications"):
            return ""
        else:
            handle = parts[0]
    elif host == "bsky.app":
        if first == "profile" and len(parts) > 1:
            handle = parts[1]
    elif host == "steamcommunity.com":
        if first == "id" and len(parts) > 1:
            handle = parts[1]
    if not handle:
        return ""
    handle = handle.lstrip("@")
    if handle.lower() in TRACE_SKIP_NAMES:
        return ""
    if not USERNAME_RE.fullmatch(handle):
        return ""
    return handle


def _clean_handle(value: Any) -> str:
    handle = str(value or "").strip().lstrip("@/")
    if handle.lower() in TRACE_SKIP_NAMES:
        return ""
    return handle if USERNAME_RE.fullmatch(handle) else ""


def _steam_from_url(url: str) -> str:
    parsed = urlparse(str(url or ""))
    host = _platform_base_host(parsed.hostname or "")
    if host != "steamcommunity.com":
        return ""
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return ""
    if parts[0] == "profiles" and STEAM_ID_RE.fullmatch(parts[1]):
        return parts[1]
    if parts[0] == "id" and USERNAME_RE.fullmatch(parts[1]):
        return parts[1]
    return ""


def _roblox_from_url(url: str) -> str:
    parsed = urlparse(str(url or ""))
    host = _platform_base_host(parsed.hostname or "")
    if host != "roblox.com":
        return ""
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) >= 2 and parts[0] == "users" \
            and ROBLOX_ID_RE.fullmatch(parts[1]):
        return parts[1]
    return ""


def _discord_from_url(url: str) -> str:
    parsed = urlparse(str(url or ""))
    host = _platform_base_host(parsed.hostname or "")
    if host != "discord.com":
        return ""
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) >= 2 and parts[0] == "users" \
            and SNOWFLAKE_RE.fullmatch(parts[1]):
        return parts[1]
    return ""


TRACE_RELATED_SOURCES = {"steam-comment", "steam-group", "steam-friend",
                         "steam-friend-contact", "roblox-group"}
TRACE_EMAIL_SKIP = {"rdap-ip", "rdap", "dns", "email-policy", "mail-ip"}
TRACE_IP_SKIP = {"rdap-ip", "rdap", "mail-ip", "urlscan-ip", "spf-ip",
                 "dnsbl", "ptr", "origin-check"}


def trace_candidates(hits: Iterable[Hit], target: str = "",
                     weak_parent: bool = False) -> dict:
    """New leads from hits, each with the source that produced it."""
    found: Dict[str, Dict[str, dict]] = {
        "email": {}, "username": {}, "domain": {}, "ip": {}, "url": {},
        "steam": {}, "roblox": {}, "discord_id": {}, "phone": {},
        "wallet": {}}
    target_low = str(target or "").strip().lower()
    if "@" in target_low:
        mail_domain = target_low.rsplit("@", 1)[-1]
        if (mail_domain not in TRACE_FREE_MAIL
                and DOMAIN_RE.fullmatch(mail_domain)):
            found["domain"][mail_domain] = {"value": mail_domain,
                                           "via": "email", "lead": False}
    elif target_low.startswith(("http://", "https://")):
        host = _platform_base_host(urlparse(target_low).hostname or "")
        if host and host not in TRACE_PLATFORM_HOSTS \
                and DOMAIN_RE.fullmatch(host):
            found["domain"][host] = {"value": host, "via": "url",
                                     "lead": False}

    def put(kind: str, value: Any, via: str, lead: bool = False) -> None:
        text = str(value or "").strip().strip(".,;:()[]<>\"'")
        if not text:
            return
        key = _trace_key(kind, text)
        if not key or key == target_low or key.lower() == target_low:
            return
        if kind == "domain" and key in TRACE_PLATFORM_HOSTS:
            return
        if kind == "username" and key in TRACE_SKIP_NAMES:
            return
        if kind == "steam" and not (STEAM_ID_RE.fullmatch(text)
                                    or USERNAME_RE.fullmatch(text)):
            return
        if kind == "roblox" and not (ROBLOX_ID_RE.fullmatch(text)
                                    or USERNAME_RE.fullmatch(text)):
            return
        if kind == "discord_id" and not SNOWFLAKE_RE.fullmatch(text):
            return
        if kind == "phone" and not PHONE_RE.fullmatch(text):
            return
        if kind == "wallet" and not (BTC_RE.fullmatch(text)
                                      or ETH_RE.fullmatch(text)):
            return
        existing = found[kind].get(key)
        if existing is None:
            found[kind][key] = {"value": text, "via": via,
                                "lead": bool(lead)}
        elif existing.get("lead") and not lead:
            existing["lead"] = False
            existing["via"] = via

    hit_items = [hit for hit in hits if isinstance(hit, Hit)]
    cdn_ips = _cdn_ips_from_hits(hit_items)
    for hit in hit_items:
        if hit.source in TRACE_RELATED_SOURCES or hit.source == "steam-alias":
            # A commenter, a group, a friend or an old alias is not a handle
            # for the target account. Following those scans a stranger.
            continue
        extra = hit.extra or {}
        if extra.get("third_party") or extra.get("infra") \
                or extra.get("unconfirmed"):
            continue
        weak = (hit.source not in TRACE_TECH_SOURCES
                and (IDENTITY_WEIGHTS.get(hit.source, 1) < 3
                     or hit.confidence < 85))
        # Only an explicit lead mark (weak link or weak chain) overrides
        # the source rules here. A username node marks all its hits as
        # "handle" for the identity card, but its published email and
        # account ids are still real clues in the trace.
        lead_hit = bool(extra.get("weak_link") or extra.get("weak_chain")
                        or extra.get("attribution") == "weak"
                        or extra.get("same_handle"))
        text = " ".join((hit.title or "", hit.detail or "",
                         str(extra.get("bio") or ""),
                         str(extra.get("note") or "")))
        # A published address is not a guess. Telegram and the code hosts
        # show it on purpose. A weak profile or a loose mention may belong
        # to someone else, so it stays a lead.
        email_weak = (hit.source == "hn-mention"
                      or lead_hit
                      or (weak and not hit.source.startswith("telegram")))
        if hit.source not in TRACE_EMAIL_SKIP:
            role_allowed = hit.source == "security-txt"
            for email in _identity_emails(hit):
                put("email", email, hit.source, email_weak)
            for key in ("emails", "post_emails"):
                email_list = extra.get(key)
                for email in email_list if isinstance(email_list, list) else []:
                    if isinstance(email, str):
                        clean = _trace_email_valid(
                            email, allow_role=role_allowed)
                        if clean:
                            put("email", clean, hit.source, email_weak)
        for phone in _identity_phones(hit):
            put("phone", phone, hit.source, weak)
        if hit.kind == "number" and hit.source == "phone" \
                and PHONE_RE.fullmatch(str(hit.title or "").strip()):
            put("phone", str(hit.title).strip(), hit.source)
        for key in ("wallet", "wallets", "address"):
            wallet_values = extra.get(key)
            for value in (wallet_values if isinstance(wallet_values, list)
                          else [wallet_values]):
                if isinstance(value, str) and (
                        BTC_RE.fullmatch(value.strip())
                        or ETH_RE.fullmatch(value.strip())):
                    put("wallet", value.strip(), hit.source, weak)
        for wallet in re.findall(
                r"\b(?:bc1[02-9ac-hj-np-z]{11,71}"
                r"|[13][1-9A-HJ-NP-Za-km-z]{25,34}|0x[a-fA-F0-9]{40})\b",
                text):
            put("wallet", wallet, hit.source, weak)
        for key in ("username", "login"):
            value = extra.get(key)
            if isinstance(value, str):
                handle = _clean_handle(value)
                if handle:
                    put("username", handle, hit.source, weak or lead_hit)
        for key in ("usernames", "usernames_all", "handles"):
            values = extra.get(key)
            for value in values if isinstance(values, list) else []:
                if isinstance(value, str):
                    handle = _clean_handle(value)
                    if handle:
                        put("username", handle, hit.source, weak or lead_hit)
        ctype = str(extra.get("type") or "").lower()
        if ctype == "steam":
            put("steam", str(extra.get("id") or extra.get("name") or ""),
                hit.source, lead_hit)
        elif ctype == "roblox":
            put("roblox", str(extra.get("id") or extra.get("name") or ""),
                hit.source, lead_hit)
        ids_followed = not hit.source.startswith("steam-friend")
        for key in ("steam_id", "steamid"):
            value = extra.get(key)
            if ids_followed and isinstance(value, str):
                put("steam", value, hit.source, lead_hit)
        for key in ("roblox_id", "roblox_user_id"):
            value = extra.get(key)
            if isinstance(value, str):
                put("roblox", value, hit.source, lead_hit)
        details = extra.get("details")
        if isinstance(details, dict):
            profiles = details.get("profiles")
            for value in profiles if isinstance(profiles, list) else []:
                if not isinstance(value, str):
                    continue
                handle = _handle_from_url(value)
                if handle:
                    put("username", handle, hit.source, True)
                elif value.startswith("http"):
                    put("url", value, hit.source, True)
        links = list(_identity_links(hit))
        for url in re.findall(r"https?://[^\s<>\"')]+", text):
            if url not in links:
                links.append(url)
        for url in links:
            parsed = urlparse(url)
            host = _platform_base_host(parsed.hostname or "")
            steam = _steam_from_url(url)
            if steam:
                put("steam", steam, hit.source, lead_hit)
                continue
            roblox = _roblox_from_url(url)
            if roblox:
                put("roblox", roblox, hit.source, lead_hit)
                continue
            discord = _discord_from_url(url)
            if discord:
                put("discord_id", discord, hit.source, lead_hit)
                continue
            handle = _handle_from_url(url)
            if handle:
                put("username", handle, hit.source, weak or lead_hit)
                continue
            if _is_bio_host(host):
                # Read the bio page itself; its links are the next leads.
                if url.startswith("http") and len(url) <= 200:
                    put("url", url, hit.source, weak or lead_hit)
                continue
            if not host or host in TRACE_PLATFORM_HOSTS or " " in host:
                continue
            if host.endswith(".") or "." not in host:
                continue
            if not DOMAIN_RE.fullmatch(host):
                continue
            put("domain", host, hit.source, weak)
            if url.startswith("http") and len(url) <= 200:
                put("url", url, hit.source, weak)
        is_cdn_hit = bool(extra.get("cdn") or extra.get("edge_network")
                          or extra.get("origin_hidden"))
        if hit.source not in TRACE_IP_SKIP and not is_cdn_hit:
            for ip in extract_ips(text)[:3]:
                try:
                    if (ipaddress.ip_address(ip).is_global
                            and ip not in cdn_ips and not _is_edge_ip(ip)):
                        put("ip", ip, hit.source)
                except ValueError:
                    continue
            a_records = extra.get("A")
            for ip in a_records if isinstance(a_records, list) else []:
                if isinstance(ip, str):
                    try:
                        if (ipaddress.ip_address(ip).is_global
                                and ip not in cdn_ips
                                and not _is_edge_ip(ip)):
                            put("ip", ip, hit.source)
                    except ValueError:
                        continue
            # Infostealer records keep the victim IP in extra["ip"].
            single_ip = extra.get("ip")
            if isinstance(single_ip, str):
                try:
                    if (ipaddress.ip_address(single_ip).is_global
                            and single_ip not in cdn_ips
                            and not _is_edge_ip(single_ip)):
                        put("ip", single_ip, hit.source)
                except ValueError:
                    pass
    for email in list(found["email"].values()):
        domain = email["value"].rsplit("@", 1)[-1].lower()
        if domain and domain not in TRACE_FREE_MAIL and DOMAIN_RE.fullmatch(domain):
            found["domain"].setdefault(
                _trace_key("domain", domain),
                {"value": domain, "via": "email",
                 "lead": bool(email.get("lead"))})
        for handle in email_local_handles(email["value"]):
            put("username", handle, f"{email['via']} local", True)
    if weak_parent:
        # Children of a lead are leads too, even when a strong site names them.
        for values in found.values():
            for item in values.values():
                item["lead"] = True
    return {kind: list(values.values()) for kind, values in found.items()}


async def trace_node(session, kind, value, stream, limiter=None, deep=False):
    """All sources for one node. Real calls only, no guessed values."""
    jobs = []
    if kind == "username":
        jobs.append(identity_pass(session, value, stream, limiter))
        if deep:
            jobs.extend([
                wayback_username(session, value, stream),
                hn_mentions(session, value, stream, limiter),
            ])
    elif kind == "email":
        jobs.extend([
            identity_pass_email(session, value, stream, limiter),
            github_email_search(session, value, stream, limiter),
        ])
        if deep:
            jobs.append(hn_mentions(session, value, stream, limiter))
        domain = value.rsplit("@", 1)[-1]
        if DOMAIN_RE.fullmatch(domain) and domain.lower() not in TRACE_FREE_MAIL:
            jobs.extend([dns_full(session, domain, stream, limiter),
                         email_policy(session, domain, stream, limiter)])
    elif kind == "domain":
        jobs.extend([domain_full(session, value, stream, limiter),
                     wayback_domain(session, value, stream, limiter)])
    elif kind == "ip":
        jobs.append(ip_full(session, value, stream, limiter))
    elif kind == "url":
        jobs.append(bio_link_lookup(session, value, stream, limiter))
        if not _is_bio_host(_host_of(value)):
            jobs.append(url_full(session, value, stream, limiter))
        if deep:
            jobs.append(http_headers(session, value, stream, limiter))
    elif kind == "phone":
        jobs.append(phone_lookup(session, value, stream, limiter))
    elif kind == "discord_id":
        jobs.append(discord_id_full(session, value, stream))
    elif kind == "steam":
        jobs.append(steam_full(session, value, stream, limiter))
    elif kind == "roblox":
        jobs.append(roblox_any(session, value, stream, limiter))
    elif kind == "wallet":
        jobs.append(wallet_full(session, value, stream, limiter))
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, asyncio.CancelledError):
            raise result
        if isinstance(result, BaseException):
            debug_log(f"trace_node {kind}", result)
            continue
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def trace_chain(session, target, target_type, stream, limiter=None,
                      depth=2, deep=False):
    """A live work queue. Every node adds unseen identifiers until empty.

    The queue is an asyncio.Queue, so a module can add a Steam id, a Roblox
    id, an email or an IP while the chain is still running. The seen set
    stops a value from being searched twice, and depth/max_nodes keep the
    run bounded.
    """
    if target_type not in TRACE_NODE_KINDS:
        return [], []
    depth = max(1, min(4, int(depth or 2)))
    max_nodes = 180 if deep else 80
    queue: "asyncio.PriorityQueue" = asyncio.PriorityQueue()
    sequence = 0

    def enqueue(level: int, kind: str, value: str, via: str,
                parent: Optional[int], weak: bool) -> None:
        nonlocal sequence
        priority = (1 if weak else 0, level,
                    TRACE_KIND_PRIORITY.get(kind, 9), sequence)
        sequence += 1
        queue.put_nowait((priority,
                          (level, kind, value, via, parent, weak)))

    enqueue(1, target_type, target, "target", None, False)
    seen = {(target_type, _trace_key(target_type, target))}
    steps: List[dict] = []
    hits: List[Hit] = []
    while not queue.empty() and len(steps) < max_nodes:
        _priority, payload = await queue.get()
        level, kind, value, via, parent, weak = payload
        stream.phase = f"trace:{kind}"
        if not CFG.quiet:
            stream.note(f"→ {kind} {_clip(value, 60)}  from {via}", "36")
        node_hits = await trace_node(session, kind, value, stream, limiter,
                                     deep)
        ranked = sort_hits(dedupe_hits(node_hits))
        # Every hit keeps the chain that reached it, so the card can show
        # which account and which earlier identifier produced each value.
        label = f"{kind} {_clip(str(value), 64)}"
        parent_chain = (steps[parent].get("chain")
                        if parent is not None and 0 <= parent < len(steps) else "")
        node_chain = f"{parent_chain} → {label}" if parent_chain else label
        if weak or kind == "username":
            # A username is a shared handle, not proof of the same person.
            node_scope = "handle"
        elif level <= 1:
            node_scope = "target"
        else:
            node_scope = "linked"
        for node_hit in node_hits:
            if not isinstance(node_hit, Hit):
                continue
            if not node_hit.via:
                node_hit.via = node_chain
            if not node_hit.scope:
                node_hit.scope = node_scope
        # The node's own profile hit carries the canonical account id. That
        # account was just read, so its id must not become a second hop.
        own_source = {"steam": "steam-pivot",
                      "roblox": "roblox-pivot"}.get(kind)
        if own_source:
            for done in ranked:
                if done.source != own_source:
                    continue
                own_id = str((done.extra or {}).get(f"{kind}_id") or "").strip()
                if own_id:
                    seen.add((kind, _trace_key(kind, own_id)))
        index = len(steps)
        step = {"depth": level, "kind": kind, "value": value,
                "from": via, "parent": parent, "lead": bool(weak),
                "label": label, "chain": node_chain,
                "total_hits": len(ranked),
                "hits": [{"source": hit.source, "title": hit.title,
                          "detail": hit.detail, "url": hit.url,
                          "confidence": hit.confidence}
                         for hit in ranked[:8]],
                "children": []}
        steps.append(step)
        if parent is not None:
            steps[parent]["children"].append(
                {"kind": kind, "value": value, "via": via, "at": index,
                 "lead": bool(weak)})
        hits.extend(node_hits)
        if level >= depth:
            continue
        found = trace_candidates(ranked, target, weak_parent=bool(weak))
        for child_kind in TRACE_NODE_KINDS:
            allowed = TRACE_LIMITS.get(child_kind, (2, 4))[1 if deep else 0]
            if weak:
                # A lead is not proof. Expand fewer children from a stranger.
                allowed = max(1, allowed // 2)
            for item in found.get(child_kind, [])[:allowed]:
                key = (child_kind, _trace_key(child_kind, item["value"]))
                if key in seen or len(seen) >= max_nodes:
                    continue
                seen.add(key)
                enqueue(level + 1, child_kind, item["value"],
                        item["via"], index, bool(item.get("lead")))
    return hits, steps


def trace_paths(steps: list, limit: int = 3) -> List[str]:
    """Short readable chains, longest first."""
    if not steps:
        return []
    leaves = [index for index, step in enumerate(steps)
              if not step.get("children")]
    paths: List[Tuple[int, int, str]] = []
    for index in leaves[:12]:
        labels: List[str] = []
        leads = 0
        cursor: Optional[int] = index
        guard = 0
        while cursor is not None and 0 <= cursor < len(steps) and guard < 12:
            step = steps[cursor]
            mark = "?" if step.get("lead") else ""
            leads += 1 if step.get("lead") else 0
            labels.append(f"{step['kind']} {_clip(step['value'], 30)}{mark}")
            cursor = step.get("parent")
            guard += 1
        if len(labels) > 1:
            paths.append((len(labels), leads, " → ".join(reversed(labels))))
    seen = set()
    out: List[str] = []
    for _length, _leads, path in sorted(paths,
                                        key=lambda row: (row[1], -row[0])):
        if path in seen:
            continue
        seen.add(path)
        out.append(path)
        if len(out) >= limit:
            break
    return out


def render_trace(case: Case) -> None:
    steps = case.trace or []
    if not steps:
        return
    print(f"  {c('36', 'TRACE')}  {len(steps)} steps · {len(case.hits)} hits")
    if any(step.get("lead") for step in steps):
        print(f"  {c('90', '? = same handle, not proof')}")
    print()
    for step in steps[:30]:
        pad = "  " * (max(1, int(step.get("depth", 1))) - 1)
        mark = f"  {c('33', 'lead')}" if step.get("lead") else ""
        print(f"  {pad}{c('1', '[' + str(step.get('depth', 1)) + ']')} "
              f"{step.get('kind', '?')} {_clip(step.get('value', ''), 46)}"
              f"  {c('90', 'from ' + str(step.get('from', '?')))}{mark}")
        for hit in (step.get("hits") or [])[:4]:
            line = (f"  {pad}   · [{hit.get('source', '?')}] "
                    f"{_clip(hit.get('title', ''), 42)}")
            if hit.get("detail"):
                line += f"  {c('90', _clip(hit['detail'], 58))}"
            print(line)
        for child in (step.get("children") or [])[:8]:
            mark = f"  {c('33', 'lead')}" if child.get("lead") else ""
            print(f"  {pad}   → {child.get('kind', '?')} "
                  f"{_clip(child.get('value', ''), 38)}"
                  f"  {c('90', 'via ' + str(child.get('via', '?')))}{mark}")
        print()
    chains = trace_paths(steps)
    if chains:
        print(f"  {c('36', 'CHAIN')}")
        for chain in chains:
            print(f"    {_clip(chain, 150)}")
        print()


# --------------------------------------------------------------------------
# universal modules: phone, wallet, url, extra profiles
# --------------------------------------------------------------------------


async def phone_full(session, phone, stream, limiter=None):
    info = normalize_phone(phone)
    parts = []
    if info["e164"]:
        parts.append(f"e164={info['e164']}")
    if info["country"]:
        parts.append(f"country={info['country']}")
    if info["carrier"]:
        parts.append(f"carrier={info['carrier']}")
    if info["line_type"]:
        parts.append(f"line={info['line_type']}")
    if info["timezones"]:
        parts.append(f"tz={', '.join(info['timezones'][:3])}")
    confidence = 85 if info["valid"] and phonenumbers is not None else 55
    hit = Hit("phone", "number", info["e164"] or phone,
              detail="  ".join(parts) or "number parsed", confidence=confidence,
              extra={**info, "phone": info["e164"] or phone,
                     "engine": ("phonenumbers" if phonenumbers
                                else "builtin")})
    await stream.emit(hit)
    hits = [hit]
    # LeakCheck Public accepts email addresses, email hashes and usernames
    # only. Sending phone digits there returns username-prefix matches, not
    # records for this number, so phone stays on real libphonenumber fields.
    return hits


async def phone_lookup(session, target, stream, limiter=None):
    """Number metadata plus public Telegram channel mentions."""
    hits = await phone_full(session, target, stream, limiter)
    if not CFG.offline:
        hits.extend(await telegram_search(session, target, stream, limiter))
    return hits


async def bitcoin_peers(session, address, stream, limiter=None):
    """The addresses on the other side of the newest transactions."""
    txs = await _json_page(
        session,
        f"https://mempool.space/api/address/{quote(address, safe='')}/txs",
        limiter=limiter, timeout=25)
    if not isinstance(txs, list) or not txs:
        return []
    counts: Dict[str, int] = {}
    for tx in txs[:25]:
        if not isinstance(tx, dict):
            continue
        for out in tx.get("vout") or []:
            peer = str((out or {}).get("scriptpubkey_address") or "").strip()
            if not peer or peer == address:
                continue
            counts[peer] = counts.get(peer, 0) + 1
    if not counts:
        return []
    peers = sorted(counts.items(), key=lambda row: (-row[1], row[0]))[:5]
    hit = Hit("bitcoin-peer", "wallet",
              f"{len(peers)} counterpart addresses",
              detail="  ".join(f"{peer[:12]}… x{count}"
                                for peer, count in peers),
              url=f"https://mempool.space/address/{address}",
              confidence=85,
              extra={"peers": [peer for peer, _count in peers],
                     "counts": dict(peers),
                     "links": [f"https://mempool.space/address/{peer}"
                               for peer, _count in peers]})
    await stream.emit(hit)
    return [hit]


async def _btc_address(session, address, stream, limiter=None):
    data = await _json_page(
        session, f"https://mempool.space/api/address/{quote(address, safe='')}",
        limiter=limiter)
    if not isinstance(data, dict):
        return []
    stats = data.get("chain_stats") or {}
    mempool = data.get("mempool_stats") or {}
    funded = int(stats.get("funded_txo_sum") or 0)
    spent = int(stats.get("spent_txo_sum") or 0)
    txs = int(stats.get("tx_count") or 0) + int(mempool.get("tx_count") or 0)
    balance = (funded - spent) / 100000000
    hit = Hit("bitcoin", "wallet", address[:24] + "…",
              detail=f"balance={balance:.8f} BTC  txs={txs}  "
                     f"received={funded / 100000000:.8f} BTC",
              url=f"https://mempool.space/address/{address}",
              confidence=92,
              extra={"chain": "btc", "balance": balance, "tx_count": txs,
                     "funded_sat": funded, "spent_sat": spent})
    await stream.emit(hit)
    hits = [hit]
    hits.extend(await bitcoin_peers(session, address, stream, limiter))
    return hits


async def ethereum_peers(session, address, stream, limiter=None):
    """The addresses on the other side of the newest ETH operations."""
    data = await _json_page(
        session,
        "https://api.ethplorer.io/getAddressHistory/"
        f"{quote(address, safe='')}",
        params={"apiKey": "freekey", "limit": 25},
        limiter=limiter, timeout=25)
    items = data.get("operations") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        return []
    counts: Dict[str, int] = {}
    for tx in items[:25]:
        if not isinstance(tx, dict):
            continue
        for key in ("from", "to"):
            peer = str(tx.get(key) or "").strip().lower()
            if not peer or peer == address.lower() or not ETH_RE.fullmatch(peer):
                continue
            counts[peer] = counts.get(peer, 0) + 1
    if not counts:
        return []
    peers = sorted(counts.items(), key=lambda row: (-row[1], row[0]))[:5]
    hit = Hit("ethereum-peer", "wallet",
              f"{len(peers)} counterpart addresses",
              detail="  ".join(f"{peer[:10]}… x{count}"
                                for peer, count in peers),
              url=f"https://eth.blockscout.com/address/{address}",
              confidence=85,
              extra={"peers": [peer for peer, _count in peers],
                     "counts": dict(peers),
                     "links": [f"https://eth.blockscout.com/address/{peer}"
                               for peer, _count in peers]})
    await stream.emit(hit)
    return [hit]


async def _eth_address(session, address, stream, limiter=None):
    data = await _json_page(
        session,
        f"https://eth.blockscout.com/api/v2/addresses/{quote(address, safe='')}",
        limiter=limiter)
    if isinstance(data, dict) and (data.get("hash") or data.get("coin_balance")):
        raw = int(data.get("coin_balance") or 0)
        counters = await _json_page(
            session,
            "https://eth.blockscout.com/api/v2/addresses/"
            f"{quote(address, safe='')}/counters",
            limiter=limiter)
        txs = int((counters or {}).get("transactions_count")
                  or data.get("transaction_count") or 0)
        balance = raw / 10 ** 18
        extra = {"chain": "eth", "balance": balance, "tx_count": txs,
                 "is_contract": data.get("is_contract"),
                 "ens": data.get("ens_domain_name")}
        detail = f"balance={balance:,.6f} ETH  txs={txs}"
        if data.get("exchange_rate"):
            try:
                usd = balance * float(data["exchange_rate"])
                detail += f"  ~${usd:,.0f}"
                extra["usd"] = round(usd, 2)
            except (TypeError, ValueError):
                pass
        if data.get("ens_domain_name"):
            detail += f"  ens={data['ens_domain_name']}"
        if data.get("is_contract"):
            detail += "  contract"
        hit = Hit("ethereum", "wallet", address[:10] + "…" + address[-6:],
                  detail=detail, url=f"https://eth.blockscout.com/address/{address}",
                  confidence=92, extra=extra)
        await stream.emit(hit)
        hits = [hit]
        hits.extend(await ethereum_peers(session, address, stream, limiter))
        return hits
    fallback = await _json_page(
        session,
        f"https://api.ethplorer.io/getAddressInfo/{quote(address, safe='')}",
        params={"apiKey": "freekey"}, limiter=limiter)
    if not isinstance(fallback, dict):
        return []
    eth = fallback.get("ETH") or {}
    balance = float(eth.get("balance") or 0.0)
    txs = int(fallback.get("countTxs") or 0)
    tokens = [t.get("tokenInfo", {}).get("symbol") for t in
              (fallback.get("tokens") or [])[:5] if isinstance(t, dict)]
    hit = Hit("ethereum", "wallet", address[:10] + "…" + address[-6:],
              detail=f"balance={balance:.6f} ETH  txs={txs}  "
                     f"tokens={', '.join(x for x in tokens if x) or 'none'}",
              url=f"https://etherscan.io/address/{address}", confidence=85,
              extra={"chain": "eth", "balance": balance, "tx_count": txs,
                     "tokens": tokens})
    await stream.emit(hit)
    hits = [hit]
    hits.extend(await ethereum_peers(session, address, stream, limiter))
    return hits


async def wallet_full(session, address, stream, limiter=None):
    if ETH_RE.fullmatch(address):
        return await _eth_address(session, address, stream, limiter)
    return await _btc_address(session, address, stream, limiter)


PAGE_LINK_SKIP = ("twitter.com/intent", "x.com/intent", "facebook.com/sharer",
                  "linkedin.com/share", "pinterest.com/pin/create",
                  "t.me/share", "reddit.com/submit", "news.ycombinator.com/submit",
                  "schema.org", "w3.org", "gmpg.org", "creativecommons.org",
                  "fonts.googleapis.com", "cdn.jsdelivr.net",
                  "google-analytics.com", "googletagmanager.com")


def _host_of(url: str) -> str:
    host = (urlparse(str(url or "")).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def _page_links(body: str, base: str = "") -> List[str]:
    """Outbound links on a page. A hub page names the other services."""
    host = _host_of(base)
    out: List[str] = []
    # Some hubs hide the real destination in a title attribute and wrap the
    # href in their own redirect. Read both attributes.
    for match in re.finditer(
            r'(?:href|title)=["\'](https?://[^"\']+)["\']',
            body or "", re.I):
        link = html.unescape(match.group(1)).strip().rstrip(".,;")
        if not link.startswith("http") or link in out:
            continue
        if any(marker in link for marker in PAGE_LINK_SKIP):
            continue
        target = _host_of(link)
        if not target or target == host or "." not in target:
            continue
        if " " in link or len(link) > 180:
            continue
        out.append(link)
        if len(out) >= 16:
            break
    return out


async def url_full(session, url, stream, limiter=None):
    """Read one public page and report its own signals and contacts."""
    hits: List[Hit] = []
    page = await fetch_page(session, "GET", url, limiter=limiter)
    if page.error:
        return []
    if not 200 <= page.status < 400:
        hit = Hit("web", "url", url[:70],
                  detail=f"status={page.status} error page",
                  confidence=40)
        await stream.emit(hit)
        return [hit]
    signals = parse_signals(page.body)
    title = signals.title or signals.meta.get("og:title", "")
    parts = [f"status={page.status}"]
    if title:
        parts.append(f"title={title[:60]}")
    if signals.h1:
        parts.append(f"h1={signals.h1[:40]}")
    generator = signals.meta.get("generator", "")
    if generator:
        parts.append(f"generator={generator[:30]}")
    page_text = " ".join((page.body or "", signals.visible))
    found_emails = extract_emails(page_text)[:5]
    found_links = _page_links(page.body or "", page.final_url or url)
    hit = Hit("web", "url", title or url[:60],
              detail="  ".join(parts), url=page.final_url or url,
              confidence=88,
              extra={"status": page.status, "final_url": page.final_url,
                     "title": title, "h1": signals.h1,
                     "emails": found_emails, "links": found_links,
                     "meta": {k: signals.meta[k] for k in
                              ("description", "og:site_name", "generator")
                              if signals.meta.get(k)}})
    await stream.emit(hit)
    hits.append(hit)

    for email in found_emails:
        contact = Hit("contacts", "email", email, url=url, confidence=70,
                      extra={"email": email})
        await stream.emit(contact)
        hits.append(contact)
    for ip in [value for value in extract_ips(page_text)
               if not _is_edge_ip(value)][:3]:
        ip_hit = Hit("page-ip", "ip", ip,
                     detail="IP literal found in page text",
                     url=url, confidence=55)
        await stream.emit(ip_hit)
        hits.append(ip_hit)

    base = page.final_url or url
    parsed = urlparse(base)
    root = f"{parsed.scheme}://{parsed.netloc}"
    for name, path in (("robots.txt", "/robots.txt"),
                       ("sitemap.xml", "/sitemap.xml")):
        probe = await fetch_page(session, "GET", root + path, limiter=limiter)
        if probe.error or probe.status != 200:
            continue
        lines = probe.body.count("\n") + 1
        extra = {"lines": lines}
        if name == "sitemap.xml":
            extra["locs"] = min(500, probe.body.count("<loc>"))
        meta = Hit("web", "file", name, detail=f"found · {lines} lines",
                   url=root + path, confidence=60, extra=extra)
        await stream.emit(meta)
        hits.append(meta)
    return hits


BIO_LINK_HOSTS = ("guns.lol", "linktr.ee", "beacons.ai", "carrd.co",
                  "about.me", "bio.link", "taplink.cc", "linkin.bio",
                  "allmylinks.com", "solo.to", "bio.site", "hoo.be",
                  "lnk.bio", "many.link", "flowpage.com", "snipfeed.co",
                  "zaap.link")
BIO_FOLLOW_SKIP = tuple(sorted(
    host for host in TRACE_PLATFORM_HOSTS
    if not any(host == item or host.endswith("." + item)
               for item in BIO_LINK_HOSTS))) + (
    "t.me/", "telegram.me/", "discord.gg/", "youtu.be/", "bsky.app/",
    "mastodon.social/", "mastodon.online/", "fosstodon.org/",
    "hachyderm.io/", "infosec.exchange/", "threads.net/",
    "snapchat.com/", "soundcloud.com/", "kick.com/", "keybase.io/",
    "gitlab.com/", "codeberg.org/", "dev.to/", "huggingface.co/",
    "npmjs.com/", "pypi.org/", "duolingo.com/", "chess.com/",
    "lichess.org/", "codeforces.com/", "leetcode.com/", "crates.io/",
    "discord.com/", "medium.com/", "linkedin.com/",
    "news.ycombinator.com/", "stackoverflow.com/",
    "stackexchange.com/", "gravatar.com/",
)


def _bio_follow_allowed(url: str) -> bool:
    """Allow bio hubs and personal sites, never platform pages."""
    if not _is_http_url(url):
        return False
    host = _host_key(urlparse(url).netloc)
    if _is_bio_host(host):
        return True
    base = _platform_base_host(host)
    if host in TRACE_PLATFORM_HOSTS or base in TRACE_PLATFORM_HOSTS:
        return False
    if base == "stackoverflow.com" or base.endswith(".stackoverflow.com"):
        return False
    if base == "stackexchange.com" or base.endswith(".stackexchange.com"):
        return False
    return True


GENERIC_NAME_WORDS = {
    "app", "apps", "about", "academy", "agency", "art", "band", "bank",
    "blog", "book", "books", "branding", "business", "cafe", "capital",
    "center", "centre", "channel", "charity", "cinema", "city", "clinic",
    "cloud", "club", "coaching", "commerce", "community", "company",
    "conference", "consulting", "contact", "course", "courses", "crafted",
    "creative", "council", "country", "data", "delivery", "design",
    "developer", "development", "digital", "docs", "documentation",
    "ecommerce", "education", "energy", "engineering", "entertainment",
    "equipment", "events", "expert", "festival", "film", "films",
    "finance", "financial", "fitness", "foundation", "free", "gallery",
    "game", "games", "gaming", "global", "government", "group", "guide",
    "gym", "hardware", "help", "holding", "holdings", "home", "hospital",
    "hotel", "industries", "institute", "insurance", "international",
    "investment", "lab", "labs", "leading", "library", "local", "login",
    "logistics", "magazine", "market", "marketing", "marketplace", "media",
    "member", "mobile", "modern", "museum", "music", "network", "news",
    "nonprofit", "official", "online", "opera", "organization",
    "organisation", "partners", "pharmacy", "photo", "photos", "platform",
    "podcast", "portfolio", "premium", "press", "pro", "product",
    "products", "professional", "profile", "project", "projects",
    "property", "publishing", "radio", "realestate", "records", "rental",
    "restaurant", "retail", "review", "reviews", "salon", "school",
    "search", "services", "shop", "signup", "simple", "site", "smart",
    "social", "society", "software", "solar", "solutions", "spa", "store",
    "studio", "summit", "supply", "support", "systems", "taxi", "team",
    "tech", "technology", "theater", "theatre", "the", "top", "tours",
    "trade", "training", "transport", "travel", "trusted", "tv",
    "university", "ventures", "video", "videos", "web", "website",
    "welcome", "wiki", "work", "works", "world", "worldwide",
}
BIO_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
BIO_BARE_RE = re.compile(
    r"(?<![\w@./-])((?:guns\.lol|linktr\.ee|beacons\.ai|bio\.link|"
    r"solo\.to|allmylinks\.com|taplink\.cc|linkin\.bio|about\.me|"
    r"lnk\.bio|hoo\.be|bio\.site|many\.link|flowpage\.com|"
    r"snipfeed\.co|zaap\.link)/[A-Za-z0-9_.@%/-]+)", re.I)
SOCIAL_URLS = {
    "github": "https://github.com/{}", "gitlab": "https://gitlab.com/{}",
    "twitter": "https://x.com/{}", "x": "https://x.com/{}",
    "instagram": "https://instagram.com/{}",
    "tiktok": "https://tiktok.com/@{}",
    "youtube": "https://youtube.com/@{}",
    "twitch": "https://twitch.tv/{}", "kick": "https://kick.com/{}",
    "spotify": "https://open.spotify.com/user/{}",
    "telegram": "https://t.me/{}",
    "steam": "https://steamcommunity.com/id/{}",
    "roblox": "https://www.roblox.com/users/{}/profile",
    "soundcloud": "https://soundcloud.com/{}",
    "snapchat": "https://snapchat.com/add/{}",
    "reddit": "https://reddit.com/user/{}",
    "bluesky": "https://bsky.app/profile/{}",
    "facebook": "https://facebook.com/{}",
    "threads": "https://threads.net/@/{}",
}
SOCIAL_KIND_ALIASES = {
    "ig": "instagram", "insta": "instagram", "tg": "telegram",
    "yt": "youtube", "tt": "tiktok", "tw": "twitter",
    "twt": "twitter", "gh": "github", "dc": "discord",
    "sc": "snapchat", "snap": "snapchat", "fb": "facebook",
    "bsky": "bluesky", "mail": "email",
}


def _is_bio_host(host: str) -> bool:
    host = str(host or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return any(host == item or host.endswith("." + item)
               for item in BIO_LINK_HOSTS)


def extract_bio_urls(text: str) -> List[str]:
    """Links in a bio, including a bare guns.lol/name or linktr.ee/name."""
    out: List[str] = []
    for raw in BIO_URL_RE.findall(str(text or "")):
        url = raw.rstrip(".,;:!?)]}'\"")
        if url and url not in out:
            out.append(url)
    for raw in BIO_BARE_RE.findall(str(text or "")):
        url = "https://" + raw.rstrip(".,;:!?)]}'\"")
        if url not in out:
            out.append(url)
    clean: List[str] = []
    for url in out:
        low = url.lower()
        if any(part in low for part in IDENTITY_LINK_SKIP_PARTS):
            continue
        if (urlparse(url).path or "").lower().endswith(IDENTITY_LINK_SKIP_EXT):
            continue
        if len(url) > 200 or " " in url:
            continue
        clean.append(url)
    return clean[:12]


def _json_script(body: str, script_id: str = "") -> Any:
    if not script_id:
        return None
    match = re.search(
        r'<script[^>]+id=["\']' + re.escape(script_id)
        + r'["\'][^>]*>(.*?)</script>', body or "", re.S | re.I)
    if not match:
        return None
    try:
        return json.loads(html.unescape(match.group(1)))
    except PARSE_ERRORS:
        return None


def _jsonld_objects(body: str) -> List[Any]:
    out: List[Any] = []
    for raw in re.findall(
            r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>'
            r'(.*?)</script>', body or "", re.S | re.I):
        try:
            data = json.loads(html.unescape(raw))
        except PARSE_ERRORS:
            continue
        if isinstance(data, list):
            out.extend(data)
        elif isinstance(data, dict):
            out.append(data)
    return out


def _next_flight_text(body: str) -> str:
    """Decoded Next.js App Router flight chunks (guns.lol uses these)."""
    chunks: List[str] = []
    for raw in re.findall(
            r'self\.__next_f\.push\(\[1,\s*"((?:[^"\\]|\\.)*)"\]\)',
            body or "", re.S):
        try:
            chunks.append(json.loads('"' + raw + '"'))
        except PARSE_ERRORS:
            continue
    return "\n".join(chunks)


def _profile_from_payload(data: Any) -> Optional[dict]:
    if not isinstance(data, dict):
        return None
    candidates: List[dict] = [data]
    for key in ("data", "props", "pageProps"):
        value = data.get(key)
        if isinstance(value, dict):
            candidates.append(value)
    props = data.get("props") if isinstance(data.get("props"), dict) else {}
    page = props.get("pageProps") if isinstance(props.get("pageProps"), dict) else {}
    if page:
        candidates.append(page)
    for item in candidates:
        config = item.get("config") if isinstance(item.get("config"), dict) else None
        if config and any(key in config for key in
                          ("display_name", "description", "location", "socials")):
            return {"username": str(item.get("username") or ""),
                    "config": config, "uid": item.get("uid"),
                    "account_created": item.get("account_created"),
                    "discord": item.get("discord") if isinstance(
                        item.get("discord"), dict) else {}}
        account = item.get("account") if isinstance(
            item.get("account"), dict) else None
        if account and any(key in account for key in
                           ("pageTitle", "description", "username")):
            return {"account": account,
                    "links": item.get("links") or [],
                    "socialLinks": item.get("socialLinks") or []}
    return None


def _find_embedded_profile(text: str) -> Optional[dict]:
    decoder = json.JSONDecoder()
    for match in re.finditer(
            r'\{"(?:data|props|pageProps|config|username|uid)"', text or ""):
        try:
            data, _end = decoder.raw_decode(text, match.start())
        except PARSE_ERRORS:
            continue
        found = _profile_from_payload(data)
        if found:
            return found
    return None


def _decode_social_email(value: str) -> str:
    text = str(value or "").strip()
    if "@" in text:
        return text if EMAIL_RE.fullmatch(text) else ""
    try:
        padded = text + "=" * (-len(text) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", "replace").strip()
    except B64_ERRORS:
        return ""
    return decoded if EMAIL_RE.fullmatch(decoded) else ""


def _add_social(out: dict, kind: str, value: str) -> None:
    kind = str(kind or "").strip().lower().lstrip("@")
    kind = SOCIAL_KIND_ALIASES.get(kind, kind)
    value = str(value or "").strip()
    if not value:
        return
    if kind in ("email", "mail"):
        email = _decode_social_email(value)
        if email and email not in out["emails"]:
            out["emails"].append(email)
        return
    if value.startswith(("http://", "https://")):
        if value not in out["links"]:
            out["links"].append(value)
        return
    if kind == "discord":
        if re.fullmatch(r"\d{17,20}", value):
            link = f"https://discord.com/users/{value}"
            if link not in out["links"]:
                out["links"].append(link)
        else:
            handle = _clean_handle(value)
            if handle and handle not in out["handles"]:
                out["handles"].append(handle)
        return
    if kind in ("custom", "custom_url", "website", "url", "link", "site"):
        host = value.strip().strip("/")
        if DOMAIN_RE.fullmatch(host.lower()):
            link = "https://" + host
            if link not in out["links"]:
                out["links"].append(link)
        return
    template = SOCIAL_URLS.get(kind)
    if template:
        handle = value.lstrip("@").strip()
        if kind == "roblox":
            if not re.fullmatch(r"\d{1,12}", handle):
                return
        elif not USERNAME_RE.fullmatch(handle):
            if "/" not in handle and "." not in handle:
                return
            url = (handle if handle.startswith(("http://", "https://"))
                   else "https://" + handle)
            found = _handle_from_url(url)
            if not found:
                return
            handle = found
        link = template.format(handle)
        if link not in out["links"]:
            out["links"].append(link)
        if handle not in out["handles"]:
            out["handles"].append(handle)
        return
    handle = _clean_handle(value)
    if handle and handle not in out["handles"]:
        out["handles"].append(handle)


def _empty_profile(platform: str = "") -> dict:
    return {"platform": platform, "name": "", "bio": "", "location": "",
            "links": [], "emails": [], "phones": [], "handles": [],
            "username": "", "avatar": "", "_has_config": False}


def parse_guns_lol(body: str) -> dict:
    """Display name, bio, place, socials and email from a guns.lol page."""
    out = _empty_profile("guns.lol")
    payload = None
    next_data = _json_script(body, "__NEXT_DATA__")
    if isinstance(next_data, dict):
        payload = _profile_from_payload(next_data)
    if payload is None:
        payload = _find_embedded_profile(_next_flight_text(body))
    if not payload or not isinstance(payload.get("config"), dict):
        return out
    config = payload["config"]
    out["_has_config"] = True
    out["username"] = str(payload.get("username") or "")
    out["name"] = str(config.get("display_name") or "")
    out["bio"] = str(config.get("description") or "")
    out["location"] = str(config.get("location") or "")
    out["avatar"] = str(config.get("avatar") or "")
    socials = config.get("socials")
    if isinstance(socials, list):
        for item in socials:
            if isinstance(item, dict):
                _add_social(out, str(item.get("social") or ""),
                            str(item.get("value") or ""))
    elif isinstance(socials, dict):
        for kind, value in socials.items():
            _add_social(out, str(kind), str(value or ""))
    discord = payload.get("discord") if isinstance(
        payload.get("discord"), dict) else {}
    if discord:
        did = str(discord.get("id") or "").strip()
        if re.fullmatch(r"\d{17,20}", did):
            link = f"https://discord.com/users/{did}"
            if link not in out["links"]:
                out["links"].append(link)
        dname = _clean_handle(str(discord.get("username") or ""))
        if dname and dname not in out["handles"]:
            out["handles"].append(dname)
    return out


def parse_linktree(body: str) -> dict:
    out = _empty_profile("linktr.ee")
    data = _json_script(body, "__NEXT_DATA__")
    payload = _profile_from_payload(data) if isinstance(data, dict) else None
    if not payload or not isinstance(payload.get("account"), dict):
        return out
    account = payload["account"]
    out["name"] = str(account.get("pageTitle") or account.get("title") or "")
    out["bio"] = str(account.get("description") or "")
    out["username"] = str(account.get("username") or "")
    out["avatar"] = str(account.get("profilePictureUrl") or "")
    for item in payload.get("links") or []:
        if isinstance(item, dict):
            url = str(item.get("url") or "").strip()
            if url.startswith("http") and url not in out["links"]:
                out["links"].append(url)
    for item in payload.get("socialLinks") or []:
        if isinstance(item, dict):
            url = str(item.get("url") or "").strip()
            if url.startswith("http") and url not in out["links"]:
                out["links"].append(url)
    return out


def parse_beacons(body: str) -> dict:
    out = _empty_profile("beacons.ai")
    for data in _jsonld_objects(body):
        items = data.get("@graph") if isinstance(
            data.get("@graph"), list) else [data]
        for item in items:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("@type") or "").lower()
            if kind == "profilepage":
                out["name"] = out["name"] or str(item.get("name") or "")
                out["bio"] = out["bio"] or str(item.get("description") or "")
                link = str(item.get("significantLink") or "")
                if link.startswith("http") and link not in out["links"]:
                    out["links"].append(link)
                entity = item.get("mainEntity") if isinstance(
                    item.get("mainEntity"), dict) else {}
                out["name"] = out["name"] or str(entity.get("name") or "")
                out["username"] = out["username"] or str(
                    entity.get("identifier") or "")
                for link in entity.get("sameAs") or []:
                    if isinstance(link, str) and link.startswith("http") \
                            and link not in out["links"]:
                        out["links"].append(link)
    return out


def parse_solo_profile(data: Any) -> dict:
    out = _empty_profile("solo.to")
    if not isinstance(data, dict) or data.get("error"):
        return out
    out["name"] = str(data.get("name") or "")
    out["bio"] = str(data.get("bio") or "")
    out["location"] = str(data.get("location") or "")
    out["avatar"] = str(data.get("avatar") or "")
    return out


def parse_generic_profile(body: str, base_url: str = "",
                         trust_title: bool = False) -> dict:
    signals = parse_signals(body)
    out = _empty_profile(_host_of(base_url))
    name = signals.h1.strip()
    if not name:
        name = signals.meta.get("og:title", "").strip()
    if not name and trust_title:
        name = signals.title.strip()
        for separator in (" | ", " · ", " - "):
            if separator in name:
                left = name.split(separator, 1)[0].strip()
                if len(left) >= 2:
                    name = left
                break
    if name and not trust_title and not signals.meta.get("profile:username"):
        tokens = name.split()
        if not 2 <= len(tokens) <= 4 or any(
                token.lower().strip(".,'’") in GENERIC_NAME_WORDS
                for token in tokens):
            name = ""
    out["name"] = name
    out["bio"] = (signals.meta.get("og:description")
                  or signals.meta.get("description") or "")
    out["username"] = signals.meta.get("profile:username", "")
    out["avatar"] = signals.meta.get("og:image", "")
    out["links"] = _page_links(body, base_url)
    visible = signals.visible or ""
    out["emails"] = extract_emails(out["bio"] + " " + visible)[:8]
    phone_text = out["bio"] + " " + visible
    for raw in re.findall(r'"telephone"\s*:\s*"([^"]{5,25})"',
                          body or ""):
        phone_text += " " + html.unescape(raw)
    for raw in re.findall(r'href\s*=\s*["\']tel:([^"\']+)',
                          body or "", flags=re.I):
        phone_text += " " + html.unescape(raw)
    phones: List[str] = []
    for value in extract_phones(phone_text):
        if value not in phones:
            phones.append(value)
    out["phones"] = phones[:5]
    return out


def _merge_profile(primary: dict, fallback: dict) -> dict:
    out = dict(primary or {})
    for key, value in (fallback or {}).items():
        if key in ("links", "emails", "phones", "handles"):
            merged = list(out.get(key) or [])
            for item in value or []:
                if item and item not in merged:
                    merged.append(item)
            out[key] = merged
        elif not out.get(key) and value:
            out[key] = value
    return out


async def solo_lookup(session, username, stream, limiter=None):
    """A solo.to profile from its public JSON API plus page links."""
    handle = str(username or "").strip().lstrip("@")
    if not USERNAME_RE.fullmatch(handle):
        return []
    data = await _json_page(
        session, f"https://api.solo.to/{quote(handle, safe='')}",
        limiter=limiter, timeout=12)
    profile = parse_solo_profile(data)
    if not any((profile["name"], profile["bio"], profile["location"])):
        return []
    page = await fetch_page(
        session, "GET", f"https://solo.to/{quote(handle, safe='')}",
        limiter=limiter, timeout=15)
    if not page.error and 200 <= page.status < 400:
        profile["links"] = _page_links(
            page.body or "", page.final_url or f"https://solo.to/{handle}")
    profile["username"] = handle
    handles: List[str] = []
    for link in profile["links"]:
        found = _handle_from_url(link)
        if found and found not in handles:
            handles.append(found)
    profile["handles"] = handles
    name = _identity_name(profile["name"], "") or handle
    bio = _identity_bio(Hit("solo.to", "profile:social", "",
                            extra={"bio": profile["bio"]})) or ""
    location = _identity_location(profile["location"], "") or ""
    parts = ["site=solo.to"]
    if location:
        parts.append(f"place={location}")
    if bio:
        parts.append("bio=" + _clip(bio, 70))
    if profile["links"]:
        parts.append(f"links={len(profile['links'])}")
    hit = Hit("solo.to", "profile:social", name,
              detail="  ".join(parts)[:200],
              url=f"https://solo.to/{handle}", confidence=88,
              extra={"name": name, "display_name": name, "bio": bio,
                     "location": location, "links": profile["links"][:16],
                     "emails": [], "phones": [],
                     "usernames": handles[:12],
                     "username": handle, "platform": "solo.to",
                     "avatar": profile["avatar"]})
    await stream.emit(hit)
    return [hit]


async def bio_link_lookup(session, url, stream, limiter=None):
    """Read a bio-link or personal site and keep its name, bio and links."""
    url = str(url or "").strip()
    if not _is_http_url(url):
        return []
    host = _host_of(url)
    if host == "solo.to":
        parts = [part for part in urlparse(url).path.split("/") if part]
        if parts and parts[0].lower() not in ("login", "signup", "about",
                                              "discover"):
            return await solo_lookup(session, parts[0], stream, limiter)
    page = await fetch_page(session, "GET", url, limiter=limiter, timeout=15)
    if page.error or not 200 <= page.status < 400:
        return []
    body = page.body or ""
    final = page.final_url or url
    platform = _host_of(final) or host
    parsed = _empty_profile(platform)
    if host == "guns.lol" or platform == "guns.lol":
        parsed = parse_guns_lol(body)
    elif host == "linktr.ee" or platform == "linktr.ee":
        parsed = parse_linktree(body)
    elif host == "beacons.ai" or platform == "beacons.ai":
        parsed = parse_beacons(body)
    # guns.lol embeds a Cloudflare Turnstile widget on real profiles; a
    # parsed profile config proves the page is not a challenge wall.
    if bot_wall(body, getattr(page, "content_type", "")) \
            and not ((host == "guns.lol" or platform == "guns.lol")
                     and parsed.get("_has_config")):
        return []
    if host == "guns.lol" and not parsed.get("_has_config"):
        return []
    generic = parse_generic_profile(body, final,
                                    trust_title=_is_bio_host(host))
    profile = _merge_profile(parsed, generic)
    profile = _merge_profile(profile, parse_beacons(body))
    links: List[str] = []
    for link in list(profile.get("links") or []) + _page_links(body, final):
        if link.startswith("http") and link not in links:
            links.append(link)
    profile["links"] = links[:16]
    visible = parse_signals(body).visible or ""
    emails = list(profile.get("emails") or [])
    emails.extend(extract_emails(visible))
    email_hit = Hit("bio-link", "profile:social", "",
                    extra={"emails": emails, "bio": profile.get("bio")})
    profile["emails"] = _identity_emails(email_hit)[:5]
    phones = list(profile.get("phones") or [])
    for raw in re.findall(r'"telephone"\s*:\s*"([^"]{5,25})"',
                          body or ""):
        phones.extend(extract_phones(html.unescape(raw)))
    phones.extend(extract_phones(visible))
    phone_hit = Hit("bio-link", "profile:social", "",
                    extra={"phones": phones})
    profile["phones"] = _identity_phones(phone_hit)[:5]
    handles: List[str] = []
    for link in profile["links"]:
        found = _handle_from_url(link)
        if found and found not in handles:
            handles.append(found)
    for raw in profile.get("handles") or []:
        found = _clean_handle(raw)
        if found and found not in handles:
            handles.append(found)
    profile["handles"] = handles[:12]
    name = _identity_name(profile.get("name"), "") or ""
    bio = _identity_bio(Hit("bio-link", "profile:social", "",
                            extra={"bio": profile.get("bio")})) or ""
    location = _identity_location(profile.get("location"), "") or ""
    if not any((name, bio, location, profile["links"], profile["emails"],
                profile["phones"], profile["handles"],
                profile.get("username"))):
        return []
    if platform == "guns.lol":
        source = "guns.lol"
    elif platform == "solo.to":
        source = "solo.to"
    elif _is_bio_host(host) or _is_bio_host(platform):
        source = "bio-link"
    else:
        # A personal site is a lead, not a verified profile hub.
        source = "web-profile"
    generic = source == "web-profile"
    path_parts = [part for part in urlparse(final).path.split("/") if part]
    path_handle = (path_parts[0].lstrip("@")
                   if path_parts and not generic else "")
    title = name or profile.get("username") or path_handle or platform
    parts = [f"site={platform}"]
    if profile.get("username"):
        parts.append(f"user={profile['username']}")
    if location:
        parts.append(f"place={location}")
    if bio:
        parts.append("bio=" + _clip(bio, 70))
    if profile["links"]:
        parts.append(f"links={len(profile['links'])}")
    if profile["emails"]:
        parts.append("email=" + ", ".join(profile["emails"][:2]))
    if profile["phones"]:
        parts.append("phone=" + ", ".join(profile["phones"][:2]))
    hit = Hit(source, "profile:social", title,
              detail="  ".join(parts)[:200], url=final,
              confidence=62 if generic else 86,
              extra={"name": name, "display_name": name, "bio": bio,
                     "location": location, "links": profile["links"],
                     "emails": profile["emails"],
                     "phones": profile["phones"],
                     "usernames": profile["handles"],
                     "username": (profile.get("username")
                                  or ("" if generic else path_handle)),
                     "platform": platform,
                     "avatar": profile.get("avatar") or "",
                     "profile_url": final})
    await stream.emit(hit)
    hits = [hit]
    if not _HUB_SOCIAL_ACTIVE.get():
        token = _HUB_SOCIAL_ACTIVE.set(True)
        try:
            hits.extend(await hub_social_lookup(
                session, [hit], stream, limiter))
        except Exception as exc:
            debug_log("hub socials", exc)
        finally:
            _HUB_SOCIAL_ACTIVE.reset(token)
    return hits


async def bio_hub_check(session, username, stream, limiter=None):
    """A username may also be a guns.lol or solo.to profile."""
    handle = str(username or "").strip().lstrip("@")
    if not USERNAME_RE.fullmatch(handle):
        return []
    jobs = [
        bio_link_lookup(session, f"https://guns.lol/{quote(handle, safe='')}",
                        stream, limiter),
        solo_lookup(session, handle, stream, limiter),
    ]
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


HUB_SOCIAL_PLATFORMS = {
    "github.com": "github", "gitlab.com": "gitlab",
    "codeberg.org": "codeberg", "gitea.com": "gitea",
    "t.me": "telegram", "telegram.me": "telegram",
    "tiktok.com": "tiktok", "twitch.tv": "twitch",
    "youtube.com": "youtube", "reddit.com": "reddit",
    "steamcommunity.com": "steam", "roblox.com": "roblox",
    "soundcloud.com": "soundcloud", "snapchat.com": "snapchat",
    "threads.net": "threads", "threads.com": "threads",
    "kick.com": "kick", "x.com": "twitter", "twitter.com": "twitter",
    "instagram.com": "instagram", "facebook.com": "facebook",
    "bsky.app": "bluesky", "discord.com": "discord",
    "open.spotify.com": "spotify",
}
_HUB_SOCIAL_ACTIVE = contextvars.ContextVar("tdox_hub_social", default=False)


def _hub_is_platform_official(parent: Hit, value: str) -> bool:
    """A platform profile page often links the platform's own socials in
    its footer; those are not the person's accounts."""
    host = _host_of(getattr(parent, "url", "") or "")
    labels = [part for part in host.split(".") if part]
    if len(labels) < 2:
        return False
    brand = re.sub(r"[^a-z0-9]", "", "".join(labels[-2:]))
    handle = re.sub(r"[^a-z0-9]", "", str(value or "").lower())
    if not brand or not handle:
        return False
    parent_handles = set()
    extra = parent.extra if isinstance(parent.extra, dict) else {}
    clean = _clean_handle(extra.get("username"))
    if clean:
        parent_handles.add(clean.lower())
    if len(labels) >= 3 and labels[0] not in ("www", "m", "mobile"):
        parent_handles.add(labels[0].lower())
    parts = [part for part in urlparse(
        getattr(parent, "url", "") or "").path.split("/") if part]
    if parts:
        clean = _clean_handle(parts[-1])
        if clean:
            parent_handles.add(clean.lower())
    known = {brand, brand + "games", brand + "official", brand + "hq",
             brand + "app", brand + "io"}
    return handle in known and handle not in parent_handles


def hub_social_targets(hits: Iterable[Hit], limit: int = 6) -> List[dict]:
    """Social profiles that a bio hub or profile page links to."""
    out: List[dict] = []
    limit = max(0, int(limit))
    if not limit:
        return out
    seen_urls = set()
    seen_keys = set()
    for hit in hits or []:
        if not isinstance(hit, Hit):
            continue
        own = _pivot_seen_key("url", hit.url) if hit.url else ""
        for url in _identity_links(hit):
            key = _pivot_seen_key("url", url)
            if key in seen_urls or (own and key == own):
                continue
            host = _platform_base_host(urlparse(url).hostname or "")
            platform = HUB_SOCIAL_PLATFORMS.get(host, "")
            if not platform:
                continue
            if platform == "steam":
                value = _steam_from_url(url)
            elif platform == "roblox":
                value = _roblox_from_url(url)
            elif platform == "discord":
                value = _discord_from_url(url)
            elif platform == "spotify":
                parts = [p for p in urlparse(url).path.split("/") if p]
                value = (parts[1] if len(parts) > 1
                         and parts[0] in ("user", "artist") else "")
            else:
                value = _handle_from_url(url)
            if not value:
                continue
            if _hub_is_platform_official(hit, value):
                continue
            identity = (platform, value.lower())
            if identity in seen_keys:
                continue
            seen_urls.add(key)
            seen_keys.add(identity)
            out.append({"platform": platform, "value": value, "url": url,
                        "parent": hit})
            if len(out) >= limit:
                return out
    return out


async def hub_social_lookup(session, hits, stream, limiter=None,
                            limit: int = 6) -> List[Hit]:
    """Check the social profiles that bio hubs publish as links."""
    out: List[Hit] = []
    for row in hub_social_targets(hits, limit):
        platform = row["platform"]
        value = row["value"]
        url = row["url"]
        parent = row["parent"]
        produced: List[Hit] = []
        try:
            if platform == "github":
                produced = await github_full(session, value, stream, limiter)
            elif platform == "gitlab":
                produced = await gitlab_full(session, value, stream, limiter)
            elif platform == "codeberg":
                produced = await codeberg_full(session, value, stream, limiter)
            elif platform == "gitea":
                produced = await gitea_full(session, value, stream, limiter)
            elif platform == "telegram":
                produced = await telegram_full(session, value, stream, limiter)
            elif platform == "tiktok":
                produced = await tiktok_lookup(session, value, stream, limiter)
            elif platform == "twitch":
                produced = await twitch_full(session, value, stream, limiter)
            elif platform == "youtube":
                produced = await youtube_about(session, value, stream)
            elif platform == "reddit":
                produced = await reddit_full(session, value, stream, limiter)
            elif platform == "steam":
                produced = await steam_full(session, value, stream, limiter)
            elif platform == "roblox":
                produced = await roblox_any(session, value, stream, limiter)
            elif platform == "soundcloud":
                produced = await soundcloud_full(session, value, stream,
                                                 limiter)
            elif platform == "snapchat":
                produced = await snapchat_full(session, value, stream, limiter)
            elif platform == "threads":
                produced = await threads_full(session, value, stream, limiter)
            elif platform == "kick":
                produced = await kick_profile(session, value, stream, limiter)
            elif platform == "bluesky" and "." not in value:
                produced = await bluesky(session, value, stream, limiter)
            elif platform == "instagram":
                produced = await instagram_lookup(session, value, stream,
                                                  limiter)
            elif platform == "twitter":
                produced = await twitter_lookup(session, value, stream,
                                                limiter)
            elif platform == "facebook":
                produced = await facebook_lookup(session, value, stream,
                                                 limiter)
            elif platform == "discord":
                produced = await discord_lookup(session, value, stream,
                                                limiter)
            elif platform == "spotify" and "/user/" in url.lower():
                produced = await spotify_lookup(session, value, stream)
        except Exception as exc:
            debug_log(f"hub social {platform}", exc)
            produced = []
        produced = [item for item in produced if isinstance(item, Hit)]
        parent_extra = parent.extra if isinstance(parent.extra, dict) else {}
        trusted = (parent.scope in ("target", "linked")
                   and parent.confidence >= 85
                   and not parent_extra.get("weak_link")
                   and not parent_extra.get("weak_chain"))
        scope = "linked" if trusted else "handle"
        label = (f"{parent.via} → {platform} link" if parent.via
                 else f"{platform} link on {parent.source}")
        if produced:
            for item in produced:
                item.extra = dict(item.extra or {})
                if not item.via:
                    item.via = label
                own_weak = bool(item.extra.get("weak_link")
                                or item.extra.get("weak_chain")
                                or item.scope == "handle")
                if not trusted or own_weak:
                    item.scope = "handle"
                    if not trusted:
                        item.extra["weak_link"] = True
                else:
                    item.scope = "linked"
                out.append(item)
            continue
        link_hit = Hit("hub-link", "social", f"{platform}: {value}",
                       detail=f"linked from {parent.source}",
                       url=url, confidence=85 if trusted else 70,
                       extra={"type": platform, "name": value,
                              "links": [url],
                              "usernames": ([value] if USERNAME_RE.fullmatch(
                                  value) else []),
                              "weak_link": not trusted},
                       via=label, scope=scope)
        if platform == "discord" and SNOWFLAKE_RE.fullmatch(value):
            link_hit.extra["discord_id"] = value
        await stream.emit(link_hit)
        out.append(link_hit)
    return out


async def follow_bio_links(session, hits, stream, limiter=None,
                           limit: int = 4, target: str = "",
                           target_type: str = ""):
    """One bounded hop from a bio or a profile page to its linked pages."""
    links: List[str] = []
    link_weak: Dict[str, bool] = {}
    seen_links = set()
    parent_urls = {_pivot_seen_key("url", hit.url)
                   for hit in hits if _is_http_url(hit.url or "")}
    for hit in hits:
        parent_weak = bool(getattr(hit, "confidence", 0) < 85
                           or getattr(hit, "scope", "") == "handle")
        for link in _identity_links(hit):
            if not _bio_follow_allowed(link):
                continue
            key = _pivot_seen_key("url", link)
            if key in seen_links or key in parent_urls:
                continue
            seen_links.add(key)
            links.append(link)
            link_weak[key] = link_weak.get(key, False) or parent_weak
    found: List[Hit] = []
    for link in links[:max(0, limit)]:
        key = _pivot_seen_key("url", link)
        new_hits = await bio_link_lookup(session, link, stream, limiter)
        for hit in new_hits:
            if not hit.via:
                hit.via = (f"{target_type or 'target'} {target} → bio link"
                           if target else "bio link")
            # A weak parent or a weak link page can only produce a handle
            # lead; it must not be promoted to a stronger linked tier.
            weak_child = (link_weak.get(key, False)
                          or (getattr(hit, "confidence", 0) < 85
                              and not (hit.extra or {}).get("weak_link")))
            if weak_child:
                if getattr(hit, "scope", "") != "target":
                    hit.scope = "handle"
            elif (hit.extra or {}).get("weak_link"):
                if target_type == "username":
                    hit.scope = "handle"
                elif getattr(hit, "scope", "") != "target":
                    hit.scope = "linked"
            elif not hit.scope:
                hit.scope = ("handle" if target_type == "username"
                             else "linked")
        found.extend(new_hits)
    return found


async def emailrep_check(session, email, stream, limiter=None):
    # EmailRep needs a key now. Without one, skip the call instead of
    # showing a silent 404 as a clean result.
    key = api_key("emailrep")
    if not key:
        _skip_module(stream, "emailrep",
                     "no key (EMAILREP_API_KEY not set)")
        return []
    data = await _json_page(
        session, f"https://emailrep.io/{quote(email, safe='')}",
        headers={**HEADERS, "Accept": "application/json", "Key": key},
        limiter=limiter)
    if not isinstance(data, dict) or data.get("status") == "fail":
        return []
    details = data.get("details") or {}
    parts = [f"reputation={data.get('reputation', '?')}",
             f"suspicious={data.get('suspicious', '?')}"]
    for label, key in (("profiles", "profiles"),
                       ("breach", "data_breach"),
                       ("domain_exists", "domain_exists"),
                       ("disposable", "disposable")):
        value = details.get(key)
        if value not in (None, [], ""):
            parts.append(f"{label}={value if not isinstance(value, list) else ','.join(map(str, value[:4]))}")
    confidence = 80 if data.get("reputation") in ("high", "medium", "low") else 60
    hit = Hit("emailrep", "reputation", email, detail="  ".join(parts),
              url=f"https://emailrep.io/{email}", confidence=confidence,
              extra={"reputation": data.get("reputation"),
                     "suspicious": data.get("suspicious"),
                     "references": data.get("references"),
                     "details": details})
    await stream.emit(hit)
    return [hit]


async def codewars_full(session, username: str, stream: Stream,
                        limiter: Optional[HostLimiter] = None) -> List[Hit]:
    """Codewars public profile: clan, rank, honour and solved katas."""
    data = await _json_page(
        session,
        f"https://www.codewars.com/api/v1/users/{quote(username, safe='')}",
        limiter=limiter, timeout=15)
    info = parse_codewars(data, username)
    if not info:
        return []
    extra = {"name": info["name"] or None, "clan": info["clan"] or None,
             "honor": info["honor"], "rank": info["rank"] or None,
             "leaderboard": info["leaderboard"], "skills": info["skills"],
             "solved": info["solved"]}
    return await _emit_profile(
        stream, source="codewars", kind="profile:code",
        username=info["username"],
        url=f"https://www.codewars.com/users/{info['username']}",
        confidence=90, info=info, extra=extra, avatar_key="",
        specs=(("name", "name"), ("rank", "rank"), ("honor", "honor"),
               ("clan", "clan"), ("solved", "solved")))


def parse_mixcloud(data: Any, username: str = "") -> dict:
    """Mixcloud public user: name, bio, city, country and counts."""
    if not isinstance(data, dict) or not data.get("username"):
        return {}
    uname = str(data.get("username") or "")
    if username and uname.lower() != username.lower():
        return {}
    pictures = data.get("pictures") if isinstance(data.get("pictures"), dict) else {}
    city = str(data.get("city") or "")
    country = str(data.get("country") or "")
    return {"username": uname, "name": str(data.get("name") or ""),
            "bio": str(data.get("biog") or ""), "city": city,
            "country": country,
            "location": ", ".join(part for part in (city, country) if part),
            "followers": data.get("follower_count"),
            "following": data.get("following_count"),
            "shows": data.get("cloudcast_count"),
            "listens": data.get("listen_count"),
            "joined": _iso_date(data.get("created_time")),
            "avatar": str(pictures.get("large") or pictures.get("medium")
                          or "")}


async def mixcloud_full(session, username: str, stream: Stream,
                        limiter: Optional[HostLimiter] = None) -> List[Hit]:
    """Mixcloud open API, no key needed."""
    data = await _json_page(
        session, f"https://api.mixcloud.com/{quote(username, safe='')}/",
        limiter=limiter, timeout=15)
    info = parse_mixcloud(data, username)
    if not info:
        return []
    extra = {"name": info["name"] or None, "bio": info["bio"],
             "location": info["location"] or None,
             "followers": info["followers"], "following": info["following"],
             "shows": info["shows"], "listens": info["listens"],
             "joined": info["joined"]}
    return await _emit_profile(
        stream, source="mixcloud", kind="profile:music",
        username=info["username"],
        url=f"https://www.mixcloud.com/{info['username']}/",
        confidence=90, info=info, extra=extra,
        specs=(("name", "name"), ("location", "location"),
               ("followers", "followers"), ("shows", "shows"),
               ("joined", "joined"), ("bio", "bio")))


def parse_liberapay(data: Any, username: str = "") -> dict:
    """Liberapay public JSON: display name, bio statement, patrons."""
    if not isinstance(data, dict) or not data.get("username"):
        return {}
    uname = str(data.get("username") or "")
    if username and uname.lower() != username.lower():
        return {}
    bio = ""
    statements = data.get("statements")
    if isinstance(statements, list):
        for row in statements:
            if isinstance(row, dict) and str(row.get("content") or "").strip():
                bio = str(row["content"]).strip()[:300]
                break
    receiving = data.get("receiving") if isinstance(
        data.get("receiving"), dict) else {}
    receiving_text = ""
    if receiving.get("amount"):
        receiving_text = (f"{receiving.get('amount')} "
                          f"{receiving.get('currency') or ''}").strip()
    return {"username": uname, "name": str(data.get("display_name") or ""),
            "bio": bio, "kind": str(data.get("kind") or ""),
            "patrons": data.get("npatrons"), "receiving": receiving_text,
            "avatar": str(data.get("avatar") or "")}


async def liberapay_full(session, username: str, stream: Stream,
                         limiter: Optional[HostLimiter] = None) -> List[Hit]:
    """Liberapay public profile JSON."""
    data = await _json_page(
        session,
        f"https://liberapay.com/{quote(username, safe='')}/public.json",
        limiter=limiter, timeout=15)
    info = parse_liberapay(data, username)
    if not info:
        return []
    extra = {"name": info["name"] or None, "bio": info["bio"],
             "kind": info["kind"] or None, "patrons": info["patrons"],
             "receiving": info["receiving"] or None}
    return await _emit_profile(
        stream, source="liberapay", kind="profile:social",
        username=info["username"],
        url=f"https://liberapay.com/{info['username']}/",
        confidence=88, info=info, extra=extra,
        specs=(("name", "name"), ("kind", "kind"),
               ("patrons", "patrons"), ("bio", "bio")))


async def dockerhub_full(session, username, stream, limiter=None):
    data = await _json_page(
        session, f"https://hub.docker.com/v2/users/{quote(username, safe='')}/",
        limiter=limiter)
    if not isinstance(data, dict) or not data.get("username"):
        return []
    if str(data.get("username")).strip().lower() != str(username).strip().lower():
        return []
    parts = []
    for label, key in (("name", "full_name"), ("company", "company"),
                       ("location", "location"), ("joined", "date_joined")):
        if data.get(key):
            parts.append(f"{label}={str(data[key])[:40]}")
    hit = Hit("dockerhub", "profile:code", data["username"],
              detail="  ".join(parts) or "profile",
              url=f"https://hub.docker.com/u/{username}", confidence=90,
              extra={"name": data.get("full_name"),
                     "company": data.get("company"),
                     "location": data.get("location"),
                     "joined": data.get("date_joined")})
    await stream.emit(hit)
    return [hit]


async def npm_full(session, username, stream, limiter=None):
    data = await _json_page(
        session, "https://registry.npmjs.org/-/v1/search",
        params={"text": f"maintainer:{username}", "size": 10},
        limiter=limiter)
    if not isinstance(data, dict):
        return []
    packages = []
    emails: List[str] = []
    for item in data.get("objects") or []:
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict) or not package.get("name"):
            continue
        maintainers = [m for m in (package.get("maintainers") or [])
                       if isinstance(m, dict)]
        names = [str(m.get("username") or "") for m in maintainers]
        if username.lower() not in [name.lower() for name in names]:
            continue
        packages.append(package["name"])
        # npm publishes the maintainer email in the registry metadata.
        for row in maintainers:
            if str(row.get("username") or "").lower() != username.lower():
                continue
            email = str(row.get("email") or "").strip().lower()
            if "@" in email and email not in emails:
                emails.append(email)
    if not packages:
        return []
    detail = f"packages={len(packages)}  {', '.join(packages[:4])}"[:160]
    if emails:
        detail = (f"email={emails[0]}  " + detail)[:180]
    hit = Hit("npm", "profile:code", username, detail=detail,
              url=f"https://www.npmjs.com/~{username}", confidence=90,
              extra={"packages": packages[:20], "count": len(packages),
                     "emails": emails[:5]})
    await stream.emit(hit)
    return [hit]


TELEGRAM_BOILERPLATE = ("you can contact", "if you have telegram",
                        "preview channel", "you can view and join",
                        "open in telegram", "add to your telegram",
                        "open in app")


def _tg_div(body: str, cls: str) -> str:
    """Text inside the first div with this t.me class."""
    match = re.search(
        r'class="' + re.escape(cls) + r'[^"]*"[^>]*>(.*?)</div>',
        body or "", re.S)
    return strip_tags(match.group(1)) if match else ""


def parse_telegram(body: str) -> dict:
    """Read the public t.me page. Name, bio, type and counts only."""
    title = re.sub(r"\s*[✔✓]\s*$", "", _tg_div(body, "tgme_page_title"))
    if not title:
        match = re.search(
            r'<meta property="og:title" content="([^"]*)"', body or "")
        if match:
            candidate = " ".join(html.unescape(match.group(1)).split())
            if candidate and not candidate.lower().startswith("telegram"):
                title = candidate
    extra = _tg_div(body, "tgme_page_extra")
    bio = _tg_div(body, "tgme_page_description")
    if not bio:
        match = re.search(
            r'<meta property="og:description" content="([^"]*)"', body or "")
        if match:
            bio = " ".join(html.unescape(match.group(1)).split())
    if any(marker in bio.lower() for marker in TELEGRAM_BOILERPLATE):
        bio = ""
    photo = ""
    for pattern in (
            r'class="[^"]*\btgme_page_photo_image\b[^"]*"[^>]*src="([^"]+)"',
            r'src="([^"]+)"[^>]*class="[^"]*\btgme_page_photo_image\b[^"]*"'):
        match = re.search(pattern, body or "")
        if match:
            photo = html.unescape(match.group(1))
            break
    action = ""
    action_match = re.search(
        r'class="tgme_action_button_new[^"]*"[^>]*>(.*?)</a>',
        body or "", re.S)
    if action_match:
        action = strip_tags(action_match.group(1))
    context = ""
    for pattern in (
            r'class="tgme_page_context_link"[^>]*href="([^"]+)"',
            r'href="([^"]+)"[^>]*class="tgme_page_context_link"'):
        match = re.search(pattern, body or "")
        if match:
            context = html.unescape(match.group(1))
            if context.startswith("/"):
                context = "https://t.me" + context
            break
    document_title = ""
    match = re.search(r"<title>([^<]*)</title>", body or "", re.S)
    if match:
        document_title = html.unescape(match.group(1)).strip()
    raw_title = _tg_div(body, "tgme_page_title")
    title_block = ""
    title_div = re.search(
        r'<div[^>]*class="[^"]*tgme_page_title[^"]*"[^>]*>(.*?)</div>',
        body or "", re.S)
    if title_div:
        title_block = title_div.group(1)
    verified = ("✔" in raw_title or "✓" in raw_title
                or bool(re.search(
                    r'verified-icon|tgme_page_verified', title_block)))
    page_handle = extra.strip().lstrip("@") if extra.strip().startswith("@") else ""
    lower = extra.lower()
    count = 0
    kind_match = re.search(r"(.+?)\s*(subscribers?|members?)", extra, re.I)
    if kind_match:
        number_part = kind_match.group(1)
        number_match = re.search(r"([0-9][0-9\s.,\u202f]*)\s*([KMB])?",
                                 number_part, re.I)
        if number_match:
            raw_number = number_match.group(1).strip()
            suffix = (number_match.group(2) or "").upper()
            multiplier = {"K": 1_000, "M": 1_000_000,
                          "B": 1_000_000_000}.get(suffix, 1)
            clean_number = re.sub(r"[\s\u202f]+", "", raw_number)
            if suffix:
                if clean_number.count(",") > 1 or clean_number.count(".") > 1:
                    clean_number = (clean_number.replace(",", "")
                                    .replace(".", ""))
                elif "," in clean_number and "." in clean_number:
                    clean_number = clean_number.replace(",", "")
                else:
                    clean_number = clean_number.replace(",", ".")
                try:
                    count = int(round(float(clean_number) * multiplier))
                except ValueError:
                    count = 0
            else:
                count = int(re.sub(r"\D", "", clean_number) or 0)
        keyword = kind_match.group(2).lower()
    else:
        keyword = ""
    subscribers = count if keyword.startswith("subscriber") else 0
    members = count if keyword.startswith("member") else 0
    if subscribers:
        kind = "channel"
    elif members:
        kind = "group"
    elif (document_title.startswith("Telegram: Launch")
          or "start bot" in action.lower()):
        kind = "bot"
    elif page_handle or document_title.startswith("Telegram: Contact"):
        kind = "profile"
    elif title:
        kind = "profile"
    else:
        kind = ""
    account = {"channel": "channel", "group": "group", "bot": "bot"}.get(kind)
    if account is None:
        account = "user" if kind == "profile" else ""
    links = [url.rstrip(".,;:)") for url in
             re.findall(r"https?://[^\s<>\"')]+", bio)][:10]
    emails = extract_emails(bio)
    for address in re.findall(r'href="mailto:([^"?]+)', body or "", re.I):
        address = unquote(html.unescape(address)).strip().lower()
        if "@" in address and address not in emails:
            emails.append(address)
    handles = []
    for handle in re.findall(r"(?<![\w/])@([A-Za-z][A-Za-z0-9_]{3,31})", bio):
        if handle not in handles:
            handles.append(handle)
    return {"title": title, "extra": extra, "bio": bio, "photo": photo,
            "action": action, "context": context, "kind": kind,
            "account": account, "verified": verified,
            "username_line": page_handle, "document_title": document_title,
            "subscribers": subscribers, "members": members,
            "links": links, "emails": emails, "handles": handles}


def telegram_name_hint(title: str, handle: str) -> str:
    """`john_smith` is often a real name. A hint, never a fact."""
    handle = str(handle or "").strip().lstrip("@")
    title = str(title or "").strip()
    parts = [part for part in re.split(r"[_.]+", handle) if part]
    if len(parts) != 2:
        return ""
    if not all(part.isalpha() and 2 <= len(part) <= 20 for part in parts):
        return ""
    if " " in title:
        # The display name already carries the full name.
        return ""
    flattened = re.sub(r"[_.]", "", handle.lower())
    if title and re.sub(r"[_.]", "", title.lower()) != flattened:
        return ""
    return " ".join(part.capitalize() for part in parts)


async def telegram_posts(session, handle, stream, limiter=None,
                         pages: Optional[int] = None):
    """Contacts and links in the public web preview of a channel.

    Telegram has no email field. A channel can put one in its description or
    in a post. The feed shows the newest posts; --deep reads older pages.
    """
    handle = str(handle or "").strip().lstrip("@")
    if not handle:
        return []
    if pages is None:
        pages = 4 if CFG.deep else 2
    pages = max(1, min(5, int(pages)))
    base = f"https://t.me/s/{quote(handle, safe='')}"
    emails: List[str] = []
    links: List[str] = []
    handles: List[str] = []
    seen_ids: List[int] = []
    feed_text = ""
    url = base
    used_pages = 0
    for _index in range(pages):
        page = await fetch_page(
            session, "GET", url, limiter=limiter, timeout=25)
        if page.error or page.status != 200 or "tgme_channel" not in page.body:
            break
        used_pages += 1
        visible = parse_signals(page.body).visible
        if not feed_text:
            feed_text = visible[:400]
        for email in extract_emails(visible):
            if "telegram.org" not in email and email not in emails:
                emails.append(email)
        for address in re.findall(r'href="mailto:([^"?]+)', page.body, re.I):
            address = unquote(html.unescape(address)).strip().lower()
            if "@" in address and address not in emails:
                emails.append(address)
        for mention in re.findall(
                r"(?<![\w/])@([A-Za-z][A-Za-z0-9_]{3,31})", visible):
            if mention.lower() != handle.lower() and mention not in handles:
                handles.append(mention)
        skip = ("telegram.org", "t.me/", "telesco.pe", "//cdn", "tg://")
        for link in re.findall(r'href="(https?://[^"]+)"', page.body):
            link = html.unescape(link)
            if any(marker in link for marker in skip):
                continue
            if link not in links:
                links.append(link)
        ids = [int(value) for value in
               re.findall(r'data-post="[^"]*/(\d+)"', page.body)]
        fresh = [value for value in ids if value not in seen_ids]
        if not fresh:
            break
        seen_ids.extend(fresh)
        oldest = min(seen_ids)
        if oldest <= 1:
            break
        url = base + f"?before={oldest}"
    if not emails and not links and not handles:
        return []
    parts = []
    if emails:
        parts.append("email=" + ", ".join(emails[:2]))
    if links:
        parts.append(f"links={len(links)}")
    if handles:
        parts.append(f"mentions={len(handles)}")
    if used_pages > 1:
        parts.append(f"pages={used_pages}")
    hit = Hit("telegram-posts", "feed", f"@{handle}",
              detail="  ".join(parts), url=base, confidence=80,
              extra={"post_emails": emails[:8], "post_links": links[:10],
                     "mentions": handles[:5], "feed_pages": used_pages,
                     "feed_posts": len(seen_ids), "feed_text": feed_text})
    await stream.emit(hit)
    return [hit]


LYZEM_MAX = 5


def parse_lyzem(body: str, term: str) -> List[dict]:
    """Public Telegram channels whose text really holds this exact value.

    Lyzem matches loosely, so a row counts only when the page text has the
    email, the full number or the @handle. A lookalike is dropped.
    """
    term = str(term or "").strip()
    needle = term.lower()
    digits = re.sub(r"\D", "", term) if term.startswith("+") else ""
    is_email = bool(EMAIL_RE.fullmatch(needle))
    found: List[dict] = []
    blocks = re.findall(r'<li class="search-result">(.*?)</li>',
                        body or "", re.S)
    for block in blocks:
        match = re.search(
            r'class="search-result-title".*?<a[^>]*href="([^"]+)"[^>]*>'
            r'(.*?)</a>', block, re.S)
        if not match:
            continue
        link = html.unescape(match.group(1)).strip()
        title = strip_tags(match.group(2))
        if not link.startswith("https://t.me/"):
            continue
        text = strip_tags(block)
        low = text.lower()
        if is_email:
            if not re.search(
                    r"(?<![a-z0-9._%+\-])" + re.escape(needle)
                    + r"(?![a-z0-9\-]|\.[a-z0-9])", low):
                continue
        elif digits:
            pattern = (r"(?<![\w+])\+?"
                       + r"[\s().\-]*".join(re.escape(d) for d in digits)
                       + r"(?!\d)")
            if not re.search(pattern, text):
                continue
        else:
            handle = needle.lstrip("@")
            linked = link.rstrip("/").rsplit("/", 1)[-1].lower()
            if f"@{handle}" not in low and handle != linked:
                continue
        handle = link.rstrip("/").rsplit("/", 1)[-1]
        if not handle or handle.lower() in ("joinchat", "addstickers"):
            continue
        kind = ""
        kind_match = re.search(
            r'search-result-type-wrapper[^>]*title="([^"]+)"', block, re.S)
        if kind_match:
            kind = kind_match.group(1).strip().lower()
        row = {"handle": handle, "title": title, "kind": kind,
               "url": f"https://t.me/{handle}", "text": _clip(text, 160)}
        if all(row["handle"].lower() != other["handle"].lower()
               for other in found):
            found.append(row)
        if len(found) >= LYZEM_MAX:
            break
    return found


async def telegram_search(session, query, stream, limiter=None):
    """Public Telegram channels that publish this email, phone or handle.

    Telegram has no public search page. Lyzem indexes public channel and
    group text, so it is the free way to see where an address or a number
    is already public. Exact text only; no blocked or private content.
    """
    term = str(query or "").strip()
    if len(term) < 3 or CFG.offline:
        return []
    page = await fetch_page(session, "GET", "https://lyzem.com/search",
                            params={"q": term}, limiter=limiter, timeout=25)
    if page.error or page.status != 200:
        return []
    rows = parse_lyzem(page.body, term)
    if not rows:
        return []
    parts = [f"channels={len(rows)}"]
    if EMAIL_RE.fullmatch(term):
        parts.append("email=" + term)
    parts.append(" ".join("@" + row["handle"] for row in rows[:3]))
    hit = Hit("telegram-search", "mention",
              f"{len(rows)} public Telegram "
              f"{_plural(len(rows), 'channel')}",
              detail="  ".join(parts),
              url=rows[0]["url"],
              confidence=85 if EMAIL_RE.fullmatch(term) or term.startswith("+")
              else 70,
              extra={"channels": rows, "match": term,
                     "handles": [row["handle"] for row in rows]})
    if EMAIL_RE.fullmatch(term):
        hit.extra["emails"] = [term]
    if term.startswith("+"):
        hit.extra["phone"] = term
    await stream.emit(hit)
    return [hit]


async def telegram_archive(session, handle, stream, limiter=None,
                           current=None):
    """Older public snapshots of the same t.me page can still show an email
    that the current page removed, or an older display name. One snapshot
    per URL, no crawling."""
    handle = str(handle or "").strip().lstrip("@")
    if not handle:
        return []
    emails: List[str] = []
    snapshots: List[Tuple[str, str]] = []
    history: List[dict] = []
    seen_history = set()
    bio = ""
    for target in (f"t.me/{handle}", f"t.me/s/{handle}"):
        page = await fetch_page(
            session, "GET", "https://web.archive.org/cdx/search/cdx",
            params={"url": target, "output": "json", "limit": "-1",
                    "fl": "timestamp,original",
                    "filter": "statuscode:200"},
            limiter=limiter, timeout=30)
        if page.error or page.status != 200:
            continue
        try:
            data = json.loads(page.body)
        except PARSE_ERRORS:
            continue
        if not isinstance(data, list) or len(data) < 2:
            continue
        row = data[-1]
        if not isinstance(row, list) or len(row) < 2:
            continue
        stamp, original = str(row[0]), str(row[1])
        if not re.fullmatch(r"\d{14}", stamp) or not original.startswith("http"):
            continue
        archived = f"https://web.archive.org/web/{stamp}/{original}"
        snap = await fetch_page(session, "GET", archived, limiter=limiter,
                                timeout=45)
        if snap.error or snap.status != 200:
            continue
        info = parse_telegram(snap.body)
        date = f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}"
        if isinstance(current, dict):
            old_title = str(info["title"] or "").strip()
            now_title = str(current.get("title") or "").strip()
            old_bio = str(info["bio"] or "").strip()
            now_bio = str(current.get("bio") or "").strip()
            if (old_title and now_title
                    and old_title.lower() != now_title.lower()):
                key = ("name", old_title.lower(), date)
                if key not in seen_history:
                    seen_history.add(key)
                    history.append({"field": "name", "old": old_title,
                                    "now": now_title, "date": date,
                                    "url": archived})
            if old_bio and old_bio != now_bio:
                key = ("bio", old_bio.lower(), date)
                if key not in seen_history:
                    seen_history.add(key)
                    history.append({"field": "bio",
                                    "old": _clip(old_bio, 140),
                                    "now": _clip(now_bio, 140),
                                    "date": date, "url": archived})
        found = [email for email in info["emails"]
                 if "archive.org" not in email]
        if not found:
            found = [email for email in
                     extract_emails(parse_signals(snap.body).visible)
                     if "archive.org" not in email
                     and "telegram.org" not in email]
        if not found:
            continue
        for email in found:
            if email not in emails:
                emails.append(email)
        snapshots.append((date, archived))
        if not bio:
            bio = info["bio"]
    hits: List[Hit] = []
    if emails:
        latest_date, latest_url = max(snapshots)
        detail = f"email={', '.join(emails[:2])}  snapshot={latest_date}"
        if len(snapshots) > 1:
            detail += f"  snapshots={len(snapshots)}"
        hit = Hit("telegram-archive", "archive", f"@{handle}",
                  detail=detail, url=latest_url, confidence=80,
                  extra={"emails": emails[:5], "bio": bio,
                         "snapshot": latest_date,
                         "snapshots": [date for date, _url in snapshots],
                         "telegram_kind": info["kind"]})
        await stream.emit(hit)
        hits.append(hit)
    if history:
        row = max(history, key=lambda item: item["date"])
        detail = (f"{row['field']} then: {_clip(row['old'], 70)}  "
                  f"snapshot={row['date']}  the handle may have changed "
                  f"owners")
        hit = Hit("telegram-history", "archive", f"@{handle}",
                  detail=detail, url=row["url"], confidence=75,
                  extra={"changes": history[:5], "username": handle})
        await stream.emit(hit)
        hits.append(hit)
    return hits


HUB_HOSTS = BIO_LINK_HOSTS


async def telegram_contact_site(session, handle, links, stream,
                                limiter=None):
    """Telegram names a site; a link hub may lead one more step to email."""
    found: List[str] = []
    used = ""
    queue = list(links)
    visited: set = set()
    browsed = 0
    max_pages = 4 if CFG.deep else 3
    while queue and browsed < max_pages:
        link = queue.pop(0)
        if not _is_http_url(link) or link in visited:
            continue
        visited.add(link)
        if any(marker in link for marker in
               ("t.me/", "telegram.org", "telegram.me", "telesco.pe",
                "tg://", "instagram.com", "youtube.com")):
            continue
        host = _host_of(link)
        if _is_bio_host(host):
            page_hits = await bio_link_lookup(session, link, stream, limiter)
        else:
            page_hits = await url_full(session, link, stream, limiter)
        browsed += 1
        for hit in page_hits:
            for email in _identity_emails(hit):
                if email not in found:
                    found.append(email)
                    used = used or hit.url or link
            if host in HUB_HOSTS:
                for sub_link in (hit.extra or {}).get("links") or []:
                    if sub_link not in visited and sub_link not in queue:
                        queue.append(sub_link)
        if found:
            break
    if not found:
        return []
    hit = Hit("telegram-site", "contact", f"@{handle}",
              detail=f"email={', '.join(found[:2])}  "
                     f"site={_clip(used, 60)}",
              url=used, confidence=85,
              extra={"emails": found[:5], "links": [used]})
    await stream.emit(hit)
    return [hit]


async def telegram_full(session, username, stream, limiter=None):
    handle = str(username or "").strip().lstrip("@")
    if not handle:
        return []
    page = await fetch_page(
        session, "GET", f"https://t.me/{quote(handle, safe='')}",
        limiter=limiter, timeout=15)
    if page.error or page.status != 200 or "tgme_page" not in page.body:
        return []
    info = parse_telegram(page.body)
    title = info["title"] or info["extra"]
    if not title:
        return []
    parts = []
    if info["account"] == "user":
        parts.append("user account")
    elif info["account"]:
        parts.append(info["account"])
    elif info["kind"]:
        parts.append(info["kind"])
    if (info["account"] == "user" and title.lower().lstrip("@")
            != handle.lower()):
        parts.append(f"username=@{handle}")
    hint = ""
    if info["account"] == "user":
        hint = telegram_name_hint(title, handle)
        if hint:
            parts.append(f"name hint={hint} (from username, not confirmed)")
    if info["verified"]:
        parts.append("verified")
    if info["subscribers"]:
        parts.append(f"{info['subscribers']:,} subscribers".replace(",", " "))
    elif info["members"]:
        parts.append(f"{info['members']:,} members".replace(",", " "))
    if info["bio"]:
        parts.append("bio=" + _clip(info["bio"], 70))
    else:
        parts.append("no public bio")
    if info["emails"]:
        parts.append("email=" + ", ".join(info["emails"][:2]))
    if info["links"]:
        parts.append(f"links={len(info['links'])}")
    kind = "channel" if info["kind"] == "channel" else "profile:chat"
    hit = Hit("telegram", kind, title,
              detail="  ".join(parts) or "public channel or profile",
              url=f"https://t.me/{handle}", confidence=92,
              extra={"title": title, "name": title, "username": handle,
                     "bio": info["bio"], "telegram_kind": info["kind"],
                     "account": info["account"],
                     "verified": info["verified"],
                     "name_hint": hint,
                     "subscribers": info["subscribers"],
                     "members": info["members"], "photo": info["photo"],
                     "action": info["action"], "context": info["context"],
                     "links": info["links"], "emails": info["emails"],
                     "handles": info["handles"]})
    hit.extra["avatar"] = info["photo"]
    await stream.emit(hit)
    hits = [hit]
    if info["bio"]:
        bio_hit = Hit("telegram", "identity", handle,
                      detail="bio: " + _clip(info["bio"], 200),
                      url=f"https://t.me/{handle}", confidence=90,
                      extra={"bio": info["bio"], "name": title,
                             "username": handle,
                             "account": info["account"],
                             "emails": info["emails"][:5],
                             "links": info["links"][:5],
                             "handles": info["handles"][:5]})
        await stream.emit(bio_hit)
        hits.append(bio_hit)
    if CFG.offline:
        return hits
    post_hits: List[Hit] = []
    if info["kind"] == "channel":
        post_hits = await telegram_posts(session, handle, stream, limiter)
        hits.extend(post_hits)
    elif info["context"]:
        match = re.search(r"t\.me/s/([A-Za-z][A-Za-z0-9_]{3,31})",
                          info["context"])
        if match and match.group(1).lower() != handle.lower():
            post_hits = await telegram_posts(
                session, match.group(1), stream, limiter)
            hits.extend(post_hits)
    post_emails = []
    for post_hit in post_hits:
        for mail in (post_hit.extra or {}).get("post_emails") or []:
            if isinstance(mail, str) and mail not in post_emails:
                post_emails.append(mail)
    has_email = bool(info["emails"] or post_emails)
    if not has_email and info["links"] and not CFG.offline:
        hits.extend(await telegram_contact_site(
            session, handle, info["links"], stream, limiter))
    if not has_email and info["handles"] and CFG.deep:
        for other in info["handles"][:2]:
            if other.lower() == handle.lower():
                continue
            page2 = await fetch_page(
                session, "GET", f"https://t.me/{quote(other, safe='')}",
                limiter=limiter, timeout=15)
            if page2.error or page2.status != 200:
                continue
            info2 = parse_telegram(page2.body)
            if not info2["emails"]:
                continue
            hit = Hit("telegram-contact", "contact", f"@{other}",
                      detail="email=" + ", ".join(info2["emails"][:2])
                      + f"  contact of @{handle}",
                      url=f"https://t.me/{other}", confidence=80,
                      extra={"emails": info2["emails"][:5],
                             "username": other})
            await stream.emit(hit)
            hits.append(hit)
            break
    if CFG.deep:
        hits.extend(await telegram_archive(session, handle, stream, limiter,
                                           info))
    return hits


async def pypi_full(session, username, stream, limiter=None):
    page = await fetch_page(
        session, "GET", f"https://pypi.org/user/{quote(username, safe='')}/",
        limiter=limiter, timeout=15)
    if page.error or page.status != 200:
        return []
    signals = parse_signals(page.body)
    if not _name_in(username, signals.title + " " + signals.h1):
        return []
    hit = Hit("pypi", "profile:code", signals.title or username,
              detail=signals.meta.get("description", "")[:100] or "profile",
              url=f"https://pypi.org/user/{username}/", confidence=85)
    await stream.emit(hit)
    return [hit]


def parse_kick(data: Any) -> dict:
    """Public Kick channel fields: name, bio, followers and social handles."""
    out = {"username": "", "bio": "", "followers": 0, "verified": False,
           "live": False, "categories": [], "handles": {}, "avatar": ""}
    if not isinstance(data, dict) or not data.get("slug"):
        return out
    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    out["username"] = str(user.get("username") or data.get("slug") or "")
    out["bio"] = strip_tags(user.get("bio") or "")[:200]
    try:
        out["followers"] = int(data.get("followers_count") or 0)
    except (TypeError, ValueError):
        out["followers"] = 0
    out["verified"] = bool(data.get("verified"))
    out["live"] = bool(data.get("livestream"))
    for row in data.get("recent_categories") or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "").strip()
        if name and name not in out["categories"]:
            out["categories"].append(name[:40])
    for key in ("twitter", "instagram", "youtube", "tiktok", "discord"):
        value = str(user.get(key) or "").strip().strip("/")
        if value:
            out["handles"][key] = value[:60]
    banner = str(data.get("banner_image") or "").strip()
    if banner.startswith("https://"):
        out["avatar"] = banner
    return out


def kick_links(handles: dict) -> List[str]:
    """Profile links for the social handles on a Kick channel."""
    links: List[str] = []
    for key, value in (handles or {}).items():
        if not value:
            continue
        if key == "twitter":
            links.append("https://x.com/" + value.lstrip("@"))
        elif key == "instagram":
            links.append("https://instagram.com/" + value.lstrip("@"))
        elif key == "youtube":
            links.append("https://youtube.com/" + value.lstrip("/"))
        elif key == "tiktok":
            links.append("https://tiktok.com/@" + value.lstrip("@"))
    return links[:6]


async def kick_profile(session, username, stream, limiter=None):
    """Kick's public channel API. One keyless call gives the social handles."""
    username = str(username or "").strip().lstrip("@")
    if not username or not USERNAME_RE.fullmatch(username):
        return []
    data = None
    for candidate in (username, username.lower()):
        data = await _json_page(
            session,
            "https://kick.com/api/v2/channels/" + quote(candidate, safe=""),
            limiter=limiter, timeout=20)
        if isinstance(data, dict) and data.get("slug"):
            break
        data = None
    info = parse_kick(data)
    if not info["username"]:
        return []
    parts = [f"followers={info['followers']:,}".replace(",", " ")]
    if info["live"]:
        parts.append("LIVE now")
    if info["verified"]:
        parts.append("verified")
    if info["categories"]:
        parts.append("category=" + ", ".join(info["categories"][:2]))
    if info["bio"]:
        parts.append("bio=" + _clip(info["bio"], 60))
    if info["handles"]:
        parts.append("also=" + ", ".join(
            f"{key}:{value}" for key, value in
            list(info["handles"].items())[:4]))
    hit = Hit("kick", "profile:video", info["username"],
              detail="  ".join(parts),
              url=f"https://kick.com/{username.lower()}", confidence=92,
              extra={"username": info["username"], "name": info["username"],
                     "bio": info["bio"], "followers": info["followers"],
                     "verified": info["verified"], "live": info["live"],
                     "categories": info["categories"],
                     "social_handles": info["handles"],
                     "links": kick_links(info["handles"]),
                     "avatar": info["avatar"]})
    await stream.emit(hit)
    return [hit]


def parse_minecraft(data: Any) -> dict:
    """Mojang returns the Java name and a 32 character account id."""
    empty = {"name": "", "uuid": "", "skin": "", "profile": ""}
    if not isinstance(data, dict) or not data.get("id") or not data.get("name"):
        return empty
    raw = str(data["id"]).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{32}", raw):
        return empty
    uuid = "-".join((raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]))
    return {"name": str(data["name"])[:16], "uuid": uuid.lower(),
            "skin": f"https://crafatar.com/avatars/{uuid}?size=64&overlay",
            "profile": f"https://namemc.com/profile/{uuid}"}


async def minecraft_profile(session, username, stream, limiter=None):
    """Mojang's public lookup: a Java Edition name and its account id."""
    username = str(username or "").strip()
    if not 3 <= len(username) <= 16 \
            or not re.fullmatch(r"[A-Za-z0-9_]+", username):
        return []
    data = await _json_page(
        session,
        "https://api.mojang.com/users/profiles/minecraft/"
        + quote(username, safe=""), limiter=limiter, timeout=15)
    info = parse_minecraft(data)
    if not info["name"]:
        return []
    hit = Hit("minecraft", "profile:gaming", info["name"],
              detail=f"uuid={info['uuid']}", url=info["profile"],
              confidence=95,
              extra={"name": info["name"], "username": info["name"],
                     "uuid": info["uuid"], "skin": info["skin"],
                     "links": [info["profile"]]})
    await stream.emit(hit)
    return [hit]


async def reverse_dns(session, ip, stream, limiter=None):
    names = await _ptr_query_names(session, ip, limiter)
    if not names:
        return []
    links = [f"https://{name}" for name in names[:3]
             if DOMAIN_RE.fullmatch(name)]
    hit = Hit("dns", "ptr", ip, detail=f"ptr={', '.join(names[:3])}",
              confidence=80, extra={"ptr": names, "links": links})
    await stream.emit(hit)
    return [hit]


async def wayback_domain(session, domain, stream, limiter=None):
    page = await fetch_page(
        session, "GET", "https://web.archive.org/cdx/search/cdx",
        params={"url": domain, "output": "json", "limit": "1",
                "fl": "timestamp,original", "filter": "statuscode:200"},
        limiter=limiter, timeout=30)
    if page.error or page.status != 200:
        return []
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    if not isinstance(data, list) or len(data) < 2:
        return []
    ts = str(data[1][0]) if isinstance(data[1], list) else ""
    if not re.fullmatch(r"\d{14}", ts):
        return []
    first = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
    hit = Hit("wayback", "archive", domain,
              detail=f"first snapshot {first}",
              url=f"https://web.archive.org/web/{ts}/http://{domain}",
              confidence=70, extra={"first_seen": first, "timestamp": ts})
    await stream.emit(hit)
    return [hit]


# --------------------------------------------------------------------------
# leaks, infostealers and network reputation
# --------------------------------------------------------------------------


DNSBL_CODES = {"2": "SBL", "3": "SBL CSS", "4": "XBL CBL",
               "9": "SBL DROP", "10": "PBL ISP", "11": "PBL"}
# Spamhaus refuses queries from open resolvers, so four zones are checked.
DNSBL_ZONES = (("zen.spamhaus.org", "Spamhaus ZEN"),
               ("bl.spamcop.net", "SpamCop"),
               ("dnsbl-1.uceprotect.net", "UCEPROTECT L1"),
               ("all.s5h.net", "s5h.net"))
STEALER_SKIP_USERS = {"public", "default", "default user", "all users"}


def windows_user(path: str) -> str:
    """The Windows account name inside a stealer malware path."""
    match = re.search(r"[Uu]sers[\\/]+([^\\/]+)[\\/]", str(path or ""))
    if not match:
        return ""
    name = match.group(1).strip()
    if not name or name.lower() in STEALER_SKIP_USERS:
        return ""
    return name[:40]


def stealer_summary(row: Any) -> Optional[dict]:
    """One infostealer record, in one shape. Accepts both key styles."""
    if not isinstance(row, dict):
        return None
    computer = str(row.get("computer_name") or row.get("computerName")
                   or "").strip()
    malware = str(row.get("malware_path") or row.get("malwarePath")
                  or "").strip()
    family = str(row.get("stealer_family") or row.get("stealerFamily")
                 or "").strip()
    system = str(row.get("operating_system") or row.get("operatingSystem")
                 or "").strip()
    ip = str(row.get("ip") or "").strip()
    date = str(row.get("date_compromised") or "")[:10]
    logins = row.get("top_logins") or row.get("topLogins") or []
    passwords = row.get("top_passwords") or row.get("topPasswords") or []
    try:
        services = int(row.get("total_user_services") or 0)
    except (TypeError, ValueError):
        services = 0
    try:
        corporate = int(row.get("total_corporate_services") or 0)
    except (TypeError, ValueError):
        corporate = 0
    if not any((computer, malware, family, ip)):
        return None
    return {"computer": computer[:60], "malware": malware[:120],
            "family": family[:40], "os": system[:60], "ip": ip[:30],
            "date": date, "logins": len(logins) if isinstance(logins, list) else 0,
            "passwords": (len(passwords)
                          if isinstance(passwords, list) else 0),
            "services": services, "corporate": corporate,
            "windows_user": windows_user(malware)}


def parse_leakcheck(data: Any) -> dict:
    out = {"found": 0, "fields": [], "sources": []}
    if not isinstance(data, dict):
        return out
    try:
        found = int(data.get("found") or 0)
    except (TypeError, ValueError):
        found = 0
    if found <= 0:
        return out
    out["found"] = found
    for field in data.get("fields") or []:
        if isinstance(field, str) and field not in out["fields"]:
            out["fields"].append(field)
    seen_sources = set()
    for row in data.get("sources") or []:
        name = ""
        date = ""
        if isinstance(row, dict) and row.get("name"):
            name = str(row["name"])[:60]
            date = str(row.get("date") or "")[:10]
        elif isinstance(row, str):
            name = row[:60]
        key = name.strip().lower()
        if not name or key in seen_sources:
            continue
        seen_sources.add(key)
        out["sources"].append({"name": name, "date": date})
    return out


def parse_xposed(data: Any) -> dict:
    out = {"breaches": [], "pastes": 0, "risk": ""}
    if not isinstance(data, dict):
        return out
    exposed = data.get("ExposedBreaches")
    if isinstance(exposed, dict):
        rows = exposed.get("breaches_details") or []
    elif isinstance(exposed, list):
        rows = exposed
    else:
        rows = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        out["breaches"].append({
            "name": str(row.get("breach") or "?")[:60],
            "domain": str(row.get("domain") or "")[:60],
            "details": strip_tags(row.get("details") or "")[:120]})
    pastes = data.get("ExposedPastes") or []
    if isinstance(pastes, list):
        out["pastes"] = len(pastes)
    elif isinstance(pastes, dict):
        out["pastes"] = len(pastes.get("pastes_details") or [])
    metrics = data.get("BreachMetrics") or {}
    risk = metrics.get("risk") if isinstance(metrics, dict) else None
    if isinstance(risk, list) and risk and isinstance(risk[0], dict):
        out["risk"] = str(risk[0].get("risk_label")
                          or risk[0].get("risk_score") or "")
    return out


def parse_hibp_breaches(data: Any) -> List[dict]:
    """Rows from the public HIBP breach list, reduced to safe metadata."""
    if not isinstance(data, list):
        return []
    out: List[dict] = []
    seen = set()
    for row in data:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or row.get("Title") or "").strip()[:60]
        key = name.lower()
        if not name or key in seen:
            continue
        seen.add(key)
        fields: List[str] = []
        for item in row.get("DataClasses") or []:
            if isinstance(item, str) and item and item not in fields:
                fields.append(item[:40])
        try:
            pwn = max(0, int(row.get("PwnCount") or 0))
        except (TypeError, ValueError):
            pwn = 0
        out.append({"name": name,
                    "domain": str(row.get("Domain") or "")[:80],
                    "date": str(row.get("BreachDate") or "")[:10],
                    "records": pwn,
                    "fields": fields[:12]})
    return out


def dnsbl_reason(values: Any) -> str:
    """Spamhaus or SpamCop reason from the returned A records."""
    for value in values or []:
        parts = str(value).strip().split(".")
        if len(parts) != 4 or parts[0] != "127":
            continue
        if parts[1] == "255":
            continue  # 127.255.255.x means the query was refused
        if parts[1] == "0" and parts[2] == "0":
            return DNSBL_CODES.get(parts[3], "listed")
    return ""


def exposure_summary(case: Case) -> dict:
    """Breaches, infostealer records and exposed data classes in one place.

    Counts from a leaked username are kept apart from counts that belong to
    the target itself, so the headline never claims a shared handle as proof.
    """
    sources: List[str] = []
    weak_sources: List[str] = []
    fields: List[str] = []
    weak_fields: List[str] = []
    records = 0
    weak_records = 0
    reported_breaches = 0
    weak_reported = 0
    stealers = 0
    weak_stealers = 0
    pastes = 0
    weak_pastes = 0
    found = False
    for hit in case.hits:
        if hit.kind not in ("breach", "infostealer", "exposure", "paste"):
            continue
        found = True
        extra = hit.extra or {}
        weak = bool(extra.get("same_handle"))
        if hit.kind == "infostealer":
            if weak:
                weak_stealers += 1
            else:
                stealers += 1
        if hit.kind == "paste":
            if weak:
                weak_pastes += 1
            else:
                pastes += 1
        if hit.kind == "breach" and hit.title:
            bucket = weak_sources if weak else sources
            if hit.title not in bucket:
                bucket.append(hit.title)
        for name in extra.get("sources") or []:
            if not isinstance(name, str):
                name = (name or {}).get("name") if isinstance(name, dict) else ""
            if name:
                bucket = weak_sources if weak else sources
                if name not in bucket:
                    bucket.append(name)
        try:
            reported = max(0, int(extra.get("breaches") or 0))
        except (TypeError, ValueError):
            reported = 0
        if weak:
            weak_reported = max(weak_reported, reported)
        else:
            reported_breaches = max(reported_breaches, reported)
        for field in extra.get("fields") or []:
            if not isinstance(field, str):
                continue
            bucket = weak_fields if weak else fields
            if field not in bucket:
                bucket.append(field)
        try:
            count = max(0, int(extra.get("records") or 0))
        except (TypeError, ValueError):
            count = 0
        if weak:
            weak_records = max(weak_records, count)
        else:
            records = max(records, count)
    return {"found": found, "records": records,
            "breaches": max(len(sources), reported_breaches),
            "stealers": stealers, "pastes": pastes,
            "weak_records": weak_records,
            "weak_breaches": max(len(weak_sources), weak_reported),
            "weak_stealers": weak_stealers, "weak_pastes": weak_pastes,
            "sources": sources[:12],
            "weak_sources": weak_sources[:12], "fields": fields[:12],
            "weak_fields": weak_fields[:12]}


async def hudson_rock_username(session, username, stream):
    """Infostealer records that mention this username."""
    data = await _json_page(
        session,
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
        "search-by-username", params={"username": username}, timeout=25)
    rows = data.get("stealers") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    hits: List[Hit] = []
    for row in rows[:10]:
        info = stealer_summary(row)
        if info is None:
            continue
        parts = []
        if info["family"]:
            parts.append(f"family={info['family']}")
        if info["os"]:
            parts.append(f"os={info['os']}")
        if info["windows_user"]:
            parts.append(f"windows-user={info['windows_user']}")
        if info["ip"]:
            parts.append(f"ip={info['ip']}")
        if info["services"]:
            parts.append(f"saved-logins={info['services']}")
        if info["date"]:
            parts.append(f"date={info['date']}")
        hit = Hit("hudsonrock", "infostealer",
                  info["computer"] or "infected computer",
                  detail="  ".join(parts) or "infostealer record",
                  confidence=92,
                  extra={"severity": "high", "username": username, **info})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def username_leaks(session, username, stream):
    """Leak sources for a handle. A shared handle is a lead, not proof."""
    rows = await hudson_rock_username(session, username, stream)
    rows.extend(await leakcheck(session, username, stream))
    for hit in rows:
        hit.confidence = min(hit.confidence, 65)
        hit.extra["attribution"] = "weak"
        hit.extra["same_handle"] = True
        if "same handle" not in hit.detail:
            hit.detail = (hit.detail + "  same handle, not proof").strip()
    return rows


async def hibp_check(session, email, stream):
    """Have I Been Pwned, only when the user sets an HIBP key."""
    key = api_key("hibp")
    if not key:
        _skip_module(stream, "hibp-breaches",
                     "no key (HIBP_API_KEY not set)")
        return []
    page = await fetch_page(
        session, "GET",
        "https://haveibeenpwned.com/api/v3/breachedaccount/"
        + quote(email, safe=""),
        headers={**HEADERS, "hibp-api-key": key,
                 "Accept": "application/json"},
        params={"truncateResponse": "false"}, timeout=25)
    if page.error or page.status != 200:
        return []
    try:
        rows = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    if not isinstance(rows, list):
        return []
    hits: List[Hit] = []
    fields: List[str] = []
    for row in rows[:20]:
        if not isinstance(row, dict) or not row.get("Name"):
            continue
        for item in row.get("DataClasses") or []:
            if isinstance(item, str) and item not in fields:
                fields.append(item)
        hits.append(Hit("hibp", "breach", str(row["Name"])[:60],
                        detail=f"breach date {str(row.get('BreachDate') or '?')}",
                        url="https://haveibeenpwned.com/", confidence=95,
                        extra={"domain": row.get("Domain"),
                               "records": row.get("PwnCount"),
                               "fields": row.get("DataClasses") or []}))
    if hits:
        hits.insert(0, Hit("hibp", "exposure", f"{len(hits)} breaches",
                           detail="fields=" + ",".join(fields[:8]),
                           url="https://haveibeenpwned.com/", confidence=95,
                           extra={"fields": fields, "breaches": len(hits)}))
    return hits


async def hibp_pastes(session, email, stream):
    """Public paste sites that list an email (needs an HIBP key)."""
    key = api_key("hibp")
    if not key:
        _skip_module(stream, "hibp-pastes",
                     "no key (HIBP_API_KEY not set)")
        return []
    page = await fetch_page(
        session, "GET",
        "https://haveibeenpwned.com/api/v3/pasteaccount/"
        + quote(email, safe=""),
        headers={**HEADERS, "hibp-api-key": key,
                 "Accept": "application/json"}, timeout=25)
    if page.error or page.status != 200:
        return []
    try:
        rows = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    if not isinstance(rows, list):
        return []
    sources: List[str] = []
    items = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        source = str(row.get("Source") or "").strip()[:40]
        if not source:
            continue
        if source not in sources:
            sources.append(source)
        items.append({"source": source,
                      "date": str(row.get("Date") or "")[:10]})
    if not items:
        return []
    hits: List[Hit] = [Hit("hibp-paste", "exposure",
                           f"{len(items)} paste(s)",
                           detail="sites=" + ",".join(sources[:6]),
                           url="https://haveibeenpwned.com/", confidence=85,
                           extra={"fields": ["paste"],
                                  "pastes": len(items),
                                  "paste_sources": sources[:12]})]
    await stream.emit(hits[0])
    for item in items[:10]:
        hit = Hit("hibp-paste", "paste", item["source"],
                  detail=(f"paste date {item['date']}" if item["date"]
                          else "public paste"),
                  url="https://haveibeenpwned.com/", confidence=85,
                  extra={"paste": item["source"], "email": email})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def hibp_stealer_domains(session, email, stream):
    """HIBP stealer-log websites for an email (needs an HIBP key).

    The API returns only website domains where the address appeared in an
    infostealer log. It never returns passwords or log lines.
    """
    key = api_key("hibp")
    if not key:
        _skip_module(stream, "hibp-stealerlogs",
                     "no key (HIBP_API_KEY not set)")
        return []
    page = await fetch_page(
        session, "GET",
        "https://haveibeenpwned.com/api/v3/stealerlogsbyemail/"
        + quote(email, safe=""),
        headers={**HEADERS, "hibp-api-key": key,
                 "Accept": "application/json"}, timeout=25)
    if page.error or page.status != 200:
        return []
    try:
        rows = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    domains: List[str] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, str):
            continue
        value = row.strip().lower()[:80]
        if value and value not in domains:
            domains.append(value)
    if not domains:
        return []
    hits: List[Hit] = [Hit("hibp-stealer", "exposure",
                           f"{len(domains)} stealer-log site(s)",
                           detail="sites=" + ",".join(domains[:8]),
                           url="https://haveibeenpwned.com/", confidence=95,
                           extra={"fields": ["website domains"],
                                  "stealer_sites": len(domains)})]
    await stream.emit(hits[0])
    for value in domains[:20]:
        hit = Hit("hibp-stealer", "infostealer", value,
                  detail="website domain in a stealer log",
                  url="https://haveibeenpwned.com/", confidence=95,
                  extra={"email": email, "domain": value})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def hibp_full(session, email, stream):
    """HIBP checks for one email; keyless breach sources when no key.

    Without an HIBP key the keyed calls record their skip reason and the
    keyless public sources (XposedOrNot, LeakCheck, Hudson Rock) still run,
    so the tool never returns an empty shell just because of a missing key.
    """
    jobs = [
        hibp_check(session, email, stream),
        hibp_pastes(session, email, stream),
        hibp_stealer_domains(session, email, stream),
    ]
    if not api_key("hibp"):
        jobs.extend([
            xposedornot(session, email, stream),
            leakcheck(session, email, stream),
            hudson_rock(session, email, stream),
        ])
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def hibp_domain_breaches(session, domain, stream):
    """Breaches publicly listed for a domain by Have I Been Pwned.

    The domain filter needs no API key and returns breach metadata only:
    names, dates, record counts and data classes. No account or paste
    contents are requested.
    """
    host = str(domain or "").strip().lower()
    if host.startswith("www."):
        host = host[4:]
    if not DOMAIN_RE.fullmatch(host):
        return []
    page = await fetch_page(
        session, "GET", "https://haveibeenpwned.com/api/v3/breaches",
        headers=HEADERS, params={"domain": host}, timeout=25)
    if page.error or page.status != 200:
        return []
    try:
        data = json.loads(page.body)
    except PARSE_ERRORS:
        return []
    rows = parse_hibp_breaches(data)
    if not rows:
        return []
    fields: List[str] = []
    for row in rows:
        for item in row["fields"]:
            if item not in fields:
                fields.append(item)
    hits: List[Hit] = []
    summary = Hit("hibp-domain", "exposure",
                  f"{len(rows)} domain breach(es)",
                  detail="fields=" + ",".join(fields[:8]),
                  url="https://haveibeenpwned.com/", confidence=90,
                  extra={"domain": host, "breaches": len(rows),
                         "fields": fields[:12],
                         "sources": [row["name"] for row in rows]})
    await stream.emit(summary)
    hits.append(summary)
    for row in rows[:20]:
        detail = f"breach date {row['date'] or '?'}"
        if row["records"]:
            detail += f"  records={row['records']}"
        hit = Hit("hibp-domain", "breach", row["name"], detail=detail,
                  url="https://haveibeenpwned.com/", confidence=90,
                  extra={"domain": row["domain"] or host,
                         "pwn_count": row["records"],
                         "fields": row["fields"],
                         "breach_date": row["date"]})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def leaks_pass(session, target, stream, limiter=None):
    if EMAIL_RE.fullmatch(target):
        jobs = [
            xposedornot(session, target, stream),
            leakcheck(session, target, stream),
            hudson_rock(session, target, stream),
            hibp_check(session, target, stream),
            hibp_pastes(session, target, stream),
            hibp_stealer_domains(session, target, stream),
        ]
    elif DOMAIN_RE.fullmatch(target):
        jobs = [leakcheck(session, target, stream),
                hibp_domain_breaches(session, target, stream)]
    else:
        jobs = [username_leaks(session, target, stream)]
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def hudson_rock_ip(session, ip, stream):
    """Infostealer records whose infected machine used this public IP.

    The free Hudson Rock API returns masked logins and passwords. TDOX keeps
    only counts and machine metadata, never the masked values, and marks the
    row as shared-IP evidence, not proof of the person behind the address.
    """
    try:
        address = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return []
    if not address.is_global:
        return []
    ip = str(address)
    data = await _json_page(
        session,
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
        "search-by-ip", params={"ip": ip}, timeout=25)
    rows = data.get("stealers") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    hits: List[Hit] = []
    for row in rows[:10]:
        info = stealer_summary(row)
        if info is None:
            continue
        parts = []
        if info["family"]:
            parts.append(f"family={info['family']}")
        if info["os"]:
            parts.append(f"os={info['os']}")
        if info["windows_user"]:
            parts.append(f"windows-user={info['windows_user']}")
        if info["services"]:
            parts.append(f"saved-logins={info['services']}")
        if info["date"]:
            parts.append(f"date={info['date']}")
        hit = Hit("hudsonrock", "infostealer",
                  info["computer"] or "infected machine",
                  detail=("  ".join(parts) or "infostealer record")
                  + "  same IP, not proof of the person",
                  confidence=80,
                  extra={"ip": ip, "attribution": "weak_ip",
                         "ip_shared": True, **info})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def csint_pass(session, target, stream, limiter=None):
    """Exposure checks across public and officially licensed sources.

    This is the closed-source intelligence (CSINT) side of TDOX: breach
    listings, infostealer records and IP blocklists reachable through public
    or keyed official APIs. It never returns passwords, raw leaked records
    or data that needs a login, paywall or captcha bypass.
    """
    try:
        address = ipaddress.ip_address(str(target or "").strip())
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            return []
        hits: List[Hit] = []
        for result in await asyncio.gather(
                hudson_rock_ip(session, str(address), stream),
                dnsbl_check(session, str(address), stream),
                return_exceptions=True):
            if isinstance(result, list):
                hits.extend(item for item in result if isinstance(item, Hit))
        return hits
    return await leaks_pass(session, target, stream, limiter)


async def dnsbl_check(session, ip, stream, limiter=None):
    """Spamhaus ZEN and SpamCop blocklist state for an IPv4 address."""
    if ":" in ip or not IPV4_RE.fullmatch(ip):
        return []
    reversed_ip = ".".join(reversed(ip.split(".")))
    hits: List[Hit] = []
    for zone, label in DNSBL_ZONES:
        values = await doh_query(session, f"{reversed_ip}.{zone}", "A",
                                 limiter)
        reason = dnsbl_reason(values)
        if not reason:
            continue
        if not zone.startswith("zen."):
            reason = "listed"
        hit = Hit("dnsbl", "reputation", label,
                  detail=f"listed on {label} ({reason})",
                  url="https://check.spamhaus.org/", confidence=80,
                  extra={"zone": zone, "label": label,
                         "codes": values, "reason": reason})
        await stream.emit(hit)
        hits.append(hit)
    return hits


# --------------------------------------------------------------------------
# identity: real name, location, email, phone and links
# --------------------------------------------------------------------------


_TAG_RE = re.compile(r"<[^>]+>")
PHONE_EXTRACT_RE = re.compile(
    r"(?<![\w.])(\+?\d[\d\s().-]{6,17}\d)(?![\w.])")

IDENTITY_NAME_KEYS = ("name", "display_name", "full_name", "realname",
                      "real_name", "global_name")
IDENTITY_WEIGHTS = {
    "keybase": 3, "keybase-proof": 2, "github": 3, "github-gpg": 3,
    "security-txt": 2, "urlscan": 2, "urlscan-ip": 2, "telegram-site": 3,
    "telegram-contact": 2, "telegram-search": 3,
    "hn-mention": 1, "kick": 3, "minecraft": 3,
    "bitcoin-peer": 2, "ethereum-peer": 2, "email-pivot": 2,
    "discord-pivot": 2, "discord-history": 2, "discord-guild": 2,
    "discord-user": 3, "discord-lookup": 3, "discord-profile": 3,
    "github-commits": 3, "github-email": 3, "github-name": 2, "riot": 2,
    "steam": 3, "steam-pivot": 3, "codeberg": 2,
    "gitlab": 2, "dockerhub": 2, "chesscom": 2, "spotify": 2,
    "spotify-pivot": 2, "tiktok": 2, "mastodon": 2, "youtube": 2,
    "instagram": 2, "twitter": 2, "facebook": 2,
    "gravatar": 3, "emailrep": 3, "telegram": 2, "bluesky": 1,
    "hackernews": 1, "stackoverflow": 1, "roblox": 1, "roblox-pivot": 1,
    "lichess": 1, "reddit": 1, "pypi": 1, "npm": 1, "discord": 2,
    "devto": 3, "codeforces": 3, "leetcode": 3, "huggingface": 3,
    "crates": 2, "twitch": 2, "duolingo": 2, "threads": 2,
    "soundcloud": 3, "snapchat": 3, "openpgp": 3, "gitea": 3,
    "codewars": 2, "mixcloud": 3, "liberapay": 3,
    "pgp-keyserver": 3, "proton-pgp": 3, "orcid": 3,
    "duolingo-email": 3, "roblox-history": 1,
    "bio-link": 3, "guns.lol": 3, "solo.to": 3, "web-profile": 1,
    "geo-consensus": 3, "ipapi.co": 1, "geojs": 1,
}
IDENTITY_PRIORITY = {
    "security-txt": 3, "telegram-site": 3, "urlscan": 2, "kick": 3,
    "minecraft": 3,
    "github": 5, "github-gpg": 5, "github-commits": 5,
    "github-email": 5, "github-name": 2, "riot": 2, "gravatar": 5,
    "keybase": 4, "gitlab": 4, "codeberg": 4, "github-social": 3,
    "emailrep": 3, "mastodon": 3, "dockerhub": 3, "chesscom": 3,
    "spotify": 2, "spotify-pivot": 2, "tiktok": 2, "youtube": 2,
    "instagram": 2, "twitter": 2, "facebook": 2,
    "discord": 2, "discord-history": 2, "discord-guild": 2,
    "discord-user": 3, "discord-lookup": 4, "discord-profile": 4,
    "steam": 1, "steam-pivot": 1,
    "roblox": 1,
    "roblox-pivot": 1, "telegram": 2, "telegram-search": 3,
    "reddit": 1, "hackernews": 1,
    "stackoverflow": 1, "lichess": 1, "npm": 1, "pypi": 1, "bluesky": 1,
    "devto": 4, "codeforces": 3, "leetcode": 3, "huggingface": 3,
    "gitea": 4, "codewars": 3, "mixcloud": 4, "liberapay": 4,
    "crates": 2, "twitch": 2, "duolingo": 2, "threads": 3,
    "soundcloud": 3, "snapchat": 2, "openpgp": 4,
    "pgp-keyserver": 4, "proton-pgp": 4, "orcid": 4,
    "duolingo-email": 3, "roblox-history": 1,
    "bio-link": 3, "guns.lol": 3, "solo.to": 3, "web-profile": 1,
    "geo-consensus": 5, "ipapi.co": 1, "geojs": 1,
}
IDENTITY_SKIP = {"unknown", "none", "null", "n/a", "na", "private",
                 "hidden", "not set", "unnamed organization", "profile",
                 "user", "member", "guest", "admin", "moderator",
                 "owner", "staff", "official", "channel", "account",
                 "anonymous", "anon", "deleted", "undefined", "test",
                 "home", "search", "login", "signin", "signup",
                 "github", "steam", "discord", "twitter", "instagram",
                 "facebook", "tiktok", "youtube", "spotify"}
IDENTITY_EMAIL_SKIP = ("noreply", "no-reply", "example.com", "example.org",
                       "example.net", "@localhost", "sentry.io",
                       "users.noreply", "your@", "name@", "email@",
                       "test@", "user@example", "@2x.", "@3x.",
                       "@mastodon.social", "@mastodon.online",
                       "@fosstodon.org", "@hachyderm.io",
                       "@infosec.exchange", "@mstdn.social",
                       "@mas.to", "@mastodon.world", "@bsky.social")
IDENTITY_EMAIL_SKIP_TLDS = {"png", "jpg", "jpeg", "gif", "webp", "svg",
                            "ico", "bmp", "js", "css", "woff", "woff2",
                            "ttf", "pdf", "exe", "zip", "mp4", "mp3",
                            "json", "html", "htm", "php", "txt", "xml"}
IDENTITY_EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9]"
    r"(?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
IDENTITY_LOCATION_SKIP = {"worldwide", "world", "earth", "internet",
                          "everywhere", "somewhere", "nowhere", "unknown",
                          "not set", "private", "hidden", "home", "remote",
                          "online", "none", "null", "n/a", "na", "global",
                          "cyberspace", "the world", "the internet",
                          "discord", "github", "steam", "roblox"}
IDENTITY_TIER_RANK = {"target": 3, "linked": 2, "handle": 1}
IDENTITY_LINK_SKIP_PARTS = ("/share", "/sharer", "/intent/", "/pin/create",
                            "utm_", "gravatar.com/avatar", "/avatars/",
                            "profile_images", "pbs.twimg.com", "twimg.com",
                            "cdn.discordapp.com", "yt3.ggpht.com",
                            "s.gravatar.com", "fbcdn.net", "googleusercontent",
                            "steamstatic.com/economy", "economy/emoticon",
                            "/emoticons/", "steamcommunity.com/tradeoffer",
                            "/tradeoffer/")
IDENTITY_LINK_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp",
                          ".svg", ".ico", ".bmp", ".mp4", ".webm", ".css",
                          ".js", ".woff", ".woff2", ".pdf", ".zip")


def strip_tags(value: Any) -> str:
    """Plain text from a small HTML fragment."""
    text = _TAG_RE.sub(" ", str(value or ""))
    return " ".join(html.unescape(text).split())


def extract_phones(text: str) -> List[str]:
    """Conservative phone numbers: 9+ digits, or 7+ with an explicit +."""
    out: List[str] = []
    for match in PHONE_EXTRACT_RE.finditer(str(text or "")):
        raw = match.group(1).strip()
        # Do not glue an IP address or a decimal onto the next number.
        if IPV4_RE.search(raw):
            continue
        if re.fullmatch(r"\d+\.\d{4,}", raw.replace(" ", "")):
            continue
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", raw):
            try:
                ipaddress.ip_address(raw)
                continue
            except ValueError:
                pass
        digits = re.sub(r"\D", "", raw)
        if not digits:
            continue
        formatted = any(ch in raw for ch in " -().")
        if raw.startswith("+"):
            if not 8 <= len(digits) <= 15:
                continue
        elif not 9 <= len(digits) <= 15:
            continue
        elif not formatted:
            # Bare digits are ids, ratings or dates, not phone numbers.
            continue
        value = ("+" if raw.startswith("+") else "") + digits
        if value not in out:
            out.append(value)
    return out[:5]


def ssh_fingerprint(line: str) -> str:
    """SHA256 fingerprint of a public key line, the same form ssh-keygen -l."""
    parts = str(line or "").split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        return ""
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except B64_ERRORS:
        return ""
    if not blob:
        return ""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


async def github_identity(session, username, stream, limiter=None):
    """Real identity data GitHub publishes: social links, GPG emails,
    SSH keys and the author name/email inside public commits."""
    hits: List[Hit] = []
    gh_headers = {**HEADERS, "Accept": "application/vnd.github+json"}
    token = api_key("github")
    if token:
        gh_headers["Authorization"] = f"Bearer {token}"
    base = "https://api.github.com/users/" + quote(username, safe="")

    social = await _json_page(session, base + "/social_accounts",
                              headers=gh_headers, limiter=limiter)
    links: List[str] = []
    if isinstance(social, list):
        for item in social[:10]:
            if isinstance(item, dict):
                url = str(item.get("url") or "").strip()
                if url.startswith("http") and url not in links:
                    links.append(url)
    if links:
        hit = Hit("github-social", "link", f"{len(links)} social accounts",
                  detail=", ".join(links[:4]), confidence=88,
                  extra={"links": links})
        await stream.emit(hit)
        hits.append(hit)

    gpg = await _json_page(session, base + "/gpg_keys",
                           headers=gh_headers, limiter=limiter)
    gpg_emails: List[str] = []
    if isinstance(gpg, list):
        for key in gpg[:10]:
            if not isinstance(key, dict):
                continue
            for item in key.get("emails") or []:
                email = str((item or {}).get("email") or "").strip().lower()
                if email and "@" in email and email not in gpg_emails:
                    gpg_emails.append(email)
    for email in gpg_emails[:5]:
        hit = Hit("github-gpg", "identity", email,
                  detail="email on a public GPG key",
                  url=f"https://github.com/{username}", confidence=92,
                  extra={"email": email})
        await stream.emit(hit)
        hits.append(hit)

    page = await fetch_page(
        session, "GET",
        f"https://github.com/{quote(username, safe='')}.keys",
        limiter=limiter, timeout=15)
    if not page.error and page.status == 200:
        keys: List[str] = []
        for line in (page.body or "").splitlines():
            fingerprint = ssh_fingerprint(line)
            if fingerprint and fingerprint not in keys:
                keys.append(fingerprint)
        if keys:
            hit = Hit("github-ssh", "identity",
                      f"{len(keys)} public SSH keys",
                      detail=", ".join(keys[:3]),
                      url=f"https://github.com/{username}.keys",
                      confidence=90, extra={"ssh_keys": keys[:10]})
            await stream.emit(hit)
            hits.append(hit)

    events = await _json_page(
        session, base + "/events/public", params={"per_page": 100},
        headers=gh_headers, limiter=limiter)
    pairs: List[Tuple[str, str]] = []
    if isinstance(events, list):
        for event in events[:100]:
            payload = (event or {}).get("payload") or {}
            for commit in (payload.get("commits") or [])[:20]:
                author = (commit or {}).get("author") or {}
                email = str(author.get("email") or "").strip().lower()
                name = str(author.get("name") or "").strip()
                if "@" not in email:
                    continue
                if email.endswith("@users.noreply.github.com"):
                    continue
                if (email, name) not in pairs:
                    pairs.append((email, name))
    remaining = await github_budget(session, gh_headers, limiter)
    repos = None
    if remaining >= 12:
        repos = await _json_page(
            session, base + "/repos",
            params={"sort": "pushed", "per_page": 6, "type": "owner"},
            headers=gh_headers, limiter=limiter)
    if isinstance(repos, list):
        seen_emails = {email for email, _ in pairs}
        for repo in repos[:4]:
            if not isinstance(repo, dict) or repo.get("fork"):
                continue
            name = str(repo.get("name") or "")
            owner = str((repo.get("owner") or {}).get("login") or "")
            if not name or not owner:
                continue
            commits = await _json_page(
                session, f"https://api.github.com/repos/{owner}/{name}/commits",
                params={"author": username, "per_page": 20},
                headers=gh_headers, limiter=limiter)
            if not isinstance(commits, list):
                continue
            for item in commits[:20]:
                author = ((item or {}).get("commit") or {}).get("author") or {}
                email = str(author.get("email") or "").strip().lower()
                author_name = str(author.get("name") or "").strip()
                if "@" not in email or email in seen_emails:
                    continue
                if email.endswith("@users.noreply.github.com"):
                    continue
                if "[bot]" in email or author_name.endswith("[bot]"):
                    continue
                seen_emails.add(email)
                pairs.append((email, author_name))
                if len(pairs) >= 8:
                    break
            if len(pairs) >= 8:
                break

    for email, name in pairs[:6]:
        detail = "author email in public commits"
        if name and not name.endswith("[bot]"):
            detail += f"  name={name}"
        hit = Hit("github-commits", "identity", email, detail=detail,
                  url=f"https://github.com/{username}", confidence=92,
                  extra={"email": email, "name": name})
        await stream.emit(hit)
        hits.append(hit)
    return hits


async def mastodon_profile(session, username, stream, limiter=None):
    """Display name, bio and profile fields (location, links) of a Mastodon
    account, from the public API of two large instances."""
    hits: List[Hit] = []
    for instance in ("mastodon.social", "mastodon.online", "fosstodon.org",
                     "hachyderm.io", "infosec.exchange"):
        account = await _json_page(
            session, f"https://{instance}/api/v1/accounts/lookup",
            params={"acct": username}, limiter=limiter)
        if not isinstance(account, dict) or not account.get("id"):
            continue
        display = str(account.get("display_name") or "").strip()
        note = strip_tags(account.get("note") or "")
        location = ""
        links: List[str] = []
        for item in account.get("fields") or []:
            if not isinstance(item, dict):
                continue
            label = str(item.get("name") or "").strip().lower()
            value = strip_tags(item.get("value") or "")
            if not value:
                continue
            for url in re.findall(r"https?://[^\s<>\"']+", value):
                host = urlparse(url).netloc
                if "." in host and url not in links:
                    links.append(url)
            if any(word in label for word in ("location", "where", "based",
                                              "city", "country")) and not location:
                location = value[:60]
        parts = []
        if display:
            parts.append(f"name={display}")
        if location:
            parts.append(f"location={location}")
        if note:
            parts.append(f"bio={note[:80]}")
        if links:
            parts.append(f"links={len(links)}")
        hit = Hit("mastodon", "identity", display or f"@{username}@{instance}",
                  detail="  ".join(parts) or "profile",
                  url=str(account.get("url") or f"https://{instance}/@{username}"),
                  confidence=88,
                  extra={"name": display, "bio": note, "location": location,
                         "links": links, "instance": instance})
        await stream.emit(hit)
        hits.append(hit)
        break
    return hits


async def identity_pass(session, username, stream, limiter=None):
    """Every source that can return a real name, location or contact."""
    jobs = [
        github_full(session, username, stream, limiter),
        github_identity(session, username, stream, limiter),
        mastodon_profile(session, username, stream, limiter),
        keybase_proofs(session, username, stream),
        steam_vanity(session, username, stream, limiter),
        lichess_full(session, username, stream, limiter),
        chesscom_full(session, username, stream, limiter),
        npm_full(session, username, stream, limiter),
        pypi_full(session, username, stream, limiter),
        roblox_username(session, username, stream, limiter),
        devto_full(session, username, stream, limiter),
        codeforces_full(session, username, stream, limiter),
        leetcode_full(session, username, stream, limiter),
        huggingface_full(session, username, stream, limiter),
        crates_full(session, username, stream, limiter),
        twitch_full(session, username, stream, limiter),
        instagram_lookup(session, username, stream, limiter),
        twitter_lookup(session, username, stream, limiter),
        facebook_lookup(session, username, stream, limiter),
        duolingo_full(session, username, stream, limiter),
        threads_full(session, username, stream, limiter),
        soundcloud_full(session, username, stream, limiter),
        snapchat_full(session, username, stream, limiter),
        codeberg_full(session, username, stream, limiter),
        gitlab_full(session, username, stream, limiter),
        dockerhub_full(session, username, stream, limiter),
        gitea_full(session, username, stream, limiter),
        codewars_full(session, username, stream, limiter),
        mixcloud_full(session, username, stream, limiter),
        liberapay_full(session, username, stream, limiter),
        youtube_about(session, username, stream),
        hackernews_full(session, username, stream, limiter),
        stackexchange_full(session, username, stream, limiter),
        telegram_full(session, username, stream, limiter),
        telegram_search(session, username, stream, limiter),
        discord_username_lookup(session, username, stream, limiter),
        bio_hub_check(session, username, stream, limiter),
        tiktok_lookup(session, username, stream, limiter),
        kick_profile(session, username, stream, limiter),
        minecraft_profile(session, username, stream, limiter),
        bluesky(session, username, stream, limiter),
        reddit_full(session, username, stream, limiter),
        username_leaks(session, username, stream),
    ]
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def identity_pass_email(session, email, stream, limiter=None):
    """Name, linked accounts and exposure for an email address."""
    jobs = [
        email_full(session, email, stream, limiter),
        telegram_search(session, email, stream, limiter),
        mail_exchanger_ips(session, email, stream, limiter),
        github_email_search(session, email, stream, limiter),
        emailrep_check(session, email, stream, limiter),
        gravatar_check(session, email, stream, limiter),
        hn_mentions(session, email, stream, limiter),
        openpgp_check(session, email, stream, limiter),
        xposedornot(session, email, stream),
        leakcheck(session, email, stream),
        hudson_rock(session, email, stream),
        hibp_check(session, email, stream),
        hibp_pastes(session, email, stream),
        hibp_stealer_domains(session, email, stream),
    ]
    hits: List[Hit] = []
    for result in await asyncio.gather(*jobs, return_exceptions=True):
        if isinstance(result, list):
            hits.extend(item for item in result if isinstance(item, Hit))
    return hits


async def identity_lookup(session, target, stream, limiter=None):
    if EMAIL_RE.fullmatch(target):
        return await identity_pass_email(session, target, stream, limiter)
    if PHONE_RE.fullmatch(target):
        return await phone_lookup(session, target, stream, limiter)
    return await identity_pass(session, target, stream, limiter)


def _identity_clean(value: Any, handle: str = "") -> str:
    """A short human value, or empty. Rejects handles, URLs and placeholders."""
    text = " ".join(str(value or "").split()).strip(" ,;|·-")
    text = text.lstrip("@").strip()
    if not 2 <= len(text) <= 80:
        return ""
    low = text.lower()
    if handle and low == handle.strip().lower():
        return ""
    if low in IDENTITY_SKIP:
        return ""
    if "://" in text or "/" in text or "\\" in text:
        return ""
    if not re.search(r"[^\W\d_]", text):
        return ""
    return text


def _identity_name(value: Any, handle: str = "") -> str:
    """A name or display handle. Handle-like names are kept and scored by
    similarity to the target handle, not thrown away."""
    text = _identity_clean(value, handle)
    if not text or "@" in text or "|" in text:
        return ""
    tokens = text.split()
    if len(tokens) > 6:
        return ""
    if any(token.lower().strip(".,'") in IDENTITY_SKIP for token in tokens):
        return ""
    if any(token.lower().startswith("www.") for token in tokens):
        return ""
    if len(re.findall(r"[^\W\d_]", text)) < 2:
        return ""
    if re.search(r"(.)\1{6,}", text):
        return ""
    return text


def _handle_like(value: str) -> bool:
    """True for one-token handles such as larppaanchessia1234 or mattis_99."""
    text = str(value or "").strip().lstrip("@")
    if not text or " " in text:
        return False
    return bool(re.search(r"[\d_]", text) or text.islower())


def _handle_similarity(handle: str, value: str) -> float:
    """How close two handles are, 0..1. The same stem with other trailing
    digits is a close match: larppaanchessia124 ~ larppaanchessia1234."""
    def norm(text: str) -> str:
        return re.sub(r"[^a-z0-9]", "", str(text or "").lower())

    left, right = norm(handle), norm(value)
    if not left or not right:
        return 0.0
    if left == right:
        return 1.0
    if len(left) < 4 or len(right) < 4:
        return 0.0
    score = difflib.SequenceMatcher(None, left, right).ratio()
    stem_left = re.sub(r"\d+$", "", left)
    stem_right = re.sub(r"\d+$", "", right)
    if stem_left and stem_left == stem_right and len(stem_left) >= 4:
        # Same name stem, only the number tail differs.
        score = max(score, 0.92)
    return round(score, 3)


def _identity_location(value: Any, handle: str = "") -> str:
    """A short place name, not a slogan, URL or server field."""
    text = _identity_clean(value, handle)
    if not text or "@" in text:
        return ""
    if len(text) > 64 or len(text.split()) > 5:
        return ""
    low = text.lower()
    if low in IDENTITY_LOCATION_SKIP:
        return ""
    if re.search(r"(?:https?|www\.|\.(?:com|net|org|io|dev|me)\b)", low):
        return ""
    if re.fullmatch(r"[\d\s.,+-]+", text):
        return ""
    return text


def _identity_emails(hit: Hit) -> List[str]:
    extra = hit.extra or {}
    found: List[str] = []
    for key in ("email", "emails", "commit_emails", "post_emails",
                "public_email", "contact_email", "business_email",
                "email_address", "verified_email"):
        value = extra.get(key)
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, list):
            found.extend(v for v in value if isinstance(v, str))
    text = " ".join((hit.detail or "", str(extra.get("bio") or ""),
                     str(extra.get("note") or ""),
                     str(extra.get("description") or ""),
                     str(extra.get("contact") or "")))
    found.extend(extract_emails(text))
    out: List[str] = []
    for email in found:
        email = email.strip().strip(".,;:()[]<>\"'").lower()
        if not 6 <= len(email) <= 80:
            continue
        if not IDENTITY_EMAIL_RE.fullmatch(email):
            continue
        local, _, domain = email.partition("@")
        if local.startswith(".") or local.endswith(".") or ".." in local:
            continue
        if domain.rsplit(".", 1)[-1] in IDENTITY_EMAIL_SKIP_TLDS:
            continue
        if any(skip in email for skip in IDENTITY_EMAIL_SKIP):
            continue
        role = local.split("+", 1)[0]
        if role in IDENTITY_ROLE_EMAILS or any(
                role.startswith(prefix + "-")
                for prefix in IDENTITY_ROLE_EMAILS):
            continue
        if email not in out:
            out.append(email)
    return out


def _identity_links(hit: Hit) -> List[str]:
    extra = hit.extra or {}
    out: List[str] = []
    for key in ("links", "social", "proof_links"):
        value = extra.get(key)
        if isinstance(value, list):
            for item in value:
                if isinstance(item, str) and item.startswith("http"):
                    out.append(item)
    for key in ("blog", "website", "uri"):
        value = extra.get(key)
        if isinstance(value, str) and value.strip():
            value = value.strip()
            if "://" not in value:
                value = "https://" + value.lstrip("/")
            if value.startswith("http"):
                out.append(value)
    twitter = extra.get("twitter_username")
    if isinstance(twitter, str) and twitter.strip():
        out.append("https://x.com/" + twitter.strip().lstrip("@"))
    for key in ("bio", "note", "description"):
        for url in extract_bio_urls(str(extra.get(key) or "")):
            out.append(url)
    clean: List[str] = []
    for url in out:
        url = url.strip().rstrip(".,)")
        if not url.startswith("http") or url in clean:
            continue
        parsed = urlparse(url)
        host = (parsed.netloc or "").lower()
        if host.startswith("www."):
            host = host[4:]
        if "." not in host or " " in url or len(url) < 12:
            continue
        low = url.lower()
        if any(part in low for part in IDENTITY_LINK_SKIP_PARTS):
            continue
        if (parsed.path or "").lower().endswith(IDENTITY_LINK_SKIP_EXT):
            continue
        clean.append(url)
    return clean[:10]


def _identity_bio(hit: Hit) -> str:
    extra = hit.extra or {}
    text = str(extra.get("bio") or extra.get("description") or "")
    text = " ".join(text.split())
    if len(text) < 6 or len(text) > 240:
        return ""
    low = text.lower()
    if low in ("profile", "profile exists", "same"):
        return ""
    for junk in ("is on snapchat", "on snapchat", "user profile of",
                 "profile exists", "live on kick", "github gist",
                 "codechef user profile", "is now on keybase",
                 "join over", "follow their code", "number one paste tool",
                 "streams live on twitch", "enable cookies", "enable javascript",
                 "we use cookies", "privacy policy", "terms of service",
                 "all rights reserved", "sign in to view", "log in to view",
                 "loading…", "loading...", "soundcloud is an audio platform",
                 "share the sounds you create", "twitch is the world",
                 "spotify is a digital music", "github is where people build",
                 "official youtube channel", "the world's music",
                 "stream and download"):
        if junk in low:
            return ""
    if len(re.sub(r"https?://\S+", "", text).strip(" -–—|,.")) < 6:
        return ""
    return text


def _identity_phones(hit: Hit) -> List[str]:
    extra = hit.extra or {}
    out: List[str] = []
    for key in ("phone", "phones", "phone_number", "phone_numbers",
                "telephone", "telephones", "mobile", "msisdn", "e164"):
        value = extra.get(key)
        for row in value if isinstance(value, list) else [value]:
            if isinstance(row, str) and row.strip():
                for number in extract_phones(row):
                    if number not in out:
                        out.append(number)
    # Only a number with a country code is a person's number in free text.
    text = " ".join((str(extra.get("bio") or ""),
                     str(extra.get("note") or ""),
                     str(extra.get("description") or ""),
                     str(extra.get("contact") or "")))
    for row in extract_phones(text):
        if row.startswith("+") and row not in out:
            out.append(row)
    for row in extract_phones(str(hit.detail or "")):
        if row.startswith("+") and row not in out:
            out.append(row)
    if hit.source == "phone" and hit.kind == "number":
        for row in extract_phones(str(hit.title or "")):
            if row.startswith("+") and row not in out:
                out.append(row)
    return out[:5]


def _identity_ips(hit: Hit, cdn_ips: Optional[set] = None) -> List[str]:
    """Public IP addresses published in a person-related hit."""
    extra = hit.extra if isinstance(hit.extra, dict) else {}
    if (not extra or extra.get("cdn") or extra.get("edge_network")
            or extra.get("origin_hidden")
            or extra.get("location_is_datacenter")
            or extra.get("infra") or extra.get("third_party")
            or extra.get("unconfirmed")):
        return []
    skip = cdn_ips or set()
    raw_values: List[Any] = []
    for key in ("ip", "ips", "ip_address", "ipaddress", "client_ip",
                "victim_ip"):
        value = extra.get(key)
        if isinstance(value, list):
            raw_values.extend(value)
        elif isinstance(value, str):
            raw_values.append(value)
    text = " ".join((hit.title or "", hit.detail or "",
                     str(extra.get("bio") or ""),
                     str(extra.get("note") or ""),
                     str(extra.get("description") or "")))
    raw_values.extend(extract_ips(text)[:3])
    out: List[str] = []
    for value in raw_values:
        raw = str(value or "").strip()
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if not address.is_global:
            continue
        ip = str(address)
        if ip in skip or _is_edge_ip(ip):
            continue
        if ip not in out:
            out.append(ip)
    return out[:5]


def _identity_target_label(case: Case) -> str:
    target = str(case.target or "").strip()
    kind = str(case.target_type or "").strip()
    if kind and target:
        return f"{kind} {target}"
    return kind or target


def _identity_hit_scope(case: Case, hit: Hit) -> str:
    """target = the target's own record. linked = reached by a real
    identifier. handle = same handle or name, not proof."""
    extra = hit.extra or {}
    if hit.source in IDENTITY_RELATED_SOURCES or extra.get("related"):
        return "related"
    scope = str(hit.scope or "").strip().lower()
    if scope in IDENTITY_TIER_RANK:
        return scope
    if hit.via:
        target = str(case.target or "").strip().lower()
        values = []
        for part in str(hit.via).split("→"):
            part = part.strip()
            values.append((part.split(" ", 1)[1] if " " in part
                           else part).strip().lower())
        if len(values) > 1 or (target and target not in values):
            return "linked"
    if case.target_type == "username":
        return "handle"
    return "target"


def _identity_chain(case: Case, hit: Hit) -> str:
    """The full path from the target to the source of one hit."""
    target = str(case.target or "").strip()
    target_label = _identity_target_label(case)
    via = str(hit.via or "").strip()
    if via:
        values = []
        for part in via.split("→"):
            part = part.strip()
            values.append((part.split(" ", 1)[1] if " " in part
                           else part).strip().lower())
        if target_label and target and target.lower() not in values:
            via = f"{target_label} → {via}"
    else:
        via = target_label
    return f"{via} → {hit.source}" if via else hit.source


CANDIDATE_KINDS = ("enriched", "identity", "social")


def _candidate_profile_hits(case: Case) -> List[Hit]:
    """Same-handle profile hits that are only leads, never proof."""
    out: List[Hit] = []
    seen = set()
    for hit in case.hits:
        if not isinstance(hit, Hit):
            continue
        if _identity_hit_scope(case, hit) != "handle":
            continue
        if hit.source in IDENTITY_TECH_SOURCES \
                or hit.source in IDENTITY_RELATED_SOURCES:
            continue
        kind = str(hit.kind or "")
        if not (kind.startswith("profile") or kind in CANDIDATE_KINDS):
            continue
        if hit.source.endswith(("-alias", "-proof", "-comment", "-group",
                                "-friend", "-friend-contact", "-risk",
                                "-audit", "-link")):
            continue
        key = (hit.source, str(hit.title or "").casefold())
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
        if len(out) >= 8:
            break
    return out


def _identity_certain_facts(case: Case) -> dict:
    """Facts that the target or a verified link already proved."""
    facts = {"names": set(), "handles": set(), "bios": set(),
             "locations": set(), "emails": set(), "links": set(),
             "avatars": set(), "steam": set(), "roblox": set(),
             "discord": set()}
    for hit in case.hits:
        if not isinstance(hit, Hit):
            continue
        if _identity_hit_scope(case, hit) not in ("target", "linked"):
            continue
        if _hit_is_lead(hit) or hit.source in IDENTITY_RELATED_SOURCES:
            continue
        extra = hit.extra if isinstance(hit.extra, dict) else {}
        for key in ("global_name", "display_name", "full_name", "realname",
                    "real_name", "name"):
            value = _identity_name(extra.get(key), case.target)
            if value:
                facts["names"].add(value.casefold())
        for key in ("username", "login"):
            value = _clean_handle(extra.get(key))
            if value:
                facts["handles"].add(value.casefold())
        bio = _identity_bio(hit)
        if bio:
            facts["bios"].add(bio)
        location = _identity_location(extra.get("location"), case.target)
        if location:
            facts["locations"].add(location.casefold())
        for email in _identity_emails(hit):
            facts["emails"].add(email.casefold())
        for link in _identity_links(hit):
            facts["links"].add(_pivot_seen_key("url", link))
            steam = _steam_from_url(link)
            if steam:
                facts["steam"].add(steam.lower())
            roblox = _roblox_from_url(link)
            if roblox:
                facts["roblox"].add(roblox.lower())
            discord = _discord_from_url(link)
            if discord:
                facts["discord"].add(discord.lower())
        avatar = str(extra.get("avatar_hash") or "")
        if avatar:
            facts["avatars"].add(avatar)
        for key in ("steam_id", "steamid"):
            value = str(extra.get(key) or "").strip().lower()
            if value:
                facts["steam"].add(value)
        for key in ("roblox_id", "roblox_user_id"):
            value = str(extra.get(key) or "").strip().lower()
            if value:
                facts["roblox"].add(value)
        for key in ("discord_id", "discord_user_id"):
            value = str(extra.get(key) or "").strip().lower()
            if value:
                facts["discord"].add(value)
        ctype = str(extra.get("type") or "").lower()
        if ctype in ("steam", "roblox"):
            value = str(extra.get("id") or "").strip().lower()
            if value:
                facts[ctype].add(value)
        if hit.source in ("discord-profile", "discord-lookup"):
            did = str(extra.get("id") or case.target or "").strip().lower()
            if SNOWFLAKE_RE.fullmatch(did):
                facts["discord"].add(did)
    return facts


def _candidate_compare(case: Case, hit: Hit, facts: dict) -> dict:
    """Compare a lead profile with the target's confirmed facts."""
    extra = hit.extra if isinstance(hit.extra, dict) else {}
    signals: List[str] = []
    conflicts: List[str] = []
    avatar = str(extra.get("avatar_hash") or "")
    if avatar and avatar in facts["avatars"]:
        signals.append("same avatar")
    for email in _identity_emails(hit):
        if email.casefold() in facts["emails"]:
            signals.append("same email")
            break
    for link in _identity_links(hit):
        if _pivot_seen_key("url", link) in facts["links"]:
            signals.append("same linked profile")
            break
    for key in ("global_name", "display_name", "name", "full_name",
                "realname", "real_name"):
        value = _identity_name(extra.get(key), case.target)
        if value and value.casefold() in facts["names"]:
            signals.append("same display name")
            break
    location = _identity_location(extra.get("location"), case.target)
    if location and location.casefold() in facts["locations"]:
        signals.append("same location")
    bio = _identity_bio(hit)
    if bio and facts["bios"] and len(_cluster_tokens(bio)) >= 4:
        tokens = _cluster_tokens(bio)
        for other in facts["bios"]:
            other_tokens = _cluster_tokens(other)
            if len(other_tokens) >= 4 and _jaccard(tokens, other_tokens) >= 0.6:
                signals.append("similar bio")
                break
    links = _identity_links(hit)
    candidate_steam = set()
    for key in ("steam_id", "steamid"):
        value = str(extra.get(key) or "").strip().lower()
        if value:
            candidate_steam.add(value)
    for link in links:
        value = _steam_from_url(link)
        if value:
            candidate_steam.add(value.lower())
    if candidate_steam:
        if facts["steam"] & candidate_steam:
            signals.append("same Steam account")
        elif facts["steam"]:
            conflicts.append("different Steam account than the connection")
    candidate_roblox = set()
    for key in ("roblox_id", "roblox_user_id"):
        value = str(extra.get(key) or "").strip().lower()
        if value:
            candidate_roblox.add(value)
    for link in links:
        value = _roblox_from_url(link)
        if value:
            candidate_roblox.add(value.lower())
    if candidate_roblox:
        if facts["roblox"] & candidate_roblox:
            signals.append("same Roblox account")
        elif facts["roblox"]:
            conflicts.append("different Roblox account than the connection")
    if conflicts:
        verdict = "different account"
    elif signals:
        verdict = "possible match"
    else:
        verdict = "same handle only"
    return {"source": hit.source, "title": str(hit.title or ""),
            "url": str(hit.url or ""),
            "confidence": int(hit.confidence or 0),
            "verdict": verdict, "signals": signals,
            "conflicts": conflicts}


def _identity_candidates(case: Case) -> List[dict]:
    """Lead profiles, each compared with what is already confirmed."""
    facts = _identity_certain_facts(case)
    rows = [_candidate_compare(case, hit, facts)
            for hit in _candidate_profile_hits(case)]
    order = {"different account": 0, "possible match": 1,
             "same handle only": 2}
    rows.sort(key=lambda row: (order.get(row["verdict"], 3),
                               row["source"], row["title"].lower()))
    return rows


def _infra_card(case: Case) -> dict:
    """Network and hosting facts for an IP or domain target.

    An IP address or domain is infrastructure, not a person. Its card lists
    the network, geo estimate, ports and DNS facts with their sources so a
    web page that shares the address is not shown as the owner.
    """
    if case.target_type not in ("ip", "domain"):
        return {}
    rows: List[dict] = []
    seen: set = set()

    def add(label: str, value: Any, source: str, limit: int = 120) -> None:
        if isinstance(value, (list, tuple, set)):
            value = ", ".join(str(item) for item in value
                              if item not in (None, ""))
        text = str(value or "").strip()
        if not text:
            return
        key = (label, text.casefold())
        if key in seen:
            return
        seen.add(key)
        rows.append({"label": label, "value": _clip(text, limit),
                     "source": source})

    target_low = str(case.target or "").strip().lower()
    for hit in case.hits or []:
        extra = hit.extra if isinstance(hit.extra, dict) else {}
        if not extra:
            continue
        own_title = str(hit.title or "").strip().lower()
        own_extra = str(extra.get("ip") or extra.get("domain")
                        or extra.get("host") or "").strip().lower()
        if own_title != target_low and own_extra != target_low:
            # A linked neighbour IP or subdomain is not this target.
            continue
        src = hit.source
        if case.target_type == "ip":
            groups = (
                ("asn", ("asn", "as_number")),
                ("network", ("network", "netname", "company", "as_name",
                             "asn_org", "org", "organization", "isp",
                             "owner", "handle")),
                ("range", ("range", "cidr", "prefix")),
                ("country", ("country",)),
                ("geo", ("location",)),
                ("ptr", ("ptr", "reverse", "reverse_dns", "hostname")),
                ("ports", ("ports",)),
                ("hostnames", ("hostnames",)),
                ("abuse", ("abuse",)),
                ("cdn", ("cdn", "edge_network")),
            )
        else:
            groups = (
                ("registrar", ("registrar", "registrar_name")),
                ("org", ("org", "organization", "registrant", "owner",
                         "company")),
                ("created", ("created", "creation_date", "registered")),
                ("expires", ("expires", "expiry", "expiration_date")),
                ("updated", ("updated",)),
                ("nameservers", ("nameservers", "NS", "ns",
                                 "name_servers")),
                ("ip", ("A", "AAAA", "ips", "ip", "addresses")),
                ("mx", ("MX", "mx", "mx_hosts")),
                ("txt", ("TXT", "txt")),
                ("cdn", ("cdn", "edge_network")),
            )
        for label, keys in groups:
            for key in keys:
                if extra.get(key):
                    add(label, extra.get(key), src)
                    break
    return {"type": case.target_type, "target": case.target,
            "rows": rows if CFG.all_hits else rows[:24]}


def build_identity(case: Case) -> dict:
    """Merge every hit into one identity card with a source path per value."""
    handle = (case.target or "").strip()
    handle_low = handle.lower()
    target_label = _identity_target_label(case)
    buckets: Dict[str, Dict[str, dict]] = {
        "names": {}, "locations": {}, "emails": {}, "phones": {},
        "ips": {}, "links": {}, "bios": {},
    }

    def add(bucket: str, value: str, source: str, weight: int,
            evidence: dict) -> None:
        key = value if bucket == "links" else value.casefold()
        own = bool(handle) and value.strip().lower() == handle_low
        entry = buckets[bucket].get(key)
        if entry is None:
            entry = {"value": value, "sources": [], "evidence": [],
                     "weight": 0, "priority": 1, "own": own, "tiers": []}
            buckets[bucket][key] = entry
        elif own:
            entry["own"] = True
        entry["priority"] = max(entry["priority"],
                                IDENTITY_PRIORITY.get(source, 1))
        if source not in entry["sources"]:
            entry["sources"].append(source)
            entry["weight"] += weight
        tier = evidence.get("tier") or "handle"
        if tier not in entry["tiers"]:
            entry["tiers"].append(tier)
        ekey = (evidence.get("source"), evidence.get("path"),
                evidence.get("url"))
        if not any((row.get("source"), row.get("path"), row.get("url"))
                   == ekey for row in entry["evidence"]):
            entry["evidence"].append(evidence)

    items = [hit for hit in case.hits if isinstance(hit, Hit)]
    has_geo_consensus = any(hit.source == "geo-consensus"
                            for hit in items)
    cdn_names: List[str] = []
    for hit in items:
        extra = hit.extra if isinstance(hit.extra, dict) else {}
        cdn = str(extra.get("cdn") or extra.get("edge_network") or "").strip()
        if cdn and cdn not in cdn_names:
            cdn_names.append(cdn)
    cdn_ips = _cdn_ips_from_hits(items)
    person_ips: set = set()
    if case.target_type != "ip":
        for probe in items:
            if _identity_hit_scope(case, probe) == "related":
                continue
            if probe.source in IDENTITY_TECH_SOURCES:
                continue
            for ip in _identity_ips(probe, cdn_ips):
                person_ips.add(ip)
    for hit in items:
        if isinstance(hit.extra, dict) and hit.extra.get("search_only"):
            # A public index result is a lead in the hits list, never a
            # value on the identity card.
            continue
        # A commenter, a friend, a group affiliate, a group or a server is
        # someone else or an organisation. Never put them on this card.
        scope = _identity_hit_scope(case, hit)
        if scope == "related":
            continue
        if case.target_type in ("ip", "domain") \
                and hit.source not in IDENTITY_TECH_SOURCES \
                and hit.source != "cdn":
            # A web page hosted on an address or domain is not the owner.
            continue
        extra = hit.extra if isinstance(hit.extra, dict) else {}
        allow_geo_ip = (
            case.target_type != "ip"
            and hit.source == "geo-consensus"
            and str(hit.title or "").strip() in person_ips
            and not (extra.get("cdn") or extra.get("edge_network")
                     or extra.get("origin_hidden")
                     or extra.get("location_is_datacenter")))
        if case.target_type != "ip" and hit.source in IDENTITY_TECH_SOURCES \
                and not allow_geo_ip:
            continue
        if case.target_type == "ip" and has_geo_consensus \
                and hit.source in IDENTITY_GEO_SOURCES \
                and hit.source != "geo-consensus":
            # One voted place, not five conflicting cities.
            continue
        if not extra:
            continue
        source = hit.source
        weight = IDENTITY_WEIGHTS.get(source, 1)
        via = str(hit.via or "").strip() or target_label
        evidence = {
            "source": source, "tier": scope,
            "path": _clip(_identity_chain(case, hit), 180),
            "via": _clip(via, 160), "url": str(hit.url or "")[:200],
            "detail": _clip(hit.detail or "", 100),
            "confidence": int(hit.confidence or 0),
        }

        def put(bucket: str, value: str) -> None:
            add(bucket, value, source, weight, dict(evidence))

        if case.target_type == "ip":
            raw_ip = str(hit.title or "").strip()
            try:
                if (raw_ip and ipaddress.ip_address(raw_ip)
                        == ipaddress.ip_address(handle)):
                    put("ips", raw_ip)
            except ValueError:
                pass
        elif source not in IDENTITY_TECH_SOURCES:
            for ip in _identity_ips(hit, cdn_ips):
                put("ips", ip)
        if allow_geo_ip:
            put("ips", str(hit.title or "").strip())
        for key in IDENTITY_NAME_KEYS:
            value = _identity_name(extra.get(key), handle)
            if value:
                put("names", value)
        location = ""
        if not (extra.get("cdn") or extra.get("edge_network")
                or extra.get("location_is_datacenter")):
            location = _identity_location(extra.get("location"), handle)
            if not location:
                parts = [_identity_location(extra.get(key), handle)
                         for key in ("city", "country")]
                location = ", ".join(part for part in parts if part)
        if location:
            put("locations", location)
        for email in _identity_emails(hit):
            put("emails", email)
        for phone in _identity_phones(hit):
            put("phones", phone)
        for link in _identity_links(hit):
            put("links", link)
        bio = _identity_bio(hit)
        if bio:
            put("bios", bio)
    if items:
        own_target = handle.strip()
        own_evidence = {"source": "target", "tier": "target",
                        "path": target_label, "via": target_label, "url": "",
                        "detail": "target", "confidence": 90}
        if (case.target_type == "email" and EMAIL_RE.fullmatch(own_target)
                and own_target.casefold() not in buckets["emails"]):
            add("emails", own_target, "target", 0, dict(own_evidence))
        if (case.target_type == "phone" and PHONE_RE.fullmatch(own_target)
                and own_target.casefold() not in buckets["phones"]):
            add("phones", own_target, "target", 0, dict(own_evidence))
        if case.target_type == "ip":
            try:
                own_ip = str(ipaddress.ip_address(own_target))
            except ValueError:
                own_ip = ""
            if own_ip and own_ip.casefold() not in buckets["ips"]:
                add("ips", own_ip, "target", 0, dict(own_evidence))

    def tier_of(entry: dict) -> str:
        return max(entry.get("tiers") or ["handle"],
                   key=lambda tier: IDENTITY_TIER_RANK.get(tier, 0))

    def rank(name: str, base: int, per: int, cap: int) -> List[dict]:
        rows = []
        for entry in buckets[name].values():
            tier = tier_of(entry)
            confidence = min(cap, base + per * (len(entry["sources"]) - 1)
                             + min(3, entry["weight"]) * 4
                             + 6 * (entry["priority"] - 1)
                             + {"target": 6, "linked": 3}.get(tier, 0))
            if entry.get("own"):
                # The value is the target itself, not a shared handle.
                confidence = max(confidence, 90)
            evidence = sorted(
                entry["evidence"],
                key=lambda row: (-IDENTITY_TIER_RANK.get(row["tier"], 0),
                                 -row.get("confidence", 0),
                                 row.get("source", "")))
            rows.append({"value": entry["value"],
                         "sources": entry["sources"],
                         "priority": entry["priority"],
                         "own": bool(entry.get("own")),
                         "tier": tier,
                         "evidence": evidence,
                         "confidence": confidence})
        rows.sort(key=lambda row: (-IDENTITY_TIER_RANK.get(row["tier"], 0),
                                   -row["priority"], -len(row["sources"]),
                                   -row["confidence"], row["value"].lower()))
        return rows

    names = rank("names", 50, 15, 95)
    bios = rank("bios", 60, 10, 90)
    locations = rank("locations", 45, 12, 90)
    geo_cap = None
    if case.target_type == "ip":
        geo_hit = next((hit for hit in case.hits
                        if hit.source == "geo-consensus"), None)
        if geo_hit:
            geo_cap = int(geo_hit.confidence or 0)
    if geo_cap is not None:
        for row in locations:
            if "geo-consensus" in row["sources"]:
                row["confidence"] = min(row["confidence"], geo_cap)
    emails = rank("emails", 60, 12, 96)
    phones = rank("phones", 55, 10, 90)
    ips = rank("ips", 55, 10, 90)
    links = rank("links", 55, 10, 90)

    # A display name that is itself a handle is compared with the target
    # handle. A close match (often only the trailing digits differ) is an
    # 80% lead, not proof and not junk.
    for row in names:
        row["handle_similarity"] = 0.0
        if not _handle_like(row["value"]):
            continue
        similarity = _handle_similarity(handle, row["value"])
        row["handle_similarity"] = similarity
        if similarity >= 0.80 and not row["own"]:
            row["similar_handle"] = True
            row["confidence"] = min(89, max(row["confidence"], 80))
    names.sort(key=lambda row: (-IDENTITY_TIER_RANK.get(row["tier"], 0),
                                -row["priority"], -len(row["sources"]),
                                -row["confidence"], row["value"].lower()))

    def strong(row: dict) -> bool:
        if row.get("own") or row.get("tier") in ("target", "linked"):
            return True
        if row.get("similar_handle"):
            return True
        # A same-handle profile on another site is never proof, even when
        # its fields score high. Only a username target treats its grid
        # matches as the primary leads.
        return (case.target_type == "username"
                and row.get("confidence", 0) >= 70)

    score = 0
    for rows, points in ((names, 40), (locations, 15), (emails, 25),
                         (links, 10), (phones, 10), (ips, 10), (bios, 10)):
        if rows:
            score += points
    if names and names[0]["sources"] and len(names[0]["sources"]) > 1:
        score = min(97, score + 5)
    strong_names = [row["value"] for row in names
                    if row["priority"] >= 3 and strong(row)]
    distinct_names = {value.lower() for value in strong_names}
    conflicts: List[str] = []
    if len(distinct_names) >= 2:
        conflicts.append(
            f"{len(distinct_names)} different strong names: "
            + ", ".join(strong_names)[:120])
    if len(distinct_names) > 2:
        # Three firm, different names are three people or a nickname pile.
        # Say so with a lower score instead of selling one identity.
        score = min(score, 80)
    for label, rows in (("location", locations), ("email", emails)):
        firm = [row["value"] for row in rows
                if strong(row) and not row["own"]]
        if len(firm) > 2:
            conflicts.append(f"{len(firm)} different {label}s: "
                             + ", ".join(firm)[:120])
    all_rows = names + bios + locations + emails + phones + ips + links
    lead_count = sum(1 for row in all_rows if not strong(row))
    tier_counts = {"target": 0, "linked": 0, "handle": 0}
    for row in all_rows:
        tier_counts[row["tier"]] = tier_counts.get(row["tier"], 0) + 1
    verified = tier_counts["target"] + tier_counts["linked"]

    def top(rows: List[dict]) -> Optional[dict]:
        if not rows:
            return None
        for row in rows:
            if strong(row):
                return row
        return rows[0]

    picked = [row for row in (top(names), top(locations), top(emails))
              if row]
    summary_bits = [row["value"] for row in picked]
    if picked and not any(strong(row) for row in picked):
        summary = "same handle, not proof: " + " · ".join(summary_bits)
    elif summary_bits:
        summary = " · ".join(summary_bits)
        if any(not strong(row) for row in picked):
            summary += " · lead only"
    else:
        summary = ""
    verdict_bits = []
    similar_count = sum(1 for row in names if row.get("similar_handle"))
    same_handle_count = tier_counts["handle"] - similar_count
    if tier_counts["target"]:
        verdict_bits.append(f"{tier_counts['target']} target value(s)")
    if tier_counts["linked"]:
        verdict_bits.append(f"{tier_counts['linked']} linked value(s)")
    if similar_count:
        verdict_bits.append(
            f"{similar_count} similar-handle value(s) (about 80% match)")
    if same_handle_count:
        verdict_bits.append(f"{same_handle_count} same-handle value(s)")
    if lead_count:
        verdict_bits.append(f"{lead_count} weak lead(s)")
    verdict = ", ".join(verdict_bits) or "no public identity fields"
    if conflicts:
        verdict += "; " + "; ".join(conflicts)
    if not verified and tier_counts["handle"]:
        verdict += ("; similar handle, not proof" if similar_count
                    else "; same handle only, not proof")
    cdn_note = ""
    if cdn_names:
        cdn_text = ", ".join(cdn_names)
        cdn_note = (f"{cdn_text} CDN edge: shared proxy address, not the "
                    "user's IP; DNS does not show the origin")
        if summary:
            summary += " · " + cdn_note
        else:
            summary = cdn_note
        verdict += "; " + cdn_note
    geo_note = ""
    if case.target_type == "ip":
        geo_hit = next((hit for hit in case.hits
                        if hit.source == "geo-consensus"), None)
        if geo_hit:
            if (geo_hit.extra or {}).get("cdn"):
                cdn = (geo_hit.extra or {}).get("cdn")
                geo_note = (f"{cdn} CDN edge: shared proxy address; "
                            "no user location claimed")
            else:
                geo_note = ("IP geolocation is a network estimate, not a "
                            "street address")
                if (geo_hit.extra or {}).get("city_uncertain"):
                    geo_note += " · providers disagree on the city"
                elif (geo_hit.extra or {}).get("city_unconfirmed"):
                    geo_note += (" · only one provider named a city, "
                                 "so the city is hidden")
                if (geo_hit.extra or {}).get("exit_node"):
                    geo_note += " · proxy/VPN/hosting exit node"
                elif (geo_hit.extra or {}).get("hosting_network"):
                    geo_note += (" · hosting/datacenter network ("
                                 f"{geo_hit.extra['hosting_network']}), "
                                 "not a home address")
                verdict += "; " + geo_note
        elif cdn_names:
            geo_note = (f"{', '.join(cdn_names)} CDN edge: shared proxy "
                        "address, not the user's IP; no user location is "
                        "claimed")
    if case.target_type != "ip" and any(
            "geo-consensus" in row["sources"] for row in locations):
        geo_hit = next((hit for hit in items
                        if hit.source == "geo-consensus"), None)
        geo_extra = (geo_hit.extra or {}) if geo_hit else {}
        geo_note = "IP geolocation is a network estimate, not a street address"
        if geo_extra.get("city_uncertain"):
            geo_note += " · providers disagree on the city"
        elif geo_extra.get("city_unconfirmed"):
            geo_note += (" · only one provider named a city, "
                         "so the city is hidden")
        if geo_extra.get("exit_node"):
            geo_note += " · proxy/VPN/hosting exit node"
        elif geo_extra.get("hosting_network"):
            geo_note += (" · hosting/datacenter network ("
                         f"{geo_extra['hosting_network']}), "
                         "not a home address")
        verdict += "; " + geo_note
    return {
        "found": bool(names or bios or emails or locations or phones or ips
                      or links or cdn_names),
        "target": {"type": case.target_type, "value": case.target},
        "names": names, "bios": bios, "locations": locations,
        "emails": emails, "phones": phones, "ips": ips, "links": links,
        "confidence": min(97, score),
        "summary": summary,
        "verdict": verdict,
        "geo_note": geo_note,
        "conflicts": conflicts,
        "lead_count": lead_count,
        "sources": sorted({source for rows in (names, bios, locations,
                                               emails, phones, ips, links)
                            for row in rows for source in row["sources"]}),
        "candidates": _identity_candidates(case),
        "infra": _infra_card(case),
    }


IDENTITY_TECH_SOURCES = {"dns", "mx", "ptr", "dnsbl", "ipwhois",
                         "ip-api", "ipinfo", "ipapi.co", "geojs",
                         "geo-consensus", "shodan", "rdap", "rdap-ip",
                         "urlscan", "urlscan-ip", "crt.sh", "mail-ip",
                         "headers", "wayback", "email-policy", "rapiddns",
                         "ipapi.is", "ipapi", "freeipapi", "iplocation",
                         "ip.guide", "direct-host", "origin-check", "spf-ip"}
IDENTITY_GEO_SOURCES = {"ipwhois", "ip-api", "ipinfo", "ipapi.co",
                        "geojs", "ipapi.is", "freeipapi", "iplocation",
                        "ip.guide", "geo-consensus", "rdap-ip"}
IDENTITY_RELATED_SOURCES = {"steam-comment", "steam-group", "steam-friend",
                            "steam-friend-contact", "roblox-group"}
IDENTITY_ROLE_EMAILS = {"abuse", "hostmaster", "postmaster", "webmaster",
                        "dmarc", "whois", "cert", "security", "spam",
                        "soc", "dns", "phishing"}
IDENTITY_ROWS = (("name", "names"), ("bio", "bios"),
                 ("location", "locations"), ("ip", "ips"),
                 ("email", "emails"), ("phone", "phones"),
                 ("link", "links"))


def render_exposure(case: Case) -> None:
    summary = case.exposure or exposure_summary(case)
    if not summary.get("found"):
        return
    bits = []
    if summary.get("records"):
        bits.append(f"{summary['records']} "
                    f"{_plural(summary['records'], 'leaked record')}")
    if summary.get("breaches"):
        bits.append(f"{summary['breaches']} "
                    f"{_plural(summary['breaches'], 'breach source')}")
    if summary.get("stealers"):
        bits.append(f"{summary['stealers']} "
                    f"{_plural(summary['stealers'], 'stealer log')}")
    if summary.get("pastes"):
        bits.append(f"{summary['pastes']} "
                    f"{_plural(summary['pastes'], 'paste')}")
    if bits:
        print(f"  {c('31', 'EXPOSURE')}  {c('1', ' · '.join(bits))}")
    else:
        print(f"  {c('31', 'EXPOSURE')}  {c('90', 'no confirmed leak yet')}")
    if summary.get("fields"):
        print(f"    {c('90', 'data classes:')} "
              f"{_clip(', '.join(summary['fields'][:8]), 96)}")
    if summary.get("sources"):
        print(f"    {c('90', 'breach sources:')} "
              f"{_clip(', '.join(summary['sources'][:6]), 96)}")
    if summary.get("weak_fields"):
        print(f"    {c('90', 'weak data classes:')} "
              f"{_clip(', '.join(summary['weak_fields'][:8]), 96)}")
    weak = []
    if summary.get("weak_records"):
        weak.append(f"{summary['weak_records']} "
                    f"{_plural(summary['weak_records'], 'leaked record')}")
    if summary.get("weak_breaches"):
        weak.append(f"{summary['weak_breaches']} "
                    f"{_plural(summary['weak_breaches'], 'breach source')}")
    if summary.get("weak_stealers"):
        weak.append(f"{summary['weak_stealers']} "
                    f"{_plural(summary['weak_stealers'], 'stealer log')}")
    if weak:
        print(f"    {c('90', 'same handle, not proof:')} "
              f"{_clip(' · '.join(weak), 88)}")
    print()


def _identity_tier_label(tier: str, own: bool = False,
                         similar: bool = False) -> str:
    if own:
        return "target"
    if similar and str(tier or "") == "handle":
        return "similar handle"
    return {"target": "target", "linked": "linked",
            "handle": "same handle"}.get(str(tier or ""), "same handle")


def _identity_row_is_lead(case: Case, row: dict) -> bool:
    return (row.get("tier") == "handle" and not row.get("own")
            and not row.get("similar_handle")
            and (row.get("confidence", 0) < 70
                 or case.target_type != "username"))


def render_dossier(case: Case) -> None:
    dossier = case.dossier or {}
    if not dossier.get("found"):
        return
    target = dossier.get("target") or {}
    target_text = ""
    if target.get("value"):
        target_text = (f" · target {target.get('type', '')} "
                       f"{_clip(str(target.get('value')), 44)}")
    print(f"  {c('36', 'IDENTITY')}  {c('90', 'value · tier · source path' + target_text)}")
    sources_seen = len(dossier.get("sources") or [])
    weak_seen = False
    infra = dossier.get("infra") or {}
    infra_shown = bool(infra.get("rows"))
    if infra_shown:
        print(f"  {c('36', 'INFRA')}     {c('90', str(infra.get('type') or '') + ' · network, hosting and geo facts (not a person)')}")
        infra_rows = infra["rows"] if CFG.all_hits else infra["rows"][:12]
        for item in infra_rows:
            print(f"    {str(item.get('label') or ''):<10} "
                  f"{c('1', _clip(str(item.get('value') or ''), 78))}  "
                  f"{c('90', '[' + str(item.get('source') or '') + ']')}")
        print()
    for label, key in (() if infra_shown else IDENTITY_ROWS):
        rows = dossier.get(key) or []
        width = 86 if label == "bio" else 58
        for row in (rows if CFG.all_hits else rows[:3]):
            sources = ", ".join(row["sources"][:3])
            tier = _identity_tier_label(row.get("tier", "handle"),
                                        bool(row.get("own")),
                                        bool(row.get("similar_handle")))
            value = c("1", _clip(row["value"], width))
            note = f"  [{tier} · {sources}] conf={row['confidence']}"
            if row.get("similar_handle"):
                match = int(round(
                    float(row.get("handle_similarity") or 0) * 100))
                note += f" · handle match={match}%"
            if _identity_row_is_lead(case, row):
                note += " · lead"
                weak_seen = True
            print(f"    {label:<9} {value}{c('90', note)}")
            for ev in (row.get("evidence") or [])[:3]:
                path = _clip(str(ev.get("path") or ev.get("via") or ""), 112)
                ev_tier = _identity_tier_label(ev.get("tier", ""))
                line = f"      ↳ {c('90', '[' + ev_tier + '] ' + path)}"
                url = str(ev.get("url") or "")
                if url.startswith("http"):
                    line += "  " + c("34", _clip(url, 64))
                print(line)
    candidates = ([] if infra_shown
                  else (dossier.get("candidates") or []))
    for cand in (candidates if CFG.all_hits else candidates[:6]):
        verdict = str(cand.get("verdict") or "same handle only")
        tone = {"possible match": "32", "different account": "31"}.get(
            verdict, "33")
        why = ("; ".join(cand.get("signals") or cand.get("conflicts") or [])
               or "only the same handle")
        print(f"    {c('90', 'candidate')} "
              f"{_clip(str(cand.get('source') or '?'), 16)}  "
              f"{c('1', _clip(str(cand.get('title') or ''), 30))}  "
              f"{c(tone, '[' + verdict + ']')}  {c('90', _clip(why, 60))}")
    if dossier.get("summary"):
        print(f"    {c('90', 'summary')}   {_clip(str(dossier['summary']), 110)}")
    if dossier.get("verdict"):
        print(f"    {c('90', 'verdict')}   {_clip(str(dossier['verdict']), 110)}")
    if dossier.get("geo_note"):
        print(f"    {c('90', 'geo')}       {_clip(str(dossier['geo_note']), 110)}")
    score = str(dossier.get("confidence", 0)) + "%"
    tail = " · lead = same handle, not proof" if weak_seen else ""
    print(f"    {c('90', 'identity confidence')} {c('33', score)}  "
          f"{c('90', str(sources_seen) + ' sources' + tail)}")
    print()


DOSSIER_TYPES = ("username", "email", "phone", "ip", "domain", "url",
                 "discord_id", "steam", "roblox", "wallet")


async def dossier_lookup(session, target, target_type, stream, limiter=None):
    """The full module for a target type, shared by --dossier."""
    if target_type == "email":
        hits = await identity_pass_email(session, target, stream, limiter)
    elif target_type == "phone":
        hits = await phone_lookup(session, target, stream, limiter)
    elif target_type == "ip":
        hits = await ip_full(session, target, stream, limiter)
    elif target_type == "domain":
        hits = await domain_full(session, target, stream, limiter)
        hits.extend(await wayback_domain(session, target, stream, limiter))
    elif target_type == "url":
        hits = await bio_link_lookup(session, target, stream, limiter)
        if not _is_bio_host(_host_of(target)):
            hits.extend(await url_full(session, target, stream, limiter))
    elif target_type == "steam":
        hits = await steam_full(session, target, stream, limiter)
    elif target_type == "roblox":
        hits = await roblox_any(session, target, stream, limiter)
    elif target_type == "discord_id":
        hits = await discord_id_full(session, target, stream)
    elif target_type == "wallet":
        hits = await wallet_full(session, target, stream, limiter)
    else:
        hits = await identity_pass(session, target, stream, limiter)
    if not CFG.offline:
        hits.extend(await follow_bio_links(
            session, hits, stream, limiter,
            limit=8 if CFG.deep else 4, target=target,
            target_type=target_type))
    return hits


def dossier_command(target: str, target_type: str) -> int:
    if target_type not in DOSSIER_TYPES:
        sys.stderr.write("  --dossier takes: "
                         + ", ".join(DOSSIER_TYPES) + "\n")
        return 2
    if CFG.offline and target_type != "phone":
        sys.stderr.write("  --dossier needs network access; drop --offline\n")
        return 2

    async def probe():
        stream = Stream()
        stream.silent = True
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(headers=HEADERS,
                                         timeout=timeout) as session:
            hits = await dossier_lookup(session, target, target_type, stream,
                                        limiter)
            if hits:
                hits = await chain_enrich(
                    session, hits, stream, limiter,
                    target=target, target_type=target_type)
            return hits

    if not CFG.quiet:
        print(f"\n  identity card · {target}", file=sys.stderr)
    try:
        hits = asyncio.run(probe())
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        sys.stderr.write(f"  error: {exc}\n")
        return 1
    case = Case(case_id=secrets.token_hex(5), target=target,
                target_type=target_type,
                created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    case.hits = sort_hits(dedupe_hits(h for h in hits if isinstance(h, Hit)))
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    if CFG.json_out is not None:
        _write_output(CFG.json_out,
                      json.dumps(case_payload(case), indent=2,
                                 default=str) + "\n")
        return 0
    if not CFG.quiet:
        print()
    render_dossier(case)
    render_exposure(case)
    if not case.dossier.get("found"):
        print(f"  {c('33', 'no public identity fields for this ' + target_type)}\n")
        return 0
    print(f"  {c('90', 'raw hits:')}")
    for hit in case.hits[:12]:
        print(f"    · [{hit.source}] {_clip(hit.title, 50)}"
              f"  {c('90', _clip(hit.detail, 60))}")
    print()
    return 0


def export_hits_csv(case: Case) -> None:
    """CSV to a file, or to stdout when --csv - is used."""
    if CFG.csv_out is None:
        return
    if CFG.csv_out == "-":
        path = OUTDIR / ".stdout.csv"
        export_csv(case.hits, path, case.target)
        _write_output("-", path.read_text(encoding="utf-8"))
    else:
        export_csv(case.hits, Path(CFG.csv_out), case.target)


def trace_command(target: str, target_type: str, depth: int = 2,
                  conn=None) -> int:
    """Run the chain and render every hop with its origin."""
    if target_type not in TRACE_NODE_KINDS:
        sys.stderr.write("  trace takes: " + ", ".join(TRACE_NODE_KINDS) + "\n")
        return 2
    if CFG.offline:
        sys.stderr.write("  --trace needs network access; drop --offline\n")
        return 2

    stream = Stream()

    async def probe():
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        connector = aiohttp.TCPConnector(
            limit=max(16, CFG.concurrency * 2), ttl_dns_cache=300)
        timeout = aiohttp.ClientTimeout(total=max(60.0, CFG.timeout * 4))
        async with aiohttp.ClientSession(
                connector=connector, headers=HEADERS,
                timeout=timeout) as session:
            return await trace_chain(session, target, target_type, stream,
                                     limiter, depth, CFG.deep)

    if not CFG.quiet:
        print(f"\n  trace · {target} ({target_type}) · depth {depth}",
              file=sys.stderr)
    try:
        hits, steps = asyncio.run(probe())
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        sys.stderr.write(f"  error: {exc}\n")
        return 1
    case = Case(case_id=secrets.token_hex(5), target=target,
                target_type=target_type,
                created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    case.hits = sort_hits(dedupe_hits(h for h in hits if isinstance(h, Hit)))
    case.trace = steps
    build_graph(case)
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    if conn is not None:
        persist_case(conn, case, stream)
    stdio = any(value == "-" for value in
                (CFG.json_out, CFG.csv_out, CFG.html_out, CFG.md_out))
    has_export = any(value is not None for value in
                     (CFG.json_out, CFG.csv_out, CFG.html_out, CFG.md_out))
    if not stdio and not (CFG.quiet and has_export):
        render_board(case)
    if CFG.json_out is not None:
        _write_output(CFG.json_out,
                      json.dumps(case_payload(case), indent=2,
                                 default=str) + "\n")
    export_hits_csv(case)
    if CFG.html_out is not None:
        path = (OUTDIR / ".stdout.html" if CFG.html_out == "-"
                else Path(CFG.html_out).expanduser())
        path = export_html(case, None, path)
        if CFG.html_out == "-":
            _write_output("-", Path(path).read_text(encoding="utf-8"))
        else:
            print(f"html written: {path}", file=sys.stderr)
    if CFG.md_out is not None:
        path = (OUTDIR / ".stdout.md" if CFG.md_out == "-"
                else Path(CFG.md_out).expanduser())
        path = export_markdown(case, None, path)
        if CFG.md_out == "-":
            _write_output("-", Path(path).read_text(encoding="utf-8"))
        else:
            print(f"md written: {path}", file=sys.stderr)
    if CFG.fail_on_hit and case.hits:
        return 3
    return 0


TOOLKIT: Dict[str, dict] = {
    "identity": {"kinds": ("username", "email", "phone"),
                 "help": "real name, location, email, phone, links",
                 "func": lambda s, t, st, l: identity_lookup(s, t, st, l)},
    "name": {"kinds": ("name",),
             "help": "candidate profiles and web index entries for a name",
             "func": lambda s, t, st, l: name_pass(s, t, st, l)},
    "web": {"kinds": ("username", "name", "email", "phone", "domain",
                     "ip", "url"),
            "help": "keyless public web indexes (no API key)",
            "func": lambda s, t, st, l: web_search_pass(s, t, st, l)},
    "email": {"kinds": ("email",),
              "help": "name, accounts, breaches and mail hosts",
              "func": lambda s, t, st, l: identity_pass_email(s, t, st, l)},
    "domain": {"kinds": ("domain",),
               "help": "DNS, mail policy, registrant, certs and IPs",
               "func": lambda s, t, st, l: domain_full(s, t, st, l)},
    "trace": {"kinds": TRACE_NODE_KINDS,
              "help": "chain: profile -> Telegram -> email -> domain -> IP",
              "func": lambda s, t, st, l: trace_node(
                  s, detect_target_type(t), t, st, l, CFG.deep)},
    "github": {"kinds": ("username",), "help": "GitHub profile fields",
               "func": lambda s, t, st, l: github_full(s, t, st, l)},
    "gitlab": {"kinds": ("username",), "help": "GitLab profile fields",
               "func": lambda s, t, st, l: gitlab_full(s, t, st, l)},
    "codeberg": {"kinds": ("username",), "help": "Codeberg profile fields",
                 "func": lambda s, t, st, l: codeberg_full(s, t, st, l)},
    "gitea": {"kinds": ("username",), "help": "Gitea profile fields",
              "func": lambda s, t, st, l: gitea_full(s, t, st, l)},
    "codewars": {"kinds": ("username",),
                 "help": "clan, rank, honour and solved katas",
                 "func": lambda s, t, st, l: codewars_full(s, t, st, l)},
    "mixcloud": {"kinds": ("username",),
                 "help": "name, bio, city, country and followers",
                 "func": lambda s, t, st, l: mixcloud_full(s, t, st, l)},
    "liberapay": {"kinds": ("username",),
                  "help": "display name, bio statement and patrons",
                  "func": lambda s, t, st, l: liberapay_full(s, t, st, l)},
    "dockerhub": {"kinds": ("username",), "help": "Docker Hub profile",
                  "func": lambda s, t, st, l: dockerhub_full(s, t, st, l)},
    "npm": {"kinds": ("username",), "help": "npm packages by maintainer",
            "func": lambda s, t, st, l: npm_full(s, t, st, l)},
    "pypi": {"kinds": ("username",), "help": "PyPI user page",
             "func": lambda s, t, st, l: pypi_full(s, t, st, l)},
    "telegram": {"kinds": ("username",), "help": "public Telegram profile",
                 "func": lambda s, t, st, l: telegram_full(s, t, st, l)},
    "twitter": {"kinds": ("username",),
                "help": "X profile: name, bio, followers, links",
                "func": lambda s, t, st, l: twitter_lookup(s, t, st, l)},
    "tsearch": {"kinds": ("username", "email", "phone"),
                "help": "public Telegram channels that name this value",
                "func": lambda s, t, st, l: telegram_search(s, t, st, l)},
    "kick": {"kinds": ("username",),
             "help": "channel: followers, bio, social handles",
             "func": lambda s, t, st, l: kick_profile(s, t, st, l)},
    "minecraft": {"kinds": ("username",),
                  "help": "Java Edition name, uuid and skin",
                  "func": lambda s, t, st, l: minecraft_profile(s, t, st, l)},
    "hackernews": {"kinds": ("username",), "help": "Hacker News profile",
                   "func": lambda s, t, st, l: hackernews_full(s, t, st, l)},
    "reddit": {"kinds": ("username",), "help": "Reddit about.json",
               "func": lambda s, t, st, l: reddit_full(s, t, st, l)},
    "stackoverflow": {"kinds": ("username",), "help": "Stack Exchange data",
                      "func": lambda s, t, st, l: stackexchange_full(s, t, st, l)},
    "lichess": {"kinds": ("username",), "help": "Lichess profile",
                "func": lambda s, t, st, l: lichess_full(s, t, st, l)},
    "chesscom": {"kinds": ("username",), "help": "Chess.com profile",
                 "func": lambda s, t, st, l: chesscom_full(s, t, st, l)},
    "devto": {"kinds": ("username",),
              "help": "name, location, blog, GitHub, X",
              "func": lambda s, t, st, l: devto_full(s, t, st, l)},
    "codeforces": {"kinds": ("username",),
                   "help": "real name, city, country, rating",
                   "func": lambda s, t, st, l: codeforces_full(s, t, st, l)},
    "leetcode": {"kinds": ("username",),
                 "help": "real name, country, company, school",
                 "func": lambda s, t, st, l: leetcode_full(s, t, st, l)},
    "huggingface": {"kinds": ("username",),
                    "help": "full name, orgs, models, datasets",
                    "func": lambda s, t, st, l: huggingface_full(s, t, st, l)},
    "crates": {"kinds": ("username",), "help": "name and GitHub link",
               "func": lambda s, t, st, l: crates_full(s, t, st, l)},
    "twitch": {"kinds": ("username",), "help": "name, bio, followers, joined",
               "func": lambda s, t, st, l: twitch_full(s, t, st, l)},
    "duolingo": {"kinds": ("username",),
                 "help": "name, country, streak and courses",
                 "func": lambda s, t, st, l: duolingo_full(s, t, st, l)},
    "threads": {"kinds": ("username",),
                "help": "name, followers and bio",
                "func": lambda s, t, st, l: threads_full(s, t, st, l)},
    "soundcloud": {"kinds": ("username",),
                   "help": "name, bio and contact email",
                   "func": lambda s, t, st, l: soundcloud_full(s, t, st, l)},
    "snapchat": {"kinds": ("username",), "help": "public display name",
                 "func": lambda s, t, st, l: snapchat_full(s, t, st, l)},
    "facebook": {"kinds": ("username",),
                 "help": "public page: name, followers, intro, links",
                 "func": lambda s, t, st, l: facebook_lookup(s, t, st, l)},
    "instagram": {"kinds": ("username",),
                  "help": "public profile: name, bio, followers, links",
                  "func": lambda s, t, st, l: instagram_lookup(s, t, st, l)},
    "openpgp": {"kinds": ("email",),
                "help": "verified email in a published PGP key",
                "func": lambda s, t, st, l: openpgp_check(s, t, st, l)},
    "steam": {"kinds": ("username", "steam"),
              "help": "profile, old names, groups, commenters, friends, emails",
              "func": lambda s, t, st, l: steam_full(s, t, st, l)},
    "roblox": {"kinds": ("username", "roblox"),
               "help": "Roblox user id and public profile",
               "func": lambda s, t, st, l: roblox_any(s, t, st, l)},
    "keybase": {"kinds": ("username",), "help": "Keybase proofs",
                "func": lambda s, t, st, l: keybase_proofs(s, t, st)},
    "mastodon": {"kinds": ("username",), "help": "Mastodon webfinger",
                 "func": lambda s, t, st, l: mastodon_webfinger(s, t, st)},
    "bluesky": {"kinds": ("username",), "help": "Bluesky handle",
                "func": lambda s, t, st, l: bluesky(s, t, st, l)},
    "spotify": {"kinds": ("username", "url"),
                "help": "public profile: name, followers, playlists",
                "func": lambda s, t, st, l: spotify_lookup(s, t, st)},
    "tiktok": {"kinds": ("username",), "help": "followers, likes and bio",
               "func": lambda s, t, st, l: tiktok_lookup(s, t, st, l)},
    "dmarc": {"kinds": ("domain",), "help": "SPF and DMARC policy",
              "func": lambda s, t, st, l: email_policy(s, t, st, l)},
    "youtube": {"kinds": ("username",), "help": "YouTube about page",
                "func": lambda s, t, st, l: youtube_about(s, t, st)},
    "wayback": {"kinds": ("username", "domain"),
                "help": "Wayback Machine matches",
                "func": lambda s, t, st, l: (wayback_username(s, t, st)
                                             if not DOMAIN_RE.fullmatch(t)
                                             else wayback_domain(s, t, st, l))},
    "gravatar": {"kinds": ("email",), "help": "Gravatar avatar lookup",
                 "func": lambda s, t, st, l: gravatar_check(s, t, st, l)},
    "emailrep": {"kinds": ("email",), "help": "Email reputation and profiles",
                 "func": lambda s, t, st, l: emailrep_check(s, t, st, l)},
    "xposedornot": {"kinds": ("email",), "help": "Breach analytics",
                    "func": lambda s, t, st, l: xposedornot(s, t, st)},
    "leakcheck": {"kinds": ("email", "username"),
                  "help": "Leakcheck public sources",
                  "func": lambda s, t, st, l: leakcheck(s, t, st)},
    "hudsonrock": {"kinds": ("email", "username"),
                   "help": "Infostealer exposure",
                   "func": lambda s, t, st, l: (hudson_rock_username(s, t, st)
                                                if not EMAIL_RE.fullmatch(t)
                                                else hudson_rock(s, t, st))},
    "leaks": {"kinds": ("username", "email", "domain"),
              "help": "breach, paste and infostealer exposure",
              "func": lambda s, t, st, l: leaks_pass(s, t, st, l)},
    "csint": {"kinds": ("username", "email", "domain", "ip"),
              "help": "exposure intel: breaches, stealer logs, blocklists",
              "func": lambda s, t, st, l: csint_pass(s, t, st, l)},
    "hibp": {"kinds": ("email",),
             "help": "breaches, pastes, stealer logs; keyless fallback",
             "func": lambda s, t, st, l: hibp_full(s, t, st)},
    "mx": {"kinds": ("email",), "help": "Mail exchanger records",
           "func": lambda s, t, st, l: email_full(s, t, st, l)},
    "dns": {"kinds": ("domain",), "help": "A, AAAA, MX, NS and TXT",
            "func": lambda s, t, st, l: dns_full(s, t, st, l)},
    "rdap": {"kinds": ("domain",), "help": "Registration data",
             "func": lambda s, t, st, l: rdap_lookup(s, t, st, l)},
    "crtsh": {"kinds": ("domain",), "help": "Certificate transparency names",
              "func": lambda s, t, st, l: domain_full(s, t, st, l)},
    "ip": {"kinds": ("ip", "domain"),
           "help": "Geo, ASN, network, abuse, ports, co-hosts",
           "func": lambda s, t, st, l: ip_lookup(s, t, st, l)},
    "dnsbl": {"kinds": ("ip",), "help": "Spamhaus and SpamCop blocklists",
              "func": lambda s, t, st, l: dnsbl_check(s, t, st, l)},
    "ptr": {"kinds": ("ip",), "help": "Reverse DNS name",
            "func": lambda s, t, st, l: reverse_dns(s, t, st, l)},
    "phone": {"kinds": ("phone",),
              "help": "Country, line type, carrier and timezone",
              "func": lambda s, t, st, l: phone_lookup(s, t, st, l)},
    "wallet": {"kinds": ("wallet",), "help": "BTC or ETH balance and volume",
               "func": lambda s, t, st, l: wallet_full(s, t, st, l)},
    "url": {"kinds": ("url",), "help": "One page: signals and contacts",
            "func": lambda s, t, st, l: url_full(s, t, st, l)},
    "headers": {"kinds": ("url",),
                "help": "HTTP headers, security and redirects",
                "func": lambda s, t, st, l: http_headers(s, t, st, l)},
    "securitytxt": {"kinds": ("domain",), "help": "RFC 9116 contact file",
                    "func": lambda s, t, st, l: security_txt(s, t, st, l)},
    "urlscan": {"kinds": ("domain",), "help": "public scans: IPs and ASNs",
                "func": lambda s, t, st, l: urlscan_domain(s, t, st, l)},
    "mentions": {"kinds": ("email", "username"),
                 "help": "public mentions on Hacker News",
                 "func": lambda s, t, st, l: hn_mentions(s, t, st, l)},
}


TOOL_ALIASES = {"x": "twitter", "fb": "facebook", "ig": "instagram",
                "insta": "instagram", "snap": "snapchat",
                "tg": "telegram", "mail": "email",
                "exposure": "csint"}


def _tool_key(name: str) -> str:
    key = str(name or "").strip().lower()
    return TOOL_ALIASES.get(key, key)


def list_tools_command() -> int:
    if CFG.json_out is not None:
        payload = [{"name": name, "kinds": list(spec["kinds"]),
                    "help": spec["help"]}
                   for name, spec in sorted(TOOLKIT.items())]
        _write_output(CFG.json_out, json.dumps(payload, indent=2) + "\n")
        return 0
    print(f"{len(TOOLKIT)} modules — run one with: tdox TARGET --tool NAME\n")
    for name, spec in sorted(TOOLKIT.items()):
        kinds = ", ".join(spec["kinds"])
        if len(kinds) > 24:
            kinds = "most types"
        print(f"  {name:<14} {kinds:<24} {spec['help']}")
    print("\n  types: username, email, discord_id, phone, ip, domain, "
          "wallet, url, name")
    return 0


def run_tool(name: str, target: str, target_type: str) -> int:
    key = _tool_key(name)
    spec = TOOLKIT.get(key)
    if spec is None:
        sys.stderr.write(f"  unknown tool: {name}\n"
                         f"  run 'tdox --list-tools'\n")
        return 2
    if target_type not in spec["kinds"]:
        sys.stderr.write(f"  {name} does not take a {target_type} target; "
                         f"it takes {', '.join(spec['kinds'])}\n")
        return 2
    if CFG.offline:
        sys.stderr.write("  --tool needs network access; drop --offline\n")
        return 2
    if key == "trace":
        return trace_command(target, target_type, CFG.depth)

    tool_stream = Stream()
    tool_started = time.monotonic()

    async def probe():
        stream = tool_stream
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(headers=HEADERS,
                                         timeout=timeout) as session:
            hits = await spec["func"](session, target, stream, limiter)
            hits = [hit for hit in hits if isinstance(hit, Hit)]
            if hits:
                hits = await chain_enrich(
                    session, hits, stream, limiter,
                    target=target, target_type=target_type)
            return hits

    if not CFG.quiet:
        print(f"\n  tool {name} · target {target} ({target_type})",
              file=sys.stderr)
    try:
        hits = asyncio.run(probe())
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        sys.stderr.write(f"  error: {exc}\n")
        return 1
    hits = [hit for hit in hits if isinstance(hit, Hit)]
    case = Case(case_id=secrets.token_hex(5), target=target,
                target_type=target_type,
                created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    stream = tool_stream
    stream.duration = time.monotonic() - tool_started
    case.hits = sort_hits(dedupe_hits(hits))
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    case.coverage = coverage_summary(stream)
    stdio = any(value == "-" for value in
                (CFG.json_out, CFG.csv_out, CFG.html_out, CFG.md_out))
    has_export = any(value is not None for value in
                     (CFG.json_out, CFG.csv_out, CFG.html_out, CFG.md_out))
    if not stdio and not (CFG.quiet and has_export):
        render_board(case)
    if CFG.json_out is not None:
        _write_output(CFG.json_out,
                      json.dumps(case_payload(case, stream), indent=2,
                                 default=str) + "\n")
    export_hits_csv(case)
    if CFG.html_out is not None:
        path = (OUTDIR / ".stdout.html" if CFG.html_out == "-"
                else Path(CFG.html_out).expanduser())
        path = export_html(case, stream, path)
        if CFG.html_out == "-":
            _write_output("-", Path(path).read_text(encoding="utf-8"))
        else:
            print(f"html written: {path}", file=sys.stderr)
    if CFG.md_out is not None:
        path = (OUTDIR / ".stdout.md" if CFG.md_out == "-"
                else Path(CFG.md_out).expanduser())
        path = export_markdown(case, stream, path)
        if CFG.md_out == "-":
            _write_output("-", Path(path).read_text(encoding="utf-8"))
        else:
            print(f"md written: {path}", file=sys.stderr)
    if CFG.fail_on_hit and case.hits:
        return 3
    return 0


async def run_case(target, target_type, top=0, full=False, no_bundle=False,
                   conn=None, previous=None):
    case = Case(
        case_id=secrets.token_hex(5),
        target=target,
        target_type=target_type,
        created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )
    stream = Stream()
    if previous is not None:
        stream.previous_target = previous.target
    limiter = HostLimiter(CFG.per_host, CFG.rate)
    spin = stream.start()
    hits: List[Hit] = []
    stats = load_site_stats(conn) if conn is not None else {}
    only = None
    if conn is not None and CFG.only_failed:
        only = load_failed_sites(conn, target)
        if only is not None and not only:
            print("  only-failed: no failed sites in the last case",
                  file=sys.stderr)

    try:
        connector = aiohttp.TCPConnector(
            limit=max(16, CFG.concurrency * 2),
            ttl_dns_cache=300,
            enable_cleanup_closed=True,
        )
        session_timeout = aiohttp.ClientTimeout(
            total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(
                connector=connector, headers=HEADERS,
                timeout=session_timeout) as session:
            sem = asyncio.Semaphore(max(1, CFG.concurrency))

            if target_type == "username":
                stream.phase = "username"
                tasks = [
                    username_grid(session, target, sem, stream, limiter,
                                  full, no_bundle, top, stats, only),
                ]
                if not CFG.fast and not CFG.offline:
                    tasks.extend([
                        github_full(session, target, stream, limiter),
                        github_identity(session, target, stream, limiter),
                        mastodon_profile(session, target, stream, limiter),
                        gitlab_full(session, target, stream, limiter),
                        codeberg_full(session, target, stream, limiter),
                        hackernews_full(session, target, stream, limiter),
                        stackexchange_full(session, target, stream, limiter),
                        lichess_full(session, target, stream, limiter),
                        chesscom_full(session, target, stream, limiter),
                        dockerhub_full(session, target, stream, limiter),
                        npm_full(session, target, stream, limiter),
                        pypi_full(session, target, stream, limiter),
                        telegram_full(session, target, stream, limiter),
                        telegram_search(session, target, stream, limiter),
                        discord_username_lookup(session, target, stream,
                                                limiter),
                        instagram_lookup(session, target, stream, limiter),
                        twitter_lookup(session, target, stream, limiter),
                        facebook_lookup(session, target, stream, limiter),
                        bio_hub_check(session, target, stream, limiter),
                        steam_vanity(session, target, stream, limiter),
                        roblox_username(session, target, stream, limiter),
                        kick_profile(session, target, stream, limiter),
                        minecraft_profile(session, target, stream, limiter),
                        reddit_full(session, target, stream, limiter),
                        mastodon_webfinger(session, target, stream),
                        bluesky(session, target, stream, limiter),
                        keybase_proofs(session, target, stream),
                        youtube_about(session, target, stream),
                        wayback_username(session, target, stream),
                        username_leaks(session, target, stream),
                        devto_full(session, target, stream, limiter),
                        codeforces_full(session, target, stream, limiter),
                        leetcode_full(session, target, stream, limiter),
                        huggingface_full(session, target, stream, limiter),
                        crates_full(session, target, stream, limiter),
                        twitch_full(session, target, stream, limiter),
                        duolingo_full(session, target, stream, limiter),
                        threads_full(session, target, stream, limiter),
                        soundcloud_full(session, target, stream, limiter),
                        snapchat_full(session, target, stream, limiter),
                        tiktok_lookup(session, target, stream, limiter),
                    ])
                    if discord_token():
                        tasks.append(discord_username_search(
                            session, target, stream))
                results = await asyncio.gather(*tasks, return_exceptions=True)
                for result in results:
                    if isinstance(result, list):
                        hits.extend(
                            item for item in result if isinstance(item, Hit))
                    elif isinstance(result, BaseException):
                        if isinstance(result, asyncio.CancelledError):
                            raise result
                        stream.reject_reasons["task-error"] = \
                            stream.reject_reasons.get("task-error", 0) + 1
                if CFG.variants > 0:
                    limit = min(CFG.top or 60, 200)
                    for variant in generate_variants(target, CFG.variants):
                        stream.phase = f"variant:{variant}"
                        if not CFG.quiet:
                            print(f"\n  {c('36', 'alias')} {variant} "
                                  f"(top {limit})", file=sys.stderr)
                        variant_hits = await username_grid(
                            session, variant, sem, stream, limiter, full,
                            no_bundle, limit, stats, None)
                        for hit in variant_hits:
                            hit.extra["variant"] = variant
                        hits.extend(variant_hits)
                if not CFG.fast:
                    hits = dedupe_hits(hits)
                    old_names = [name for name in history_handles(hits)
                                 if name.lower() != str(target).strip().lower()]
                    if old_names:
                        stream.phase = "old-name"
                        if not CFG.quiet:
                            print(f"\n  {c('36', 'old name')} "
                                  f"{len(old_names)} historical username(s)",
                                  file=sys.stderr)
                        old_hits = await handle_site_pass(
                            session, old_names, sem, stream, limiter,
                            full=full, no_bundle=no_bundle, top=top,
                            stats=stats, only=None, target=target,
                            target_type="username", source="old-name",
                            label="old username", skip=(target,))
                        _mark_searched_handles(hits, old_names)
                        hits.extend(old_hits)
                        hits = dedupe_hits(hits)
                    hits.extend(await avatar_correlation(
                        session, hits, stream, limiter))

            elif target_type == "email":
                if not CFG.offline:
                    stream.phase = "breach"
                    email_jobs = [
                        xposedornot(session, target, stream),
                        leakcheck(session, target, stream),
                        hudson_rock(session, target, stream),
                        emailrep_check(session, target, stream, limiter),
                        email_full(session, target, stream, limiter),
                        mail_exchanger_ips(session, target, stream, limiter),
                        github_email_search(session, target, stream, limiter),
                    ]
                    if CFG.deep:
                        email_jobs.append(hn_mentions(
                            session, target, stream, limiter))
                    results = await asyncio.gather(
                        *email_jobs, return_exceptions=True)
                    for result in results:
                        if isinstance(result, list):
                            hits.extend(result)
                    if not CFG.fast:
                        for name in email_local_handles(target):
                            stream.phase = f"email-name:{name}"
                            if not CFG.quiet:
                                print(f"\n  {c('36', 'email name')} {name}"
                                      f"  search other sites",
                                      file=sys.stderr)
                            name_hits = await username_grid(
                                session, name, sem, stream, limiter, full,
                                no_bundle, top, stats, None)
                            name_hits.extend(await identity_pass(
                                session, name, stream, limiter))
                            for hit in name_hits:
                                hit.extra["via"] = f"email:{name}"
                                if not hit.via:
                                    hit.via = (f"email {target} → "
                                               f"username {name}")
                                if not hit.scope:
                                    hit.scope = "handle"
                            hits.extend(name_hits)
                            summary = Hit(
                                "email-pivot", "pivot",
                                f"searched '{name}' from the email",
                                detail=f"{len(name_hits)} hit(s)  same local "
                                       f"part, not proof",
                                confidence=75,
                                extra={"username": name,
                                       "usernames": [name]})
                            await stream.emit(summary)
                            hits.append(summary)

            elif target_type == "discord_id":
                if not CFG.offline:
                    stream.phase = "discord"
                    discord_hits = await discord_id_full(
                        session, target, stream)
                    hits.extend(discord_hits)
                    names = discord_handles(discord_hits)
                    if names and not CFG.fast:
                        if not CFG.quiet:
                            print(f"\n  {c('36', 'discord name')} "
                                  f"{len(names)} name(s) search other sites",
                                  file=sys.stderr)
                        old_names = history_handles(discord_hits)
                        name_hits = await handle_site_pass(
                            session, names, sem, stream, limiter,
                            full=full, no_bundle=no_bundle, top=top,
                            stats=stats, only=None, target=target,
                            target_type="discord_id", source="discord",
                            label="Discord name", old_names=old_names)
                        _mark_searched_handles(discord_hits, names)
                        hits.extend(name_hits)
                        hits = dedupe_hits(hits)
                    elif not names:
                        sys.stderr.write(
                            "  discord: no username published, so the id "
                            "alone cannot search other sites. add a token: "
                            "tdox --save-token\n")

            elif target_type == "steam":
                if not CFG.offline:
                    stream.phase = "steam"
                    steam_hits = await steam_full(
                        session, target, stream, limiter)
                    hits.extend(steam_hits)
                    if not CFG.fast:
                        handles = account_handles(steam_hits, ("steam-pivot",))
                        if handles:
                            hits.extend(await handle_site_pass(
                                session, handles, sem, stream, limiter,
                                full=full, no_bundle=no_bundle, top=top,
                                stats=stats, only=None, target=target,
                                target_type="steam", source="steam-name",
                                label="Steam name"))
                            _mark_searched_handles(steam_hits, handles)
                            hits = dedupe_hits(hits)

            elif target_type == "roblox":
                if not CFG.offline:
                    stream.phase = "roblox"
                    roblox_hits = await roblox_any(
                        session, target, stream, limiter)
                    hits.extend(roblox_hits)
                    if not CFG.fast:
                        old_names = history_handles(roblox_hits)
                        handles = account_handles(
                            roblox_hits, ("roblox-pivot", "roblox"))
                        handles.extend(old_names)
                        if handles:
                            hits.extend(await handle_site_pass(
                                session, handles, sem, stream, limiter,
                                full=full, no_bundle=no_bundle, top=top,
                                stats=stats, only=None, target=target,
                                target_type="roblox", source="roblox-name",
                                label="Roblox name",
                                old_names=old_names))
                            _mark_searched_handles(roblox_hits, handles)
                            hits = dedupe_hits(hits)

            elif target_type == "phone":
                stream.phase = "phone"
                hits.extend(await phone_lookup(
                    session, target, stream, limiter))

            elif target_type == "wallet":
                if not CFG.offline:
                    stream.phase = "wallet"
                    hits.extend(await wallet_full(
                        session, target, stream, limiter))

            elif target_type == "url":
                if not CFG.offline:
                    stream.phase = "url"
                    hits.extend(await bio_link_lookup(
                        session, target, stream, limiter))
                    if not _is_bio_host(_host_of(target)):
                        hits.extend(await url_full(
                            session, target, stream, limiter))

            elif target_type == "ip":
                if not CFG.offline:
                    stream.phase = "ip"
                    hits.extend(await ip_full(
                        session, target, stream, limiter))

            elif target_type == "domain":
                if not CFG.offline:
                    stream.phase = "domain"
                    results = await asyncio.gather(
                        domain_full(session, target, stream, limiter),
                        wayback_domain(session, target, stream, limiter),
                        return_exceptions=True)
                    for result in results:
                        if isinstance(result, list):
                            hits.extend(result)

            elif target_type == "name":
                if not CFG.offline:
                    stream.phase = "name"
                    hits.extend(await name_pass(
                        session, target, stream, limiter))

            # Every type then follows what it found: an email, a published
            # name, an IP or a domain. Two bounded rounds, no guessing.
            if hits and not CFG.fast and not CFG.offline:
                hits = await chain_enrich(
                    session, dedupe_hits(hits), stream, limiter,
                    target=target, target_type=target_type)

    finally:
        await stream.stop()
        try:
            await spin
        except (RuntimeError, OSError):
            pass

    stream.duration = time.monotonic() - stream.started
    case.hits = sort_hits(dedupe_hits(hits))
    case.site_results = dict(stream.site_results)
    build_graph(case)
    case.clusters = build_clusters(case)
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    if previous is not None:
        stream.diff_new, stream.diff_gone = diff_hits(previous.hits, case.hits)
        stream.changes = field_changes(previous.hits, case.hits)
    case.coverage = coverage_summary(stream)
    return case, stream


def dedupe_hits(hits: Iterable[Hit]) -> List[Hit]:
    """Drop duplicate hits and keep the strongest copy of the same URL."""
    index_by_key: Dict[Any, int] = {}
    out: List[Hit] = []
    for hit in hits:
        source = str(hit.source or "").strip().lower()
        kind = str(hit.kind or "").strip().lower()
        title = str(hit.title or "").strip().lower()
        url = str(hit.url or "").strip().rstrip("/").lower()
        if url and kind.startswith("profile"):
            # The same profile can arrive from a grid check and a direct
            # platform lookup. One card entry is enough.
            key: Any = ("profile-url", url)
        else:
            key = (source, kind, title, url)
        if key in index_by_key:
            index = index_by_key[key]
            old = out[index]
            old_conf = int(old.confidence or 0)
            new_conf = int(hit.confidence or 0)
            old_extra = old.extra or {}
            new_extra = hit.extra or {}
            old_weak = bool(old_extra.get("weak_link")
                            or old_extra.get("weak_chain")
                            or old.scope == "handle")
            new_weak = bool(new_extra.get("weak_link")
                            or new_extra.get("weak_chain")
                            or hit.scope == "handle")
            if new_conf > old_conf or (new_conf == old_conf
                                       and old_weak and not new_weak):
                out[index] = hit
            continue
        index_by_key[key] = len(out)
        out.append(hit)
    return out


def sort_hits(hits: Iterable[Hit]) -> List[Hit]:
    return sorted(hits, key=lambda h: (-h.confidence, h.source, h.title.lower()))


def generate_variants(username: str, limit: int = 6) -> List[str]:
    """Bounded, predictable alias list: separators, prefixes and suffixes."""
    base = (username or "").strip()
    if not base or limit <= 0:
        return []
    parts = [part for part in re.split(r"[._-]+", base) if part]
    candidates: List[str] = []
    if len(parts) > 1:
        for sep in (".", "_", "-"):
            candidates.append(sep.join(parts))
        candidates.append("".join(parts))
    for sep in ("_", ".", "-"):
        candidates.append(base + sep)
    for prefix in ("the", "real", "its"):
        candidates.extend((prefix + base, prefix + "_" + base))
    for suffix in ("official", "real", "hq", "x"):
        candidates.append(base + suffix)
    out: List[str] = []
    low = base.lower()
    for candidate in candidates:
        if candidate.lower() == low:
            continue
        if not USERNAME_RE.match(candidate):
            continue
        if candidate not in out:
            out.append(candidate)
    return out[:limit]


def _cluster_tokens(text: str) -> set:
    stop = {"the", "and", "for", "with", "from", "this", "that", "you",
            "your", "are", "was", "have", "has", "not", "all", "but",
            "can", "out", "get", "one", "who", "his", "her", "its",
            "about", "into", "just", "more", "some", "their", "them"}
    words = re.findall(r"[a-z0-9]+", (text or "").lower())
    return {word for word in words if len(word) > 2 and word not in stop}


def _jaccard(left: set, right: set) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _hit_display_name(hit: Hit) -> str:
    """A real display name from enrichment, never the queried handle."""
    extra = hit.extra or {}
    for key in ("global_name", "display_name", "name", "full_name"):
        value = extra.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _hit_bio(hit: Hit) -> str:
    extra = hit.extra or {}
    bio = extra.get("bio")
    if isinstance(bio, str) and bio.strip():
        return bio.strip()
    detail = (hit.detail or "").strip()
    if detail.lower() in ("profile exists", "presence match"):
        return ""
    return detail


def _hit_emails(hit: Hit) -> set:
    extra = hit.extra or {}
    found = set()
    email = extra.get("email")
    if isinstance(email, str):
        found.update(extract_emails(email))
    for key in ("emails", "post_emails", "commit_emails"):
        values = extra.get(key)
        for value in values if isinstance(values, list) else []:
            if isinstance(value, str):
                found.update(extract_emails(value))
    found.update(extract_emails(_hit_bio(hit)))
    return found


def build_clusters(case: Case) -> List[dict]:
    """Group hits that share a name, bio, email or avatar hash."""
    rows = []
    for hit in case.hits:
        extra = hit.extra or {}
        if hit.kind == "presence" or extra.get("search_only"):
            continue
        if not (hit.kind.startswith("profile") or extra):
            continue
        name = _hit_display_name(hit)
        if name.lower() == (case.target or "").lower():
            name = ""
        rows.append({
            "hit": hit,
            "name": " ".join(name.lower().split()),
            "tokens": _cluster_tokens(_hit_bio(hit)),
            "emails": _hit_emails(hit),
            "avatar": str((hit.extra or {}).get("avatar_hash") or ""),
        })
    rows = rows[:600]
    if len(rows) < 2:
        return []

    parent = list(range(len(rows)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[b] = a

    edges: Dict[Tuple[int, int], List[str]] = {}
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            why: List[str] = []
            if rows[i]["avatar"] and rows[i]["avatar"] == rows[j]["avatar"]:
                why.append("same avatar")
            if rows[i]["emails"] & rows[j]["emails"]:
                why.append("shared email")
            if (rows[i]["name"] and rows[i]["name"] == rows[j]["name"]
                    and len(rows[i]["name"]) >= 3):
                why.append("same display name")
            if (len(rows[i]["tokens"]) >= 4 and len(rows[j]["tokens"]) >= 4
                    and _jaccard(rows[i]["tokens"], rows[j]["tokens"]) >= 0.6):
                why.append("similar bio")
            if why:
                union(i, j)
                edges[(i, j)] = why

    groups: Dict[int, List[int]] = {}
    for index in range(len(rows)):
        groups.setdefault(find(index), []).append(index)

    clusters: List[dict] = []
    for indexes in groups.values():
        if len(indexes) < 2:
            continue
        reasons = set()
        for (i, j), why in edges.items():
            if i in indexes and j in indexes:
                reasons.update(why)
        members = [rows[i]["hit"] for i in indexes]
        if len({hit.source for hit in members}) < 2:
            continue
        members.sort(key=lambda hit: (-hit.confidence, hit.source))
        label = next((_hit_display_name(rows[i]["hit"]) for i in indexes
                      if _hit_display_name(rows[i]["hit"])), case.target)
        score = min(97, 45 + 12 * len(reasons) + 5 * (len(members) - 2))
        clusters.append({
            "label": label,
            "score": score,
            "sources": sorted({hit.source for hit in members}),
            "evidence": sorted(reasons),
            "members": [{"source": hit.source, "title": hit.title,
                         "url": hit.url, "confidence": hit.confidence}
                        for hit in members],
        })
    clusters.sort(key=lambda item: (-item["score"], item["label"]))
    return clusters


def build_graph(case: Case) -> None:
    entities: Dict[str, Entity] = {}
    graph: Dict[str, List[str]] = {}
    root = f"{case.target_type}:{case.target}"

    def add(etype: str, value: str, source: str) -> str:
        key = f"{etype}:{value}"
        entity = entities.get(key)
        if entity is None:
            entity = Entity(etype, value, datetime.now().isoformat())
            entities[key] = entity
        if source and source not in entity.sources:
            entity.sources.append(source)
        graph.setdefault(key, [])
        return key

    add(case.target_type, case.target, "target")
    for hit in case.hits:
        hkey = add("hit", f"{hit.source}:{hit.title}", hit.source)
        if hkey not in graph[root] and hkey != root:
            graph[root].append(hkey)
        if root not in graph[hkey]:
            graph[hkey].append(root)
        text = " ".join((hit.title, hit.detail,
                         str((hit.extra or {}).get("bio", ""))))
        extra = hit.extra or {}
        email = extra.get("email")
        found_emails = [email] if isinstance(email, str) and email else []
        for key in ("emails", "post_emails", "commit_emails"):
            values = extra.get(key)
            for value in values if isinstance(values, list) else []:
                if isinstance(value, str) and value not in found_emails:
                    found_emails.append(value)
        found_emails.extend(extract_emails(text))
        for mail in found_emails[:3]:
            ekey = add("email", mail, hit.source)
            if ekey not in graph[hkey]:
                graph[hkey].append(ekey)
            if hkey not in graph[ekey]:
                graph[ekey].append(hkey)
        for ip in extract_ips(text)[:3]:
            ikey = add("ip", ip, hit.source)
            if ikey not in graph[hkey]:
                graph[hkey].append(ikey)
            if hkey not in graph[ikey]:
                graph[ikey].append(hkey)
        avatar = (hit.extra or {}).get("avatar_hash")
        if isinstance(avatar, str) and avatar:
            akey = add("avatar", avatar[:16], hit.source)
            if akey not in graph[hkey]:
                graph[hkey].append(akey)
            if hkey not in graph[akey]:
                graph[akey].append(hkey)

    case.entities = entities
    case.graph = graph


NEXT_PLATFORMS = (
    ("Telegram", "https://t.me/{u}"),
    ("TikTok", "https://www.tiktok.com/@{u}"),
    ("Kick", "https://kick.com/{u}"),
    ("Steam", "https://steamcommunity.com/id/{u}"),
    ("Roblox", "https://www.roblox.com/user.aspx?username={u}"),
    ("Twitch", "https://www.twitch.tv/{u}"),
    ("YouTube", "https://www.youtube.com/@{u}"),
    ("GitHub", "https://github.com/{u}"),
)


def next_steps(target: str, target_type: str) -> List[str]:
    """Concrete commands and profile links when a scan finds nothing."""
    target = str(target or "").strip()
    steps: List[str] = []
    if target_type == "username" and target:
        steps.append(f"wider registry:  tdox {target} --full --top 500")
        steps.append(f"chain deeper:    tdox {target} --trace --deep")
        steps.append(f"alias variants:  tdox {target} --variants 6 --full")
        for label, template in NEXT_PLATFORMS:
            steps.append(f"{label + ':':<16} {template.format(u=target)}")
    elif target_type == "email" and target:
        steps.append(f"breach check:    tdox {target} --tool leaks")
        steps.append(f"chain:           tdox {target} --trace --deep")
    elif target_type == "domain" and target:
        steps.append(f"contact file:    tdox {target} --tool securitytxt")
        steps.append(f"public scans:    tdox {target} --tool urlscan")
        steps.append(f"chain:           tdox {target} --trace --deep")
    elif target_type == "ip" and target:
        steps.append(f"reputation:      tdox {target} --tool dnsbl")
        steps.append(f"chain:           tdox {target} --trace --deep")
    elif target_type == "steam" and target:
        steps.append(f"profile:        tdox {target} --tool steam")
        steps.append(f"chain:          tdox {target} --trace --deep")
        steps.append("friends: set STEAM_COOKIE from a logged-in browser, "
                     "or STEAM_API_KEY")
    elif target_type == "roblox" and target:
        steps.append(f"profile:        tdox {target} --tool roblox")
        steps.append(f"chain:          tdox {target} --trace --deep")
    elif target_type == "phone" and target:
        steps.append(f"number and carrier:  tdox {target} --tool phone")
        steps.append(f"telegram by number:  "
                     f"https://t.me/+{re.sub(r'[^0-9]', '', target)}")
        steps.append("Telegram shows the account only in a logged-in app; "
                     "the public page never names it")
    elif target:
        steps.append(f"chain:           tdox {target} --trace --deep")
    return steps


def render_board(case: Case, stream: Optional["Stream"] = None) -> None:
    clear_screen()
    if not CFG.no_banner:
        for line in BANNER:
            print(c("36", line))
    print()
    print(f"  CASE:   {c('36', case.case_id)}")
    print(f"  TARGET: {case.target}  ({case.target_type})")
    pins = f"   PINS: {len(case.pins)}" if case.pins else ""
    print(f"  HITS:   {len(case.hits)}{pins}\n")
    render_dossier(case)
    render_exposure(case)
    render_trace(case)

    ordered = sort_hits(case.hits)
    groups: Dict[str, List[Tuple[int, Hit]]] = {}
    index = {id(h): i for i, h in enumerate(case.hits)}
    for hit in ordered:
        groups.setdefault(hit.source, []).append((index[id(hit)], hit))

    for source in sorted(groups, key=lambda s: -max(h.confidence for _, h in groups[s])):
        print(f"  {c('36', '[' + source.upper() + ']')}")
        rows = groups[source] if CFG.all_hits else groups[source][:15]
        for idx, hit in rows:
            pin = c("33", "*") if idx in case.pins else " "
            conf = f" {c('90', 'conf=' + str(hit.confidence))}" if hit.confidence else ""
            print(f"   {pin} [{idx:>3}] {hit.kind:<14} "
                  f"{_clip(hit.title, 55)}{conf}")
            if hit.detail:
                print(f"        {c('90', _clip(hit.detail, 100))}")
            if hit.url:
                print(f"        {c('34', hit.url)}")
        print()
    if stream is not None:
        render_coverage(stream)
    else:
        cached = getattr(case, "coverage", None)
        if cached:
            render_coverage(summary=cached)


def pin_hit(case: Case, idx: int) -> None:
    if 0 <= idx < len(case.hits):
        if idx in case.pins:
            case.pins.remove(idx)
        else:
            case.pins.append(idx)


def _change_text(value: Any) -> str:
    """Show a real zero; only missing values become a dash."""
    return "-" if value is None or value == "" else str(value)


def report(case: Case, stream: Optional[Stream]) -> None:
    print(f"\n{c('36', '═' * 66)}")
    print(f"  {c('1;36', 'REPORT')} — {case.target}")
    print(f"{c('36', '═' * 66)}\n")

    high = [h for h in case.hits if h.confidence >= 85]
    mid = [h for h in case.hits if 60 <= h.confidence < 85]
    low = [h for h in case.hits if h.confidence < 60]
    print(f"  {c('32', 'high (85+)')}: {len(high)}")
    print(f"  {c('33', 'medium (60-84)')}: {len(mid)}")
    print(f"  {c('90', 'low (<60)')}: {len(low)}")

    if stream:
        checked = stream.scanned or stream.checked
        print(f"  {c('90', f'sites checked: {checked}')}")
        print(f"  {c('90', f'duration: {stream.duration:.1f}s')}")
    if case.clusters:
        print(f"  {c('90', f'identity clusters: {len(case.clusters)}')}")
    print()

    if case.clusters:
        print(f"  {c('36', 'IDENTITY CLUSTERS')}")
        for cluster in case.clusters[:6]:
            members = cluster.get("members") or []
            print(f"    {c('1', _clip(cluster.get('label', '?'), 40))} "
                  f"score {cluster.get('score', 0)}"
                  f" · {len(members)} profiles")
            if cluster.get("evidence"):
                print(f"      {c('90', _clip(', '.join(cluster['evidence']), 80))}")
            for member in members[:4]:
                print(f"      · [{member['source']}] "
                      f"{_clip(member['title'], 50)}")
        print()

    if stream and stream.reject_reasons:
        print(f"  {c('36', 'REJECTED BY REASON')}")
        for reason, count in sorted(stream.reject_reasons.items(),
                                    key=lambda x: -x[1])[:8]:
            print(f"    {reason:<20}: {count}")
        print()

    pivots = [h for h in case.hits if h.source.endswith("-pivot")]
    if pivots:
        print(f"  {c('36', 'CONNECTION PIVOTS')}")
        for hit in pivots:
            print(f"    · [{hit.source}] {hit.kind}: "
                  f"{_clip(hit.title, 55)}")
        print()

    discord_hits = [h for h in case.hits
                    if "discord" in h.kind.lower() or "discord" in h.source.lower()]
    if discord_hits:
        print(f"  {c('36', 'DISCORD')}")
        for hit in discord_hits:
            print(f"    · [{hit.source}] {hit.kind}: "
                  f"{_clip(hit.title, 55)}")
            if hit.detail:
                print(f"      {c('90', _clip(hit.detail, 90))}")
        print()

    if stream and stream.changes:
        print(f"  {c('36', 'CHANGED FIELDS')}")
        for change in stream.changes[:12]:
            before = _clip(_change_text(change.get("before")), 38)
            after = _clip(_change_text(change.get("after")), 38)
            print(f"    ~ [{change['source']}] {change['field']}: "
                  f"{before} -> {after}")
        print()

    if stream and (stream.diff_new or stream.diff_gone):
        print(f"  {c('36', 'CHANGES SINCE LAST RUN')}")
        for hit in stream.diff_new[:10]:
            print(f"    {c('32', '+')} [{hit.source}] {_clip(hit.title, 55)}")
        for hit in stream.diff_gone[:10]:
            print(f"    {c('31', '-')} [{hit.source}] {_clip(hit.title, 55)}")
        print()

    if not case.hits:
        print(f"  {c('33', 'no verified hits. inspect the reject counts above.')}\n")
        print(f"  {c('36', 'NEXT')}")
        for step in next_steps(case.target, case.target_type):
            print(f"    · {step}")
        print()


def case_payload(case: Case, stream: Optional[Stream] = None) -> dict:
    stats = {"hits": len(case.hits)}
    if stream:
        stats.update({
            "sites_checked": stream.scanned or stream.checked,
            "duration_sec": round(stream.duration, 2),
            "reject_reasons": dict(stream.reject_reasons),
        })
        if getattr(stream, "skipped", None):
            stats["modules_skipped"] = dict(stream.skipped)
        dead = len(getattr(stream, "health_skipped", []) or [])
        if dead:
            stats["sites_skipped_dead"] = dead
    payload = {
        "tool": "tdox",
        "version": VERSION,
        "case_id": case.case_id,
        "target": case.target,
        "target_type": case.target_type,
        "created": case.created,
        "notes": case.notes,
        "pins": case.pins,
        "stats": stats,
        "site_results": case.site_results,
        "hits": [asdict(h) for h in case.hits],
        "entities": {k: asdict(v) for k, v in case.entities.items()},
        "graph": case.graph,
        "clusters": case.clusters,
        "dossier": case.dossier,
        "exposure": case.exposure,
        "trace": case.trace,
        "chain": trace_paths(case.trace, 5) if case.trace else [],
    }
    if not case.hits:
        payload["next"] = next_steps(case.target, case.target_type)
    if stream and (stream.diff_new or stream.diff_gone or stream.changes):
        payload["diff"] = {
            "new": [asdict(h) for h in stream.diff_new],
            "gone": [asdict(h) for h in stream.diff_gone],
            "changed": stream.changes,
        }
    return payload


def batch_payload(cases) -> dict:
    return {
        "tool": "tdox",
        "version": VERSION,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "results": [case_payload(case, stream) for case, stream in cases],
    }


def export_case(case: Case, path: Optional[Path] = None,
                stream: Optional[Stream] = None) -> Path:
    if path is None:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = OUTDIR / f"case-{case.case_id}-{ts}.json"
    path = Path(path).expanduser()
    _atomic_write_text(path, json.dumps(case_payload(case, stream),
                                        indent=2, default=str) + "\n")
    return path


def _csv_cell(value: Any) -> Any:
    """Stop spreadsheet formula injection in a text cell."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@",
                                                     "\t", "\r")):
        return "'" + value
    return value


def export_csv(hits: Iterable[Hit], path: Optional[Path] = None,
               target: str = "") -> Path:
    if path is None:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = OUTDIR / f"hits-{ts}.csv"
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with tmp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["target", "source", "kind", "title", "detail", "url",
                         "confidence"])
        for hit in sort_hits(hits):
            writer.writerow([_csv_cell(value) for value in (
                target, hit.source, hit.kind, hit.title,
                hit.detail, hit.url, hit.confidence)])
    os.replace(tmp, path)
    return path


def _md_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|") \
        .replace("\n", " ").strip()


def export_markdown(case: Case, stream: Optional[Stream] = None,
                    path: Optional[Path] = None) -> Path:
    if path is None:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = OUTDIR / f"case-{case.case_id}-{ts}.md"
    lines = [
        f"# TDOX report — {case.target}",
        "",
        f"- case: `{case.case_id}`",
        f"- type: {case.target_type}",
        f"- created: {case.created}",
        f"- hits: {len(case.hits)}",
    ]
    if stream:
        lines.append(f"- sites checked: {stream.scanned or stream.checked}")
        lines.append(f"- duration: {stream.duration:.1f}s")
    if case.clusters:
        lines.append(f"- identity clusters: {len(case.clusters)}")
    dossier = case.dossier or {}
    if dossier.get("found"):
        lines += ["", "## Identity (real data)", "",
                  "| field | value | tier | sources | source path | confidence |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for label, key in IDENTITY_ROWS:
            for row in (dossier.get(key) or [])[:5]:
                lead = (" (lead)" if _identity_row_is_lead(case, row)
                        else "")
                paths = "; ".join(
                    f"[{_identity_tier_label(ev.get('tier', ''))}] "
                    + str(ev.get("path") or ev.get("via") or "")
                    for ev in (row.get("evidence") or [])[:4])
                lines.append(
                    f"| {label} | {_md_cell(row['value'])} | "
                    f"{_md_cell(_identity_tier_label(row.get('tier', ''), bool(row.get('own')), bool(row.get('similar_handle'))))} | "
                    f"{_md_cell(', '.join(row['sources']))} | "
                    f"{_md_cell(paths)} | {row['confidence']}{lead} |")
        lines += ["", f"Identity confidence: **{dossier.get('confidence', 0)}%**",
                  ""]
        if dossier.get("summary"):
            lines.append(f"- summary: {dossier['summary']}")
        if dossier.get("verdict"):
            lines.append(f"- verdict: {dossier['verdict']}")
        for cand in (dossier.get("candidates") or [])[:8]:
            why = ("; ".join(cand.get("signals") or cand.get("conflicts") or [])
                   or "only the same handle")
            lines.append(
                f"- candidate: `{_md_cell(cand.get('source'))}` — "
                f"{_md_cell(cand.get('title'))}: {_md_cell(cand.get('verdict'))}"
                f" ({_md_cell(why)})")
        lines.append("")
    exposure = case.exposure or exposure_summary(case)
    if exposure.get("found"):
        lines += ["", "## Exposure", ""]
        if exposure.get("records"):
            lines.append(f"- leaked records: {exposure['records']}")
        if exposure.get("breaches"):
            lines.append(f"- breach sources: {exposure['breaches']}")
        if exposure.get("stealers"):
            lines.append(f"- infostealer logs: {exposure['stealers']}")
        if exposure.get("pastes"):
            lines.append(f"- pastes: {exposure['pastes']}")
        if exposure.get("fields"):
            lines.append("- data classes: " +
                         ", ".join(exposure["fields"][:10]))
        if exposure.get("sources"):
            lines.append("- sources: " + ", ".join(exposure["sources"][:8]))
        weak = []
        if exposure.get("weak_records"):
            weak.append(f"{exposure['weak_records']} "
                        f"{_plural(exposure['weak_records'], 'leaked record')}")
        if exposure.get("weak_breaches"):
            weak.append(f"{exposure['weak_breaches']} "
                        f"{_plural(exposure['weak_breaches'], 'breach source')}")
        if exposure.get("weak_stealers"):
            weak.append(f"{exposure['weak_stealers']} "
                        f"{_plural(exposure['weak_stealers'], 'stealer log')}")
        if weak:
            lines.append("- same handle, not proof: " + " · ".join(weak))
        lines.append("")
    trace = case.trace or []
    if trace:
        lines += ["", "## Trace", "",
                  "| step | type | value | from | hits |",
                  "| --- | --- | --- | --- | --- |"]
        for step in trace:
            lines.append(
                f"| {step.get('depth', 1)} | {_md_cell(step.get('kind'))} | "
                f"{_md_cell(step.get('value'))} | "
                f"{_md_cell(step.get('from'))} | "
                f"{step.get('total_hits', 0)} |")
        chains = trace_paths(trace)
        if chains:
            lines += ["", "Chain: " + " · ".join(
                f"`{_md_cell(chain)}`" for chain in chains)]
    lines += ["", "## Hits", "",
              "| source | kind | title | detail | confidence | url |",
              "| --- | --- | --- | --- | --- | --- |"]
    for hit in case.hits:
        url = f"[link]({hit.url})" if hit.url.startswith("http") else ""
        lines.append(f"| {_md_cell(hit.source)} | {_md_cell(hit.kind)} | "
                     f"{_md_cell(hit.title)} | {_md_cell(hit.detail)} | "
                     f"{hit.confidence} | {url} |")
    if case.clusters:
        lines += ["", "## Identity clusters", ""]
        for cluster in case.clusters:
            lines.append(f"### {_md_cell(cluster.get('label', 'cluster'))} "
                         f"(score {cluster.get('score', 0)})")
            lines.append("")
            lines.append("Evidence: " + ", ".join(cluster.get("evidence") or []))
            lines.append("")
            for member in cluster.get("members") or []:
                lines.append(f"- `{_md_cell(member['source'])}` — "
                             f"{_md_cell(member['title'])}")
            lines.append("")
    if stream and stream.reject_reasons:
        lines += ["", "## Rejected by reason", ""]
        for reason, count in sorted(stream.reject_reasons.items(),
                                    key=lambda x: -x[1]):
            lines.append(f"- `{reason}`: {count}")
    if stream and (stream.diff_new or stream.diff_gone or stream.changes):
        lines += ["", "## Changes since last run", ""]
        for hit in stream.diff_new:
            lines.append(f"- new: `{hit.source}` — {_md_cell(hit.title)}")
        for hit in stream.diff_gone:
            lines.append(f"- gone: `{hit.source}` — {_md_cell(hit.title)}")
        for change in stream.changes:
            lines.append(
                f"- changed `{change['field']}` on `{change['source']}`: "
                f"{_md_cell(change.get('before'))} → "
                f"{_md_cell(change.get('after'))}")
    path = Path(path).expanduser()
    _atomic_write_text(path, "\n".join(lines) + "\n")
    return path


def export_html(case: Case, stream: Optional[Stream] = None,
                path: Optional[Path] = None) -> Path:
    if path is None:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = OUTDIR / f"case-{case.case_id}-{ts}.html"
    esc = html.escape

    def safe_url(url: str) -> str:
        return esc(url) if str(url).startswith("http") else ""

    rows = []
    for hit in case.hits:
        url = safe_url(hit.url)
        link = (f'<a href="{url}" rel="noopener noreferrer">{url}</a>'
                if url else "")
        extra = hit.extra or {}
        evidence = extra.get("evidence")
        note = ""
        if isinstance(evidence, dict) and evidence:
            note = (f"<div class=ev>HTTP {esc(str(evidence.get('status', '')))}"
                    f" · sha256:{esc(str(evidence.get('sha256', '')))}"
                    f" · {esc(str(evidence.get('retrieved_at', '')))}</div>")
        variant = extra.get("variant")
        if variant:
            note += f"<div class=ev>alias: {esc(str(variant))}</div>"
        confidence = (f'<div class=bar><span style="width:'
                      f'{max(0, min(100, hit.confidence))}%"></span></div>'
                      f'{hit.confidence}')
        rows.append(
            "<tr>"
            f"<td>{esc(hit.source)}</td><td>{esc(hit.kind)}</td>"
            f"<td>{esc(hit.title)}</td>"
            f"<td>{esc(hit.detail)}{note}</td>"
            f"<td>{confidence}</td><td>{link}</td></tr>")
    rejects = ""
    if stream and stream.reject_reasons:
        items = "".join(
            f"<li><code>{esc(reason)}</code>: {count}</li>"
            for reason, count in sorted(stream.reject_reasons.items(),
                                        key=lambda x: -x[1]))
        rejects = f"<h2>Rejected by reason</h2><ul>{items}</ul>"
    diff = ""
    if stream and (stream.diff_new or stream.diff_gone or stream.changes):
        added = "".join(
            f"<li class=add>+ {esc(hit.source)} — {esc(hit.title)}</li>"
            for hit in stream.diff_new)
        gone = "".join(
            f"<li class=del>- {esc(hit.source)} — {esc(hit.title)}</li>"
            for hit in stream.diff_gone)
        changed = "".join(
            f"<li>~ {esc(change['source'])} · {esc(change['field'])}: "
            f"{esc(_change_text(change.get('before')))} → "
            f"{esc(_change_text(change.get('after')))}</li>"
            for change in stream.changes)
        diff = (f"<h2>Changes since last run</h2>"
                f"<ul>{added}{gone}{changed}</ul>")
    checked = (stream.scanned or stream.checked) if stream else 0
    high = sum(1 for hit in case.hits if hit.confidence >= 85)
    cards = (
        '<div class=cards>'
        f'<div class=card><b>{len(case.hits)}</b><span>hits</span></div>'
        f'<div class=card><b>{high}</b><span>high confidence</span></div>'
        f'<div class=card><b>{checked}</b><span>sites checked</span></div>'
        f'<div class=card><b>{len(case.clusters)}</b>'
        '<span>identity clusters</span></div>'
        '</div>'
    )
    clusters_html = ""
    if case.clusters:
        blocks = []
        for cluster in case.clusters:
            members = "".join(
                f"<li><code>{esc(str(m.get('source', '')))}</code> — "
                f"{esc(str(m.get('title', '')))}</li>"
                for m in (cluster.get("members") or []))
            blocks.append(
                f"<div class=cluster><h3>{esc(str(cluster.get('label', '')))} "
                f"<small>score {cluster.get('score', 0)}</small></h3>"
                f"<p class=meta>{esc(', '.join(cluster.get('evidence') or []))}</p>"
                f"<ul>{members}</ul></div>")
        clusters_html = ("<h2>Identity clusters</h2>" + "".join(blocks))
    timing = (f"{stream.duration:.1f}s" if stream else "unknown")
    method = (
        '<p class=method>Read-only public-data check. Each profile hit is '
        'verified by the page identity fields (title, h1, og:title, '
        'twitter:title) and negative evidence. Evidence records the HTTP '
        'status, a content hash and the retrieval time. No paid breach or '
        'credit data is used.</p>')
    identity = case.dossier or build_identity(case)
    identity_html = ""
    if identity.get("found"):
        rows_id = []
        for label, key in IDENTITY_ROWS:
            for row in (identity.get(key) or [])[:5]:
                lead = (' <span class=lead>lead</span>'
                        if _identity_row_is_lead(case, row) else "")
                paths = []
                for ev in (row.get("evidence") or [])[:4]:
                    text = esc("[" + _identity_tier_label(ev.get("tier", ""))
                               + "] " + str(ev.get("path") or ev.get("via") or ""))
                    url = safe_url(ev.get("url") or "")
                    if url:
                        text += (f' <a href="{url}" rel="noopener noreferrer">'
                                'source</a>')
                    paths.append(text)
                rows_id.append(
                    f"<tr><td>{esc(label)}</td>"
                    f"<td><b>{esc(str(row['value']))}</b></td>"
                    f"<td>{esc(_identity_tier_label(row.get('tier', ''), bool(row.get('own')), bool(row.get('similar_handle'))))}</td>"
                    f"<td>{esc(', '.join(row['sources']))}</td>"
                    f"<td class=ev>{'<br>'.join(paths)}</td>"
                    f"<td>{row['confidence']}{lead}</td></tr>")
        summary_html = "".join(
            f"<p class=meta>{label}: {esc(str(identity[key]))}</p>"
            for label, key in (("summary", "summary"), ("verdict", "verdict"))
            if identity.get(key))
        cand_html = "".join(
            f"<p class=meta>candidate {esc(str(cand.get('source', '')))} — "
            f"{esc(str(cand.get('title', '')))}: "
            f"{esc(str(cand.get('verdict', '')))} ("
            f"{esc('; '.join(cand.get('signals') or cand.get('conflicts') or []) or 'only the same handle')}"
            " )</p>"
            for cand in (identity.get("candidates") or [])[:6])
        identity_html = (
            f"<h2>Identity <small>{identity.get('confidence', 0)}% · "
            f"{len(identity.get('sources') or [])} sources</small></h2>"
            f"{summary_html}{cand_html}"
            "<p class=meta>tier: target = the target's own record, "
            "linked = reached by a real identifier, "
            "same handle = not proof</p>"
            "<table><thead><tr><th>field</th><th>value</th><th>tier</th>"
            "<th>sources</th><th>source path</th><th>confidence</th></tr></thead>"
            "<tbody>" + "".join(rows_id) + "</tbody></table>")
    exposure = case.exposure or exposure_summary(case)
    exposure_html = ""
    if exposure.get("found"):
        chips = []
        for value, label in ((exposure.get("records"), "leaked record"),
                             (exposure.get("breaches"), "breach source"),
                             (exposure.get("stealers"), "stealer log"),
                             (exposure.get("pastes"), "paste")):
            if value:
                chips.append(f"<div class=card><b>{value}</b>"
                             f"<span>{esc(_plural(value, label))}</span></div>")
        weak = []
        if exposure.get("weak_records"):
            weak.append(f"{exposure['weak_records']} "
                        f"{_plural(exposure['weak_records'], 'leaked record')}")
        if exposure.get("weak_breaches"):
            weak.append(f"{exposure['weak_breaches']} "
                        f"{_plural(exposure['weak_breaches'], 'breach source')}")
        if exposure.get("weak_stealers"):
            weak.append(f"{exposure['weak_stealers']} "
                        f"{_plural(exposure['weak_stealers'], 'stealer log')}")
        meta = []
        if exposure.get("fields"):
            meta.append("<p class=meta>data classes: "
                        + esc(", ".join(exposure["fields"][:10])) + "</p>")
        if exposure.get("sources"):
            meta.append("<p class=meta>breach sources: "
                        + esc(", ".join(exposure["sources"][:8])) + "</p>")
        if weak:
            meta.append("<p class=meta>same handle, not proof: "
                        + esc(" · ".join(weak)) + "</p>")
        chips_html = ("<div class=cards>" + "".join(chips) + "</div>"
                      if chips else "")
        exposure_html = "<h2>Exposure</h2>" + chips_html + "".join(meta)
    trace = case.trace or []
    trace_html = ""
    if trace:
        rows_trace = "".join(
            f"<tr><td>{step.get('depth', 1)}</td>"
            f"<td>{esc(str(step.get('kind', '')))}</td>"
            f"<td><b>{esc(str(step.get('value', '')))}</b></td>"
            f"<td>{esc(str(step.get('from', '')))}</td>"
            f"<td>{step.get('total_hits', 0)}</td></tr>"
            for step in trace)
        chains = trace_paths(trace)
        chain_box = ("<div class=chain>" + "".join(
            f"<div>{esc(chain)}</div>" for chain in chains) + "</div>"
            if chains else "")
        trace_html = (
            "<h2>Trace</h2>" + chain_box +
            "<table><thead><tr><th>step</th><th>type</th><th>value</th>"
            "<th>from</th><th>hits</th></tr></thead><tbody>" +
            rows_trace + "</tbody></table>")
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TDOX {VERSION} report — {esc(case.target)}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem;
max-width:1200px;color:#111}}
h1{{font-size:1.5rem;margin-bottom:.2rem}}
.meta{{color:#555;margin:.1rem 0}}
table{{border-collapse:collapse;width:100%;font-size:.9rem;margin-top:1rem}}
th,td{{border:1px solid #ddd;padding:.4rem .5rem;text-align:left;
vertical-align:top}}
th{{background:#f4f4f4;position:sticky;top:0}}
a{{color:#0645ad;word-break:break-all}}
.add{{color:#0a6b2d}} .del{{color:#a10f0f}}
code{{background:#f3f3f3;padding:.1rem .3rem;border-radius:3px}}
.cards{{display:flex;gap:.75rem;flex-wrap:wrap;margin:1.2rem 0}}
.card{{border:1px solid #ddd;border-radius:8px;padding:.6rem .9rem;
min-width:8rem;background:#fafafa}}
.card b{{display:block;font-size:1.5rem;line-height:1.2}}
.card span{{color:#555;font-size:.8rem}}
.bar{{background:#eee;border-radius:3px;height:6px;width:70px;
margin-bottom:.2rem}}
.bar span{{display:block;background:#2d7a46;height:6px;border-radius:3px}}
.ev{{color:#777;font-size:.75rem;margin-top:.25rem}}
h2{{font-size:1.15rem;margin-top:1.8rem}}
h2 small{{color:#777;font-weight:400;font-size:.8rem}}
.lead{{color:#9a5b00;font-size:.7rem;border:1px solid #e2c08d;
border-radius:3px;padding:.05rem .3rem}}
.cluster{{border:1px solid #e2e2e2;border-radius:8px;padding:.4rem .9rem;
margin:.6rem 0}}
.cluster h3{{margin:.4rem 0}}
.cluster small{{color:#777;font-weight:400}}
.chain{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
font-size:.82rem;background:#f7f7f7;border:1px solid #e5e5e5;
border-radius:8px;padding:.6rem .8rem;margin:.8rem 0;
overflow-wrap:anywhere}}
.method{{color:#666;font-size:.8rem;margin-top:1.5rem;border-top:1px
solid #eee;padding-top:.7rem}}
</style></head>
<body>
<h1>TDOX report — {esc(case.target)}</h1>
<p class=meta>case {esc(case.case_id)} · {esc(case.target_type)} ·
created {esc(case.created)} · {timing}</p>
{cards}
{identity_html}
{exposure_html}
{trace_html}
<h2>Hits</h2>
<table><thead><tr><th>source</th><th>kind</th><th>title</th>
<th>detail</th><th>confidence</th><th>url</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{clusters_html}
{rejects}
{diff}
{method}
</body></html>
"""
    path = Path(path).expanduser()
    _atomic_write_text(path, doc)
    return path


def export_batch_csv(cases, path: Path) -> Path:
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with tmp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["target", "source", "kind", "title", "detail", "url",
                         "confidence"])
        for case, _stream in cases:
            for hit in case.hits:
                writer.writerow([_csv_cell(value) for value in (
                    case.target, hit.source, hit.kind,
                    hit.title, hit.detail, hit.url, hit.confidence)])
    os.replace(tmp, path)
    return path


def _hit_brief(hit: Hit) -> dict:
    return {"source": hit.source, "kind": hit.kind, "title": hit.title,
            "detail": hit.detail, "url": hit.url,
            "confidence": hit.confidence}


def build_alert(case: Case, stream: Stream) -> dict:
    """Build a Slack/Discord-compatible alert for changes since the last run."""
    lines = [f"TDOX change: {case.target} ({case.target_type})",
             f"case {case.case_id} · {len(case.hits)} hits"]
    for hit in stream.diff_new[:10]:
        lines.append(f"+ {hit.source}: {hit.title} ({hit.confidence})")
    for hit in stream.diff_gone[:10]:
        lines.append(f"- {hit.source}: {hit.title}")
    for change in stream.changes[:10]:
        lines.append(f"~ {change['source']}.{change['field']}: "
                     f"{_change_text(change.get('before'))} -> "
                     f"{_change_text(change.get('after'))}")
    text = "\n".join(lines)
    return {
        "content": text,
        "text": text,
        "tool": "tdox",
        "version": VERSION,
        "case_id": case.case_id,
        "target": case.target,
        "target_type": case.target_type,
        "new": [_hit_brief(hit) for hit in stream.diff_new],
        "gone": [_hit_brief(hit) for hit in stream.diff_gone],
        "changed": stream.changes,
    }


def send_webhook(url: str, payload: dict, timeout: float = 10.0) -> bool:
    if not _is_http_url(url):
        sys.stderr.write("  webhook failed: ValueError: "
                         "url must be http or https\n")
        return False
    data = json.dumps(payload, default=str).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= int(response.status) < 300
    except (urllib.error.URLError, OSError, ValueError) as exc:
        sys.stderr.write(f"  webhook failed: {type(exc).__name__}: {exc}\n")
        return False


def notify_change(case: Case, stream: Stream) -> bool:
    if not CFG.webhook:
        return False
    if not (stream.diff_new or stream.diff_gone or stream.changes):
        return False
    ok = send_webhook(CFG.webhook, build_alert(case, stream))
    if not CFG.quiet:
        state = "sent" if ok else "failed"
        print(f"  webhook {state}: {len(stream.diff_new)} new, "
              f"{len(stream.diff_gone)} gone, {len(stream.changes)} changed",
              file=sys.stderr)
    return ok


async def _audit_probe(session, site: dict, username: str, limiter) -> tuple:
    probe_user = username
    strip_chars = site.get("strip_bad_char") or ""
    if strip_chars:
        probe_user = username.translate(
            {ord(ch): None for ch in str(strip_chars)})
    url = _expand_url(site.get("probe_tpl") or site["url_tpl"], "", probe_user)
    headers = {**HEADERS, **(site.get("headers") or {})}
    data = None
    if (site.get("method") or "GET").upper() == "POST" and site.get("body_tpl"):
        data = (str(site["body_tpl"]).replace("{account}", probe_user)
                .replace("{username}", probe_user).replace("{u}", probe_user))
    page = await fetch_page(session, site.get("method") or "GET", url,
                            headers=headers, data=data, limiter=limiter)
    if page.error:
        return "error", page.error, page
    found, reason, _confidence = wmn_verdict(page, site, probe_user)
    if found:
        state = "pass"
    elif reason == "wmn-absent":
        state = "fail"
    else:
        state = "unknown"
    return state, reason, page


async def audit_wmn(limit: int = 10, write_json: bool = True) -> int:
    """Self-audit WhatsMyName entries against their own canary usernames."""
    connector = aiohttp.TCPConnector(limit=max(8, CFG.concurrency * 2),
                                     ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
    limiter = HostLimiter(CFG.per_host, CFG.rate)
    async with aiohttp.ClientSession(connector=connector, headers=HEADERS,
                                     timeout=timeout) as session:
        stream = Stream()
        data = await fetch_wmn_data(session, stream)
        if not data:
            sys.stderr.write("  audit: no WhatsMyName registry available\n")
            return 1
        sites = [site for site in wmn_sites_from_data(data) if site.get("known")]
        if not sites:
            sys.stderr.write("  audit: registry has no canary usernames\n")
            return 1
        sample = random.Random(2026).sample(sites, min(limit, len(sites)))
        sem = asyncio.Semaphore(max(1, min(CFG.concurrency, 8)))

        async def job(site):
            async with sem:
                state, reason, page = await _audit_probe(
                    session, site, site["known"][0], limiter)
            return {"site": site["name"], "category": site["category"],
                    "canary": site["known"][0], "state": state,
                    "reason": reason, "status": page.status}

        rows = await asyncio.gather(*(job(site) for site in sample))

    passed = sum(1 for row in rows if row["state"] == "pass")
    failed = sum(1 for row in rows if row["state"] == "fail")
    unknown = sum(1 for row in rows if row["state"] == "unknown")
    errors = len(rows) - passed - failed - unknown
    decisive = passed + failed
    rate = round(100 * passed / decisive, 1) if decisive else 0.0
    print(f"\n  {c('36', 'CANARY AUDIT')} — {len(rows)} WhatsMyName entries")
    print(f"  {'site':<26} {'state':<8} reason")
    order = {"pass": 0, "fail": 1, "unknown": 2, "error": 3}
    for row in sorted(rows, key=lambda item: (order.get(item["state"], 9),
                                             item["site"])):
        mark = {"pass": c("32", "pass"), "fail": c("31", "fail"),
                "unknown": c("33", "unknown")}.get(row["state"],
                                                    c("33", "error"))
        padding = " " * max(0, 7 - len(row["state"]))
        print(f"  {row['site'][:26]:<26} {mark}{padding} {row['reason']}")
    print(f"\n  pass {passed} · fail {failed} · unknown {unknown} "
          f"· error {errors} · pass rate {rate}% of {decisive} decisive")
    print("  fail means the canary was clearly absent; unknown means blocked "
          "or changed layout.")
    print("  Neither is a miss of your target.\n")
    if write_json and CFG.json_out is not None:
        payload = {"tool": "tdox", "version": VERSION,
                   "kind": "wmn-canary-audit", "reliability": rate,
                   "passed": passed, "failed": failed, "unknown": unknown,
                   "errors": errors, "results": rows}
        _write_output(CFG.json_out, json.dumps(payload, indent=2) + "\n")
    return 0


# --------------------------------------------------------------------------
# interactive menu
# --------------------------------------------------------------------------


def _ask(prompt: str) -> Optional[str]:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return None


def summary_line(case: Case, stream: Optional[Stream] = None) -> str:
    high = sum(1 for hit in case.hits if hit.confidence >= 85)
    duration = f"  {stream.duration:.1f}s" if stream else ""
    return f"{case.target:<28} {len(case.hits):>4} hits  {high:>3} high{duration}"


TARGET_TYPES = {"1": "username", "2": "email", "3": "discord_id",
                "4": "phone", "5": "ip", "6": "domain", "7": "wallet",
                "8": "url", "9": "steam", "10": "roblox"}


def _pause(text: str = "\n  press enter…") -> None:
    _ask(text)


def _term_width() -> int:
    try:
        cols = os.get_terminal_size().columns
    except OSError:
        cols = 80
    return max(64, min(88, cols - 2))


def _rule(label: str = "") -> None:
    width = _term_width()
    if label:
        tail = max(0, width - len(label) - 3)
        print(f"\n  {c('36', label)} {c('90', '─' * tail)}")
    else:
        print("  " + c("90", "─" * width))


def _screen(title: str) -> None:
    clear_screen(force=True)
    if not CFG.no_banner:
        for line in BANNER:
            print(c("36", line))
    print(f"\n  {c('1;36', title)}")
    _rule()


def _ask_int(prompt: str, default: int, low: int, high: int) -> int:
    raw = _ask(prompt)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        print(f"  keep {default}")
        return default
    if not low <= value <= high:
        print(f"  keep {default} (range {low}-{high})")
        return default
    return value


def registry_label() -> str:
    if CFG.no_bundle:
        return "registries only (maigret + wmn)"
    if CFG.full:
        return "full (bundle + maigret + wmn)"
    return f"bundle ({len(BUNDLED)})"


def db_overview(conn) -> dict:
    try:
        cases, targets = conn.execute(
            "SELECT COUNT(*), COUNT(DISTINCT target) FROM cases").fetchone()
        hits = conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
    except sqlite3.Error:
        cases = targets = hits = 0
    return {"cases": int(cases or 0), "targets": int(targets or 0),
            "hits": int(hits or 0)}


def recent_cases(conn, limit: int = 4) -> List[dict]:
    try:
        rows = conn.execute(
            "SELECT c.case_id, c.target, c.target_type, c.created, "
            "(SELECT COUNT(*) FROM hits h WHERE h.case_id=c.case_id) "
            "FROM cases c ORDER BY c.created DESC, c.rowid DESC LIMIT ?",
            (limit,)).fetchall()
    except sqlite3.Error:
        return []
    return [{"case_id": row[0], "target": row[1], "target_type": row[2],
             "created": row[3], "hits": row[4]} for row in rows]


def collect_sites(apply_top: bool = True) -> List[dict]:
    sites: List[dict]
    if CFG.full or CFG.no_bundle:
        async def gather():
            async with aiohttp.ClientSession(headers=HEADERS) as session:
                stream = Stream()
                return await load_sites(session, stream, full=CFG.full,
                                        no_bundle=CFG.no_bundle)
        with contextlib.redirect_stdout(sys.stderr):
            sites = asyncio.run(gather())
    else:
        sites = list(BUNDLED)
    if CFG.sites_file:
        known = {site["name"] for site in sites}
        sites.extend(site for site in load_custom_sites(CFG.sites_file)
                     if site["name"] not in known)
    sites = dedupe_sites(filter_sites(sites))
    if apply_top and CFG.top:
        sites = sites[:CFG.top]
    return sorted(sites, key=lambda site: site.get("name", ""))


def _export_menu(conn, case: Case) -> None:
    while True:
        print("  export: j) json  c) csv  h) html  m) markdown  b) back")
        action = (_ask("  export › ") or "b").lower()
        if action in ("b", "q", ""):
            return
        try:
            if action == "j":
                path = export_case(case)
            elif action == "c":
                path = export_csv(case.hits, target=case.target)
            elif action == "h":
                path = export_html(case)
            elif action == "m":
                path = export_markdown(case)
            else:
                continue
            print(f"  written: {path}")
        except OSError as exc:
            print(f"  error: {exc}")
        _pause()


def _case_actions(conn, case: Case, pin: bool = True) -> None:
    while True:
        print()
        print("  v) view  r) report  e) export"
              + ("  p) pin" if pin else "")
              + "  t) trace  b) back")
        action = (_ask("  action › ") or "b").lower()
        if action in ("b", "q", ""):
            return
        if action == "v":
            render_board(case)
        elif action == "r":
            report(case, None)
            _pause()
        elif action == "e":
            _export_menu(conn, case)
        elif action == "t":
            code = trace_command(case.target, case.target_type,
                                 CFG.depth, conn=conn)
            if code not in (0, 3):
                print(f"  trace stopped (exit {code})")
            _pause()
        elif action == "p" and pin:
            value = _ask("  hit index › ")
            try:
                pin_hit(case, int(value))
                save_case(conn, case)
                render_board(case)
            except (TypeError, ValueError):
                print("  bad index")


def _menu_social_handle(platform: str, value: str) -> str:
    raw = str(value or "").strip()
    if platform == "facebook":
        return facebook_username(raw)
    if platform == "instagram":
        return instagram_username(raw)
    if platform == "snapchat":
        low = raw.lower()
        if "snapchat.com" in low:
            return _snapchat_handle_from_url(raw)
        handle = raw.strip().strip("/").lstrip("@")
        if handle.lower() in ("add", "spotlight", "discover", "stories"):
            return ""
        return handle if SNAPCHAT_HANDLE_RE.fullmatch(handle) else ""
    return ""


def _menu_direct_handle(platform: str, value: str) -> str:
    """Handle or profile URL for any direct platform lookup."""
    if platform in ("facebook", "instagram", "snapchat"):
        return _menu_social_handle(platform, value)
    if platform in ("twitter", "x"):
        return twitter_username(value)
    if platform == "telegram":
        raw = str(value or "").strip()
        low = raw.lower()
        if "t.me/" in low or "telegram.me/" in low:
            text = raw if "://" in raw else "https://" + raw
            parsed = urlparse(text)
            host = _platform_base_host(parsed.hostname or "")
            if host not in ("t.me", "telegram.me"):
                return ""
            parts = [part for part in parsed.path.split("/") if part]
            if not parts or parts[0].lower() in (
                    "s", "joinchat", "addstickers", "proxy", "socks",
                    "share", "iv"):
                return ""
            raw = parts[0]
        handle = raw.strip().strip("/").lstrip("@")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{2,31}", handle):
            return ""
        return handle
    return ""


def _direct_social(conn, platform: str) -> None:
    platform = str(platform or "").strip().lower()
    if platform == "x":
        platform = "twitter"
    if platform not in ("facebook", "instagram", "snapchat",
                        "twitter", "telegram"):
        return
    _screen(f"{platform} · direct lookup")
    print("  public profile only · enter b to go back")
    raw = _ask(f"  {platform} handle or profile URL › ")
    if raw is None or raw.strip().lower() in ("", "b", "back", "q"):
        return
    handle = _menu_direct_handle(platform, raw)
    if not handle:
        print(f"\n  error: invalid {platform} handle or profile URL")
        _pause()
        return
    print(f"\n  target   {handle}")
    print(f"  source   {platform} direct\n")

    async def probe():
        stream = Stream()
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(
                headers=HEADERS, timeout=timeout) as session:
            if platform == "facebook":
                hits = await facebook_lookup(session, handle, stream, limiter)
            elif platform == "instagram":
                hits = await instagram_lookup(session, handle, stream, limiter)
            elif platform == "twitter":
                hits = await twitter_lookup(session, handle, stream, limiter)
            elif platform == "telegram":
                hits = await telegram_full(session, handle, stream, limiter)
            else:
                hits = await snapchat_full(session, handle, stream, limiter)
            hits = [hit for hit in hits if isinstance(hit, Hit)]
            if hits:
                hits = await chain_enrich(
                    session, hits, stream, limiter,
                    target=handle, target_type="username")
        return hits, stream

    try:
        hits, stream = asyncio.run(probe())
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    case = Case(case_id=secrets.token_hex(5), target=handle,
                target_type="username",
                created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    case.hits = sort_hits(dedupe_hits(
        hit for hit in hits if isinstance(hit, Hit)))
    build_graph(case)
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    persist_case(conn, case, stream)
    render_board(case)
    if not case.hits:
        print("  no public profile found for this handle "
              "(missing, private or blocked)")
    _pause()
    _case_actions(conn, case)


def _direct_email(conn) -> None:
    """Search one email address with every email source, without a grid."""
    _screen("email · direct lookup")
    print("  Gmail, Outlook, company mail · enter b to go back")
    raw = _ask("  email address › ")
    if raw is None or raw.strip().lower() in ("", "b", "back", "q"):
        return
    try:
        target = validate_target(raw.strip().lower(), "email")
    except ValueError as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    print(f"\n  target   {target}")
    print("  source   email direct\n")

    async def probe():
        stream = Stream()
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(
                headers=HEADERS, timeout=timeout) as session:
            hits = await identity_pass_email(session, target, stream, limiter)
            hits = [hit for hit in hits if isinstance(hit, Hit)]
            if hits:
                hits = await chain_enrich(
                    session, hits, stream, limiter,
                    target=target, target_type="email")
        return hits, stream

    try:
        hits, stream = asyncio.run(probe())
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    case = Case(case_id=secrets.token_hex(5), target=target,
                target_type="email",
                created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    case.hits = sort_hits(dedupe_hits(
        hit for hit in hits if isinstance(hit, Hit)))
    build_graph(case)
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    persist_case(conn, case, stream)
    render_board(case)
    if not case.hits:
        print("  no public records found for this email "
              "(mail servers alone do not reveal the person)")
    _pause()
    _case_actions(conn, case)


def _finish_direct_case(conn, target, target_type, hits, stream,
                        empty_message):
    case = Case(case_id=secrets.token_hex(5), target=target,
                target_type=target_type,
                created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    case.hits = sort_hits(dedupe_hits(
        hit for hit in hits if isinstance(hit, Hit)))
    build_graph(case)
    case.dossier = build_identity(case)
    case.exposure = exposure_summary(case)
    persist_case(conn, case, stream)
    render_board(case)
    if not case.hits:
        print(empty_message)
    _pause()
    _case_actions(conn, case)


def _direct_phone(conn) -> None:
    """Analyse one phone number and search public Telegram channels."""
    _screen("phone · direct lookup")
    print("  country, line type, carrier and timezone · enter b to go back")
    raw = _ask("  phone number › ")
    if raw is None or raw.strip().lower() in ("", "b", "back", "q"):
        return
    try:
        target = validate_target(raw.strip(), "phone")
    except ValueError as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    print(f"\n  target   {target}")
    print("  source   phone direct\n")

    async def probe():
        stream = Stream()
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(
                headers=HEADERS, timeout=timeout) as session:
            hits = await phone_lookup(session, target, stream, limiter)
            hits = [hit for hit in hits if isinstance(hit, Hit)]
            if hits:
                hits = await chain_enrich(
                    session, hits, stream, limiter,
                    target=target, target_type="phone")
        return hits, stream

    try:
        hits, stream = asyncio.run(probe())
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    _finish_direct_case(
        conn, target, "phone", hits, stream,
        "  no public records found for this phone "
        "(owner and carrier data are not public)")


def _direct_ip(conn) -> None:
    """Geo consensus, network, ASN, ports and co-hosts for one IP."""
    _screen("ip · direct lookup")
    print("  location, network, ASN, ports and co-hosts · enter b to go back")
    raw = _ask("  IP address › ")
    if raw is None or raw.strip().lower() in ("", "b", "back", "q"):
        return
    try:
        target = validate_target(raw.strip(), "ip")
    except ValueError as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    print(f"\n  target   {target}")
    print("  source   ip direct\n")

    async def probe():
        stream = Stream()
        limiter = HostLimiter(CFG.per_host, CFG.rate)
        timeout = aiohttp.ClientTimeout(total=max(30.0, CFG.timeout * 3))
        async with aiohttp.ClientSession(
                headers=HEADERS, timeout=timeout) as session:
            hits = await ip_lookup(session, target, stream, limiter)
            hits = [hit for hit in hits if isinstance(hit, Hit)]
            if hits:
                hits = await chain_enrich(
                    session, hits, stream, limiter,
                    target=target, target_type="ip")
        return hits, stream

    try:
        hits, stream = asyncio.run(probe())
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    _finish_direct_case(
        conn, target, "ip", hits, stream,
        "  no public records found for this IP")


def _new_investigation(conn) -> None:
    _screen("new investigation")
    print("  1 username   2 email   3 discord   4 phone")
    print("  5 ip         6 domain  7 wallet    8 url")
    print("  9 steam      10 roblox")
    print("  11 facebook  12 instagram  13 snapchat  14 x  15 telegram")
    choice = (_ask("  type [enter=auto] › ") or "").strip().lower()
    direct_platform = {
        "11": "facebook", "facebook": "facebook",
        "12": "instagram", "instagram": "instagram",
        "13": "snapchat", "snapchat": "snapchat",
        "14": "twitter", "x": "twitter", "twitter": "twitter",
        "15": "telegram", "telegram": "telegram",
    }.get(choice)
    if direct_platform:
        _direct_social(conn, direct_platform)
        return
    target = _ask("  target › ")
    if not target:
        return
    target_type = TARGET_TYPES.get(choice) or detect_target_type(target)
    try:
        target = validate_target(target, target_type)
    except ValueError as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    if target_type != "username":
        print(f"  {c('90', 'this target type uses its own enrichment path')}")
    depth = _ask(f"  registry [1 bundle / 2 full] "
                 f"(enter={'full' if CFG.full else 'bundle'}) › ") or ""
    full = CFG.full if depth not in ("1", "2") else depth == "2"
    top = _ask_int(f"  site limit (enter={CFG.top or 'all'}) › ",
                   CFG.top, 0, 100000)
    variants = CFG.variants
    if target_type == "username":
        variants = _ask_int(f"  alias variants 0-6 (enter={variants}) › ",
                            variants, 0, 6)
    print(f"\n  target   {target}  ({target_type})")
    print(f"  registry {'full' if full else 'bundle'} · limit "
          f"{top or 'all'} · variants {variants}")
    confirm = _ask("  start? [Y/n] › ")
    if confirm is None or confirm.lower() not in ("", "y", "yes"):
        return
    old = (CFG.full, CFG.no_bundle, CFG.top, CFG.variants)
    CFG.full, CFG.no_bundle, CFG.top, CFG.variants = full, False, top, variants
    case = None
    try:
        case, stream = run_single(conn, target, target_type)
        render_board(case)
        report(case, stream)
        _pause()
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"\n  error: {exc}")
        _pause()
    finally:
        CFG.full, CFG.no_bundle, CFG.top, CFG.variants = old
    if case is not None:
        _case_actions(conn, case)


def _batch_run(conn) -> None:
    _screen("batch scan")
    path = _ask("  targets file › ")
    if not path:
        return
    old_input = CFG.input_file
    CFG.input_file = path
    try:
        targets = _prepare_targets()
        if not targets:
            print("\n  no valid targets in that file.")
            _pause()
            return
        print(f"  {len(targets)} targets · registry {registry_label()}\n")
        code, cases = run_batch(conn, targets)
        print(f"\n  exit {code} · {len(cases)} cases saved")
        if cases and (_ask("  write CSV? [y/N] › ") or "n").lower() == "y":
            path_out = export_batch_csv(cases, OUTDIR /
                                        f"batch-{datetime.now():%Y%m%d-%H%M%S}.csv")
            print(f"  written: {path_out}")
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"  error: {exc}")
    finally:
        CFG.input_file = old_input
    _pause()


def _monitor(conn) -> None:
    _screen("monitor a target")
    print("  1 username   2 email   3 discord   4 phone")
    print("  5 ip         6 domain  7 wallet    8 url")
    print("  9 steam      10 roblox")
    choice = _ask("  type [enter=auto] › ") or ""
    target = _ask("  target › ")
    if not target:
        return
    target_type = TARGET_TYPES.get(choice) or detect_target_type(target)
    try:
        target = validate_target(target, target_type)
    except ValueError as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    interval = _ask_int("  interval seconds (min 10) › ", 300, 10, 86400)
    raw_hook = _ask(f"  webhook URL (enter={CFG.webhook or 'none'}, "
                    "'off' clears) › ")
    if raw_hook is None:
        return
    webhook = CFG.webhook or ""
    if raw_hook.lower() in ("off", "none", "-"):
        webhook = ""
    elif raw_hook:
        if _is_http_url(raw_hook.strip()):
            webhook = raw_hook.strip()
        else:
            print("  webhook must be http(s); monitor runs without it")
            webhook = ""
    old = (CFG.watch, CFG.diff, CFG.webhook)
    CFG.watch = float(interval)
    CFG.diff = True
    CFG.webhook = webhook
    print(f"\n  watching {target} every {interval}s. ctrl+c returns to the menu.\n")
    try:
        run_watch(conn, target, target_type)
    except KeyboardInterrupt:
        pass
    finally:
        CFG.watch, CFG.diff, CFG.webhook = old
    _pause()


def _open_case(conn, query: str = "") -> None:
    _screen("cases")
    cases = load_cases(conn)
    if query:
        needle = query.lower()
        cases = [case for case in cases
                 if needle in case.target.lower()
                 or needle in case.target_type.lower()]
    if not cases:
        print("\n  no matching cases.")
        _pause()
        return
    page = 0
    per_page = 12
    while True:
        _screen(f"cases · {len(cases)}")
        start = page * per_page
        chunk = cases[start:start + per_page]
        for offset, case in enumerate(chunk):
            high = sum(1 for hit in case.hits if hit.confidence >= 85)
            print(f"  {start + offset + 1:>3}) {case.target[:26]:<26} "
                  f"{case.target_type:<11} {len(case.hits):>3} hits "
                  f"{high:>2} high  {case.created[:16]}")
        if not chunk:
            print("  empty page")
        print(f"\n  page {page + 1}/{(len(cases) - 1) // per_page + 1}")
        choice = _ask("  number · n) next · p) prev · /) search · b) back › ")
        if choice is None or choice.lower() in ("b", "q", ""):
            return
        if choice.lower() == "n":
            page = min(page + 1, (len(cases) - 1) // per_page)
            continue
        if choice.lower() == "p":
            page = max(0, page - 1)
            continue
        if choice == "/":
            query = _ask("  search › ") or ""
            _open_case(conn, query)
            return
        try:
            number = int(choice)
        except ValueError:
            continue
        if not 1 <= number <= len(cases):
            continue
        case = cases[number - 1]
        render_board(case)
        _case_actions(conn, case)


def _site_health(conn) -> None:
    _screen("site health")
    stats = load_site_stats(conn)
    if not stats:
        print("\n  no site statistics yet. run a scan first.")
        _pause()
        return
    rows = sorted(stats.items(),
                  key=lambda item: -(item[1]["hits"] + 1) /
                  (item[1]["checked"] + 10))
    print(f"  {'site':<24} {'checked':>8} {'hits':>5} {'rate':>6}  last reason")
    for name, stat in rows[:30]:
        checked = max(1, int(stat["checked"]))
        rate = 100 * int(stat["hits"]) / checked
        print(f"  {name[:24]:<24} {stat['checked']:>8} {stat['hits']:>5} "
              f"{rate:>5.0f}%  {stat['last_reason']}")
    print("\n  blocked sites move down the queue; dead sites are skipped "
          "after 4 blocked checks (retried after 7 days).")
    _pause()


def _registry_browser() -> None:
    _screen("registry browser")
    print("  loading registry (cached after the first download)…")
    try:
        sites = collect_sites(apply_top=False)
    except Exception as exc:
        print(f"\n  error: {exc}")
        _pause()
        return
    if not sites:
        print("\n  no sites. try again online, or check --data-dir.")
        _pause()
        return
    counts: Dict[str, int] = {}
    for site in sites:
        key = site.get("category", "other")
        counts[key] = counts.get(key, 0) + 1
    summary = " · ".join(f"{key} {value}" for key, value in
                         sorted(counts.items(), key=lambda item: -item[1]))
    print(f"  {len(sites)} sites · {summary}\n")
    query = (_ask("  filter name/category/url (enter=all) › ") or "").lower()
    matched = [site for site in sites
               if not query or query in site.get("name", "").lower()
               or query in site.get("category", "").lower()
               or query in site.get("url_tpl", "").lower()]
    print(f"  {len(matched)} match\n")
    page = 0
    per_page = 16
    while True:
        chunk = matched[page * per_page:(page + 1) * per_page]
        if not chunk:
            break
        for site in chunk:
            print(f"  {site['name'][:22]:<22} {site.get('category','other'):<8} "
                  f"{site.get('url_tpl','')[:44]}")
        print(f"\n  page {page + 1}/{(len(matched) - 1) // per_page + 1}")
        key = (_ask("  n) next · p) prev · b) back › ") or "b").lower()
        if key == "n":
            page = min(page + 1, (len(matched) - 1) // per_page)
        elif key == "p":
            page = max(0, page - 1)
        else:
            return


def _site_audit() -> None:
    _screen("canary audit")
    print("  Each sample entry is checked with its own known username.")
    print("  This measures registry health, not your target.\n")
    count = _ask_int("  entries to test 1-100 › ", 10, 1, 100)
    print()
    try:
        asyncio.run(audit_wmn(count))
    except KeyboardInterrupt:
        return
    except Exception as exc:
        print(f"  error: {exc}")
    _pause()


def _toolbox() -> None:
    while True:
        _screen(f"toolbox · {len(TOOLKIT)} modules")
        for name, spec in sorted(TOOLKIT.items()):
            print(f"  {name:<13} {', '.join(spec['kinds'])[:24]:<24} "
                  f"{spec['help']}")
        name = _ask("\n  tool name (enter=back) › ")
        if not name:
            return
        spec = TOOLKIT.get(_tool_key(name))
        if spec is None:
            print("  unknown tool")
            _pause()
            continue
        target = _ask(f"  target for {name} ({'/'.join(spec['kinds'])}) › ")
        if not target:
            return
        target_type = CFG.target_type or detect_target_type(target)
        if target_type not in spec["kinds"]:
            if len(spec["kinds"]) == 1:
                target_type = spec["kinds"][0]
            else:
                print(f"  this tool takes {', '.join(spec['kinds'])}")
                _pause()
                continue
        try:
            target = validate_target(target, target_type)
        except ValueError as exc:
            print(f"\n  error: {exc}")
            _pause()
            continue
        try:
            run_tool(name.lower(), target, target_type)
        except KeyboardInterrupt:
            return
        except Exception as exc:
            print(f"  error: {exc}")
        _pause()


def _token_screen() -> None:
    _screen("discord · token")
    token = discord_token()
    source = discord_token_source()
    if token:
        print(f"  saved: {mask_token(token)} (from {source})")
    else:
        print("  no token: discord id checks run in public mode only")
    print("\n  1 find a token in the local Discord app")
    print("  2 paste a token (hidden input)")
    print("  3 check the saved token")
    print("  4 forget the token")
    print("  b back")
    choice = (_ask("\n  token › ") or "b").lower()
    if choice in ("b", "q", ""):
        return
    if choice == "1":
        find_token_command()
    elif choice == "2":
        save_token_command("")
    elif choice == "3":
        if not token:
            print("  no token saved")
        else:
            async def probe():
                async with aiohttp.ClientSession() as session:
                    return await _discord_whoami(session, token)
            user = asyncio.run(probe())
            if user:
                print(f"  token ok: {user.get('username')} "
                      f"(id {user.get('id')})")
            else:
                print("  token is not valid now; paste a fresh one")
    elif choice == "4":
        forget_token_command()
    _pause()


def _settings() -> None:
    while True:
        _screen("settings · session only")
        updater = read_updater_state()
        print(f"  1 registry       {registry_label()}")
        print(f"  2 fast mode      {CFG.fast}")
        print(f"  3 color          {not CFG.no_color}")
        print(f"  4 site limit     {CFG.top or 'all'}")
        print(f"  5 variants       {CFG.variants}")
        print(f"  6 concurrency    {CFG.concurrency}")
        print(f"  7 timeout        {CFG.timeout:g}s")
        print(f"  8 webhook        {CFG.webhook or 'off'}")
        print(f"  9 offline        {CFG.offline}")
        print(f"  u auto-update    {'on' if updater.get('enabled') else 'off'}")
        print(f"  d discord token  {discord_token_source() or 'not set'}")
        print("\n  Changes apply now and reset when you quit; "
              "auto-update is saved. b) back")
        choice = (_ask("  setting › ") or "b").lower()
        if choice in ("b", "q", ""):
            return
        if choice == "1":
            CFG.full = not CFG.full
            CFG.no_bundle = False
        elif choice == "2":
            CFG.fast = not CFG.fast
        elif choice == "3":
            CFG.no_color = not CFG.no_color
            init_color()
        elif choice == "4":
            CFG.top = _ask_int("  limit 0=all › ", CFG.top, 0, 100000)
        elif choice == "5":
            CFG.variants = _ask_int("  variants 0-6 › ", CFG.variants, 0, 6)
        elif choice == "6":
            CFG.concurrency = _ask_int("  concurrency 1-128 › ",
                                       CFG.concurrency, 1, 128)
        elif choice == "7":
            raw = _ask(f"  timeout 1-120 (enter={CFG.timeout:g}) › ")
            try:
                value = float(raw) if raw else CFG.timeout
                if 1 <= value <= 120:
                    CFG.timeout = value
            except ValueError:
                pass
        elif choice in ("10", "d"):
            _token_screen()
        elif choice in ("u", "update", "auto-update"):
            auto_update_command("off" if updater.get("enabled") else "on")
        elif choice == "8":
            raw = _ask(f"  webhook URL (enter={CFG.webhook or 'none'}, "
                       "'off' clears) › ")
            if raw is None:
                return
            if raw.lower() in ("off", "none", "-") or raw == "":
                CFG.webhook = None
            elif _is_http_url(raw):
                CFG.webhook = raw
            else:
                print("  webhook must be an http(s) URL")
                _pause()
        elif choice == "9":
            CFG.offline = not CFG.offline


def _help_screen() -> None:
    _screen("help")
    print("  CLI examples")
    print("    tdox alice --full --html report.html")
    print("    tdox alice --variants 4 --top 200")
    print("    tdox alice --watch 3600 --webhook https://example/hook")
    print("    tdox --input targets.txt --json batch.json")
    print("    tdox --audit 20 --json audit.json")
    print("    tdox +14155550100 --type phone")
    print("    tdox 0x... --type wallet --json wallet.json")
    print("    tdox https://example.com --type url")
    print("    tdox alice --tool github")
    print("    tdox --doctor")
    print("    tdox --update / --auto-update on")
    print("    tdox --list-tools")
    print("    tdox --save-token / --find-token")
    print("    tdox alice --loose (skip catch-all probes)")
    print("\n  Menu keys")
    print("    1 scan · 2 batch · 3 monitor · 4 cases · 5 search")
    print("    f facebook · i instagram · s snapchat · x x/twitter")
    print("    tg telegram · e email/gmail · p phone · l ip/location")
    print("    (direct lookups)")
    print("    6 site health · 7 registry · 8 canary audit")
    print("    9 settings · t toolbox · h help · a about")
    print("    every case has t) trace for the full chain")
    print("\n  Exit codes")
    print("    0 ok · 1 runtime · 2 usage · 3 hit · 4 change · 130 interrupt")
    print("\n  Verification")
    print("    A hit needs the username in title, h1, og:title or twitter:title,")
    print("    or in a JSON body. Two made-up usernames probe each hit.")
    print("    Bot walls, soft 404s, catch-all pages and URL echoes are rejected.")
    print("\n  Targets")
    print("    username · email · discord id · phone · ip · domain")
    print("    wallet (BTC or ETH) · url")
    print("\n  Registries")
    print(f"    bundle {len(BUNDLED)} · maigret · WhatsMyName (CC BY-SA 4.0)")
    print("    WhatsMyName entries use their published status + string contract.")
    print("\n  This tool reads public pages only. It does not sell or include")
    print("  breach, credit, court or phone-owner data.")
    _pause()


def _about_screen() -> None:
    _screen("about")
    print(f"  TDOX {VERSION} · local, read-only OSINT checks")
    print(f"  data dir   {OUTDIR}")
    print(f"  database   {CASE_DB}")
    print(f"  modules    {len(TOOLKIT)} single-run tools, {len(BUNDLED)} bundled sites")
    print("  registries bundled list, maigret (MIT) and WhatsMyName")
    print("             (CC BY-SA 4.0, Micah Hoffman)")
    print("  output     JSON, CSV, Markdown, standalone HTML")
    print("  limits     no paid breach, credit, court or carrier data")
    print("\n  Use it on accounts you own or have permission to check.")
    print("  Respect site terms and local law.")
    _pause()


def menu(conn) -> None:
    while True:
        try:
            _screen(f"TDOX {VERSION} · console")
            overview = db_overview(conn)
            print(f"  registry   {registry_label()}")
            print(f"  cases      {overview['cases']} in {overview['targets']} "
                  f"targets · {overview['hits']} hits")
            print(f"  data       {OUTDIR}")
            print(f"  build      {BUILD[:10]}")
            token_state = discord_token_source()
            print(f"  discord    "
                  f"{'token via ' + token_state if token_state else 'no token · d to add'}"
                  f" · alerts {'on' if CFG.webhook else 'off'}")
            recent = recent_cases(conn)
            if recent:
                print("\n  recent")
                for row in recent:
                    print(f"   · {row['target'][:24]:<24} "
                          f"{row['target_type']:<11} {row['hits']:>3} hits  "
                          f"{str(row['created'])[:16]}")
            _rule()
            print("  SCAN                       CASES")
            print("  1  new investigation        4  open case")
            print("  2  batch from file          5  search cases")
            print("  3  monitor a target")
            print("  REGISTRY                   SYSTEM")
            print("  6  site health              9  settings")
            print("  7  browse registry          t  toolbox")
            print("  8  canary audit             d  discord token")
            print("                              h  help · a  about · q quit")
            choice = _ask("\n  select › ")
            if choice is None or choice.lower() in ("q", "quit", "0", "exit"):
                return
            choice = choice.lower()
            if choice in ("1", "n", "new"):
                _new_investigation(conn)
            elif choice in ("2", "b", "batch"):
                _batch_run(conn)
            elif choice in ("3", "m", "monitor"):
                _monitor(conn)
            elif choice in ("4", "o", "open"):
                _open_case(conn)
            elif choice in ("5", "/", "search"):
                query = _ask("  search › ") or ""
                _open_case(conn, query)
            elif choice in ("6", "health"):
                _site_health(conn)
            elif choice in ("7", "registry", "sites"):
                _registry_browser()
            elif choice in ("8", "audit"):
                _site_audit()
            elif choice in ("9", "settings"):
                _settings()
            elif choice in ("f", "facebook", "fb"):
                _direct_social(conn, "facebook")
            elif choice in ("i", "instagram", "ig", "insta"):
                _direct_social(conn, "instagram")
            elif choice in ("s", "snapchat", "snap"):
                _direct_social(conn, "snapchat")
            elif choice in ("x", "twitter", "tw"):
                _direct_social(conn, "twitter")
            elif choice in ("tg", "telegram"):
                _direct_social(conn, "telegram")
            elif choice in ("e", "email", "gmail"):
                _direct_email(conn)
            elif choice in ("p", "phone", "ph"):
                _direct_phone(conn)
            elif choice in ("l", "ip", "location", "loc"):
                _direct_ip(conn)
            elif choice in ("d", "discord", "token"):
                _token_screen()
            elif choice in ("t", "tool", "tools", "toolbox"):
                _toolbox()
            elif choice in ("h", "help", "?"):
                _help_screen()
            elif choice in ("a", "about"):
                _about_screen()
        except KeyboardInterrupt:
            continue
        except Exception as exc:
            print(f"\n  error: {exc}")
            if os.environ.get("TDOX_DEBUG"):
                import traceback
                traceback.print_exc()
            _pause()


# --------------------------------------------------------------------------
# run modes
# --------------------------------------------------------------------------


def run_single(conn, target: str, target_type: str):
    previous = None
    if (CFG.diff or CFG.watch or CFG.fail_on_change
            or CFG.webhook):
        previous = load_last_case(conn, target)
    case, stream = asyncio.run(
        run_case(target, target_type, CFG.top, CFG.full, CFG.no_bundle,
                 conn, previous))
    persist_case(conn, case, stream)
    return case, stream


def _prepare_targets() -> List[Tuple[str, str]]:
    raw = load_target_file(CFG.input_file) if CFG.input_file else [CFG.target or ""]
    targets: List[Tuple[str, str]] = []
    for item in raw:
        item = item.strip()
        if not item:
            continue
        target_type = CFG.target_type or detect_target_type(item)
        try:
            value = validate_target(item, target_type)
        except ValueError as exc:
            sys.stderr.write(f"  skip {item}: {exc}\n")
            continue
        pair = (value, target_type)
        if pair not in targets:
            targets.append(pair)
    return targets


def run_batch(conn, targets: List[Tuple[str, str]]):
    cases = []
    total = len(targets)
    for index, (target, target_type) in enumerate(targets, 1):
        print(f"\n[{index}/{total}] {target} ({target_type})", file=sys.stderr)
        case, stream = run_single(conn, target, target_type)
        cases.append((case, stream))
        notify_change(case, stream)
        print(f"  {len(case.hits)} hits · {stream.duration:.1f}s",
              file=sys.stderr)
    print(f"\n{c('36', 'BATCH SUMMARY')}")
    print(f"  {'target':<28} {'hits':>4}  {'high':>4}  time")
    for case, stream in cases:
        high = sum(1 for hit in case.hits if hit.confidence >= 85)
        print(f"  {case.target:<28} {len(case.hits):>4}  {high:>4}  "
              f"{stream.duration:.1f}s")
    hits = sum(len(case.hits) for case, _ in cases)
    changed = any(stream.diff_new or stream.diff_gone or stream.changes
                  for _case, stream in cases)
    if CFG.fail_on_hit and hits:
        return 3, cases
    if CFG.fail_on_change and changed:
        return 4, cases
    return 0, cases


def run_watch(conn, target: str, target_type: str) -> int:
    while True:
        case, stream = run_single(conn, target, target_type)
        render_board(case)
        report(case, stream)
        notify_change(case, stream)
        sys.stdout.flush()
        next_at = datetime.now() + timedelta(seconds=CFG.watch or 0)
        print(f"\n  next check: {next_at.strftime('%Y-%m-%d %H:%M:%S')} "
              f"(ctrl+c to stop)\n", flush=True)
        try:
            time.sleep(CFG.watch or 0)
        except KeyboardInterrupt:
            return 130


def _write_output(path: str, text: str) -> None:
    if path == "-":
        print(text)
    else:
        _atomic_write_text(Path(path).expanduser(), text)


def list_sites_command() -> int:
    sites: List[dict]
    if CFG.full or CFG.no_bundle:
        async def collect():
            async with aiohttp.ClientSession(headers=HEADERS) as session:
                stream = Stream()
                return await load_sites(session, stream, full=CFG.full,
                                        no_bundle=CFG.no_bundle)
        try:
            with contextlib.redirect_stdout(sys.stderr):
                sites = asyncio.run(collect())
        except Exception as exc:
            sys.stderr.write(f"  error: {exc}\n")
            return 1
    else:
        sites = list(BUNDLED)
    if CFG.sites_file:
        known = {site["name"] for site in sites}
        sites.extend(site for site in load_custom_sites(CFG.sites_file)
                     if site["name"] not in known)
    sites = dedupe_sites(filter_sites(sites))
    if CFG.top:
        sites = sites[:CFG.top]
    sites = sorted(sites, key=lambda site: site.get("name", ""))
    if CFG.json_out is not None:
        payload = [{"name": site["name"],
                    "category": site.get("category", "other"),
                    "url": site.get("url_tpl", "")} for site in sites]
        _write_output(CFG.json_out,
                      json.dumps(payload, indent=2) + "\n")
    else:
        print(f"{len(sites)} sites")
        for site in sites:
            print(f"  {site['name']:<22} {site.get('category', 'other'):<8} "
                  f"{site.get('url_tpl', '')}")
    return 0


def _export_single(case, stream) -> None:
    if CFG.json_out is not None:
        text = json.dumps(case_payload(case, stream), indent=2, default=str)
        _write_output(CFG.json_out, text + "\n")
        if CFG.json_out != "-":
            print(f"json written: {CFG.json_out}", file=sys.stderr)
    if CFG.csv_out is not None:
        if CFG.csv_out == "-":
            writer = csv.writer(sys.stdout)
            writer.writerow(["target", "source", "kind", "title", "detail",
                             "url", "confidence"])
            for hit in case.hits:
                writer.writerow([_csv_cell(value) for value in (
                    case.target, hit.source, hit.kind, hit.title,
                    hit.detail, hit.url, hit.confidence)])
        else:
            path = export_csv(case.hits, Path(CFG.csv_out).expanduser(),
                              case.target)
            print(f"csv written: {path}", file=sys.stderr)
    if CFG.html_out is not None:
        if CFG.html_out == "-":
            _write_output("-", export_html(case, stream, OUTDIR / ".stdout.html")
                          .read_text(encoding="utf-8"))
        else:
            path = export_html(case, stream, Path(CFG.html_out).expanduser())
            print(f"html written: {path}", file=sys.stderr)
    if CFG.md_out is not None:
        if CFG.md_out == "-":
            _write_output("-", export_markdown(
                case, stream, OUTDIR / ".stdout.md").read_text(encoding="utf-8"))
        else:
            path = export_markdown(case, stream, Path(CFG.md_out).expanduser())
            print(f"md written: {path}", file=sys.stderr)


def _export_batch(cases) -> None:
    if CFG.json_out is not None:
        text = json.dumps(batch_payload(cases), indent=2, default=str)
        _write_output(CFG.json_out, text + "\n")
        if CFG.json_out != "-":
            print(f"json written: {CFG.json_out}", file=sys.stderr)
    if CFG.csv_out is not None:
        if CFG.csv_out == "-":
            writer = csv.writer(sys.stdout)
            writer.writerow(["target", "source", "kind", "title", "detail",
                             "url", "confidence"])
            for case, _stream in cases:
                for hit in case.hits:
                    writer.writerow([_csv_cell(value) for value in (
                        case.target, hit.source, hit.kind,
                        hit.title, hit.detail, hit.url, hit.confidence)])
        else:
            path = export_batch_csv(cases, Path(CFG.csv_out))
            print(f"csv written: {path}", file=sys.stderr)


def doctor_command() -> int:
    """Check the install, the data directory, tokens and live endpoints."""
    print(f"\n  {c('36', 'TDOX DOCTOR')} — version {VERSION}\n")
    failures = 0

    def row(name: str, state: bool, note: str = "") -> None:
        mark = c("32", "ok") if state else c("31", "fail")
        print(f"  {name:<14} {mark:<6} {note}")

    row("python", sys.version_info >= (3, 9),
        f"{sys.version.split()[0]} · {sys.executable}")
    if sys.version_info < (3, 9):
        failures += 1
    for module, note in (("aiohttp", "required"),
                         ("phonenumbers", "phone details"),
                         ("Crypto", "Discord token decrypt")):
        try:
            __import__(module)
            row(module, True, "installed")
        except ImportError:
            row(module, note != "phone details", note)
            if note == "required":
                failures += 1
    try:
        OUTDIR.mkdir(parents=True, exist_ok=True)
        probe = OUTDIR / ".doctor"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        row("data dir", True, str(OUTDIR))
    except OSError as exc:
        row("data dir", False, str(exc))
        failures += 1
    for label, path in (("discord token", TOKEN_FILE),
                        ("spotify token", SPOTIFY_TOKEN_FILE),
                        ("spotify key", SPOTIFY_KEY_FILE)):
        row(label, True, "saved" if path.exists() else "not saved (optional)")
    row("steam key", True, "set" if api_key("steam")
        else "not set (optional; friends need it or STEAM_COOKIE)")
    for label, service in (("github key", "github"),
                           ("hibp key", "hibp"),
                           ("urlscan key", "urlscan"),
                           ("emailrep key", "emailrep"),
                           ("riot key", "riot")):
        row(label, True, "set" if api_key(service)
            else "not set (optional)")
    row("steam cookie", True, "set" if os.environ.get("STEAM_COOKIE")
        else "not set (optional; reads the friends page)")
    updater = read_updater_state()
    if updater.get("enabled"):
        last = (datetime.fromtimestamp(updater["last_check"]).strftime(
            "%Y-%m-%d %H:%M") if updater.get("last_check") else "never")
        row("updater", True, f"on · last check {last}")
    else:
        row("updater", True, "off · tdox --auto-update on")
    for label, url, extra in (
            ("github", "https://api.github.com/zen", {}),
            ("discord", "https://discord.com/api/v10/gateway", {}),
            ("spotify", "https://open.spotify.com/", {}),
            ("leaks", "https://leakcheck.io/api/public"
             "?check=doctor@example.com", {}),
            ("infostealer", "https://cavalier.hudsonrock.com/api/json/v2/"
             "osint-tools/search-by-username?username=doctor", {}),
            ("dnsbl", "https://cloudflare-dns.com/dns-query"
             "?name=example.com&type=A",
             {"Accept": "application/dns-json"})):
        started = time.time()
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": UA, **extra})
            with urllib.request.urlopen(request, timeout=8) as response:
                code = int(response.status)
            good = 200 <= code < 400
            row(label, good, f"HTTP {code} · {time.time() - started:.2f}s")
            if not good:
                failures += 1
        except NET_PARSE_ERRORS as exc:
            row(label, False, f"{type(exc).__name__}: {exc}")
            failures += 1
    print()
    if failures:
        print(f"  {failures} check(s) failed. Fix them before a scan.\n")
        return 1
    print("  all checks passed. try: tdox alice --top 200\n")
    return 0


def db_stats_command() -> int:
    if not CASE_DB.exists():
        print(f"  no case database yet ({CASE_DB})")
        return 0
    conn = db_init()
    try:
        stats = db_stats(conn)
    finally:
        conn.close()
    if CFG.json_out is not None:
        _write_output(CFG.json_out, json.dumps(stats, indent=2) + "\n")
        return 0
    print(f"\n  CASE DATABASE  {stats['path']}")
    print(f"  size           {format_bytes(stats['size_bytes'])}"
          f"  ({stats['page_count']} pages, {stats['freelist_pages']} free)")
    for table, row in stats["tables"].items():
        print(f"    {table:<14} {row['rows']:>8} rows  "
              f"{format_bytes(row['bytes']):>10}")
    print()
    return 0


def compact_db_command() -> int:
    stats = compact_db()
    if CFG.json_out is not None:
        _write_output(CFG.json_out, json.dumps(stats, indent=2) + "\n")
        return 0
    print(f"  removed {stats['removed_cache_rows']} cache rows, "
          f"{stats['removed_cases']} old cases")
    print(f"  database size now {format_bytes(stats['size_bytes'])} "
          f"(freed {format_bytes(stats['freed_bytes'])})")
    return 0


def replay_command(case_id: str) -> int:
    """Re-render one saved case offline, without any network call."""
    wanted = str(case_id or "").strip()
    if not wanted:
        sys.stderr.write("  error: --replay needs a case id\n")
        return 2
    conn = db_init()
    try:
        try:
            cases = load_cases(conn)
        except sqlite3.Error as exc:
            sys.stderr.write(f"  error: {exc}\n")
            return 1
    finally:
        conn.close()
    matches = [case for case in cases if case.case_id == wanted]
    if not matches:
        matches = [case for case in cases
                   if case.case_id.lower().startswith(wanted.lower())]
    if not matches:
        sys.stderr.write(f"  no saved case with id {wanted}\n")
        return 2
    if len(matches) > 1:
        sys.stderr.write(f"  ambiguous case id {wanted}: "
                         + ", ".join(c.case_id for c in matches[:8])
                         + "\n")
        return 2
    case = matches[0]
    stdio = any(value == "-" for value in
                (CFG.json_out, CFG.csv_out, CFG.html_out, CFG.md_out))
    if not stdio:
        render_board(case)
    _export_single(case, None)
    return 0


def main(argv: Optional[Iterable[str]] = None) -> int:
    global CFG
    CFG = parse_args(argv)
    _stdio_setup()
    apply_data_dir()
    ensure_data_dir()
    apply_runtime_headers()
    init_color()

    if CFG.update:
        return self_update_command()
    if CFG.check_update:
        return self_update_command(check_only=True)
    if CFG.auto_update is not None:
        return auto_update_command(CFG.auto_update)

    if CFG.doctor:
        return doctor_command()
    if CFG.db_stats:
        return db_stats_command()
    if CFG.compact_db:
        return compact_db_command()
    if CFG.replay:
        if CFG.target or CFG.input_file:
            sys.stderr.write("\n  error: --replay does not take a target\n")
            return 2
        return replay_command(CFG.replay)

    if CFG.find_token:
        return find_token_command()
    if CFG.save_token is not None:
        return save_token_command(CFG.save_token)
    if CFG.forget_token:
        return forget_token_command()

    if CFG.audit:
        if CFG.target or CFG.input_file:
            sys.stderr.write("\n  error: --audit does not take a target\n")
            return 2
        if CFG.no_wmn:
            sys.stderr.write("\n  error: --audit needs WhatsMyName; drop --no-wmn\n")
            return 2
        return asyncio.run(audit_wmn(CFG.audit))

    if CFG.list_tools:
        if CFG.target:
            sys.stderr.write("\n  error: --list-tools does not take a target\n")
            return 2
        if CFG.csv_out or CFG.html_out or CFG.md_out:
            sys.stderr.write("\n  error: --list-tools supports only --json "
                             "or plain text\n")
            return 2
        return list_tools_command()

    if CFG.list_sites:
        if CFG.csv_out or CFG.html_out or CFG.md_out:
            sys.stderr.write("\n  error: --list-sites supports only --json "
                             "or plain text\n")
            return 2
        return list_sites_command()

    if maybe_auto_update() is True:
        _reexec_self()

    if not CFG.target and not CFG.input_file:
        if not sys.stdin.isatty():
            sys.stderr.write(
                "usage: tdox TARGET [options]\n"
                "\n"
                "  quick start:\n"
                "    tdox alice                 full username scan\n"
                "    tdox alice --dossier       identity card only\n"
                "    tdox alice --trace         profile -> email -> IP chain\n"
                "    tdox alice --tool leaks    breach and stealer checks\n"
                "    tdox --doctor              check network and deps\n"
                "    tdox --list-tools          all modules\n"
                "\n"
                "  run 'tdox --help' for every option\n")
            return 2
        conn = db_init()
        try:
            boot()
            menu(conn)
        except KeyboardInterrupt:
            return 130
        finally:
            conn.close()
        return 0

    if CFG.watch and (CFG.input_file or CFG.json_out or CFG.csv_out
                      or CFG.html_out or CFG.md_out):
        sys.stderr.write("\n  error: --watch cannot be combined with batch "
                         "input or exports\n")
        return 2
    if CFG.input_file and (CFG.html_out or CFG.md_out):
        sys.stderr.write("\n  error: --html and --md need a single target\n")
        return 2

    conn = db_init()
    try:
        if CFG.input_file:
            targets = _prepare_targets()
            if not targets:
                sys.stderr.write("\n  error: no valid targets in input file\n")
                return 2
            suppress = CFG.json_out == "-" or CFG.csv_out == "-"
            redirect = (contextlib.redirect_stdout(sys.stderr)
                        if suppress else contextlib.nullcontext())
            with redirect:
                if not CFG.no_banner:
                    boot()
                code, cases = run_batch(conn, targets)
            _export_batch(cases)
            return code

        target = (CFG.target or "").strip()
        target_type = CFG.target_type or detect_target_type(target)
        try:
            target = validate_target(target, target_type)
        except ValueError as exc:
            sys.stderr.write(f"\n  error: {exc}\n")
            return 2

        if CFG.dossier:
            return dossier_command(target, target_type)

        if CFG.trace:
            return trace_command(target, target_type, CFG.depth)

        if CFG.tool:
            return run_tool(CFG.tool, target, target_type)

        if CFG.watch:
            if not CFG.no_banner:
                boot()
            return run_watch(conn, target, target_type)

        suppress = any(value == "-" for value in
                       (CFG.json_out, CFG.csv_out, CFG.html_out, CFG.md_out))
        redirect = (contextlib.redirect_stdout(sys.stderr)
                    if suppress else contextlib.nullcontext())
        with redirect:
            if not CFG.no_banner:
                boot()
            case, stream = run_single(conn, target, target_type)
            render_board(case)
            report(case, stream)
        _export_single(case, stream)
        notify_change(case, stream)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        sys.stderr.write(f"\n  error: {exc}\n")
        if os.environ.get("TDOX_DEBUG"):
            import traceback
            traceback.print_exc()
        return 1
    finally:
        conn.close()

    if CFG.fail_on_hit and case.hits:
        return 3
    if CFG.fail_on_change and (stream.diff_new or stream.diff_gone
                               or stream.changes):
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())

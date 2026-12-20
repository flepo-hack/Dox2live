#!/usr/bin/env python3
"""Live smoke test for TDOX public lookups. Not part of the Tdox.py CLI.

Run from the repo root:

    python3 scripts/live_smoke.py
    python3 scripts/live_smoke.py --json smoke.json

Each check calls one keyless public source through Tdox.py and reports PASS
when at least one hit came back and FAIL when the source answered nothing or
raised. It uses a separate temporary data directory, so it never touches
~/.tdox. Exit code is 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("TDOX_NO_AUTO_UPDATE", "1")
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import aiohttp  # noqa: E402
import Tdox  # noqa: E402


# (name, coroutine factory, target kind, target)
CHECKS = (
    ("github-profile", lambda s, t, st, l: Tdox.github_full(s, t, st, l),
     "username", "octocat"),
    ("hackernews-profile",
     lambda s, t, st, l: Tdox.hackernews_full(s, t, st, l),
     "username", "pg"),
    ("dns-domain", lambda s, t, st, l: Tdox.dns_full(s, t, st, l),
     "domain", "example.com"),
    ("ip-geo", lambda s, t, st, l: Tdox.ip_lookup(s, t, st, l),
     "ip", "8.8.8.8"),
    ("xposedornot-email",
     lambda s, t, st, l: Tdox.xposedornot(s, t, st),
     "email", "gitster@pobox.com"),
    ("leakcheck-email",
     lambda s, t, st, l: Tdox.leakcheck(s, t, st),
     "email", "gitster@pobox.com"),
    ("hudsonrock-ip",
     lambda s, t, st, l: Tdox.hudson_rock_ip(s, t, st),
     "ip", "8.8.8.8"),
    ("hibp-public-breaches",
     lambda s, t, st, l: Tdox.hibp_domain_breaches(s, t, st),
     "domain", "adobe.com"),
    ("wikipedia-search",
     lambda s, t, st, l: Tdox.web_search_pass(s, t, st, l),
     "name", "Geoffrey Hinton"),
    ("orcid-name",
     lambda s, t, st, l: Tdox.orcid_name_search(s, t, st, l),
     "name", "Geoffrey Hinton"),
)

# web_search_pass returns hits from five indexes; require at least one
# source without a skip reason instead of requiring all five.
MIN_HITS = {"wikipedia-search": 1}


async def run_checks(timeout: float = 45.0) -> list:
    results = []
    timeout_cfg = aiohttp.ClientTimeout(total=timeout)
    limiter = Tdox.HostLimiter(4, 5.0)
    async with aiohttp.ClientSession(headers=Tdox.HEADERS,
                                     timeout=timeout_cfg) as session:
        for name, func, kind, target in CHECKS:
            Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                                   timeout=15.0, retries=1, per_host=2,
                                   rate=4.0)
            stream = Tdox.Stream()
            stream.silent = True
            started = time.monotonic()
            error = ""
            hits = []
            try:
                hits = await asyncio.wait_for(
                    func(session, target, stream, limiter), timeout=timeout)
                hits = [hit for hit in hits if isinstance(hit, Tdox.Hit)]
            except Exception as exc:  # report, never crash the smoke run
                error = f"{type(exc).__name__}: {exc}"
            elapsed = round(time.monotonic() - started, 2)
            minimum = MIN_HITS.get(name, 1)
            passed = bool(hits) and len(hits) >= minimum and not error
            results.append({
                "check": name,
                "kind": kind,
                "target": target,
                "status": "PASS" if passed else "FAIL",
                "hits": len(hits),
                "sources": sorted({hit.source for hit in hits}),
                "skipped": dict(stream.skipped),
                "seconds": elapsed,
                "error": error,
            })
    return results


def print_results(results: list) -> None:
    for row in results:
        line = (f"{row['status']:<4} {row['check']:<22} "
                f"{row['target']:<20} hits={row['hits']:<3} "
                f"{row['seconds']:>5.2f}s")
        print(line)
        if row["sources"]:
            print(f"     sources: {', '.join(row['sources'])[:100]}")
        if row["skipped"]:
            note = ", ".join(f"{key} ({value})"
                             for key, value in row["skipped"].items())
            print(f"     skipped: {note[:110]}")
        if row["error"]:
            print(f"     error:   {row['error'][:110]}")
    passed = sum(1 for row in results if row["status"] == "PASS")
    print(f"\n{passed}/{len(results)} live checks passed")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Keyless live smoke test for TDOX public lookups.")
    parser.add_argument("--json", dest="json_out", metavar="PATH",
                        help="also write the results as JSON")
    parser.add_argument("--timeout", type=float, default=45.0,
                        help="per-check timeout in seconds (default 45)")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory() as tmp:
        Tdox.OUTDIR = Path(tmp)
        Tdox.CASE_DB = Path(tmp) / "smoke.db"
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)
        results = asyncio.run(run_checks(args.timeout))
    print_results(results)
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 0 if all(row["status"] == "PASS" for row in results) else 1


if __name__ == "__main__":
    sys.exit(main())

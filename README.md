# Dox2live — TDOX 37.0

TDOX is a local, read-only identity checker for public data. It tests a
username across a bundled list, the maigret registry and the WhatsMyName
registry, verifies every page by its own identity fields, correlates the
profiles it finds, and keeps the evidence in local SQLite.

- 143 bundled sites, fast first run.
- 4,869 unique sites with `--full` (4,579 without WhatsMyName).
- 68 tests, no paid data, no account, no quota.

## Install

```sh
pip install -r requirements.txt
```

## Menu

Run `python3 Tdox.py` with no target on a terminal. The console shows the
registry, case count, recent cases and all actions.

```
  TDOX 37.0 · console
  registry   bundle (143)
  cases      12 in 4 targets · 87 hits
  data       /home/you/.tdox
  discord    not set · alerts off

  SCAN                       CASES
  1  new investigation        4  open case
  2  batch from file          5  search cases
  3  monitor a target
  REGISTRY                   SYSTEM
  6  site health              9  settings
  7  browse registry          h  help
  8  canary audit             a  about
                              q  quit
```

The scan wizard asks for the target type (or detects it), the registry depth,
a site limit and alias variants. After the scan you can view, pin, report or
export the case. Settings apply for the session and reset on quit.

## Quick start

```sh
python3 Tdox.py alice
python3 Tdox.py alice --top 40 --json out/alice.json
python3 Tdox.py alice --full --top 50
python3 Tdox.py alice --variants 4 --top 200
python3 Tdox.py alice --diff --fail-on-change
python3 Tdox.py alice --watch 3600 --webhook https://example/hook
python3 Tdox.py --audit 20 --json audit.json
python3 Tdox.py example.com --type domain
python3 Tdox.py me@example.com --csv -
python3 Tdox.py 123456789012345678 --type discord_id
```

`tdox --help` lists every flag.

## What v37 adds

- **WhatsMyName registry.** `--full` merges 690 active WhatsMyName entries
  with maigret. Entries use the published `e_code` + `e_string` /
  `m_code` + `m_string` contract, not status alone. A mismatched page is
  `wmn-inconclusive`, not a miss. `--no-wmn` skips it.
- **Alias variants.** `--variants N` checks up to six generated handles:
  separator swaps (`alice.smith`, `alice_smith`, `alice-smith`), prefixes
  (`the`, `real`, `its`) and suffixes (`official`, `real`, `hq`, `x`).
  Variant scans use `min(--top, 200)` sites each so the run stays bounded.
- **Identity clusters.** Hits that share an avatar hash, an email, a display
  name or a similar bio are grouped with the evidence for each link. The
  cluster needs at least two different sources.
- **Evidence per hit.** Each grid hit stores the HTTP status, final URL,
  content SHA-256 prefix, byte count and retrieval time in UTC. JSON carries
  it; HTML shows it and the report calls out high-confidence hits.
- **Change alerts.** `--webhook URL` sends a Slack/Discord-compatible JSON
  POST when a run finds new hits, gone hits or changed fields. It works with
  `--watch` and with a single `--diff` run.
- **Canary audit.** `--audit N` tests a sample of WhatsMyName entries with
  their own `known` usernames. `fail` means the canary was clearly absent;
  `unknown` means a block or a changed layout. It is a reliability check for
  the registry, not for your target.
- **Better menu.** Dashboard, scan wizard, case search, export menu, registry
  browser, settings, help and the audit screen. No stack trace on a bad key.
- **Better HTML.** Summary cards, confidence bars, cluster blocks, evidence
  lines and a method note. Still one self-contained file.

## Verification

A site is a hit only when the username appears in at least one identity
field: `<title>`, `<h1>`, `og:title` or `twitter:title`. Negative evidence
rejects the page: login walls, "user not found", parked domains, home
redirects, soft 404s and a URL that only echoes the username.

Confidence is built from the signals, not a fixed label. The rejection reason
for every miss is stored per site and printed in the report. With `--verbose`
every request logs status, milliseconds and cache state.

## Registries and licences

| source | entries | notes |
| --- | --- | --- |
| bundled | 143 | hand-picked core sites, no download |
| maigret | 4,515 | fetched from GitHub, cached 24 h |
| WhatsMyName | 690 active | archived upstream November 2026, cached 7 days |

`--full` merges all three and removes duplicate URLs: 4,869 unique sites.
Counts change when upstream changes. The 24-hour and 7-day caches keep runs
repeatable and let `--offline` work.

- WhatsMyName by Micah Hoffman, **CC BY-SA 4.0**. TDOX downloads it at
  runtime and maps the fields; the dataset is not bundled. If you redistribute
  a merged registry, keep the CC BY-SA 4.0 terms and credit.
- maigret is **MIT** licensed.
- TDOX code is separate from both datasets.

## Monitoring

```sh
# every hour, alert on a change
python3 Tdox.py alice --watch 3600 --webhook https://discord.com/api/webhooks/...

# single comparison with the last case, then alert if it changed
python3 Tdox.py alice --diff --webhook https://example/hook

# use it in cron: exit 4 means "changed"
python3 Tdox.py alice --diff --fail-on-change
```

The alert body has `content` and `text` for chat tools, plus structured
`new`, `gone` and `changed` arrays. No alert is sent when nothing changed.
A failed webhook is reported and does not stop a watch loop.

## Reports

```sh
python3 Tdox.py alice --json out.json
python3 Tdox.py alice --csv out.csv
python3 Tdox.py alice --md out.md
python3 Tdox.py alice --html out.html
```

JSON contains the case, site results, hits, evidence, entities, graph and
identity clusters. HTML is standalone and escapes all hit text. Markdown
escapes table pipes. CSV keeps one row per hit.

## Config and environment

`~/.tdox/config.json` accepts:

```json
{
  "top": 60,
  "full": false,
  "no_wmn": false,
  "variants": 2,
  "concurrency": 16,
  "per_host": 4,
  "rate": 4,
  "timeout": 12,
  "retries": 2,
  "cache_ttl": 900,
  "exclude": ["adult", "dating"],
  "categories": ["code", "social"],
  "fast": false,
  "quiet": false,
  "webhook": "https://example/hook"
}
```

Precedence: command line, then environment, then the file. Environment:
`TDOX_CONCURRENCY`, `TDOX_PER_HOST`, `TDOX_RATE`, `TDOX_TIMEOUT`,
`TDOX_RETRIES`, `TDOX_CACHE_TTL`, `TDOX_PROXY`, `TDOX_USER_AGENT`,
`TDOX_CATEGORIES`, `TDOX_INCLUDE`, `TDOX_EXCLUDE`, `TDOX_DATA_DIR`,
`TDOX_WEBHOOK`, `TDOX_OFFLINE`, `TDOX_QUIET`, `TDOX_VERBOSE`,
`DISCORD_USER_TOKEN`, `GITHUB_TOKEN`.

## Batch and filters

```sh
printf 'alice\nbob\n' > targets.txt
python3 Tdox.py --input targets.txt --top 40 --json batch.json

python3 Tdox.py alice --category code,social
python3 Tdox.py alice --include github --include gitlab
python3 Tdox.py alice --exclude adult --exclude dating
python3 Tdox.py --list-sites --full --json sites.json
```

Exit codes: `0` success, `1` runtime error, `2` bad arguments, `3` hit with
`--fail-on-hit`, `4` change with `--fail-on-change`, `130` interrupted.

## Ops and offline

```sh
python3 Tdox.py alice --data-dir ./tdox-data
python3 Tdox.py alice --offline --top 20
python3 Tdox.py alice --verbose --top 3
python3 Tdox.py alice --keep-cases 5
```

- `--data-dir` keeps cases, cache and registries in one folder. The folder is
  mode `700`; the database is mode `600`.
- `--offline` never opens a socket. It uses cached pages and cached
  registries (even a stale registry). Other sites report `offline-miss`.
- `--keep-cases N` keeps the last N cases per target (default 20). The HTTP
  cache drops entries older than 7 days.
- `TDOX_DEBUG=1` prints a traceback on a runtime error.

## Custom sites

```sh
python3 Tdox.py alice --sites sites.json
```

```json
{"sites": [
  {"name": "example", "url_tpl": "https://example.com/{u}",
   "category": "other", "check": "status"}
]}
```

`check` is `status`, `message` or `response_url`. Message checks use
`presence` and `absence` strings. `{u}` and `{username}` both work.

## Data, limits and honest claims

TDOX wins on price, transparency and control: unlimited local runs, no
per-search fee, no account cap, full evidence for every hit, and monitoring
that compares identifiers instead of selling a single report.

It does **not** include paid breach corpora, credit headers, SSN/DOB data,
court records, property records or carrier/CNAM data. Those are proprietary
or regulated sources. Claims from third-party breach and infostealer APIs are
shown with their source and are not proof.

- Cases live in `~/.tdox/cases.db` (SQLite, WAL).
- The tool is read-only. It does not log in, post or change anything.
- Discord lookups need a user token in `DISCORD_USER_TOKEN`. Discord does not
  sanction user tokens; assess that risk yourself.
- Respect site terms, robots rules and local law. Use it on accounts you own
  or have permission to check.
- Redirects are followed up to five hops. A block (403/429) is recorded as a
  rejection, not as proof the username is absent.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

68 tests cover signal parsing, verification, body limits, WhatsMyName
mapping and verdicts, alias variants, clusters, evidence, alerts, config,
filtering, cache, database round-trips, pruning, report escaping, RDAP and
DNS parsing.

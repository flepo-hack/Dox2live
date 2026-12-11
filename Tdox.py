#!/usr/bin/env python3
"""
TDOX v34 — structural signal verification.
username in title/h1/og:title = hit. anything else = miss.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

try:
    import aiohttp
except ImportError:
    sys.exit("pip install aiohttp")

def parse_args():
    token = None
    target = None
    top = 0
    full = False
    no_bundle = False
    i = 1
    while i < len(sys.argv):
        a = sys.argv[i]
        if a.startswith("--token="):
            token = a.split("=", 1)[1].strip("'\"")
        elif a == "--token" and i + 1 < len(sys.argv):
            token = sys.argv[i + 1].strip("'\"")
            i += 1
        elif a.startswith("--top="):
            try: top = int(a.split("=", 1)[1])
            except ValueError: pass
        elif a == "--top" and i + 1 < len(sys.argv):
            try: top = int(sys.argv[i + 1])
            except ValueError: pass
            i += 1
        elif a == "--full":
            full = True
        elif a == "--no-bundle":
            no_bundle = True
        elif not a.startswith("--") and target is None:
            target = a
        i += 1
    return token, target, top, full, no_bundle

_cli_token, _cli_target, _cli_top, _cli_full, _cli_no_bundle = parse_args()
DISCORD_USER_TOKEN = _cli_token or os.environ.get("DISCORD_USER_TOKEN")

try:
    import phonenumbers
    HAVE_PHONENUMBERS = True
except ImportError:
    HAVE_PHONENUMBERS = False

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
HEADERS = {
    "User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
    "Cookie": "CONSENT=YES+cb; SOCS=CAI",
}
FAST = aiohttp.ClientTimeout(total=10)
GRID_TIMEOUT = aiohttp.ClientTimeout(total=12)
NORMAL = aiohttp.ClientTimeout(total=20)
SLOW = aiohttp.ClientTimeout(total=40)
MAIGRET_TIMEOUT = aiohttp.ClientTimeout(total=180)
OUTDIR = Path.home() / ".tdox"
CASE_DB = OUTDIR / "cases.db"
MAIGRET_CACHE = OUTDIR / "maigret_data.json"
MAIGRET_CACHE_TTL = 86400
SNOWFLAKE_RE = re.compile(r"^\d{17,20}$")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DISCORD_INVITE_RE = re.compile(r'discord(?:app)?\.(?:gg|com/invite)/([a-zA-Z0-9-]{2,32})', re.I)

MAIGRET_URLS = [
    "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json",
    "https://api.github.com/repos/soxoj/maigret/contents/maigret/resources/data.json",
]
MASTODON_INSTANCES = [
    "mastodon.social", "fosfodon.org", "hachyderm.io", "mstdn.social",
    "infosec.exchange", "mastodon.online", "techhub.social",
    "mastodon.world", "mas.to", "toot.community",
]

TRUST_404_ONLY = {
    "github", "gitlab", "bitbucket", "codeberg", "gitea",
    "huggingface", "npm", "pypi", "rubygems", "crates", "packagist",
    "reddit",
}

SOFT_404 = [
    "user not found", "profile not found", "page not found",
    "doesn't exist", "does not exist", "no such user", "404 not found",
    "account not found", "this page could not be found",
    "couldn't find that", "could not be found",
    "this user doesn't exist", "this user does not exist",
    "we couldn't find", "page doesn't exist", "user doesn't exist",
    "this content is not available",
    "content you requested couldn't be found",
    "the profile you are looking for", "no profile found",
    "hmm, we couldn't find", "the page you're looking for",
    "this account is not available", "user unknown",
    "sorry, we can't find", "nothing was found",
    "the specified profile could not be found",
    "channel not found", "this page isn't available",
    "this page is not available",
    "the page you requested could not be found",
    "sorry. unless you've got a time machine",
    "content is no longer available",
    "no longer available", "unavailable",
    "page unavailable", "content unavailable",
    "not available",
    "couldn't find that page",
    "we looked everywhere",
    "there's nothing here",
    "nothing to see here",
    "whoops", "oops",
    "the requested url was not found",
    "requested page not found",
    "this profile is not available",
    "this account doesn't exist",
    "profile does not exist",
    "profile unavailable",
    "no account found",
    "user unavailable",
    "doesn't have an account",
    "we can't find that page",
    "this channel is unavailable",
    "page does not exist", "page not exist",
    "could not find page", "can't find page",
    "no longer exists",
    "no longer active",
    "deleted user", "deleted account",
]

LOGIN_MARKERS = [
    "please sign in", "please log in", "log in to continue", "sign in to continue",
    "must be logged in", "requires login", "login required", "sign in required",
]

NEG_PHRASES = [
    "not found", "doesn't exist", "does not exist", "no such",
    "cannot find", "can't find", "couldn't find",
    "no results", "no matches", "no items", "nothing found",
    "does not have", "no longer", "0 results", "zero results",
    "hasn't been found", "user not", "profile not", "account not",
    "page not", "not available", "unavailable", "doesn't have",
    "removed", "deleted", "suspended", "banned",
]


def is_soft_404(body):
    if not body:
        return False
    low = body.lower()
    return any(m in low for m in SOFT_404)


def _get_title(body):
    if not body:
        return ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()


def _get_h1(body):
    if not body:
        return ""
    m = re.search(r"<h1[^>]*>(.*?)</h1>", body, re.S | re.I)
    if not m:
        return ""
    return re.sub(r"<[^>]+>", "", m.group(1)).strip()


def _get_meta(body, prop):
    if not body:
        return ""
    for pat in (
        rf'<meta[^>]*property="{prop}"[^>]*content="([^"]*)"',
        rf'<meta[^>]*name="{prop}"[^>]*content="([^"]*)"',
        rf'<meta[^>]*content="([^"]*)"[^>]*property="{prop}"',
        rf'<meta[^>]*content="([^"]*)"[^>]*name="{prop}"',
    ):
        m = re.search(pat, body, re.I)
        if m:
            return m.group(1).strip()
    return ""


def _has_negative_in_text(text):
    if not text:
        return False
    low = text.lower()
    return any(neg in low for neg in NEG_PHRASES)


def _looks_like_login(body, username):
    if not body:
        return False
    low = body.lower()
    for marker in LOGIN_MARKERS:
        if marker in low:
            if username.lower() not in _get_title(body).lower():
                return True
    title = _get_title(body).lower()
    if title:
        if any(m in title for m in ("login", "sign in", "signin", "sign up", "signup")):
            if username.lower() not in title:
                return True
    return False


def _json_error(body):
    if not body:
        return False
    body_stripped = body.strip()
    if not body_stripped or body_stripped[0] not in "{[":
        return False
    try:
        data = json.loads(body_stripped)
    except Exception:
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
        if v in (404, 410, False):
            return True
        s = str(v).lower()
        if any(m in s for m in ("not found", "not exist", "no such user",
                                 "unknown user", "doesn't exist",
                                 "does not exist", "no user")):
            return True
    for key in ("data", "results", "items", "users", "matches", "nodes"):
        v = data.get(key)
        if isinstance(v, list) and len(v) == 0:
            return True
        if isinstance(v, dict) and not v:
            return True
    return False


def _strip_url_echo(body, username):
    if not body:
        return body
    u = re.escape(username)
    body = re.sub(r'<link[^>]*rel="canonical"[^>]*>', '', body, flags=re.I)
    body = re.sub(r'<link[^>]*rel="shortlink"[^>]*>', '', body, flags=re.I)
    body = re.sub(r'<meta[^>]*property="og:url"[^>]*>', '', body, flags=re.I)
    body = re.sub(rf'https?://[^\s"\'<>]*{u}[^\s"\'<>]*', '', body, flags=re.I)
    body = re.sub(rf'(?<![a-z0-9])/{u}(?![a-z0-9])', '', body, flags=re.I)
    body = re.sub(rf'content="[^"]*/{u}[^"]*"', '', body, flags=re.I)
    body = re.sub(rf'"url"\s*:\s*"[^"]*{u}[^"]*"', '', body, flags=re.I)
    return body


def extract_bio(body):
    if not body:
        return ""
    for pat in (
        r'<meta\s+property="og:description"\s+content="([^"]{2,300})"',
        r'<meta\s+name="description"\s+content="([^"]{2,300})"',
    ):
        m = re.search(pat, body, re.I)
        if m:
            return m.group(1)[:200]
    return ""


def _expand_url(tpl, url_main, username):
    if not tpl:
        return ""
    u = tpl
    if "{urlMain}" in u:
        u = u.replace("{urlMain}", (url_main or "").rstrip("/"))
    if not u.startswith("http") and url_main:
        u = (url_main or "").rstrip("/") + "/" + u.lstrip("/")
    return u.replace("{username}", username).replace("{u}", username)


def _verify_strict(body, username, target_url, final_url, name, content_type):
    """Return (verified: bool, reason: str)."""
    ulow = username.lower()

    if not body:
        return False, "empty"
    if len(body) < 800:
        return False, "small"

    if is_soft_404(body):
        return False, "soft404"

    tp = urlparse(target_url)
    fp = urlparse(final_url)
    tpath = tp.path.rstrip("/")
    fpath = fp.path.rstrip("/")

    if tp.netloc and fp.netloc and tp.netloc != fp.netloc:
        return False, "redirect-domain"

    if tpath and fpath != tpath:
        home_paths = ("", "/", "/home", "/index", "/login", "/signin",
                      "/signup", "/register", "/account/login", "/account/signin")
        if fpath in home_paths:
            return False, "redirect-home"

    if _looks_like_login(body, username):
        return False, "login-wall"

    if "json" in content_type and _json_error(body):
        return False, "json-error"

    if name in TRUST_404_ONLY:
        return True, "trust-404"

    title = _get_title(body)
    h1 = _get_h1(body)
    og_title = _get_meta(body, "og:title")
    tw_title = _get_meta(body, "twitter:title")

    title_ok = (ulow in title.lower() and not _has_negative_in_text(title))
    h1_ok = (ulow in h1.lower() and not _has_negative_in_text(h1))
    og_ok = (ulow in og_title.lower() and not _has_negative_in_text(og_title))
    tw_ok = (ulow in tw_title.lower() and not _has_negative_in_text(tw_title))

    if not (title_ok or h1_ok or og_ok or tw_ok):
        return False, "no-signal"

    clean = _strip_url_echo(body, username)
    clean_low = clean.lower()
    positions = []
    idx = 0
    while True:
        i = clean_low.find(ulow, idx)
        if i == -1:
            break
        positions.append(i)
        idx = i + len(ulow)

    if not positions:
        return False, "url-echo-only"

    positive = 0
    for pos in positions:
        s = max(0, pos - 120)
        e = min(len(clean_low), pos + len(ulow) + 120)
        ctx = clean_low[s:e]
        if not any(neg in ctx for neg in NEG_PHRASES):
            positive += 1

    if positive == 0:
        return False, "neg-context"

    return True, "ok"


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
fosfodon|https://fosfodon.org/@{u}|social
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


def db_init():
    OUTDIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(CASE_DB))
    conn.execute("""CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY, target TEXT, target_type TEXT,
        created TEXT, notes TEXT, pins TEXT, entities TEXT, graph TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS hits (
        case_id TEXT, source TEXT, kind TEXT, title TEXT,
        detail TEXT, url TEXT, confidence INTEGER, extra TEXT)""")
    conn.commit()
    return conn


def _j(d, default):
    if d is None:
        return default
    try:
        return json.loads(d)
    except Exception:
        return default


def _cols(conn, table):
    try:
        return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    except Exception:
        return []


def _safe_extra(extra):
    out = {}
    for k, v in (extra or {}).items():
        if isinstance(v, (str, int, float, bool, list, dict, type(None))):
            try:
                json.dumps(v)
                out[k] = v
            except Exception:
                out[k] = str(v)
        else:
            out[k] = str(v)
    return out


def save_case(conn, case):
    case_cols = _cols(conn, "cases")
    if not case_cols:
        return
    row = {
        "case_id": case.case_id, "target": case.target,
        "target_type": case.target_type, "created": case.created,
        "notes": case.notes, "pins": json.dumps(case.pins),
        "entities": json.dumps({k: asdict(v) for k, v in case.entities.items()}),
        "graph": json.dumps(case.graph),
    }
    ph = ",".join("?" * len(case_cols))
    conn.execute(f"INSERT OR REPLACE INTO cases VALUES ({ph})",
                 tuple(row.get(c, "") for c in case_cols))
    conn.execute("DELETE FROM hits WHERE case_id=?", (case.case_id,))
    hit_cols = _cols(conn, "hits")
    if not hit_cols:
        return
    hph = ",".join("?" * len(hit_cols))
    for h in case.hits:
        hd = {
            "case_id": case.case_id, "source": h.source, "kind": h.kind,
            "title": h.title, "detail": h.detail, "url": h.url,
            "confidence": h.confidence, "entities": "[]",
            "extra": json.dumps(_safe_extra(h.extra)),
        }
        conn.execute(f"INSERT INTO hits VALUES ({hph})",
                     tuple(hd.get(c, "") for c in hit_cols))
    conn.commit()


def load_cases(conn):
    cases = []
    case_cols = _cols(conn, "cases")
    hit_cols = _cols(conn, "hits")
    if not case_cols:
        return cases
    try:
        rows = list(conn.execute("SELECT * FROM cases ORDER BY created DESC"))
    except Exception:
        return []
    for row in rows:
        d = dict(zip(case_cols, row))
        ents = {}
        for k, v in _j(d.get("entities"), {}).items():
            try:
                ents[k] = Entity(**v)
            except Exception:
                pass
        c = Case(
            case_id=d.get("case_id", "") or "",
            target=d.get("target", "") or "",
            target_type=d.get("target_type", "") or "",
            created=d.get("created", "") or "",
            notes=d.get("notes", "") or "",
            pins=_j(d.get("pins"), []),
            entities=ents,
            graph=_j(d.get("graph"), {}),
        )
        for hrow in conn.execute("SELECT * FROM hits WHERE case_id=?", (c.case_id,)):
            hd = dict(zip(hit_cols, hrow))
            c.hits.append(Hit(
                source=hd.get("source", "") or "",
                kind=hd.get("kind", "") or "",
                title=hd.get("title", "") or "",
                detail=hd.get("detail", "") or "",
                url=hd.get("url", "") or "",
                confidence=int(hd.get("confidence", 0) or 0),
                extra=_j(hd.get("extra"), {}),
            ))
        cases.append(c)
    return cases


SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def c(code, text):
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text


BANNER = [
    "   ████████╗██████╗  ██████╗ ██╗  ██╗",
    "   ╚══██╔══╝██╔══██╗██╔═══██╗╚██╗██╔╝",
    "      ██║   ██║  ██║██║   ██║ ╚███╔╝ ",
    "      ██║   ██║  ██║██║   ██║ ██╔██╗ ",
    "      ██║   ██████╔╝╚██████╔╝██╔╝ ██╗",
    "      ╚═╝   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝",
    "       investigation engine v34",
]


def boot():
    os.system("clear" if os.name != "nt" else "cls")
    for line in BANNER:
        print(c("36", line))
        time.sleep(0.03)
    print()
    mode = "full (maigret)" if _cli_full else f"bundle ({len(BUNDLED)})"
    subs = [
        ("case database", "dict-based"),
        ("site registry", mode),
        ("verification", "title/h1/og:title only"),
        ("discord", "cli/env" if DISCORD_USER_TOKEN else "not set"),
        ("discord pivots", "github·steam·roblox·spotify"),
        ("youtube", "6 patterns + regex"),
        ("breach", "xposedornot + leakcheck"),
        ("infostealer", "hudsonrock"),
    ]
    for name, note in subs:
        for i in range(6):
            sys.stdout.write(f"\r  {c('33', SPIN[i % len(SPIN)])}  {name:<18} {c('90', note)}")
            sys.stdout.flush()
            time.sleep(0.02)
        print(f"\r  {c('32', '✓')}  {name:<18} {c('90', note)}")
    print("\n  " + c("36", "armed. strict structural verify.") + "\n")


class Stream:
    def __init__(self):
        self.n = 0
        self.checked = 0
        self.total = 0
        self.phase = "boot"
        self.hits = []
        self.reject_reasons = {}
        self._t = time.monotonic()
        self._stop = asyncio.Event()

    async def emit(self, h):
        self.n += 1
        self.hits.append(h)
        sys.stdout.write("\r" + " " * 100 + "\r")
        d = (h.detail or "")[:70]
        line = f"{c('36', 'Found')} [{self.n}] {c('1', h.source.upper())} — {h.title[:45]}"
        if d:
            line += f"  {c('90', '— ' + d)}"
        print(line)
        self._prog()

    async def site_done(self, reason="ok"):
        self.checked += 1
        if reason != "ok":
            self.reject_reasons[reason] = self.reject_reasons.get(reason, 0) + 1
        self._prog()

    def _prog(self):
        i = int((time.monotonic() - self._t) * 10) % len(SPIN)
        if self.phase == "grid" and self.total:
            msg = f"{SPIN[i]} [{self.checked}/{self.total}] hits={self.n}"
        else:
            msg = f"{SPIN[i]} {self.phase}  hits={self.n}"
        sys.stdout.write(f"\r  {c('90', msg)}" + " " * 40)
        sys.stdout.flush()

    async def spin(self):
        while not self._stop.is_set():
            self._prog()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=0.15)
            except asyncio.TimeoutError:
                pass
        sys.stdout.write("\r" + " " * 100 + "\r")

    def start(self):
        return asyncio.create_task(self.spin())

    async def stop(self):
        self._stop.set()


async def fetch_maigret_data(session, stream):
    if MAIGRET_CACHE.exists():
        age = time.time() - MAIGRET_CACHE.stat().st_mtime
        if age < MAIGRET_CACHE_TTL:
            try:
                data = json.loads(MAIGRET_CACHE.read_text())
                if isinstance(data, dict) and "sites" in data:
                    print(f"  {c('32', '✓')} maigret cache hit")
                    return data
            except Exception:
                pass

    for url in MAIGRET_URLS:
        try:
            async with session.get(url, headers=HEADERS,
                                   timeout=MAIGRET_TIMEOUT) as r:
                if r.status != 200:
                    continue
                chunks = []
                async for chunk in r.content.iter_chunked(65536):
                    chunks.append(chunk)
                raw = b"".join(chunks).decode("utf-8", errors="ignore")

                if "api.github.com" in url:
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict) and "content" in obj:
                            raw = base64.b64decode(obj["content"]).decode("utf-8", errors="ignore")
                    except Exception:
                        continue

                data = json.loads(raw)
                if not isinstance(data, dict) or "sites" not in data:
                    continue
                try:
                    MAIGRET_CACHE.write_text(raw)
                except Exception:
                    pass
                return data
        except Exception:
            continue
    return None


async def load_sites(session, stream, full=False, no_bundle=False):
    sites = []
    seen = set()
    if not no_bundle:
        for s in BUNDLED:
            sites.append(s)
            seen.add(s["name"])
    if full or no_bundle:
        data = await fetch_maigret_data(session, stream)
        if data:
            engines = data.get("engines", {}) or {}
            ms = data.get("sites", {}) or {}
            if isinstance(ms, dict):
                added = 0
                for name, info in ms.items():
                    if name in seen or not isinstance(info, dict):
                        continue
                    if info.get("disabled", False):
                        continue
                    engine_name = info.get("engine", "")
                    engine = engines.get(engine_name, {}) if engine_name else {}
                    if not isinstance(engine, dict):
                        engine = {}
                    merged = {**engine, **info}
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
                    sites.append({
                        "name": name, "url_tpl": url_tpl, "url_main": url_main,
                        "probe_tpl": probe, "check": ct,
                        "presence": presence, "absence": absence, "category": cat,
                        "method": method, "headers": site_headers, "payload": payload,
                    })
                    seen.add(name)
                    added += 1
                print(f"  {c('32', '✓')} maigret: +{added}")
    stream.total = len(sites)
    return sites


async def tryhackme_check(session, username):
    try:
        async with session.get(
            f"https://tryhackme.com/api/v2/users/@{username}",
            headers=HEADERS, timeout=FAST) as r:
            if r.status != 200:
                return None
            data = await r.json()
            if not isinstance(data, dict) or not data or data.get("error"):
                return None
            bio = data.get("bio", "") or ""
            return Hit("tryhackme", "profile:other", username,
                       detail=bio or "profile exists",
                       url=f"https://tryhackme.com/p/{username}",
                       confidence=85, extra={"bio": bio})
    except Exception:
        return None


async def check_site(session, site, username, sem, stream):
    name = site["name"]

    if name == "tryhackme":
        hit = await tryhackme_check(session, username)
        await stream.site_done()
        if hit:
            await stream.emit(hit)
        return hit

    target_url = _expand_url(site["url_tpl"], site["url_main"], username)
    probe_url = _expand_url(site["probe_tpl"], site["url_main"], username) if site["probe_tpl"] else ""
    request_url = probe_url or target_url
    if not request_url.startswith("http"):
        await stream.site_done("bad-url")
        return None

    req_headers = {**HEADERS, **site["headers"]}
    method = site["method"].upper()

    status = 0
    body = ""
    content_type = ""
    final_url = ""

    try:
        async with sem:
            if method == "POST" and site["payload"]:
                payload = {k: (str(v).replace("{username}", username) if isinstance(v, str) else v)
                           for k, v in site["payload"].items()}
                async with session.post(request_url, data=payload,
                                       headers=req_headers, timeout=GRID_TIMEOUT,
                                       allow_redirects=True) as r:
                    status = r.status
                    content_type = (r.headers.get("Content-Type") or "").lower()
                    final_url = str(r.url)
                    if 200 <= status < 300:
                        try:
                            body = await r.text(errors="ignore")
                        except Exception:
                            body = ""
            else:
                async with session.get(request_url, headers=req_headers,
                                       timeout=GRID_TIMEOUT,
                                       allow_redirects=True) as r:
                    status = r.status
                    content_type = (r.headers.get("Content-Type") or "").lower()
                    final_url = str(r.url)
                    if 200 <= status < 300:
                        try:
                            body = await r.text(errors="ignore")
                        except Exception:
                            body = ""
    except Exception:
        await stream.site_done("fetch-error")
        return None

    if status < 200 or status >= 300:
        await stream.site_done("bad-status")
        return None

    ct = site["check"]

    if ct == "response_url":
        if final_url.rstrip("/") != target_url.rstrip("/"):
            await stream.site_done("redirect")
            return None

    if ct == "message":
        if site["presence"]:
            if not any(p.lower() in body.lower() for p in site["presence"] if p):
                await stream.site_done("no-presence")
                return None
        if site["absence"]:
            if any(a.lower() in body.lower() for a in site["absence"] if a):
                await stream.site_done("has-absence")
                return None

    verified, reason = _verify_strict(body, username, target_url, final_url,
                                       name, content_type)
    if not verified:
        await stream.site_done(reason)
        return None

    await stream.site_done("ok")
    bio = extract_bio(body)
    hit = Hit(name, f"profile:{site['category']}", username,
              detail=bio or "profile exists", url=target_url,
              confidence=85 if name in TRUST_404_ONLY else 80,
              extra={"bio": bio})
    await stream.emit(hit)
    return hit


async def username_grid(session, username, sem, stream, full=False,
                        no_bundle=False, top=0):
    stream.phase = "grid"
    sites = await load_sites(session, stream, full=full, no_bundle=no_bundle)
    if top and len(sites) > top:
        sites = sites[:top]
        stream.total = len(sites)
    stream.checked = 0
    coros = [check_site(session, s, username, sem, stream) for s in sites]
    results = await asyncio.gather(*coros, return_exceptions=True)
    return [r for r in results if isinstance(r, Hit)]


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
        runs = v.get("runs") or []
        if runs and isinstance(runs[0], dict):
            return runs[0].get("text", "")
    return ""


async def youtube_about(session, username, stream):
    url = f"https://www.youtube.com/@{username}/about"
    try:
        async with session.get(url, headers=HEADERS, timeout=NORMAL,
                               allow_redirects=True) as r:
            if r.status != 200:
                return []
            body = await r.text(errors="ignore")
    except Exception:
        return []

    bio = subs = videos = views = joined = country = ""
    data = None
    patterns = [
        r'var ytInitialData\s*=\s*({.+?});\s*</script>',
        r'window\["ytInitialData"\]\s*=\s*({.+?});\s*</script>',
        r'ytInitialData"\s*:\s*({.+?})\s*,\s*"ytInitialPlayerResponse"',
        r'ytInitialData\s*=\s*({.+?});',
        r'"aboutChannelViewModel":\s*({.+?})\s*,\s*"',
        r'"channelAboutFullMetadataRenderer":\s*({.+?})\s*,\s*"',
    ]
    for pat in patterns:
        m = re.search(pat, body, re.S)
        if not m:
            continue
        try:
            cand = json.loads(m.group(1))
            if pat.startswith('"aboutChannelViewModel'):
                cand = {"aboutChannelViewModel": cand}
            elif pat.startswith('"channelAboutFullMetadataRenderer'):
                cand = {"channelAboutFullMetadataRenderer": cand}
            data = cand
            break
        except Exception:
            continue

    if data:
        about = _find_key(data, "aboutChannelViewModel") or {}
        if not about:
            about = _find_key(data, "channelAboutFullMetadataRenderer") or {}
        if about:
            bio = _str_field(about, "description")
            subs = _str_field(about, "subscriberCountText")
            vc_text = _str_field(about, "videoCountText")
            if vc_text and "video" in vc_text.lower():
                videos = vc_text
            elif vc_text and "subscriber" not in vc_text.lower():
                videos = vc_text
            if not subs and "subscriber" in vc_text.lower():
                subs = vc_text
            views = _str_field(about, "viewCountText")
            joined = _str_field(about, "joinedDateText")
            country = _str_field(about, "country")

    if not subs:
        for p in (r'"subscriberCountText":"([^"]+)"',
                  r'"subscriberCountText":\{"simpleText":"([^"]+)"'):
            m = re.search(p, body, re.S)
            if m:
                subs = m.group(1)
                break
    if not videos:
        for p in (r'"videoCountText":"([^"]+)"',
                  r'"videoCountText":\{"simpleText":"([^"]+)"',
                  r'(\d[\d,]*\s+videos?)'):
            m = re.search(p, body, re.S)
            if m:
                cand = m.group(1)
                if "video" in cand.lower() and "subscriber" not in cand.lower():
                    videos = cand
                    break
    if not views:
        for p in (r'"viewCountText":"([^"]+)"',
                  r'"viewCountText":\{"simpleText":"([^"]+)"'):
            m = re.search(p, body, re.S)
            if m:
                views = m.group(1)
                break
    if not joined:
        for p in (r'"joinedDateText":\{"content":"([^"]+)"',
                  r'"joinedDateText":\{"runs":\[\{"text":"([^"]+)"',
                  r'Joined\s+([A-Z][a-z]+\s+\d+,\s+\d{4})'):
            m = re.search(p, body, re.S)
            if m:
                joined = m.group(1)
                break
    if not country:
        for p in (r'"country":"([^"]+)"', r'"country":\{"simpleText":"([^"]+)"'):
            m = re.search(p, body, re.S)
            if m:
                country = m.group(1)
                break
    if not bio:
        for p in (r'"description":"([^"]{4,300})"',
                  r'"description":\{"simpleText":"([^"]+)"'):
            m = re.search(p, body, re.S)
            if m:
                bio = m.group(1)
                break

    parts = []
    if bio: parts.append(f"bio: {bio[:100]}")
    if subs: parts.append(f"subs: {subs}")
    if videos: parts.append(f"videos: {videos}")
    if views: parts.append(f"views: {views}")
    if country: parts.append(f"country: {country}")
    if joined: parts.append(f"joined: {joined}")

    hits = []
    if parts:
        h = Hit("youtube-about", "profile:video", username,
                detail="  ".join(parts), url=url, confidence=95,
                extra={"bio": bio, "subs": subs, "videos": videos,
                       "views": views, "country": country, "joined": joined})
        await stream.emit(h)
        hits.append(h)
    for m in DISCORD_INVITE_RE.finditer(bio or body):
        h = Hit("youtube-about", "discord-invite",
                f"discord.gg/{m.group(1)}",
                detail="in youtube about",
                url=f"https://discord.gg/{m.group(1)}", confidence=90)
        await stream.emit(h)
        hits.append(h)
    return hits


async def steam_lookup(session, steamid, stream):
    hits = []
    try:
        async with session.get(
            f"https://steamcommunity.com/profiles/{steamid}?xml=1",
            headers=HEADERS, timeout=NORMAL) as r:
            if r.status != 200:
                return hits
            xml = await r.text(errors="ignore")
    except Exception:
        return hits

    def g(tag):
        m = re.search(rf"<{tag}>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</{tag}>", xml, re.S)
        return m.group(1).strip() if m else ""

    name = g("steamID")
    real = g("realname")
    loc = g("location")
    summary = g("summary")
    parts = []
    if name: parts.append(f"name={name}")
    if real: parts.append(f"realname={real}")
    if loc: parts.append(f"location={loc}")
    if summary: parts.append(f"summary={summary[:80]}")
    h = Hit("steam-pivot", "profile:gaming", name or steamid,
            detail="  ".join(parts) or "steam profile",
            url=f"https://steamcommunity.com/profiles/{steamid}",
            confidence=92,
            extra={"bio": summary, "name": real, "location": loc})
    await stream.emit(h)
    hits.append(h)
    return hits


async def roblox_lookup(session, userid, stream):
    hits = []
    try:
        async with session.get(f"https://users.roblox.com/v1/users/{userid}",
                               headers=HEADERS, timeout=NORMAL) as r:
            if r.status != 200:
                return hits
            d = await r.json()
    except Exception:
        return hits
    name = d.get("name", "")
    display = d.get("displayName", "")
    desc = d.get("description", "") or ""
    created = d.get("created", "") or ""
    h = Hit("roblox-pivot", "profile:gaming", name or userid,
            detail=f"display={display}  created={created[:10]}  bio={desc[:60]}",
            url=f"https://www.roblox.com/users/{userid}/profile",
            confidence=90, extra={"bio": desc, "display": display})
    await stream.emit(h)
    hits.append(h)
    return hits


async def spotify_lookup(session, userid, stream):
    hits = []
    try:
        async with session.get(f"https://open.spotify.com/user/{userid}",
                               headers=HEADERS, timeout=NORMAL) as r:
            if r.status != 200:
                return hits
            body = await r.text(errors="ignore")
    except Exception:
        return hits
    bio = extract_bio(body)
    h = Hit("spotify-pivot", "profile:music", userid,
            detail=bio or "spotify profile",
            url=f"https://open.spotify.com/user/{userid}",
            confidence=85, extra={"bio": bio})
    await stream.emit(h)
    hits.append(h)
    return hits


async def _lookup_connection(session, ctype, name, cid, stream):
    hits = []
    tl = (ctype or "").lower()
    if tl == "github":
        hits.extend(await github_full(session, name, stream))
    elif tl == "steam":
        hits.extend(await steam_lookup(session, cid or name, stream))
    elif tl == "reddit":
        hits.extend(await reddit_full(session, name, stream))
    elif tl == "roblox":
        hits.extend(await roblox_lookup(session, cid or name, stream))
    elif tl == "spotify":
        hits.extend(await spotify_lookup(session, name, stream))
    elif tl == "youtube":
        hits.extend(await youtube_about(session, name, stream))
    elif tl in ("twitter", "x"):
        h = Hit("discord-link", "social", f"twitter: @{name}",
                detail="linked via discord",
                url=f"https://twitter.com/{name}", confidence=85)
        await stream.emit(h)
        hits.append(h)
    elif tl == "twitch":
        h = Hit("discord-link", "social", f"twitch: {name}",
                detail="linked via discord",
                url=f"https://twitch.tv/{name}", confidence=85)
        await stream.emit(h)
        hits.append(h)
    elif tl in ("xbox", "playstation", "battlenet", "epicgames",
                "facebook", "tiktok", "crunchyroll", "leagueoflegends"):
        h = Hit("discord-link", "social", f"{ctype}: {name}",
                detail=f"linked via discord  id={cid}", confidence=80)
        await stream.emit(h)
        hits.append(h)
    return hits


async def discord_profile_full(session, user_id, stream):
    if not DISCORD_USER_TOKEN:
        return []
    hits = []
    headers = {"Authorization": DISCORD_USER_TOKEN, "User-Agent": UA}

    try:
        ts = (int(user_id) >> 22) + 1420070400000
        created = datetime.utcfromtimestamp(ts / 1000).strftime("%Y-%m-%d %H:%M:%S UTC")
        hits.append(Hit("snowflake", "discord", "account created",
                        detail=created, confidence=100))
    except Exception:
        pass

    profile = None
    for ep in (f"https://discord.com/api/v9/users/{user_id}/profile",
               f"https://discord.com/api/v10/users/{user_id}/profile"):
        try:
            async with session.get(ep, headers=headers, timeout=NORMAL) as r:
                if r.status == 200:
                    profile = await r.json()
                    break
                if r.status == 401:
                    print(f"\n  {c('33', '!')} discord token invalid")
                    return hits
        except Exception:
            continue
    if not profile:
        return hits

    user = profile.get("user", {})
    uname = user.get("username", user_id)
    gname = user.get("global_name", "")
    bio = (profile.get("user_profile") or {}).get("bio", "") or ""
    h = Hit("discord-profile", "discord", uname,
            detail=f"global_name={gname}  bio={bio[:60]}",
            url=f"https://discord.com/users/{user_id}",
            confidence=95,
            extra={"id": user_id, "global_name": gname, "bio": bio})
    await stream.emit(h)
    hits.append(h)

    connections = profile.get("connected_accounts", []) or []
    for conn in connections:
        ctype = conn.get("type", "?")
        name = conn.get("name", "?")
        verified = conn.get("verified", False)
        h2 = Hit("discord-connection", "connection", f"{ctype}: {name}",
                 detail=f"verified={verified}  id={conn.get('id','?')}",
                 confidence=95 if verified else 85,
                 extra={"type": ctype, "name": name,
                        "id": conn.get("id"), "verified": verified})
        await stream.emit(h2)
        hits.append(h2)

    for conn in connections:
        try:
            hits.extend(await _lookup_connection(
                session, conn.get("type"), conn.get("name"),
                conn.get("id"), stream))
        except Exception:
            continue

    seen = set()
    out = []
    for h in hits:
        k = (h.source, h.title)
        if k in seen:
            continue
        seen.add(k)
        out.append(h)
    return out


async def discord_username_search(session, username, stream):
    if not DISCORD_USER_TOKEN:
        return []
    headers = {"Authorization": DISCORD_USER_TOKEN, "User-Agent": UA}
    try:
        async with session.get("https://discord.com/api/v10/users/@me/guilds",
                               headers=headers, timeout=NORMAL) as r:
            if r.status != 200:
                return []
            guilds = await r.json()
    except Exception:
        return []
    for g in guilds:
        try:
            async with session.get(
                f"https://discord.com/api/v10/guilds/{g['id']}/members/search",
                params={"query": username, "limit": 5},
                headers=headers, timeout=FAST) as r:
                if r.status == 429:
                    await asyncio.sleep(2)
                    continue
                if r.status != 200:
                    continue
                members = await r.json()
        except Exception:
            continue
        for m in members:
            u = m.get("user", {})
            if u.get("username", "").lower() == username.lower():
                return await discord_profile_full(session, u.get("id"), stream)
    return []


async def discord_id_full(session, user_id, stream):
    hits = await discord_profile_full(session, user_id, stream)
    for ep, name in (
        (f"https://dclookup.id/api/v1/user/{user_id}", "dclookup"),
        (f"https://discordlookup.com/api/v2/user/{user_id}", "discordlookup"),
    ):
        try:
            async with session.get(ep, headers=HEADERS, timeout=NORMAL) as r:
                if r.status != 200:
                    continue
                d = await r.json()
                hits.append(Hit(name, "discord", d.get("username", user_id),
                                detail=f"global_name={d.get('global_name','')}",
                                url=f"https://discordlookup.com/user/{user_id}",
                                confidence=95, extra=d))
                break
        except Exception:
            continue
    return hits


async def github_full(session, username, stream):
    hits = []
    headers = {**HEADERS, "Accept": "application/vnd.github+json"}
    try:
        async with session.get(f"https://api.github.com/users/{username}",
                               headers=headers, timeout=NORMAL) as r:
            if r.status == 200:
                d = await r.json()
                bio = d.get("bio") or ""
                parts = [f"{k}={d[k]}" for k in
                         ("name", "company", "location", "blog", "email") if d.get(k)]
                h = Hit("github", "enriched", d.get("login", username),
                        detail="  ".join(parts) or bio,
                        url=d.get("html_url", ""), confidence=95,
                        extra={"bio": bio})
                await stream.emit(h)
                hits.append(h)
    except Exception:
        pass
    return hits


async def reddit_full(session, username, stream):
    hits = []
    try:
        async with session.get(f"https://www.reddit.com/user/{username}/about.json",
                               headers=HEADERS, timeout=NORMAL) as r:
            if r.status == 200:
                d = (await r.json()).get("data", {})
                if d.get("name"):
                    h = Hit("reddit", "enriched", d["name"],
                            detail=f"karma={d.get('total_karma')}",
                            url=f"https://reddit.com/user/{username}",
                            confidence=90)
                    await stream.emit(h)
                    hits.append(h)
    except Exception:
        pass
    return hits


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
                    purl = next((l.get("href") for l in d.get("links", [])
                                 if l.get("rel") == "http://webfinger.net/rel/profile-page"),
                                f"https://{inst}/@{username}")
                    h = Hit("mastodon", "profile:social",
                            f"@{username}@{inst}",
                            detail=f"instance={inst}",
                            url=purl, confidence=85)
                    await stream.emit(h)
                    hits.append(h)
        except Exception:
            pass
    await asyncio.gather(*(probe(i) for i in MASTODON_INSTANCES))
    return hits


async def bluesky(session, username, stream):
    handle = f"{username}.bsky.social"
    try:
        async with session.get(
            "https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle",
            params={"handle": handle}, headers=HEADERS, timeout=FAST) as r:
            if r.status != 200:
                return []
            did = (await r.json()).get("did")
            if not did:
                return []
    except Exception:
        return []
    try:
        async with session.get(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
            params={"actor": did}, headers=HEADERS, timeout=FAST) as r:
            if r.status != 200:
                return []
            p = await r.json()
    except Exception:
        return []
    bio = p.get("description", "") or ""
    h = Hit("bluesky", "profile:social", handle,
            detail=bio or f"did={did}",
            url=f"https://bsky.app/profile/{handle}",
            confidence=95, extra={"bio": bio})
    await stream.emit(h)
    return [h]


async def keybase_proofs(session, username, stream):
    hits = []
    try:
        async with session.get(
            "https://keybase.io/_/api/1.0/user/lookup.json",
            params={"usernames": username},
            headers=HEADERS, timeout=FAST) as r:
            if r.status != 200:
                return hits
            data = await r.json()
    except Exception:
        return hits
    them = data.get("them") or []
    if not them or them[0] is None:
        return hits
    u = them[0]
    profile = u.get("profile", {}) or {}
    proofs = u.get("proofs_summary", {}).get("all", []) or []
    parts = []
    if profile.get("full_name"): parts.append(f"name={profile['full_name']}")
    if profile.get("location"): parts.append(f"location={profile['location']}")
    if proofs: parts.append(f"proofs={len(proofs)}")
    h = Hit("keybase", "identity",
            u.get("basics", {}).get("username", username),
            detail="  ".join(parts),
            url=f"https://keybase.io/{username}", confidence=95)
    await stream.emit(h)
    hits.append(h)
    for p in proofs[:5]:
        h2 = Hit("keybase-proof", "identity",
                 f"{p.get('proof_type','?')}: {p.get('nametag','?')}",
                 detail="signed proof",
                 url=p.get("service_url", ""), confidence=90)
        await stream.emit(h2)
        hits.append(h2)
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
    except Exception:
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
    hits = []
    try:
        async with session.get(
            "https://api.xposedornot.com/v1/breach-analytics",
            params={"email": email}, headers=HEADERS, timeout=NORMAL) as r:
            if r.status != 200:
                return hits
            data = await r.json()
    except Exception:
        return hits
    for b in (data.get("ExposedBreaches") or {}).get("breaches_details", [])[:15]:
        h = Hit("xposedornot", "breach", b.get("breach", "?"),
                detail=(b.get("details") or "")[:80], confidence=80)
        await stream.emit(h)
        hits.append(h)
    return hits


async def leakcheck(session, term, stream):
    hits = []
    try:
        async with session.get("https://leakcheck.io/api/public",
                               params={"check": term}, headers=HEADERS,
                               timeout=NORMAL) as r:
            if r.status != 200:
                return hits
            data = await r.json()
    except Exception:
        return hits
    if data.get("found"):
        for src in data.get("sources", [])[:10]:
            name = src.get("name", "?") if isinstance(src, dict) else str(src)
            h = Hit("leakcheck", "breach", name, confidence=70)
            await stream.emit(h)
            hits.append(h)
    return hits


async def hudson_rock(session, email, stream):
    hits = []
    try:
        async with session.get(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
            params={"email": email}, headers=HEADERS, timeout=NORMAL) as r:
            if r.status != 200:
                return hits
            data = await r.json()
    except Exception:
        return hits
    for s in data.get("stealers", [])[:10]:
        h = Hit("hudsonrock", "infostealer",
                s.get("computerName") or "infected machine",
                detail=f"malware={s.get('malwarePath','?')}  ip={s.get('ip','?')}",
                confidence=92)
        await stream.emit(h)
        hits.append(h)
    return hits


async def ip_full(session, ip, stream):
    hits = []
    try:
        async with session.get(f"http://ip-api.com/json/{ip}",
                               params={"fields": "status,country,regionName,city,isp,org,as"},
                               headers=HEADERS, timeout=FAST) as r:
            if r.status == 200:
                d = await r.json()
                if d.get("status") == "success":
                    h = Hit("ip-api", "ip", ip,
                            detail=f"{d.get('city')}, {d.get('country')}  isp={d.get('isp')}",
                            confidence=90)
                    await stream.emit(h)
                    hits.append(h)
    except Exception:
        pass
    try:
        async with session.get(f"https://internetdb.shodan.io/{ip}",
                               headers=HEADERS, timeout=FAST) as r:
            if r.status == 200:
                d = await r.json()
                h = Hit("shodan", "ip", ip,
                        detail=f"ports={d.get('ports', [])}  vulns={d.get('vulns', [])}",
                        confidence=85)
                await stream.emit(h)
                hits.append(h)
    except Exception:
        pass
    return hits


async def auto_pivot(session, hits, stream):
    pivot_hits = []
    seen_emails = set()
    seen_ips = set()
    for h in hits:
        text = f"{h.detail} {h.title} {(h.extra or {}).get('bio', '')}"
        for m in EMAIL_RE.finditer(text):
            email = m.group(0).lower()
            if email in seen_emails or "noreply" in email:
                continue
            seen_emails.add(email)
            print(f"\n  {c('33', '⟳ pivot email=' + email)}")
            stream.phase = "pivot:email"
            sub = await asyncio.gather(
                xposedornot(session, email, stream),
                leakcheck(session, email, stream),
                hudson_rock(session, email, stream),
                return_exceptions=True)
            for r in sub:
                if isinstance(r, list):
                    pivot_hits.extend(r)
        for m in IP_RE.finditer(text):
            ip = m.group(0)
            try:
                if not all(0 <= int(p) <= 255 for p in ip.split(".")):
                    continue
            except ValueError:
                continue
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            stream.phase = "pivot:ip"
            sub = await ip_full(session, ip, stream)
            pivot_hits.extend(sub)
    return pivot_hits


async def run_case(target, target_type, top=0, full=False, no_bundle=False):
    connector = aiohttp.TCPConnector(limit=20, ttl_dns_cache=300)
    case = Case(
        case_id=hashlib.md5(f"{target}{time.time()}".encode()).hexdigest()[:8],
        target=target, target_type=target_type,
        created=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    stream = Stream()
    spin = stream.start()
    hits = []
    try:
        async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
            sem = asyncio.Semaphore(20)
            if target_type == "username":
                stream.phase = "grid"
                tasks = [
                    username_grid(session, target, sem, stream, full, no_bundle, top),
                    github_full(session, target, stream),
                    reddit_full(session, target, stream),
                    mastodon_webfinger(session, target, stream),
                    bluesky(session, target, stream),
                    keybase_proofs(session, target, stream),
                    youtube_about(session, target, stream),
                    wayback_username(session, target, stream),
                ]
                if DISCORD_USER_TOKEN:
                    tasks.append(discord_username_search(session, target, stream))
                results = await asyncio.gather(*tasks, return_exceptions=True)
                for r in results:
                    if isinstance(r, list):
                        hits.extend(r)
                pivot_hits = await auto_pivot(session, hits, stream)
                hits.extend(pivot_hits)
            elif target_type == "email":
                stream.phase = "breach"
                results = await asyncio.gather(
                    xposedornot(session, target, stream),
                    leakcheck(session, target, stream),
                    hudson_rock(session, target, stream),
                    return_exceptions=True)
                for r in results:
                    if isinstance(r, list):
                        hits.extend(r)
            elif target_type == "discord_id":
                stream.phase = "discord"
                hits.extend(await discord_id_full(session, target, stream))
            elif target_type == "ip":
                stream.phase = "ip"
                hits.extend(await ip_full(session, target, stream))
            elif target_type == "domain":
                stream.phase = "domain"
                try:
                    async with session.get(
                        f"https://crt.sh/?q=%25.{target}&output=json",
                        headers=HEADERS, timeout=SLOW) as r:
                        if r.status == 200:
                            data = await r.json()
                            seen = set()
                            for cert in data[:40]:
                                for name in (cert.get("name_value", "") or "").split("\n")[:2]:
                                    name = name.strip().lower()
                                    if not name or name in seen or "*" in name:
                                        continue
                                    seen.add(name)
                                    h = Hit("crt.sh", "cert", name,
                                            url=f"https://{name}", confidence=80)
                                    await stream.emit(h)
                                    hits.append(h)
                except Exception:
                    pass
    finally:
        await stream.stop()
        await spin
    case.hits = hits
    build_graph(case)
    return case, stream


def build_graph(case):
    entities = {}
    graph = {}
    def add(etype, value, source):
        key = f"{etype}:{value}"
        if key not in entities:
            entities[key] = Entity(etype, value, datetime.now().isoformat())
        if source not in entities[key].sources:
            entities[key].sources.append(source)
        graph.setdefault(key, [])
    add(case.target_type, case.target, "target")
    for h in case.hits:
        hkey = f"hit:{h.source}:{h.title}"
        add("hit", f"{h.source}:{h.title}", h.source)
        graph[f"{case.target_type}:{case.target}"].append(hkey)
        graph.setdefault(hkey, [f"{case.target_type}:{case.target}"])
    case.entities = entities
    case.graph = graph


def render_board(case):
    os.system("clear" if os.name != "nt" else "cls")
    for line in BANNER:
        print(c("36", line))
    print()
    print(f"  CASE:   {c('36', case.case_id)}")
    print(f"  TARGET: {case.target}  ({case.target_type})")
    print(f"  HITS:   {len(case.hits)}   PINS: {len(case.pins)}\n")
    groups = {}
    for i, h in enumerate(case.hits):
        groups.setdefault(h.source, []).append((i, h))
    for src in sorted(groups):
        print(f"  {c('36', '[' + src.upper() + ']')}")
        for idx, h in groups[src][:15]:
            pin = c("33", "📌") if idx in case.pins else "  "
            conf = f" {c('90', 'conf=' + str(h.confidence))}" if h.confidence else ""
            print(f"   {pin} [{idx}] {h.kind:<14} {h.title[:55]}{conf}")
            if h.detail:
                print(f"        {c('90', h.detail[:100])}")
            if h.url:
                print(f"        {c('34', h.url)}")
        print()


def pin_hit(case, idx):
    if 0 <= idx < len(case.hits):
        if idx in case.pins:
            case.pins.remove(idx)
        else:
            case.pins.append(idx)


def report(case, stream):
    print(f"\n{c('36', '═' * 66)}")
    print(f"  {c('1;36', 'REPORT')} — {case.target}")
    print(f"{c('36', '═' * 66)}\n")
    high = [h for h in case.hits if h.confidence >= 85]
    mid = [h for h in case.hits if 60 <= h.confidence < 85]
    low = [h for h in case.hits if h.confidence < 60]
    print(f"  {c('32', 'high (85+)')}: {len(high)}")
    print(f"  {c('33', 'medium (60-84)')}: {len(mid)}")
    print(f"  {c('90', 'low (<60)')}: {len(low)}\n")
    if stream and stream.reject_reasons:
        print(f"  {c('36', 'REJECTED BY REASON')}")
        for reason, count in sorted(stream.reject_reasons.items(), key=lambda x: -x[1]):
            print(f"    {reason:<18}: {count}")
        print()
    pivots = [h for h in case.hits if h.source.endswith("-pivot")]
    if pivots:
        print(f"  {c('36', 'CONNECTION PIVOTS')}")
        for h in pivots:
            print(f"    · [{h.source}] {h.kind}: {h.title[:55]}")
        print()
    discord_hits = [h for h in case.hits
                    if "discord" in h.kind.lower() or "discord" in h.source.lower()]
    if discord_hits:
        print(f"  {c('36', 'DISCORD')}")
        for h in discord_hits:
            print(f"    · [{h.source}] {h.kind}: {h.title[:55]}")
            if h.detail:
                print(f"      {c('90', h.detail[:90])}")
        print()


def export_case(case):
    OUTDIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    p = OUTDIR / f"case-{case.case_id}-{ts}.json"
    p.write_text(json.dumps({
        "case_id": case.case_id, "target": case.target,
        "target_type": case.target_type, "created": case.created,
        "pins": case.pins,
        "hits": [asdict(h) for h in case.hits],
    }, indent=2, default=str))
    return p


def menu():
    conn = db_init()
    while True:
        os.system("clear" if os.name != "nt" else "cls")
        for line in BANNER:
            print(c("36", line))
        tok_note = "" if DISCORD_USER_TOKEN else c("90", "  (no token)")
        mode = "maigret" if _cli_full else f"bundle {len(BUNDLED)}"
        print(f"\n  1) new investigation  {c('90', '· ' + mode)}{tok_note}")
        print("  2) open case")
        print("  3) quit\n")
        choice = input("  choice: ").strip()
        if choice == "1":
            print("\n  1) username  2) email  3) discord id  4) ip  5) domain\n")
            t = input("  type: ").strip()
            types = {"1": "username", "2": "email", "3": "discord_id",
                     "4": "ip", "5": "domain"}
            if t not in types:
                continue
            target = input("  target: ").strip()
            if not target:
                continue
            try:
                case, stream = asyncio.run(run_case(target, types[t], _cli_top,
                                                     _cli_full, _cli_no_bundle))
                save_case(conn, case)
                render_board(case)
                report(case, stream)
                input("\n  press enter…")
            except KeyboardInterrupt:
                continue
            except Exception as e:
                import traceback
                print(f"\n  error: {e}")
                traceback.print_exc()
                input("  press enter…")
        elif choice == "2":
            cases = load_cases(conn)
            if not cases:
                print("\n  no cases.")
                input()
                continue
            for i, cc in enumerate(cases):
                print(f"  {i+1}) {cc.target} ({cc.target_type}) — {len(cc.hits)} hits")
            try:
                case = cases[int(input("\n  case: ").strip()) - 1]
            except (IndexError, ValueError):
                continue
            while True:
                render_board(case)
                print("  p) pin   e) export   r) report   q) back")
                act = input("  action: ").strip().lower()
                if act == "q":
                    break
                elif act == "p":
                    try:
                        pin_hit(case, int(input("  hit index: ").strip()))
                        save_case(conn, case)
                    except (ValueError, IndexError):
                        pass
                elif act == "e":
                    print(f"  exported: {export_case(case)}")
                    input("  press enter…")
                elif act == "r":
                    report(case, None)
                    input("  press enter…")
        elif choice == "3":
            break


if __name__ == "__main__":
    if _cli_target:
        target = _cli_target
        t = "email" if "@" in target else "username"
        if SNOWFLAKE_RE.match(target):
            t = "discord_id"
        elif "." in target and "@" not in target:
            try:
                all(int(p) for p in target.split("."))
                t = "ip"
            except ValueError:
                t = "domain"
        boot()
        case, stream = asyncio.run(run_case(target, t, _cli_top,
                                             _cli_full, _cli_no_bundle))
        conn = db_init()
        save_case(conn, case)
        render_board(case)
        report(case, stream)
    else:
        boot()
        try:
            menu()
        except KeyboardInterrupt:
            sys.exit(0)

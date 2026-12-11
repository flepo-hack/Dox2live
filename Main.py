#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# DOX2LIVE v3 - Discord OSINT/dox engine for Termux, single file
import os, re, sys, json, time, hashlib, datetime, urllib.parse
import concurrent.futures as cf

try:
    import requests
except ImportError:
    print("[x] Missing module: requests. Run: pip install requests"); sys.exit(1)
try:
    import phonenumbers; HAVE_PH = True
except ImportError:
    HAVE_PH = False

BASE = os.path.dirname(os.path.abspath(__file__))
KEYDIR = os.path.join(BASE, "keys"); REPDIR = os.path.join(BASE, "reports")
DATDIR = os.path.join(BASE, "data")
for d in (KEYDIR, REPDIR, DATDIR): os.makedirs(d, exist_ok=True)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"

def C(codes, s): return "\033[" + ";".join(map(str, codes)) + "m" + s + "\033[0m"
def RD(s): return C([31], s)
def GR(s): return C([32], s)
def YL(s): return C([33], s)
def MG(s): return C([35], s)
def CY(s): return C([36], s)
def WT(s): return C([1, 37], s)
REPORT = []; DATA = {}
def found(s): print(GR("  [+] " + s)); REPORT.append(("+", s))
def missing(s): print(RD("  [-] " + s)); REPORT.append(("-", s))
def info(s): print(CY("  [i] " + s)); REPORT.append(("i", s))
def warn(s): print(YL("  [!] " + s)); REPORT.append(("!", s))
def sea(s): print(WT("\n[>] " + s)); REPORT.append((">", s))

def keyfile(name, hint):
    p = os.path.join(KEYDIR, name)
    if not os.path.exists(p): open(p, "w").write(hint + "\n")
    v = open(p).read().strip()
    if v and not v.startswith("("): return v
    return None

def get(url, headers=None, timeout=12, params=None):
    try:
        return requests.get(url, headers=headers or {"User-Agent": UA},
                            timeout=timeout, params=params)
    except Exception:
        return None

def jget(url, headers=None, timeout=12, params=None):
    r = get(url, headers, timeout, params)
    if r is not None:
        try: return r.json(), r.status_code
        except Exception: pass
    return None, (r.status_code if r is not None else 0)

def parse_targets(s):
    return [t.strip() for t in re.split(r"[,\n;]+", s or "") if t.strip()]

RE_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
RE_IP    = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
def is_email(s): return bool(re.fullmatch(r"[\w.+-]+@[\w-]+\.[\w.-]+", s))
def is_ip(s): return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s))
def is_snowflake(s): return bool(re.fullmatch(r"\d{17,20}", s))

def banner():
    print(MG(r"""
 ____    ___   __  __    ___   _      ___   __   __  _____
|  _ \  / _ \  \ \/ /   |__ \ | |    |_ _|  \ \ / / | ____|
| | | || | | |  \  /       ) || |     | |    \ V /  |  _|
| |_| || |_| |  /  \     / /  | |___  | |     | |   | |___
|____/  \___/  /_/\_\   /_/   |_____||___|    |_|   |_____|
        Discord OSINT engine - IP / GPS / leaks / email / social
"""))

DISCORD_EPOCH = 1420070400000
BADGE_BITS = {0:"Discord Staff",1:"Partner",2:"HypeSquad Events",3:"Bug Hunter L1",
    6:"HypeSquad Bravery",7:"HypeSquad Brilliance",8:"HypeSquad Balance",
    9:"Early Supporter",14:"Bug Hunter L2",17:"Early Verified Bot Developer",
    18:"Active Developer",22:"Active Developer"}
def snowflake_date(sfid):
    try:
        return datetime.datetime.fromtimestamp(((int(sfid) >> 22) + DISCORD_EPOCH)/1000.0,
                                               tz=datetime.timezone.utc)
    except Exception:
        return None
def decode_flags(fl):
    try: fl = int(fl or 0)
    except Exception: return []
    return [n for b, n in BADGE_BITS.items() if fl & (1 << b)]

# ---------- username -> ID (keyless, discordlookup.com) ----------
def resolve_lookup(u):
    """u = 'un:name' or '@un:name' -> (best_user_dict, all) or (None, [])"""
    seg = urllib.parse.quote(u, safe="")
    j, code = jget("https://discordlookup.com/api/v1/user/" + seg, timeout=15)
    if j is None or code != 200:
        return None, []
    rows = j if isinstance(j, list) else [j]
    rows = [r for r in rows if isinstance(r, dict) and r.get("id")]
    return (rows[0] if rows else None), rows

def resolve_name(name, display=False):
    prefix = "@un:" if display else "un:"
    sea("Resolving %s '%s' to Discord ID (discordlookup.com, no key)" %
        ("display name" if display else "username", name))
    best, rows = resolve_lookup(prefix + name)
    if not rows:
        alt = resolve_lookup(("un:" if display else "@un:") + name)[1]
        rows = alt; best = alt[0] if alt else None
    if not rows:
        missing("No Discord user matched '%s' (try exact username, or paste ID)" % name)
        return None, []
    exact = [r for r in rows if str(r.get("username","")).lower() == name.lower()]
    if exact: best = exact[0]
    info("Found %d candidate(s):" % len(rows))
    for r in rows[:10]:
        info("  %s (display: %s) ID=%s" % (r.get("username"), r.get("global_name"), r.get("id")))
    info("Using ID %s (%s)" % (best.get("id"), best.get("username")))
    return str(best.get("id")), rows

# ---------- discord profile (ID based, keyless) ----------
def discord_profile(uid):
    sea("Discord profile: " + uid)
    user = None
    j, code = jget("https://discordlookup.com/api/v1/user/" + urllib.parse.quote(uid, safe=""))
    if j and code == 200 and isinstance(j, dict) and j.get("id"):
        user = j; info("Source: discordlookup.com")
    if not user:
        j, code = jget("https://discord-lookup.lookupbotdc.workers.dev/search/" + uid)
        if j and code == 200:
            u = j.get("user") if isinstance(j.get("user"), dict) else j
            if isinstance(u, dict) and u.get("id"): user = u; info("Source: workers API")
    if not user:
        j, code = jget("https://dcdn.dstn.to/profile/" + uid)
        if j and code == 200:
            u = j.get("user") or {}
            if u.get("id") or u.get("username"): user = u; info("Source: dcdn.dstn.to")
    if not user:
        missing("No public Discord data for ID " + uid)
        return None
    found("Username: " + str(user.get("username")))
    if user.get("global_name"): found("Display name: " + str(user.get("global_name")))
    dt = snowflake_date(uid)
    if dt:
        days = (datetime.datetime.now(tz=datetime.timezone.utc) - dt).days
        found("Account created: " + dt.strftime("%d.%m.%Y %H:%M") + " UTC (" + str(days) + " days old)")
    bdg = decode_flags(user.get("public_flags", user.get("flags", 0)))
    if bdg: found("Badges: " + ", ".join(bdg))
    av = user.get("avatar") or user.get("avatar_url")
    if av and not str(av).startswith("http"):
        ext = "gif" if str(av).startswith("a_") else "png"
        av = "https://cdn.discordapp.com/avatars/%s/%s.%s?size=512" % (uid, av, ext)
    if av: found("Avatar: " + str(av))
    bn = user.get("banner")
    if bn:
        ext = "gif" if str(bn).startswith("a_") else "png"
        found("Banner: https://cdn.discordapp.com/banners/%s/%s.%s?size=1024" % (uid, bn, ext))
    clan = user.get("profile") if isinstance(user.get("profile"), dict) else None
    DATA["discord_user"] = user
    return user

def discord_deep(uid):
    sea("Deep profile (dcdn.dstn.to): bio, nitro, connected accounts")
    out = {"emails": [], "ips": [], "steams": [], "domains": [], "usernames": []}
    j, code = jget("https://dcdn.dstn.to/profile/" + uid)
    if not j:
        missing("dcdn.dstn.to did not respond - continuing with other sources")
        return out
    up = j.get("user_profile") or {}
    bio = up.get("bio") or ""
    if bio:
        found("About me: " + str(bio)[:600]); DATA["bio"] = bio
        for e in set(RE_EMAIL.findall(bio)): out["emails"].append(e); found("Email found in bio: " + e)
        for i in set(RE_IP.findall(bio)): out["ips"].append(i); found("IP found in bio: " + i)
    if up.get("pronouns"): found("Pronouns: " + str(up.get("pronouns")))
    if j.get("premium_since") or j.get("premium_type"):
        found("Nitro: since " + str(j.get("premium_since")) + " (type " + str(j.get("premium_type")) + ")")
    cons = j.get("connected_accounts") or []
    if not cons: missing("No public connected accounts")
    for c in cons:
        t = c.get("type") or "?"; cid = c.get("id"); cname = c.get("name")
        meta_text = ", ".join("%s=%s" % (k, v) for k, v in (c.get("metadata") or {}).items())
        if t == "steam" and cid:
            try:
                sid = int(cid); base = 76561197960265728
                if sid < base: sid = base + sid
                out["steams"].append(str(sid))
                found("Connected: Steam -> https://steamcommunity.com/profiles/%s (name: %s)" % (sid, cname))
            except Exception:
                found("Connected: Steam id=" + str(cid))
        elif t == "spotify" and cid:
            found("Connected: Spotify -> https://open.spotify.com/user/%s (display: %s)" % (cid, cname))
            if cname: out["usernames"].append(str(cname))
        elif t == "github":
            gh = cname or cid
            if gh:
                found("Connected: GitHub -> https://github.com/" + str(gh))
                out["usernames"].append(str(gh))
        elif t == "reddit" and cname:
            found("Connected: Reddit -> https://reddit.com/user/%s (%s)" % (cname, meta_text))
            out["usernames"].append(str(cname))
        elif t == "twitter" and cname:
            found("Connected: X -> https://x.com/%s (%s)" % (cname, meta_text))
            out["usernames"].append(str(cname))
        elif t == "youtube" and (cname or cid):
            found("Connected: YouTube -> https://youtube.com/%s" % (cname or cid))
        elif t == "twitch" and cname:
            found("Connected: Twitch -> https://twitch.tv/" + str(cname))
        elif t == "domain" and cid:
            found("Connected: domain %s (verified=%s)" % (cid, c.get("verified")))
            out["domains"].append(str(cid))
        elif t in ("instagram","tiktok","roblox","riotgames","battlenet","epicgames","playstation","xbox") and cname:
            found("Connected: %s -> %s (%s)" % (t, cname, meta_text))
            out["usernames"].append(str(cname))
        else:
            found("Connected: %s id=%s name=%s %s" % (t, cid, cname, meta_text))
            if cname: out["usernames"].append(str(cname))
    DATA["connections"] = cons
    return out

# ---------- cord.cat (optional key) ----------
def cordcat(uid):
    out = {"emails": [], "ips": [], "passwords": [], "tokens": [], "usernames": []}
    key = keyfile("cordcat.txt", "(free key at https://cord.cat -> dashboard, format cc_...)")
    sea("cord.cat deep query: 500M+ breach records, 77M FiveM")
    if not key:
        missing("cord.cat skipped - put free key in keys/cordcat.txt to enable")
        return out
    j, code = jget("https://api.cord.cat/v2/query/" + uid,
                   headers={"X-API-Key": key, "User-Agent": UA}, timeout=25)
    if j is None or code != 200:
        missing("cord.cat error (HTTP %s, 401=key bad, 429=rate limit)" % code); return out
    ui = j.get("userInfo") or {}
    if ui.get("username"):
        found("cord.cat profile: " + str(ui.get("username")) + " (" + str(ui.get("global_name")) + ")")
    br = j.get("breach") or {}
    bdata = br.get("data") or br
    results = bdata.get("results") or []
    ipgeo = bdata.get("ipGeo") or {}
    cnt = br.get("resultsCount") or br.get("count") or len(results)
    if not results:
        info("cord.cat: 0 breach records for this ID")
    else:
        warn("cord.cat BREACH: " + str(cnt) + " records")
    pwkey = re.compile(r"pass|pwd|passwd", re.I)
    for rec in results[:60]:
        if not isinstance(rec, dict): continue
        fs = rec.get("fields") or {}
        src = rec.get("source", "?")
        txt = json.dumps(fs, ensure_ascii=False)
        warn("  BREACH source: " + str(src))
        for e in set(RE_EMAIL.findall(txt)):
            if e not in out["emails"]: out["emails"].append(e); info("    leak email: " + e)
        for i in set(RE_IP.findall(txt)):
            if i not in out["ips"]: out["ips"].append(i); info("    leak IP: " + i)
        for k, v in fs.items():
            sv = str(v)
            if not sv: continue
            if pwkey.search(str(k)):
                warn("    PASSWORD [%s]: %s" % (k, sv[:60]))
                if len(sv) <= 64 and "$" not in sv and not re.fullmatch(r"[0-9a-fA-F]{32,40}", sv):
                    out["passwords"].append(sv)
            elif str(k).lower() in ("username","user","login","name") and len(sv) < 40:
                if sv not in out["usernames"]: out["usernames"].append(sv)
        for i in set(RE_IP.findall(txt)):
            g = ipgeo.get(i)
            if isinstance(g, dict):
                info("    ipGeo %s: ASN %s | %s | %s" % (i, g.get("asn"), g.get("organization") or g.get("org"), g.get("country")))
    fm = j.get("fivem") or {}
    fdata = fm.get("data") or fm
    total = fdata.get("total") or fm.get("total") or 0
    fr = fdata.get("results") or fm.get("results") or []
    if isinstance(fr, dict): fr = list(fr.values())
    if total:
        warn("FiveM/GTA: " + str(total) + " records")
        for rec in fr[:15]:
            if isinstance(rec, dict):
                nm = rec.get("in_game_name") or rec.get("name")
                warn("    FiveM: %s | license=%s | steam=%s | source=%s" %
                     (nm, str(rec.get("license"))[:28], str(rec.get("steam"))[:20], rec.get("source")))
                if nm: out["usernames"].append(str(nm))
    DATA["cordcat"] = {k: v for k, v in j.items() if k != "breach"}
    return out

# ---------- keyless leak search: LeakCheck + Hudson Rock + XposedOrNot ----------
def leakcheck(q):
    sea("LeakCheck public search: " + q)
    j, code = jget("https://leakcheck.io/api/public", params={"check": q}, timeout=15)
    if j is None or code != 200:
        missing("LeakCheck no response (HTTP %s)" % code); return
    n = j.get("found", 0)
    fields = ", ".join(j.get("fields") or [])
    if not n:
        info("LeakCheck: 0 records for " + q); return
    warn("LeakCheck: %d breach records | exposed data: %s" % (n, fields or "n/a"))
    for s in (j.get("sources") or [])[:25]:
        warn("  LEAK: %s (%s)" % (s.get("name"), s.get("date")))
    time.sleep(1.2)

def hudsonrock(q, email_mode):
    if email_mode:
        url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=" + urllib.parse.quote(q)
    else:
        url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username=" + urllib.parse.quote(q)
    sea("Hudson Rock infostealer logs: " + q)
    j, code = jget(url, timeout=25)
    if j is None or code == 404:
        info("Hudson Rock: no stealer log for " + q); return
    if j is None or code != 200:
        missing("Hudson Rock error (HTTP %s)" % code); return
    jets = j.get("jetsam") or []
    if not jets:
        info("Hudson Rock: 0 entries"); return
    warn("Hudson Rock: %d infected machine record(s) (corporate ratio %s)" %
         (len(jets), j.get("corporateServicesRatio")))
    shown = 0
    for rec in jets:
        if not isinstance(rec, dict) or shown >= 10: break
        creds = rec.get("credentials") or {}
        comp = rec.get("computer") or {}
        if creds: shown += 1
        for k in ("email", "password", "username", "url", "ip"):
            v = creds.get(k) or (comp.get(k) if k == "ip" else None)
            if v:
                warn("    STEALER %s: %s" % (k.upper(), str(v)[:90]))
        for k in ("ip", "operating_system", "machine_name"):
            v = comp.get(k)
            if v: info("    machine %s: %s" % (k, str(v)[:90]))

def xposedornot(email):
    sea("XposedOrNot breach check: " + email)
    j, code = jget("https://api.xposedornot.com/v1/check-email/" + urllib.parse.quote(email), timeout=15)
    if j is None or code != 200:
        missing("XposedOrNot error (HTTP %s)" % code); return
    sites = [s for s in ((j.get("BreachesSummary") or {}).get("site") or "").split(",") if s]
    if sites:
        warn("XposedOrNot: %d breaches: %s" % (len(sites), ", ".join(sites)))
    else:
        info("XposedOrNot: no breaches found")
    pm = j.get("BreachMetrics") or {}
    if pm.get("PastebinCount"): info("Pastebin exposures: " + str(pm.get("PastebinCount")))

def hibp(email):
    key = keyfile("hibp.txt", "(free key: https://haveibeenpwned.com/API/Key)")
    sea("HaveIBeenPwned: " + email)
    if not key: missing("HIBP skipped - free key in keys/hibp.txt to enable"); return
    r = get("https://haveibeenpwned.com/api/v3/breachedaccount/" + urllib.parse.quote(email),
             headers={"hibp-api-key": key, "User-Agent": "Dox2Live"}, timeout=20)
    if r is None: missing("HIBP no response"); return
    if r.status_code == 404: info("HIBP: no breaches"); return
    try: bl = r.json()
    except Exception: missing("HIBP parse error"); return
    if bl:
        warn("HIBP: " + str(len(bl)) + " breaches")
        for b in bl[:25]:
            warn("  - " + str(b.get("Name")) + " (" + str(b.get("BreachDate")) + "): " +
                 ", ".join(b.get("DataClasses") or []))

def emailrep(email):
    key = keyfile("emailrep.txt", "(free key: https://emailrep.io/free)")
    sea("EmailRep: " + email)
    if not key: missing("EmailRep skipped - free key in keys/emailrep.txt to enable"); return
    j, code = jget("https://emailrep.io/" + urllib.parse.quote(email),
                   headers={"Key": key, "User-Agent": "Dox2Live"})
    if not j: missing("EmailRep error (HTTP %s)" % code); return
    d = j.get("details", {})
    found("Reputation: %s | suspicious: %s | refs: %s" % (j.get("reputation"), j.get("suspicious"), j.get("references")))
    if d.get("credentials_leaked"): warn("CREDENTIALS LEAKED (dark web)")
    if d.get("credentials_leaked_recent"): warn("RECENT credential leak (90d)")
    if d.get("data_breach"): warn("Present in data breaches")
    profs = d.get("profiles") or []
    if profs: found("Profiles registered with this email: " + ", ".join(profs))

def gravatar(email):
    sea("Gravatar: " + email)
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    r = get("https://www.gravatar.com/avatar/" + h + "?d=404&s=256", timeout=10)
    if r is None or r.status_code != 200:
        missing("No gravatar"); return
    found("Gravatar image: https://www.gravatar.com/avatar/%s?s=400" % h)
    j, _ = jget("https://www.gravatar.com/" + h + ".json")
    if j:
        e = (j.get("entry") or [{}])[0]
        for lbl, v in [("Name", e.get("displayName")), ("About", e.get("aboutMe")),
                      ("Location", e.get("currentLocation"))]:
            if v: found("Gravatar " + lbl + ": " + str(v)[:150])
        for a in (e.get("accounts") or []):
            found("Gravatar linked account: %s -> %s" % (a.get("shortname"), a.get("url")))

def pwned_password_count(pw):
    try:
        sha1 = hashlib.sha1(pw.encode("utf-8", "ignore")).hexdigest().upper()
        r = get("https://api.pwnedpasswords.com/range/" + sha1[:5], timeout=12)
        if r is None: return None
        for line in r.text.splitlines():
            p = line.split(":")
            if p[0] == sha1[5:]: return int(p[1])
    except Exception:
        return None
    return 0

def github_commits(email):
    sea("GitHub commits by author-email: " + email)
    j, code = jget("https://api.github.com/search/commits",
                   headers={"User-Agent": "Dox2Live", "Accept": "application/vnd.github+json"},
                   params={"q": "author-email:" + email})
    if not j or code != 200:
        missing("GitHub search failed (HTTP %s)" % code); return
    tot = j.get("total_count", 0)
    if not tot: missing("No commits with this email"); return
    warn("GitHub: " + str(tot) + " commits -> real name likely exposed")
    names = {}
    for it in (j.get("items") or [])[:10]:
        a = (it.get("commit") or {}).get("author") or {}
        nm = a.get("name") or?
        nm = a.get("name")
        if nm: names[nm] = names.get(nm, 0) + 1
        info("  " + str(it.get("html_url")))
    for nm, c in names.items():
        warn("REAL NAME (commit author): " + nm + " (" + str(c) + "x)")
        DATA.setdefault("github_names", []).append(nm)

def github_user(u):
    sea("GitHub user: " + u)
    j, code = jget("https://api.github.com/users/" + urllib.parse.quote(u),
                   headers={"User-Agent": "Dox2Live"})
    if j and code == 200:
        found("GitHub: %s | name %s | location %s | followers %s" %
              (j.get("html_url"), j.get("name"), j.get("location"), j.get("followers")))
        if j.get("name"): DATA["github_realname"] = j.get("name")
        if j.get("location"): DATA["github_location"] = j.get("location")
    else:
        missing("No GitHub account " + u)

# ---------- domain age via RDAP ----------
def domain_age(dom, why):
    sea("RDAP/whois domain age: " + dom + " (" + why + ")")
    j, code = jget("https://rdap.org/domain/" + urllib.parse.quote(dom), timeout=15)
    if not j:
        missing("RDAP unavailable for " + dom); return
    ev = {e.get("eventAction"): e.get("eventDate") for e in (j.get("events") or [])}
    reg = ev.get("registration")
    if not reg:
        missing("RDAP gave no registration date for " + dom); return
    try:
        d = datetime.date.fromisoformat(str(reg)[:10])
        age = (datetime.date.today() - d).days
        found("Domain %s registered %s -> age %d days (%.1f years)" % (dom, str(reg)[:10], age, age/365.0))
        if age < 60: warn("Domain is VERY YOUNG (<60 days) - often burner/scam")
        elif age < 365: info("Domain is under 1 year old")
    except Exception:
        found("Domain registered: " + str(reg))
    DATA.setdefault("domains", {})[dom] = ev

# ---------- steam ----------
def steam_profile(sid64):
    sea("Steam profile XML: " + sid64)
    r = get("https://steamcommunity.com/profiles/" + str(sid64) + "/?xml=1")
    if r is None or "<steamID64>" not in (r.text or ""):
        missing("Steam XML unavailable"); return
    t = r.text
    def tag(n):
        m = re.search(r"<" + n + r"><!\[CDATA\[(.*?)\]\]></" + n + r">", t, re.S) or \
            re.search(r"<" + n + r">(.*?)</" + n + r">", t, re.S)
        return m.group(1).strip() if m else None
    for lbl, v in [("SteamID64", tag("steamID64")), ("Display name", tag("steamID")),
                   ("REAL NAME", tag("realname")), ("Location", tag("location")),
                   ("Member since", tag("memberSince")), ("Privacy", tag("privacyState")),
                   ("Avatar", tag("avatarFull"))]:
        if v: found(lbl + ": " + v[:150])
    if tag("realname"): DATA["steam_realname"] = tag("realname")
    if tag("location"): DATA["steam_location"] = tag("location")

# ---------- ip geo ----------
def ip_profile(ip):
    sea("IP geolocation (ipwho.is): " + ip)
    j, code = jget("https://ipwho.is/" + ip)
    if not j or not j.get("success"):
        missing("ipwho.is gave no data for " + ip); return
    conn = j.get("connection") or {}
    tz = j.get("timezone"); tz = tz.get("id") if isinstance(tz, dict) else tz
    row = [("Country", "%s (%s)" % (j.get("country"), j.get("country_code"))),
           ("Region", j.get("region")), ("City", j.get("city")),
           ("Postal", j.get("postal")), ("Lat", j.get("latitude")),
           ("Lon", j.get("longitude")), ("Timezone", tz),
           ("ASN", ("AS" + str(conn.get("asn"))) if conn.get("asn") else None),
           ("ISP", conn.get("isp")), ("Org", conn.get("org"))]
    for lbl, v in row:
        if v not in (None, "", "None (NN)"): found(lbl + ": " + str(v))
    try:
        lat, lon = float(j.get("latitude")), float(j.get("longitude"))
        gm = "https://www.google.com/maps?q=%s,%s" % (lat, lon)
        found("MAP: " + gm)
        DATA.setdefault("geo", {})[ip] = {"lat": lat, "lon": lon, "city": j.get("city"),
            "country": j.get("country"), "isp": conn.get("isp"), "map": gm}
    except Exception:
        pass

# ---------- WhatsMyName username search ----------
FAST_NAMES = {"GitHub","GitLab","Reddit","Telegram","Steam","Roblox","Chess","Minecraft",
    "Dev Community","DEV","SoundCloud","Last.fm","Medium","Keybase","Pastebin","Pinterest",
    "TikTok","YouTube","Instagram","Twitch","Snapchat","X","Twitter","guns.lol","Spotify",
    "Xbox","Speedrun.com","Vimeo","Flickr","Behance","Dribbble","HackerOne","Bugcrowd",
    "about.me","Blogger","Docker Hub","Kaggle","LeetCode","Product Hunt","SlideShare",
    "Wikipedia","Bitbucket","Codechef","Codeforces","imgur","itch.io","Replit"}

def load_wmn():
    cache = os.path.join(DATDIR, "wmn-data.json")
    if os.path.exists(cache) and (time.time() - os.path.getmtime(cache)) < 14*24*3600:
        try: return json.load(open(cache, encoding="utf-8")).get("sites", [])
        except Exception: pass
    sea("Downloading WhatsMyName dataset (691 sites)")
    r = get(WMN_URL, timeout=40)
    if r is None or not (r.text or "").startswith("{"):
        if os.path.exists(cache):
            info("Fetch failed, using cached copy")
            try: return json.load(open(cache, encoding="utf-8")).get("sites", [])
            except Exception: return []
        missing("Could not download wmn-data.json - username search limited")
        return []
    try: data = r.json()
    except Exception:
        missing("wmn-data.json invalid"); return []
    try: open(cache, "w", encoding="utf-8").write(r.text)
    except Exception: pass
    info("WMN loaded: " + str(len(data.get("sites", []))) + " sites")
    return data.get("sites", [])

def wmn_worker(t):
    site, acc = t
    try:
        a = acc
        for ch in (site.get("strip_bad_char") or ""): a = a.replace(ch, "")
        a = a.strip()
        if not a or not site.get("valid", True): return None
        uri = site["uri_check"].replace("{account}", urllib.parse.quote(a))
        headers = dict(site.get("headers") or {})
        headers.setdefault("User-Agent", UA)
        body = site.get("post_body")
        if body:
            r = requests.post(uri, data=body.replace("{account}", a), headers=headers, timeout=10)
        else:
            r = requests.get(uri, headers=headers, timeout=10)
        txt = r.text or ""
        m_code = site.get("m_code"); m_string = site.get("m_string") or ""
        e_code = site.get("e_code"); e_string = site.get("e_string") or ""
        if r.status_code == m_code and m_string and (m_string in txt):
            return None
        if r.status_code == e_code:
            if e_string:
                if e_string in txt:
                    pretty = (site.get("uri_pretty") or uri).replace("{account}", urllib.parse.quote(a))
                    return (site.get("name") or "?", pretty)
            else:
                pretty = (site.get("uri_pretty") or uri).replace("{account}", urllib.parse.quote(a))
                return (site.get("name") or "?", pretty)
    except Exception:
        return None
    return None

def wmn_search(acc, fast=True):
    sites = load_wmn()
    if not sites:
        github_user(acc); return []
    sel = [s for s in sites if s.get("name") in FAST_NAMES] if fast else sites
    if not sel: sel = sites
    sea("Username sweep '%s': %d sites (WhatsMyName data)" % (acc, len(sel)))
    hits = []
    with cf.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(wmn_worker, (s, acc)) for s in sel]
        done = 0
        for f in cf.as_completed(futs):
            done += 1
            if done % 60 == 0:
                sys.stdout.write(WT("  ... %d/%d checked\r" % (done, len(sel))))
            try:
                r2 = f.result()
                if r2: hits.append(r2)
            except Exception:
                pass
    sys.stdout.write("\n")
    for nm, url in sorted(hits): found("HIT: " + nm + " -> " + url)
    if not hits: missing("No username hits for " + acc)
    DATA.setdefault("wmn_hits", []).extend([{"user": acc, "site": h[0], "url": h[1]} for h in hits])
    return hits

# ---------- token / invite / phone ----------
RE_TOKEN = re.compile(r"\b(?:mfa\.[\w-]{84}|[\w-]{24}\.[\w-]{6}\.[\w-]{27})\b")
def token_check(tok, tag=""):
    sea("Discord token check " + (("(" + tag + ")") if tag else ""))
    r = get("https://discord.com/api/v10/users/@me",
            headers={"Authorization": tok, "User-Agent": UA})
    if r is None: missing("Discord did not answer"); return
    if r.status_code in (200, 204):
        try: j = r.json()
        except Exception: j = {}
        warn("TOKEN VALID: " + str(j.get("username")))
        for lbl, v in [("Email", j.get("email")), ("Phone", j.get("phone")),
                      ("2FA", j.get("mfa_enabled")), ("Nitro", j.get("premium_type"))]:
            if v is not None: found("  " + lbl + ": " + str(v))
        if j.get("email"): DATA.setdefault("token_emails", []).append(j["email"])
    else:
        missing("Token invalid or expired (HTTP %s)" % r.status_code)

def invite_resolver():
    sea("Discord invite resolver")
    raw = input(CY("  Invite (code or URL): ")).strip()
    code = re.sub(r"(https?://)?(discord\.gg|discord\.com/invite)/", "", raw).split("?")[0].strip("/")
    j, sc = jget("https://discord.com/api/v10/invites/" + urllib.parse.quote(code) + "?with_counts=true",
                 headers={"User-Agent": UA})
    if not j or sc != 200:
        missing("Invalid invite (HTTP %s)" % sc); return
    g = j.get("guild") or {}
    found("Server: %s (ID %s, members %s)" % (g.get("name"), g.get("id"), j.get("approximate_member_count")))
    inv = j.get("inviter") or {}
    if inv.get("id"):
        found("Inviter: %s (ID %s) -> run full dox on that ID" % (inv.get("username"), inv.get("id")))

def phone_lookup():
    sea("Phone number analysis")
    num = input(CY("  Number (e.g. +358401234567): ")).strip()
    if not HAVE_PH:
        warn("Run: pip install phonenumbers"); return
    try:
        p = phonenumbers.parse(num, None)
        found("Region: %s | valid: %s" % (phonenumbers.region_code_for_number(p),
                                          phonenumbers.is_valid_number(p)))
        found("E.164: " + phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164))
        car = phonenumbers.carrier.name_for_number(p, "en")
        if car: found("Carrier hint: " + car)
        geo = phonenumbers.geocoder.description_for_number(p, "en")
        if geo: found("Area: " + geo)
    except Exception as e:
        warn("Error: " + str(e))

# ---------- report ----------
def save_report(target):
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9@._-]", "_", str(target))[:40] or "target"
    pt = os.path.join(REPDIR, safe + "_" + ts + ".txt")
    with open(pt, "w", encoding="utf-8") as f:
        f.write("DOX2LIVE REPORT | target: %s | %s\n" % (target, datetime.datetime.now().isoformat()))
        f.write("=" * 70 + "\n")
        for lvl, txt in REPORT:
            f.write("[%s] %s\n" % (lvl, txt))
    pj = os.path.join(REPDIR, safe + "_" + ts + ".json")
    with open(pj, "w", encoding="utf-8") as f:
        json.dump(DATA, f, indent=2, default=str, ensure_ascii=False)
    found("Report: " + pt)
    found("JSON:   " + pj)

def summary():
    sea("SUMMARY")
    n = sum(1 for l, _ in REPORT if l == "+")
    w = sum(1 for l, _ in REPORT if l == "!")
    info("Fields found: %d | warnings (leaks/PII): %d" % (n, w))
    for k, lbl in [("steam_realname", "REAL NAME (Steam)"), ("github_realname", "REAL NAME (GitHub)"),
                   ("steam_location", "LOCATION (Steam)"), ("github_location", "LOCATION (GitHub)")]:
        if DATA.get(k): warn("%s: %s" % (lbl, DATA[k]))
    for nm in (DATA.get("github_names") or [])[:5]: warn("REAL NAME (commits): " + nm)
    for e in (DATA.get("token_emails") or []): warn("TOKEN EMAIL: " + e)
    for ip, g in (DATA.get("geo") or {}).items():
        warn("GEO: %s -> %s, %s (map: %s)" % (ip, g.get("city"), g.get("country"), g.get("map")))

# ---------- master pipeline ----------
def full_discord_dox(uid, interaction=False):
    user = discord_profile(uid)
    deep = discord_deep(uid)
    cc = cordcat(uid)
    emails = list(dict.fromkeys(deep.get("emails", []) + cc.get("emails", [])))
    ips = list(dict.fromkeys(deep.get("ips", []) + cc.get("ips", [])))
    uname = (user or {}).get("username") or ""
    # keyless leak search on the username itself
    if uname:
        leakcheck(uname); hudsonrock(uname, False)
    # stealer logs can also contain IPs
    # passwords: check exposure count
    for pw in list(dict.fromkeys(cc.get("passwords", [])))[:6]:
        cnt = pwned_password_count(pw)
        if cnt is None: info("Password '" + pw[:24] + "': could not check")
        else: warn("PASSWORD '%s' seen in %d public dumps" % (pw[:24], cnt))
    # steam
    for sid in list(dict.fromkeys(deep.get("steams", [])))[:2]:
        steam_profile(sid)
    # emails pipeline
    for em in emails[:3]:
        sea("EMAIL PIPELINE: " + em)
        gravatar(em); leakcheck(em); hudsonrock(em, True); xposedornot(em)
        hibp(em); emailrep(em); github_commits(em)
        domain_age(em.split("@", 1)[1], "email domain")
    # discord-verified domains
    for dm in list(dict.fromkeys(deep.get("domains", [])))[:3]:
        domain_age(dm, "Discord connection")
    # username candidates -> social sweep
    cands = []
    if uname: cands.append(str(uname))
    for c in cc.get("usernames", []) + deep.get("usernames", []):
        if c and str(c) not in cands: cands.append(str(c))
    for em in emails[:2]:
        loc = em.split("@", 1)[0]
        if loc not in cands: cands.append(loc)
    info("Username candidates: " + ", ".join(cands[:6]))
    fast = True
    if interaction:
        fast = input(CY("  Username sweep mode: k=fast (~95 sites), f=full (691): ")).strip().lower() != "f"
    for cu in cands[:4]:
        wmn_search(cu, fast=fast)
        if "." not in cu: github_user(cu)
    # ips
    for ip in ips[:8]:
        ip_profile(ip)
    summary(); save_report("discord_" + uid)

def run_discord():
    raw = input(CY("\n  Discord ID, @displayname, or username (comma separate for batch): ")).strip()
    for t in parse_targets(raw):
        REPORT.clear(); DATA.clear()
        sea("TARGET: " + t)
        if RE_TOKEN.search(t):
            token_check(RE_TOKEN.search(t).group(0), "pasted token")
            for em in DATA.get("token_emails", []):
                leakcheck(em); hudsonrock(em, True); xposedornot(em)
            summary(); save_report("token")
            continue
        if is_snowflake(t):
            full_discord_dox(t, interaction=True)
        elif t.startswith("@"):
            uid, _ = resolve_name(t[1:], display=True)
            if uid: full_discord_dox(uid, interaction=True)
            else: info("Display-name search failed; try the exact username or paste the ID")
        elif is_email(t):
            warn("Input looks like an email - using email pipeline")
            gravatar(t); leakcheck(t); hudsonrock(t, True); xposedornot(t)
            hibp(t); emailrep(t); github_commits(t)
            domain_age(t.split("@",1)[1], "email domain")
            wmn_search(t.split("@",1)[0], fast=True)
            summary(); save_report("email_" + t)
        else:
            uid, _ = resolve_name(t, display=False)
            if uid: full_discord_dox(uid, interaction=True)
        time.sleep(1.5)

def run_email():
    raw = input(CY("\n  Emails (comma separated): ")).strip()
    for t in parse_targets(raw):
        if not is_email(t): warn("Not an email: " + t); continue
        REPORT.clear(); DATA.clear()
        sea("EMAIL DOX: " + t)
        gravatar(t); leakcheck(t); hudsonrock(t, True); xposedornot(t)
        hibp(t); emailrep(t); github_commits(t)
        domain_age(t.split("@",1)[1], "email domain")
        wmn_search(t.split("@",1)[0], fast=True); github_user(t.split("@",1)[0])
        summary(); save_report("email_" + t)
        time.sleep(1.5)

def run_ip():
    raw = input(CY("\n  IPs (comma separated): ")).strip()
    REPORT.clear(); DATA.clear()
    for t in parse_targets(raw):
        if is_ip(t): ip_profile(t)
        else: warn("Invalid IP: " + t)
    summary(); save_report("ip")

def run_username():
    raw = input(CY("\n  Usernames (comma separated): ")).strip()
    mode = input(CY("  Depth: k=fast (~95 sites), f=full (691): ")).strip().lower()
    fast = (mode != "f")
    for t in parse_targets(raw):
        REPORT.clear(); DATA.clear()
        wmn_search(t, fast=fast)
        if "." not in t: github_user(t)
        leakcheck(t); hudsonrock(t, False)
        uid, _ = resolve_name(t, display=False)
        if uid:
            info("Username is also a Discord account (ID %s) - deeplinking" % uid)
            found("Discord: https://discord.com/users/%s" % uid)
            d = discord_profile(uid); discord_deep(uid)
        summary(); save_report("user_" + t)
        time.sleep(1.5)

MENU = """
=============================================================
  DOX2LIVE v3 :: MENU
=============================================================
  1) FULL DISCORD DOX (ID / username / @displayname / token)
     profile + bio + connected accounts + Steam + LeakCheck
     + Hudson Rock stealer logs + XposedOrNot + cord.cat
     + passwords sweep + IP/geo maps + email pipeline
     + RDAP domain age + WhatsMyName (691 sites)
  2) EMAIL DOX (LeakCheck/HudsonRock/XON/HIBP/EmailRep...)
  3) IP DOX (ipwho.is geo + Google Maps)
  4) USERNAME SWEEP (WMN 691 sites + GitHub + leak check)
  5) STEAM (SteamID64)
  6) DISCORD TOKEN CHECK
  7) DISCORD INVITE RESOLVER
  8) PHONE NUMBER
  0) EXIT
"""

def main():
    banner()
    while True:
        print(MENU)
        try:
            c = input(CY("  Choice: ")).strip()
        except (EOFError, KeyboardInterrupt):
            print(GR("\n[+] Bye.")); break
        try:
            if c == "1": run_discord()
            elif c == "2": run_email()
            elif c == "3": run_ip()
            elif c == "4": run_username()
            elif c == "5":
                sid = input(CY("  SteamID64: ")).strip()
                REPORT.clear(); DATA.clear()
                if re.fullmatch(r"\d{17}", sid): steam_profile(sid)
                else: warn("SteamID64 must be 17 digits")
                summary(); save_report("steam_" + sid)
            elif c == "6":
                tok = keyfile("token.txt", "(paste a Discord token here)")
                t2 = tok or input(CY("  Token: ")).strip()
                if t2 and RE_TOKEN.search(t2): token_check(RE_TOKEN.search(t2).group(0))
                else: missing("No valid token format given")
            elif c == "7": invite_resolver()
            elif c == "8": phone_lookup()
            elif c == "0":
                print(GR("\n[+] Done.\n")); break
            else:
                print(YL("[!] Unknown choice"))
        except KeyboardInterrupt:
            print(RD("\n[x] Interrupted - back to menu"))
        except Exception as e:
            print(RD("[x] Error: " + str(e)))

if __name__ == "__main__":
    main()

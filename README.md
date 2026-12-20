# Dox2live — TDOX 44.0

TDOX is a local, read-only OSINT tool for public data. It checks usernames
across a bundled list, the maigret registry and the WhatsMyName registry. It
also checks emails, Discord ids, phone numbers, IPs, domains, BTC/ETH wallets
and single URLs. Every page is verified by its own identity fields, related
profiles are clustered, and the evidence stays in local SQLite.

Every run now builds an **identity card**: real name, location, IP, email,
phone and links, each with its source path and a tier that separates the
target from other accounts. An IP row shows published addresses; a
geolocated city is labelled a network estimate, never a street address. `--dossier` shows the
card alone in a few seconds. An **exposure block** shows leaked records,
breach sources, exposed data classes and infostealer logs. `--tool leaks`
runs only the leak checks. `--tool csint` is the closed-source exposure
layer: breach listings, infostealer records and IP blocklists from public
or officially keyed APIs, never leaked passwords. `--trace` follows a chain
from one clue to the next: username -> Telegram -> email -> mail domain -> IP.

- 144 bundled sites, fast first run.
- 5,191 unique sites with `--full` (4,930 without WhatsMyName).
- 71 single-run modules with `--tool` (including `facebook`, `instagram`,
  `snapchat` and `twitter`/`x`).
- 11 target types, including `--type name` for candidate profiles by full
  name. No account and no API key is needed for the core checks.
- **Coverage block.** Every scan ends with what ran, how many sites were
  blocked and which modules could not run without an optional key. Dead or
  repeatedly blocked sites are skipped automatically (7-day retry).
- Every hit is probed twice with impossible usernames. A site that reports
  those as profiles is rejected as `catch-all`.
- Discord: token finder, saved token file, public risk score and leak checks.
- Spotify: name, followers, following, playlists and top artists.
- Gaming: Kick channel, Minecraft name, Steam, Roblox, osu!, FACEIT.
- Update with one copied line: `curl -fsSL .../update.sh | sh`, or let the tool update itself on every start (on by default; `tdox --auto-update off` disables it).

## Install

No `sh install.sh` is needed. Copy one block.

Termux (Android):

```sh
pkg update -y && pkg install -y git python python-aiohttp
git clone --depth 1 https://github.com/flepo-hack/Dox2live.git ~/dox2live
cd ~/dox2live && python3 Tdox.py
```

Linux or macOS:

```sh
# Debian or Ubuntu: sudo apt install -y python3 python3-venv python3-pip git
# Fedora: sudo dnf install -y python3 python3-pip git
# Arch: sudo pacman -S --needed python python-pip git
# macOS: brew install python git
git clone --depth 1 https://github.com/flepo-hack/Dox2live.git ~/dox2live
cd ~/dox2live && python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python Tdox.py
```

Want a `tdox` command in PATH? Run `sh install.sh`. It detects the package
manager, clones the repo, makes a private venv, installs `aiohttp` and the
optional `phonenumbers` parser, then writes a launcher to `$PREFIX/bin`
(Termux) or `~/.local/bin`. Run it again to update.
`sh install.sh --uninstall` removes the launcher and the venv. If the chosen
branch has no runnable code, it tries the fallback branch (default `main`;
set `TDOX_FALLBACK_BRANCH` to change it).

## Update

Copy one line. It replaces the old code with the newest `main` and keeps
your cases in `~/.tdox`.

```sh
curl -fsSL https://raw.githubusercontent.com/flepo-hack/Dox2live/main/update.sh | sh
```

If `curl` is missing:

```sh
wget -qO- https://raw.githubusercontent.com/flepo-hack/Dox2live/main/update.sh | sh
```

The script keeps the venv, installs the current `requirements.txt` and
refreshes the `tdox` command. It prints the old and the new commit, saves
local edits to `~/.tdox/backups` before it replaces them, and runs
`--doctor` at the end. To use another folder, start it with
`TDOX_DIR=~/tools/tdox sh update.sh`.

Check for a new version without changing anything:

```sh
sh update.sh --check
```

The tool can also update itself without git:

```sh
python3 Tdox.py --check-update
python3 Tdox.py --update
python3 Tdox.py --auto-update on
```

`--update` prefers the newest GitHub release that ships a `Tdox.py`
asset (otherwise it reads `main` at the newest commit). The download must
arrive over HTTPS from the configured repository (GitHub by default),
compile and pass the version check. Plain HTTP is accepted only for local
loopback test servers. A broken, older or oversized file is rejected before
anything is written. The old file goes to `~/.tdox/backups` and the swap
is atomic. Auto-update is on by default: each start checks for a newer
build and installs it before the scan or menu begins, and only a newer
build is installed. After it installs a new file, TDOX restarts itself
with the same arguments, so the new menu and scan code apply at once.
The console prints a `build` line with the build date. `--auto-update on`
enables it, `--auto-update off` disables it, `--auto-update status` shows
the last check, and the console settings menu has the same toggle (`u`).
Cases, tokens and settings stay untouched. No signing key or repository
secret is needed.

`update.sh` and `install.sh` fetch the same code without any signature
check or key setup. A failed fetch or checkout leaves the installed files
unchanged.

`sh install.sh` still does a fresh install.

## Releases

When a GitHub release is published, `.github/workflows/release-assets.yml`
uploads `Tdox.py` from the release tag as a release asset, so `--update` can
use the release path. The workflow can also be run manually with a tag.
No signing key or repository secret is needed; the workflow uses the
repository's built-in `GITHUB_TOKEN`.

## Menu

Run `python3 Tdox.py` with no target on a terminal. The console shows the
registry, case count, recent cases and all actions.

```
  TDOX 44.0 · console
  registry   bundle (144)
  cases      12 in 4 targets · 87 hits
  data       /home/you/.tdox
  build      2026-12-18
  discord    no token · d to add · alerts off

  SCAN                       CASES
  1  new investigation        4  open case
  2  batch from file          5  search cases
  3  monitor a target
  REGISTRY                   SYSTEM
  6  site health              9  settings
  7  browse registry          d  discord token
  8  canary audit             t  toolbox
                              h  help · a  about · q quit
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
python3 Tdox.py --save-token
python3 Tdox.py --find-token
python3 Tdox.py +14155550100 --type phone
python3 Tdox.py 0x742d35Cc6634C0532925a3b844Bc454e4438f44e --json eth.json
python3 Tdox.py https://example.com --type url
python3 Tdox.py alice --dossier
python3 Tdox.py alice --trace
python3 Tdox.py alice --trace --deep
python3 Tdox.py alice --tool leaks
python3 Tdox.py me@example.com --tool leaks
python3 Tdox.py alice --tool csint
python3 Tdox.py adobe.com --tool csint
python3 Tdox.py 8.8.8.8 --tool csint
python3 Tdox.py alice --tool identity
python3 Tdox.py alice --tool github
python3 Tdox.py spotify --tool spotify
python3 Tdox.py https://open.spotify.com/user/barackobama --tool spotify
python3 Tdox.py tiktok --tool tiktok
python3 Tdox.py --doctor
python3 Tdox.py --list-tools
```

`tdox --help` lists every flag.

## Universal targets

| type | input | what you get |
| --- | --- | --- |
| username | `alice` | grid hits, identity card, pivots, clusters |
| email | `me@example.com` | MX, mail server IPs, Gravatar, GitHub login, breach sources, same name on other sites |
| discord_id | 17-20 digits | profile, connections, risk score, leaks, same name on other sites |
| steam | 17-digit id64 or vanity | profile, real name, old names, groups, commenters, friends and public emails |
| roblox | user id or username | profile, display name, bio, account age |
| phone | `+14155550100` | validity, country, carrier, line type, timezones and public Telegram channel mentions |
| ip | `8.8.8.8` | geo consensus (5 providers), ISP, ASN, proxy flags, ports, vulns, PTR plus the PTR domain DNS, Spamhaus and SpamCop; CDN edge addresses are labelled `cdn` and never shown as a user location |
| domain | `example.com` | DNS, RDAP, certificates, security.txt, urlscan, first archive snapshot; when the site is behind a CDN, public non-CDN subdomain hosts are checked and labelled as direct hosts or third-party services, never guessed as the origin |
| wallet | BTC or ETH address | balance, transaction count, contracts, ENS, counterpart addresses |
| url | `https://...` | title, metadata, contacts, robots and sitemap |

CDN and Cloudflare addresses: Cloudflare publishes its address ranges.
When an IP is in those ranges, or its geo/ASN/PTR data names a CDN edge
(Cloudflare, Akamai, Fastly, CloudFront, AWS Global Accelerator, Azure
Front Door, Google Cloud CDN, Imperva, Sucuri, DDoS-Guard, Qrator, Bunny
CDN, KeyCDN, StackPath, CDN77, Gcore, Vercel or Netlify), the result is
marked `cdn`. It says plainly that the address is shared proxy
infrastructure, not the user's IP. It does not claim a datacenter city as
the user's location, skips Shodan, reverse-IP co-hosts, blocklists and
URLSCAN page-IP hits, and is not followed by pivots or trace. A domain
behind Cloudflare therefore reports the CDN edge and an `origin-check`
instead of a wrong city on the other side of the world.

Public origin check: for a CDN-fronted domain, TDOX reads public DNS
subdomain data (hackertarget hostsearch, RapidDNS fallback, crt.sh names
resolved with DoH) and removes CDN and AWS Global Accelerator edges by
their PTR names. Each remaining direct subdomain host is fetched and
compared with the domain page. A matching page title is labelled as a
likely direct site host (not proof of origin); a different page is labelled
as a third-party service and is not geolocated or followed. If no public
non-CDN host is found, TDOX says the origin is hidden. SPF sender IPs are
labelled mail infrastructure and are never followed as site IPs.

Geolocation is stricter: a city is shown only when at least two independent
providers name it and it is a majority (50%+). A single-provider city is
hidden and reported as unconfirmed. Server networks are marked as hosting
or datacenter (not a home address), and a Cloudflare or other CDN edge IP
never gets a location on the identity card.

Phone parsing is offline. With `phonenumbers` installed you get carrier,
line type and timezone. Without it you still get the E.164 form, a validity
check and the country for common dialling codes. Use `--phone-region XX` for
a local number. Phone digits are not sent to LeakCheck: its public API only
accepts an email, an email hash or a username, so digits come back as
username-prefix noise instead of records for the number. A full phone scan
and the direct phone menu key (`p`) also search public Telegram channels
that name the exact number. They never return an owner, address or
password: carrier, CNAM and phone-owner data are not public.

Wallet checks read public chain data from mempool.space, Blockscout and
Ethplorer. They report the balance, the volume and the newest counterpart
addresses. They never claim who owns it.

## False hits: how they are stopped

A 200 response only says that a page was served. TDOX checks the page, not
just the status:

- bot walls: Cloudflare `Just a moment`, `Client Challenge`, captcha and WAF
  pages are rejected as `bot-wall`. Weak markers such as `captcha` count only
  in visible text, so a normal profile that loads a captcha script stays valid;
- soft 404s: "user not found" and similar titles are rejected;
- echo rule: the handle must appear in the title, h1, og:title or
  twitter:title, or in the JSON body for JSON APIs;
- WhatsMyName: a hit needs a unique marker of 8 or more characters, not a
  generic key such as `"id":`; short markers are refused;
- catch-all probes: after a hit, the same route is fetched with two made-up
  usernames. If either is reported as a profile, the site is marked
  `catch-all` and its hits are dropped.

`--loose` skips only the catch-all probes. Every rejected site keeps its
reason in the report, the Markdown export and the case database.

## Discord: token in one step

A Discord id check works without a token, but a token shows the profile,
connections and mutual guilds. Save one once:

```sh
python3 Tdox.py --save-token        # hidden prompt, checks the token, saves it
python3 Tdox.py --find-token        # reads the local Discord app, checks, saves
python3 Tdox.py --forget-token      # delete the saved token
```

The lookup order is `--token`, `DISCORD_USER_TOKEN`, the operating system
keyring (when `keyring` is installed), then `~/.tdox/discord_token` (mode
`600`). When the keyring accepts the token, no plaintext file is kept.
Quotes, spaces and a `Bot ` prefix are removed. A bad token is rejected
before it is saved. The token is never written to a case, a report or a
log. Install the optional backend with `pip install keyring`.

`--find-token` scans the Discord, PTB, Canary and Development LevelDB
folders on Windows, macOS and Linux. Encrypted values need
`pip install pycryptodome`. If the app has no token, paste one instead.

## Discord id: risk and leaks

`--type discord_id` now runs a full public pass:

- account age from the snowflake, plus `japi.rest` public fields without a
  token (username, display name, flags, bot, avatar, created date);
- connected accounts, verified state and the linked profile of each one;
- risk flags: new account, young account, bot, default avatar, no display
  name, unverified links, no visible links;
- leak sniff for the username and each linked name (Hudson Rock stealer
  records and LeakCheck source names);
- the current Discord name first, searched like a normal username: bundled
  sites, GitHub, Telegram, Kick, Steam, YouTube, TikTok, Minecraft and the
  rest. Each of those hits carries `via: discord:<name>` and one
  `discord-pivot` hit counts them;
- past usernames and display names from VaultCord's free public history
  (`discord-history`); every old username is searched on the same sites
  right after the current name, so a renamed account can still lead to its
  Roblox or other profiles;
- the guild badge on the profile: Discord's public widget and invite
  endpoints resolve the server name, invite, vanity URL, description and
  approximate member/online counts (`discord-guild`); the badge is profile
  data, not proof of membership;
- one `discord-audit` hit with a 0-100 risk score.

A username scan also asks VaultCord's public username index for a Discord ID
(`discord-user`). A hit carries `discord_id` and the profile URL, so the
profile is one click away. It stays a handle lead (not proof) and TDOX does
not auto-expand it into a linked Discord profile.

Public limits: connected accounts need a saved Discord token. Emails, past
names or Roblox verification links that exist only in breach, stealer or
verification-bot databases are not public sources and are not shown.

A linked handle is a real profile, so the `discord-connection` hit carries
its URL and `links`. A shared name is still a lead: the other sites are
checked, but a hit there is not proof of the same person.

`--trace` also takes a Discord id. With depth 2 it follows the name into
the other sites.

A shared username is a lead, not proof. Those hits say `same handle, not
proof`, use confidence 65 and add at most 16 points to the score. Bot
accounts skip the leak pass.

## Spotify: no token needed

TDOX mints the web player's anonymous token by itself: it reads the current
TOTP secret from the web-player bundle, calls `/api/token`, then reads the
public profile JSON. No account, no password, no `sp_dc` cookie.

The token is cached for about an hour in `~/.tdox/spotify_token.json`, and
the secret for a week in `~/.tdox/spotify_key.json` (mode 600). The first run
downloads the bundle once; later runs take under a second. If the bundle
changes, TDOX does not fetch secrets from any third-party repository; the
lookup just fails cleanly until a new bundle is read.

Real public fields: display name, verified state, image, followers,
following, public playlist count, the top public playlists and their follower
counts. Country? No. Spotify has no bio field for other users and keeps
country, email and listening history private. TDOX says that instead of
inventing them.

An unknown id returns 404 and gives no hit. `SPOTIFY_TOKEN` still overrides
the anonymous token if you have one. A linked Spotify connection uses the
connection id, not the display name.

## How it compares

| | TDOX | cord.cat | fingerprint.to | openarchivex.net |
| --- | --- | --- | --- | --- |
| price | free | $2.50/month+ | $30/month+ | $5/week+ |
| account | none | email + captcha | none for demo | access key |
| Discord profile | yes | yes | no | yes |
| Discord connections | yes | no | no | no |
| Discord risk score | yes | yes | no | no |
| Breach and stealer data | public APIs | paid aggregator | none | paid |
| Username sites | up to 5,191 | Discord only | 750 | 60+ |
| Spotify profile | yes, no login | no | no | no |
| Exports | JSON, CSV, HTML, MD | PNG card | paid | no API |

- **godaeye.eu** does not resolve (NXDOMAIN). If you meant `godseye.cat`, it
  is a paid breach search. TDOX does not buy or include leaked corpora.
- **openarchive.net** is a German enterprise archiving vendor, not an OSINT
  service. The paid OSINT platform with a similar name is `openarchivex.net`.
- TDOX cannot match a private breach index, a FiveM member index or a
  65-module phone-name search built on paid records. It matches the public
  parts and keeps every claim sourced.

## CSINT exposure layer

`--tool csint TARGET` (alias `exposure`) is the closed-source intelligence
side: breach and infostealer indexes that publish metadata through public
or officially keyed APIs. TDOX does not buy or bundle leaked corpora, does
not return passwords or raw leaked records, and does not use logins,
paywalls or captcha bypasses.

- email: XposedOrNot, LeakCheck public, Hudson Rock and HIBP (when
  `HIBP_API_KEY` is set);
- username: LeakCheck public and Hudson Rock, marked `same handle, not
  proof`;
- domain: LeakCheck public and the public HIBP breach list for that domain
  (breach names, dates, record counts and data classes, no API key);
- ip: Hudson Rock infostealer records for the address (`same IP, not proof
  of the person`, masked logins and passwords dropped, private IPs never
  sent) plus Spamhaus and SpamCop blocklists.

`--tool leaks` uses the same checks for username, email and domain.

## Toolbox

Each module runs alone on a matching target. No registry, no grid, fast:

```sh
python3 Tdox.py --list-tools
python3 Tdox.py octocat --tool github
python3 Tdox.py octocat --tool npm
python3 Tdox.py 76561197960287930 --tool steam
python3 Tdox.py 12345 --type roblox --tool roblox
python3 Tdox.py gitster@pobox.com --tool email
python3 Tdox.py example.com --tool ip
python3 Tdox.py 8.8.8.8 --tool ptr
python3 Tdox.py example.com --tool crtsh
python3 Tdox.py +14155550100 --tool phone --json phone.json
```

Modules: `identity`, `email`, `domain`, `leaks`, `hibp`, `github`,
`gitlab`, `codeberg`, `gitea`, `codewars`, `mixcloud`, `liberapay`,
`dockerhub`, `npm`, `pypi`, `telegram`, `tsearch`,
`hackernews`, `reddit`, `stackoverflow`, `lichess`, `chesscom`, `steam`,
`roblox`, `keybase`, `mastodon`, `bluesky`, `youtube`, `wayback`,
`gravatar`, `emailrep`, `xposedornot`, `leakcheck`, `hudsonrock`, `csint`
(`exposure` is an alias), `mx`, `dns`, `rdap`, `crtsh`,
`ip`, `dnsbl`, `ptr`, `phone`, `wallet`, `url`, `spotify`, `tiktok`,
`dmarc`, `trace`, `headers`, `securitytxt`, `urlscan`, `mentions`, `kick`,
`minecraft`, `devto`, `codeforces`, `leetcode`, `huggingface`, `crates`,
`twitch`, `duolingo`, `threads`, `soundcloud`, `snapchat`, `facebook`,
`instagram`, `twitter` (`x` is an alias), `openpgp`.
The menu has the same list under `t`. The start menu keeps the primary
actions only: `1 new investigation` is the first item, and it also offers
Facebook (`11`), Instagram (`12`), Snapchat (`13`), X/Twitter (`14`) and
Telegram (`15`) direct lookups. The letter shortcuts `f`, `i`, `s`, `x`,
`tg`, `e`, `p` and `l` still work at the menu prompt. Each takes a handle,
profile URL, address, number or IP and saves the result as a case.

## Trace: one clue into the next

`--trace` starts from one target and follows only leads that a source
actually published. Every hop keeps the source that produced it.
The chain is a priority queue: strong leads (email, domain, IP, wallet,
phone) run before weak ones, and a child of a weak node stays a lead with
a smaller child budget. Every node adds the new identifiers it found
(email, IP, Steam, Roblox, username, domain, URL, phone, wallet) and the
run stops when the queue is empty. A seen set stops loops, and depth plus
the node limit keep the run bounded. `--trace --deep` also reads Wayback
snapshots and Hacker News mentions for a username, and HTTP headers for a
URL.

```sh
python3 Tdox.py alice --trace              # depth 2
python3 Tdox.py alice --trace --deep       # depth 3, more sources
python3 Tdox.py me@example.com --trace     # email -> mail domain -> IP
```

Every saved case has `t) trace` in its actions in the menu, including the
cases made by the Facebook, Instagram and Snapchat direct lookups. The
trace is saved as a new case. `--trace` works on every target type listed
below.

The node types are username, email, domain, IP, phone, URL, wallet,
Discord id, Steam and Roblox. A Discord connection to Steam is followed at
once, and the Steam node reads the profile, old names, groups, profile
commenters, friends and any public email. Commenters and group names add
new handles to the queue.
From a username it reads the public profile sources: GitHub, Telegram,
Keybase, Mastodon, Chess.com and the rest. From a Telegram profile it
reads the public name, bio, subscriber count, photo, linked channel,
contact emails in the bio or a `mailto:` link and contacts in the public
channel feed. It reads two feed pages by default, up to five with
`--deep`, and checks archived t.me snapshots for an email that was later
removed. When the bio names a website, TDOX opens the site and reads the
email there; it also reads the bio of a listed contact handle.
From
an email it reads Gravatar, EmailRep (with a key), LeakCheck, XposedOrNot,
Hudson Rock,
the author of public GitHub commits, the GitHub user search by email and
the mail domain's DNS and
SPF/DMARC. From a domain it reads DNS, RDAP, certificate names, the
security.txt contact file, public urlscan.io scans (page IPs, servers,
ASNs) and the first archive snapshot. From an IP it reads geo, ASN, ports,
vulnerabilities, PTR and four blocklists.

Three sources act as hubs, and a hop from them costs one request:

- **Keybase proofs.** A Keybase profile names the other services where
the user signed a proof, with the handle on each one (GitHub, X, Reddit,
Hacker News and more).
- **Page links.** A personal site or link page shows its outbound links,
so the chain moves to the next service.
- **security.txt.** The RFC 9116 file on a domain names a real mailbox.

Sample shape (values replaced):

```
  TRACE  4 steps · 21 hits
  [1] username alice  from target
     · [telegram] Alice — profile bio=... email=alice@example.org
     → email alice@example.org  via telegram
  [2] email alice@example.org  from telegram
     → domain example.org  via email
  [3] domain example.org  from email
     → ip 93.184.216.34  via dns
  [4] ip 93.184.216.34  from dns
     · [ipwhois] 93.184.216.34 — Amsterdam, NL
  CHAIN
    username alice → email alice@example.org? → domain example.org? → ip 93.184.216.34
```

`?` marks a hop that came from a weak source: same handle, not proof.
The JSON `trace` array carries the same `lead` flag for each step.

Every scan that finds a clue then follows it without a second command.
The pivot runs two bounded rounds on all types, or three with `--deep`:

- an email gives GitHub, Gravatar, EmailRep, LeakCheck, XposedOrNot, Hudson
  Rock and the mail host IPs;
- a published name gives the identity sources;
- an IP gives geo, ASN, open ports, vulnerabilities and a PTR domain;
- a domain gives DNS and the `security.txt` mailbox;
- a bio hub page (guns.lol, linktr.ee and similar) is opened and its
  outbound links become new URLs; `--deep` follows up to 8 bio links.

A `auto-pivot` hit lists the number of clues it searched and the rounds
it ran. The caps are 4 emails, 2 names, 4 IPs, 4 domains and 2 bio hubs
per run; `--deep` doubles them. A
value the scan already checked is not checked again. `--fast` switches
the pivot off.

`--deep` raises the trace depth to 3, doubles every hop limit and adds
the slower sources. It also makes a normal scan pivot more emails, crawl
up to five profile links and add GitHub email search.

Telegram has no separate public email field. It does show an email when
the profile bio, the channel description or a public post contains one.
The page shape tells the account type: `Contact @name` with a `@name`
line is a personal account, `Launch @name` is a bot, and a subscriber or
member count is a channel or a group. A personal page shows only the
name, the handle, the bio and the photo. The name is chosen by the user,
so it is a lead, not proof. When the display name is the handle itself
and the handle has a separator, like `john_smith`, the hit adds a
`name hint` and marks it as unconfirmed.
TDOX reads every one of those places, including `mailto:` links, older
feed pages and archived snapshots. The bio is also its own row in the
identity card and its own Telegram identity hit, with the full text. If
the public page has no bio, the hit says `no public bio` instead of
leaving the field out. An email in the bio then goes to the automatic
pivot, so GitHub, Gravatar, the breach services and the mail host IPs
are checked in the same run.
feed pages (two by default, five with `--deep`) and archived t.me
snapshots. A separate `telegram-search` hit uses Lyzem, a free public
index, to find channels and groups whose public text holds the exact
email, phone number or handle. A fuzzy lookalike is dropped. The hit
adds the address to the identity card with its channel source.
`--tool tsearch` runs only this search. A phone number cannot be turned
into a Telegram account from a public page: Telegram resolves a number
only inside a logged-in app, and the web page shows the same placeholder
for every number. A mail server IP belongs
to the mail service, not to the person; the `mail-ip` hit says which mail
host it came from. The chain
shows the origin so you can tell the difference. `--tool telegram` runs
only the Telegram profile and feed check; `--tool tsearch` runs the
public channel search; `--tool headers` shows the HTTP
status, server, redirects, cookies and six security headers of a URL.

## Exposure

Every run shows a short exposure block when it finds leaks:

```
  EXPOSURE  991 leaked records · 12 breach sources · 1 stealer log
    data classes: name, first_name, last_name, phone, address, ip, password
    breach sources: Trello.com, AdultFriendFinder, Canva, Dropbox
```

Sources and what they give:

- **LeakCheck public**: record count, breach names and dates, and the data
  classes in the leak (name, phone, address, IP, password). LeakCheck only
  accepts an email, an email hash or a username; phone digits are not sent
  to it because its public API treats them as a username prefix.
- **XposedOrNot**: breach list, paste count and the API risk label.
- **Hudson Rock**: infostealer records. Computer name, malware family,
  operating system, the Windows user in the malware path, masked IP,
  saved-login count and date.
- **Have I Been Pwned**: only when you set `HIBP_API_KEY`. The key is free
  for personal use with a paid plan; without the key the check is skipped
  and nothing is claimed.

A handle can belong to more than one person. Username leak hits are marked
`same handle, not proof` and their confidence is capped at 65. An email
address is a much stronger key than a handle.

## What the public-source pass adds

Eleven read-only modules, all without an API key or an account:

- **Real names from developer sites.** `devto`, `codeforces`, `leetcode`,
  `huggingface` and `crates` return the name, city, country, company and
  school that the owner published. `tourist` on Codeforces returned
  `Gennady Korotkevich · Gomel, Belarus · ITMO University`.
- **Social display names.** `threads`, `soundcloud` and `snapchat` read the
  page metadata. Threads falls back to public tools when Meta returns 429
  or an empty page. Snapchat checks the direct page first, then TrueScrape
  and Jina Reader; each fallback must show the requested handle, so a
  missing profile or a different account is rejected. SoundCloud often
  shows a booking email in the bio.
  `twitch` reads the public web GraphQL and returns the bio, followers and
  join date.
- **Duolingo.** `duolingo` returns the first name, country, streak and the
  courses. It is a weak identity source, and the card marks it as one.
- **PGP proof.** `openpgp` checks `keys.openpgp.org` for an email. That
  server publishes a key only after the owner confirms the address, so a
  hit is strong evidence. The module also prints the v4 fingerprint.
- **PGP names and dates.** The Ubuntu keyserver machine index returns the
  real name in each UID and the key creation date. `tj@kernel.org`
  returned `Tejun Heo`, `teheo@suse.de` and `htejun@gmail.com`. Proton's
  PKS confirms a Proton-hosted address with a key and fingerprint.
- **ORCID and Duolingo by email.** ORCID search returns the researcher ID
  and public name. Duolingo's public user endpoint returns the username,
  first name and country when the address is attached to an account.
- **SPF sender IPs.** `email_policy` now reads `ip4:` and `ip6:` tokens and
  follows `include:` up to three levels. `kernel.org` returned
  `52.25.139.140`, `172.105.4.254` and `172.234.252.31` as authorized
  senders. These are server addresses, not the person's home address.
- **Link-hub hop.** A bio link to guns.lol, Linktree, Beacons, solo.to,
  AllMyLinks, bio.link, Carrd, about.me or a similar hub is read for its
  display name, bio, place, emails and social handles. The social links on
  the hub page are checked too: Instagram, Telegram, YouTube, TikTok,
  Twitch, GitHub, Discord, Snapchat, Facebook, Bluesky, Spotify and the
  other platform links (short names or full URLs) run their own lookup
  module, and the rest become `hub-link` observations. A bare
  `guns.lol/name` in a bio is followed too. A Discord `domain` connection
  or an unknown connection with a domain is read the same way instead of
  being dropped.
- **Discord trust and candidate comparison.** A Discord profile is the
  target. A verified connection and its lookup results are `linked`. An
  unverified connection, and results of searching the Discord name on
  other sites, are `handle` leads with `weak_link=True`: they appear on
  the card but cannot raise a name, email, phone, wallet, IP, domain or
  account id to a stronger tier. Automatic pivots skip contact and id
  values from leads, follow only names and bio links from them, and mark
  those children `weak_chain` with "same handle, not proof". Results from
  a verified connection still pivot fully. Related people (Steam
  commenters, friends, group members) are never pivoted.
- **Candidate cards.** Every candidate account is compared with the
  certain facts from the target and verified connections. The dossier,
  Markdown and HTML export show one of three verdicts: `different
  account` (for example a different Steam or Roblox id), `possible
  match` (shared avatar, email, linked profile, display name, location,
  similar bio or the same Steam/Roblox account) or `same handle only`.
  This keeps a same-handle stranger visible without presenting their
  data as the target's.
- **Verified fixes.** The User-Agent is a complete Chrome string, a
  username may start with `_`, the two phone regexes have separate jobs,
  `fosstodon.org` is spelled right, and profile verification accepts a
  handle in the subdomain, canonical URL, path or long visible text. An
  error title still rejects the page.
- **Steam graph.** `--tool steam` reads the public XML profile, the real
  name, the location, the bio, the old names from `ajaxaliases` and any
  public email in the profile. It also reads the public groups, decodes
  the `linkfilter` links in the bio, and reads the commenters on the
  profile: their names, dates, comments and any email they wrote. With
  `STEAM_API_KEY` it reads the friends list, their public summaries and
  the first friend emails. Without a key, `STEAM_COOKIE` from your own
  logged-in browser reads the same friends page.
  `76561197972495328` returned persona `Spitko`, real name `FireSlash` and
  old names `Chris`, `ChrisK` and `FireSlash`.
- **GreyNoise and Shodan.** `ip` now adds the GreyNoise classification
  (benign, malicious, scanner), and the Shodan InternetDB hit also reports
  hostnames and tags.
- **Email deep pass.** `--tool email` runs the whole email path. `mx` now
  also reads the SPF and DMARC policy, PGP keyserver UIDs, ORCID records
  and the registrant RDAP of a company domain. `gitster@pobox.com`
  returned the GitHub login, the name `Junio C Hamano` and the PGP UIDs,
  including a second address. `tj@kernel.org` returned `Tejun Heo`.
- **IP ownership.** `ip` now reads the RDAP network, range and abuse
  mailbox, the ipapi.is ASN, company and proxy flags, and the domains
  that share the address through RapidDNS (HackerTarget as fallback).
  `8.8.8.8` returned `GOGL`, `8.8.8.0-8.8.8.255`,
  `network-abuse@google.com` and 20 co-hosted domains. The tool also takes
  a domain: it resolves A and AAAA first, then runs the same IP pass.
- **Identity card.** The new sources feed the same card, weights and pivot
  rules. `--tool identity` runs them together.

The limits stay the same: no private data, no paid index. The optional
`STEAM_COOKIE` uses your own browser session for the friends page only. A
profile name is still a claim that the owner typed, not proof of a person.

## What v43 adds

- **Leak layer.** `--tool leaks` for a username, email or domain, plus
  LeakCheck records and fields, XposedOrNot paste and risk data, optional
  HIBP, and a fixed Hudson Rock parser (it read the wrong keys before).
- **Infostealer detail.** Computer name, malware family, OS, the Windows
  user from the malware path, masked IP, saved logins and date.
- **IP blocklists.** Spamhaus ZEN, SpamCop, UCEPROTECT L1 and s5h.net
  through DNS over HTTPS, with the listing code. Spamhaus refuses open
  resolvers, so the other three zones cover it. `--tool dnsbl` runs alone.
- **IP geo consensus.** Eight keyless HTTPS providers (ipwho.is,
  FreeIPAPI, ipinfo, ipapi.co, GeoJS, ipapi.is, ip.guide, iplocation.net)
  vote on the city and the country. No lookup IP travels over plain HTTP. A
  city needs two matching providers; a split vote keeps the country and
  lists the cities. The card shows the vote count, the other places and
  proxy/hosting flags, and labels the result a network estimate, not a
  street address. A single provider is only a lead.
- **Exposure block.** Records, breaches, exposed data classes and stealer
  logs in the terminal, the dossier, JSON, Markdown and the HTML report.
  Counts from a leaked handle sit on their own line: `same handle, not
  proof`. The headline counts only data that belongs to the target.
- **GitHub budget guard.** Before it reads repo commits, it checks the
  hourly budget. It never burns the last 12 calls on extra work.
- **Trace chain.** `--trace` follows username -> Telegram -> email ->
  domain -> IP with the source of every hop, up to depth 4. `--deep`
  raises the default depth, the hop limits and the pivot sources.
- **Telegram truth.** Public name, bio, subscriber count, photo, linked
  channel, `mailto:` contacts, older feed pages and archived snapshots in
  `--deep`, with boilerplate dropped. The email is read where Telegram
  shows it. The page shape names the account: `Contact @name` with a
  `@name` line is a personal account, `Launch @name` is a bot, and a
  count is a channel or a group. A handle like `john_smith` adds a
  `name hint`, marked as unconfirmed. `--tool tsearch` finds public
  channels whose own text holds the exact email, phone or handle. In
  `--deep`, an older archived snapshot that shows a different display
  name or bio becomes a `telegram-history` hit with its date.
- **GitHub email search.** First it checks GitHub public commit search for
  the exact `author-email` and keeps only a real login whose commit author
  email matches exactly (skipping `web-flow`, `invalid-email-address` and
  bots). The hit says the email can be forged and is not proof. If no exact
  commit exists, the public user index resolves the email to a login; that
  fallback is marked `user-index match` and not proof. An organization
  account is saved as a `contact`, never as a person's name on the identity
  card.
- **HTTP header scan.** `--tool headers` reports server, redirects,
  cookie flags and missing security headers.
- **Extra sources.** Keyless profiles from CodeWars, Gitea/Forgejo, Mixcloud
  and Liberapay join the identity card, trace and pivots; Gravatar, Hacker
  News mentions and YouTube About feed the same passes.
- **Self-update.** Auto-update is on by default and checks on every start;
  updates come from the newest release that ships `Tdox.py` when available,
  otherwise from `main`. The file must compile and pass the version check
  before it replaces the old one. `--auto-update off` disables it, and the
  settings menu toggles it. Discord tokens prefer the OS keyring; SQL uses
  explicit columns; IP geo uses HTTPS providers only and no third-party
  secret repository is contacted.

## Nothing found?

A zero-hit scan is not the end. When no site verifies, TDOX prints a
`NEXT` block: the wider registry command, the deeper chain, the alias
variants and direct profile links for Telegram, TikTok, Kick, Steam,
Roblox, Twitch, YouTube and GitHub. The JSON output carries the same list
as `next`.

The gaming sources are keyless and direct:

- **Kick** channel API: name, live state, followers, category, bio and the
  X, Instagram, YouTube and TikTok handles of the channel.
- **Minecraft** (Mojang): Java Edition name, account id, skin and the
  NameMC page for name history.

## Identity card

Every run merges what it can prove into one card:

```
  IDENTITY  value · tier · source path · target steam 76561197972495328
    name      FireSlash  [target · steam-pivot] conf=86
      ↳ steam 76561197972495328 → steam-pivot  steampowered.example/profile
    name      Samuel Pitko  [linked · steam-pivot] conf=80
      ↳ discord_id 123… → steam 76561197972495328 → steam-pivot
    location  Estonia  [target · steam-pivot] conf=73
    email     samuel.pitko@gmail.com  [linked · steam-pivot] conf=80
    summary   Samuel Pitko · Estonia · samuel.pitko@gmail.com
    verdict   4 linked value(s), 2 same-handle lead(s)
    identity confidence 80%  4 sources
```

Every value carries its **tier** and its **source path**: the target node,
the identifiers followed to reach it, and the module that returned it.

- **target** — the target's own record or a value equal to the target.
- **linked** — reached through a real identifier, such as an email, a
  Discord id, a Steam id or a Roblox id (trace hop or saved pivot).
- **same handle** — a profile that only shares the handle or name. It stays
  visible as a lead, never in the top summary when a stronger value exists.

A value from a weak source (a gaming or chat profile with the same handle)
stays visible but carries a `lead` mark. Leads are not proof. Commenters,
friends, groups and server fields never enter the card. The same path and
tier are saved in JSON (`evidence`, `tier`, `verdict`, `conflicts`) and in
the case database.

The card reads these fields from the sources that publish them:

- **GitHub**: name, company, location, blog, social accounts, GPG key
  emails, SSH key fingerprints and the author name/email in public commits.
- **GitLab, Codeberg, Docker Hub, Keybase, Chess.com, Steam**: name,
  location, company, website and signed cross-links.
- **Mastodon**: display name, bio and profile fields such as location
  (mastodon.social, mastodon.online, fosstodon.org, hachyderm.io,
  infosec.exchange).
- **Gravatar, EmailRep**: name, location and linked accounts for an
  email target. Gravatar reads both the legacy JSON and the v3 profile
  (verified accounts, job title, company). EmailRep needs
  `EMAILREP_API_KEY` now.
- **Hugging Face**: full name, orgs and the public social handles
  (GitHub, X, LinkedIn, Bluesky, website) as links.
- **npm**: packages by maintainer and the maintainer email published in
  the registry metadata.
- **Roblox**: profile name, bio, groups and previous usernames from the
  public username-history endpoint.
- **Stricter values**: locations must be short places, not slogans or
  URLs; emails are syntax-checked and role or image-like addresses are
  dropped; avatar and tracking links stay out. Placeholder names are
  dropped.
- **Similar handles**: a handle-like display name is compared with the
  target handle. `larppaanchessia124` vs `larppaanchessia1234` (same
  stem, other trailing digits) is kept and marked `similar handle` at
  about 80% with its match percent, not proof. An unrelated handle-like
  name stays visible as a weak lead.
- **Telegram**: public name, bio, subscriber or member count, photo, linked
  channel, contact emails in the bio, `mailto:` links, contacts in the public
  feed (two pages by default, five with `--deep`) and archived snapshots.
- **Bios everywhere**: emails and phone numbers found in profile text are
  collected and re-checked.
- **Bio hubs**: guns.lol, Linktree, Beacons, solo.to, AllMyLinks, bio.link,
  Carrd and about.me pages linked from a bio or a Discord domain connection
  are read for display name, bio, place, emails and social handles. A
  guns.lol profile with a Cloudflare Turnstile widget is still read when
  its profile config is present. Links on the hub (Instagram, Telegram,
  TikTok, Twitch, YouTube, GitHub, Steam, Discord, Facebook, Bluesky and
  others) are checked with their own modules. A bare `guns.lol/name` in a
  bio is followed too.
- **Instagram, X, Facebook, Discord and Spotify profiles.** Instagram
  reads the public web-profile JSON endpoint with a page-meta fallback
  (name, bio, links, public email, followers, posts and avatar). When the
  direct API and page both fail (login wall or 429), it fetches
  `https://r.jina.ai/https://picmany.com/<handle>` and parses the rendered
  public profile: JSON-LD Person (or Markdown), the h1 handle, exact counts
  from the stats titles, bio links and the verified badge. Error pages
  (`Profile not found`, `temporarily unavailable`) and a wrong handle are
  rejected. A PicMany hit carries `resolver` `picmany` and conf 82. X reads
  FxTwitter JSON and falls back to the page meta (name, bio, location,
  counts, links, join date). Facebook reads public page meta from the
  site or the mobile mirror and rejects login/checkpoint pages and a
  canonical URL that belongs to another account; legacy 4-character Page
  names such as `nasa` are accepted. When the direct Instagram or Facebook
  routes and the PicMany fallback return nothing, a no-key public free-tool
  fallback tries TrueScrape's `/api/tools/run` first and Scrapier's public
  tool route second. Those free tools can answer 429 after a few lookups, so
  Facebook then asks the official public oEmbed page card
  (`graph.facebook.com/oembed_page`), which confirms the page URL and its
  display name (resolver `oembed`, conf 78). The returned handle or page id
  must match the request, and a fallback hit carries `resolver`
  (`picmany`, `truescrape`, `scrapier` or `oembed`) in its extra data. A login wall or
  rate limit from a datacenter IP gives no hit, never a guess. Threads reads the page meta from `threads.net` or
  `threads.com`; when Meta returns 429 or an empty page, a no-key fallback
  tries TrueScrape's `threads.profile` tool first and Jina Reader HTML
  second. The returned handle must match the request, and a fallback hit
  carries `resolver` (`truescrape` or `jina`) in its extra data. Discord
  reads the public profile and its public connections, or the token profile
  when a token is saved. Spotify uses the existing anonymous web-player
  token. All of them run on bio hub links and Discord connections;
  Instagram, X and Facebook also run in the identity pass. A login wall,
  private field or missing page gives no hit, never a guess. Results from an
  untrusted hub stay `handle` leads under the Discord trust rules.
- **YouTube about pages.** YouTube's head script can exceed the normal
  512 KB page cap, so the about lookup uses a 2 MB cap. A channel whose
  display name differs from its URL handle (for example `@Yurobomb` →
  Project Lowkee) is accepted only when the page's canonical handle matches
  the requested handle exactly.
- **IP consensus**: five geo providers vote on city and country. A city
  needs two matching providers; a split vote keeps the country and lists
  the cities. The card shows the vote, the other places and proxy/hosting
  flags, and labels it a network estimate, not a street address.

Each value keeps its source list. A curated field such as GitHub or Keybase
ranks above a gaming or chat profile. `conf` is per value; the bottom line is
the card total. The same card is written to JSON (`dossier`), Markdown and
the terminal report.

## What v42 adds

- **Identity card.** Real name, location, email, phone and links, merged
  from every hit with the source and a confidence for each value.
- **GitHub deep fields.** Social accounts, GPG key emails, SSH key
  fingerprints and commit author emails from the most recently pushed
  repos. All from public endpoints, no login.
- **GitHub HTML fallback.** When the API limit is gone, the profile page
  still gives name, company, location and website.
- **Mastodon profile fields.** Display name, bio, location and links from
  the public account API.
- **`--dossier`.** Identity card only: three target types, a few seconds.
  The `identity` module does the same with `--tool identity`.
- **Clean values.** Steam HTML is stripped, Telegram boilerplate is
  dropped, and handles, URLs and placeholder words never enter the card.

## What v41 adds

- **Truth pass for Discord.** A missing profile no longer emits risk or
  audit hits. A fake id returns zero hits, not four.
- **TikTok module.** Public profile with followers, following, videos,
  likes, verification and bio. It reads the page's own `uniqueId`.
- **Gravatar profiles.** Display name, bio and linked accounts from the
  public Gravatar JSON, not just the avatar hash.
- **SPF and DMARC.** Domain scans now show the mail policy and whether
  `-all` or `~all` is set.
- **Exports work with `--tool`.** `--html` and `--md` now write a report
  for one module too. Before, they wrote nothing.
- **`tdox --doctor`.** Checks Python, modules, data directory, saved
  tokens and the GitHub, Discord, Spotify, leak, infostealer and DNS
  endpoints.
- **Short WMN markers.** Accepted only when the page shows the queried
  handle, so generic `"id":` JSON no longer counts by itself.
- **CI.** GitHub Actions runs the test suite on Python 3.9 and 3.12.

## What v40 adds

- **Spotify with no setup.** Anonymous web-player token, real followers,
  following, playlists and top lists. Token cached one hour, secret one week.
- **Powerful default path.** The web-player bundle is read with a stdlib
  fetch, because Spotify serves a different page to aiohttp. No third-party
  secret repository is contacted.
- **0-hit fake check.** An unknown Spotify id returns 404 and no hit.
- **Clean JSON pipe.** `--tool X --json -` no longer mixes the board into the
  JSON output.

## What v39 adds

- **False hits are blocked.** Bot-wall detection, an echo rule, an 8+ char
  WhatsMyName marker rule and two control probes per hit. A fake handle
  returns 0 hits on the bundled sites and on a 300-site `--full` sample;
  real handles still match.
- **Discord token, one step.** `--save-token`, `--find-token` and
  `--forget-token`; the token lives in the OS keyring when available, else
  in `~/.tdox/discord_token` (mode 600), and is checked before it is saved.
- **Discord risk pass.** Public profile without a token, risk flags with a
  score, stealer and breach checks. A shared handle is labelled as weak
  evidence.
- **Spotify fields.** Name, followers, following, playlists and top artists,
  with the missing bio and country stated plainly.
- **Cache fix.** Query parameters are part of the HTTP cache key. Before
  this, a cached `?handle=alice` response could answer `?handle=bob`.
- **Installer fixes.** The installer switches to the branch with code when
  `main` is a stub, and never runs `pip --user` inside a venv. The README has
  copy-paste blocks, so no `sh` step is needed.

## What v85 adds

- **Coverage report (`#1`).** The board ends with `COVERAGE` (sites checked,
  top block reasons, how many dead sites were skipped) and `NOT RUN` (the
  modules that did not run, e.g. HIBP without a key). The same data is in
  JSON under `stats.modules_skipped` and `stats.sites_skipped_dead`, and in
  `--tool` runs.
- **Site health (`#4`, `#11`).** A site with at least 4 checks, zero hits
  and a recent block/timeout is skipped by the grid. The record is retried
  after 7 days, and `--only-failed` still runs it. Dead sites no longer
  slow every scan.
- **Anti-fail.** Rejected site results are counted per reason, task
  exceptions become `internal-error`, and a missing optional key is
  recorded as a skip instead of looking like an empty result. With no HIBP
  key, `--tool hibp` also runs the keyless XposedOrNot, LeakCheck and
  Hudson Rock checks instead of returning nothing.

## What v86 adds

- **Infrastructure identity card (`#6`).** An IP or domain target shows an
  `INFRA` block first: network/ASN, range, abuse contact, geo estimate,
  ports, hostnames, PTR, registrar, nameservers, DNS and MX, each with its
  source. Web pages merely hosted on the address are no longer shown as
  the owner's name or bio; linked neighbour IPs stay out of the card.
- **Database upkeep (`#7`).** `http_cache` only stores bodies up to 64 KB,
  and `persist_case` prunes cache entries older than 2x `cache_ttl`
  (minimum 1 hour). `--db-stats` prints the file size, rows and bytes per
  table. `--compact-db` prunes old cases and cache rows, then VACUUMs.
- **Offline replay (`#12`).** `--replay CASE_ID` (or a unique prefix)
  re-renders a saved case with no network call. `--all` removes the 15-hit
  per-source cap on the board and the 3-row cap in the identity card.
  JSON, CSV, HTML and Markdown exports already contain every hit.

## What v87 adds

- **Keyless web and name search (`#3`, `#8`).** `--type name "Full Name"`
  and `--tool name` search GitHub full names, ORCID, Bluesky actor search,
  Wikipedia, Wikidata and DuckDuckGo Instant Answer without any API key.
  `--tool web TARGET` runs the same keyless public indexes for a handle,
  email, phone, domain or IP. Every result is a lead (`search_only`,
  `web-result`), never a value on the identity card.
- **Honest limits.** General search engines (DuckDuckGo HTML, Bing, Brave,
  Startpage, Mojeek, SearXNG) block automated queries from this host
  without a paid key or captcha bypass, so TDOX does not pretend to query
  them. A source that gives no answer is listed under `NOT RUN`. ORCID name
  matches are filtered to the exact name; noisy index rows are dropped.
- **Live smoke script (`#5`).** `scripts/live_smoke.py` is a separate tool
  (not part of `Tdox.py`) that runs keyless public lookups against known
  targets and prints PASS/FAIL per source. Use it after a parser change:
  `python3 scripts/live_smoke.py`.

## What v84 adds

- **API keys in config.json.** Keys can live in `~/.tdox/config.json`
  (`github_token`, `hibp_api_key`, `urlscan_api_key`, `emailrep_api_key`,
  `steam_api_key`, `riot_api_key`) or in the matching environment variable
  (`GITHUB_TOKEN`, `HIBP_API_KEY`, `URLSCAN_API_KEY`, `EMAILREP_API_KEY`,
  `STEAM_API_KEY`, `RIOT_API_KEY`). The environment wins when both are
  set. `--doctor` shows set/not set without printing values. No keys ship
  with TDOX; the tool never extracts keys from other services.
- **HIBP keyed exposure.** With `HIBP_API_KEY`, an email check also lists
  public pastes and stealer-log websites (domains only; HIBP never returns
  passwords). `--tool hibp` runs breaches, pastes and stealer logs
  together; `--tool csint` and `--tool leaks` include them too.
- **URLScan key.** `URLSCAN_API_KEY` (config `urlscan_api_key`) is sent as
  the `API-Key` header, which raises the public rate limit.
- **One key source for everything.** GitHub, Steam, Riot, EmailRep, URLScan
  and HIBP lookups read the same helper, so a key in config.json works
  everywhere.

## What v83 adds

- **CSINT exposure layer.** `--tool csint TARGET` (alias `exposure`) checks
  username, email, domain and IP targets against the exposure sources
  TDOX can legally use: XposedOrNot, LeakCheck public, Hudson Rock, HIBP
  and the Spamhaus/SpamCop blocklists.
- **HIBP domain breaches.** A domain scan now lists the breaches HIBP
  publishes for that domain (names, dates, record counts and data
  classes) without an API key. Domain rows never fetch account or paste
  contents. `--tool leaks` for a domain includes the same list.
- **Infostealer IP records.** `--tool csint 8.8.8.8` reads Hudson Rock
  infostealer records seen with that public IP: machine name, OS, family,
  Windows user, saved-login count and date. The masked logins and
  passwords that the API returns are dropped; the row is marked
  `same IP, not proof of the person`, and private IPs are never sent.
- **Honest CSINT boundary.** No leaked corpora, no password values, no
  SSN/passport/bank lookups and no login, paywall or captcha bypass. A
  closed-source record is only included when a public free API or an
  official key (`HIBP_API_KEY`) returns it.

## What v82 adds

- **IP and location on the identity card.** The card has its own `ip`
  row. For username, email and other person targets, a public IP found in
  a person-related hit (an infostealer record, a published profile or a
  bio) is kept, and its `geo-consensus` city/country is added with the
  source path and a network-estimate warning. Server, mail-host, RDAP and
  CDN edge addresses stay off the card.
- **No missing profile fields.** Discord `global_name` now appears as the
  name (`V1P` for the Discord id in the tests). Email fields
  (`public_email`, `contact_email`, `business_email`, `description`,
  `contact`) and phone fields (`e164`, `phone_numbers`, `mobile`,
  `description`, `contact`, plus `+` numbers in detail text) are read on
  the card, in pivots and in trace. A phone target keeps its own number
  and an email target keeps its own address even when only mail
  infrastructure answered.
- **Pivot and trace parity.** The same new email and phone fields feed
  `--trace` and auto-pivots, so an address or number in a profile's
  description is followed to its own lookup instead of stopping at the
  site hit.
- **Old menu after an update fixed.** Auto-update replaces the file at
  start, but the running process used to keep the old code in memory for
  that whole session, so an updated install could still show the old
  `DIRECT` menu. The process now restarts itself with the same arguments
  after installing an update, and the menu prints the build date. The
  start menu has only `1 new investigation` plus registry/system items;
  all direct lookups (email, phone, IP, socials) live inside new
  investigation.

## What v81 adds

- **One handle search for every account type.** A Discord id, Roblox id or
  Steam profile now finds its public handle first and runs the same site
  grid and identity modules as a normal username scan. Old names follow in
  order (Discord history, Roblox username history), so a renamed account is
  checked with its current name first and its old names right after.
- **All sites, not a short slice.** Discord handle searches used to stop at
  60 sites and at two names. Every current and old name now runs the full
  active site list (all bundled sites by default, all 5,191 with `--full`),
  and an old name is marked so the pivot pass does not search it twice. The
  email local-part scan also honors `--full` now.
- **Discord name fallback.** When japi.rest returns a cached rate-limit
  payload without the user, the current username comes from VaultCord's
  public history endpoint instead. The fallback does not invent an avatar
  or a default-avatar risk flag.
- **Site check fixes.** maigret DNS, Tor and I2P entries are skipped instead
  of failing as `bad-url`; they are not profile pages. A urllib fallback
  timeout and an HTTP error-body read timeout now return a normal error
  page, so those sites are counted as timeouts instead of `internal-error`.

## What v80 adds

- **Discord guild badge.** The clan/primary guild shown on a Discord
  profile is resolved with Discord's public widget and invite endpoints:
  server name, public invite, vanity URL, description and approximate
  member/online counts (`discord-guild`). A hidden widget keeps the tag and
  guild ID with an honest "server info not public" note.
- **Discord username -> ID.** VaultCord's public, exact username index is
  queried during username scans and pivots (`discord-user`). A hit adds
  `discord_id` and the current name when an old name matched; it stays a
  handle lead, not proof, so it is shown but not auto-expanded.
- **Fewer template false positives.** Pages whose title, meta or
  canonical URL carry a broken template placeholder (`undefined`, `/null`)
  are rejected as soft-404 instead of passing as a profile from the path
  alone.
- **Telegram post emails everywhere.** Emails found in public Telegram
  channel posts (`post_emails`) now reach the identity card, clusters and
  entity graph, not only the raw hit detail. When a post already has an
  email, TDOX skips the extra bio link-site pass.

## What v79 adds

- **Clean start menu.** The console starts with `1 new investigation` as
  the first item. The Facebook, Instagram, Snapchat, X, Telegram, email,
  phone and IP shortcuts moved into the new-investigation screen (`11`-`15`
  for the socials) and stay available as hidden menu keys.
- **Discord username history.** A Discord id lookup reads VaultCord's free
  public username and display-name history. Old usernames are marked
  `discord-history` and searched on the other sites right after the current
  name; v81 removes the two-name cap and checks every returned handle.
- **No invented links.** A history entry belongs to the Discord id itself;
  names found on other sites stay `handle` leads.

## What v76 adds

- **Social lookups in every username scan.** Telegram, Instagram, X/Twitter,
  Facebook and Snapchat direct modules now run in `run_case` as well as the
  identity pass and bio hubs, so a normal username scan finds the same
  public profiles as `--tool x`, `--tool telegram`, etc.
- **Direct menu entries.** `x` (X/Twitter), `tg` (Telegram) and `e`
  (Email/Gmail) join `f`, `i` and `s` in the console menu. `--tool x` is an
  alias for `--tool twitter`.
- **WhatsMyName checks really run.** The WMN registry gets priority over
  maigret and bundled entries with the same name or URL, and multiple WMN
  contracts on one public URL are preserved. Previously most WMN entries
  were dropped by dedupe and WordPress/Docker Hub user checks were lost.
- **Facebook without rate-limited keys.** Official Facebook oEmbed page
  cards confirm a public page or profile name and URL when TrueScrape or
  Scrapier answer 429 or fail.
- **More JSON profile APIs.** A short JSON body such as
  `{"username": "alice"}` now verifies as `json-value` when the handle is a
  JSON value (not a key), guarded by the same catch-all probes.
- **TLS fallback.** Sites with expired or incomplete certificate chains or
  failed TLS handshakes get one anonymous GET retry without certificate
  checks, so they are checked
  instead of counted as connection errors. Requests with Authorization,
  API-key, auth-token or custom Cookie headers never use this retry.
- **Home redirect rejection.** Message and WMN checks that redirect to the
  site home page are `redirect-home`, not profile hits. Weak WMN marker
  results with the handle in the title or JSON get a guarded `wmn-signal`
  hit, and WMN search/API endpoints become low-confidence `presence` notes
  instead of profile candidates. A canonical URL alone is not proof (generic
  shells echo the requested path there), and the canary control probes use
  the same weak-marker fallback so such catch-all pages are rejected. The
  identity clusters skip presence-only hits.
- **Gmail and email honesty.** Email lookups name the mail provider from MX
  records and state that free mailboxes (Gmail, Outlook, etc.) do not reveal
  the person's IP address or location; those are provider servers, not the
  person's device. Company domains still get RDAP and mail infrastructure
  notes.
- **Deduplicated profile cards.** The same profile URL from a direct lookup
  and the grid collapses into one hit, keeping the higher-confidence copy.

## What v38 adds

- **Eight target types.** Phone, wallet and URL join the existing five.
- **Toolbox.** 33 modules run alone with `--tool`, and the menu has a
  toolbox screen.
- **More profile sources.** Docker Hub, npm, PyPI, Telegram and emailrep
  join the username and email checks.
- **Deeper IP and domain work.** Reverse DNS, and the first Wayback snapshot
  of a domain.
- **Installer.** `install.sh` handles Termux, apt, dnf, yum, pacman, zypper,
  apk and brew, then writes a `tdox` launcher.

## What v37 added

- **WhatsMyName registry.** `--full` merges 690 active WhatsMyName entries
  with maigret. WMN entries now replace maigret or bundled entries with the
  same name or public URL, so their published probes and markers are the
  ones actually used; multiple WMN contracts that share a public URL (for
  example Docker Hub user/org or WordPress public/private/deleted) stay as
  separate checks. Entries use the
  published `e_code` + `e_string` /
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
- **Better menu.** Dashboard, scan wizard, direct Facebook/Instagram/
  Snapchat lookups (`f`/`i`/`s`), case search, export menu, trace from
  every case (`t`), registry browser, settings, help and the audit screen.
  No stack trace on a bad key.
- **Better HTML.** Summary cards, confidence bars, cluster blocks, evidence
  lines and a method note. Still one self-contained file.

## Verification

A site is a hit only when the username appears in at least one identity
field: `<title>`, `<h1>`, `og:title` or `twitter:title`, or in the JSON body
for a JSON API. Negative evidence rejects the page: bot walls, login walls,
"user not found", parked domains, home redirects, soft 404s and a URL that
only echoes the username. WhatsMyName's absent rule runs before the bot-wall
check, so a 404 page with an analytics script is `wmn-absent`, not a wall.
Two made-up usernames probe the same route; if one is reported as a profile,
the site is a catch-all and its hits are dropped.

Confidence is built from the signals, not a fixed label. The rejection reason
for every miss is stored per site and printed in the report. With `--verbose`
every request logs status, milliseconds and cache state.

## Registries and licences

| source | entries | notes |
| --- | --- | --- |
| bundled | 144 | hand-picked core sites, no download |
| maigret | 4,901 active | fetched from GitHub, cached 24 h |
| WhatsMyName | 690 active | archived upstream November 2026, cached 7 days |

`--full` merges all three and removes duplicate URLs: 5,191 usable HTTP
sites (4,930 without WhatsMyName). DNS/Tor/I2P probes are skipped. Counts
change when upstream changes. The
maigret download accepts up to 32 MB, because the registry is now about
10 MB, and a failed refresh falls back to the stale local cache. The
24-hour and 7-day caches keep runs repeatable and let `--offline` work.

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
  "webhook": "https://example/hook",
  "github_token": "",
  "hibp_api_key": "",
  "urlscan_api_key": "",
  "emailrep_api_key": "",
  "steam_api_key": "",
  "riot_api_key": ""
}
```

Precedence: command line, then environment, then the file. Environment:
`TDOX_CONCURRENCY`, `TDOX_PER_HOST`, `TDOX_RATE`, `TDOX_TIMEOUT`,
`TDOX_RETRIES`, `TDOX_CACHE_TTL`, `TDOX_PROXY`, `TDOX_USER_AGENT`,
`TDOX_CATEGORIES`, `TDOX_INCLUDE`, `TDOX_EXCLUDE`, `TDOX_DATA_DIR`,
`TDOX_WEBHOOK`, `TDOX_OFFLINE`, `TDOX_QUIET`, `TDOX_VERBOSE`,
`TDOX_STRICT`, `DISCORD_USER_TOKEN`, `SPOTIFY_TOKEN`, `GITHUB_TOKEN`,
`HIBP_API_KEY`, `URLSCAN_API_KEY`, `EMAILREP_API_KEY`, `STEAM_API_KEY`,
`STEAM_COOKIE`, `RIOT_API_KEY`, `RIOT_REGION` (default `europe`).
For API keys the environment wins over `config.json` (`github_token`,
`hibp_api_key`, `urlscan_api_key`, `emailrep_api_key`, `steam_api_key`,
`riot_api_key`). Keys are never printed: `--doctor` shows `set` or
`not set`. No key ships with TDOX; keep `config.json` at mode 600 when it
holds keys. The tool does not extract keys from other services.
The Steam key is free and only unlocks the friends list. The profile, old
names, groups and commenters need no key. `STEAM_COOKIE` is your own
`steamcommunity.com` cookie; it reads the friends page that Steam shows to
a logged-in browser.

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

It does **not** include paid breach corpora, password dumps, credit headers,
SSN/DOB data, court records, property records or carrier/CNAM data. Those
are proprietary or regulated sources. Claims from third-party breach and
infostealer APIs are shown with their source and are not proof. LeakCheck
public returns record counts, breach names and data classes, not the leaked
values. Hudson Rock returns masked IPs and masked passwords.

- Cases live in `~/.tdox/cases.db` (SQLite, WAL).
- The tool is read-only. It does not log in, post or change anything.
- Discord lookups work without a token in public mode, and with a saved
  token for profiles and connections. Discord does not sanction user tokens;
  assess that risk yourself.
- Respect site terms, robots rules and local law. Use it on accounts you own
  or have permission to check.
- Redirects are followed up to five hops. A block (403/429) is recorded as a
  rejection, not as proof the username is absent.
- The identity card shows the source path and tier for every value. Two
  people can use the same handle, so a name from one site is not proof that
  it belongs to the owner of another site. Check the source path before you
  trust a merge.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

1303 tests cover source paths, tiers, similar-handle scoring, stricter
value checks, the new sources, signal parsing, verification, bot walls,
catch-all probes,
the cache key, token handling, Discord risk flags and the missing-profile
truth pass, Spotify TOTP and profile parsing, weak WhatsMyName markers,
TikTok and DMARC registration, body limits, WhatsMyName mapping and verdicts,
alias variants, clusters, evidence, alerts, config, filtering, database
round-trips, pruning, report escaping, RDAP and DNS parsing. They also cover
the target types, phone parsing, the tool registry, the doctor flag, the
identity card, bio-link parsing and following, IP geo consensus, the self
updater, SSH fingerprints, phone extraction, stealer records,
LeakCheck and XposedOrNot parsing, Spamhaus codes, exposure summaries,
the Telegram page parser, trace candidates, lead marks, chain paths, the
trace depth flags, the security.txt parser, urlscan parsing, Keybase
proofs, hub page links, the Telegram site follow, the Kick and Minecraft
parsers, the Discord name pivot, the connection URLs, the PTR record, the
email local-part pivot, the phone metadata lookup, the wallet counterparts, the
automatic pivot rounds, the Telegram bio row, the Telegram account types
and name hint, the exact-text Telegram channel search, the next-step
hints, the new CodeWars/Gitea/Mixcloud/Liberapay parsers, HTTPS-only IP
geo, self-update, keyring token storage, single-count progress, the full
release update path with a local HTTP server, and both shell scripts.
They also cover keyless release metadata checks, redirects, atomic
replacement, auto-update error handling and a real git-backed update.sh run.
The v63-v66 suite widens this to config and token handling, target
validation, HTML/JSON/RDAP/DNS parsers, the HTTP layer, source lookups
with wrong-user rejection, reports and exports, CSV injection guards,
webhook URL checks, the database, the tool registry and CLI dispatch.
v67 adds custom-site file validation, HTTPS-only remote update URLs with
loopback-only HTTP, CI runner and dependency checks, and docs count checks.
v68 adds interactive-console tests for menu dispatch, case actions, new
investigations, batch, monitor, case browsing and settings. v69 covers
Spotify parsing, tokens, cache and lookup, plus Discord profile, public,
connection, risk and username-search paths. v70 covers Steam, HTTP
headers, Hacker News mentions, Duolingo, Codewars, Hugging Face socials
and avatar correlation. v71 covers hub social-link aliases and lookups,
Discord profile/connection scope tags, weak-lead pivot blocking, weak
chain labels and the candidate comparison verdicts in the dossier,
Markdown and HTML exports. v72 covers the Instagram, X, Facebook,
Discord and Spotify lookups, their parsers, direct routes, TrueScrape and
Scrapier public fallbacks, Threads profile lookup via TrueScrape and Jina
Reader, hub-link routing, Discord connection routing, trust scoping, the
default-on every-start auto-updater with its settings toggle, YouTube
renamed-channel handle verification, the 32 MB maigret registry with
stale-cache fallback, Snapchat TrueScrape/Jina fallbacks, visible-only
bot-wall markers, WhatsMyName-first ordering, and the 44.0 version bump.
v73 covers Cloudflare/CDN edge IP detection, geo/ASN CDN labels, keeping
datacenter cities off the identity card, skipping CDN IPs in pivots and
trace, direct Facebook/Instagram/Snapchat menu keys and URL parsing, and
the trace action on every case type. v74 covers stricter multi-provider
city consensus, AWS Global Accelerator and CloudFront detection via PTR,
CDN city hiding, hosting/datacenter location notes, public direct-host
and origin-check discovery with third-party and same-page labels, SPF and
URLSCAN CDN IP skipping, and IPv6 PTR lookup. v75 covers search completeness:
non-CDN IPs keep location, PTR, DNS, reverse-IP and blocklist findings,
non-CDN domains keep real raw hits while hiding server location on the
identity card, mixed URLSCAN scans keep clean IPs, RapidDNS fallback finds a
host when hostsearch only returns CDN edges, unconfirmed direct hosts are
shown but not followed, URL pages keep contacts and non-CDN IPs, IPv6 PTR
and Cloudflare edge checks work, exports keep all new hit types, and
`--quiet` still shows results for `--tool` and `--trace` without an export
file. v76 covers WMN priority merge and duplicate-contract preservation,
JSON handle-value verification, WMN home-redirect rejection and weak-marker
fallback, canonical-only proof rejection and catch-all parity, presence-only
cluster skipping, TLS certificate and SSL handshake retry safety,
direct social tasks in username scans, `--tool x`, the `x`/`tg`/`e` menu
entries, Facebook oEmbed parsing and fallback, profile-URL hit dedupe, and
the Gmail/mail-provider note. v77 covers the Jina Reader -> PicMany
Instagram fallback (HTML JSON-LD Person, h1 handle, exact stats titles, bio
links and Markdown), wrong-handle and error-page rejection, exact GitHub
commit author-email matching, the marked unverified user-index fallback,
organization accounts kept as contacts instead of person names, removing
phone digits from LeakCheck and its tool kinds, public Telegram search in
phone scans, and direct phone/IP menu keys. v78 chains every lookup into
what it found: Discord GitHub connections also run `github_identity` (commit,
GPG and SSH data), Twitch/TikTok/Bluesky connections fetch their real
profiles, Riot/League connections parse `name#tag` and use the official
account API when `RIOT_API_KEY` (and optional `RIOT_REGION`) is set. Full
names from strong hits are matched against exact GitHub profile names
(`github-name`, kept as a lead), `extra` IPs and phones pivot, web pages
extract visible, JSON-LD and `tel:` phone numbers, phone lookups include
Telegram search, platform footer accounts are not attributed to a person,
and `--dossier`, `--tool`, direct menu lookups and normal runs share the
same bounded `chain_enrich` pivot (30 hints / 8 links, deep 60 / 16). v79
covers the VaultCord username-history parser, old-name pivots, the clean
start menu and the direct social choices inside the new-investigation
screen. v80 covers Discord guild-badge resolution through the public
widget/invite endpoints, VaultCord's public Discord username index, and
Telegram post emails in the identity card, clusters and entity graph,
and the soft-404 placeholder filter. v83 covers the CSINT tool routing,
HIBP domain breach parsing, Hudson Rock IP records with masked secrets
dropped, private-IP rejection and the domain leak-pass wiring. v84 covers
API key config and environment precedence, keyed HIBP pastes and stealer
logs, the URLScan key header and the paste count in the exposure block.
v85 covers the coverage block, keyless module skips, dead-site auto-skip
and the HTTP cache body cap. v86 covers the infrastructure card for IP and
domain targets, database stats and compaction, offline replay and `--all`.
v87 covers the keyless web indexes, ORCID name matching, the `name`
target type and the live smoke script.

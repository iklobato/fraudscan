# fraudscan — guide for agents

Self-hosted encrypted DNS (DoH/DoT) that blocks scam shops and phishing **before**
the payment page loads, and blocks ad/tracking/marketing hosts. For an unknown
domain it runs a live fraud scan (WHOIS, DNS, TLS, CT, reputation, checkout
signals) and scores it 0-100; a domain that scores >= 75 (or matches a list) is
answered with **NXDOMAIN**, so the device never loads it.

This file is for coding agents. Human-facing docs: `README.md`, and the
per-topic docs under `lib/fraudscan-site/`.

## The one thing to know first

`domains.name` is the PRIMARY KEY, so a domain lives under exactly ONE `kind`
(tranco / nrd / phishing / ads). When a domain is in two lists, whoever is
written **last wins** (INSERT OR REPLACE). This drives real ordering rules:
- `LocalData.refresh()` pulls **ads LAST**, so a tracker that also ranks in
  Tranco (doubleclick.net) resolves to `ads` (blocked), not to the allowlist.
- The daily `--update-ads` re-writes ads, keeping it the collision winner.
- After re-pulling Tranco, you MUST re-pull ads (Tranco clobbers ad rows).

## Architecture

```
phone ──DoH:443 / DoT:853──► nginx (TLS) ──loopback──► fraudsdns.py ──► 1.1.1.1
                                            (8053 DoH / 5353 DNS)  │
                                                                   └──► SQLite
```

| File | Role |
|---|---|
| `lib/config.py` | The single `settings` object (pydantic-settings), read from `[tool.fraudscan]` in `pyproject.toml`; env vars override. Import `from config import settings`. |
| `lib/fraudscan.py` | The brain (a library). `Store` (SQLite), `LocalData` (list download/refresh), `DomainFacts` (collect), `Rules`/`ReputationRules` (43 rules), `Scorecard`, `Report`, `Net` (outbound, SSRF-guarded), `Bloom`, `ExtensionBundle`. Also the CLI (`main`). |
| `lib/fraudscand.py` | `VerdictService` (the decision), `ScanQueue` (background scans), and a loopback HTTP daemon (`127.0.0.1:8787`) the browser extension queries. |
| `lib/fraudsdns.py` | The DNS resolver for phones. `Resolver`/`Message` (DNS wire), DoH/DoT handlers, `Gate` (port-53 IP allowlist), `UserSite` (per-person page + Apple profile). Uses `VerdictService` in-process. |
| `bin/` | CLI entry points: `fraudscan`, `fraudscan-user`, `fraudscan-check`, `fraudscand`, `fraudscan-service` (macOS launchd). |
| `lib/fraudscan-site/` | nginx templates (`*.conf.tmpl`), `fraudsdns.service`, `deploy.sh`, `hardening/`, `adguard/`, the landing pages (`page.template.html` per-user, `index.html` public). |
| `lib/fraudscan-extension/` | Chrome/Brave extension (offline bloom + asks the daemon). |
| `setup.sh` | One-shot bootstrap for a fresh Ubuntu/Debian droplet. |

## The decision path — `VerdictService.verdict_for` (order matters)

1. **canary** (`settings.canary_domain`, default `example.com`) → always blocked, so
   anyone can test the install.
2. **ads** (`data.blocks_ads`, whole-zone match) → block trackers, even popular ones.
3. **popular_zone** (name or a parent in Tranco top-100k) → **low risk**, BEFORE
   cache and phishing. This is the guard that stops a phishing page hosted on a
   legit service (github.com, docs.google.com) from DNS-blocking the whole domain,
   and stops a stale bad verdict from doing the same.
4. **cache** (`Store.get_verdict`) → a stored verdict for non-popular domains.
5. **phishing** feed → block.
6. else → queue a background scan, answer `pending` (30s TTL) so the verdict can
   land before the buyer pays.

The resolver (`Resolver.answer`) turns `known` + score >= 75 into NXDOMAIN.

## Lists (`LocalData`)

- `tranco` — top 1M popularity (the allowlist; top-100k = `settings.popular_rank`).
- `nrd` — newly-registered domains (a fraud signal; heavy, ~2M rows).
- `phishing` — OpenPhish + URLhaus. **Filtered**: a host whose name/parent is in
  Tranco top-100k is dropped, so a phishing page on a legit service never blocks it.
- `ads` — HaGeZi Pro + StevenBlack (ad/tracking/marketing), whole-zone match.
- Refresh: `fraudscan --update` (full, weekly) or `fraudscan --update-ads` (ads
  only, cheap, daily). `@latest` on the jsDelivr CDN keeps ads current.

## Config & conventions

- **All config lives in `[tool.fraudscan]` in `pyproject.toml`**, loaded by
  `config.Settings` (pydantic-settings). Precedence: env var > pyproject > default.
  The repo ships only placeholders (`dns.example.com`, RFC-5737 IPs); the operator
  sets real `domain`/`public_ip`/`acme_email` via env (systemd `Environment=`).
- **No module-level global variables in `fraudscan.py`.** Config → `settings`;
  the three rule outcomes → the `Status` class (`Status.HIT/CLEAR/NA`); data
  tables → the class that uses them (`Scorecard.CATEGORIES`, `Rules.FREE_HOSTS`
  etc., `BrazilPhone.DDD_VALIDOS`).
- **Code is English**; agent-to-user chat and the landing pages are Portuguese
  (the audience is Brazilian shoppers).
- **No new runtime dependency** without asking. Current deps: `dnspython`,
  `pydantic`, `pydantic-settings`.
- **Zero external binaries in the scanner**: DNS via dnspython, WHOIS via a raw
  port-43 socket (no `dig`/`whois`).
- **SSRF guard**: `Net.require_public_host` refuses to fetch private / reserved /
  metadata IPs; a `_GuardedRedirect` re-checks every redirect hop.
- **Per-feature logging**: `logging.getLogger("fraudscan.<feature>")`
  (resolver/verdict/scan/gate/doh/dns/daemon/lists/users). Level from
  `settings.log_level` / `--log-level` / `FRAUDSCAN_LOG_LEVEL`. INFO = overview
  (blocks, scans, refreshes, auth failures); DEBUG = per-query.

## Develop / test

```bash
python3 lib/fraudscan.py --selftest      # asserts the 43 rules + category weights
python3 lib/fraudsdns.py --selftest
ruff check lib
python3 bin/fraudscan --fast --no-cache <domain>   # one scan, human report
```

`selftest` is the cheap guard after any change to the rules or scoring.

## Deploy

Two supported shapes:
- **Fresh droplet**: `git clone` + edit `pyproject.toml` + `sudo ./setup.sh`
  (installs a venv, renders nginx, gets the cert, installs the sandboxed
  systemd unit, first refresh, timers, firewall). Cert modes: `doh` (single-name,
  HTTP-01, easy) or `full` (wildcard `*.domain`, DNS-01, needed for Android/DoT).
- **In-place upgrade**: copy `lib/` + `pyproject.toml` to the server, ensure the
  venv has the deps, restart `fraudsdns`/`fraudscand`. Data (`/var/lib/fraudscan`,
  the SQLite with users + verdicts) is never touched by a code deploy.

Invite a person: `fraudscan-user add "Name"` → prints an iPhone DoH link and an
Android DoT hostname (`slug.domain`). Revoke: `fraudscan-user revoke <slug>`.

## Known limitations (product, not bugs)

- **Chrome on Android** does its own DoH and bypasses the system Private DNS, so
  in-Chrome browsing is not filtered. Fix requires a local-VPN DNS app
  (RethinkDNS/Nebulo) or turning Chrome's secure DNS off. Apps and other browsers
  are covered.
- DNS blocks whole hostnames, not paths. Hence `popular_zone` never blocks a
  popular registrable domain.

## Gotchas checklist for a change

- Touching lists/kinds? Remember the PK collision and the ads-last ordering.
- Touching `verdict_for`? Keep the order (canary → ads → popular_zone → cache →
  phishing → scan); re-run both selftests.
- Adding config? Add the field to `config.Settings` AND `[tool.fraudscan]`; never
  add a module global.
- Blocking a domain that turns out popular? `popular_zone` will (correctly) shadow
  it; use the phishing filter / a real signal instead.

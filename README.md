# fraudscan

Self-hosted encrypted DNS that blocks scam shops and phishing **before** the
payment page loads. It does not rely only on blocklists: for an unknown domain it
runs a live scan (domain age, WHOIS, TLS, certificate transparency, reputation
feeds, whether the checkout only takes PIX, whether a CNPJ matches the brand
shown, ...) and returns a 0-100 risk score. High score → the domain gets an
NXDOMAIN, so the phone never even loads it.

One server covers every device: iPhone and Android via encrypted DNS (DoH/DoT),
and desktops via the same DNS or a browser extension. Nothing is sent to any
third party; the box is yours.

## How it works

```
phone ──DoH:443 / DoT:853──► nginx (TLS) ──loopback──► fraudsdns.py ──► 1.1.1.1
                                            (8053 DoH / 5353 DNS)  │
                                                                   └──► SQLite
```

- Domain already judged fraud (score ≥ 75) → **NXDOMAIN** (won't load).
- Unknown domain → answered truthfully with a 30s TTL, and a scan is queued; the
  verdict lands in seconds, before a buyer finishes filling in a card.
- Everything else → forwarded untouched.

## Quick start (a fresh Ubuntu/Debian droplet)

1. Point a domain you own at the server (an `A` record), and open 22/443/853.
2. Clone and configure:
   ```bash
   git clone <this-repo> /opt/fraudscan && cd /opt/fraudscan
   # edit pyproject.toml -> [tool.fraudscan]: domain, public_ip, acme_email
   sudo ./setup.sh
   ```
3. Invite someone (creates their per-person DoH link + Android hostname):
   ```bash
   sudo -u fraudscan .venv/bin/python bin/fraudscan-user add "Name"
   ```

`setup.sh` is idempotent: installs deps in a venv, renders the nginx configs,
gets the TLS cert, starts the sandboxed `fraudsdns` service, does the first list
refresh, and sets a weekly refresh timer.

## Configuration

Everything lives in one place, `[tool.fraudscan]` in **pyproject.toml**, read by
`lib/config.py` (pydantic-settings). Precedence: an environment variable
(`FRAUDSCAN_DOMAIN=...`) wins over the pyproject value, which wins over the
built-in default. The repo ships only placeholders (`dns.example.com`, TEST-NET),
so nothing personal is committed.

| Key | What it is |
|---|---|
| `domain` | the encrypted-DNS hostname devices connect to |
| `public_ip` | the server's public IPv4 (what a home router points at) |
| `acme_email` | email for Let's Encrypt renewal notices |
| `cert_mode` | `doh` (single-name cert, easy) or `full` (wildcard, adds Android/DoT) |
| `enable_port53` | open plain DNS on 53 for home routers (default off) |
| `log_level` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

### The certificate choice

- **`doh`** — a single-name cert via HTTP-01. Covers iPhone (DoH) and browsers.
  No DNS provider API needed. This is the default.
- **`full`** — Android uses DoT, whose only credential is the SNI hostname
  `slug.your-domain`, so it needs a **wildcard** cert (`*.your-domain`), which
  requires a DNS-01 challenge and your DNS provider's API. `setup.sh` prints the
  exact `certbot` command for that.

## Installing on devices

- **iPhone / Mac** — open the person's link in Safari and install the profile.
- **Android** — Settings → Private DNS → paste `slug.your-domain`.
- **Windows / Linux / any browser** — set the person's DoH URL as the browser's
  custom secure DNS.

The per-person page (served at `https://your-domain/u/<token>/`) walks each of
these step by step.

## Security

- Per-person credentials, revocable instantly (`fraudscan-user revoke <slug>`).
  DoH token = 96 bits, DoT hostname suffix = 64 bits.
- The resolver runs as an unprivileged user under a systemd sandbox.
- The scanner refuses to fetch private / reserved / cloud-metadata IPs (SSRF
  guard).
- See `lib/fraudscan-site/hardening/` for SSH hardening, fail2ban and DoT rate
  limiting.

## Project layout

- `lib/config.py` — the single `settings` object (from pyproject).
- `lib/fraudscan.py` — the brain: scan, rules, scoring, storage, list refresh.
- `lib/fraudsdns.py` — the DNS resolver (DoH/DoT) for phones.
- `lib/fraudscand.py` — a local verdict daemon for the browser extension.
- `bin/` — CLIs: `fraudscan`, `fraudscan-user`, `fraudscan-check`, ...
- `lib/fraudscan-site/` — nginx templates, systemd unit, `setup.sh` helpers, docs.
- `lib/fraudscan-extension/` — the Chrome/Brave extension.

## Alternative: AdGuard Home

If you would rather use AdGuard Home for transport (and its own ad/tracker
lists) and let fraudscan only produce a fraud blocklist, see
`lib/fraudscan-site/adguard/README.md`.

## License

MIT. Not affiliated with any of the brands referenced in test data or rules.

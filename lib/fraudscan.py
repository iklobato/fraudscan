#!/usr/bin/env python3
"""Passive fraud-risk scan of a domain: WHOIS, DNS, TLS, CT, hosting, CMS, BR legal
identity, catalog and checkout. Read-only, stdlib only.

Usage:
    fraudscan drogariasaopauloshop.com
    fraudscan example.com --json
    fraudscan --selftest
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import http.cookiejar
import io
import ipaddress
import json
import logging
import math
import os
import pathlib
import re
import socket
import sqlite3
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

# DNS lookups need dnspython (droplet: `apt install python3-dnspython`). The
# resolver and daemon import this module but never scan, so a missing library
# must not stop them from starting: guard the import and degrade dig() to empty,
# exactly as the old `dig` shell-out did when the binary was absent.
try:
    import dns.resolver
    import dns.reversename
except ImportError:
    dns = None

from config import settings  # noqa: E402  (local module, needs lib/ on sys.path)


class Status:
    """The three outcomes a rule can report on a domain."""

    HIT = "HIT"
    CLEAR = "CLEAR"
    NA = "NA"


def configure_logging(level: str | None = None) -> None:
    """One-time logging setup shared by the CLI, the daemon and the resolver.

    Level order: argument, then FRAUDSCAN_LOG_LEVEL, then INFO. Loggers are
    namespaced under `fraudscan` per feature (fraudscan.resolver, fraudscan.scan,
    fraudscan.lists, fraudscan.gate, fraudscan.doh, ...), so the parent name
    gives the overview and any child gives one feature on its own. INFO is the
    overview (blocks, scans, refreshes, auth failures); DEBUG adds per-query
    detail. Only the `fraudscan` tree is touched, so a chatty dependency like
    dnspython never floods these logs."""
    resolved = (level or os.environ.get("FRAUDSCAN_LOG_LEVEL") or "INFO").upper()
    root = logging.getLogger("fraudscan")
    root.setLevel(resolved)
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        root.addHandler(handler)
    root.propagate = False


# Category weights sum to 100. A category with no applicable check is dropped and
# the remaining weights are renormalized, so missing data never fakes a low score.


class Cnpj:
    """A Brazilian company id, able to validate its own check digits."""

    def __init__(self, raw: str) -> None:
        self.digits = re.sub(r"\D", "", raw)

    def __str__(self) -> str:
        d = self.digits
        return f"{d[:2]}.{d[2:5]}.{d[5:8]}/{d[8:12]}-{d[12:]}" if len(d) == 14 else d

    @property
    def is_valid(self) -> bool:
        d = self.digits
        if len(d) != 14 or len(set(d)) == 1:
            return False
        for size, weights in (
            (12, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]),
            (13, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]),
        ):
            total = sum(int(c) * w for c, w in zip(d[:size], weights))
            rest = total % 11
            expected = 0 if rest < 2 else 11 - rest
            if int(d[size]) != expected:
                return False
        return True


class BrazilPhone:
    """A Brazilian phone number printed on a site, checked against the numbering plan."""

    DDD_VALIDOS = {
        11,
        12,
        13,
        14,
        15,
        16,
        17,
        18,
        19,
        21,
        22,
        24,
        27,
        28,
        31,
        32,
        33,
        34,
        35,
        37,
        38,
        41,
        42,
        43,
        44,
        45,
        46,
        47,
        48,
        49,
        51,
        53,
        54,
        55,
        61,
        62,
        63,
        64,
        65,
        66,
        67,
        68,
        69,
        71,
        73,
        74,
        75,
        77,
        79,
        81,
        82,
        83,
        84,
        85,
        86,
        87,
        88,
        89,
        91,
        92,
        93,
        94,
        95,
        96,
        97,
        98,
        99,
    }

    def __init__(self, raw: str) -> None:
        self.raw = raw.strip()
        self.digits = re.sub(r"\D", "", raw)

    @property
    def is_plausible(self) -> bool:
        d = self.digits.removeprefix("55") if len(self.digits) > 11 else self.digits
        if len(d) not in (10, 11):
            return False
        if int(d[:2]) not in BrazilPhone.DDD_VALIDOS:
            return False
        subscriber = d[2:]
        if len(subscriber) == 9:
            return subscriber[0] == "9"
        return subscriber[0] in "2345"


class Bloom:
    """Probabilistic membership set, sized from the data it will hold.

    Exists so a frontend (browser extension) can answer "have I seen this
    domain?" without any IPC: 2M domains fit in 2.5 MB at 1% false positive,
    and a positive falls through to the exact check. The hash is FNV-1a 32
    twice, chosen because it is trivially reproducible in JavaScript with
    Math.imul, unlike a 64-bit hash.
    """

    SALT = b"\x00fraudscan"

    def __init__(self, bits: bytearray, m: int, k: int) -> None:
        self.bits, self.m, self.k = bits, m, k

    @classmethod
    def sized_for(cls, count: int, false_positive: float = 0.01) -> "Bloom":
        count = max(count, 1)
        m = max(8, int(-count * math.log(false_positive) / (math.log(2) ** 2)) + 1)
        m += (-m) % 8  # whole bytes
        k = max(1, round(m / count * math.log(2)))
        return cls(bytearray(m // 8), m, k)

    @staticmethod
    def _fnv1a32(data: bytes) -> int:
        digest = 0x811C9DC5
        for byte in data:
            digest = ((digest ^ byte) * 0x01000193) & 0xFFFFFFFF
        return digest

    def _positions(self, value: str):
        data = value.encode("utf-8")
        h1 = self._fnv1a32(data)
        h2 = self._fnv1a32(data + self.SALT) | 1
        for i in range(self.k):
            yield (h1 + i * h2) % self.m

    def add(self, value: str) -> None:
        for position in self._positions(value):
            self.bits[position >> 3] |= 1 << (position & 7)

    def __contains__(self, value: str) -> bool:
        return all(self.bits[p >> 3] >> (p & 7) & 1 for p in self._positions(value))

    @property
    def meta(self) -> dict:
        return {
            "m": self.m,
            "k": self.k,
            "hash": "fnv1a32-double",
            "salt": self.SALT.decode("latin-1"),
        }


class Store:
    """SQLite home for the public lists and for past verdicts.

    Replaces scanning flat files: an indexed lookup measured 24 us against
    686 ms for a 22 MB text scan, which is what makes a per-request check
    possible at all.
    """

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS domains (
        name TEXT PRIMARY KEY, kind TEXT NOT NULL, rank INTEGER
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS domains_kind ON domains(kind);
    CREATE TABLE IF NOT EXISTS verdicts (
        domain TEXT PRIMARY KEY, score REAL NOT NULL, verdict TEXT NOT NULL,
        fatal TEXT, findings TEXT, updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, profile TEXT NOT NULL DEFAULT 'deep'
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS fingerprints (
        kind TEXT NOT NULL, value TEXT NOT NULL, domain TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        PRIMARY KEY (kind, value, domain)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS fingerprints_value ON fingerprints(kind, value);
    CREATE TABLE IF NOT EXISTS users (
        slug TEXT PRIMARY KEY, label TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL, revoked_at INTEGER
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS users_token ON users(token);
    CREATE TABLE IF NOT EXISTS allowed_ips (
        ip TEXT PRIMARY KEY, slug TEXT NOT NULL,
        added_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS sources (
        kind TEXT PRIMARY KEY, updated_at INTEGER NOT NULL, count INTEGER NOT NULL
    ) WITHOUT ROWID;
    """
    # A confirmed fraud does not become honest next week; a clean verdict on a
    # young domain can rot fast. Hence asymmetric lifetimes.
    INSERT_BATCH = 50_000
    TTL_DAYS = {"FRAUDE PROVAVEL": 30, "ALTO RISCO": 14, "ATENCAO": 7, "BAIXO RISCO": 7}

    def __init__(self, path: pathlib.Path | None = None) -> None:
        self.path = path or (settings.data_dir / "fraudscan.sqlite")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(self.path, check_same_thread=False)
        self.con.executescript(self.SCHEMA)
        self._migrate()
        self.con.execute("PRAGMA journal_mode=WAL")
        # mmap'd pages count as resident memory. 256 MB alone would blow a
        # 512 MB server, and point lookups only ever touch index pages, so a
        # small window costs nothing measurable.
        self.con.execute(f"PRAGMA mmap_size={settings.mmap_bytes}")
        self.con.commit()

    def _migrate(self) -> None:
        """CREATE TABLE IF NOT EXISTS never alters an existing table, so a
        database written by an older version needs the new columns added."""
        for table, column, definition in (
            ("verdicts", "profile", "TEXT NOT NULL DEFAULT 'deep'"),
        ):
            present = {
                row[1] for row in self.con.execute(f"PRAGMA table_info({table})")
            }
            if column not in present:
                self.con.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                )

    def replace_kind(self, kind: str, rows) -> int:
        self.clear_kind(kind)
        self.add_domains(kind, rows)
        return self.finish_kind(kind)

    def clear_kind(self, kind: str) -> None:
        with self.con:
            self.con.execute("DELETE FROM domains WHERE kind=?", (kind,))

    def add_domains(self, kind: str, rows) -> None:
        """Append domains, committing in batches.

        Two memory traps live here. Holding the full list in a Python set peaked
        at 456 MB, and inserting a million rows inside a single transaction kept
        every dirty page resident for another ~240 MB. Streaming plus periodic
        commits keeps the whole refresh inside a 512 MB machine.
        """
        batch = []
        for name, rank in rows:
            batch.append((name, kind, rank))
            if len(batch) >= self.INSERT_BATCH:
                self._flush(batch)
                batch = []
        if batch:
            self._flush(batch)

    def _flush(self, batch: list) -> None:
        with self.con:
            self.con.executemany(
                "INSERT OR REPLACE INTO domains (name, kind, rank) VALUES (?,?,?)",
                batch,
            )

    def finish_kind(self, kind: str) -> int:
        with self.con:
            count = self.con.execute(
                "SELECT count(*) FROM domains WHERE kind=?", (kind,)
            ).fetchone()[0]
            self.con.execute(
                "INSERT OR REPLACE INTO sources VALUES (?,?,?)",
                (kind, int(time.time()), count),
            )
        return count

    def lookup(self, domain: str, kind: str) -> tuple[bool, int | None]:
        row = self.con.execute(
            "SELECT rank FROM domains WHERE name=? AND kind=?", (domain, kind)
        ).fetchone()
        return (row is not None, row[0] if row else None)

    def matches_domain_or_parent(self, domain: str, kind: str) -> bool:
        """True if the name, or any parent domain, is listed under kind.

        Ad and tracker lists name a base domain and mean the whole zone, so a
        query for stats.g.doubleclick.net must match a listed doubleclick.net.
        The candidate set is tiny (one per label, minus the bare TLD), so a
        single indexed IN is cheaper than walking the labels in Python."""
        labels = domain.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        if not candidates:
            return False
        placeholders = ",".join("?" * len(candidates))
        row = self.con.execute(
            f"SELECT 1 FROM domains WHERE kind=? AND name IN ({placeholders}) LIMIT 1",
            (kind, *candidates),
        ).fetchone()
        return row is not None

    def popular_zone(self, domain: str, kind: str, max_rank: int) -> bool:
        """True if the name or a parent is in `kind` within max_rank.

        Protects a popular registrable domain, so a phishing page hosted on a
        subdomain (docs.google.com) never DNS-blocks the whole service
        (google.com), and a stale verdict on it cannot either."""
        labels = domain.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        if not candidates:
            return False
        placeholders = ",".join("?" * len(candidates))
        row = self.con.execute(
            f"SELECT 1 FROM domains WHERE kind=? AND rank IS NOT NULL "
            f"AND rank<=? AND name IN ({placeholders}) LIMIT 1",
            (kind, max_rank, *candidates),
        ).fetchone()
        return row is not None

    def names(self, kind: str, max_rank: int | None = None):
        if max_rank is None:
            query, params = "SELECT name FROM domains WHERE kind=?", (kind,)
        else:
            query = (
                "SELECT name FROM domains WHERE kind=? AND rank IS NOT NULL AND rank<=?"
            )
            params = (kind, max_rank)
        for (name,) in self.con.execute(query, params):
            yield name

    def source_age_days(self, kind: str) -> float | None:
        row = self.con.execute(
            "SELECT updated_at FROM sources WHERE kind=?", (kind,)
        ).fetchone()
        return (time.time() - row[0]) / 86400 if row else None

    def get_verdict(self, domain: str) -> dict | None:
        row = self.con.execute(
            "SELECT score, verdict, fatal, findings, updated_at, expires_at, profile "
            "FROM verdicts WHERE domain=?",
            (domain,),
        ).fetchone()
        if not row or row[5] < time.time():
            return None
        return {
            "profile": row[6],
            "domain": domain,
            "score": row[0],
            "verdict": row[1],
            "fatal": json.loads(row[2] or "[]"),
            "findings": json.loads(row[3] or "[]"),
            "updated_at": row[4],
            "expires_at": row[5],
        }

    def put_verdict(
        self, domain: str, card: "Scorecard", profile: str = "deep"
    ) -> bool:
        """Store a verdict. A fast triage never overwrites a deep one: the deep
        scan is the one carrying the evidence, and losing it would silently
        downgrade a proven fraud to a guess."""
        existing = self.get_verdict(domain)
        if existing and existing["profile"] == "deep" and profile != "deep":
            return False
        now = int(time.time())
        ttl = self.TTL_DAYS.get(card.verdict, 7) * 86400
        with self.con:
            self.con.execute(
                "INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?,?,?,?,?)",
                (
                    domain,
                    card.score,
                    card.verdict,
                    json.dumps([f.key for f in card.fatal_hits]),
                    json.dumps(
                        [f.as_dict() for f in card.findings if f.status == Status.HIT]
                    ),
                    now,
                    now + ttl,
                    profile,
                ),
            )
        return True

    def add_user(self, label: str) -> dict:
        """One credential per person, so revoking one never disturbs the rest.

        The token is the credential on iPhone (it rides in the DoH URL); the slug
        is the credential on Android (DoT carries no path, only the SNI
        hostname). The name-derived prefix is not secret, so the secrecy of the
        slug rests entirely on its random suffix: 8 bytes (64 bits), enough that
        guessing `name-XXXX...` over TLS handshakes is not feasible.
        """
        import re as _re
        import secrets as _secrets

        base = (
            _re.sub(
                r"[^a-z0-9]+",
                "",
                unicodedata.normalize("NFKD", label.lower())
                .encode("ascii", "ignore")
                .decode(),
            )[:12]
            or "user"
        )
        slug = f"{base}-{_secrets.token_hex(8)}"
        token = _secrets.token_urlsafe(12)
        with self.con:
            self.con.execute(
                "INSERT INTO users VALUES (?,?,?,?,NULL)",
                (slug, label, token, int(time.time())),
            )
        return {"slug": slug, "label": label, "token": token}

    def user_by_token(self, token: str) -> dict | None:
        row = self.con.execute(
            "SELECT slug, label FROM users WHERE token=? AND revoked_at IS NULL",
            (token,),
        ).fetchone()
        return {"slug": row[0], "label": row[1], "token": token} if row else None

    def revoke_user(self, slug: str) -> bool:
        with self.con:
            changed = self.con.execute(
                "UPDATE users SET revoked_at=? WHERE slug=? AND revoked_at IS NULL",
                (int(time.time()), slug),
            ).rowcount
        return bool(changed)

    def active_users(self) -> list[dict]:
        return [
            {"slug": s, "label": lb, "token": t, "created_at": c}
            for s, lb, t, c in self.con.execute(
                "SELECT slug, label, token, created_at FROM users "
                "WHERE revoked_at IS NULL ORDER BY created_at"
            )
        ]

    def allow_ip(self, ip: str, slug: str, days: int = settings.ip_allow_days) -> int:
        """Let a whole home in by its address, since a router carries no
        credential. It expires: home addresses get recycled to other customers,
        and an allowance that never lapses eventually lets a stranger in."""
        now = int(time.time())
        with self.con:
            # Expired rows are already ignored on lookup, but leaving them would
            # grow the table forever and make "it expires" only half true.
            self.con.execute("DELETE FROM allowed_ips WHERE expires_at<=?", (now,))
            self.con.execute(
                "INSERT OR REPLACE INTO allowed_ips VALUES (?,?,?,?)",
                (ip, slug, now, now + days * 86400),
            )
        return now + days * 86400

    def ip_allowance(self, ip: str) -> tuple[str, int] | None:
        """(slug, expires_at) for a still-valid allowance, or None."""
        row = self.con.execute(
            "SELECT slug, expires_at FROM allowed_ips WHERE ip=? AND expires_at>?",
            (ip, int(time.time())),
        ).fetchone()
        return (row[0], row[1]) if row else None

    def ip_allowed(self, ip: str) -> bool:
        return self.ip_allowance(ip) is not None

    def allowed_ip_list(self) -> list[dict]:
        return [
            {"ip": ip, "slug": slug, "expires_at": exp}
            for ip, slug, exp in self.con.execute(
                "SELECT ip, slug, expires_at FROM allowed_ips "
                "WHERE expires_at>? ORDER BY slug",
                (int(time.time()),),
            )
        ]

    def forget_ips(self, slug: str) -> int:
        with self.con:
            return self.con.execute(
                "DELETE FROM allowed_ips WHERE slug=?", (slug,)
            ).rowcount

    def save_fingerprints(self, domain: str, pairs) -> int:
        now = int(time.time())
        rows = [(kind, value, domain, now) for kind, value in pairs if value]
        with self.con:
            self.con.executemany(
                "INSERT OR IGNORE INTO fingerprints VALUES (?,?,?,?)", rows
            )
        return len(rows)

    def fraud_siblings(
        self, pairs, exclude: str, minimum_score: float = 75.0
    ) -> list[tuple]:
        """Other domains that share a fingerprint with this one and were already
        judged fraudulent. This is what makes the next site of the same operator
        fail instantly instead of needing its own 20 second scan."""
        found = []
        for kind, value in pairs:
            if not value:
                continue
            found.extend(
                self.con.execute(
                    "SELECT f.domain, f.kind, f.value, v.score FROM fingerprints f "
                    "JOIN verdicts v ON v.domain = f.domain "
                    "WHERE f.kind=? AND f.value=? AND f.domain<>? AND v.score>=?",
                    (kind, value, exclude, minimum_score),
                )
            )
        return found

    def blocked_domains(self, minimum_score: float = 75.0):
        yield from (
            row[0]
            for row in self.con.execute(
                "SELECT domain FROM verdicts WHERE score >= ?", (minimum_score,)
            )
        )
        yield from self.names(LocalData.PHISH)


class LocalData:
    """Public lists: downloaded, then kept in SQLite for indexed lookups."""

    TRANCO = "tranco"
    NRD = "nrd"
    PHISH = "phishing"
    ADS = "ads"
    # Ads / tracking / marketing. HaGeZi "pro" targets exactly those and is tuned
    # to not break sites (unlike its ultimate tier); StevenBlack is a second,
    # independent source. Both are hosts format (`0.0.0.0 domain`). @latest on the
    # CDN always serves the newest build, so a daily pull stays current.
    ADS_SOURCES = (
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    )
    # Each day of newly-registered domains is ~70k names in RAM while it waits
    # to be written, so the width of the fan-out is the width of the peak.
    NRD_CONCURRENCY = 3

    def __init__(
        self,
        directory: pathlib.Path = settings.data_dir,
        net: "Net | None" = None,
        store: Store | None = None,
    ) -> None:
        self.dir = directory
        self.net = net or Net(timeout=120)
        self._store = store

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store(self.dir / "fraudscan.sqlite")
        return self._store

    def has_source(self, kind: str) -> bool:
        return self.store.source_age_days(kind) is not None

    def age_days(self, kind: str) -> float | None:
        return self.store.source_age_days(kind)

    def rank(self, domain: str) -> int | None:
        found, rank = self.store.lookup(domain, self.TRANCO)
        return rank if found else None

    def contains(self, kind: str, domain: str) -> bool | None:
        if not self.has_source(kind):
            return None
        found, _ = self.store.lookup(domain, kind)
        return found

    def blocks_ads(self, domain: str) -> bool:
        """Whole-zone match against the ad/tracker list. Off when block_ads is
        false or the list was never pulled."""
        if not settings.block_ads or not self.has_source(self.ADS):
            return False
        return self.store.matches_domain_or_parent(domain, self.ADS)

    def popular_zone(self, domain: str) -> bool:
        """The name or a parent is a Tranco top-100k domain (the real internet)."""
        return self.store.popular_zone(domain, self.TRANCO, settings.popular_rank)

    # -- refresh ----------------------------------------------------------

    def refresh(self, nrd_days: int = 30) -> None:
        logger = logging.getLogger("fraudscan.lists")
        self.dir.mkdir(parents=True, exist_ok=True)
        # ads stays last: name is the PRIMARY KEY, so a domain in two lists keeps
        # the one written last. A tracker that also ranks in Tranco must resolve
        # to ads (blocked), not to the allowlist.
        for label, action in (
            ("tranco", self._pull_tranco),
            (f"nrd ({nrd_days}d)", lambda: self._pull_nrd(nrd_days)),
            ("phishing", self._pull_phishing),
            ("ads", self._pull_ads),
        ):
            started = time.time()
            try:
                count = action()
                logger.info(
                    "%s: %d entradas em %.1fs", label, count, time.time() - started
                )
            except Exception:
                logger.exception("%s: falha ao atualizar", label)

    def refresh_ads(self) -> int:
        """Refresh only the ad/tracker list (cheap, safe to run daily)."""
        logger = logging.getLogger("fraudscan.lists")
        self.dir.mkdir(parents=True, exist_ok=True)
        started = time.time()
        count = self._pull_ads()
        logger.info("ads: %d entradas em %.1fs", count, time.time() - started)
        return count

    def _pull_tranco(self) -> int:
        import zipfile

        _, _, _, raw = self._download("https://tranco-list.eu/top-1m.csv.zip")

        # Streamed line by line: decoding the whole 22 MB CSV and splitlines()
        # on it built a list of a million strings for no reason.
        def parsed():
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                with archive.open(archive.namelist()[0]) as handle:
                    for line in io.TextIOWrapper(
                        handle, encoding="utf-8", errors="replace"
                    ):
                        rank, _, name = line.partition(",")
                        name = name.strip().lower()
                        if name and rank.strip().isdigit():
                            yield name, int(rank)

        return self.store.replace_kind(self.TRANCO, parsed())

    def _pull_nrd(self, days: int) -> int:
        import base64
        import zipfile

        def one_day(offset: int) -> set[str]:
            day = (dt.date.today() - dt.timedelta(days=offset)).isoformat()
            token = base64.b64encode(f"{day}.zip".encode()).decode()
            url = f"https://www.whoisds.com/whois-database/newly-registered-domains/{token}/nrd"
            try:
                _, _, _, raw = self._download(url)
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    text = archive.read(archive.namelist()[0]).decode(
                        "utf-8", "replace"
                    )
                return {
                    line.strip().lower() for line in text.splitlines() if line.strip()
                }
            except Exception:
                return set()

        # Each day is written to SQLite as it lands and then dropped. Collecting
        # all thirty days in a set first peaked at 456 MB of RAM, which a 512 MB
        # server cannot survive; the database deduplicates just as well.
        # Waves, not one big fan-out. Submitting all thirty days at once left
        # every finished day's domains parked in its Future until consumed,
        # which is where 225 MB of the peak came from.
        self.store.clear_kind(self.NRD)
        received = 0
        wave = self.NRD_CONCURRENCY
        with concurrent.futures.ThreadPoolExecutor(max_workers=wave) as pool:
            for start in range(1, days + 1, wave):
                offsets = range(start, min(start + wave, days + 1))
                for chunk in pool.map(one_day, offsets):
                    if chunk:
                        received += 1
                        self.store.add_domains(
                            self.NRD, ((name, None) for name in chunk)
                        )
                    del chunk
        if not received:
            raise RuntimeError("nenhum dia disponivel")
        return self.store.finish_kind(self.NRD)

    def _pull_phishing(self) -> int:
        hosts: set[str] = set()
        for url in (
            "https://openphish.com/feed.txt",
            "https://urlhaus.abuse.ch/downloads/csv_online/",
        ):
            try:
                _, _, body, _ = self._download(url)
            except Exception:
                continue
            hosts |= {
                m.lower() for m in re.findall(r"https?://([a-z0-9.\-]+)", body, re.I)
            }
        if not hosts:
            raise RuntimeError("feeds indisponiveis")
        # A phishing PAGE is often hosted on a legit service (github.com,
        # docs.google.com). DNS can only block the whole domain, so blocking a
        # popular service breaks it for everyone while the actual page lives on.
        # Drop hosts whose name or parent is a Tranco top-100k domain.
        kept = ((h, None) for h in hosts if not self.popular_zone(h))
        return self.store.replace_kind(self.PHISH, kept)

    def _pull_ads(self) -> int:
        # hosts format is "0.0.0.0 domain" / "127.0.0.1 domain"; some lists give
        # a bare "domain" or a "*.domain" wildcard. We store the base domain and
        # let matches_domain_or_parent cover every subdomain of it.
        redirects = ("0.0.0.0", "127.0.0.1")
        hosts: set[str] = set()
        for url in self.ADS_SOURCES:
            try:
                _, _, body, _ = self._download(url)
            except Exception:
                continue
            for line in body.splitlines():
                fields = line.split("#", 1)[0].split()
                if not fields:
                    continue
                name = (
                    (
                        fields[1]
                        if fields[0] in redirects and len(fields) > 1
                        else fields[0]
                    )
                    .lstrip("*.")
                    .lower()
                )
                if "." in name and name not in redirects:
                    hosts.add(name)
        if not hosts:
            raise RuntimeError("listas de ads indisponiveis")
        return self.store.replace_kind(self.ADS, ((host, None) for host in hosts))

    def _download(self, url: str) -> tuple[int, dict, str, bytes]:
        req = urllib.request.Request(url, headers={"User-Agent": settings.user_agent})
        with urllib.request.urlopen(req, timeout=self.net.timeout) as resp:
            raw = resp.read()
        return resp.status, dict(resp.headers), raw.decode("utf-8", "replace"), raw


class Credentials:
    """API keys read from the environment or the FRAUDSCAN_ENV file. Never printed."""

    def __init__(self, env_file: pathlib.Path = settings.secrets_file) -> None:
        self.values: dict[str, str] = {}
        if env_file.exists():
            for line in env_file.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                match = re.match(
                    r'\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*"?([^"\n]*)"?\s*$', line
                )
                if match:
                    self.values[match.group(1)] = match.group(2).strip()

    def get(self, *names: str) -> str:
        for name in names:
            value = os.environ.get(name) or self.values.get(name)
            if value:
                return value
        return ""


class BrandName:
    """A commercial name reduced to what actually identifies it.

    Domains concatenate ("drogariasaopaulo") while the company register spaces
    them ("DROGARIA SAO PAULO S.A."), and both sides are full of industry words
    that identify nobody. Comparing the leftovers is what separates a store using
    its own name from a store wearing someone else's.
    """

    GENERIC = {
        "drogaria",
        "drogarias",
        "farmacia",
        "farmacias",
        "farma",
        "pharma",
        "pharmacy",
        "loja",
        "lojas",
        "shop",
        "store",
        "comercio",
        "comercial",
        "distribuidora",
        "importadora",
        "atacado",
        "varejo",
        "servicos",
        "produtos",
        "solucoes",
        "tecnologia",
        "ltda",
        "eireli",
        "epp",
        "mei",
        "sa",
        "me",
        "brasil",
        "brazil",
        "online",
        "oficial",
        "official",
        "site",
        "web",
        "digital",
        "group",
        "grupo",
        "company",
        "industria",
        "saude",
        "beleza",
        "cosmeticos",
        "market",
        "mercado",
        "express",
        "center",
    }

    def __init__(self, raw: str) -> None:
        self.raw = raw

    @property
    def core(self) -> str:
        text = unicodedata.normalize("NFKD", self.raw.lower())
        text = "".join(c for c in text if not unicodedata.combining(c))
        text = re.sub(r"[^a-z ]", " ", text)
        for word in sorted(self.GENERIC, key=len, reverse=True):
            text = re.sub(rf"\b{word}\b", " ", text)
            text = text.replace(
                word, " "
            )  # also strips it inside a concatenated domain
        return re.sub(r"\s+", "", text)

    @staticmethod
    def share_a_root(left: str, right: str, minimum: int = 5) -> bool:
        """True when the two names still share a distinctive chunk after cleanup."""
        if not left or not right:
            return True  # nothing distinctive left to disagree about
        if left in right or right in left:
            return True
        longest = 0
        for start in range(len(left)):
            for end in range(start + longest + 1, len(left) + 1):
                if left[start:end] in right:
                    longest = end - start
                else:
                    break
        return longest >= minimum


class Finding:
    """One rule outcome plus the evidence that produced it."""

    def __init__(
        self,
        key: str,
        category: str,
        points: int,
        title: str,
        status: str,
        detail: str,
        fatal: bool = False,
    ) -> None:
        self.key, self.category, self.points, self.title = key, category, points, title
        self.status, self.detail, self.fatal = status, detail, fatal

    @property
    def icon(self) -> str:
        return {
            Status.HIT: "🔴" if self.fatal else "🟠",
            Status.CLEAR: "🟢",
            Status.NA: "⚪",
        }[self.status]

    def as_dict(self) -> dict:
        return {
            "key": self.key,
            "categoria": self.category,
            "peso": self.points,
            "titulo": self.title,
            "status": self.status,
            "detalhe": self.detail,
            "fatal": self.fatal,
        }


def require_public_host(host: str) -> None:
    """SSRF guard: raise unless every address `host` resolves to is public.

    The scanner fetches attacker-named domains, so one pointing at a private,
    loopback, link-local or reserved address (the cloud metadata IP
    169.254.169.254 among them) must never be connected to. Best-effort: a
    fast-flux domain could still answer with an internal IP on the real
    connection (TOCTOU), but the scan never returns the fetched body to the
    caller, so the payoff of that race is low."""
    if not host:
        raise urllib.error.URLError("host vazio")
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError as exc:
        raise urllib.error.URLError(f"dns falhou para {host}: {exc}") from exc
    for ip in addresses:
        if not ipaddress.ip_address(ip).is_global:
            raise urllib.error.URLError(f"host nao publico: {host} -> {ip}")


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Re-checks the SSRF guard on every redirect hop, so a public URL cannot
    bounce the fetcher onto an internal address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require_public_host(urllib.parse.urlsplit(newurl).hostname or "")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Net:
    """Every outbound call the scan makes. Read-only by construction."""

    def __init__(self, timeout: int = settings.net_timeout) -> None:
        self.timeout = timeout
        # One cookie jar for the whole scan, so a warmed cart survives between
        # requests. Nothing is ever submitted, only navigated. The guarded
        # redirect handler enforces the SSRF check on each hop.
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            _GuardedRedirect(),
        )

    def http(self, url: str, headers: dict | None = None) -> tuple[int, dict, str, str]:
        require_public_host(urllib.parse.urlsplit(url).hostname or "")
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": settings.user_agent,
                "Accept-Encoding": "gzip",
                **(headers or {}),
            },
        )
        with self.opener.open(req, timeout=self.timeout) as resp:
            raw = resp.read(settings.body_limit)
            if resp.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            return (
                resp.status,
                dict(resp.headers),
                raw.decode("utf-8", "replace"),
                resp.geturl(),
            )

    def json(self, url: str) -> tuple[object, dict]:
        status, headers, body, _ = self.http(url)
        return json.loads(body), headers

    def dig(self, name: str, rrtype: str) -> list[str]:
        """One record type, in the same shape `dig +short` used to return: a
        list of value strings. An empty list means no record or a lookup that
        failed, which every caller already treats as "absent"."""
        if dns is None:
            return []
        try:
            answers = dns.resolver.resolve(name, rrtype, lifetime=self.timeout)
        except Exception:
            return []
        return [rdata.to_text() for rdata in answers]

    def reverse_dns(self, ip: str) -> str:
        """PTR of an address, or "" when there is none. Replaces `dig -x`."""
        if dns is None:
            return ""
        try:
            name = dns.reversename.from_address(ip)
            answers = dns.resolver.resolve(name, "PTR", lifetime=self.timeout)
        except Exception:
            return ""
        return answers[0].to_text() if answers else ""

    def whois(self, domain: str) -> str:
        """WHOIS over a raw port-43 socket, no external binary.

        Start at IANA, follow its `refer:` to the registry, then follow one
        registrar referral if the registry gives one. The socket path means the
        droplet needs no `whois` package, and the byte-level latin-1 fallback
        keeps registro.br (ISO-8859-1) readable, which a strict UTF-8 decode
        would have thrown away for every .br domain."""
        text = self._whois_query("whois.iana.org", domain)
        refer = re.search(r"^refer:\s*(\S+)", text, re.M | re.I)
        if not refer:
            return text
        registry = self._whois_query(refer.group(1), domain)
        registrar = re.search(
            r"(?:Registrar WHOIS Server|whois):\s*(\S+)", registry, re.I
        )
        if registrar and registrar.group(1).lower() != refer.group(1).lower():
            more = self._whois_query(registrar.group(1), domain)
            if more.strip():
                registry += "\n" + more
        return registry or text

    def _whois_query(self, server: str, query: str) -> str:
        try:
            with socket.create_connection((server, 43), timeout=self.timeout) as sock:
                sock.sendall((query + "\r\n").encode())
                chunks = []
                while True:
                    piece = sock.recv(4096)
                    if not piece:
                        break
                    chunks.append(piece)
            raw = b"".join(chunks)
        except OSError:
            return ""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1", "replace")

    def peer_certificate(self, host: str) -> dict | None:
        ctx = ssl.create_default_context()
        try:
            # URLError (from the SSRF guard) is an OSError subclass, so a private
            # host surfaces as "no certificate", like any failed handshake.
            require_public_host(host)
            with socket.create_connection((host, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    return tls.getpeercert()
        except (ssl.SSLError, socket.error, OSError):
            return None


class DomainFacts:
    """Everything observed about one domain. Collected once, queried by the rules."""

    def __init__(self, domain: str, net: Net | None = None) -> None:
        self.domain = (
            domain.strip()
            .lower()
            .removeprefix("http://")
            .removeprefix("https://")
            .strip("/")
        )
        self.net = net or Net()
        self.whois_text = ""
        self.a_records: list[str] = []
        self.ns_records: list[str] = []
        self.mx_records: list[str] = []
        self.txt_records: list[str] = []
        self.ptr = ""
        self.cert: dict | None = None
        self.cert_error = ""
        self.ct_entries: list[dict] = []
        self.home_status = 0
        self.home_headers: dict = {}
        self.home_html = ""
        self.home_url = ""
        self.home_error = ""
        self.robots = ""
        self.favicon_sha256 = ""
        self.wp_users: list | None = None
        self.wp_pages: list | None = None
        self.wp_media_recent: list | None = None
        self.wp_media_oldest: list | None = None
        self.wp_media_total = 0
        self.wc_products_total = 0
        self.wc_products: list | None = None
        self.wc_payment_methods: list | None = None
        self.checkout_html = ""
        self.cart_warmed = False
        self.cnpjs: list[Cnpj] = []
        self.cnpj_record: dict | None = None
        self.wayback_first: str | None = None  # None = nao consultado
        self.creds = Credentials()
        self.data = LocalData()
        self.urlscan: dict | None = None
        self.safebrowsing: list | None = None
        self.virustotal: dict | None = None
        self.virustotal_created: dt.datetime | None = None

    # -- collection -------------------------------------------------------

    # Measured on a real scan: wayback 11.2s, WP/Woo REST 4.7s, whois 1.8s.
    # The fast profile drops the two slowest probes, which are also the two the
    # proxy path can live without until the deep scan lands.
    SLOW_PROBES = ("wayback", "ct")

    def collect(self, profile: str = "deep") -> "DomainFacts":
        jobs = {
            "whois": self._load_whois,
            "dns": self._load_dns,
            "tls": self._load_tls,
            "ct": self._load_ct,
            "http": self._load_http,
            "wayback": self._load_wayback,
            "urlscan": self._load_urlscan,
            "safebrowsing": self._load_safebrowsing,
            "virustotal": self._load_virustotal,
        }
        if profile == "fast":
            jobs = {
                name: fn for name, fn in jobs.items() if name not in self.SLOW_PROBES
            }
        # The catalog probes only need the page fetch, which lands in under a
        # second, but they used to wait for the whole barrier: on a real scan
        # that meant idling 23 s behind Wayback before starting 12 s of work.
        # They now start the moment their one dependency is satisfied.
        fetch_page = jobs.pop("http")
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs) + 2) as pool:
            page = pool.submit(fetch_page)
            futures = [page, pool.submit(self._load_dependents, page, profile)]
            futures += [pool.submit(fn) for fn in jobs.values()]
            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except Exception:  # a dead probe must not abort the scan
                    pass
        return self

    def _load_dependents(self, page: concurrent.futures.Future, profile: str) -> None:
        page.result()
        if profile != "fast":
            self._load_cms()
            self._load_commerce()
        self._load_cnpj()

    def _load_whois(self) -> None:
        # net.whois already walks IANA -> registry -> registrar, so the fact
        # collector just stores the text the rules parse.
        self.whois_text = self.net.whois(self.domain)

    def _load_dns(self) -> None:
        # Four independent lookups that used to run one after the other, 5.4 s
        # of pure waiting. Only the reverse lookup has a real dependency.
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            records = dict(
                zip(
                    ("A", "NS", "MX", "TXT"),
                    pool.map(
                        lambda kind: self.net.dig(self.domain, kind),
                        ("A", "NS", "MX", "TXT"),
                    ),
                )
            )
        self.a_records = records["A"]
        self.ns_records = records["NS"]
        self.mx_records = records["MX"]
        self.txt_records = records["TXT"]
        if self.a_records:
            self.ptr = self.net.reverse_dns(self.a_records[0])

    def _load_tls(self) -> None:
        self.cert = self.net.peer_certificate(self.domain)
        if self.cert is None:
            self.cert_error = "handshake ou validacao falhou"

    def _load_ct(self) -> None:
        # crt.sh swings between under a second and over half a minute. It once
        # got 60 s and two tries for that reason, and then became the longest
        # thing in the scan. Like Wayback it feeds a single rule about age, a
        # fact three other sources already cover, so it gives up early instead.
        try:
            data, _ = Net(settings.crtsh_timeout).json(
                f"https://crt.sh/?q={self.domain}&output=json"
            )
            self.ct_entries = data if isinstance(data, list) else []
        except Exception:
            self.ct_entries = []

    def _load_http(self) -> None:
        for scheme in ("https", "http"):
            try:
                status, headers, body, final = self.net.http(
                    f"{scheme}://{self.domain}/"
                )
                self.home_status, self.home_headers = status, headers
                self.home_html, self.home_url = body, final
                break
            except Exception as exc:
                self.home_error = f"{type(exc).__name__}: {exc}"
        try:
            _, _, self.robots, _ = self.net.http(f"https://{self.domain}/robots.txt")
        except Exception:
            self.robots = ""
        try:
            request = urllib.request.Request(
                f"https://{self.domain}/favicon.ico",
                headers={"User-Agent": settings.user_agent},
            )
            with urllib.request.urlopen(request, timeout=self.net.timeout) as response:
                icon = response.read(200_000)
            # An empty or placeholder body hashes to the same value everywhere,
            # which would link every faviconless site to every other one.
            if len(icon) >= settings.favicon_min_bytes:
                self.favicon_sha256 = hashlib.sha256(icon).hexdigest()
        except Exception:
            self.favicon_sha256 = ""

    def _load_wayback(self) -> None:
        # Capped hard: this feeds one 4-point rule, while the same fact (how old
        # the domain is) already comes from WHOIS, VirusTotal and CT. Measured at
        # 23 s on a live scan, it was the single longest thing in the whole run.
        # Its own Net, never self.net: the other probes are running on that one
        # right now and lowering its timeout under them would be a race.
        impatient = Net(settings.wayback_timeout)
        try:
            data, _ = impatient.json(
                "https://web.archive.org/cdx/search/cdx?"
                f"url={self.domain}&output=json&limit=1&fl=timestamp&filter=statuscode:200"
            )
            # "" means asked and found nothing, which is a real signal. Failing
            # to ask must stay None: a timeout is not evidence that a domain has
            # no history, and reading it that way accused a site from 2002.
            self.wayback_first = (
                data[1][0] if isinstance(data, list) and len(data) > 1 else ""
            )
        except Exception:
            self.wayback_first = None

    def _load_urlscan(self) -> None:
        # The search endpoint is public; a key only raises the rate limit.
        key = self.creds.get("URLSCAN_API_KEY")
        headers = {"API-Key": key} if key else None
        try:
            status, _, body, _ = self.net.http(
                f"https://urlscan.io/api/v1/search/?q=domain%3A{self.domain}&size=20",
                headers=headers,
            )
            self.urlscan = json.loads(body) if status == 200 else None
        except Exception:
            self.urlscan = None

    def _load_safebrowsing(self) -> None:
        key = self.creds.get("GOOGLE_SAFE_BROWSING_KEY", "SAFE_BROWSING_API_KEY")
        if not key:
            return
        payload = json.dumps(
            {
                "client": {"clientId": "fraudscan", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [
                        {"url": f"http://{self.domain}/"},
                        {"url": f"https://{self.domain}/"},
                    ],
                },
            }
        ).encode()
        req = urllib.request.Request(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.net.timeout) as resp:
                self.safebrowsing = json.loads(resp.read().decode()).get("matches", [])
        except Exception:
            self.safebrowsing = None

    def _load_virustotal(self) -> None:
        key = self.creds.get("VIRUSTOTAL_API_KEY", "VT_API_KEY")
        if not key:
            return
        try:
            status, _, body, _ = self.net.http(
                f"https://www.virustotal.com/api/v3/domains/{self.domain}",
                headers={"x-apikey": key},
            )
            if status == 200:
                attributes = json.loads(body).get("data", {}).get("attributes", {})
                self.virustotal = attributes.get("last_analysis_stats")
                stamp = attributes.get("creation_date")
                if stamp:
                    self.virustotal_created = dt.datetime.fromtimestamp(
                        stamp, dt.timezone.utc
                    )
        except Exception:
            self.virustotal = None

    # Four independent reads of the same site. Fired together they cost the
    # slowest one instead of the sum, but the fan-out stays narrow on purpose:
    # a burst of connections to a stranger's shop reads as a scan and gets
    # rate-limited, which would cost far more than the seconds it saves.
    PER_HOST_CONCURRENCY = 4

    def _fetch_many(self, urls: dict[str, str]) -> dict[str, tuple | None]:
        def one(item):
            label, url = item
            try:
                return label, self.net.json(url)
            except Exception:
                return label, None

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(self.PER_HOST_CONCURRENCY, max(1, len(urls)))
        ) as pool:
            return dict(pool.map(one, urls.items()))

    def _load_cms(self) -> None:
        if not self.is_wordpress:
            return
        base = f"https://{self.domain}/wp-json/wp/v2"
        answers = self._fetch_many(
            {
                "wp_users": f"{base}/users?per_page=5&_fields=slug,name",
                "wp_pages": f"{base}/pages?per_page=100&_fields=slug,date",
                "wp_media_oldest": f"{base}/media?per_page=10&orderby=date&order=asc&_fields=date,source_url",
                "wp_media_recent": f"{base}/media?per_page=100&orderby=date&order=desc&_fields=date,source_url",
            }
        )
        for attr in ("wp_users", "wp_pages", "wp_media_oldest"):
            answer = answers.get(attr)
            setattr(
                self,
                attr,
                answer[0] if answer and isinstance(answer[0], list) else None,
            )
        recent = answers.get("wp_media_recent")
        if recent:
            data, headers = recent
            self.wp_media_recent = data if isinstance(data, list) else None
            self.wp_media_total = int(headers.get("X-WP-Total") or 0)

    def _load_commerce(self) -> None:
        if not self.is_woocommerce:
            return
        try:
            data, headers = self.net.json(
                f"https://{self.domain}/wp-json/wc/store/v1/products?per_page=20"
            )
            self.wc_products = data if isinstance(data, list) else None
            self.wc_products_total = int(headers.get("X-WP-Total") or 0)
        except Exception:
            pass
        # An empty cart renders an empty checkout, which hides the payment step.
        # Warming the cart with one product is what makes the gateway visible.
        self._warm_cart()
        # Everything below reads the warmed cart, so it all depends on the step
        # above but not on each other: four checkout paths and the cart itself
        # go out together.
        paths = ("/finalizar-compra/", "/checkout/", "/carrinho/", "/cart/")

        def page(path: str) -> str:
            try:
                return self.net.http(f"https://{self.domain}{path}")[2]
            except Exception:
                return ""

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.PER_HOST_CONCURRENCY
        ) as pool:
            cart = pool.submit(
                self.net.json, f"https://{self.domain}/wp-json/wc/store/v1/cart"
            )
            bodies = list(pool.map(page, paths))
        try:
            data, _ = cart.result()
            if isinstance(data, dict):
                self.wc_payment_methods = data.get("payment_methods")
        except Exception:
            pass
        self.checkout_html = max(bodies, key=len, default="")

    def _warm_cart(self) -> None:
        for product in (self.wc_products or [])[:3]:
            product_id = product.get("id")
            if not product_id or product.get("type") not in (None, "simple"):
                continue
            try:
                self.net.http(f"https://{self.domain}/?add-to-cart={product_id}")
                self.cart_warmed = True
                return
            except Exception:
                continue

    def _load_cnpj(self) -> None:
        found, seen = [], set()
        for raw in re.findall(
            r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}", self.home_html + self.checkout_html
        ):
            cnpj = Cnpj(raw)
            if cnpj.digits not in seen:
                seen.add(cnpj.digits)
                found.append(cnpj)
        self.cnpjs = found
        valid = next((c for c in found if c.is_valid), None)
        if valid:
            try:
                data, _ = self.net.json(f"https://minhareceita.org/{valid.digits}")
                self.cnpj_record = data if isinstance(data, dict) else None
            except Exception:
                self.cnpj_record = None

    # -- derived views ----------------------------------------------------

    @property
    def all_html(self) -> str:
        return self.home_html + self.checkout_html

    @property
    def is_wordpress(self) -> bool:
        return "/wp-content/" in self.home_html or "wp-json" in str(self.home_headers)

    @property
    def is_woocommerce(self) -> bool:
        return "woocommerce" in self.home_html.lower()

    @property
    def looks_like_shop(self) -> bool:
        text = self.home_html.lower()
        signals = (
            "adicionar ao carrinho",
            "add to cart",
            "carrinho",
            "checkout",
            "finalizar compra",
            "comprar agora",
            "woocommerce",
            "shopify",
            "vtex",
            "r$",
            "parcelas",
            "frete",
        )
        return sum(s in text for s in signals) >= 3

    @property
    def whois_created(self) -> dt.datetime | None:
        patterns = (
            r"Creation Date:\s*(\S+)",
            r"created:\s*(\d{8})",
            r"Registered on:\s*(\S+)",
            r"Creation date:\s*(\S+)",
        )
        for pattern in patterns:
            match = re.search(pattern, self.whois_text, re.I)
            if match:
                parsed = self._parse_date(match.group(1))
                if parsed:
                    return parsed
        return None

    @property
    def created_at(self) -> dt.datetime | None:
        # Many ccTLDs and privacy-protected records hide the date; VirusTotal
        # keeps its own, which is a second independent source for the same fact.
        return self.whois_created or self.virustotal_created

    @property
    def created_source(self) -> str:
        return "WHOIS" if self.whois_created else "VirusTotal"

    @property
    def expires_at(self) -> dt.datetime | None:
        for pattern in (
            r"Registry Expiry Date:\s*(\S+)",
            r"Expiration Date:\s*(\S+)",
            r"expires:\s*(\d{8})",
        ):
            match = re.search(pattern, self.whois_text, re.I)
            if match:
                parsed = self._parse_date(match.group(1))
                if parsed:
                    return parsed
        return None

    @property
    def registrar(self) -> str:
        match = re.search(r"Registrar:\s*(.+)", self.whois_text)
        return match.group(1).strip() if match else ""

    @property
    def age_days(self) -> int | None:
        created = self.created_at
        return (dt.datetime.now(dt.timezone.utc) - created).days if created else None

    @property
    def cert_not_before(self) -> dt.datetime | None:
        if not self.cert or "notBefore" not in self.cert:
            return None
        try:
            stamp = ssl.cert_time_to_seconds(self.cert["notBefore"])
            return dt.datetime.fromtimestamp(stamp, dt.timezone.utc)
        except (ValueError, TypeError):
            return None

    @property
    def fingerprints(self) -> list[tuple[str, str]]:
        """Traits that survive a domain change, because the operator reuses the
        machinery: the same checkout account, the same admin mailbox, the same
        CNPJ pasted from the same page. A new domain wearing any of these is the
        same shop with a new sign."""
        found: list[tuple[str, str]] = []
        blob = self.all_html
        for label, pattern in (
            ("checkout_store_id", r'id_store["\']?\s*[:=]\s*["\']([0-9a-f-]{16,})'),
            (
                "checkout_host",
                r"https?://([a-z0-9.\-]*(?:checkout|pagamento|pay)[a-z0-9.\-]*)/",
            ),
            ("analytics", r"\b(G-[A-Z0-9]{6,}|GTM-[A-Z0-9]{4,}|UA-\d{4,}-\d)\b"),
        ):
            for value in dict.fromkeys(re.findall(pattern, blob, re.I)):
                if self.domain not in str(value):
                    found.append((label, str(value).lower()))
        for user in self.wp_users or []:
            slug = user.get("slug", "")
            if slug:
                found.append(("cms_admin", slug.lower()))
        for cnpj in self.cnpjs:
            found.append(("cnpj", cnpj.digits))
        if self.favicon_sha256:
            found.append(("favicon", self.favicon_sha256))
        return found

    @property
    def external_script_hosts(self) -> list[str]:
        # Both plain <script src> and the JS-injected form (el.src = '...'),
        # which is how injected checkout hijackers are usually loaded.
        hosts = set(
            re.findall(r'src\s*=\s*["\']https?://([a-z0-9.\-]+)', self.all_html, re.I)
        )
        hosts |= set(
            re.findall(
                r'["\']https?://([a-z0-9.\-]+)[^"\']*\.js["\']', self.all_html, re.I
            )
        )
        return sorted(h for h in hosts if not h.endswith(self.domain))

    @staticmethod
    def _parse_date(raw: str) -> dt.datetime | None:
        raw = raw.strip().rstrip(",")
        for fmt in (
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d",
            "%Y%m%d",
            "%d-%b-%Y",
            "%d.%m.%Y",
            "%Y.%m.%d",
        ):
            try:
                parsed = dt.datetime.strptime(raw, fmt)
                return (
                    parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
                )
            except ValueError:
                continue
        return None


class ReputationRules:
    """Checks that consult cached public lists and external reputation APIs."""

    def check_irmao_de_golpe(self):
        pairs = self.f.fingerprints
        if not pairs:
            return Status.NA, "nenhum rastro extraido desta pagina"
        siblings = self.f.data.store.fraud_siblings(pairs, exclude=self.f.domain)
        if siblings:
            domain, kind, value, score = siblings[0]
            return (
                Status.HIT,
                f"mesmo {kind} ({value[:32]}) que {domain}, ja pontuado {score}",
            )
        return Status.CLEAR, f"{len(pairs)} rastros, nenhum batendo com golpe conhecido"

    def check_blocklist_phishing(self):
        listed = self.f.data.contains(LocalData.PHISH, self.f.domain)
        if listed is None:
            return Status.NA, "lista ausente (rode: fraudscan --update)"
        if listed:
            return Status.HIT, "dominio consta em OpenPhish/URLhaus"
        # A blocklist only ever proves guilt. Absence is not innocence: these
        # feeds carry what was already reported, and a fresh scam never is.
        return (
            Status.NA,
            "ausente dos feeds (nao prova nada: feeds so listam o ja denunciado)",
        )

    def check_safe_browsing(self):
        matches = self.f.safebrowsing
        if matches is None:
            return Status.NA, "sem GOOGLE_SAFE_BROWSING_KEY configurada"
        if matches:
            kinds = {m.get("threatType") for m in matches}
            return Status.HIT, f"sinalizado pelo Google: {', '.join(sorted(kinds))}"
        return Status.CLEAR, "limpo no Safe Browsing"

    def check_virustotal(self):
        stats = self.f.virustotal
        if not stats:
            return Status.NA, "sem VIRUSTOTAL_API_KEY configurada"
        bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        if bad >= 2:
            return Status.HIT, f"{bad} engines sinalizam o dominio"
        return Status.CLEAR, f"{bad} engines sinalizam o dominio"

    def check_nrd_recente(self):
        listed = self.f.data.contains(LocalData.NRD, self.f.domain)
        if listed is None:
            return Status.NA, "lista ausente (rode: fraudscan --update)"
        if listed:
            return Status.HIT, "registrado dentro da janela recente da lista NRD"
        # The free NRD feed is a subset (it missed a domain registered 2 days
        # earlier in testing), so absence carries no information either way.
        return (
            Status.NA,
            "fora da lista NRD, que e parcial e nao serve como prova de idade",
        )

    def check_tranco_ranking(self):
        if not self.f.data.has_source(LocalData.TRANCO):
            return Status.NA, "lista ausente (rode: fraudscan --update)"
        rank = self.f.data.rank(self.f.domain)
        if rank:
            return Status.CLEAR, f"posicao {rank:,} no Tranco top 1M"
        if not self.f.looks_like_shop:
            return Status.NA, "fora do top 1M, mas nao parece loja"
        return Status.HIT, "loja fora do top 1M de dominios mais acessados"

    def check_urlscan_historico(self):
        data = self.f.urlscan
        if not isinstance(data, dict):
            return Status.NA, "urlscan.io indisponivel"
        results = data.get("results", [])
        malicious = [
            r
            for r in results
            if (r.get("verdicts") or {}).get("overall", {}).get("malicious")
        ]
        if malicious:
            return (
                Status.HIT,
                f"{len(malicious)} de {len(results)} scans com veredito malicioso",
            )
        if not results:
            return (
                Status.HIT,
                "nunca foi escaneado por ninguem (dominio sem historico publico)",
            )
        oldest = min(
            (r.get("task", {}).get("time", "") for r in results if r.get("task")),
            default="",
        )
        first_seen = DomainFacts._parse_date(oldest[:10]) if oldest else None
        if first_seen and (dt.datetime.now(dt.timezone.utc) - first_seen).days < 60:
            return Status.HIT, f"{len(results)} scans, nenhum anterior a {oldest[:10]}"
        return (
            Status.CLEAR,
            f"{len(results)} scans, mais antigo em {oldest[:10] or 'desconhecido'}",
        )


class Rules(ReputationRules):
    """The rule set. Each check reads DomainFacts and returns (status, detail)."""

    # key, category, points, title, fatal
    REGISTRY = [
        ("idade_dominio", "idade", 10, "Idade do dominio", True),
        ("registro_1ano", "idade", 3, "Registro pago pelo minimo (1 ano)", False),
        ("whois_privado", "idade", 2, "Dono escondido no WHOIS", False),
        ("wayback", "idade", 4, "Historico no Wayback Machine", False),
        ("marca_mais_sufixo", "idade", 4, "Nome imita marca com sufixo", False),
        ("mx_ausente", "dns", 5, "Dominio nao recebe e-mail (sem MX)", False),
        ("spf_ausente", "dns", 2, "Sem SPF/DMARC", False),
        ("ns_compartilhado", "dns", 2, "Nameservers de hospedagem barata", False),
        (
            "subdominio_pagamento",
            "dns",
            4,
            "Subdominio de pagamento em host gratuito",
            False,
        ),
        ("cert_novo", "tls", 6, "Certificado emitido ha poucos dias", False),
        ("ct_historico", "tls", 5, "Historico de certificados (CT)", False),
        ("cert_invalido", "tls", 6, "Certificado invalido ou ausente", True),
        (
            "hospedagem_compartilhada",
            "infra",
            5,
            "Hospedagem compartilhada barata",
            False,
        ),
        ("sem_cdn", "infra", 3, "Sem CDN/WAF na frente", False),
        ("headers_seguranca", "infra", 2, "CSP inexistente ou decorativa", False),
        (
            "wp_users_expostos",
            "plataforma",
            4,
            "REST API expondo o dono do site",
            False,
        ),
        ("conteudo_demo", "plataforma", 5, "Conteudo demo do tema esquecido", False),
        (
            "site_montado_recente",
            "plataforma",
            6,
            "Paginas/midia criadas ha poucos dias",
            False,
        ),
        ("sem_analytics", "plataforma", 3, "Nenhum pixel de rastreamento", False),
        (
            "script_host_gratuito",
            "plataforma",
            5,
            "Script de terceiro em host gratuito",
            False,
        ),
        ("endpoint_sandbox", "plataforma", 5, "Endpoint de sandbox em producao", True),
        ("cnpj_ausente", "identidade", 5, "Nenhum CNPJ publicado", False),
        ("cnpj_invalido", "identidade", 8, "CNPJ matematicamente invalido", True),
        ("cnpj_inativo", "identidade", 8, "CNPJ baixado/inapto na Receita", True),
        (
            "cnpj_marca_diferente",
            "identidade",
            8,
            "Razao social nao bate com o dominio",
            False,
        ),
        ("cnpj_recente", "identidade", 4, "CNPJ aberto ha pouco tempo", False),
        (
            "cnpj_capital_baixo",
            "identidade",
            4,
            "Capital social incompativel com o discurso",
            False,
        ),
        (
            "telefone_invalido",
            "identidade",
            6,
            "Telefone fora do plano de numeracao",
            False,
        ),
        (
            "catalogo_no_mesmo_dia",
            "catalogo",
            6,
            "Catalogo inteiro importado no mesmo dia",
            False,
        ),
        ("estoque_total", "catalogo", 3, "Tudo em estoque, sempre", False),
        (
            "desconto_falso",
            "catalogo",
            3,
            "Desconto anunciado sem preco de referencia",
            False,
        ),
        ("sem_gateway", "pagamento", 8, "Nenhum gateway de pagamento instalado", True),
        ("so_pix", "pagamento", 10, "Checkout aceita apenas PIX", True),
        ("checkout_externo", "pagamento", 4, "Checkout sai do dominio", False),
        (
            "promessa_vs_realidade",
            "pagamento",
            6,
            "Site promete meios que o checkout nao aceita",
            True,
        ),
        ("urgencia", "pagamento", 2, "Contador de urgencia no checkout", False),
        (
            "irmao_de_golpe",
            "reputacao",
            9,
            "Compartilha rastro com golpe ja confirmado",
            True,
        ),
        ("blocklist_phishing", "reputacao", 8, "Listado em feed de phishing", True),
        ("safe_browsing", "reputacao", 8, "Google Safe Browsing", True),
        ("virustotal", "reputacao", 5, "VirusTotal", False),
        (
            "nrd_recente",
            "reputacao",
            5,
            "Consta na lista de dominios recem-registrados",
            False,
        ),
        ("tranco_ranking", "reputacao", 3, "Popularidade (Tranco top 1M)", False),
        ("urlscan_historico", "reputacao", 4, "Historico no urlscan.io", False),
    ]

    FREE_HOSTS = (
        "netlify.app",
        "netlify.com",
        "vercel.app",
        "vercel-dns",
        "railway.app",
        "up.railway.app",
        "repl.co",
        "pages.dev",
        "onrender.com",
        "glitch.me",
        "herokuapp.com",
        "web.app",
        "firebaseapp.com",
        "surge.sh",
        "fly.dev",
    )

    SHARED_HOST_MARKERS = (
        "dreamhostps.com",
        "hostgator",
        "locaweb",
        "kinghost",
        "uni5.net",
        "webhostbox",
        "bluehost",
        "namecheaphosting",
        "hostinger",
        "siteground",
        "a2hosting",
        "godaddy.com",
        "secureserver.net",
    )

    CDN_MARKERS = (
        "cloudfront",
        "cloudflare",
        "akamai",
        "fastly",
        "vtex",
        "azureedge",
        "gcorelabs",
        "stackpath",
        "edgekey",
        "llnwd",
    )

    ANALYTICS_MARKERS = (
        "gtag(",
        "googletagmanager",
        "UA-",
        "G-",
        "fbq(",
        "gtm.js",
        "clarity.ms",
    )

    def __init__(self, facts: DomainFacts) -> None:
        self.f = facts

    def run(self) -> list[Finding]:
        findings = []
        for key, category, points, title, fatal in self.REGISTRY:
            try:
                status, detail = getattr(self, f"check_{key}")()
            except Exception as exc:
                status, detail = Status.NA, f"erro na checagem: {type(exc).__name__}"
            findings.append(
                Finding(key, category, points, title, status, detail, fatal)
            )
        return findings

    # -- idade ------------------------------------------------------------

    def check_idade_dominio(self):
        age = self.f.age_days
        if age is None:
            return Status.NA, "nem WHOIS nem VirusTotal retornaram data de criacao"
        stamp = f"{self.f.created_at.date()}, fonte {self.f.created_source}"
        if age < 90:
            return Status.HIT, f"criado ha {age} dias ({stamp})"
        if age < 365:
            return Status.HIT, f"criado ha {age} dias ({stamp}), ainda muito novo"
        return Status.CLEAR, f"criado ha {age} dias ({stamp})"

    def check_registro_1ano(self):
        created, expires = self.f.created_at, self.f.expires_at
        if not (created and expires):
            return Status.NA, "sem datas de registro/expiracao"
        years = (expires - created).days / 365.25
        if years <= 1.1:
            return Status.HIT, f"registrado por {years:.1f} ano (minimo possivel)"
        return Status.CLEAR, f"registrado por {years:.1f} anos"

    def check_whois_privado(self):
        if not self.f.whois_text:
            return Status.NA, "whois indisponivel"
        redacted = (
            "REDACTED FOR PRIVACY" in self.f.whois_text.upper()
            or "PRIVACY" in self.f.whois_text.upper()
        )
        if redacted and self.f.looks_like_shop:
            return Status.HIT, "loja com dono oculto no WHOIS"
        if redacted:
            return Status.CLEAR, "WHOIS privado (aceitavel fora de e-commerce)"
        return Status.CLEAR, "dono identificavel no WHOIS"

    def check_wayback(self):
        if self.f.wayback_first is None:
            return Status.NA, "archive.org nao respondeu a tempo"
        if not self.f.wayback_first:
            return Status.HIT, "nenhuma captura historica no archive.org"
        stamp = self.f.wayback_first[:8]
        try:
            first = dt.datetime.strptime(stamp, "%Y%m%d")
        except ValueError:
            return Status.NA, "timestamp ilegivel"
        age_days = (dt.datetime.now() - first).days
        if age_days < 180:
            return Status.HIT, f"primeira captura em {first.date()} ({age_days} dias)"
        return Status.CLEAR, f"primeira captura em {first.date()}"

    def check_marca_mais_sufixo(self):
        name = self.f.domain.split(".")[0]
        suffixes = (
            "shop",
            "store",
            "loja",
            "oficial",
            "official",
            "brasil",
            "br",
            "outlet",
            "promo",
            "ofertas",
            "online",
            "com",
            "sale",
        )
        for suffix in suffixes:
            if name.endswith(suffix) and len(name) > len(suffix) + 4:
                return Status.HIT, f"'{name}' = marca + sufixo '{suffix}'"
        return Status.CLEAR, f"'{name}' sem sufixo colado"

    # -- dns --------------------------------------------------------------

    def check_mx_ausente(self):
        if not self.f.mx_records:
            emails = re.findall(
                r"[\w.\-]+@" + re.escape(self.f.domain), self.f.all_html
            )
            extra = f", mas publica {emails[0]}" if emails else ""
            return Status.HIT, f"nenhum registro MX{extra}"
        return Status.CLEAR, f"MX: {', '.join(self.f.mx_records[:2])}"

    def check_spf_ausente(self):
        txt = " ".join(self.f.txt_records).lower()
        dmarc = self.f.net.dig(f"_dmarc.{self.f.domain}", "TXT")
        if "v=spf1" not in txt and not dmarc:
            return Status.HIT, "sem SPF e sem DMARC"
        return Status.CLEAR, f"spf={'v=spf1' in txt} dmarc={bool(dmarc)}"

    def check_ns_compartilhado(self):
        ns = " ".join(self.f.ns_records).lower()
        if not ns:
            return Status.NA, "sem NS"
        if any(marker in ns for marker in Rules.SHARED_HOST_MARKERS):
            return Status.HIT, f"NS: {self.f.ns_records[0]}"
        return Status.CLEAR, f"NS: {self.f.ns_records[0]}"

    def check_subdominio_pagamento(self):
        candidates = ("pagamento", "pay", "checkout", "seguro", "compra")
        for sub in candidates:
            cname = self.f.net.dig(f"{sub}.{self.f.domain}", "CNAME")
            if cname:
                target = cname[0].lower()
                if any(host in target for host in Rules.FREE_HOSTS):
                    return Status.HIT, f"{sub}.{self.f.domain} -> {target}"
                return Status.CLEAR, f"{sub}.{self.f.domain} -> {target}"
        return Status.NA, "sem subdominio de pagamento"

    # -- tls --------------------------------------------------------------

    def check_cert_novo(self):
        issued = self.f.cert_not_before
        if not issued:
            return Status.NA, "certificado nao lido"
        age = (dt.datetime.now(dt.timezone.utc) - issued).days
        if age < 30:
            return Status.HIT, f"emitido ha {age} dias ({issued.date()})"
        return Status.CLEAR, f"emitido ha {age} dias ({issued.date()})"

    def check_ct_historico(self):
        if not self.f.ct_entries:
            return Status.NA, "crt.sh indisponivel"
        dates = sorted(
            e.get("not_before", "") for e in self.f.ct_entries if e.get("not_before")
        )
        if not dates:
            return Status.NA, "sem datas no CT"
        first = dates[0][:10]
        try:
            age = (dt.datetime.now() - dt.datetime.strptime(first, "%Y-%m-%d")).days
        except ValueError:
            return Status.NA, "data CT ilegivel"
        if age < 120:
            return (
                Status.HIT,
                f"primeiro certificado ha {age} dias ({first}), {len(self.f.ct_entries)} entradas",
            )
        return (
            Status.CLEAR,
            f"primeiro certificado em {first}, {len(self.f.ct_entries)} entradas",
        )

    def check_cert_invalido(self):
        if self.f.cert is None:
            if self.f.home_status == 0:
                return Status.NA, "site fora do ar"
            return Status.HIT, self.f.cert_error or "sem certificado valido"
        return Status.CLEAR, "cadeia TLS valida"

    # -- infra ------------------------------------------------------------

    def check_hospedagem_compartilhada(self):
        ptr = self.f.ptr.lower()
        if not ptr:
            return Status.NA, "sem PTR"
        if any(marker in ptr for marker in Rules.SHARED_HOST_MARKERS):
            return Status.HIT, f"PTR {ptr}"
        return Status.CLEAR, f"PTR {ptr}"

    def check_sem_cdn(self):
        blob = (
            self.f.ptr
            + " "
            + " ".join(self.f.ns_records)
            + " "
            + str(self.f.home_headers)
        ).lower()
        if any(marker in blob for marker in Rules.CDN_MARKERS):
            return Status.CLEAR, "CDN/WAF detectado"
        if not self.f.looks_like_shop:
            return Status.NA, "nao parece loja, CDN nao e esperado"
        return Status.HIT, "loja servida direto da origem, sem CDN"

    def check_headers_seguranca(self):
        csp = self.f.home_headers.get("Content-Security-Policy", "")
        if not csp:
            return Status.HIT, "sem CSP"
        if "default-src *" in csp or "unsafe-inline" in csp and "unsafe-eval" in csp:
            return Status.HIT, "CSP permissiva (default-src * / unsafe-eval)"
        return Status.CLEAR, "CSP presente"

    # -- plataforma -------------------------------------------------------

    def check_wp_users_expostos(self):
        if not self.f.is_wordpress:
            return Status.NA, "nao e WordPress"
        if not self.f.wp_users:
            return Status.CLEAR, "REST de usuarios fechada"
        slugs = [u.get("slug", "") for u in self.f.wp_users]
        gmail = [s for s in slugs if "gmail-com" in s or "hotmail-com" in s]
        if gmail:
            return (
                Status.HIT,
                f"admin exposto: {gmail[0].replace('gmail-com', '@gmail.com')}",
            )
        return Status.HIT, f"usuarios expostos: {', '.join(slugs[:3])}"

    def check_conteudo_demo(self):
        if not self.f.wp_pages:
            return Status.NA, "sem paginas via REST"
        demo = {
            "about-us-3",
            "portfolio",
            "compare",
            "lista-de-desejo",
            "hello-world",
            "sample-page",
            "elementor",
            "home-2",
            "shop-2",
        }
        found = [p.get("slug") for p in self.f.wp_pages if p.get("slug") in demo]
        if found:
            return Status.HIT, f"paginas demo do tema: {', '.join(found[:4])}"
        return Status.CLEAR, "sem paginas demo"

    def check_site_montado_recente(self):
        media = self.f.wp_media_recent or []
        if not media:
            return Status.NA, "sem midia via REST"
        days = {m.get("date", "")[:10] for m in media if m.get("date")}
        if len(days) == 1:
            only = days.pop()
            return (
                Status.HIT,
                f"as {len(media)} midias mais recentes sao todas de {only}",
            )
        return Status.CLEAR, f"uploads espalhados em {len(days)} dias"

    def check_sem_analytics(self):
        if not self.f.home_html:
            return Status.NA, "sem HTML"
        if any(marker in self.f.home_html for marker in Rules.ANALYTICS_MARKERS):
            return Status.CLEAR, "possui rastreamento"
        if not self.f.looks_like_shop:
            return Status.NA, "nao parece loja"
        return Status.HIT, "loja sem GA4/GTM/Meta Pixel"

    def check_script_host_gratuito(self):
        hosts = [
            h
            for h in self.f.external_script_hosts
            if any(free in h for free in Rules.FREE_HOSTS)
        ]
        if hosts:
            return Status.HIT, f"scripts de {', '.join(hosts[:3])}"
        return Status.CLEAR, "sem script em host gratuito"

    def check_endpoint_sandbox(self):
        matches = re.findall(
            r"https?://[a-z0-9.\-]*(?:sandbox|homolog|staging|test)[a-z0-9.\-]*",
            self.f.all_html,
            re.I,
        )
        if matches:
            return Status.HIT, f"endpoint {matches[0]}"
        return Status.CLEAR, "sem endpoint de sandbox"

    # -- identidade -------------------------------------------------------

    def check_cnpj_ausente(self):
        if self.f.cnpjs:
            return Status.CLEAR, f"CNPJ publicado: {self.f.cnpjs[0]}"
        if not self.f.looks_like_shop:
            return Status.NA, "nao parece loja brasileira"
        return Status.HIT, "loja sem CNPJ visivel (infracao ao CDC)"

    def check_cnpj_invalido(self):
        if not self.f.cnpjs:
            return Status.NA, "sem CNPJ"
        invalid = [str(c) for c in self.f.cnpjs if not c.is_valid]
        if invalid:
            return Status.HIT, f"digitos verificadores errados: {invalid[0]}"
        return Status.CLEAR, "CNPJ com digitos validos"

    def check_cnpj_inativo(self):
        record = self.f.cnpj_record
        if not record:
            return Status.NA, "Receita nao consultada"
        situacao = (record.get("descricao_situacao_cadastral") or "").upper()
        if situacao and situacao != "ATIVA":
            return Status.HIT, f"situacao cadastral: {situacao}"
        return Status.CLEAR, f"situacao cadastral: {situacao or 'desconhecida'}"

    def check_cnpj_marca_diferente(self):
        record = self.f.cnpj_record
        if not record:
            return Status.NA, "Receita nao consultada"
        registered = (
            f"{record.get('razao_social') or ''} {record.get('nome_fantasia') or ''}"
        )
        if not registered.strip():
            return Status.NA, "razao social vazia"
        domain_core = BrandName(self.f.domain.split(".")[0]).core
        registered_core = BrandName(registered).core
        if BrandName.share_a_root(domain_core, registered_core):
            return Status.CLEAR, f"razao social coerente: {record.get('razao_social')}"
        return Status.HIT, (
            f"dominio '{self.f.domain.split('.')[0]}' vs razao social "
            f"'{record.get('razao_social')}' "
            f"(fantasia: {record.get('nome_fantasia') or '-'})"
        )

    def check_cnpj_recente(self):
        record = self.f.cnpj_record
        if not record or not record.get("data_inicio_atividade"):
            return Status.NA, "sem data de abertura"
        opened = DomainFacts._parse_date(record["data_inicio_atividade"])
        if not opened:
            return Status.NA, "data ilegivel"
        age = (dt.datetime.now(dt.timezone.utc) - opened).days
        if age < 365:
            return Status.HIT, f"CNPJ aberto ha {age} dias ({opened.date()})"
        return Status.CLEAR, f"CNPJ aberto ha {age // 365} anos"

    def check_cnpj_capital_baixo(self):
        record = self.f.cnpj_record
        if not record:
            return Status.NA, "Receita nao consultada"
        capital = float(record.get("capital_social") or 0)
        porte = record.get("porte", "")
        if capital < 50_000 and self.f.looks_like_shop:
            return Status.HIT, f"capital social R$ {capital:,.0f} ({porte})"
        return Status.CLEAR, f"capital social R$ {capital:,.0f} ({porte})"

    def check_telefone_invalido(self):
        raw_numbers = re.findall(r"\(\d{2}\)\s?\d{4,5}-?\d{4}", self.f.all_html)
        if not raw_numbers:
            return Status.NA, "nenhum telefone publicado"
        bad = [n for n in raw_numbers if not BrazilPhone(n).is_plausible]
        if bad:
            return Status.HIT, f"numero impossivel: {bad[0]}"
        record = self.f.cnpj_record or {}
        registered = re.sub(r"\D", "", str(record.get("ddd_telefone_1") or ""))
        published = {re.sub(r"\D", "", n) for n in raw_numbers}
        if registered and registered not in published:
            return (
                Status.HIT,
                f"site mostra {raw_numbers[0]}, Receita registra {registered}",
            )
        return Status.CLEAR, f"telefone plausivel: {raw_numbers[0]}"

    # -- catalogo ---------------------------------------------------------

    def check_catalogo_no_mesmo_dia(self):
        if not self.f.wp_media_total or not self.f.wp_media_recent:
            return Status.NA, "sem biblioteca de midia"
        days = {m.get("date", "")[:10] for m in self.f.wp_media_recent if m.get("date")}
        if len(days) == 1 and self.f.wp_media_total > 200:
            return (
                Status.HIT,
                f"{self.f.wp_media_total} arquivos, os 100 ultimos em {days.pop()}",
            )
        return (
            Status.CLEAR,
            f"{self.f.wp_media_total} arquivos em {len(days)} datas distintas",
        )

    def check_estoque_total(self):
        products = self.f.wc_products
        if not products:
            return Status.NA, "sem catalogo legivel"
        in_stock = sum(1 for p in products if p.get("is_in_stock"))
        if in_stock == len(products) and self.f.wc_products_total > 300:
            return (
                Status.HIT,
                f"{self.f.wc_products_total} produtos, 100% em estoque na amostra",
            )
        return Status.CLEAR, f"{in_stock}/{len(products)} em estoque na amostra"

    def check_desconto_falso(self):
        products = self.f.wc_products
        if not products:
            return Status.NA, "sem catalogo legivel"
        claims_discount = bool(
            re.search(r"\d{2}%\s*(off|de desconto)", self.f.home_html, re.I)
        )
        no_reference = all(
            p.get("prices", {}).get("price") == p.get("prices", {}).get("regular_price")
            for p in products
        )
        if claims_discount and no_reference:
            return (
                Status.HIT,
                "anuncia % de desconto mas nao ha preco 'de/por' no catalogo",
            )
        return Status.CLEAR, "precificacao coerente com o anunciado"

    # -- pagamento --------------------------------------------------------

    def check_sem_gateway(self):
        methods = self.f.wc_payment_methods
        if methods is None:
            return Status.NA, "Store API indisponivel"
        if not methods:
            return Status.HIT, "WooCommerce sem nenhum gateway registrado"
        return Status.CLEAR, f"gateways: {', '.join(str(m) for m in methods[:4])}"

    def check_so_pix(self):
        blob = self.f.checkout_html
        match = re.search(r'"availablePaymentMethods"\s*:\s*\[([^\]]*)\]', blob)
        if not match:
            match = re.search(
                r'availablePaymentMethods\\?"\s*:\s*\[([^\]]*)\]',
                blob.replace('\\"', '"'),
            )
        if match:
            methods = [
                m.strip(" \"'").upper() for m in match.group(1).split(",") if m.strip()
            ]
            if methods == ["PIX"]:
                return (
                    Status.HIT,
                    "checkout configurado com availablePaymentMethods: [PIX]",
                )
            return Status.CLEAR, f"meios aceitos: {', '.join(methods)}"
        if not blob:
            return Status.NA, "checkout nao acessivel sem carrinho"
        has_pix = "pix" in blob.lower()
        has_card = bool(
            re.search(
                r"cart[aã]o de cr[eé]dito|credit card|numero do cartao", blob, re.I
            )
        )
        if has_pix and not has_card:
            return Status.HIT, "checkout so menciona PIX"
        return Status.CLEAR, f"pix={has_pix} cartao={has_card}"

    def check_checkout_externo(self):
        blob = self.f.checkout_html or self.f.home_html
        own = {self.f.domain, f"www.{self.f.domain}"}
        urls = re.findall(
            r"https?://([a-z0-9.\-]+)/(?:pay|checkout|pagamento|finalizar)", blob, re.I
        )
        external = sorted({u for u in urls if u not in own})
        if external:
            host = external[0]
            cname = self.f.net.dig(host, "CNAME")
            hosted = f" (CNAME {cname[0]})" if cname else ""
            return Status.HIT, f"pagamento em {host}{hosted}"
        if re.search(r"checkout_direct_url|window\.location\s*=\s*checkout", blob):
            return Status.HIT, "checkout redirecionado por script de terceiro"
        return Status.CLEAR, "pagamento no proprio dominio"

    def check_promessa_vs_realidade(self):
        promised = set()
        for pattern, label in (
            (r"cart[aã]o de cr[eé]dito", "cartao"),
            (r"\bboleto\b", "boleto"),
            (r"cart[aã]o de d[eé]bito", "debito"),
        ):
            if re.search(pattern, self.f.home_html, re.I):
                promised.add(label)
        blob = self.f.checkout_html.replace('\\"', '"')
        match = re.search(r'"availablePaymentMethods"\s*:\s*\[([^\]]*)\]', blob)
        if not (promised and match):
            return Status.NA, "sem base para comparar promessa e checkout"
        methods = {
            m.strip(" \"'").upper() for m in match.group(1).split(",") if m.strip()
        }
        if methods == {"PIX"} and promised:
            return (
                Status.HIT,
                f"site promete {', '.join(sorted(promised))}, checkout aceita so PIX",
            )
        return (
            Status.CLEAR,
            f"promessa ({', '.join(sorted(promised))}) compativel com {methods}",
        )

    def check_urgencia(self):
        blob = self.f.checkout_html or self.f.home_html
        if re.search(
            r"oferta (expira|termina)|restam? \d+ unidades|voce tem \d+ ?:", blob, re.I
        ):
            return Status.HIT, "contador de urgencia/escassez no fluxo de compra"
        return Status.CLEAR, "sem contador de urgencia"


class Scorecard:
    """Weighted risk score. Categories without applicable checks are renormalized away."""

    BANDS = (
        (75, "FRAUDE PROVAVEL"),
        (50, "ALTO RISCO"),
        (25, "ATENCAO"),
        (0, "BAIXO RISCO"),
    )

    CATEGORIES = {
        "idade": ("Idade e historico", 20),
        "dns": ("DNS e e-mail", 7),
        "tls": ("Certificado e transparencia", 9),
        "infra": ("Hospedagem e infraestrutura", 6),
        "plataforma": ("Plataforma e codigo", 11),
        "identidade": ("Identidade legal (BR)", 13),
        "catalogo": ("Catalogo e conteudo", 4),
        "pagamento": ("Checkout e pagamento", 18),
        "reputacao": ("Reputacao externa", 12),
    }

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    @property
    def by_category(self) -> dict[str, dict]:
        result = {}
        for key, (label, weight) in Scorecard.CATEGORIES.items():
            items = [f for f in self.findings if f.category == key]
            scored = [f for f in items if f.status in (Status.HIT, Status.CLEAR)]
            denominator = sum(f.points for f in scored)
            numerator = sum(f.points for f in scored if f.status == Status.HIT)
            result[key] = {
                "label": label,
                "peso": weight,
                "risco": (numerator / denominator) if denominator else None,
                "cobertura": f"{len(scored)}/{len(items)}",
                "findings": items,
            }
        return result

    @property
    def score(self) -> float:
        cats = [c for c in self.by_category.values() if c["risco"] is not None]
        total_weight = sum(c["peso"] for c in cats)
        if not total_weight:
            return 0.0
        raw = sum(c["risco"] * c["peso"] for c in cats) / total_weight * 100
        return round(min(100.0, max(raw, self.floor)), 1)

    @property
    def floor(self) -> float:
        """Independent kill signals compound: one floors the score, several pin it high."""
        fatal_count = len(self.fatal_hits)
        if fatal_count >= 2:
            return 90.0
        return 75.0 if fatal_count == 1 else 0.0

    @property
    def fatal_hits(self) -> list[Finding]:
        return [f for f in self.findings if f.fatal and f.status == Status.HIT]

    @property
    def verdict(self) -> str:
        for threshold, label in self.BANDS:
            if self.score >= threshold:
                return label
        return "BAIXO RISCO"


class Report:
    """Renders a Scorecard for a terminal or as JSON."""

    MANUAL = [
        "Comparar precos com o catalogo oficial da marca (acima de 40% abaixo do mercado = isca).",
        "Confirmar o beneficiario antes de pagar: o app do banco mostra quem recebe o PIX.",
        "Conferir o endereco do CNPJ no Street View.",
        "Ligar para o telefone publicado.",
        "Checar licenca setorial obrigatoria (ANVISA/CRF para farmacia, BACEN para financeira).",
        "Ver se a marca real lista esse dominio como canal oficial.",
        "Buscar o dominio e o CNPJ no Reclame Aqui e no Google.",
        "Lembrar de como voce chegou ao site: anuncio, WhatsApp ou SMS aumenta muito o risco.",
    ]

    def __init__(self, domain: str, card: Scorecard) -> None:
        self.domain, self.card = domain, card

    def to_text(self) -> str:
        lines = [f"\n{'=' * 68}", f"FRAUDSCAN  {self.domain}", "=" * 68]
        for data in self.card.by_category.values():
            risco = (
                "sem dados" if data["risco"] is None else f"{data['risco'] * 100:5.1f}%"
            )
            lines.append(
                f"\n[{data['label']}]  peso {data['peso']}  risco {risco}"
                f"  ({data['cobertura']} checagens com dados)"
            )
            for finding in data["findings"]:
                lines.append(f"  {finding.icon} {finding.title}: {finding.detail}")
        lines.append(f"\n{'-' * 68}")
        lines.append(
            f"SCORE DE RISCO: {self.card.score}/100   ->   {self.card.verdict}"
        )
        if self.card.fatal_hits:
            lines.append("SINAIS FATAIS:")
            lines.extend(f"  🔴 {f.title}: {f.detail}" for f in self.card.fatal_hits)
        lines.append("-" * 68)
        lines.append("Checagens que so voce pode fazer:")
        lines.extend(f"  - {item}" for item in self.MANUAL)
        lines.append("")
        return "\n".join(lines)

    def to_json(self) -> str:
        return json.dumps(
            {
                "dominio": self.domain,
                "score": self.card.score,
                "veredito": self.card.verdict,
                "sinais_fatais": [f.key for f in self.card.fatal_hits],
                "categorias": {
                    key: {
                        "label": data["label"],
                        "peso": data["peso"],
                        "risco": data["risco"],
                        "cobertura": data["cobertura"],
                    }
                    for key, data in self.card.by_category.items()
                },
                "findings": [f.as_dict() for f in self.card.findings],
            },
            indent=2,
            ensure_ascii=False,
        )


class ExtensionBundle:
    """The files a browser extension loads so it can answer without any IPC.

    Exact set for the small blocklist (a few thousand entries, cheap and with no
    false positives) and a bloom filter for the million-entry allowlist, where
    an exact copy would cost 456 MB of RAM against 2.5 MB here.
    """

    DEFAULT_DIR = pathlib.Path(__file__).resolve().parent / "fraudscan-extension"

    def __init__(self, store: Store) -> None:
        self.store = store

    def write(self, directory: pathlib.Path, log=print) -> dict:
        directory.mkdir(parents=True, exist_ok=True)
        blocked = sorted(set(self.store.blocked_domains()))
        (directory / "blocklist.json").write_text(
            json.dumps(blocked, separators=(",", ":")), encoding="utf-8"
        )

        manifest = {
            "generated_at": int(time.time()),
            "blocklist": len(blocked),
            "filters": {},
        }
        # Only the allowlist ships. The full 1M list and the NRD corpus stay in
        # the daemon's SQLite: the extension never reads them, and shipping them
        # cost 2.5 MB to answer questions nobody asked it.
        names = list(self.store.names(LocalData.TRANCO, max_rank=settings.popular_rank))
        if names:
            bloom = Bloom.sized_for(len(names))
            for name in names:
                bloom.add(name)
            (directory / "allow.bloom").write_bytes(bytes(bloom.bits))
            manifest["filters"]["allow"] = {
                **bloom.meta,
                "count": len(names),
                "bytes": len(bloom.bits),
                "max_rank": settings.popular_rank,
            }
            log(
                f"  allow: top {settings.popular_rank:,} do Tranco, {len(names):,} dominios "
                f"-> {len(bloom.bits) / 1024:.0f} KB"
            )
        (directory / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        log(f"  blocklist: {len(blocked):,} dominios (exata, sem falso positivo)")
        return manifest

    def write_dns_blocklist(self, path: pathlib.Path, log=print) -> int:
        """Plain domain list, the format NextDNS, AdGuard and Pi-hole all accept.
        This is how the same corpus reaches the phones and the TV at home."""
        blocked = sorted(set(self.store.blocked_domains()))
        header = [
            f"# fraudscan, gerado em {dt.datetime.now().isoformat(timespec='seconds')}",
            f"# {len(blocked)} dominios com score >= 75 ou em feed de phishing",
        ]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(header + blocked) + "\n", encoding="utf-8")
        log(f"  {len(blocked):,} dominios -> {path}")
        return len(blocked)


def selftest() -> None:
    assert Cnpj("61.412.110/0001-55").is_valid
    assert Cnpj("49.559.695/0001-35").is_valid
    assert not Cnpj("11.111.111/1111-11").is_valid
    assert not Cnpj("61.412.110/0001-54").is_valid

    assert BrazilPhone("(11) 4872-8393").is_plausible
    assert BrazilPhone("(11) 96123-4567").is_plausible
    assert not BrazilPhone("(11) 6572-4391").is_plausible, "fixo de SP nao comeca com 6"
    assert not BrazilPhone("(00) 1234-5678").is_plausible

    # Real brand vs real register: the legit chain matches, the impostor does not.
    legit = BrandName("drogariasaopaulo").core
    legit_register = BrandName("DROGARIA SAO PAULO S.A.").core
    fake = BrandName("drogariasaopauloshop").core
    fake_register = BrandName("DROGARIA PHARMACY LTDA FARMA LETY").core
    assert BrandName.share_a_root(legit, legit_register), (legit, legit_register)
    assert not BrandName.share_a_root(fake, fake_register), (fake, fake_register)
    assert BrandName.share_a_root(
        BrandName("panvel").core, BrandName("PANVEL FARMACIAS SA").core
    )

    assert DomainFacts._parse_date("2026-08-04T12:50:44Z").year == 2026
    assert DomainFacts._parse_date("20250905").month == 9
    assert DomainFacts._parse_date("lixo") is None

    # Scoring: one Status.HIT worth 10 of 10 applicable points in a weight-22 category,
    # everything else Status.NA, so the whole score collapses onto that category.
    only = [
        Finding("x", "idade", 10, "t", Status.HIT, "d"),
        Finding("y", "dns", 5, "t", Status.NA, "d"),
    ]
    card = Scorecard(only)
    assert card.score == 100.0, card.score
    assert card.verdict == "FRAUDE PROVAVEL"

    half = [
        Finding("a", "idade", 10, "t", Status.HIT, "d"),
        Finding("b", "idade", 10, "t", Status.CLEAR, "d"),
    ]
    assert Scorecard(half).score == 50.0

    # A fatal hit floors the score even when everything else is clean,
    # and a second independent kill signal pins it higher still.
    mostly_clean = [
        Finding("a", "idade", 10, "t", Status.CLEAR, "d"),
        Finding("b", "pagamento", 1, "t", Status.HIT, "d", fatal=True),
        Finding("c", "pagamento", 99, "t", Status.CLEAR, "d"),
    ]
    assert Scorecard(mostly_clean).score == 75.0
    two_fatal = mostly_clean + [
        Finding("d", "identidade", 1, "t", Status.HIT, "d", fatal=True)
    ]
    assert Scorecard(two_fatal).score == 90.0
    assert Scorecard([Finding("a", "idade", 10, "t", Status.CLEAR, "d")]).score == 0.0

    assert Scorecard([Finding("a", "idade", 1, "t", Status.NA, "d")]).score == 0.0

    # A probe that could not run must never look like a finding. Capping the
    # Wayback timeout once turned "archive.org did not answer" into "this domain
    # has no history", which accused a site registered in 2002.
    quiet = DomainFacts("exemplo.com")
    quiet.wayback_first = None
    assert (
        Rules(quiet).check_wayback()[0] == Status.NA
    ), "timeout tem que virar 'sem dados'"
    quiet.wayback_first = ""
    assert (
        Rules(quiet).check_wayback()[0] == Status.HIT
    ), "sem capturas continua sendo sinal"

    # Cached-list lookups: absent file must read as "no data", never as "clean".
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        data = LocalData(pathlib.Path(tmp))
        assert data.contains(LocalData.NRD, "x.com") is None
        assert data.rank("x.com") is None
        data.store.replace_kind(
            LocalData.TRANCO, [("google.com", 1), ("loja-teste.com", 874321)]
        )
        data.store.replace_kind(
            LocalData.NRD, [("golpe-novo.com", None), ("outro.com", None)]
        )
        assert data.rank("google.com") == 1
        assert data.rank("loja-teste.com") == 874321
        assert data.rank("ausente.com") is None
        assert data.contains(LocalData.NRD, "golpe-novo.com") is True
        assert data.contains(LocalData.NRD, "google.com") is False

        # Verdict cache: a fraud verdict must outlive a clean one, and an
        # expired row must read as absent instead of as an approval.
        store = data.store
        card = Scorecard(
            [Finding("so_pix", "pagamento", 10, "t", Status.HIT, "d", fatal=True)]
        )
        store.put_verdict("golpe.com", card)
        cached = store.get_verdict("golpe.com")
        assert cached["score"] == card.score and cached["fatal"] == ["so_pix"]
        assert store.get_verdict("nunca-visto.com") is None
        # A fast triage must never erase the deep verdict that carries the proof.
        weak = Scorecard(
            [Finding("idade_dominio", "idade", 10, "t", Status.HIT, "d", fatal=True)]
        )
        assert store.put_verdict("golpe.com", weak, "fast") is False
        assert store.get_verdict("golpe.com")["fatal"] == ["so_pix"]
        assert store.put_verdict("golpe.com", weak, "deep") is True

        store.con.execute(
            "UPDATE verdicts SET expires_at=? WHERE domain=?",
            (int(time.time()) - 1, "golpe.com"),
        )
        assert store.get_verdict("golpe.com") is None, "veredito vencido nao pode valer"

        # Fingerprint corpus: a domain sharing a trait with a confirmed fraud is
        # found, and one sharing it with a clean domain is not.
        store.put_verdict("golpe.com", card)
        store.save_fingerprints(
            "golpe.com", [("cms_admin", "lojax-gmail-com"), ("cnpj", "49559695000135")]
        )
        store.save_fingerprints("limpo.com", [("analytics", "G-ABC123")])
        hits = store.fraud_siblings(
            [("cms_admin", "lojax-gmail-com")], exclude="novo.com"
        )
        assert hits and hits[0][0] == "golpe.com", hits
        assert not store.fraud_siblings([("analytics", "G-ABC123")], exclude="novo.com")
        assert not store.fraud_siblings(
            [("cms_admin", "lojax-gmail-com")], exclude="golpe.com"
        ), "um dominio nao pode ser irmao de si mesmo"

        # Bloom: no false negatives ever, and the false-positive rate stays
        # near what the sizing promised.
        names = [f"dominio-{i}.com" for i in range(5000)]
        bloom = Bloom.sized_for(len(names), 0.01)
        for name in names:
            bloom.add(name)
        assert all(name in bloom for name in names), "bloom nao pode ter falso negativo"
        strangers = [f"outro-{i}.net" for i in range(5000)]
        rate = sum(s in bloom for s in strangers) / len(strangers)
        assert rate < 0.03, f"falso positivo alto demais: {rate:.3f}"
        assert bloom.m / 8 / 1e6 < 0.02, "bloom de 5k dominios deveria caber em KB"

    registered = {key for key, *_ in Rules.REGISTRY}
    implemented = {
        name[len("check_") :] for name in dir(Rules) if name.startswith("check_")
    }
    assert registered == implemented, registered ^ implemented
    assert {c for _, c, *_ in Rules.REGISTRY} <= set(Scorecard.CATEGORIES)
    assert sum(weight for _, weight in Scorecard.CATEGORIES.values()) == 100

    print(
        f"selftest ok: {len(Rules.REGISTRY)} regras, {len(Scorecard.CATEGORIES)} categorias"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan passivo de risco de fraude em um dominio"
    )
    parser.add_argument("dominio", nargs="?", help="ex: drogariasaopauloshop.com")
    parser.add_argument("--json", action="store_true", help="saida em JSON")
    parser.add_argument(
        "--selftest", action="store_true", help="roda as asserts internas"
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="baixa/atualiza as listas publicas (Tranco, NRD, phishing, ads)",
    )
    parser.add_argument(
        "--update-ads",
        action="store_true",
        help="atualiza so a lista de anuncio/rastreio (leve, bom pra rodar diario)",
    )
    parser.add_argument(
        "--nrd-days",
        type=int,
        default=30,
        help="janela de dias da lista de dominios recem-registrados",
    )
    parser.add_argument("--timeout", type=int, default=settings.net_timeout)
    parser.add_argument(
        "--fast",
        action="store_true",
        help="perfil rapido: pula Wayback, CT e a leitura do catalogo",
    )
    parser.add_argument(
        "--export-extension",
        metavar="DIR",
        nargs="?",
        const=str(ExtensionBundle.DEFAULT_DIR / "data"),
        help="gera blocklist.json + bloom filters para a extensao (padrao: dentro da extensao)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="ignora o veredito em cache e escaneia de novo",
    )
    parser.add_argument(
        "--export-dns",
        metavar="ARQUIVO",
        nargs="?",
        const=str(settings.data_dir / "blocklist-dns.txt"),
        help="gera lista de dominios para NextDNS/AdGuard/Pi-hole",
    )
    parser.add_argument(
        "--log-level",
        metavar="NIVEL",
        help="DEBUG, INFO, WARNING, ERROR (padrao INFO, ou FRAUDSCAN_LOG_LEVEL)",
    )
    args = parser.parse_args()
    configure_logging(args.log_level)

    if args.selftest:
        selftest()
        return 0
    if args.update:
        print(f"atualizando listas em {settings.data_dir} ...")
        LocalData().refresh(nrd_days=args.nrd_days)
    if args.update_ads:
        print("atualizando lista de anuncio/rastreio ...")
        LocalData().refresh_ads()
    if args.export_extension:
        print(f"gerando pacote da extensao em {args.export_extension} ...")
        ExtensionBundle(Store()).write(pathlib.Path(args.export_extension))
    if args.export_dns:
        print("gerando lista para DNS ...")
        ExtensionBundle(Store()).write_dns_blocklist(pathlib.Path(args.export_dns))
    if not args.dominio:
        if args.update or args.update_ads or args.export_extension or args.export_dns:
            return 0
        parser.error(
            "informe um dominio, ou use --update / --export-extension / --selftest"
        )

    store = Store()
    facts = DomainFacts(args.dominio, Net(args.timeout))
    cached = None if args.no_cache else store.get_verdict(facts.domain)
    if cached:
        age_min = (time.time() - cached["updated_at"]) / 60
        if args.json:
            print(
                json.dumps({**cached, "fonte": "cache"}, indent=2, ensure_ascii=False)
            )
        else:
            print(
                f"\n{facts.domain}: {cached['score']}/100 -> {cached['verdict']}"
                f"  (cache de {age_min:.0f} min atras; --no-cache para refazer)"
            )
            for hit in cached["fatal"]:
                print(f"  🔴 {hit}")
        return 0 if cached["score"] < 50 else 2

    if not args.json:
        print(f"coletando dados de {facts.domain} ...", file=sys.stderr)
    profile = "fast" if args.fast else "deep"
    facts.collect(profile=profile)
    card = Scorecard(Rules(facts).run())
    store.put_verdict(facts.domain, card, profile)
    store.save_fingerprints(facts.domain, facts.fingerprints)
    report = Report(facts.domain, card)
    print(report.to_json() if args.json else report.to_text())
    return 0 if card.score < 50 else 2


if __name__ == "__main__":
    sys.exit(main())

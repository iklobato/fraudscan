#!/usr/bin/env python3
"""Local verdict daemon for fraudscan.

Answers "is this domain safe?" in microseconds from SQLite, and never blocks a
caller on a scan: an unknown domain is queued and answered as `pending`, which
is what lets a browser extension consult it on every navigation.

    fraudscand                 # foreground, 127.0.0.1:8787
    fraudscand --stats         # one-shot status of a running daemon
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import logging
import pathlib
import secrets
import socketserver
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from config import settings  # noqa: E402

from fraudscan import ExtensionBundle  # noqa: E402
from fraudscan import LocalData  # noqa: E402
from fraudscan import Rules  # noqa: E402
from fraudscan import DomainFacts, Scorecard, Store, configure_logging

HOST, PORT = settings.daemon_host, settings.daemon_port
TOKEN_FILE = settings.data_dir / "daemon-token"
# A domain answered as pending is re-queued only after this long, so a page with
# fifty subresources on a new host does not queue fifty scans.
PENDING_GRACE_SECONDS = 120


class Token:
    """Shared secret between the daemon and its frontends.

    The daemon listens on loopback, but loopback is not a boundary: any process
    or page on this machine could otherwise ask it what you browse.
    """

    def __init__(self, path: pathlib.Path = TOKEN_FILE) -> None:
        self.path = path
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
            path.chmod(0o600)
        self.value = path.read_text(encoding="utf-8").strip()

    def matches(self, candidate: str | None) -> bool:
        return bool(candidate) and secrets.compare_digest(candidate, self.value)


class ScanQueue:
    """Runs scans off the request path, fast profile first, deep right after.

    The fast pass (measured 3.1s) is what a waiting user benefits from; the deep
    pass (22.2s) is what produces the evidence, and it overwrites the fast one.
    """

    def __init__(self, store: Store, workers: int = 2) -> None:
        self.store = store
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        self.in_flight: dict[str, float] = {}
        self.lock = threading.Lock()
        self.completed = 0
        self.failed = 0

    log = logging.getLogger("fraudscan.scan")

    def submit(self, domain: str) -> bool:
        with self.lock:
            started = self.in_flight.get(domain)
            if started and time.time() - started < PENDING_GRACE_SECONDS:
                self.log.debug("scan ignorado (%s ja na fila)", domain)
                return False
            self.in_flight[domain] = time.time()
        self.pool.submit(self._run, domain)
        self.log.info("scan enfileirado: %s", domain)
        return True

    def _run(self, domain: str) -> None:
        started = time.time()
        card = None
        try:
            for profile in ("fast", "deep"):
                facts = DomainFacts(domain).collect(profile=profile)
                card = Scorecard(Rules(facts).run())
                self.store.put_verdict(domain, card, profile)
                self.store.save_fingerprints(domain, facts.fingerprints)
                self.log.debug(
                    "scan %s (%s): %.0f/100 -> %s",
                    domain,
                    profile,
                    card.score,
                    card.verdict,
                )
            self.completed += 1
            self.log.info(
                "scan concluido %s em %.1fs: %.0f/100 -> %s",
                domain,
                time.time() - started,
                card.score,
                card.verdict,
            )
        except Exception:
            self.failed += 1
            self.log.exception("scan falhou: %s", domain)
        finally:
            with self.lock:
                self.in_flight.pop(domain, None)

    @property
    def pending(self) -> list[str]:
        with self.lock:
            return sorted(self.in_flight)


class VerdictService:
    """The decision itself, independent of how it is transported."""

    POPULAR_RANK = 100_000
    log = logging.getLogger("fraudscan.verdict")

    def __init__(self, store: Store | None = None) -> None:
        self.store = store or Store()
        self.data = LocalData(store=self.store)
        self.queue = ScanQueue(self.store)
        self.started_at = time.time()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def normalize(raw: str) -> str:
        raw = raw.strip().lower()
        if "//" in raw:
            raw = urllib.parse.urlsplit(raw).hostname or raw
        return raw.split("/")[0].split(":")[0].removeprefix("www.")

    def verdict_for(self, raw: str) -> dict:
        domain = self.normalize(raw)
        if not domain:
            return {"domain": raw, "status": "invalid"}

        # The canary is deliberately blocked so anyone can confirm the install
        # works. Checked first, so it holds even though it is a popular domain.
        if domain == settings.canary_domain:
            return {
                "domain": domain,
                "status": "known",
                "score": 100.0,
                "verdict": "TESTE (bloqueado de proposito)",
                "fatal": ["canary"],
                "age_minutes": 0,
            }

        # Ads/trackers first: block even a tracker that ranks as a popular domain
        # (google-analytics.com, doubleclick.net are in the top 100k).
        if self.data.blocks_ads(domain):
            self.log.debug("%s: anuncio/rastreio", domain)
            return {
                "domain": domain,
                "status": "known",
                "score": 100.0,
                "verdict": "RASTREADOR",
                "fatal": ["ads_tracking"],
                "age_minutes": 0,
            }

        # A popular domain (Tranco top-100k, itself or a parent) is the real
        # internet. Clear it as low risk BEFORE cache and phishing, so a phishing
        # page hosted on a legit service (github.com, docs.google.com) can never
        # DNS-block the whole domain, and a stale verdict cannot either.
        if self.data.popular_zone(domain):
            self.log.debug("%s: dominio popular, baixo risco", domain)
            return {
                "domain": domain,
                "status": "known",
                "score": 0.0,
                "verdict": "BAIXO RISCO",
                "fatal": [],
                "source": "tranco",
            }

        cached = self.store.get_verdict(domain)
        if cached:
            self.hits += 1
            self.log.debug(
                "cache %s: %.0f/100 -> %s",
                domain,
                cached["score"],
                cached["verdict"],
            )
            return {
                "domain": domain,
                "status": "known",
                "score": cached["score"],
                "verdict": cached["verdict"],
                "fatal": cached["fatal"],
                "age_minutes": round((time.time() - cached["updated_at"]) / 60),
            }

        self.misses += 1
        if self.data.contains(LocalData.PHISH, domain):
            self.log.debug("%s: em feed de phishing", domain)
            return {
                "domain": domain,
                "status": "known",
                "score": 100.0,
                "verdict": "FRAUDE PROVAVEL",
                "fatal": ["blocklist_phishing"],
                "age_minutes": 0,
            }

        self.log.debug("%s: desconhecido, enfileirando scan", domain)
        rank = self.data.rank(domain)
        self.queue.submit(domain)
        return {
            "domain": domain,
            "status": "pending",
            "rank": rank,
            "hint": "cauda longa" if rank else "fora do top 1M",
        }

    def stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "uptime_seconds": round(time.time() - self.started_at),
            "consultas": total,
            "cache_hit_rate": round(self.hits / total, 3) if total else None,
            "scans_concluidos": self.queue.completed,
            "scans_falhos": self.queue.failed,
            "na_fila": self.queue.pending,
            "listas": {
                kind: self.data.age_days(kind)
                for kind in (
                    LocalData.TRANCO,
                    LocalData.NRD,
                    LocalData.PHISH,
                    LocalData.ADS,
                )
            },
        }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    service: VerdictService
    token: Token
    log = logging.getLogger("fraudscan.daemon")

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        route, _, query = self.path.partition("?")
        params = urllib.parse.parse_qs(query)
        if route == "/health":
            return self.reply(
                200, {"ok": True, "uptime": self.service.stats()["uptime_seconds"]}
            )
        if not self.token.matches(self.headers.get("X-Fraudscan-Token")):
            self.log.warning(
                "token invalido em GET %s de %s", route, self.client_address[0]
            )
            return self.reply(403, {"error": "token invalido ou ausente"})
        if route == "/verdict":
            target = (params.get("domain") or params.get("url") or [""])[0]
            return self.reply(200, self.service.verdict_for(target))
        if route == "/stats":
            return self.reply(200, self.service.stats())
        return self.reply(404, {"error": "rota desconhecida"})

    def do_POST(self) -> None:  # noqa: N802
        if not self.token.matches(self.headers.get("X-Fraudscan-Token")):
            self.log.warning(
                "token invalido em POST %s de %s", self.path, self.client_address[0]
            )
            return self.reply(403, {"error": "token invalido ou ausente"})
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self.reply(400, {"error": "json invalido"})
        if self.path == "/scan":
            domain = self.service.normalize(str(body.get("domain", "")))
            queued = self.service.queue.submit(domain) if domain else False
            return self.reply(202, {"domain": domain, "queued": queued})
        return self.reply(404, {"error": "rota desconhecida"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.reply(204, None)

    def reply(self, status: int, payload: dict | None) -> None:
        body = (
            json.dumps(payload, ensure_ascii=False).encode()
            if payload is not None
            else b""
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header(
            "Access-Control-Allow-Headers", "X-Fraudscan-Token, Content-Type"
        )
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass  # the daemon logs decisions, not every request line


class Daemon:
    def __init__(self, host: str = HOST, port: int = PORT) -> None:
        self.address = (host, port)
        Handler.service = VerdictService()
        Handler.token = Token()
        self.server = socketserver.ThreadingTCPServer(self.address, Handler)
        self.server.daemon_threads = True
        self.server.allow_reuse_address = True

    def serve_forever(self) -> None:
        log = logging.getLogger("fraudscan.daemon")
        log.info("fraudscand em http://%s:%s", self.address[0], self.address[1])
        log.info("token em %s (600)", TOKEN_FILE)
        self.server.serve_forever()


def query(path: str, token: str) -> dict:
    import urllib.request

    request = urllib.request.Request(
        f"http://{HOST}:{PORT}{path}", headers={"X-Fraudscan-Token": token}
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode())


def main() -> int:
    parser = argparse.ArgumentParser(
        description="daemon local de vereditos do fraudscan"
    )
    parser.add_argument(
        "--stats", action="store_true", help="consulta um daemon ja rodando"
    )
    parser.add_argument("--verdict", metavar="DOMINIO", help="consulta um dominio")
    parser.add_argument("--export", metavar="DIR", help="regenera o pacote da extensao")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument(
        "--log-level",
        metavar="NIVEL",
        help="DEBUG, INFO, WARNING, ERROR (padrao INFO, ou FRAUDSCAN_LOG_LEVEL)",
    )
    args = parser.parse_args()
    configure_logging(args.log_level)

    if args.stats or args.verdict:
        token = Token().value
        path = (
            f"/verdict?domain={urllib.parse.quote(args.verdict)}"
            if args.verdict
            else "/stats"
        )
        try:
            print(json.dumps(query(path, token), indent=2, ensure_ascii=False))
        except OSError as exc:
            print(f"daemon nao respondeu em {HOST}:{PORT} ({exc})", file=sys.stderr)
            return 1
        return 0
    if args.export:
        ExtensionBundle(Store()).write(pathlib.Path(args.export))
        return 0

    Daemon(port=args.port).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

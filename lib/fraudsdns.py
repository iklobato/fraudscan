#!/usr/bin/env python3
"""DNS front end for fraudscan: the piece that protects phones.

A phone cannot run the daemon or a browser extension, but every phone can be
pointed at an encrypted resolver. This answers DNS from the same verdict store
the desktop uses, so one corpus covers every device.

Three behaviours, in order of how much they matter:

* a domain already judged fraudulent gets NXDOMAIN;
* an unknown domain gets the truthful answer with a 30 second TTL, and a scan is
  queued. Thirty seconds is shorter than filling in an address and a card, so the
  verdict lands before the payment. It also matters that these checkouts hand the
  buyer to a *different* hostname, which forces a fresh lookup right at the step
  that costs money;
* everything else is forwarded untouched.

TLS for DoH and DoT is terminated by nginx in front. The optional public port 53
listener exists for home routers, which carry no credential at all, and it
answers only addresses on the allowlist: an open resolver on a public UDP port
is an amplification weapon, not a feature.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import logging
import pathlib
import re
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from config import settings  # noqa: E402
from fraudscand import VerdictService  # noqa: E402

from fraudscan import configure_logging  # noqa: E402

# All of these come from [tool.fraudscan] in pyproject.toml (env overrides).
UPSTREAM = (settings.upstream_dns, 53)
DOMAIN = settings.domain
PUBLIC_IP = settings.public_ip_str
BUNDLE_ID = settings.bundle_id  # reverse-DNS id for the Apple profile
DNS_PORT = settings.dns_port
DOH_PORT = settings.doh_port
PENDING_TTL = settings.pending_ttl
BLOCK_SCORE = settings.block_score
IP_ALLOW_DAYS = settings.ip_allow_days
MAX_MESSAGE = 4096


class Message:
    """Just enough DNS wire format to read a question and edit TTLs."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    @property
    def transaction_id(self) -> bytes:
        return self.raw[:2]

    @property
    def question(self) -> tuple[str, int, int]:
        """(name, qtype, offset just past the question)."""
        labels, offset = [], 12
        while offset < len(self.raw):
            length = self.raw[offset]
            if length == 0:
                offset += 1
                break
            if length >= 0xC0:  # a pointer in the question is malformed; stop
                offset += 2
                break
            labels.append(
                self.raw[offset + 1 : offset + 1 + length].decode("utf-8", "replace")
            )
            offset += 1 + length
        qtype = (
            struct.unpack(">H", self.raw[offset : offset + 2])[0]
            if offset + 2 <= len(self.raw)
            else 0
        )
        return ".".join(labels).lower(), qtype, offset + 4

    def nxdomain(self) -> bytes:
        """Same question echoed back with RCODE 3 and no answers."""
        _, _, end = self.question
        flags = 0x8183  # response, recursion desired+available, name error
        header = self.transaction_id + struct.pack(">HHHHH", flags, 1, 0, 0, 0)
        return header + self.raw[12:end]

    @staticmethod
    def capped_ttl(response: bytes, seconds: int) -> bytes:
        """Rewrite every TTL down to `seconds` so the client comes back soon.

        Without this a pending domain could sit in the phone's cache for hours
        and the verdict would arrive too late to matter.
        """
        try:
            counts = struct.unpack(">HHHH", response[4:12])
            offset = 12
            for _ in range(counts[0]):  # questions
                offset = Message._skip_name(response, offset) + 4
            out = bytearray(response)
            for _ in range(sum(counts[1:])):  # answers, authority, additional
                offset = Message._skip_name(response, offset)
                if offset + 10 > len(response):
                    return response
                current = struct.unpack(">I", response[offset + 4 : offset + 8])[0]
                if current > seconds:
                    out[offset + 4 : offset + 8] = struct.pack(">I", seconds)
                rdlength = struct.unpack(">H", response[offset + 8 : offset + 10])[0]
                offset += 10 + rdlength
            return bytes(out)
        except (struct.error, IndexError):
            return response

    @staticmethod
    def smallest_ttl(response: bytes, default: int = 60) -> int:
        """The shortest TTL in the answer, which is how long the whole reply is
        safe to reuse. Taking the largest would serve stale records."""
        try:
            counts = struct.unpack(">HHHH", response[4:12])
            offset = 12
            for _ in range(counts[0]):
                offset = Message._skip_name(response, offset) + 4
            ttls = []
            for _ in range(counts[1]):  # answers only: authority may outlive them
                offset = Message._skip_name(response, offset)
                if offset + 10 > len(response):
                    break
                ttls.append(struct.unpack(">I", response[offset + 4 : offset + 8])[0])
                offset += (
                    10 + struct.unpack(">H", response[offset + 8 : offset + 10])[0]
                )
            return min(ttls) if ttls else default
        except (struct.error, IndexError):
            return default

    @staticmethod
    def _skip_name(data: bytes, offset: int) -> int:
        while offset < len(data):
            length = data[offset]
            if length == 0:
                return offset + 1
            if length >= 0xC0:
                return offset + 2
            offset += 1 + length
        return offset


class AnswerCache:
    """Upstream answers, keyed by question, held for the TTL they declare.

    Worth 2.4 ms per hit, which is 1.7% of what a phone in Brazil actually waits
    (the distance to the server is 127 ms of it). It earns its place for a
    different reason: it removes a dependency on the upstream resolver being
    reachable on every single query, and it keeps working under load.
    """

    MAX_ENTRIES = 5000
    MIN_TTL, MAX_TTL = 30, 3600

    def __init__(self) -> None:
        self.entries: dict[bytes, tuple[float, bytes]] = {}
        self.hits = 0
        self.misses = 0

    @staticmethod
    def key(query: bytes) -> bytes:
        return query[12:]  # the question, without the per-query transaction id

    def get(self, query: bytes) -> bytes | None:
        entry = self.entries.get(self.key(query))
        if not entry or entry[0] < time.time():
            self.misses += 1
            return None
        self.hits += 1
        # The stored answer carries someone else's transaction id; the caller's
        # own must be echoed back or the client discards it as unsolicited.
        return query[:2] + entry[1][2:]

    def put(self, query: bytes, answer: bytes) -> None:
        ttl = max(self.MIN_TTL, min(self.MAX_TTL, Message.smallest_ttl(answer)))
        if len(self.entries) >= self.MAX_ENTRIES:
            self.entries.clear()  # ponytail: a flush beats an LRU at this size
        self.entries[self.key(query)] = (time.time() + ttl, answer)

    @property
    def stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "cache_dns": len(self.entries),
            "cache_acerto": round(self.hits / total, 3) if total else None,
        }


class Resolver:
    """Decides, then forwards. Holds no state beyond the verdict service."""

    log = logging.getLogger("fraudscan.resolver")
    # Search-domain junk (name.lan) and single-label names can never resolve on
    # the public internet, so answer NXDOMAIN at once: no upstream round-trip and
    # no wasted fraud scan. `.arpa` is left alone so reverse DNS still forwards.
    LOCAL_SUFFIXES = (
        ".lan",
        ".local",
        ".home",
        ".home.arpa",
        ".internal",
        ".corp",
        ".localdomain",
        ".invalid",
    )

    def __init__(self, service: VerdictService | None = None) -> None:
        self.service = service or VerdictService()
        self.blocked = 0
        self.pending = 0
        self.forwarded = 0
        self.refused = 0
        self.local = 0
        self.cache = AnswerCache()

    @classmethod
    def is_local_name(cls, name: str) -> bool:
        name = name.lower()
        return "." not in name or name.endswith(cls.LOCAL_SUFFIXES)

    def answer(self, query: bytes) -> bytes:
        message = Message(query)
        try:
            name, _, _ = message.question
        except (struct.error, IndexError):
            return self.forward(query)
        if not name:
            return self.forward(query)

        if self.is_local_name(name):
            self.local += 1
            self.log.debug("local/junk %s -> NXDOMAIN direto", name)
            return message.nxdomain()

        verdict = self.service.verdict_for(name)
        if (
            verdict.get("status") == "known"
            and (verdict.get("score") or 0) >= BLOCK_SCORE
        ):
            self.blocked += 1
            self.log.info(
                "BLOQUEADO %s (%.0f/100, %s)",
                name,
                verdict.get("score") or 0,
                verdict.get("verdict", "?"),
            )
            return message.nxdomain()
        # A pending domain is re-asked every 30 s on purpose, so that a verdict
        # arriving seconds later can still take effect. Caching its answer here
        # would be the one place a cache actively breaks the product.
        is_pending = verdict.get("status") == "pending"
        response = self.forward(query, cacheable=not is_pending)
        if is_pending:
            self.pending += 1
            self.log.info("pendente %s (scan em andamento)", name)
            return Message.capped_ttl(response, PENDING_TTL)
        self.forwarded += 1
        self.log.debug("ok %s", name)
        return response

    def forward(self, query: bytes, cacheable: bool = True) -> bytes:
        cached = self.cache.get(query) if cacheable else None
        if cached is not None:
            return cached
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                sock.sendto(query, UPSTREAM)
                data, _ = sock.recvfrom(MAX_MESSAGE)
        except OSError:
            self.log.warning("upstream %s:%s nao respondeu", *UPSTREAM)
            raise
        if cacheable:
            self.cache.put(query, data)
        return data

    def stats(self) -> dict:
        return {
            "bloqueadas": self.blocked,
            "pendentes": self.pending,
            "encaminhadas": self.forwarded,
            "recusadas_por_ip": self.refused,
            "local_nxdomain": self.local,
            **self.cache.stats,
            **self.service.stats(),
        }


class Gate:
    """Who may ask, when the asking carries no credential.

    Plain DNS on port 53 has no token and no hostname to check, so the only
    identity available is the source address. This lives in the application on
    purpose: if it lived only in the firewall, one bad rule would turn the box
    into an open resolver, which is the exact thing that gets a server used for
    amplification attacks and then suspended.
    """

    CACHE_SECONDS = 10
    log = logging.getLogger("fraudscan.gate")

    def __init__(self, store) -> None:
        self.store = store
        self.cache: dict[str, tuple[float, bool]] = {}

    def allows(self, ip: str) -> bool:
        cached = self.cache.get(ip)
        now = time.monotonic()
        if cached and now - cached[0] < self.CACHE_SECONDS:
            return cached[1]
        allowance = self.store.ip_allowance(ip)
        if allowance:
            slug, expires_at = allowance
            # A house that keeps using it renews itself, so nobody needs a cron
            # job. Only a real address change requires opening the link again.
            if expires_at - time.time() < IP_ALLOW_DAYS * 86400 / 2:
                self.store.allow_ip(ip, slug)
                self.log.debug("renovado IP %s (%s)", ip, slug)
        else:
            self.log.debug("porta 53 recusada para %s", ip)
        self.cache[ip] = (now, allowance is not None)
        return allowance is not None


class UdpHandler(socketserver.BaseRequestHandler):
    resolver: Resolver
    gate: Gate | None = None  # set only on the public listener
    log = logging.getLogger("fraudscan.dns")

    def handle(self) -> None:
        data, sock = self.request
        if self.gate and not self.gate.allows(self.client_address[0]):
            self.resolver.refused += 1
            return  # silence, not an error: never answer a stranger on port 53
        try:
            sock.sendto(self.resolver.answer(data), self.client_address)
        except OSError as exc:
            self.log.debug(
                "falha ao responder %s por UDP: %s", self.client_address[0], exc
            )


class PublicUdpHandler(UdpHandler):
    """Same handler, but gated. A separate class so the loopback listener used
    by nginx is never accidentally subject to (or exempt from) the wrong rule."""


class TcpHandler(socketserver.BaseRequestHandler):
    """DNS over TCP, which is what nginx hands us after terminating DoT."""

    resolver: Resolver
    log = logging.getLogger("fraudscan.dns")

    def handle(self) -> None:
        self.request.settimeout(10)
        try:
            header = self.recv_exactly(2)
            (length,) = struct.unpack(">H", header)
            query = self.recv_exactly(length)
            reply = self.resolver.answer(query)
            self.request.sendall(struct.pack(">H", len(reply)) + reply)
        except (OSError, struct.error) as exc:
            self.log.debug("falha DNS/TCP de %s: %s", self.client_address[0], exc)

    def recv_exactly(self, count: int) -> bytes:
        chunks = b""
        while len(chunks) < count:
            piece = self.request.recv(count - len(chunks))
            if not piece:
                raise OSError("conexao fechada")
            chunks += piece
        return chunks


class PublicTcpHandler(TcpHandler):
    """DNS over TCP straight from a home router, so it needs the same gate."""

    gate: Gate

    def handle(self) -> None:
        if not self.gate.allows(self.client_address[0]):
            self.resolver.refused += 1
            return
        super().handle()


class UserSite:
    """Everything a single invited person sees: their page and their profile.

    Both are built per request from the same template the public page uses, so
    the personal copy can never drift from the instructions everyone else reads.
    """

    DOMAIN = DOMAIN  # from fraudscan.conf / env, via the module import
    TEMPLATE = pathlib.Path("/var/www/fraudscan/page.template.html")

    def __init__(self, user: dict) -> None:
        self.user = user

    @property
    def profile_url(self) -> str:
        return (
            f"https://{self.DOMAIN}/u/{self.user['token']}/fraudscan-dns.mobileconfig"
        )

    @property
    def doh_url(self) -> str:
        return f"https://{self.DOMAIN}/u/{self.user['token']}/dns-query"

    @property
    def dot_host(self) -> str:
        return f"{self.user['slug']}.{self.DOMAIN}"

    @property
    def allow_ip_url(self) -> str:
        return f"https://{self.DOMAIN}/u/{self.user['token']}/liberar-ip"

    def page(self) -> bytes:
        template = self.TEMPLATE.read_text(encoding="utf-8")
        ios = (
            f'<a class="btn" href="{self.profile_url}">Baixar o perfil</a>'
            f'<span class="note">Se preferir digitar, o endereco e:</span>'
            f'<span class="type">{self.profile_url}</span>'
        )
        return (
            template.replace("__IOS_LINK__", ios)
            .replace("__LIBERAR_LINK__", self.allow_ip_url)
            .replace("__ANDROID_HOST__", self.dot_host)
            .replace("__PROFILE_URL__", self.profile_url)
            .replace("__DOH_URL__", self.doh_url)
            .replace("__PUBLIC_IP__", PUBLIC_IP)
            .replace("__NOME__", self.user["label"])
        ).encode("utf-8")

    def profile(self) -> bytes:
        import plistlib
        import uuid

        return plistlib.dumps(
            {
                "PayloadType": "Configuration",
                "PayloadVersion": 1,
                "PayloadIdentifier": f"{BUNDLE_ID}.{self.user['slug']}",
                "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, self.user["slug"])),
                "PayloadDisplayName": "fraudscan DNS",
                "PayloadDescription": "Bloqueia lojas falsas antes do pagamento.",
                "PayloadOrganization": "fraudscan",
                "PayloadRemovalDisallowed": False,
                "PayloadContent": [
                    {
                        "PayloadType": "com.apple.dnsSettings.managed",
                        "PayloadVersion": 1,
                        "PayloadIdentifier": f"{BUNDLE_ID}.{self.user['slug']}.dns",
                        "PayloadUUID": str(
                            uuid.uuid5(uuid.NAMESPACE_URL, self.doh_url)
                        ),
                        "PayloadDisplayName": "fraudscan DNS criptografado",
                        "DNSSettings": {
                            "DNSProtocol": "HTTPS",
                            "ServerURL": self.doh_url,
                        },
                    }
                ],
            }
        )


class DohHandler(BaseHTTPRequestHandler):
    """RFC 8484 over plain HTTP on loopback; nginx adds the TLS.

    The path carries the credential, because DoH has no place for a login. An
    unknown token is refused here rather than in nginx, so inviting someone
    never requires touching the web server.
    """

    protocol_version = "HTTP/1.1"
    resolver: Resolver
    log = logging.getLogger("fraudscan.doh")
    ROUTE = re.compile(
        r"^/u/(?P<token>[A-Za-z0-9_-]{8,64})/"
        r"(?P<what>dns-query|fraudscan-dns\.mobileconfig|liberar-ip|)$"
    )

    def identify(self) -> tuple[dict | None, str, str]:
        path, _, query = self.path.partition("?")
        match = self.ROUTE.match(path)
        if not match:
            return None, "", query
        user = self.resolver.service.store.user_by_token(match.group("token"))
        return user, match.group("what"), query

    def do_GET(self) -> None:  # noqa: N802
        user, what, query = self.identify()
        if not user:
            self.log.warning("codigo invalido em GET %s", self.path)
            return self.send_json(403, b'{"error":"codigo invalido ou revogado"}')
        self.log.debug("GET %s de %s (%s)", what or "pagina", user["slug"], self.path)
        site = UserSite(user)
        if what == "":
            return self.send_bytes(200, site.page(), "text/html; charset=utf-8")
        if what == "fraudscan-dns.mobileconfig":
            return self.send_bytes(
                200,
                site.profile(),
                "application/x-apple-aspen-config",
                {
                    "Content-Disposition": 'attachment; filename="fraudscan-dns.mobileconfig"'
                },
            )
        if what == "liberar-ip":
            return self.allow_caller(user)
        if not query.startswith("dns="):
            return self.send_json(404, b'{"error":"use ?dns="}')
        encoded = query[4:].split("&")[0]
        try:
            message = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except ValueError:
            return self.send_json(400, b'{"error":"base64 invalido"}')
        self.respond(message)

    def do_POST(self) -> None:  # noqa: N802
        user, what, _ = self.identify()
        if not user or what != "dns-query":
            self.log.warning("codigo invalido em POST %s", self.path)
            return self.send_json(403, b'{"error":"codigo invalido ou revogado"}')
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_MESSAGE:
            return self.send_json(400, b'{"error":"tamanho invalido"}')
        self.respond(self.rfile.read(length))

    def allow_caller(self, user: dict) -> None:
        """Register the caller's own address, so a router (which carries no
        credential at all) can be let in by whoever opens this link from that
        network. Opening it again after an address change fixes it."""
        caller = self.headers.get("X-Real-IP") or self.client_address[0]
        if ":" in caller or not caller.replace(".", "").isdigit():
            return self.send_json(400, b'{"error":"so IPv4 por enquanto"}')
        expires = self.resolver.service.store.allow_ip(caller, user["slug"])
        until = dt.datetime.fromtimestamp(expires).strftime("%d/%m/%Y")
        self.log.info("IP liberado %s para %s ate %s", caller, user["slug"], until)
        body = (
            "<!doctype html><meta charset=utf-8><title>fraudscan</title>"
            '<body style="font:17px/1.6 -apple-system,sans-serif;max-width:34em;'
            'margin:14vh auto;padding:0 20px">'
            f"<h2>Rede liberada</h2><p>O endereco <b>{caller}</b> pode usar o fraudscan "
            f"ate <b>{until}</b>.</p>"
            f"<p>Agora aponte o DNS do seu roteador para <b>{PUBLIC_IP}</b>. "
            "Todos os aparelhos desta casa passam a ser protegidos, sem instalar nada "
            "em nenhum deles.</p>"
            '<p style="color:#666">Se a sua internet trocar de endereco, abra este '
            "mesmo link de novo para corrigir.</p>"
        ).encode("utf-8")
        self.send_bytes(200, body, "text/html; charset=utf-8")

    def send_bytes(
        self, status: int, body: bytes, content_type: str, extra: dict | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def respond(self, query: bytes) -> None:
        try:
            body = self.resolver.answer(query)
        except Exception:
            self.log.warning("resposta DoH falhou (upstream)")
            return self.send_json(502, b'{"error":"upstream falhou"}')
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "max-age=30")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


class ThreadedUDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class ThreadedTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def selftest() -> None:
    """Wire-format checks with no network: a wrong TTL offset is silent damage."""
    query = (
        b"\xab\xcd"
        + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
        + b"\x07example\x03com\x00"
        + struct.pack(">HH", 1, 1)
    )
    name, qtype, end = Message(query).question
    assert name == "example.com", name
    assert qtype == 1 and end == len(query), (qtype, end, len(query))

    denial = Message(query).nxdomain()
    assert denial[:2] == b"\xab\xcd"
    assert (
        struct.unpack(">H", denial[2:4])[0] & 0x000F == 3
    ), "RCODE precisa ser NXDOMAIN"
    assert struct.unpack(">H", denial[6:8])[0] == 0, "sem respostas"

    answer = (
        query
        + b"\xc0\x0c"
        + struct.pack(">HHIH", 1, 1, 3600, 4)
        + bytes([93, 184, 216, 34])
    )
    answer = answer[:6] + struct.pack(">H", 1) + answer[8:]
    capped = Message.capped_ttl(answer, 30)
    assert struct.unpack(">I", capped[-10:-6])[0] == 30, "TTL nao foi reduzido"
    assert capped[-4:] == bytes([93, 184, 216, 34]), "rdata foi corrompido"
    assert len(capped) == len(answer)
    assert Message.capped_ttl(b"\x00\x01", 30) == b"\x00\x01", "lixo nao pode explodir"

    # The cache must never change an answer, only where it came from: the
    # transaction id has to be the caller's, and a stale entry must not be served.
    cache = AnswerCache()
    pergunta = (
        b"\x11\x11"
        + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
        + b"\x07example\x03com\x00"
        + struct.pack(">HH", 1, 1)
    )
    resposta = (
        b"\x99\x99"
        + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
        + b"\x07example\x03com\x00"
        + struct.pack(">HH", 1, 1)
        + b"\xc0\x0c"
        + struct.pack(">HHIH", 1, 1, 300, 4)
        + bytes([93, 184, 216, 34])
    )
    assert Message.smallest_ttl(resposta) == 300, Message.smallest_ttl(resposta)
    assert cache.get(pergunta) is None
    cache.put(pergunta, resposta)
    servido = cache.get(pergunta)
    assert servido is not None
    assert (
        servido[:2] == pergunta[:2]
    ), "o id da resposta tem que ser o de quem perguntou"
    assert servido[2:] == resposta[2:], "o resto da resposta nao pode mudar"
    outra = (
        pergunta[:2]
        + b"\x01\x00"
        + pergunta[4:12]
        + b"\x06google\x03com\x00"
        + struct.pack(">HH", 1, 1)
    )
    assert cache.get(outra) is None, "pergunta diferente nao pode reaproveitar resposta"
    cache.entries[AnswerCache.key(pergunta)] = (time.time() - 1, resposta)
    assert cache.get(pergunta) is None, "entrada vencida nao pode ser servida"

    # The gate is the only thing between port 53 and being an open resolver,
    # so it is checked without a network: allow, expire, and cache behaviour.
    import tempfile

    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    from fraudscan import Store

    with tempfile.TemporaryDirectory() as tmp:
        store = Store(pathlib.Path(tmp) / "t.sqlite")
        gate = Gate(store)
        assert not gate.allows("203.0.113.9"), "por padrao ninguem entra"
        user = store.add_user("Casa")
        store.allow_ip("203.0.113.9", user["slug"])
        gate.cache.clear()
        assert gate.allows("203.0.113.9")
        assert not gate.allows("203.0.113.10"), "so o endereco liberado entra"
        assert len(store.allowed_ip_list()) == 1
        store.con.execute(
            "UPDATE allowed_ips SET expires_at=? WHERE ip=?",
            (int(time.time()) - 1, "203.0.113.9"),
        )
        store.con.commit()
        gate.cache.clear()
        assert not gate.allows("203.0.113.9"), "liberacao vencida nao vale"
        assert store.allowed_ip_list() == []
        store.allow_ip("203.0.113.11", user["slug"])
        assert store.forget_ips(user["slug"]) == 1

    print("selftest do resolver ok")


def main() -> int:
    parser = argparse.ArgumentParser(description="resolver DNS do fraudscan")
    parser.add_argument("--dns-port", type=int, default=DNS_PORT)
    parser.add_argument("--doh-port", type=int, default=DOH_PORT)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument(
        "--public-port",
        type=int,
        default=0,
        help="porta DNS aberta para roteadores (53); 0 desliga",
    )
    parser.add_argument("--public-bind", default="0.0.0.0")
    parser.add_argument("--selftest", action="store_true")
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

    resolver = Resolver()
    UdpHandler.resolver = TcpHandler.resolver = DohHandler.resolver = resolver
    servers = [
        ThreadedUDP((args.bind, args.dns_port), UdpHandler),
        ThreadedTCP((args.bind, args.dns_port), TcpHandler),
        ThreadedTCP((args.bind, args.doh_port), DohHandler),
    ]
    if args.public_port:
        gate = Gate(resolver.service.store)
        PublicUdpHandler.resolver = PublicTcpHandler.resolver = resolver
        PublicUdpHandler.gate = PublicTcpHandler.gate = gate
        servers += [
            ThreadedUDP((args.public_bind, args.public_port), PublicUdpHandler),
            ThreadedTCP((args.public_bind, args.public_port), PublicTcpHandler),
        ]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    startup = logging.getLogger("fraudscan.resolver")
    startup.info(
        "fraudsdns no ar: DNS %s:%s (udp+tcp), DoH %s:%s%s",
        args.bind,
        args.dns_port,
        args.bind,
        args.doh_port,
        (
            f", porta 53 em {args.public_bind} para redes liberadas"
            if args.public_port
            else ""
        ),
    )
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())

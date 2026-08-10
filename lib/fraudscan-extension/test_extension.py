"""End-to-end: the real extension in a real Chromium, judged by what it does,
not by whether Playwright can see its (lazy) service worker."""

import hashlib
import pathlib
import sys
import tempfile

from playwright.sync_api import sync_playwright

EXT = pathlib.Path(__file__).resolve().parent
TOKEN = (
    (pathlib.Path(__file__).resolve().parents[2] / "data" / "daemon-token").read_text().strip()
)

CASES = [
    # Dominio que nao existe: a decisao acontece em onBeforeNavigate, antes de
    # qualquer rede, entao o caso testa a logica sem depender de site nenhum.
    # O alvo anterior redirecionava para um dominio ja julgado limpo, e o teste
    # media o redirecionamento em vez da regra.
    ("pagamento em dominio novo", "https://loja-fraudscan-teste-0001.com/finalizar-compra/", True),
    ("dominio novo, pagina comum", "https://loja-fraudscan-teste-0002.com/", False),
    # Canario reservado, bloqueado de proposito: site de golpe real sai do ar e
    # o teste passaria a mentir.
    ("fraude conhecida", "https://example.com/", True),
    ("loja legitima", "https://drogariasaopaulo.com.br/", False),
]


def extension_id(path: pathlib.Path) -> str:
    """Chrome derives an unpacked extension's id from the sha256 of its absolute
    path, mapping each hex nibble to a..p. Computing it here avoids
    chrome://extensions, which headless Chromium refuses to open."""
    digest = hashlib.sha256(str(path).encode()).hexdigest()[:32]
    return "".join(chr(ord("a") + int(c, 16)) for c in digest)


def limpa_vereditos(*dominios):
    """O caso pendente so existe enquanto o dominio for desconhecido."""
    import sys as _sys
    _sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "lib"))
    from fraudscan import Store
    store = Store()
    for d in dominios:
        store.con.execute("DELETE FROM verdicts WHERE domain=?", (d,))
    store.con.commit()


def run(headless=True):
    limpa_vereditos("loja-fraudscan-teste-0001.com", "loja-fraudscan-teste-0002.com")
    with tempfile.TemporaryDirectory() as profile, sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            profile,
            headless=headless,
            args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"],
        )
        page = context.new_page()
        ext_id = extension_id(EXT)
        if not ext_id:
            print("FALHA: extensao nao carregou")
            context.close()
            return 1
        print(f"extensao: {ext_id}")

        page.goto(f"chrome-extension://{ext_id}/options.html")
        page.fill("#token", TOKEN)
        page.click("#save")
        page.wait_for_timeout(2000)
        stats = page.inner_text("#stats")
        print("options fala com o daemon:", "uptime_seconds" in stats)
        if "uptime_seconds" not in stats:
            print("  ->", stats[:200])

        failures = 0
        for label, url, should_block in CASES:
            probe = context.new_page()
            try:
                probe.goto(url, wait_until="domcontentloaded", timeout=45000)
            except Exception:
                pass
            probe.wait_for_timeout(3000)
            blocked = "block.html" in probe.url
            verdict = "BLOQUEADO" if blocked else "liberado"
            extra = ""
            if blocked:
                extra = (
                    f" | {probe.inner_text('#tag')} | score {probe.inner_text('#score')}"
                    f" | {probe.inner_text('#reasons').replace(chr(10), ' / ')[:110]}"
                )
            status = "ok" if blocked == should_block else "ERRADO"
            failures += status == "ERRADO"
            print(f"  [{status:5}] {label:18}: {verdict}{extra}")
            probe.close()

        context.close()
        print("RESULTADO:", "ok" if not failures else f"{failures} caso(s) errado(s)")
        return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run(headless="--headed" not in sys.argv))

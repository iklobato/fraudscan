// fraudscan: decide locally, ask the daemon only for what the local data cannot
// answer, and never delay a navigation waiting for a scan.
import { Bloom } from "./bloom.js";

const DAEMON = "http://127.0.0.1:8787";
const BLOCK_SCORE = 75; // same band the CLI calls FRAUDE PROVAVEL
const PENDING_TTL_MS = 5 * 60 * 1000;

// A pending domain is browsable, but these are where money leaves. Matching the
// path is enough because the real flow (Corvex and every clone of it) sends the
// buyer to the payment page as a top-level navigation.
const PAYMENT_PATTERNS = [
  /\/(checkout|finalizar-compra|finalizar_compra|fechar-pedido)/i,
  /\/(pagamento|payment|pay|pagar)(\/|$|\?)/i,
  /\/(carrinho|cart)\/(finalizar|checkout)/i,
];

const state = {
  data: null,
  pending: new Map(), // domain -> timestamp of last daemon answer
  allowOnce: new Set(),
};

async function loadData() {
  if (state.data) return state.data;
  const [manifest, blocklist] = await Promise.all([
    fetch(chrome.runtime.getURL("data/manifest.json")).then((r) => r.json()),
    fetch(chrome.runtime.getURL("data/blocklist.json")).then((r) => r.json()),
  ]);
  const filters = {};
  for (const [kind, meta] of Object.entries(manifest.filters || {})) {
    const buffer = await fetch(chrome.runtime.getURL(`data/${kind}.bloom`)).then((r) =>
      r.arrayBuffer(),
    );
    filters[kind] = Bloom.fromBuffer(buffer, meta);
  }
  state.data = { manifest, blocked: new Set(blocklist), filters };
  return state.data;
}

async function token() {
  const stored = await chrome.storage.local.get("token");
  return stored.token || "";
}

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

async function userAllowlist() {
  const stored = await chrome.storage.local.get("allowlist");
  return new Set(stored.allowlist || []);
}

async function askDaemon(domain) {
  const response = await fetch(`${DAEMON}/verdict?domain=${encodeURIComponent(domain)}`, {
    headers: { "X-Fraudscan-Token": await token() },
  });
  if (!response.ok) throw new Error(`daemon respondeu ${response.status}`);
  return response.json();
}

function isPaymentStep(url) {
  return PAYMENT_PATTERNS.some((pattern) => pattern.test(url));
}

function blockPage(details, verdict, reason) {
  const params = new URLSearchParams({
    domain: verdict.domain || hostOf(details.url),
    score: String(verdict.score ?? ""),
    verdict: verdict.verdict || "",
    fatal: (verdict.fatal || []).join(","),
    reason,
    target: details.url,
  });
  chrome.tabs.update(details.tabId, {
    url: chrome.runtime.getURL(`block.html?${params.toString()}`),
  });
}

// The whole decision, in the order that costs least. Everything above the
// daemon call is local and sub-millisecond.
async function decide(details) {
  if (details.frameId !== 0) return; // main frame only: that is where money moves
  const domain = hostOf(details.url);
  if (!domain || domain === "127.0.0.1" || domain === "localhost") return;
  if (details.url.startsWith("chrome-extension://")) return; // never block our own warning

  const { blocked, filters } = await loadData();
  if (state.allowOnce.has(domain)) return;
  if ((await userAllowlist()).has(domain)) return;

  if (blocked.has(domain)) {
    return blockPage(details, { domain, score: 100, verdict: "FRAUDE PROVAVEL", fatal: ["blocklist"] }, "blocklist");
  }

  const fresh = state.pending.get(domain);
  const knownPending = fresh && Date.now() - fresh < PENDING_TTL_MS;

  // Popular domains never reach the daemon: the filter answers in ~1 us. The
  // set is the same top 100k the daemon trusts, so neither side is looser.
  if (!knownPending && filters.allow && filters.allow.has(domain)) return;

  let verdict;
  try {
    verdict = await askDaemon(domain);
  } catch {
    return; // daemon down: fail open, the browser must not break
  }

  if (verdict.status === "known" && (verdict.score ?? 0) >= BLOCK_SCORE) {
    state.pending.delete(domain);
    return blockPage(details, verdict, "veredito");
  }
  if (verdict.status === "known") {
    state.pending.delete(domain);
    return;
  }
  state.pending.set(domain, Date.now());
  if (isPaymentStep(details.url)) {
    return blockPage(details, { domain, ...verdict }, "pagamento-pendente");
  }
}

// Two listeners on purpose. onBeforeNavigate is the fast path and usually wins,
// but the decision is async: a server that answers with a 301 before the daemon
// replies would let the redirected page overwrite the warning. onCommitted runs
// again on whatever actually loaded, including the redirect target, which is
// precisely how these checkouts hand the buyer over to a payment host.
for (const event of [chrome.webNavigation.onBeforeNavigate, chrome.webNavigation.onCommitted]) {
  event.addListener((details) => {
    decide(details).catch(() => {});
  });
}

chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (message.type === "allow-once") {
    state.allowOnce.add(message.domain);
    respond({ ok: true });
  }
  if (message.type === "allow-always") {
    userAllowlist().then((list) => {
      list.add(message.domain);
      chrome.storage.local.set({ allowlist: [...list] }).then(() => respond({ ok: true }));
    });
    return true;
  }
  if (message.type === "stats") {
    fetch(`${DAEMON}/stats`, { headers: { "X-Fraudscan-Token": message.token } })
      .then((r) => r.json())
      .then(respond)
      .catch((error) => respond({ error: String(error) }));
    return true;
  }
  return false;
});

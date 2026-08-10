const params = new URLSearchParams(location.search);
const domain = params.get("domain") || "";
const target = params.get("target") || "";
const reason = params.get("reason") || "";
const score = params.get("score");

// Wording per reason: a pending scan is not the same accusation as a verdict,
// and saying so is what keeps the warning credible when it is wrong.
const COPY = {
  blocklist: {
    tag: "FRAUDE CONHECIDA",
    reasons: ["Este domínio está em feed público de phishing (OpenPhish/URLhaus)."],
  },
  veredito: { tag: "FRAUDE PROVAVEL", reasons: [] },
  "pagamento-pendente": {
    tag: "PAGAMENTO SEGURADO",
    reasons: [
      "Este site é novo para mim e a análise ainda está rodando.",
      "Segurei só a etapa de pagamento, não o site inteiro.",
      "Espere alguns segundos e recarregue: o resultado costuma sair em menos de 30 s.",
    ],
  },
};

const LABELS = {
  idade_dominio: "Domínio criado há poucos dias.",
  so_pix: "O checkout aceita apenas PIX, que não tem estorno.",
  sem_gateway: "A loja não tem nenhum meio de pagamento de verdade instalado.",
  promessa_vs_realidade: "O site promete cartão e boleto, mas só aceita PIX.",
  endpoint_sandbox: "O checkout aponta para um endereço de teste, não de produção.",
  cnpj_invalido: "O CNPJ exibido é matematicamente inválido.",
  cnpj_inativo: "O CNPJ exibido está baixado ou inapto na Receita.",
  blocklist_phishing: "Já foi denunciado publicamente como phishing.",
  blocklist: "Já foi denunciado publicamente como phishing.",
  safe_browsing: "O Google marcou este site como perigoso.",
  cert_invalido: "O certificado do site é inválido.",
};

const copy = COPY[reason] || COPY.veredito;
document.getElementById("tag").textContent = copy.tag;
document.getElementById("domain").textContent = domain;
document.getElementById("echo").textContent = domain;
document.getElementById("score").textContent = score ? Number(score).toFixed(0) : "?";
document.getElementById("verdict").textContent = params.get("verdict") || "análise em andamento";

const fatal = (params.get("fatal") || "").split(",").filter(Boolean);
const reasons = [...copy.reasons, ...fatal.map((key) => LABELS[key] || key)];
const list = document.getElementById("reasons");
for (const text of reasons.length ? reasons : ["Sinais de risco acima do limite."]) {
  const item = document.createElement("li");
  item.textContent = text;
  list.appendChild(item);
}

document.getElementById("back").addEventListener("click", () => {
  location.href = "about:blank";
});

document.getElementById("proceed").addEventListener("click", () => {
  document.getElementById("confirm").style.display = "block";
  document.getElementById("typed").focus();
});

const typed = document.getElementById("typed");
const go = document.getElementById("go");
typed.addEventListener("input", () => {
  go.disabled = typed.value.trim().toLowerCase() !== domain.toLowerCase();
});

go.addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "allow-once", domain });
  location.href = target;
});

document.getElementById("always").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "allow-always", domain });
  location.href = target;
});

const tokenField = document.getElementById("token");
const allowField = document.getElementById("allowlist");
const statsBox = document.getElementById("stats");

// Storage is the only source of truth. Reading the token from the input instead
// let a slow initial load resolve after a save and clobber it with the old value.
async function refreshStats() {
  const { token } = await chrome.storage.local.get("token");
  if (!token) {
    statsBox.className = "";
    statsBox.textContent = "cole o token acima para ver o estado";
    return;
  }
  chrome.runtime.sendMessage({ type: "stats", token }, (response) => {
    if (!response || response.error) {
      statsBox.className = "bad";
      statsBox.textContent =
        `daemon nao respondeu: ${response ? response.error : "sem resposta"}\ninicie com:  fraudscand`;
      return;
    }
    statsBox.className = "ok";
    statsBox.textContent = JSON.stringify(response, null, 2);
  });
}

async function load() {
  const stored = await chrome.storage.local.get(["token", "allowlist"]);
  tokenField.value = stored.token || "";
  allowField.value = (stored.allowlist || []).join("\n");
  await refreshStats();
}

document.getElementById("save").addEventListener("click", async () => {
  const allowlist = allowField.value
    .split("\n")
    .map((line) => line.trim().toLowerCase().replace(/^www\./, ""))
    .filter(Boolean);
  await chrome.storage.local.set({ token: tokenField.value.trim(), allowlist });
  document.getElementById("saved").textContent = " salvo";
  await refreshStats();
});

load();

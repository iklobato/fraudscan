#!/usr/bin/env bash
# Manual deploy of fraudscan to the droplet. Run it from the repo root:
#   ./lib/fraudscan-site/deploy.sh
# It pushes lib/ + bin/, the landing page, installs the DNS dependency, wires the
# systemd unit and restarts the resolver, then verifies. Data stays on the server.
set -euo pipefail

# ---- fill these in --------------------------------------------------------
HOST="${HOST:?defina HOST=seu.dominio.com}"   # ssh target host (required)
SSH_USER="${SSH_USER:-root}"                  # user with sudo (root needs no sudo)
PUBLIC_IP="${PUBLIC_IP:?defina PUBLIC_IP=1.2.3.4}"  # the address routers point at
# ---------------------------------------------------------------------------

REMOTE_DIR="/opt/fraudscan"
DATA_DIR="/var/lib/fraudscan"
WWW_DIR="/var/www/fraudscan"
TARGET="${SSH_USER}@${HOST}"
SUDO=""; [[ "${SSH_USER}" == "root" ]] || SUDO="sudo"

command -v rsync >/dev/null || { echo "rsync nao encontrado nesta maquina" >&2; exit 1; }
[[ -d lib && -d bin ]] || { echo "rode a partir da raiz do repo (falta lib/ e bin/)" >&2; exit 1; }

echo ">> 1/4 enviando codigo para ${TARGET}:${REMOTE_DIR}"
rsync -a --delete --exclude 'data' --exclude '__pycache__' \
  --rsync-path="${SUDO} rsync" \
  lib bin "${TARGET}:${REMOTE_DIR}/"

echo ">> 2/4 enviando a landing page para ${WWW_DIR}"
rsync -a --rsync-path="${SUDO} rsync" \
  lib/fraudscan-site/page.template.html "${TARGET}:${WWW_DIR}/page.template.html"

echo ">> 3/4 dependencia, permissoes, systemd e restart"
ssh "${TARGET}" \
  "SUDO='${SUDO}' REMOTE_DIR='${REMOTE_DIR}' DATA_DIR='${DATA_DIR}' PUBLIC_IP='${PUBLIC_IP}' bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
${SUDO} apt-get update -qq
${SUDO} apt-get install -y -qq python3-dnspython
${SUDO} chown -R fraudscan:fraudscan "${REMOTE_DIR}" "${DATA_DIR}"
${SUDO} cp "${REMOTE_DIR}/lib/fraudscan-site/fraudsdns.service" /etc/systemd/system/fraudsdns.service
${SUDO} sed -i "s/REPLACE_WITH_DROPLET_IP/${PUBLIC_IP}/" /etc/systemd/system/fraudsdns.service
${SUDO} systemctl daemon-reload
${SUDO} systemctl enable fraudsdns >/dev/null 2>&1 || true
${SUDO} systemctl restart fraudsdns
REMOTE

echo ">> 4/4 verificando"
ssh "${TARGET}" \
  "systemctl is-active fraudsdns && python3 -c 'import dns.resolver; print(\"dnspython ok\")'"
echo ">> acompanhe os logs com: ssh ${TARGET} 'journalctl -u fraudsdns -f'"
echo ">> deploy concluido"

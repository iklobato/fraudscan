#!/usr/bin/env bash
# One-shot bootstrap for a fresh Ubuntu/Debian droplet.
#
#   git clone <repo> /opt/fraudscan && cd /opt/fraudscan
#   # set your real values in pyproject.toml [tool.fraudscan] (or via env), then:
#   sudo ./setup.sh
#
# Idempotent: safe to run again. The resolver (loopback) always comes up; the
# nginx/cert steps warn instead of aborting, since a wildcard cert (Android/DoT)
# needs DNS-01 that only you can complete.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "rode como root: sudo ./setup.sh" >&2; exit 1; }

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE="${INSTALL_DIR}/lib/fraudscan-site"
VENV="${INSTALL_DIR}/.venv"
PY="${VENV}/bin/python"
DATA_DIR="/var/lib/fraudscan"
WWW_DIR="/var/www/fraudscan"

echo ">> 1/9 pacotes"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip nginx ufw certbot gettext-base

echo ">> 2/9 dependencias python (venv, sem sujar o sistema)"
[[ -d "${VENV}" ]] || python3 -m venv "${VENV}"
"${VENV}/bin/pip" install --quiet --upgrade pip
"${VENV}/bin/pip" install --quiet dnspython pydantic pydantic-settings

echo ">> 3/9 lendo a config de pyproject.toml [tool.fraudscan]"
eval "$(cd "${INSTALL_DIR}" && "${PY}" - <<'PY'
import sys; sys.path.insert(0, "lib")
from config import settings as s
print(f"DOMAIN={s.domain}")
print(f"PUBLIC_IP={s.public_ip_str}")
print(f"ACME_EMAIL={s.acme_email}")
print(f"CERT_MODE={s.cert_mode}")
print(f"ENABLE_PORT53={int(s.enable_port53)}")
PY
)"
echo "   domain=${DOMAIN}  ip=${PUBLIC_IP}  cert=${CERT_MODE}"
if [[ "${DOMAIN}" == "dns.example.com" ]]; then
    echo "   AVISO: ainda no placeholder. Edite pyproject.toml [tool.fraudscan] (domain, public_ip, acme_email) e rode de novo." >&2
fi

echo ">> 4/9 usuario, diretorios, permissoes"
id fraudscan &>/dev/null || useradd -m -s /usr/sbin/nologin fraudscan
mkdir -p "${DATA_DIR}" "${WWW_DIR}"
chown -R fraudscan:fraudscan "${INSTALL_DIR}" "${DATA_DIR}"
install -m 644 "${SITE}/page.template.html" "${WWW_DIR}/page.template.html"

echo ">> 5/9 servico systemd do resolver (com sandbox)"
sed -e "s#__PYTHON__#${PY}#" -e "s#__INSTALL_DIR__#${INSTALL_DIR}#" \
    "${SITE}/fraudsdns.service" > /etc/systemd/system/fraudsdns.service
if [[ "${ENABLE_PORT53}" == "1" ]]; then
    sed -i "s#^ExecStart=\(.*\)fraudsdns.py#ExecStart=\1fraudsdns.py --public-port 53#" /etc/systemd/system/fraudsdns.service
    sed -i "s#^CapabilityBoundingSet=#CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE#" /etc/systemd/system/fraudsdns.service
fi
systemctl daemon-reload
systemctl enable --now fraudsdns
systemctl restart fraudsdns

echo ">> 6/9 primeira atualizacao das listas (usa a swap, pode demorar)"
sudo -u fraudscan env FRAUDSCAN_DATA="${DATA_DIR}" "${PY}" "${INSTALL_DIR}/lib/fraudscan.py" --update || \
    echo "   AVISO: --update falhou; rode manualmente depois." >&2

echo ">> 7/9 atualizacao semanal (timer)"
cat > /etc/systemd/system/fraudscan-update.service <<UNIT
[Unit]
Description=fraudscan: refresh public lists
[Service]
Type=oneshot
User=fraudscan
Environment=FRAUDSCAN_DATA=${DATA_DIR}
ExecStart=${PY} ${INSTALL_DIR}/lib/fraudscan.py --update
UNIT
cat > /etc/systemd/system/fraudscan-update.timer <<'UNIT'
[Unit]
Description=weekly fraudscan list refresh
[Timer]
OnCalendar=Sun 04:00
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now fraudscan-update.timer

echo ">> 8/9 firewall"
ufw --force default deny incoming
ufw --force default allow outgoing
for p in 22 443 853; do ufw allow "${p}/tcp"; done
[[ "${ENABLE_PORT53}" == "1" ]] && ufw allow 53
ufw --force enable

echo ">> 9/9 TLS + nginx"
mkdir -p /etc/nginx/stream.d /var/www/html
touch /etc/nginx/stream.d/dot-users.map
grep -q 'stream.d/\*.conf' /etc/nginx/nginx.conf || \
    printf '\nstream { include /etc/nginx/stream.d/*.conf; }\n' >> /etc/nginx/nginx.conf

if [[ ! -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
    if [[ "${CERT_MODE}" == "doh" ]]; then
        systemctl stop nginx || true
        certbot certonly --standalone -d "${DOMAIN}" --non-interactive --agree-tos -m "${ACME_EMAIL}" || \
            echo "   AVISO: certbot falhou (DNS aponta para este IP?)." >&2
    else
        echo "   CERT_MODE=full: o wildcard *.${DOMAIN} precisa de DNS-01. Rode, com o plugin do seu DNS:"
        echo "     certbot certonly --dns-<provedor> -d '${DOMAIN}' -d '*.${DOMAIN}' -m '${ACME_EMAIL}' --agree-tos"
        echo "   Depois: sudo nginx -t && sudo systemctl restart nginx"
    fi
fi

install -m 644 "${SITE}/nginx-limit.conf" /etc/nginx/conf.d/fraudscan-limit.conf
FRAUDSCAN_DOMAIN="${DOMAIN}" envsubst '${FRAUDSCAN_DOMAIN}' \
    < "${SITE}/nginx-fraudscan.conf.tmpl" > /etc/nginx/conf.d/fraudscan.conf
FRAUDSCAN_DOMAIN="${DOMAIN}" envsubst '${FRAUDSCAN_DOMAIN}' \
    < "${SITE}/nginx-dot.conf.tmpl" > /etc/nginx/stream.d/fraudscan-dot.conf

if nginx -t 2>/dev/null; then
    systemctl restart nginx
    echo ">> nginx no ar (DoH 443, DoT 853)"
else
    echo "   AVISO: nginx -t falhou (provavelmente o cert ainda nao existe)." >&2
    echo "   Resolva o cert, rode 'sudo nginx -t && sudo systemctl restart nginx'." >&2
fi

echo ""
echo ">> pronto. resolver: systemctl status fraudsdns | logs: journalctl -u fraudsdns -f"
echo ">> convide alguem:  sudo -u fraudscan ${PY} ${INSTALL_DIR}/bin/fraudscan-user add \"Nome\""

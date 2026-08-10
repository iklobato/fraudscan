# Hardening do droplet

Ordem: firewall, SSH, fail2ban. Faça com uma sessão SSH já aberta, pra não se
trancar do lado de fora.

## 1. SSH só por chave

```bash
sudo cp /opt/fraudscan/lib/fraudscan-site/hardening/sshd-fraudscan.conf \
        /etc/ssh/sshd_config.d/00-fraudscan.conf
sudo sshd -t                         # valida a config
sudo systemctl reload ssh
# NAO feche a sessao atual: abra uma NOVA pra confirmar que ainda entra.
```

Mais forte ainda: em vez de deixar a 22 aberta pra todo mundo, libere só o seu IP
no firewall (que já está ligado pelo cloud-init):

```bash
sudo ufw allow from SEU_IP to any port 22 proto tcp
sudo ufw delete allow 22/tcp        # tira a regra aberta
```

## 2. fail2ban (banir quem faz brute-force de SSH)

```bash
sudo apt-get install -y fail2ban
sudo cp /opt/fraudscan/lib/fraudscan-site/hardening/fail2ban-sshd.local \
        /etc/fail2ban/jail.d/fraudscan-sshd.local
# edite o arquivo e coloque seu IP em ignoreip pra nunca se auto-banir
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd
```

## 3. Rate limit já aplicado no nginx

- **DoH (443):** 30 req/s por IP (`nginx-limit.conf`), já existia.
- **DoT (853):** 10 conexões simultâneas por IP (`nginx-dot.conf`), novo. Recarregue
  o nginx depois de subir o config novo: `sudo nginx -t && sudo nginx -s reload`.

## Por que NÃO tem fail2ban no DoH/DoT

Duas razões, pra você não gastar tempo com isso:

1. **O IP do atacante não aparece nos logs certos.** O nginx tem `access_log off`
   no `/u/` (pra não gravar o token na URL), e o resolver enxerga só o `127.0.0.1`
   do nginx, não o IP real de quem chamou. Então não dá pra banir por IP a partir
   desses logs.
2. **As credenciais são fortes demais pra brute-force.** Token DoH = 96 bits,
   slug DoT = 64 bits (depois do hardening). Adivinhar isso por tentativa, cada
   uma custando um handshake TLS, não é viável. O rate limit do nginx já corta
   qualquer tentativa em volume.

O risco real do DoH/DoT não é brute-force, é **vazar o link** (print, histórico do
navegador, WhatsApp). Contra isso a defesa é: um credential por pessoa e revogar
na hora (`fraudscan-user revoke <slug>`), mais os logs `fraudscan.doh` que mostram
código inválido sendo testado.

## 4. Conferir as permissões do cofre

O SQLite guarda os tokens dos usuários. Garanta dono e permissão apertada:

```bash
sudo chown -R fraudscan:fraudscan /var/lib/fraudscan
sudo chmod 700 /var/lib/fraudscan
sudo chmod 600 /var/lib/fraudscan/fraudscan.sqlite* /var/lib/fraudscan/daemon-token 2>/dev/null || true
```

Cuidado com backup do `fraudscan.sqlite`: ele é o cofre das credenciais.

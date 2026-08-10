# fraudscan + AdGuard Home

O AdGuard Home passa a ser o transporte: ele termina DoH/DoT, bloqueia
anuncio/rastreador com listas prontas, e serve a lista de fraude que o fraudscan
gera. O `fraudsdns.py`, os configs `nginx-dot.conf`/`nginx-fraudscan.conf` e o
`fraudscan-user` deixam de ser necessarios.

Divisao de trabalho:

- **AdGuard**: DNS + DoH + DoT, cache, por-pessoa (ClientID), e as listas de
  anuncio/rastreio (hagezi, OISD).
- **fraudscan**: so o cerebro. Roda o scanner e cospe `fraud-blocklist.txt`, que
  o AdGuard consome como mais uma lista.

## 1. Instalar o AdGuard Home

```bash
curl -s -S -L https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh | sh -s -- -v
# abre a interface em http://IP:3000, cria login e senha
```

A porta 53 fica em `127.0.0.1` e nas redes liberadas; DoH/DoT ficam abertos. O
firewall do `cloud-init.yaml` ja abre 443 e 853.

## 2. Listas de bloqueio

Em **Filters -> DNS blocklists -> Add blocklist**, adicione:

| Nome | URL |
|---|---|
| hagezi pro (ads+rastreio+marketing) | `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt` |
| OISD big (ads+rastreio) | `https://big.oisd.nl/` |
| fraudscan (fraude) | `/var/lib/fraudscan/fraud-blocklist.txt` |

O AdGuard aceita caminho de arquivo local como fonte de lista. Deixe o intervalo
de atualizacao em 1h (Settings -> General) para a lista de fraude ser relida sem
precisar de API.

## 3. TLS / DoH / DoT

Em **Settings -> Encryption**:

- Server name: `dns.example.com`
- Certificado: `/etc/letsencrypt/live/dns.example.com/fullchain.pem`
- Chave: `/etc/letsencrypt/live/dns.example.com/privkey.pem`
- HTTPS (DoH) na 443, DoT na 853.

O AdGuard renova sozinho? Nao. Mantenha o certbot e um hook que reinicia o
AdGuard depois da renovacao:

```
# /etc/letsencrypt/renewal-hooks/deploy/adguard.sh
#!/bin/sh
systemctl restart AdGuardHome
```

## 4. Uma pessoa = um ClientID (substitui o fraudscan-user)

O AdGuard carrega a credencial no mesmo lugar que voce ja usava:

- **iPhone (DoH)**: `https://dns.example.com/dns-query/<clientid>`
- **Android (DoT)**: `<clientid>.dns.example.com`

Passos:

1. **Settings -> DNS settings -> Access settings -> Allowed clients**: coloque os
   ClientIDs. So quem estiver nessa lista e respondido. Isso mantem o servico
   fechado, do mesmo jeito que o mapa do nginx fazia.
2. **Clients -> Add client**: um por pessoa, com o mesmo ClientID, se quiser
   estatistica e regras por pessoa.

ClientID so aceita `a-z`, `0-9` e `-`. Diferenca honesta: o ClientID e um nome,
nao um token secreto como antes. Quem fecha o acesso e a lista de allowed
clients, nao o segredo do link. Se quiser link imprevisivel, use um ClientID
aleatorio (ex: `p-8f3k2a`).

### Perfil do iPhone (.mobileconfig)

O mesmo perfil de antes, so trocando a URL do DoH para a do AdGuard. Gere na mao
ou reaproveite `UserSite.profile` apontando `ServerURL` para
`https://dns.example.com/dns-query/<clientid>`.

## 5. fraudscan gera a lista de fraude (systemd)

`/etc/systemd/system/fraudscan-export.service`:

```ini
[Unit]
Description=fraudscan: atualiza feeds e exporta a lista de fraude para o AdGuard

[Service]
Type=oneshot
User=fraudscan
Environment=FRAUDSCAN_DATA=/var/lib/fraudscan
ExecStart=/opt/fraudscan/bin/fraudscan --update --export-dns /var/lib/fraudscan/fraud-blocklist.txt
```

`/etc/systemd/system/fraudscan-export.timer`:

```ini
[Unit]
Description=roda o export do fraudscan todo dia

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl daemon-reload
systemctl enable --now fraudscan-export.timer
systemctl start fraudscan-export.service   # primeira geracao agora
```

## O que a lista de fraude cobre (e o que voce perde)

`fraud-blocklist.txt` = feeds de phishing (OpenPhish, URLhaus) + todo dominio com
veredito guardado score >= 75.

O que muda em relacao ao resolver antigo: some o "escaneia na primeira visita".
O resolver antigo, quando via um dominio desconhecido, enfileirava, escaneava e
bloqueava segundos depois. O AdGuard so bloqueia o que ja esta na lista. Entao um
golpe novo so entra depois que o fraudscan escanear ele e reexportar.

Para nao perder cobertura, alimente o scanner em lote com dominios candidatos
(ex: os NRD do dia que parecem loja) e deixe o export do dia recolher os
vereditos. Sem isso, a lista de fraude cresce so pelos feeds de phishing.

## O que aposentar

- `bin/fraudscand`, `lib/fraudsdns.py` (o AdGuard e o resolver agora)
- `lib/fraudscan-site/nginx-dot.conf`, `nginx-fraudscan.conf` (DoH/DoT sao do AdGuard)
- `bin/fraudscan-user` (ClientID + allowed clients no lugar)
- os jobs launchd de resolver, se existirem no servidor

O cerebro que fica: `lib/fraudscan.py` (scanner + `--update` + `--export-dns`).

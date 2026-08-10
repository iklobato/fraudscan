# fraudscan: instalação

Três passos. Tudo roda nesta máquina; nada é enviado para fora.

## 1. Suba o daemon

```bash
fraudscand            # em primeiro plano, para ver o que acontece
```

Para deixar rodando sempre, instale o serviço do launchd:

```bash
fraudscan-service install    # daemon + atualização semanal das listas
fraudscan-service status
```

## 2. Carregue a extensão

Chrome ou Brave: `chrome://extensions` → ligue **Modo do desenvolvedor** →
**Carregar sem compactação** → escolha esta pasta:

```
<repo>/lib/fraudscan-extension
```

## 3. Cole o token

Abra os **Detalhes** da extensão → **Opções da extensão**, e cole o conteúdo de:

```bash
cat <repo>/data/daemon-token
```

O quadro "Estado do daemon" deve mostrar o JSON de estatísticas. Se mostrar erro,
o daemon não está rodando.

## Como saber que está funcionando

```bash
fraudscand --verdict example.com     # deve dar FRAUDE PROVAVEL
```

Abra `example.com` no navegador: você deve cair na página de aviso, em vez de
ver o texto "Example Domain".

Esse endereço é um domínio de teste reservado, marcado como bloqueado de
propósito. Não use um site de golpe real para testar: quando ele sai do ar (o
que costuma acontecer em dias), deixa de abrir para todo mundo, e o teste
passaria mesmo sem proteção nenhuma.

## Manutenção

```bash
fraudscan --update                # renova Tranco, NRD e feeds de phishing
fraudscan --export-extension      # regenera blocklist + filtro da extensão
fraudscan --export-dns            # lista para NextDNS/AdGuard/Pi-hole
fraudscand --stats                # o que o daemon está fazendo
```

O serviço do launchd já faz `--update` e `--export-extension` toda semana.
Depois de um `--export-extension`, recarregue a extensão em `chrome://extensions`
para ela pegar os dados novos.

## Para desinstalar

```bash
fraudscan-service uninstall
```
E remova a extensão em `chrome://extensions`.

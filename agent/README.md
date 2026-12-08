# Agente Local — Assinador Digital (Fase 1: Login e Keystore)

Agente local em Go que serve a interface web exclusivamente em `localhost` (`127.0.0.1`), abre o keystore PKCS#12 do usuário solicitando a senha (PIN) em janela nativa do sistema operacional, comprova a posse da chave privada e registra o nome completo do titular no log interno de 200 linhas.

## Como executar

```powershell
cd agent
go run ./cmd/agent
```

Opções disponíveis:
- `-addr 127.0.0.1:47801` — endereço loopback (rejeita `0.0.0.0` e qualquer IP não-loopback).
- `-ttl 60s` — tempo máximo que o keystore fica aberto sem uso (reiniciado a cada operação com a chave).
- `-open=true` — abre o navegador automaticamente na página de login.

### Fluxo na tela de login

1. Clique no botão **🔑 Selecionar** para escolher o arquivo `.p12`/`.pfx` no seletor nativo.
2. Clique em **Entrar com Certificado Digital**.
3. Digite a senha na **janela nativa** aberta pelo agente (a senha nunca passa pelo navegador).
4. O agente comprova criptograficamente a posse da chave privada e registra o **nome completo do usuário** no log (tanto no terminal quanto em `/log`).

## Compilar binários (Windows sem console e Linux)

```powershell
# Windows (x64, oculta a janela de console e roda na bandeja do sistema)
go build -ldflags "-H=windowsgui" -o bin/assinador-agent.exe ./cmd/agent

# Linux (x64, puro Go sem CGO)
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"; go build -o bin/assinador-agent-linux ./cmd/agent
```

## Testes automatizados

```powershell
go test -v ./...
```

# Notas — Análise do Assinador (15/12/2026)

Análise do repositório completo: agente Go, servidor Spring Boot, UI, testes e `plano.md`.

A base do agente está bem feita (bind só em loopback, anti-DNS-rebinding, cookie de bootstrap, PIN em janela nativa). O servidor ainda é essencialmente um mock, e isso abre buracos sérios de autenticação e de assinatura.

## Como funciona hoje

- **Agente (Go):** roda na bandeja, serve a UI em `127.0.0.1:47801`, abre o .p12 com um decodificador PKCS#12 próprio, mantém a chave aberta por 60 s e repassa tudo ao servidor (`serverapi.Client`) com token Bearer.
- **Servidor (Spring):** login por desafio-resposta, autocadastro por CPF e motor de fluxo (assinar, recolher, reenviar, encaminhar, reincluir pulado) — tudo **em memória**, com usuários e documentos de exemplo pré-carregados.
- **Ainda não existe** (previsto no plano): PostgreSQL, Flyway, Docker, HTTPS, PDFBox/PAdES, página de assinaturas, validação de cadeia ICP-Brasil.

## Falhas críticas (segurança)

1. **Login aceita qualquer certificado autoassinado.** `AuthService.login` só faz `checkValidity()` + prova de posse. Não há validação de cadeia, âncora ICP-Brasil/AC-Defesa nem LCR/OCSP. O próprio teste de integração faz login com certificado autoassinado.
2. **Personificação de qualquer usuário.** `UserService.findOrRegisterFromAgent` busca por CPF e **sobrescreve fingerprint e nome** com o do certificado novo. Um autoassinado com `CN=FULANO:<CPF da vítima>` entra como a vítima. A regra RF05 (renovação por CPF) só é segura depois de validar a cadeia.
3. **O servidor ignora a assinatura.** `DocumentController.signDocument` repassa só o `certFingerprint`; o `signatureBase64` é descartado. Qualquer um com o token "assina" chamando `POST /api/documents/{id}/sign` sem chave. O fingerprint vem do cliente e não é comparado com o certificado cadastrado do usuário.
4. **Nenhuma assinatura vai para o PDF.** O agente assina o SHA-256 do arquivo inteiro (assinatura crua, não PAdES) e o servidor não modifica o PDF. Pelo plano, o servidor deveria preparar o `ByteRange` e o agente assinar os atributos CMS.
5. **HTTP puro, e servidor só em `127.0.0.1`.** Token Bearer e PDFs trafegam sem TLS (`config.yaml` com `scheme: http`). Com `server.address: 127.0.0.1` no `application.yml`, nenhuma outra máquina alcança o servidor.

## Falhas importantes (funcionamento)

6. **Nada sobrevive a um restart.** Usuários, documentos e a chave HMAC dos tokens (gerada aleatoriamente em `TokenService()` a cada subida) somem; todo agente logado passa a receber 401.
7. **Dados de exemplo presos ao primeiro usuário.** `ensureExampleTreeSeeded` roda uma única vez e amarra os 6 documentos a quem logar primeiro. Código de demonstração misturado com código de produção.
8. **Logout não invalida o token.** Token stateless de 8 h; `/logout` só escreve no log.
9. **Validação de PDF é só o prefixo `%PDF-`.** O plano (RF10) exige parsing completo e rejeição de PDFs criptografados ou já assinados.
10. **Entradas ruins viram 500 em vez de 400.** JSON malformado em `signers` lança `JsonProcessingException`; um `null` na lista causa NPE em `ConcurrentHashMap.get(null)`. Nenhum dos dois é tratado no `ApiExceptionHandler`.
11. **`/api/auth/challenge` sem autenticação nem rate limit.** Um flood enche o mapa de nonces, que só é limpo quando outro desafio é emitido.

## Repositório e processo

12. **A pasta `server/` inteira não está no git**, e o agente tem ~800 linhas modificadas sem commit. O backend hoje só existe no disco local.
13. **Binários (`.exe`, Linux) e os dois `.p12` de teste estão versionados.** O `.gitignore` foi ajustado depois de eles já estarem rastreados. Se o repositório `icemagno/assinador` for público, os keystores estão expostos. Remover do índice com `git rm --cached`.

## Menores

- **Decodificador PKCS#12 próprio (~1.200 linhas, incluindo RC2):** muito código de criptografia para manter; o `go-pkcs12` está no `go.mod` mas só é usado nos testes. Sem teto para iterações do KDF — um .p12 com valor absurdo trava o agente.
- **PIN vira `string`** (`zenity.Entry` e `decodePKCS12(..., string(pin))`), então o `clear(pin)` não apaga todas as cópias na memória.
- **Código de bootstrap reutilizável indefinidamente** e visível na linha de comando do `rundll32` para outros processos locais.
- **CSP com `'unsafe-inline'`** para scripts, embora só o `log.html` use script inline.
- **Confirmação pode expirar com o diálogo aberto:** se o usuário demorar mais de 60 s na janela de confirmação, a chave fecha e o PIN é pedido em seguida.
- **`go.mod` exige Go 1.26**, mas o README e o plano falam em 1.23+.
- **`currentStep` errado com etapas puladas** (usa contagem de assinaturas), gerando "etapa X de Y" incoerente na UI.

## Ordem sugerida de correção

1. Validar cadeia contra âncoras ICP-Brasil/AC-Defesa (fecha 1 e 2).
2. Verificar a assinatura no servidor e amarrá-la ao certificado cadastrado (3).
3. Implementar PAdES com PDFBox (4).
4. Commitar `server/` e tirar binários e `.p12` do git.
5. HTTPS, PostgreSQL e chave de token persistente.

# Assinador Digital — Especificação Técnica e Arquitetural

> Documento para avaliação técnica (arquitetura, segurança, criptografia e infraestrutura).
> Estado de referência: versão 0.1.0, 16/12/2026. As decisões datadas estão em [DECISOES.md](DECISOES.md) e os requisitos em [plano.md](plano.md).

---

## 1. Objetivo e escopo

Sistema de **assinatura digital de PDFs em fluxo sequencial** para ambiente militar, com certificados ICP-Brasil / AC-Defesa.

- Assinatura **PAdES Baseline B-B** (ETSI EN 319 142-1), visível, com card por signatário.
- O documento percorre uma **ordem definida de signatários**; cada um assina no seu turno.
- A **chave privada nunca sai do computador do usuário**: o servidor prepara o PDF, o agente local assina, o servidor confere e grava.
- O **documento assinado nunca é apagado nem alterado**: cada assinatura é uma atualização incremental (só acrescenta bytes ao fim do arquivo).
- Modelo de identidade: **autocadastro soberano** pelo certificado (nome e CPF vêm do certificado) e gestão descentralizada (não há administrador). O usuário nunca é removido, e os certificados antigos ficam guardados para sempre, para validar documentos antigos.

Fora do escopo da v1: leitor de PDF embutido, carimbo do tempo / LTV (PAdES B-T/B-LT), auditoria imutável, validação de cadeia ICP-Brasil (planejada).

---

## 2. Visão geral da arquitetura

```mermaid
flowchart LR
    subgraph Estação do usuário
        B[Navegador<br/>UI HTML/JS]
        A[Agente local Go<br/>127.0.0.1:47801]
        K1[(Arquivo .p12/.pfx)]
        K2[(Token USB / smartcard<br/>PKCS#11)]
        K3[(Repositório de<br/>certificados do Windows)]
        B -- HTTP loopback<br/>cookie de sessão --> A
        A --- K1
        A --- K2
        A --- K3
    end

    subgraph Servidor
        S[Servidor Java 21<br/>Spring Boot 3.4]
        DB[(PostgreSQL 16)]
        FS[(Disco: PDFs<br/>somente leitura)]
        S --- DB
        S --- FS
    end

    A -- REST + token Bearer --> S
```

| Componente | Papel |
|---|---|
| **UI** (HTML/CSS/JS puro, embutida no agente) | Telas de login, árvore de pastas por usuário, painel de detalhes e upload. Não toca em chave nem em PIN. |
| **Agente local** (Go, binário único) | Mantém a chave e as janelas nativas de PIN e confirmação, monta e assina o CMS, confere o PDF preparado e serve a UI em loopback. Fica na bandeja do sistema. |
| **Servidor** (Java/Spring) | Identidade, fluxo, preparação e finalização PAdES (PDFBox + BouncyCastle), armazenamento, concorrência e auditoria. |
| **PostgreSQL** | Estado do fluxo, certificados, versões (hash), leases, tokens revogados e auditoria. |
| **Disco** | Um arquivo PDF por documento, crescendo só por atualização incremental. |

---

## 3. Stack tecnológica

| Camada | Tecnologia |
|---|---|
| Agente | Go 1.26, sem cgo; `golang.org/x/sys/windows` (CryptoAPI/CNG, Win32), `fyne.io/systray`, `ncruces/zenity` (seletor de arquivos), `software.sslmate.com/src/go-pkcs12` |
| PKCS#11 | Chamada direta às funções `C_*` da DLL do fabricante (sem cgo, sem wrapper) |
| Servidor | Java 21, Spring Boot 3.4.3 (Web, JDBC, Actuator), Flyway |
| PDF / CMS | Apache PDFBox 3.0.7, BouncyCastle `bcpkix` 1.80 |
| Banco | PostgreSQL 16. Em desenvolvimento: embutido (zonky `embedded-postgres` 2.1.0); em produção: contêiner `postgres:16` |
| UI | HTML/CSS/JS puro, sem framework e sem build |

---

## 4. Agente local

### 4.1 Provedores de chave — um único caminho comum

Três origens de chave implementam a mesma interface. Daí em diante, **login, sessão de chave, novo pedido de PIN e assinatura são o mesmo código**.

```go
type KeyProvider interface {
    Discover(ctx) ([]KeySource, error)        // escolher/detectar a origem
    Open(ctx, src, pin) (KeySession, error)   // abrir (login no token, decifrar o .p12…)
}
type KeySession interface {
    Certificate() *x509.Certificate
    Chain() []*x509.Certificate
    Signer() (crypto.Signer, error)           // a chave nunca é exposta em bytes
    Close() error
}
```

| Provedor | Descoberta | PIN | Assinatura |
|---|---|---|---|
| **Arquivo PKCS#12** | Seletor de arquivo nativo | Janela nativa do agente | Em memória (`crypto.Signer`); decodificador próprio BER/DER, RC2/3DES/AES |
| **Token USB (PKCS#11)** | Consulta a cada 2 s na tela de login; token inserido → PIN pedido na hora | Janela nativa do agente, com aviso de "poucas tentativas" / "última tentativa"; token bloqueado é recusado sem gastar tentativa | No token: `CKM_RSA_PKCS` sobre o DigestInfo; `CKM_ECDSA` (r‖s → DER) |
| **Certificado do Windows** | Seletor nativo de certificados do Windows (`CryptUIDlgSelectCertificateFromStore`), só certificados pessoais com chave privada | Janela do Windows ou do fabricante | CNG `NCryptSignHash` (preferida); CryptoAPI como reserva |

**Detalhes do PKCS#11 nativo (Windows):** empacotamento de 1 byte e `CK_ULONG` de 32 bits, como o Cryptoki exige no Windows. Os buffers passados à DLL ficam em memória `LocalAlloc`, fora do heap do Go, e os que guardaram o PIN são zerados antes de liberar. Todas as chamadas a uma mesma biblioteca são serializadas por mutex. Bibliotecas conhecidas: SafeSign `aetpkss1.dll` (G&D StarSign, usado pela AC Defesa), SafeNet `eTPKCS11.dll`, IDPrime, Watchdata, Feitian, Athena e OpenSC; outras podem ser declaradas no `config.yaml`. Um token visto por duas bibliotecas aparece uma vez só. Se outro componente do fabricante no mesmo processo reiniciar a biblioteca, o agente reinicializa e tenta de novo, sem gastar tentativa de PIN.

**Validado com hardware real:** G&D StarSign CUT (Sm@rtCafe Expert 6.0), certificado A3 AC Defesa, RSA 2048: login, leitura da cadeia e assinatura.

### 4.2 Sessão de chave

- **TTL deslizante de 60 s**: a chave fica aberta por até 1 min sem uso e o prazo reinicia a cada uso. Expirou, a próxima assinatura pede o PIN de novo, **sem logout**.
- Ao reabrir, o agente confere que o certificado é o **mesmo** do usuário logado (fingerprint SHA-256).
- **Toda assinatura** abre antes a janela nativa de confirmação com a **declaração de leitura e concordância**. Sem o "sim", nada é assinado.

### 4.3 Servidor HTTP local (endurecimento)

- Escuta só em loopback (recusa `0.0.0.0` e endereços não-loopback).
- Bootstrap por **código secreto de uso único** (aberto pela bandeja) trocado por **cookie HttpOnly, SameSite=Strict**.
- **Allowlist de `Host`** (anti-DNS-rebinding) e checagem de `Origin`.
- Cabeçalhos: CSP `default-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- O PIN nunca passa pelo navegador nem pela rede.
- Limites: upload de 50 MB e keystore de 2 MB.

### 4.4 API local (UI → agente)

| Método | Caminho | Função |
|---|---|---|
| GET | `/local/api/status`, `/local/api/providers` | Estado da sessão e provedores disponíveis |
| GET | `/local/api/backend` | Saúde do servidor (`/actuator/health`), exibida na UI |
| GET | `/local/api/tokens` | Tokens conectados (sem PIN) |
| POST | `/local/api/tokens/{id}/select` · `/local/api/keystore/select?provider=pkcs12\|windows` | Escolha da origem da chave |
| POST | `/local/api/login` · `/local/api/logout` | Login (PIN + prova de posse + servidor) / logout (revoga o token) |
| GET/POST | `/local/api/tree`, `/users`, `/documents…` | Proxy autenticado para o servidor |
| POST | `/local/api/documents/{id}/sign` | Confirmação → prepare → verificação → CMS → finalize |

---

## 5. Servidor

### 5.1 Organização

| Pacote | Responsabilidade |
|---|---|
| `auth` | Desafio-resposta, emissão e revogação de token |
| `users` | Autocadastro por CPF e histórico 1:N de certificados |
| `documents` | Fluxo (etapas, posse, ações do remetente), upload, download |
| `signing` | Página de assinaturas, preparação PAdES, verificação do CMS, card visual |
| `storage` | Gravação atômica e append-only, conferência de integridade |
| `audit` | Registro de eventos |
| `config`, `db` | Banco embutido/externo, utilitários JDBC |
| `dev` | Dados fictícios (desligados em produção) |

### 5.2 API REST

| Método | Caminho | Função |
|---|---|---|
| GET | `/api/auth/challenge` | Nonce de 60 s |
| POST | `/api/auth/login` | Certificado + cadeia + assinatura do nonce → token |
| POST | `/api/auth/logout` | Revoga o token (`jti`) |
| GET | `/api/users`, `/api/tree` | Usuários e árvore de pastas por detentor |
| POST | `/api/documents` | Upload (multipart: PDF + ordem de signatários) |
| GET | `/api/documents/{id}` · `/content` | Detalhe · download da versão atual (assinada ou não) |
| POST | `/api/documents/{id}/signatures/prepare` | Gera o PDF preparado e abre um lease de 2 min |
| POST | `/api/documents/{id}/signatures/finalize` | Recebe o CMS, confere e grava |
| POST | `/api/documents/{id}/cancel`, `recall`, `resend`, `forward`, `reinvite` | Ações do remetente |

---

## 6. Assinatura PAdES

### 6.1 Perfil

| Item | Valor |
|---|---|
| Padrão | PAdES Baseline **B-B**, `SubFilter = ETSI.CAdES.detached` |
| CMS | SignedData destacado; atributos assinados: `contentType`, `messageDigest`, `signingCertificateV2` (ESSCertIDv2 + IssuerSerial) |
| Hora da assinatura | Na entrada `/M` do dicionário (hora do **servidor**). **Sem** o atributo `signing-time` no CMS (vedado no B-B; o servidor recusa) |
| Declaração de leitura | Na entrada `/Reason`, coberta pela própria assinatura |
| Algoritmos | SHA-256; RSA PKCS#1 v1.5 ou ECDSA |
| Reserva de `/Contents` | 32 KiB |

### 6.2 Fluxo prepare → assinar → finalize

```mermaid
sequenceDiagram
    participant UI
    participant AG as Agente
    participant SV as Servidor
    UI->>AG: assinar documento X
    AG->>AG: confirmação nativa (declaração de leitura)
    AG->>SV: GET conteúdo atual (base)
    AG->>SV: prepare(certFingerprint)
    SV->>SV: confere turno, slot, certificado do usuário
    SV->>SV: PDFBox: campo + card + /M + /Reason, increment
    SV-->>AG: PDF preparado + SHA-256 da base + leaseId (2 min)
    AG->>AG: confere: hash da base, preparado = base + increment,<br/>ByteRange no increment, lacuna toda zerada
    AG->>AG: PIN (se a chave fechou) e assinatura do CMS
    AG->>SV: finalize(leaseId, CMS, readDeclarationAccepted=true)
    SV->>SV: BC: assinatura, SID = certificado, signingCertificateV2,<br/>sem signing-time; grava o hex na lacuna
    SV->>SV: append no disco + versão + etapa + avança o fluxo (1 transação)
    SV-->>AG: documento atualizado
```

**Por que a conferência dupla:** o servidor não assina nada e o agente não confia cegamente no servidor. O agente só assina se o PDF preparado for **exatamente** o documento atual mais um incremento, com a assinatura cobrindo o arquivo inteiro. O servidor só grava se o CMS for do certificado do usuário da vez, sobre aqueles bytes.

### 6.3 Página de assinaturas e card visual

- No upload (versão 1), é acrescentada incrementalmente uma página de assinaturas em branco no fim do documento.
- Grade de **20 slots** (4 colunas, card de 124,75 × 56 pt em A4). O slot é alocado na hora da assinatura, sem lacunas.
- Card: brasão (`deploy/config/brasao.png`, ou um quadrado branco), "ASSINADO DIGITALMENTE", nome, CPF mascarado, emissor, data/hora (America/Sao_Paulo). A fonte é reduzida até 4,5 pt e, se ainda não couber, o texto ganha reticências.
- **Provisório:** o layout definitivo da página e a pré-criação dos campos ficam para a fase F5.

---

## 7. Modelo de dados

Esquema em [`V1__esquema_inicial.sql`](server/src/main/resources/db/migration/V1__esquema_inicial.sql) (Flyway). As integridades ficam **no banco**, não só na aplicação.

| Tabela | Conteúdo | Invariantes principais |
|---|---|---|
| `users` | CPF (único), nome, e-mail | CPF com 11 dígitos |
| `user_certificates` | DER, fingerprint SHA-256 (único), hash da chave pública, DN, série, validade, hierarquia | **Trigger impede DELETE e alteração de identidade**; hierarquia ∈ {ICP_BRASIL, AC_DEFESA, NAO_VERIFICADA} |
| `documents` | Remetente, detentor, status, versão atual, `revisao_fluxo`, slots, caminho do arquivo | Detentor = remetente fora de EM_ASSINATURA; caminho único e validado; capacidade ≥ 20 |
| `document_versions` | Nº, tipo (ORIGINAL, COM_PAGINA_ASSINATURAS, ASSINADA), SHA-256, tamanho | Histórico de hashes (o arquivo é um só) |
| `signature_steps` | Ordem, signatário, status, slot, certificado usado, versão assinada, data da declaração de leitura | Uma etapa ATUAL por documento (índice parcial); ASSINADA ⇔ todos os campos de assinatura preenchidos; o certificado pertence ao signatário (FK composta) |
| `signing_leases` | Reserva de assinatura: versão base, revisão, slot, certificado, expiração, resultado | **Um lease aberto por documento** (índice parcial) |
| `revoked_tokens` | `jti` revogados até o vencimento | — |
| `audit_events` | Evento, usuário, documento, certificado, IP (`inet`), detalhes (`jsonb`) | — |

Identificadores são **UUID**. O certificado é identificado pelo **SHA-256 do DER**, o mesmo hash do `signingCertificateV2`.

---

## 8. Armazenamento e integridade

- **Um arquivo por documento**: `documents/AAAA/MM/<uuid>.pdf`. Não há cópias por versão.
- **Append-only**: a gravação é recusada se o novo conteúdo não começar, byte a byte, com o atual (cujo SHA-256 também é conferido).
- **Troca atômica** com cópia de segurança temporária. Se a transação do banco falhar, o arquivo é restaurado (a gravação acompanha o commit e o rollback).
- Arquivos ficam **somente leitura** no sistema de arquivos.
- **Integridade na leitura**: o SHA-256 é conferido com o registrado. Uma divergência é registrada como alteração fora do sistema.
- PDFs preparados ficam em `tmp/<leaseId>.pdf` e são apagados no commit.
- **Backup** = dump do banco + cópia da pasta de PDFs.

---

## 9. Concorrência

- **Regra de negócio**: só o detentor da vez assina.
- **Lease de 2 min** por documento, aberto no prepare: no máximo um aberto (garantido pelo banco). No prepare seguinte, um lease vencido vira EXPIRADO e um lease antigo do próprio usuário vira DESCARTADO; um lease ativo de outro usuário dá 409.
- **Lock pessimista** (`SELECT … FOR UPDATE`) no documento durante finalize e ações do remetente.
- **Checagem otimista**: o finalize confere a `versao_base` e a `revisao_fluxo` do lease. Se o fluxo mudou no meio (recolher, cancelar…), a assinatura é recusada.
- As ações do remetente são bloqueadas enquanto houver lease ativo.

---

## 10. Autenticação e sessão

1. O agente pede um **nonce** (60 s, uso único) e o assina com a chave do usuário, depois de provar a posse localmente.
2. O servidor confere a assinatura do nonce com o certificado enviado, confere a validade e extrai o CPF. Fingerprint conhecido → login. CPF novo → autocadastro. CPF conhecido com certificado novo → **novo registro de certificado**, sem sobrescrever o antigo.
3. Token **HMAC** (`userId|exp|jti`), validade de 8 h, chave persistida em arquivo (no contêiner, segredo montado). O logout grava o `jti` em `revoked_tokens`.
4. Certificado vencido é recusado no agente e no servidor.

---

## 11. Segurança

### 11.1 Ameaças tratadas

| Ameaça | Mitigação |
|---|---|
| Servidor comprometido induzir assinatura de outro conteúdo | O agente confere o PDF preparado (base idêntica + increment + ByteRange + lacuna zerada) antes de assinar |
| Assinatura com certificado de outra pessoa | O servidor exige que o CMS seja do certificado cadastrado para o usuário da vez (FK composta no banco) |
| Alteração ou remoção de documento assinado | Append-only + somente leitura + SHA-256 por versão + conferência na leitura |
| Duas assinaturas simultâneas | Lease único + `FOR UPDATE` + revisão otimista |
| Site malicioso acionar o agente local | Loopback, bootstrap com segredo, cookie SameSite=Strict, allowlist de Host/Origin, CSP |
| PIN interceptado | O PIN só existe na janela nativa e na memória do agente; nunca vai à rede nem ao navegador |
| Bloqueio acidental do token | Aviso de poucas/última tentativa; token bloqueado é recusado sem tentar o PIN |
| "Não li o que assinei" | Declaração de leitura obrigatória em toda assinatura, gravada no `/Reason` (dentro da assinatura) e no banco |
| Token de sessão roubado após logout | Revogação por `jti` |

### 11.2 Lacunas conhecidas (para decisão)

| Lacuna | Impacto | Encaminhamento |
|---|---|---|
| **Cadeia de certificação não validada** (todos entram como `NAO_VERIFICADA`) | Um certificado autoassinado com CPF alheio conseguiria se cadastrar | Validar a cadeia ICP-Brasil/AC-Defesa + LCR/OCSP no login (truststore planejado) |
| **Tráfego agente ↔ servidor em HTTP** no ambiente atual | Token e dados expostos na rede | TLS no servidor (proxy reverso) antes da produção |
| Certificado do Windows **importado sem proteção** assina sem senha | Quem usar a sessão do Windows pode assinar (resta só a confirmação do agente) | Decidir entre aceitar ou exigir chave em hardware/protegida |
| Reuso de PIN pelo CSP do fabricante no modo Windows | O TTL de 60 s do agente não força um novo PIN | Inerente ao CSP; preferir o modo Token USB |
| PAdES **B-B** (sem carimbo do tempo / LTV) | A validação de longo prazo depende de a cadeia e as LCRs continuarem disponíveis | Evoluir para B-T/B-LT com TSA |
| Auditoria em tabela comum | Não é imutável perante o DBA | Futuro (cadeia de hashes / blockchain) |
| CSP do agente com `'unsafe-inline'` | Superfície de XSS maior na UI local | Mover scripts e estilos inline para arquivos |
| PKCS#11 e certificado do Windows só no Windows | Linux só com arquivo .p12 | Carga dinâmica de `.so` sem cgo |

---

## 12. Implantação

| Item | Desenvolvimento | Produção (planejado) |
|---|---|---|
| Banco | PostgreSQL 16 embutido (zonky), dados em `server/data/pgdata` | Contêiner `postgres:16` (`ASSINADOR_DB_EMBEDDED_ENABLED=false` + `SPRING_DATASOURCE_*`) |
| Armazenamento | `server/data/documents` | Volume (`ASSINADOR_STORAGE_ROOT`) |
| Chave dos tokens | `server/data/token.key` | Segredo montado (`ASSINADOR_TOKEN_KEY_FILE=/run/secrets/…`) |
| Configuração / brasão | `deploy/config` | `ASSINADOR_CONFIG_DIR` |
| Dados fictícios | Ligados | `ASSINADOR_DEV_DADOS_FICTICIOS=false` |
| Agente | `agent/compilar.bat` → `bin/assinador-agent.exe` (sem console, na bandeja) | Distribuição do binário + `config.yaml` (URL do servidor, bibliotecas PKCS#11 extras) |

Escala prevista: cerca de 50 usuários, 5 a 6 simultâneos. Um servidor e um banco atendem com folga.

---

## 13. Testes

| Suíte | Cobertura |
|---|---|
| Servidor — integração (Spring Boot + PostgreSQL embutido) | Login, árvore, regras de upload, prepare/finalize PAdES reais com CMS BouncyCastle, reuso de lease (409), certificado alheio (403), CMS com signing-time (400), download e verificação da assinatura, revogação de token, declaração obrigatória |
| Servidor — esquema | Restrições e triggers do banco |
| Servidor — armazenamento | Append-only, troca atômica, detecção de adulteração |
| Agente — PKCS#11 simulado | PIN errado, assinatura, token removido, aviso de última tentativa, token bloqueado, recuperação após reinício externo da biblioteca |
| Agente — hardware (opcionais, por variável de ambiente) | Detecção e login no token real; certificados do Windows via CNG; ponta a ponta agente ↔ servidor com PDF real |

---

## 14. Próximos passos técnicos

1. Validação de cadeia ICP-Brasil/AC-Defesa e revogação (LCR/OCSP).
2. TLS entre agente e servidor.
3. Página de assinaturas definitiva (F5) e campos pré-criados.
4. PAdES B-T/B-LT (carimbo do tempo).
5. Política para certificado do Windows sem proteção.
6. Auditoria imutável.
7. Suporte a token no Linux.

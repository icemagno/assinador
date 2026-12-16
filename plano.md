# Plano de Projeto — Sistema de Gestão e Assinatura Digital de Documentos PDF

> Versão 1.5 — 15/12/2026
> Status: aprovado para início (pendente apenas material da AC-Defesa até a F2)
> Histórico: v1.0 proposta inicial · v1.1 stack e Docker definidos · v1.2 regras de fluxo, autocadastro ICP-Brasil/AC-Defesa, PIN em janela nativa, página de assinaturas, armazenamento em pasta externa · v1.3 ambiente militar sem leitor de PDF embutido, download livre, reenvio a signatário pulado, alertas de permanência (5/10/15 dias), grade reservada estilo Gov.BR · v1.4 fechamento dos últimos pontos: PAdES B-B com hora do servidor (TSA adiada), política ICP-Brasil avaliada no final, remetente opcional na fila, brasao.png configurável, sem travamento por bloqueio de tela · v1.5 correções técnicas PAdES (hora em `/M`, sem `signing-time`; campos de assinatura vazios criados na v001; decisão AD-RB antecipada para a F4; leitura mínima de PDF no agente), usuários e certificados permanentes, assinatura sem leitura obrigatória com declaração de leitura e concordância, auditoria imutável adiada, UI em HTML/JS puro, Go 1.26, revogação do token no logout · v1.6 (16/12) um arquivo por documento: assinatura acrescentada ao próprio PDF, sem cópias; documento assinado nunca é apagado nem alterado

---

## 1. Visão geral

Sistema cliente-servidor para circulação e assinatura digital sequencial de documentos PDF.

- Um usuário autenticado (o **remetente**) faz **upload de um PDF** (só PDF) e define uma **sequência ordenada de signatários**.
- O documento passa de signatário em signatário. **Só o signatário da vez pode assinar**, então nunca há duas assinaturas ao mesmo tempo. **Signatários não podem recusar.**
- O **remetente controla o fluxo**: pode **cancelar**, **recolher** o documento para si, **encaminhar direto para o próximo** do caminho (pulando o atual) e, se precisar no futuro, **reenviar para um signatário que foi pulado** (ex.: retorno de férias). No fim do fluxo, o documento **volta à posse e ao controle do remetente**.
- **Ambiente militar, sem documentos confidenciais:** todos os usuários veem todas as pastas, acompanham o andamento e **podem baixar o PDF** livremente. O sistema **não oferece leitor de PDF embutido**. Ninguém age sobre o fluxo de documentos alheios.
- Cada assinatura entra **no próprio PDF** no padrão **PAdES Baseline B-B** (CMS/PKCS#7 + certificado X.509 + hora do servidor) e **card de assinatura visível** (compacto, estilo Gov.BR) numa **página de assinaturas** reservada de antemão ao fim do documento (mínimo de 20 slots por página). Carimbo do tempo (TSA) e política ICP-Brasil ficam previstos como evolução.
- O login é feito com **certificado digital ICP-Brasil ou AC-Defesa em keystore PKCS#12**. O **autocadastro** acontece no primeiro login. O código já fica preparado para **token USB (PKCS#11)**.
- Um **Agente Local** em Go, que fica na bandeja do sistema (Windows/Linux):
  - serve a interface web **só em localhost**;
  - abre o keystore, **pedindo o PIN numa janela nativa própria**, e usa a chave privada;
  - conversa com o servidor.
- **O keystore, o PIN e a chave privada nunca saem da máquina.**

### 1.1 Fora do escopo desta versão
- Login e assinatura com token USB (PKCS#11): só previsto na arquitetura, com interface e stub.
- Carimbo do tempo (ACT / TSA RFC 3161, PAdES B-T) e PAdES-LT/LTA: previstos na arquitetura para evolução quando houver TSA homologada disponível.
- Leitor de PDF embutido no navegador (o usuário baixa o PDF e abre no leitor local).
- Detecção/bloqueio de upload duplicado (mesmo PDF enviado por usuários diferentes): fica como evolução futura (o `sha256_original` já será armazenado para facilitar).
- Recusa por signatário: por regra, não existe.
- App mobile.

---

## 2. Arquitetura

> [!IMPORTANT]
> Decisões de arquitetura fechadas:
> - **Agente local:** Go (GoLang).
> - **Servidor (backend):** Java + Spring Boot.
> - **Banco de dados:** PostgreSQL.
> - **Implantação:** **um contêiner Docker para cada aplicação** (`api` e `db`).
> - **Arquivos PDF:** **fora do banco**, numa pasta do backend mapeada para fora do Docker (bind mount), para persistência.

```mermaid
flowchart LR
    subgraph Maquina["Máquina do usuário"]
        B["Navegador (UI SPA)"]
        A["Agente Local (Go, tray)\n127.0.0.1 apenas"]
        W["Janela nativa do agente\n(PIN / confirmação)"]
        K[("Keystore PKCS#12\n(futuro: Token USB PKCS#11)")]
        B -- "HTTP loopback\n(cookie de sessão local)" --> A
        A --> W
        A -- "leitura local\n(PIN nunca sai)" --> K
    end
    subgraph Host["Servidor (host Docker)"]
        subgraph C1["contêiner api"]
            API["Java 21 + Spring Boot 3\nAPI REST HTTPS"]
        end
        subgraph C2["contêiner db"]
            DB[("PostgreSQL 16\nmetadados")]
        end
        FS[("Pasta do host\n/srv/assinador/data\n(PDFs)")]
        API -- "rede interna" --> DB
        API -- "bind mount /app/data" --> FS
    end
    REV["LCR/OCSP\nICP-Brasil e AC-Defesa"]
    A -- "HTTPS (JWT)" --> API
    API --> REV
```

### 2.1 Componentes

| Componente | Responsabilidade |
|---|---|
| **UI Web (SPA)** | Telas de login e autocadastro, árvore de pastas/documentos com alertas de permanência, upload, definição de fluxo, download do PDF, painel de acompanhamento, ações do remetente, página de log. Fica embutida no binário do agente e é servida por ele. **Não possui leitor de PDF embutido, nunca fala direto com o servidor e nunca recebe o PIN.** |
| **Agente Local (Go)** | Servidor HTTP em loopback, **janelas nativas** (seleção do keystore, PIN, confirmação de assinatura), gestão do keystore e da sessão de chave (TTL de 60 s), assinatura criptográfica (CMS), cliente da API, ícone na bandeja, log circular de 200 linhas. |
| **Servidor (Spring Boot)** | Validação de certificados ICP-Brasil/AC-Defesa, autocadastro, autenticação por desafio-resposta, armazenamento versionado dos PDFs em disco, motor de fluxo, ações do remetente, página de assinaturas e cards visíveis, preparação e finalização PAdES, validação, auditoria. |
| **PostgreSQL** | Metadados: usuários, certificados, documentos, versões (caminho + hash), etapas, leases, auditoria. **Não guarda os PDFs.** |

### 2.2 Princípio de segurança: o que trafega e o que não trafega

| Dado | Sai da máquina? | Observação |
|---|---|---|
| Arquivo do keystore (.p12) | **Nunca** | O agente lê direto do disco. |
| PIN/senha do keystore | **Nunca** | É digitado **só na janela nativa do agente**. Nem o navegador o recebe. |
| Chave privada | **Nunca** | Fica só na memória do agente, por no máximo 60 s sem uso. |
| Certificado X.509 (público) | Sim | Dado público. O servidor precisa dele para identificar e cadastrar o usuário e validar as assinaturas. Ele também vai embutido em cada assinatura. |
| Assinaturas (desafio de login e CMS do PDF) | Sim | São o resultado da operação com a chave privada. |
| PDFs | Sim | Upload e download entre agente e servidor por HTTPS. |

---

## 3. Stack tecnológica (definida)

| Camada | Tecnologia | Justificativa |
|---|---|---|
| Agente Local | **Go 1.26+** | Binário único e estático para Windows e Linux, sem runtime. |
| - Tray | `fyne.io/systray` | Multiplataforma (Windows, Linux via StatusNotifierItem/AppIndicator). |
| - Janelas nativas | `github.com/ncruces/zenity` | Seletor de arquivo, **diálogo de senha (PIN)** e confirmação. Usa diálogos Win32 no Windows e zenity/kdialog/qarma no Linux (dependência declarada nos pacotes .deb/.rpm). |
| - PKCS#12 | `software.sslmate.com/src/go-pkcs12` | Decodifica .p12/.pfx (incluindo AES/PBES2 e legados 3DES/RC2). |
| - PKCS#11 (futuro) | `github.com/miekg/pkcs11` | Tokens e smartcards. |
| - CMS/PKCS#7 | `github.com/digitorus/pkcs7` (ou implementação própria sobre `encoding/asn1`) | SignedData destacado com atributos assinados PAdES. |
| UI | **HTML + CSS + JavaScript puro** (sem framework nem etapa de build) | Árvore de pastas, acompanhamento e download (sem leitor de PDF embutido); arquivos estáticos embutidos no agente (`go:embed`). |
| Servidor | **Java 21 (LTS) + Spring Boot 3.x** | Ecossistema mais maduro para PAdES. |
| - Módulos Spring | Spring Web, Spring Security (JWT), Spring Data JPA, Validation, Actuator | API, autenticação, persistência, health checks. |
| - Migrações | **Flyway** | Esquema versionado, aplicado na subida. |
| - PDF/Assinatura | **Apache PDFBox 3** + **Bouncy Castle** (`bcpkix`: CMS, X.509; TSP preparado para futuro) + opcional **EU DSS** para validação | Página de assinaturas, cards visíveis, assinatura incremental, validação PAdES. |
| Banco | **PostgreSQL 16** | Transações e locks de linha (`SELECT … FOR UPDATE`). |
| Armazenamento de PDFs | **Sistema de arquivos**: pasta `/app/data` do contêiner `api`, mapeada para uma pasta do host | Persistência fora do Docker; **um arquivo por documento**, que só recebe acréscimos (assinaturas), verificado por SHA-256 guardado no banco. |
| Infra | **Docker**, um contêiner por aplicação, orquestrados por Docker Compose | Ver §9.8. |

---

## 4. Requisitos funcionais

### 4.1 Autenticação e cadastro

| ID | Requisito |
|---|---|
| RF01 | Login exclusivamente por certificado digital **ICP-Brasil** ou **AC-Defesa** (PKCS#12 nesta versão). Certificados de outras hierarquias são recusados. |
| RF02 | A tela de login tem um **ícone para selecionar o keystore/chaveiro**. O ícone abre o seletor de arquivo nativo pelo agente. |
| RF03 | O **PIN é digitado numa janela nativa do agente**, nunca na página web. |
| RF04 | **Autocadastro no primeiro login:** se o certificado for válido e de cadeia confiável, mas o titular ainda não estiver cadastrado, o sistema cria o usuário. Nome e CPF vêm do certificado; o usuário confirma os dados e informa o e-mail. |
| RF05 | Renovação de certificado: um certificado novo com o **mesmo CPF** é vinculado automaticamente ao usuário existente (com auditoria). Os certificados antigos **nunca são removidos**: ficam no sistema para validar os documentos já assinados com eles. Novas assinaturas usam o certificado com que o usuário entrou. *(Regras finas de troca de certificado/chave: em aberto, fora da v1.)* |
| RF06 | **Token USB PKCS#11** (Windows): o agente detecta a inserção do token (consulta a cada 2 s na tela de login) e já pede o PIN na janela nativa. Bibliotecas conhecidas testadas em ordem (SafeSign/G&D `aetpkss1.dll`, SafeNet, IDPrime, Watchdata, Feitian, Athena, OpenSC) e extras em `config.yaml` (`token.libraries`). Token e arquivo PKCS#12 diferem só na origem da chave: login, sessão de 60 s e assinatura são o mesmo código. Linux: futuro. |
| RF06b | **Certificado instalado no Windows** (o mesmo que o navegador usa): seletor nativo de certificados do Windows; assinatura via CNG/CryptoAPI; PIN, quando houver, pedido pela janela do Windows/fabricante. |
| RF07 | **Sessão de chave de 60 s** deslizante: o keystore fica aberto por no máximo 1 minuto sem uso, e o prazo reinicia a cada uso da chave privada. Depois disso, a próxima assinatura pede o PIN de novo (janela nativa), **sem logout**. |
| RF08 | Primeiro acesso = login (abre o keystore e prova a posse da chave). **Toda assinatura** abre antes a janela nativa de **confirmação com a declaração de leitura** (RF18). Se a chave estiver fechada (> 60 s), o PIN é pedido em seguida. |

### 4.2 Documentos e fluxo

| ID | Requisito |
|---|---|
| RF10 | Upload **somente de PDF**, com validação por extensão, MIME, bytes `%PDF-` e parsing completo. PDFs criptografados, corrompidos, acima do limite ou **já assinados** são rejeitados (§9.4). |
| RF11 | Seleção de **um conjunto ordenado de signatários** (até 20) entre os usuários cadastrados, sem repetição. **Obrigatório ao menos um signatário além do remetente** (sem fluxo não há processo). O remetente já aparece em 1º na ordem; pode mudar de posição ou se retirar (quando só encaminha). |
| RF12 | **Assinatura sequencial**: só o signatário da vez (detentor atual) pode assinar. Duas assinaturas simultâneas são impossíveis por regra de negócio **e** por controle de concorrência (§8). |
| RF13 | **Signatários não podem recusar** o documento. A única ação disponível para eles é assinar. |
| RF14 | Depois da assinatura, o documento é **enviado automaticamente** ao próximo do fluxo, que passa a ser o detentor, com registro de data e hora de recebimento. |
| RF15 | Quando a última assinatura é feita, o documento fica **Concluído** e **volta à posse e ao controle do remetente** (aparece na pasta dele). |
| RF16 | **Ações do remetente:** **Cancelar**, **Recolher**, **Reenviar**, **Encaminhar ao próximo** (pulando o atual) e **Reenviar a signatário pulado** posteriormente (§7.5). |
| RF18 | **Declaração de leitura e concordância:** a janela nativa de confirmação de toda assinatura exibe o termo *"Ao confirmar esta assinatura, declaro que LI INTEGRALMENTE o documento acima e que concordo com o seu conteúdo. Estou ciente de que esta assinatura digital tem validade jurídica e de que a alegação de não ter lido o documento NÃO será aceita como justificativa."* O usuário não é obrigado a abrir o PDF, mas não assina sem aceitar o termo. O agente envia `readDeclarationAccepted: true` e o servidor recusa (400) a assinatura sem ele. Na F4, o termo também vai na entrada `/Reason` do dicionário de assinatura, ficando coberto pela própria assinatura PAdES. |
| RF17 | **Download livre do PDF** por qualquer usuário autenticado (sem leitor embutido) e **relatório de verificação** das assinaturas. |

### 4.3 Assinatura no PDF

| ID | Requisito |
|---|---|
| RF20 | Cada assinatura é **PAdES Baseline B-B (`ETSI.CAdES.detached`)** com certificado X.509 e cadeia, em **atualização incremental**, preservando as anteriores. Todas são **assinaturas de aprovação** (nunca de certificação/DocMDP). |
| RF21 | A data e hora da assinatura usam o **relógio do servidor** (sincronizado via NTP) e vão na entrada **`/M` do dicionário de assinatura**. O atributo CMS `signing-time` **não é usado** (proibido no PAdES baseline, ETSI EN 319 142-1). A arquitetura já deixa espaço em `/Contents` e gancho no `finalize` para futura integração com TSA (PAdES B-T). |
| RF22 | Na criação do fluxo, o sistema **acrescenta ao fim do PDF uma "Página de Assinaturas"** reservada de antemão com grade compacta estilo Gov.BR (mínimo de **20 slots** por página, ex.: 4 colunas × 5+ linhas), comportando até 20+ assinaturas sem necessidade de novas páginas. **Cada slot já recebe um campo de assinatura vazio** nesse momento (`Sig_01`, `Sig_02`, …). |
| RF23 | Cada assinatura **preenche o próximo campo vazio** e desenha nele seu **card visível** (alocação sequencial, sem lacunas quando etapas são puladas), com nome, CPF mascarado, AC emissora, data/hora e **brasão** (carregado de `brasao.png` se existir, ou um quadrado branco como placeholder). |

### 4.4 Interface e agente

| ID | Requisito |
|---|---|
| RF30 | Tela principal em **árvore de pastas**: nível 0 = **todos** os usuários cadastrados; nível 1 = documentos **em posse** de cada um; colunas com **data** e **hora de recebimento**. |
| RF31 | **Visibilidade total e download livre:** qualquer usuário vê todas as pastas, acompanha o andamento e pode **baixar o PDF** de qualquer documento, mas **não pode agir** sobre o fluxo de documentos de que não é detentor ou remetente. |
| RF32 | **Indicador visual de permanência:** documentos pendentes de assinatura (`EM_ASSINATURA`) exibem ícone de alerta conforme o tempo em posse do usuário atual (**≥ 5 dias**, **≥ 10 dias**, **≥ 15 dias**, faixas configuráveis). |
| RF33 | Agente na **bandeja** com menu: *Abrir página principal*, *Abrir log*, *Sair*. |
| RF34 | **Log circular de 200 linhas**, exibido em tempo real numa página web acessível só por localhost. |

## 5. Requisitos não funcionais

| ID | Requisito |
|---|---|
| RNF01 | Agente escuta **somente em 127.0.0.1 / ::1** e recusa conexões de qualquer outra origem. |
| RNF02 | Proteção contra DNS rebinding, CSRF e acesso de outras páginas do navegador (validação de `Host`, `Origin`, cookie de sessão local). |
| RNF03 | Nenhum dado sensível (PIN, chave, conteúdo do PDF) é gravado em log nem em disco pelo agente. |
| RNF04 | Comunicação agente–servidor por HTTPS TLS 1.2+ (preferencialmente 1.3), com pinning opcional do certificado do servidor. |
| RNF05 | Binários do agente para Windows 10+ (x64) e Linux (x64; arm64 desejável), assinados digitalmente. |
| RNF06 | Datas guardadas em UTC e exibidas no fuso local (America/Sao_Paulo por padrão). |
| RNF07 | Trilha de auditoria no servidor (quem, o quê, quando, IP, hash do documento), incluindo todas as ações do remetente. *(Imutabilidade garantida — ex.: blockchain/encadeamento por hash — fica para o futuro.)* |
| RNF08 | **Documento assinado nunca é apagado e o que já está nele nunca é alterado**: cada assinatura só acrescenta bytes ao fim do próprio arquivo (o servidor recusa qualquer gravação que não preserve o conteúdo atual byte a byte). Integridade verificada por SHA-256. Se no futuro houver várias instâncias da API, a pasta de dados precisa ser um armazenamento compartilhado (NFS etc.). |
| RNF09 | O servidor precisa de **relógio sincronizado via NTP** e acesso aos pontos de distribuição de LCR/OCSP das ACs (ou atualização periódica offline/interna das LCRs, se a rede for isolada). |

---

## 6. Agente Local — design detalhado

### 6.1 Módulos

```
agent/
├── cmd/agent/main.go            # bootstrap, flags, single-instance lock
├── internal/
│   ├── tray/                    # ícone e menu (Abrir principal, Abrir log, Sair)
│   ├── dialogs/                 # janelas nativas: seletor de keystore, PIN, confirmação
│   ├── httpserver/              # servidor loopback, middlewares de segurança, rotas
│   ├── ui/                      # build da SPA embutido (go:embed)
│   ├── keys/                    # abstração de provedores de chave
│   │   ├── provider.go          # interfaces KeyProvider / KeySession
│   │   ├── pkcs12/              # implementação PKCS#12 (atual)
│   │   ├── pkcs11/              # stub para token USB (futuro)
│   │   └── session/             # gerenciador de sessão com TTL deslizante 60 s
│   ├── signing/                 # verificação do PDF preparado, digest do ByteRange, CMS
│   ├── serverapi/               # cliente HTTPS da API do servidor
│   ├── auth/                    # login desafio-resposta, autocadastro, JWT em memória
│   ├── logbuf/                  # ring buffer de 200 linhas + broadcast SSE
│   └── config/                  # URL do servidor, porta, etc.
└── build/                       # empacotamento (MSI/NSIS, AppImage/.deb/.rpm)
```

### 6.2 Abstração de provedores de chave (prevendo token USB)

```go
// keys/provider.go
type ProviderType string

const (
    ProviderPKCS12 ProviderType = "pkcs12"
    ProviderPKCS11 ProviderType = "pkcs11" // futuro: token USB / smartcard
)

type KeySource struct {
    Type    ProviderType
    Path    string // PKCS#12: caminho do arquivo
    Library string // PKCS#11: lib do fabricante (.dll/.so)
    SlotID  uint   // PKCS#11
    Label   string // nome amigável
}

// PinPrompt desacopla a obtenção do PIN. Implementação padrão: janela nativa (dialogs.PinDialog).
type PinPrompt func(ctx context.Context, src KeySource, reason string) ([]byte, error)

type KeyProvider interface {
    Type() ProviderType
    Available() bool                                   // PKCS#11 retorna false por ora
    Discover(ctx context.Context) ([]KeySource, error) // PKCS#12: seletor de arquivo; PKCS#11: slots
    Open(ctx context.Context, src KeySource, pin []byte) (KeySession, error)
}

type KeySession interface {
    Certificate() *x509.Certificate
    Chain() []*x509.Certificate
    Signer() crypto.Signer // a chave não é exposta como bytes (essencial para PKCS#11)
    Close() error          // zera material sensível / C_Logout no token
}
```

- Login e assinatura só dependem de `KeyProvider`, `KeySession` e `crypto.Signer`. Adicionar o token USB = implementar `pkcs11.Provider` e habilitar o botão, **sem mudar** o resto.
- O PIN é obtido via `PinPrompt`, que usa a janela nativa. O PIN fica num `[]byte` que é zerado logo depois do `Open`.

### 6.3 Janelas nativas do agente

| Janela | Quando aparece | Conteúdo |
|---|---|---|
| **Seletor de keystore** | Clique no ícone 🔑 da tela de login | Diálogo de arquivo do SO filtrando `*.p12; *.pfx`. |
| **PIN** | Login, ou assinatura com a chave fechada (> 60 s) | Título "Assinador — Certificado digital", nome do keystore, motivo ("Entrar no sistema" / "Assinar *Contrato.pdf*"), campo de senha mascarado, botões OK/Cancelar. |
| **Confirmação** | **Toda assinatura**, antes do PIN (se a chave estiver fechada) | "Eu, *FULANO DE TAL*, titular do certificado digital, desejo assinar: *Contrato.pdf* (etapa 2 de 4)" + **declaração de leitura e concordância** (RF18), com botões Sim/Não. |

Regras:
- As janelas aparecem **em primeiro plano** e com foco; expiram em 2 min (equivale a Cancelar).
- Enquanto isso, a UI web mostra "Aguardando confirmação na janela do agente…".
- Uma página web maliciosa não consegue digitar o PIN nem confirmar a assinatura: **só quem está diante do computador consegue**.
- PIN errado: a janela reaparece com aviso, até 3 tentativas por operação. No futuro token USB, avisar sobre o contador de bloqueio do dispositivo.
- Linux: requer `zenity` (GNOME), `kdialog` (KDE) ou `qarma`, declarados como dependência dos pacotes.

### 6.4 Sessão de chave (TTL de 60 s deslizante)

```mermaid
stateDiagram-v2
    [*] --> Fechado
    Fechado --> Aberto: PIN correto na janela nativa (login ou reautenticação)
    Aberto --> Aberto: uso da chave privada (reinicia 60 s)
    Aberto --> Fechado: 60 s sem uso / logout / sair do agente
    Fechado --> Fechado: operação exige chave → janela de PIN
```

1. `session.Manager` guarda **uma** `KeySession` e um timer de 60 s.
2. **Todo uso da chave** passa por `Manager.Use(func(s crypto.Signer) error)`. O método verifica se a sessão está aberta, executa a operação e **reinicia o timer**.
3. Quando expira: `KeySession.Close()`. Para PKCS#12, as referências são descartadas e os buffers zerados. Para PKCS#11 (futuro), `C_Logout`.
4. **Sessão de chave ≠ sessão da aplicação:** o JWT continua válido. O usuário segue logado; só operações com a chave pedem o PIN de novo.
5. Na reautenticação, o agente confere que o certificado reaberto tem **o mesmo fingerprint** do usuário logado.
6. A UI mostra o estado da chave (🔓 42 s / 🔒) via `GET /local/api/key/status`.

### 6.5 Servidor HTTP local — endurecimento

| Medida | Detalhe |
|---|---|
| Bind | `127.0.0.1:<porta>` e `[::1]:<porta>`, **nunca** `0.0.0.0`. Porta configurável (ex.: 47801), com fallback. |
| Verificação de origem | Rejeita qualquer `RemoteAddr` que não seja loopback. |
| Anti-DNS-rebinding | Só aceita `Host` igual a `127.0.0.1:<porta>`, `localhost:<porta>` ou `[::1]:<porta>`. |
| Anti-CSRF | Verificação estrita de `Origin`/`Referer`. Sem CORS. |
| Sessão local | O menu da bandeja abre `/bootstrap?code=<código de uso único>`, que é trocado por cookie `HttpOnly; SameSite=Strict`. Sem cookie, 401. |
| Cabeçalhos | CSP `default-src 'self'; frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store`. |
| Instância única | Mutex nomeado / lock de arquivo. |

### 6.6 API local (UI ↔ Agente)

| Método | Rota | Descrição |
|---|---|---|
| GET | `/local/api/providers` | Provedores de chave disponíveis. |
| POST | `/local/api/keystore/select` | Abre o **seletor nativo** e devolve o rótulo do keystore. |
| POST | `/local/api/login` | O agente abre a **janela de PIN**, abre o keystore e faz o desafio-resposta. Responde `OK` ou `REGISTRATION_REQUIRED` (com os dados extraídos do certificado). |
| POST | `/local/api/register` | `{email, nomeConfirmado}`: conclui o autocadastro. |
| GET | `/local/api/key/status` | `{open, secondsLeft}`. |
| POST | `/local/api/logout` | Fecha a chave, pede ao servidor a revogação do token e limpa o estado. |
| GET | `/local/api/users` · `/local/api/tree` | Usuários e árvore de pastas (proxy do servidor). |
| POST | `/local/api/documents` | Upload do PDF + signatários ordenados. |
| GET | `/local/api/documents/{id}` | Detalhes e linha do tempo do fluxo. |
| GET | `/local/api/documents/{id}/download` | Download do PDF (versão atual) para o computador do usuário. |
| POST | `/local/api/documents/{id}/sign` | Janela de PIN ou confirmação → prepare → assinar → finalize (§7.3). |
| POST | `/local/api/documents/{id}/cancel` · `/recall` · `/resend` · `/forward` · `/reinvite` | Ações do remetente. |
| GET | `/local/api/events` | SSE de atualização da árvore. |
| GET | `/local/api/log/stream` | SSE do log em tempo real. |
| GET | `/log` | Página do log. |

### 6.7 Log circular
- `logbuf.Ring` com capacidade fixa de **200 linhas**. As mais antigas são descartadas.
- Formato: `2026-12-08T15:31:28-03:00 [INFO] [auth] Login efetuado: FULANO (fp=AB:CD…)`.
- Assinantes SSE recebem as 200 linhas atuais e depois cada linha nova.
- **Nunca registrar** PIN, chave, JWT completo nem conteúdo de PDF.

### 6.8 Bandeja do sistema
- Menu: **Abrir página principal** · **Abrir log** · separador · status (conectado; chave aberta/fechada) · **Sair**.
- O ícone muda conforme o estado da chave.
- Linux: depende de AppIndicator/StatusNotifierItem (no GNOME, a extensão *AppIndicator*). Fallback: atalho `.desktop`.
- Autostart: Windows (`HKCU\...\Run`); Linux (`~/.config/autostart`).

---

## 7. Fluxos

### 7.1 Login e autocadastro

```mermaid
sequenceDiagram
    actor U as Usuário
    participant UI as UI (navegador)
    participant AG as Agente Local
    participant SV as Servidor

    U->>UI: Clica no ícone 🔑
    UI->>AG: POST /local/api/keystore/select
    AG->>U: Seletor de arquivo nativo
    U->>AG: Escolhe o .p12
    U->>UI: Clica em Entrar
    UI->>AG: POST /local/api/login
    AG->>U: Janela nativa de PIN
    U->>AG: PIN (fica só no agente)
    AG->>AG: Abre o keystore (chave + certificado + cadeia)
    AG->>SV: GET /api/auth/challenge
    SV-->>AG: nonce, serverId, expiresAt
    AG->>AG: Assina o desafio (sessão de chave inicia: 60 s)
    AG->>SV: POST /api/auth/login {cert, cadeia, assinatura}
    SV->>SV: Cadeia ICP-Brasil ou AC-Defesa? Validade, LCR/OCSP,<br/>keyUsage, assinatura do nonce, nonce não reutilizado
    alt usuário já cadastrado (CPF/fingerprint conhecido)
        SV-->>AG: JWT de acesso + refresh
        AG-->>UI: OK
    else primeiro acesso
        SV-->>AG: REGISTRATION_REQUIRED + registrationToken (5 min) + nome/CPF do certificado
        AG-->>UI: Formulário de autocadastro preenchido
        U->>UI: Confirma o nome e informa o e-mail
        UI->>AG: POST /local/api/register
        AG->>SV: POST /api/auth/register {registrationToken, email, nome}
        SV->>SV: Cria o usuário e vincula o certificado (auditoria)
        SV-->>AG: JWT de acesso + refresh
        AG-->>UI: OK → tela principal
    end
```

**Identificação do titular a partir do certificado:**
- **ICP-Brasil (pessoa física):** CPF extraído do `SubjectAlternativeName` `otherName` OID **2.16.76.1.3.1** (data de nascimento + CPF + …). O nome vem do CN (formato usual `NOME:CPF`).
- **AC-Defesa:** os campos (CPF e nome) precisam ser mapeados a partir de certificados reais. O mesmo extrator fica parametrizado por hierarquia. Se o CPF não estiver presente, a chave de identidade é o `subject DN` + o emissor.
- **Chave única do usuário:** CPF. Os certificados ficam em `user_certificates`, com renovação automática pelo mesmo CPF.

**Trust store do servidor:**
- Contém as raízes e intermediárias oficiais da **ICP-Brasil** (publicadas pelo ITI) e da **AC-Defesa**.
- É configurável e atualizável sem rebuild: pasta montada no contêiner.
- Revogação por LCR (com cache e atualização periódica) e OCSP quando disponível.

### 7.2 Por que "preparar no servidor, assinar no agente"

1. **Preparar (servidor, PDFBox):** em atualização incremental, **preenche o próximo campo de assinatura vazio** (criado na v001) com o dicionário de assinatura (`/M` = hora do servidor), o card visível (*appearance stream*), o `/ByteRange` e o `/Contents` reservado (cerca de 32 KB — já com folga para futuro carimbo do tempo). Grava o PDF preparado em `tmp/` (temporário, só até o finalize) e emite um **lease**.
2. **Assinar (agente):**
   - baixa o PDF preparado;
   - **confere** que ele é a versão anterior + incremento (compara o prefixo com o SHA-256 da versão base informado pelo servidor e lê o `/ByteRange` do dicionário de assinatura — uma **leitura mínima de PDF**, sem dependência de biblioteca PDF);
   - **calcula ele mesmo** o SHA-256 do ByteRange;
   - monta o CMS com os atributos assinados PAdES Baseline B-B (`contentType`, `messageDigest`, `signingCertificateV2` e, se a política AD-RB for adotada na F4, `signaturePolicyIdentifier`). **Sem `signing-time`**: a hora fica no `/M`;
   - assina via `session.Manager.Use()`.
3. **Finalizar (servidor):**
   - valida o CMS;
   - *(gancho previsto para futuro: anexar `signatureTimeStampToken` de uma ACT/TSA);*
   - insere o resultado em `/Contents`;
   - valida o PDF completo;
   - acrescenta a assinatura ao arquivo do documento (troca atômica), registra a nova versão (SHA-256) e avança o fluxo.

O agente continua pequeno (só a leitura mínima acima, nenhuma renderização ou edição de PDF) e funciona igual com o futuro token USB. Todo o trabalho de PDF fica no servidor.

### 7.3 Assinatura de documento

```mermaid
sequenceDiagram
    actor U as Usuário
    participant UI as UI
    participant AG as Agente
    participant SV as Servidor

    U->>UI: Clica em "Assinar"
    UI->>AG: POST /local/api/documents/{id}/sign
    AG->>U: Janela nativa de confirmação + declaração de leitura
    U->>AG: Sim (declara que leu e concorda)
    opt chave fechada (> 60 s)
        AG->>U: Janela nativa de PIN
        U->>AG: PIN
        AG->>AG: Reabre o keystore e confere o fingerprint
    end
    AG->>SV: POST /api/documents/{id}/signatures/prepare
    SV->>SV: Lock do documento; é o detentor da vez?<br/>Cria lease (2 min) e versão preparada preenchendo o próximo campo vazio
    SV-->>AG: leaseId, baseVersion, sha256 da base, serverTime, PDF preparado
    AG->>AG: Valida o incremento, calcula o digest e monta o CMS
    AG->>AG: session.Use(sign) → reinicia 60 s
    AG->>SV: POST .../signatures/finalize {leaseId, cms}
    SV->>SV: Valida CMS, insere em /Contents, valida o PAdES B-B,<br/>grava a versão N+1 e avança o fluxo
    SV-->>AG: OK, novo detentor
    AG-->>UI: Sucesso → árvore atualizada
```

### 7.4 Ciclo de vida do documento e posse

```mermaid
stateDiagram-v2
    [*] --> EM_ASSINATURA: upload + fluxo + página de assinaturas<br/>(etapa 1 = ATUAL, detentor = signatário 1)
    EM_ASSINATURA --> EM_ASSINATURA: assinatura da etapa N → N+1 vira ATUAL
    EM_ASSINATURA --> EM_ASSINATURA: remetente encaminha ao próximo
    EM_ASSINATURA --> RECOLHIDO: remetente recolhe (detentor = remetente)
    RECOLHIDO --> EM_ASSINATURA: remetente reenvia / encaminha
    EM_ASSINATURA --> CONCLUIDO: última etapa assinada (detentor = remetente)
    CONCLUIDO --> EM_ASSINATURA: remetente reenvia a signatário pulado (se houver slot livre)
    EM_ASSINATURA --> CANCELADO: remetente cancela (detentor = remetente)
    RECOLHIDO --> CANCELADO: remetente cancela
    CANCELADO --> [*]
```

| Estado | Detentor (pasta onde aparece) |
|---|---|
| EM_ASSINATURA | Signatário da etapa ATUAL |
| RECOLHIDO | Remetente |
| CONCLUIDO | **Remetente** (posse e controle voltam a ele) |
| CANCELADO | Remetente |

Estados das etapas: `PENDENTE` → `ATUAL` → `ASSINADA`, ou `PULADA` (quando o remetente encaminha adiante).

### 7.5 Ações do remetente

| Ação | Quando | Efeito |
|---|---|---|
| **Cancelar** | EM_ASSINATURA ou RECOLHIDO | Encerra o fluxo. Etapas restantes ficam canceladas, o detentor passa a ser o remetente. As assinaturas já feitas **permanecem** no PDF (são incrementais). Irreversível. |
| **Recolher** ("puxar de volta") | EM_ASSINATURA | O documento sai da pasta do signatário atual e vai para a do remetente (RECOLHIDO). A etapa atual volta a PENDENTE, nada se perde. |
| **Reenviar** | RECOLHIDO | Devolve o documento ao signatário da etapa pendente seguinte (retoma o fluxo do ponto em que parou). |
| **Encaminhar ao próximo** | EM_ASSINATURA ou RECOLHIDO | Marca a etapa atual como **PULADA** (sem assinatura; não desperdiça slot, pois os slots são alocados sob demanda) e entrega o documento ao signatário seguinte. Se não houver próximo, o documento é concluído e volta ao remetente. |
| **Reenviar a signatário pulado** | EM_ASSINATURA, RECOLHIDO ou CONCLUIDO | Permite ao remetente mandar o documento novamente para um usuário que foi pulado anteriormente (ex.: voltou de férias), desde que haja slot livre na página de assinaturas. Cria uma nova etapa ao fim da fila (ou imediata, se o documento estiver `RECOLHIDO`/`CONCLUIDO`), mantendo o histórico da etapa pulada para auditoria. |

Regras comuns:
- Só o remetente executa essas ações. Todas pedem confirmação na UI (não exigem PIN: não usam a chave privada) e geram auditoria.
- São **bloqueadas com 409** enquanto houver um lease de assinatura ativo (no máximo 2 min), para não interromper uma assinatura em curso.
- Toda ação incrementa a `revisao_fluxo` do documento. Um `prepare` ou `finalize` feito sobre uma revisão antiga é rejeitado.

---

## 8. Controle de concorrência (nenhuma assinatura simultânea)

1. **Regra de negócio:** só existe **uma** etapa `ATUAL` por documento, e só o seu usuário pode chamar `prepare`.
2. **Lock + lease:** `prepare` e todas as ações do remetente rodam em transação com `SELECT … FROM documents WHERE id = ? FOR UPDATE`.
   - Um lease ativo impede outro `prepare` (409 `SIGNING_IN_PROGRESS`) e as ações do remetente.
   - O lease expira em 2 min.
3. **Versão otimista:** `finalize` exige `leaseId`, `baseVersion` e `revisao_fluxo` iguais às atuais. Senão, é rejeitado.

---

## 9. Servidor — design

### 9.1 Modelo de dados

> DDL definitivo: [`server/src/main/resources/db/migration/V1__esquema_inicial.sql`](server/src/main/resources/db/migration/V1__esquema_inicial.sql). Em caso de diferença, o DDL prevalece sobre o diagrama abaixo.
>
> **Certificados:** histórico 1:N por usuário, nunca sobrescrito nem apagado (trigger bloqueia). Certificado novo com o mesmo CPF = nova linha. Cada etapa assinada aponta para o certificado exato que assinou (`certificate_id`), identificado pelo SHA-256 do DER — o mesmo hash que o `signingCertificateV2` carrega dentro da assinatura PAdES.

```mermaid
erDiagram
    USERS ||--o{ USER_CERTIFICATES : possui
    USERS ||--o{ DOCUMENTS : envia
    DOCUMENTS ||--|{ DOCUMENT_VERSIONS : tem
    DOCUMENTS ||--|{ SIGNATURE_STEPS : fluxo
    USERS ||--o{ SIGNATURE_STEPS : assina
    DOCUMENTS ||--o{ SIGNING_LEASES : bloqueio
    DOCUMENTS ||--o{ AUDIT_EVENTS : registra

    USERS {
        uuid id PK
        string nome
        string cpf UK
        string email
        bool ativo
        timestamptz cadastrado_em
    }
    USER_CERTIFICATES {
        uuid id PK
        uuid user_id FK
        string fingerprint_sha256 UK
        string hierarquia "ICP_BRASIL|AC_DEFESA"
        string subject_dn
        string issuer_dn
        string serial
        timestamptz valido_de
        timestamptz valido_ate
    }
    DOCUMENTS {
        uuid id PK
        uuid remetente_id FK
        string titulo
        string status "EM_ASSINATURA|RECOLHIDO|CONCLUIDO|CANCELADO"
        uuid detentor_atual_id FK
        timestamptz detentor_desde
        int versao_atual
        int revisao_fluxo
        int capacidade_slots "ex.: 20 ou 24 por página reservada"
        int slots_utilizados
        string sha256_original
        string caminho_relativo
        timestamptz criado_em
    }
    DOCUMENT_VERSIONS {
        uuid id PK
        uuid document_id FK
        int numero
        string tipo "ORIGINAL|COM_PAGINA_ASSINATURAS|ASSINADA"
        string sha256
        bigint tamanho
        uuid assinado_por FK
        timestamptz criado_em
    }
    SIGNATURE_STEPS {
        uuid id PK
        uuid document_id FK
        int ordem
        int slot "preenchido no momento da assinatura"
        uuid user_id FK
        string status "PENDENTE|ATUAL|ASSINADA|PULADA|CANCELADA"
        timestamptz recebido_em
        timestamptz assinado_em
        string cert_fingerprint
    }
    SIGNING_LEASES {
        uuid id PK
        uuid document_id FK
        uuid user_id FK
        int base_version
        int revisao_fluxo
        string caminho_preparado
        timestamptz expira_em
    }
    AUDIT_EVENTS {
        bigint id PK
        uuid document_id FK
        uuid user_id FK
        string evento
        string detalhes_json
        string ip
        timestamptz ocorrido_em
    }
```

### 9.2 Armazenamento dos PDFs (pasta externa ao Docker)

- Pasta do contêiner: **`/app/data`**, mapeada por bind mount para uma pasta do host (ex.: `/srv/assinador/data`; no Windows, `D:\assinador\data`), definida em `.env` (`ASSINADOR_DATA_DIR`).
- Estrutura:
  ```
  /app/data/
  ├── documents/
  │   └── 2026/12/<documentId>.pdf           # UM arquivo por documento; recebe as assinaturas
  └── tmp/                                   # temporários (preparados do lease, gravações em curso)
  ```
- **Um arquivo por documento, sem cópias.** Cada assinatura PAdES é acrescentada ao fim do próprio PDF (atualização incremental): nada do que já existia muda, e as assinaturas anteriores continuam válidas. O original e cada estado intermediário estão contidos no próprio arquivo (o início dele).
- **Documento assinado nunca é apagado nem tem conteúdo alterado.** O servidor recusa gravar um conteúdo novo que não comece exatamente com o conteúdo atual.
- **Gravação atômica:** o PDF com a nova assinatura é escrito em `tmp/` (com `fsync`) e troca o anterior de uma vez; o anterior fica guardado até a transação do banco confirmar e é restaurado se ela falhar. O arquivo fica somente leitura.
- **Integridade e histórico:** `document_versions` registra o SHA-256 e o tamanho do arquivo após cada passo (original, página de assinaturas, cada assinatura). O SHA-256 da versão atual é conferido em toda leitura; divergência gera alerta.
- **Acesso:** só pela interface `DocumentStorage` (implementação `FileSystemDocumentStorage`). A API valida os caminhos para impedir path traversal.
- **Permissões no host:** a pasta pertence ao UID do usuário do contêiner (ex.: 10001), com modo 0750.
- **Backup:** dump do banco + cópia da pasta de PDFs, fora do expediente. Faça testes periódicos de restauração.
- Limpeza automática de `tmp/` (leases expirados) por tarefa agendada.

### 9.3 API do servidor (agente ↔ servidor)

| Método | Rota | Descrição |
|---|---|---|
| GET | `/api/auth/challenge` | Nonce de uso único (TTL de 60 s). |
| POST | `/api/auth/login` | Certificado + assinatura → JWT ou `REGISTRATION_REQUIRED`. |
| POST | `/api/auth/register` | Autocadastro (registrationToken + e-mail + nome). |
| POST | `/api/auth/refresh` · `/api/auth/logout` | Renovação e encerramento. O logout **revoga o token**: cada token tem um `jti`, e os revogados ficam numa lista de bloqueio até o vencimento (tabela no PostgreSQL quando houver persistência). |
| GET | `/api/users` | Usuários cadastrados. |
| GET | `/api/tree` | Árvore usuários → documentos em posse, com `detentor_desde`. |
| POST | `/api/documents` | multipart: PDF + `signatarios[]` ordenados. |
| GET | `/api/documents/{id}` | Metadados, etapas e linha do tempo (visível a todos). |
| GET | `/api/documents/{id}/content` | Download do PDF (versão atual) — liberado para qualquer usuário autenticado. |
| POST | `/api/documents/{id}/signatures/prepare` · `/finalize` | Assinatura (só o detentor da vez). |
| POST | `/api/documents/{id}/cancel` · `/recall` · `/resend` · `/forward` · `/reinvite` | Ações do remetente. |
| GET | `/api/documents/{id}/verification` | Relatório de validação. |
| GET | `/api/events` | SSE de mudanças (árvore em tempo real). |

**Autorização por papel em cada documento:**

| Ação | Qualquer usuário | Detentor da vez | Remetente |
|---|---|---|---|
| Ver na árvore / acompanhar fluxo | ✅ | ✅ | ✅ |
| Baixar PDF / ver relatório de verificação | ✅ | ✅ | ✅ |
| Assinar | ❌ | ✅ | ✅ (se for o detentor da vez) |
| Cancelar / Recolher / Reenviar / Encaminhar / Reenviar a pulado | ❌ | ❌ | ✅ |

### 9.4 Validação de upload
1. Extensão `.pdf` e `Content-Type: application/pdf` (indicativos).
2. Primeiros bytes `%PDF-`.
3. Parsing completo com PDFBox. Rejeita PDFs **corrompidos**, **criptografados/com senha**, com **DocMDP/certificação** que proíba alterações e PDFs **que já contenham assinaturas**. Acrescentar a página de assinaturas invalidaria essas assinaturas.
4. Limite de tamanho (ex.: 50 MB) e de páginas, configuráveis.
5. Opcional: ClamAV e alerta de JavaScript embutido.
6. Grava o arquivo do documento (versão 0 = original, SHA-256 em `sha256_original`) e acrescenta a ele a página de assinaturas (versão 1, §9.5).

### 9.5 Página de assinaturas e cards visíveis

**Avaliação de complexidade: viável na v1.** A abordagem de "página no fim" com slots reservados de antemão é **mais simples** que deixar o usuário escolher a posição: não há editor de posicionamento na UI, e o layout é determinístico. Estimativa: cerca de 1,5 semana.

**Como funciona:**
1. **Na criação do fluxo** (antes de qualquer assinatura), o servidor acrescenta ao fim do PDF **uma página de assinaturas reservada de antemão** (mais páginas apenas se a lista inicial exceder a capacidade de 1 página):
   - página do mesmo tamanho da última do documento (A4 se indefinido);
   - **grade compacta estilo Gov.BR** reservada de antemão: **mínimo de 20 slots por página** (ex.: 4 colunas × 5 linhas = 20 cards, ou 3 × 8 = 24 / 4 × 6 = 24 cards em formato compacto estilo carimbo Gov.BR — estimativa operacional de no máximo 15 a 20 assinaturas por documento);
   - cabeçalho: "PÁGINA DE ASSINATURAS", título do documento, ID, **SHA-256 do original**, remetente, data de criação e a nota "Documento assinado digitalmente conforme PAdES; verifique em …";
   - **um campo de assinatura vazio para cada slot** (`Sig_01` … `Sig_NN`), com widget posicionado no retângulo do slot e sem aparência visível;
   - a capacidade total de slots (`capacidade_slots`) fica registrada no documento.
   - Isso cria a versão 1 (acrescentada ao arquivo). Como é anterior à primeira assinatura, **todas** as assinaturas a cobrem.
2. **Alocação dinâmica dos slots:** os slots são preenchidos **em ordem sequencial conforme as assinaturas efetivamente ocorrem** (1ª assinatura ocupa o slot 1, 2ª o slot 2, etc., incrementando `slots_utilizados`). Isso traz dois benefícios diretos:
   - etapas **puladas** não deixam buracos feios na grade;
   - o remetente pode **reenviar o documento a um signatário pulado** (ou adicionar novo signatário no futuro) sem precisar alterar o número de páginas, enquanto `slots_utilizados < capacidade_slots`.
3. **A cada assinatura**, o `prepare` **preenche, em atualização incremental, o próximo campo vazio** (assinatura + aparência visível). Nenhuma anotação nova é criada na página. O card é um *appearance stream* vetorial compacto (estilo Gov.BR: brasão/placeholder + dados essenciais):
   ```
   ┌───────────────────────────────┐
   │ [brasão] ASSINADO DIGITALMENTE│
   │ FULANO DE TAL                 │
   │ CPF ***.456.789-**            │
   │ AC XYZ v5 (ICP-Brasil)        │
   │ 08/12/2026 15:20:31 -03:00    │
   └───────────────────────────────┘
   ```
   - **Brasão (`brasao.png`):** o servidor verifica a existência do arquivo `brasao.png` na pasta de configuração (`assinador.config-dir`: `/app/config` em produção, montada de `deploy/config/`; em desenvolvimento, `deploy/config/` direto). Recomendado: PNG com fundo transparente e lado ≥ 300 px (nítido na impressão do cabeçalho), desenhado mantendo a proporção. Se o arquivo existir, desenha o brasão no cabeçalho da Página de Assinaturas e no canto do card; se não existir, desenha um **quadrado branco** (placeholder neutro) no lugar, sem erro.
4. **Preencher campos de assinatura já existentes** é a mudança incremental mais segura para os validadores (Adobe, ITI, DSS): como os campos e widgets nascem na v001, antes da 1ª assinatura, as assinaturas seguintes não alteram os `/Annots` da página. **Acrescentar páginas** depois de assinado não é permitido, por isso a reserva prévia de 20+ slots em 1 página resolve o problema de antemão. O brasão é gravado uma vez como XObject na v001 e reutilizado pelos cards.
5. A data/hora gravada no card e no `/M` do dicionário de assinatura é a **hora oficial do servidor** (sincronizado via NTP) no momento do `prepare`.

### 9.6 Padrão de assinatura, política ICP-Brasil e evolução para TSA

- **Padrão adotado na v1: PAdES Baseline B-B** (ETSI EN 319 142-1): `SubFilter = ETSI.CAdES.detached`, CMS (RFC 5652 / PKCS#7) com certificado X.509 v3 e cadeia, `signingCertificateV2` e digest SHA-256. A hora do servidor vai no `/M` do dicionário de assinatura; o atributo `signing-time` **não** é incluído (proibido no baseline).
- Algoritmos: RSA PKCS#1 v1.5 ou PSS com SHA-256 (padrão ICP-Brasil); ECDSA, se aplicável.
- **Homogeneidade e Política ICP-Brasil (AD-RB):** na v1, mantemos o mesmo perfil PAdES Baseline B-B para **ICP-Brasil e AC-Defesa**, mantendo a base simples e homogênea. Como é desejável exibir *"Aderente à política ICP-Brasil"* no Verificador ITI, o protocolo `prepare` prevê um campo opcional de política (OID + hash da política DOC-ICP-15). **A decisão de incluir ou não o `signaturePolicyIdentifier` (AD-RB) é tomada no início da F4**, e não no fim: o atributo entra no CMS montado pelo agente e transforma o perfil em PAdES-EPES, então decidir tarde obrigaria a refazer os testes de conformidade.
- **Evolução para Carimbo do Tempo (TSA — PAdES B-T / AD-RT):** não será implementado nesta versão por não haver ACT oficial homologada disponível. O espaço de `/Contents` já fica reservado com folga (32 KB) e o serviço de `finalize` tem ponto de extensão isolado (`TimestampProvider`, padrão no-op na v1) para plugar uma TSA RFC 3161 no futuro.
- Evolução posterior: **PAdES B-LT/B-LTA** (DSS com LCR/OCSP e carimbo de arquivamento).

### 9.7 Verificação posterior
- Relatório por assinatura: signatário, AC/hierarquia, data/hora registrada na assinatura, integridade da revisão, situação da cadeia e da revogação, etapa e slot.
- Validação externa possível em Adobe Acrobat Reader, no Verificador ITI (validar.iti.gov.br) e em ferramentas DSS.

### 9.8 Containerização — um contêiner por aplicação

```mermaid
flowchart LR
    AG["Agente Local (Go)"] -- "HTTPS :8443" --> API
    subgraph Stack["docker compose — stack assinador"]
        API["contêiner api\nTemurin 21 JRE + Spring Boot"]
        DB[("contêiner db\npostgres:16-alpine")]
        API -- "rede interna 'backend'\n(db:5432, não exposta)" --> DB
    end
    API -- "bind mount" --> HD[("Host: ASSINADOR_DATA_DIR\nPDFs")]
    API -- "bind mount (ro)" --> TS[("Host: trust store\nICP-Brasil + AC-Defesa")]
    API -- "bind mount (ro)" --> CF[("Host: config\nbrasao.png (opcional)")]
    DB --- V[("volume pgdata")]
```

**Estrutura do servidor no repositório:**

```
server/
├── Dockerfile
├── pom.xml
├── src/main/java/br/.../assinador/
│   ├── auth/            # desafio-resposta, JWT, autocadastro
│   ├── pki/             # trust store, cadeias ICP-Brasil/AC-Defesa, LCR/OCSP, extração de CPF
│   ├── users/
│   ├── documents/       # upload, versões, DocumentStorage (sistema de arquivos)
│   ├── workflow/        # motor de fluxo, ações do remetente, leases, árvore
│   ├── signing/         # página de assinaturas, cards (brasao.png), prepare/finalize PAdES B-B
│   ├── timestamp/       # interface TimestampProvider (no-op na v1; pronto para TSA futura)
│   ├── verification/
│   ├── audit/
│   └── events/          # SSE
└── src/main/resources/
    ├── application.yml
    └── db/migration/    # Flyway
deploy/
├── docker-compose.yml
├── .env.example
├── config/              # brasao.png opcional (montado somente leitura)
├── truststore/          # certificados das ACs (montado somente leitura)
└── secrets/             # fora do git
```

**Dockerfile (multi-stage):**

```dockerfile
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q dependency:go-offline
COPY src ./src
RUN mvn -q package -DskipTests

FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S -g 10001 app && adduser -S -u 10001 -G app app \
 && mkdir -p /app/data && chown app:app /app/data
WORKDIR /app
COPY --from=build /src/target/assinador-server.jar app.jar
USER app
VOLUME ["/app/data"]
EXPOSE 8443
HEALTHCHECK CMD wget -qO- --no-check-certificate https://localhost:8443/actuator/health || exit 1
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
```

**docker-compose.yml (esboço):**

```yaml
services:
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: assinador
      POSTGRES_USER: assinador
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    volumes:
      - pgdata:/var/lib/postgresql/data
    networks: [backend]                 # sem "ports": banco não exposto
    secrets: [db_password]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U assinador -d assinador"]
      interval: 10s
      retries: 5
    restart: unless-stopped

  api:
    build: ../server
    depends_on:
      db: { condition: service_healthy }
    environment:
      ASSINADOR_DB_EMBEDDED_ENABLED: "false"       # usa o contêiner db, não o PostgreSQL embutido
      ASSINADOR_DEV_DADOS_FICTICIOS: "false"
      SPRING_DATASOURCE_URL: jdbc:postgresql://db:5432/assinador
      SPRING_DATASOURCE_USERNAME: assinador
      ASSINADOR_STORAGE_ROOT: /app/data
      ASSINADOR_TOKEN_KEY_FILE: /run/secrets/jwt_signing_key
      ASSINADOR_TRUSTSTORE_DIR: /app/truststore
      ASSINADOR_CONFIG_DIR: /app/config
    volumes:
      - ${ASSINADOR_DATA_DIR}:/app/data            # PDFs persistidos no host
      - ./truststore:/app/truststore:ro             # raízes ICP-Brasil e AC-Defesa
      - ./config:/app/config:ro                     # brasao.png (opcional)
    ports:
      - "8443:8443"
    networks: [backend]
    secrets: [db_password, server_tls_p12, jwt_signing_key]
    restart: unless-stopped

networks:
  backend:

volumes:
  pgdata:

secrets:
  db_password:     { file: ./secrets/db_password }
  server_tls_p12:  { file: ./secrets/server_tls.p12 }
  jwt_signing_key: { file: ./secrets/jwt_signing_key }
```

**Regras de operação:**
- **Banco isolado:** o PostgreSQL só é acessível pela rede interna `backend`.
- **Segredos:** senha do banco, TLS e chave JWT entram via Docker secrets.
- **Esquema:** o Flyway aplica as migrações na subida.
- **Persistência:** PDFs na pasta do host (`ASSINADOR_DATA_DIR`); metadados no volume `pgdata`.
- **Backup:** `pg_dump` e depois cópia da pasta de PDFs (§9.2).
- **Imagens:** versões fixadas e varredura de vulnerabilidades (Trivy) no CI.
- **Desenvolvimento:** PostgreSQL embutido (zonky, PostgreSQL 16) dentro do próprio servidor, com dados em `server/data/pgdata`; sem Docker. Para produção: `ASSINADOR_DB_EMBEDDED_ENABLED=false` + `SPRING_DATASOURCE_*` apontando para o contêiner `db`.

---

## 10. Interface do usuário

### 10.1 Tela de login
- Campo "Keystore" (só leitura) com **ícone de chaveiro 🔑** que abre o seletor nativo.
- Métodos: **Certificado em arquivo (PKCS#12)** (ativo) e **Token USB** (desabilitado, "em breve").
- Botão **Entrar**. Ao clicar, a UI mostra "Digite o PIN na janela do Assinador" enquanto a janela nativa está aberta.
- Erros claros: PIN incorreto, certificado expirado/revogado, AC não aceita (fora de ICP-Brasil/AC-Defesa), servidor indisponível.

### 10.2 Autocadastro (primeiro acesso)
- Formulário com os dados extraídos do certificado: nome (editável só para acentuação/formatação, ou só leitura, conforme política), CPF (só leitura, mascarado), AC emissora, validade; campo **e-mail**; aceite de termo de uso.

### 10.3 Tela principal — árvore de pastas

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ Documento / Usuário                  │ Prazo │ Data receb. │ Hora receb. │ Remetente   │ Etapa │ Status        │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 📁 Ana Souza (2)                     │       │             │             │             │       │               │
│    📄 Contrato_Fornecedor_X.pdf      │  🟢   │ 08/12/2026  │ 14:02       │ Carlos Lima │ 2/4   │ Em assinatura │
│    📄 Aditivo_03.pdf                 │  🟠   │ 26/11/2026  │ 09:15       │ Bruno Reis  │ 1/3   │ Em assinatura │
│ 📁 Bruno Reis (1)                    │       │             │             │             │       │               │
│    📄 Oficio_112.pdf                 │  🔴   │ 20/11/2026  │ 11:00       │ Daniela Melo│ 1/2   │ Em assinatura │
│ 📂 Carlos Lima — você (3)            │       │             │             │             │       │               │
│    📄 Termo_de_Aceite.pdf [Assinar]  │  🟡   │ 02/12/2026  │ 15:20       │ Ana Souza   │ 3/3   │ Em assinatura │
│    📄 Proposta_2026.pdf              │  —    │ 08/12/2026  │ 11:47       │ você        │ 4/4   │ Concluído ✔   │
│    📄 Convênio_A.pdf                 │  —    │ 05/12/2026  │ 16:30       │ você        │ 2/5   │ Recolhido     │
│ 📁 Daniela Melo (0)                  │       │             │             │             │       │               │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Nível 0:** todos os usuários cadastrados, em ordem alfabética, com contador. A pasta do usuário logado aparece destacada e expandida.
- **Nível 1:** documentos cujo **detentor atual** é aquele usuário, incluindo concluídos, recolhidos e cancelados na pasta do remetente.
- **Colunas:** Documento, **Alerta de permanência (Prazo)**, **Data de recebimento**, **Hora de recebimento** (`detentor_desde`), Remetente, Etapa, Status.
- **Indicador visual de permanência** (somente para documentos em estado `EM_ASSINATURA`, com tooltip exibindo o tempo exato):
  - **< 5 dias:** 🟢 (normal / dentro do prazo)
  - **≥ 5 dias:** 🟡 (atenção — há 5+ dias com o usuário)
  - **≥ 10 dias:** 🟠 (alerta — há 10+ dias com o usuário)
  - **≥ 15 dias:** 🔴 (crítico — há 15+ dias com o usuário)
  - Faixas configuráveis (padrão 5 / 10 / 15 dias).
- Filtros: ocultar concluídos/cancelados, filtrar por atraso (≥ 5 / 10 / 15 dias), buscar. Atualização em tempo real (SSE).
- **Sem leitor de PDF embutido:** ao clicar em qualquer documento, abre-se o **painel de acompanhamento** com linha do tempo (quem assinou, quando, etapas puladas, quem está com o documento e há quantos dias), botão **Baixar PDF** (disponível para todos), relatório de verificação de assinaturas e ações permitidas ao papel do usuário.
- **Ações visíveis só para quem pode executá-las:**
  - *Baixar PDF / Verificar assinaturas*: qualquer usuário autenticado;
  - *Assinar*: só o detentor da vez;
  - *Cancelar / Recolher / Reenviar / Encaminhar ao próximo / Reenviar a signatário pulado*: só o remetente.
- Botão **Novo documento**: upload (só `.pdf`) + seleção e ordenação dos signatários por arrastar e soltar (com indicação da capacidade de slots da página reservada).
- Cabeçalho: usuário logado, estado da chave (🔓 42 s / 🔒), Sair.

### 10.4 Página de log (`/log`)
- Últimas 200 linhas em tempo real (SSE), filtro por nível, pausar, copiar.

---

## 11. Segurança — ameaças e mitigações

| Ameaça | Mitigação |
|---|---|
| Acesso ao agente a partir da rede | Bind só em loopback + verificação de `RemoteAddr`. |
| Site malicioso chamando o agente | Validação de `Origin`/`Host`, sem CORS, cookie `SameSite=Strict` via bootstrap da bandeja. |
| Script ou página tentando assinar sem o usuário | **PIN e confirmação só em janela nativa** do agente, que exige interação física. |
| Captura do PIN pelo navegador/extensões | O PIN nunca passa pelo navegador. |
| Vazamento de chave | Chave em memória por no máximo 60 s sem uso; buffers zerados; nada em disco nem em log. |
| Replay do login | Nonce de uso único com TTL. |
| Token reaproveitado após logout | Revogação por `jti` no servidor. |
| Signatário alegar que não leu o documento | Declaração de leitura e concordância obrigatória na janela nativa (RF18), registrada no servidor e, a partir da F4, no `/Reason` da assinatura PAdES. |
| Certificado de AC não aceita, expirado ou revogado | Trust store restrito a ICP-Brasil + AC-Defesa; LCR/OCSP no login, no autocadastro e no finalize. |
| Autocadastro indevido | Ambiente em rede militar controlada (documentos não confidenciais); ainda exige posse da chave privada (desafio assinado) e certificado válido ICP-Brasil/AC-Defesa. |
| Assinar algo diferente do documento esperado | O agente confere o incremento sobre a versão base e calcula o digest do ByteRange ele mesmo. |
| Usuário não remetente manipulando o fluxo | Autorização por papel no servidor (§9.3); a UI apenas reflete. |
| Corridas entre assinatura e ações do remetente | Lock de linha + lease + `revisao_fluxo`. |
| Adulteração de arquivos no host | Arquivos 0440, SHA-256 no banco conferido a cada leitura, auditoria; a assinatura PAdES denuncia qualquer alteração. |
| Path traversal no armazenamento | Caminhos gerados pelo servidor (UUID) e normalizados; nunca vindos do cliente. |
| Relógio local manipulado | A data/hora gravada na assinatura e no card vem sempre do **servidor** (sincronizado via NTP), nunca do relógio da máquina do usuário. |

---

## 12. Plano de trabalho

| Fase | Duração | Entregas |
|---|---|---|
| **F0 — Fundação** | 1 semana | Monorepo, CI multiplataforma, Dockerfile e Compose (api + db + bind mount de dados/config), Flyway, CA de testes com .p12 fictícios imitando o layout ICP-Brasil (OID de CPF). |
| **F1 — Esqueleto do agente** | 2 semanas | Binário Go com bandeja, servidor loopback endurecido, bootstrap por cookie, log de 200 linhas + `/log` SSE, SPA embutida, **janelas nativas** (arquivo, PIN, confirmação) em Windows e Linux. |
| **F2 — PKI, login e autocadastro** | 2,5 semanas | `KeyProvider` + PKCS#12 + stub PKCS#11, sessão de chave de 60 s, desafio-resposta, trust store ICP-Brasil/AC-Defesa, LCR/OCSP, extração de CPF/nome, **autocadastro**, renovação de certificado, JWT, telas de login e cadastro. |
| **F3 — Documentos, fluxo e ações do remetente** | 2,5 semanas | Upload validado, **armazenamento em pasta externa**, signatários ordenados (remetente opcional), motor de fluxo, **cancelar/recolher/reenviar/encaminhar/reenviar a pulado**, árvore com visibilidade total, download livre e **alertas de permanência (5/10/15 dias)**, painel de acompanhamento, auditoria, SSE. |
| **F4 — Assinatura PAdES B-B** | 3 semanas | **Decisão AD-RB (sim/não) no início da fase**, prepare incremental preenchendo campo existente, CMS no agente (sem `signing-time`; hora do servidor no `/M`), finalize com validação e gancho `TimestampProvider` (no-op na v1), lease/lock/revisão, envio automático, retorno ao remetente na conclusão, verificação. |
| **F5 — Página de assinaturas e cards visíveis** | 1,5 semana | Página de assinaturas reservada (grade compacta estilo Gov.BR, 20+ slots, campos vazios pré-criados), alocação dinâmica de slots sem lacunas, cards visíveis com `brasao.png` (ou quadrado branco), validação no Adobe Reader, no Verificador ITI e no DSS. |
| **F6 — Empacotamento e endurecimento** | 2 semanas | MSI/NSIS (Windows), AppImage/.deb/.rpm (Linux) com dependências (zenity) e autostart, code signing, matriz de SOs, revisão de segurança, backup e restauração testados. |
| **F7 — Homologação** | 1–2 semanas | Testes de aceitação com certificados reais ICP-Brasil e AC-Defesa, correções, documentação. |
| **Total estimado** | **~15,5–16,5 semanas** | Inclui assinatura visível na página de assinaturas já na v1. |

```mermaid
flowchart LR
    F0["F0 Fundação\n1 sem"] --> F1["F1 Agente\n2 sem"] --> F2["F2 PKI/Login/Cadastro\n2,5 sem"] --> F3["F3 Documentos/Fluxo\n2,5 sem"] --> F4["F4 PAdES B-B\n3 sem"] --> F5["F5 Página assinaturas\n1,5 sem"] --> F6["F6 Pacotes/Segurança\n2 sem"] --> F7["F7 Homologação\n1-2 sem"]
    F0 --> SV["Servidor: modelo de dados, PKI, storage\n(paralelo a F1)"] --> F2
```

**Backlog futuro:** leitor de PDF na tela, token USB PKCS#11, carimbo do tempo (ACT/TSA RFC 3161 → PAdES B-T / AD-RT), PAdES-LT/LTA, alerta/bloqueio de upload duplicado (via `sha256_original`), notificações por e-mail, edição livre da lista de signatários durante o fluxo.

---

## 13. Estratégia de testes

| Tipo | Escopo |
|---|---|
| Unitários (Go) | Ring buffer (200), TTL deslizante (relógio simulado), middlewares de loopback, montagem do CMS, ByteRange, validação do incremento. |
| Unitários (Java) | Motor de fluxo e todas as transições (assinar, cancelar, recolher, reenviar, encaminhar, reenviar a pulado), autorização por papel, extração de CPF ICP-Brasil, validação de cadeia, alocação dinâmica de slots, carregamento de `brasao.png` e fallback quadrado branco, alertas de permanência. |
| Integração | Agente ↔ servidor com CA de testes; certificados expirados, revogados, de AC não aceita; autocadastro; renovação de certificado com o mesmo CPF. |
| Concorrência | Dois `prepare` simultâneos (um sucesso e um 409); remetente recolhendo durante um lease (409); finalize com revisão antiga (rejeitado). |
| Conformidade PDF | PDFs com 1, 5, 15, 20 e 25 assinaturas (incluindo etapas puladas + reenvio a pulado, e eventual 2ª página), com e sem `brasao.png`, validados no Adobe Reader, no **Verificador ITI** e no EU DSS; PDFs de origens diversas. |
| Armazenamento | Gravação atômica, queda durante a escrita, divergência de SHA-256, restauração de backup. |
| Segurança | Acesso externo ao agente, DNS rebinding, CSRF, ausência de PIN em logs, fuzzing do upload, path traversal. |
| E2E UI | Playwright: login + autocadastro, upload, fluxo completo com 3 usuários, ações do remetente (incluindo pular e reenviar a pulado), download livre, alertas de 5/10/15 dias, expiração da chave. |
| Plataformas | Windows 10/11 × Ubuntu 22.04/24.04 (GNOME/KDE) × Fedora; Chrome, Firefox, Edge. |

---

## 14. Riscos

| Risco | Prob. | Impacto | Mitigação |
|---|---|---|---|
| Layout de campos dos certificados AC-Defesa diferente do ICP-Brasil | Média | Médio | Obter certificados reais e cadeias oficiais cedo (antes da F2); extrator parametrizado por hierarquia. |
| Validadores sinalizarem "alterações" nas atualizações incrementais | Média | Alto | Página **e campos de assinatura vazios** criados na v001, antes da 1ª assinatura; cada assinatura só preenche um campo existente; testes no ITI, Adobe e DSS desde a F4. |
| Janelas nativas no Linux (zenity ausente, Wayland) | Média | Médio | Dependência nos pacotes; testes em GNOME/KDE/Wayland; fallback kdialog/qarma. |
| Bandeja no GNOME sem AppIndicator | Alta | Médio | Documentar a extensão; atalho `.desktop`. |
| Perda ou corrupção da pasta de PDFs no host | Baixa | Alto | Só acréscimos + troca atômica + SHA-256 + backup testado + armazenamento redundante (RAID/snapshot). |
| Mesmo PDF enviado por duas pessoas diferentes (fluxos duplicados) | Média | Baixo | Limitação aceita nesta versão; `sha256_original` já é persistido para permitir alerta/detecção de duplicidade no futuro. |
| PDFs de terceiros incompatíveis com atualização incremental | Média | Médio | Bateria de PDFs reais; rejeição clara no upload. |

---

## 15. Decisões tomadas e pendência operacional

### 15.1 Decisões tomadas

| Tema | Decisão |
|---|---|
| Ambiente e confidencialidade | Servidor militar (rede controlada); documentos **não confidenciais**. |
| Visibilidade e download | Todos veem todas as pastas, acompanham o andamento e podem **baixar o PDF livremente**. |
| Leitor de PDF | **Não haverá leitor embutido** na UI (o usuário baixa e abre localmente). |
| Upload duplicado | Mesmo PDF enviado por pessoas diferentes **não será bloqueado na v1** (evolução futura). |
| Remetente como signatário | **Opcional**: pode se incluir em qualquer posição da fila, mas não é obrigado. |
| Fim do fluxo | O documento **volta à posse e ao controle do remetente**. |
| Recusa | Signatário **não pode recusar**. |
| Ações do remetente | **Cancelar**, **recolher**, **reenviar**, **encaminhar ao próximo** (etapa fica `PULADA`) e **reenviar a signatário pulado** posteriormente (ex.: retorno de férias), usando o próximo slot livre. |
| Alertas de permanência | Ícone visual na árvore indicando há quanto tempo o documento está com o signatário atual (**≥ 5**, **≥ 10** e **≥ 15 dias**). |
| Cadastro | **Autocadastro aberto** no primeiro login com certificado (sem aprovação manual, pela rede militar). |
| ACs aceitas | **ICP-Brasil** e **AC-Defesa**. |
| PIN | Digitado **numa janela nativa do agente**. A confirmação de assinatura também é nativa. |
| Bloqueio de tela do SO | **Não fecha a chave antecipadamente**; permanece apenas o TTL deslizante de 60 s. |
| Carimbo do tempo (TSA) | **Fora da v1** (não há TSA oficial homologada disponível). Usa-se a **hora do servidor** (PAdES B-B); arquitetura pronta para TSA no futuro. |
| Política ICP-Brasil (AD-RB) | **Desejável**. Decisão de adotar ou não tomada **no início da F4**, porque altera o CMS montado no agente. |
| Hora da assinatura no PDF | Entrada `/M` do dicionário de assinatura (hora do servidor). Sem atributo CMS `signing-time`. |
| Campos de assinatura | Criados **vazios na v001**, um por slot; cada assinatura preenche o próximo. |
| Permanência de usuários | **Autocadastro soberano e gestão descentralizada**: não há administrador nem desativação. Quem entrou, não sai. |
| Certificados antigos | **Mantidos para sempre** em `user_certificates`, para validar documentos já assinados. Regras de troca de certificado/chave: em aberto, fora da v1. |
| Leitura antes de assinar | **Não exigida**, mas o signatário **declara que leu e concorda** em toda assinatura (RF18); alegar não ter lido não serve de justificativa. O PDF fica disponível para download. |
| Leitor de PDF na tela | **Futuro.** Por enquanto, quem quiser ler baixa o PDF. |
| Interface | HTML/CSS/JS puro embutido no agente (sem React/Vite). |
| Versão do Go | **1.26+**. |
| Logout | **Revoga o token** no servidor (lista de bloqueio por `jti`). |
| Auditoria imutável | **Futuro** (talvez blockchain). Na v1, auditoria comum no banco. |
| Assinatura visível | **Na v1**: **página de assinaturas reservada de antemão** no fim do PDF, com grade compacta estilo Gov.BR de pelo menos **20 slots** por página (4 colunas × 5+ linhas) e alocação sequencial sob demanda. |
| Brasão / logotipo | Carrega `brasao.png` da pasta de configuração, se existir; caso contrário, desenha um **quadrado branco**. |
| Docker | **Um contêiner por aplicação** (`api`, `db`). |
| PDFs | **Fora do banco**, em pasta do backend mapeada para o host. |
| PDF já assinado no upload | Rejeitado (a página de assinaturas invalidaria as assinaturas existentes). |

### 15.2 Única pendência operacional (necessária antes da F2)

- **AC-Defesa:** obter os certificados públicos das cadeias oficiais (raiz + intermediárias) para a trust store do servidor e ao menos um certificado público de exemplo (`.cer`/`.crt`, sem chave privada) para validar o mapeamento de nome/CPF/identidade no extrator.

---

## 16. Glossário

- **PKCS#12:** arquivo (.p12/.pfx) com certificado X.509 e chave privada protegidos por senha.
- **PKCS#11:** API padrão para tokens e smartcards.
- **PKCS#7 / CMS:** estrutura de assinatura digital (RFC 5652).
- **PAdES B-B / B-T:** assinatura PDF básica / com carimbo do tempo (ETSI EN 319 142).
- **ACT / TSA:** Autoridade de Carimbo do Tempo, que emite tokens RFC 3161 atestando o momento da assinatura.
- **ICP-Brasil:** Infraestrutura de Chaves Públicas Brasileira (raiz mantida pelo ITI).
- **AC-Defesa:** Autoridade certificadora da Defesa, aceita pelo sistema junto com a ICP-Brasil.
- **ByteRange:** intervalos de bytes do PDF cobertos pela assinatura.
- **Atualização incremental:** acréscimo ao PDF sem alterar os bytes anteriores, o que preserva as assinaturas já feitas.
- **Slot:** posição reservada na grade da página de assinaturas, preenchida em ordem sequencial conforme cada assinatura é realizada.
- **Lease:** reserva temporária e exclusiva do direito de assinar um documento.
- **Detentor:** usuário que está com a posse atual do documento (em cuja pasta ele aparece).

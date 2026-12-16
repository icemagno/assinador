# Decisões Arquiteturais — Assinador Digital

Registro das decisões do projeto, por data. Detalhes em [plano.md](plano.md).
Formato de cada item: **decisão** — motivo.

---

## 08/12/2026 — Plano v1.0 a v1.4

### Arquitetura e infraestrutura
- **Cliente-servidor com Agente Local** — a chave privada e o PIN nunca saem da máquina do usuário; o agente assina, o servidor cuida do resto.
- **Agente em Go, na bandeja do sistema (Windows/Linux)** — binário único, sem runtime para instalar.
- **Servidor em Java 21 + Spring Boot 3** — ecossistema mais maduro para PAdES (PDFBox + Bouncy Castle).
- **PostgreSQL 16** — transações e lock de linha (`SELECT … FOR UPDATE`) para controle de concorrência.
- **Docker: um contêiner por aplicação (`api` e `db`)** — banco isolado na rede interna, sem porta exposta.
- **PDFs fora do banco, em pasta do host (bind mount)** — conferidos por SHA-256 guardado no banco.

### Segurança do agente
- **Agente escuta só em loopback (127.0.0.1 / ::1)** — nada na rede acessa o agente.
- **Proteção contra DNS rebinding e CSRF** (validação de `Host`/`Origin`, cookie de sessão obtido pela bandeja) — outras páginas do navegador não conseguem chamar o agente.
- **PIN digitado só em janela nativa do agente** — o navegador nunca vê o PIN; uma página maliciosa não consegue assinar sozinha.
- **Chave aberta por no máximo 60 s sem uso (prazo deslizante)** — depois disso o PIN é pedido de novo, sem logout.
- **Bloqueio de tela do SO não fecha a chave** — vale só o prazo de 60 s.
- **Log circular de 200 linhas, visível em página local** — sem PIN, chave ou conteúdo de PDF.

### Identidade e acesso
- **Login só com certificado ICP-Brasil ou AC-Defesa** — outras hierarquias são recusadas.
- **PKCS#12 (arquivo .p12/.pfx) na v1; token USB (PKCS#11) preparado na arquitetura** — interface `KeyProvider` permite plugar o token sem mudar o resto.
- **Autocadastro aberto no primeiro login** — rede militar controlada; exige posse da chave e certificado válido.
- **Identidade do usuário = CPF** — renovação de certificado com o mesmo CPF liga ao mesmo usuário.

### Documentos e fluxo
- **Upload só de PDF; PDFs criptografados ou já assinados são recusados** — a página de assinaturas invalidaria assinaturas existentes.
- **Assinatura sequencial: só o detentor da vez assina** — garantido por regra de negócio e por lock + lease + revisão do fluxo.
- **Signatário não pode recusar.**
- **Remetente controla o fluxo** (cancelar, recolher, reenviar, encaminhar ao próximo, reenviar a signatário pulado) e **recebe o documento de volta no fim**.
- **Remetente pode se incluir na fila, mas não é obrigado.**
- **Visibilidade total e download livre** — ambiente militar, documentos não confidenciais; só remetente e detentor agem sobre o fluxo.
- **Sem leitor de PDF embutido** — quem quiser ler baixa o arquivo.
- **Alertas de permanência na árvore (≥ 5, 10 e 15 dias)** — mostra documentos parados.
- **Upload duplicado não é bloqueado na v1** — `sha256_original` já é guardado para o futuro.

### Assinatura no PDF
- **PAdES Baseline B-B com a hora do servidor (NTP)** — não há carimbo do tempo (TSA) homologado disponível; arquitetura pronta para B-T.
- **"Preparar no servidor, assinar no agente"** — todo o trabalho de PDF fica no servidor; o agente só calcula o digest e monta o CMS.
- **Página de assinaturas reservada no fim do PDF, mínimo de 20 slots, estilo Gov.BR** — acrescentar páginas depois de assinado não é permitido.
- **Slots alocados em ordem, conforme as assinaturas acontecem** — etapas puladas não deixam buracos.
- **Brasão lido de `brasao.png`; se não existir, quadrado branco.**

---

## 15/12/2026 — Plano v1.5 e implementação

### Correções técnicas de PAdES
- **Hora da assinatura na entrada `/M` do dicionário; sem atributo CMS `signing-time`** — o atributo é proibido no PAdES baseline (ETSI EN 319 142-1).
- **Campos de assinatura vazios criados já na v001 (um por slot)** — cada assinatura só preenche um campo existente, sem alterar a página depois de assinada; é o caminho mais seguro para os validadores.
- **Todas as assinaturas são de aprovação, nunca de certificação.**
- **Decisão sobre a política ICP-Brasil (AD-RB) no início da F4, não no fim** — ela muda o CMS montado no agente.
- **Agente faz leitura mínima do PDF** (`/ByteRange` + hash da versão base) — para conferir o que vai assinar, sem biblioteca de PDF.

### Usuários e certificados
- **Ninguém sai do sistema; não há administrador** — autocadastro soberano e gestão descentralizada.
- **Certificados nunca são sobrescritos nem apagados** — certificado novo é uma linha nova ligada ao mesmo CPF; os antigos ficam para validar documentos já assinados.
- **Certificado identificado pelo SHA-256 do DER** — o mesmo hash que o `signingCertificateV2` carrega dentro da assinatura; cada etapa assinada aponta para o certificado exato.
- **Regras de troca de certificado/chave: em aberto** — fora da v1.

### Leitura e responsabilidade
- **Leitura do PDF não é obrigatória, mas toda assinatura exige aceite da declaração de leitura e concordância** — alegar não ter lido não serve de justificativa. A janela nativa de confirmação aparece em toda assinatura; o servidor recusa assinatura sem o aceite.
- **Na F4, o texto da declaração vai no `/Reason` da assinatura** — fica coberto pela própria assinatura PAdES.
- **Leitor de PDF na tela: futuro.**

### Implementação
- **Interface em HTML/CSS/JS puro embutida no agente** — sem React/Vite; a atual atende.
- **Go 1.26+.**
- **Logout revoga o token** — cada token tem um `jti`; os revogados ficam numa lista de bloqueio até o vencimento.
- **Enquanto não há banco, o servidor mantém dados fictícios em memória** — o agente já fala só com o backend.
- **Esquema do banco em migração Flyway (`V1__esquema_inicial.sql`)** — integridade garantida no banco: uma etapa ATUAL por documento, um lease aberto por documento, certificado da assinatura pertence ao signatário.
- **Auditoria imutável: futuro** (talvez blockchain) — na v1, tabela comum de auditoria.
- **Keystores de teste (`test/*.p12`) podem ficar no repositório** — são fictícios.

---

## 16/12/2026 — Banco de dados

- **DDL específico do PostgreSQL** — índices únicos parciais, trigger PL/pgSQL, `jsonb`: as regras de integridade ficam no banco. H2 e outros bancos descartados.
- **Desenvolvimento e testes com PostgreSQL embutido (zonky, PostgreSQL 16)** — sem instalar banco nem Docker; roda o mesmo DDL pelo Flyway. Dados em `server/data/pgdata` (fora do git); testes usam banco temporário.
- **Produção com o contêiner oficial `postgres:16`** — zonky não serve para produção (banco preso ao processo Java, atualizações dependentes de terceiros, backup e upgrade manuais). A troca é só configuração: `ASSINADOR_DB_EMBEDDED_ENABLED=false` + `SPRING_DATASOURCE_URL/USERNAME/PASSWORD`; depois, remover a dependência do zonky do `pom.xml`.
- **Acesso a dados com Spring JDBC por enquanto** — JPA pode entrar quando os serviços saírem da memória.
- **Servidor passa a usar o banco e o disco (16/12)** — usuários, certificados, documentos, etapas, tokens revogados e auditoria no PostgreSQL; PDFs em `server/data/documents/AAAA/MM/<id>.pdf` (SHA-256 conferido na leitura). Chave dos tokens persistida em `server/data/token.key`, para os logins sobreviverem a reinícios.
- **Ids passam a ser UUID** (antes `usr-ana`, `DOC-2026-001`).
- ~~Assinatura ainda simulada~~ — substituída pela assinatura PAdES real (ver abaixo).
- **Dados fictícios** (`assinador.dev.dados-ficticios`) — 5 usuários com certificados gerados na subida; 6 documentos de exemplo no primeiro login real, uma única vez por banco. Desligar em produção.
- **Certificados entram como `NAO_VERIFICADA`** até existir a validação de cadeia ICP-Brasil/AC-Defesa.
- **Um arquivo por documento, sem cópias** — a assinatura PAdES é acrescentada ao próprio PDF (o PDF já assinado não é clonado). O requisito vale para o documento: **assinado, nunca é apagado e o que já está nele nunca é alterado**; o servidor recusa qualquer gravação que não preserve o conteúdo atual byte a byte. A troca do arquivo é atômica e desfeita se a transação do banco falhar. `document_versions` vira só o histórico de SHA-256.
- **Backup = dump do banco + cópia da pasta de PDFs**, fora do expediente.

## 16/12/2026 — Fluxo principal com assinatura real

- ~~Signatários opcionais no upload~~ — revogado no mesmo dia (ver "Remetente na ordem de assinatura"). Máximo de 20 signatários por fluxo.
- **Assinatura PAdES B-B real em três passos** — o servidor prepara o PDF (PDFBox, atualização incremental, card visível, `/Reason` = declaração de leitura, `/M` = hora do servidor); o agente confere que o preparado começa byte a byte com o documento atual, monta e assina o CMS em Go; o servidor confere o CMS (BouncyCastle) e grava. Reserva (lease) de 2 min por documento. O endpoint `/sign` simulado foi removido.
- **Campo de assinatura criado na hora de assinar**, no próximo slot livre da página de assinaturas — não há campos vazios pré-criados (desvio do plano; revisitar na F5).
- **Página de assinaturas provisória** — uma página em branco acrescentada no upload (versão 1); layout definitivo fica para a F5.
- **Download do documento atual** (assinado ou não) por qualquer usuário autenticado.
- **Documentos fictícios têm assinaturas apenas simuladas** — o slot 1 aparece vazio no PDF deles.

## 16/12/2026 — Token USB (PKCS#11)

- **Token e arquivo convergem** — os dois só produzem uma sessão de chave (certificado, cadeia, `crypto.Signer`); daí em diante login, sessão de 60 s, reabertura com PIN e assinatura são o mesmo código.
- **Detecção por consulta** — na tela de login, a interface pergunta ao agente a cada 2 s quais tokens estão conectados (sem PIN). Token inserido → selecionado e PIN pedido na hora; já conectado ao abrir a página → selecionado, PIN no clique.
- **PKCS#11 chamado direto na DLL do fabricante, sem cgo** — mantém o agente em Go puro. Lista de bibliotecas conhecidas (a primeira é a SafeSign `aetpkss1.dll`, do token G&D StarSign da AC Defesa) mais extras no `config.yaml`. Um token visto por duas bibliotecas aparece uma vez.
- **Proteção contra bloqueio do token** — a janela do PIN avisa quando o token sinaliza poucas tentativas ou a última; token bloqueado é recusado sem tentar o PIN.
- **Só Windows por enquanto** — no Linux o provedor aparece como indisponível.

## 16/12/2026 — Certificado instalado no Windows

- **Terceira forma de login: certificado do repositório pessoal do Windows** — o mesmo que o navegador oferece (Receita, Serpro). O agente abre o seletor de certificados do próprio Windows, só com certificados pessoais que têm chave privada.
- **Assinatura feita pelo Windows (CNG; CryptoAPI como reserva)** — CNG preferida porque as chaves importadas pelo provedor antigo da Microsoft não aceitam SHA-256 pela CryptoAPI.
- **PIN fica com o Windows/fabricante** — o agente não abre a sua janela de PIN nesse caso; a confirmação com a declaração de leitura continua. Chave importada sem proteção não pede senha nenhuma (decisão pendente: aceitar ou exigir chave em hardware/protegida).
- **Mesmo caminho comum** — muda só a origem da chave; login, sessão de 60 s e assinatura são os mesmos dos outros dois.

## 16/12/2026 — Remetente na ordem de assinatura

- **Quem carrega o documento já entra em 1º na ordem de assinatura** — o documento fica com ele para assinar e depois segue o fluxo. Se só estiver encaminhando, retira o próprio nome da lista.
- **Sem fluxo não há processo** — a lista precisa de ao menos uma pessoa além do remetente; vazia ou só com ele, o upload é recusado (tela e servidor).


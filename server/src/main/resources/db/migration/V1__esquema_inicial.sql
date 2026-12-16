-- =====================================================================================
-- Assinador Digital — esquema inicial (PostgreSQL 16)
--
-- Os PDFs NÃO ficam no banco: ficam em disco (/app/data), UM ARQUIVO POR DOCUMENTO. As
-- assinaturas PAdES são acrescentadas ao próprio arquivo (atualização incremental), sem alterar
-- nada do que já existia. Aqui guardamos o caminho do arquivo e o histórico de SHA-256 dele.
--
-- Convenções:
--   * Chaves primárias UUID (gen_random_uuid(), nativo do PostgreSQL 13+).
--   * Datas sempre em timestamptz (gravadas em UTC).
--   * Hashes SHA-256 em bytea de 32 bytes (o hex é só formato de exibição).
--   * Estados como text + CHECK (mais fácil de evoluir que tipos ENUM).
-- =====================================================================================


-- -------------------------------------------------------------------------------------
-- USUÁRIOS
-- Identidade estável da pessoa = CPF. Ninguém sai do sistema: não há exclusão nem
-- desativação (autocadastro soberano).
-- -------------------------------------------------------------------------------------
CREATE TABLE users (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    cpf            char(11)    NOT NULL,
    nome           text        NOT NULL,
    email          text,                                   -- informado no autocadastro
    cadastrado_em  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT uq_users_cpf    UNIQUE (cpf),
    CONSTRAINT ck_users_cpf    CHECK (cpf ~ '^[0-9]{11}$'),
    CONSTRAINT ck_users_nome   CHECK (length(btrim(nome)) > 0)
);


-- -------------------------------------------------------------------------------------
-- CERTIFICADOS (histórico 1:N por usuário)
--
-- Regra de ouro: um certificado NUNCA é sobrescrito nem apagado. Certificado novo
-- (renovação, troca de mídia, nova chave) = NOVA LINHA ligada ao mesmo usuário (CPF).
--
-- Como um certificado é identificado:
--   * fingerprint_sha256 = SHA-256 do DER do certificado. É exatamente o hash que o
--     atributo signingCertificateV2 carrega dentro de cada assinatura PAdES, então liga
--     a assinatura no PDF a esta linha sem ambiguidade.
--   * (emissor_dn, numero_serie) = identificador X.509 clássico (IssuerAndSerialNumber),
--     também único por definição.
--   * chave_publica_sha256 = SHA-256 da SubjectPublicKeyInfo. Permite saber se um
--     certificado renovado reaproveitou o mesmo par de chaves (pode repetir entre linhas).
--
-- O DER completo fica guardado (é dado público). Assim o servidor consegue revalidar e
-- exibir qualquer assinatura antiga mesmo que o certificado já tenha vencido.
-- -------------------------------------------------------------------------------------
CREATE TABLE user_certificates (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               uuid        NOT NULL REFERENCES users (id),
    fingerprint_sha256    bytea       NOT NULL,
    chave_publica_sha256  bytea       NOT NULL,
    hierarquia            text        NOT NULL,
    titular_dn            text        NOT NULL,
    emissor_dn            text        NOT NULL,
    numero_serie          text        NOT NULL,            -- hexadecimal, maiúsculo
    valido_de             timestamptz NOT NULL,
    valido_ate            timestamptz NOT NULL,
    certificado_der       bytea       NOT NULL,
    primeiro_uso_em       timestamptz NOT NULL DEFAULT now(),
    ultimo_uso_em         timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT uq_cert_fingerprint     UNIQUE (fingerprint_sha256),
    CONSTRAINT uq_cert_emissor_serie   UNIQUE (emissor_dn, numero_serie),
    -- Alvo da FK composta em signature_steps: garante que o certificado da assinatura
    -- pertence ao signatário da etapa.
    CONSTRAINT uq_cert_id_user         UNIQUE (id, user_id),
    CONSTRAINT ck_cert_fp_len          CHECK (octet_length(fingerprint_sha256) = 32),
    CONSTRAINT ck_cert_spki_len        CHECK (octet_length(chave_publica_sha256) = 32),
    -- NAO_VERIFICADA: provisório, enquanto a validação de cadeia ICP-Brasil/AC-Defesa não existe.
    CONSTRAINT ck_cert_hierarquia      CHECK (hierarquia IN ('ICP_BRASIL', 'AC_DEFESA', 'NAO_VERIFICADA')),
    CONSTRAINT ck_cert_validade        CHECK (valido_ate > valido_de)
);

CREATE INDEX ix_cert_user ON user_certificates (user_id);

-- Certificados são permanentes: bloqueia exclusão e alteração dos campos de identidade.
-- (Só primeiro_uso_em / ultimo_uso_em podem mudar.)
CREATE FUNCTION fn_user_certificates_imutavel() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Certificados não podem ser excluídos (id=%).', OLD.id;
    END IF;
    IF NEW.id                   IS DISTINCT FROM OLD.id
    OR NEW.user_id              IS DISTINCT FROM OLD.user_id
    OR NEW.fingerprint_sha256   IS DISTINCT FROM OLD.fingerprint_sha256
    OR NEW.chave_publica_sha256 IS DISTINCT FROM OLD.chave_publica_sha256
    OR NEW.hierarquia           IS DISTINCT FROM OLD.hierarquia
    OR NEW.titular_dn           IS DISTINCT FROM OLD.titular_dn
    OR NEW.emissor_dn           IS DISTINCT FROM OLD.emissor_dn
    OR NEW.numero_serie         IS DISTINCT FROM OLD.numero_serie
    OR NEW.valido_de            IS DISTINCT FROM OLD.valido_de
    OR NEW.valido_ate           IS DISTINCT FROM OLD.valido_ate
    OR NEW.certificado_der      IS DISTINCT FROM OLD.certificado_der THEN
        RAISE EXCEPTION 'Dados de identidade do certificado são imutáveis (id=%).', OLD.id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tg_user_certificates_imutavel
    BEFORE UPDATE OR DELETE ON user_certificates
    FOR EACH ROW EXECUTE FUNCTION fn_user_certificates_imutavel();


-- -------------------------------------------------------------------------------------
-- DOCUMENTOS
-- detentor_id = em qual pasta o documento aparece na árvore.
-- versao_atual / revisao_fluxo = controle otimista (prepare/finalize e ações do remetente).
-- -------------------------------------------------------------------------------------
CREATE TABLE documents (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    remetente_id       uuid        NOT NULL REFERENCES users (id),
    titulo             text        NOT NULL,
    nome_arquivo       text        NOT NULL,               -- nome original do upload
    status             text        NOT NULL DEFAULT 'EM_ASSINATURA',
    detentor_id        uuid        NOT NULL REFERENCES users (id),
    detentor_desde     timestamptz NOT NULL DEFAULT now(),
    versao_atual       int         NOT NULL DEFAULT 0,
    revisao_fluxo      int         NOT NULL DEFAULT 0,
    capacidade_slots   int         NOT NULL,
    slots_utilizados   int         NOT NULL DEFAULT 0,
    sha256_original    bytea       NOT NULL,
    caminho_relativo   text        NOT NULL,               -- arquivo único do documento, relativo a /app/data
    criado_em          timestamptz NOT NULL DEFAULT now(),
    encerrado_em       timestamptz,                        -- concluído ou cancelado

    CONSTRAINT ck_doc_status      CHECK (status IN ('EM_ASSINATURA', 'RECOLHIDO', 'CONCLUIDO', 'CANCELADO')),
    CONSTRAINT ck_doc_slots       CHECK (capacidade_slots >= 20 AND slots_utilizados BETWEEN 0 AND capacidade_slots),
    CONSTRAINT ck_doc_sha_len     CHECK (octet_length(sha256_original) = 32),
    CONSTRAINT uq_doc_caminho     UNIQUE (caminho_relativo),
    -- Caminho gerado pelo servidor: sem barra inicial e sem "..".
    CONSTRAINT ck_doc_caminho     CHECK (caminho_relativo !~ '(^/|\.\.)'),
    CONSTRAINT ck_doc_versao      CHECK (versao_atual >= 0 AND revisao_fluxo >= 0),
    CONSTRAINT ck_doc_encerrado   CHECK ((status IN ('CONCLUIDO', 'CANCELADO')) = (encerrado_em IS NOT NULL)),
    -- Recolhido, concluído e cancelado ficam sempre na pasta do remetente.
    CONSTRAINT ck_doc_detentor    CHECK (status = 'EM_ASSINATURA' OR detentor_id = remetente_id)
);

CREATE INDEX ix_doc_detentor  ON documents (detentor_id);       -- árvore de pastas
CREATE INDEX ix_doc_remetente ON documents (remetente_id);
CREATE INDEX ix_doc_sha_orig  ON documents (sha256_original);   -- futura detecção de duplicados


-- -------------------------------------------------------------------------------------
-- VERSÕES DO DOCUMENTO (histórico de estados do arquivo único — SEM cópias em disco)
-- Cada linha registra como o arquivo ficou depois de um passo:
--   0 = ORIGINAL (como enviado)
--   1 = COM_PAGINA_ASSINATURAS (página + 20+ campos de assinatura vazios)
--   2+ = ASSINADA (uma por assinatura)
-- O arquivo atual corresponde a documents.versao_atual; o SHA-256 dessa linha é conferido a
-- cada leitura. As versões anteriores estão contidas no próprio arquivo (início dele).
-- -------------------------------------------------------------------------------------
CREATE TABLE document_versions (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id       uuid        NOT NULL REFERENCES documents (id),
    numero            int         NOT NULL,
    tipo              text        NOT NULL,
    sha256            bytea       NOT NULL,
    tamanho           bigint      NOT NULL,
    criado_por        uuid        NOT NULL REFERENCES users (id),
    criado_em         timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT uq_versao_numero   UNIQUE (document_id, numero),
    CONSTRAINT ck_versao_numero   CHECK (numero >= 0),
    CONSTRAINT ck_versao_tipo     CHECK (tipo IN ('ORIGINAL', 'COM_PAGINA_ASSINATURAS', 'ASSINADA')),
    CONSTRAINT ck_versao_sha_len  CHECK (octet_length(sha256) = 32),
    CONSTRAINT ck_versao_tamanho  CHECK (tamanho > 0)
);


-- -------------------------------------------------------------------------------------
-- ETAPAS DO FLUXO
--   * ordem: posição na fila (reenvio a pulado cria uma etapa nova no fim, com
--     reenvio_de_id apontando para a etapa PULADA original — o histórico fica).
--   * slot: preenchido só quando a etapa é assinada (alocação sequencial, sem lacunas).
--   * certificate_id: QUAL certificado assinou. FK composta (certificate_id, user_id)
--     garante que o certificado é do próprio signatário.
-- -------------------------------------------------------------------------------------
CREATE TABLE signature_steps (
    id                       uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id              uuid        NOT NULL REFERENCES documents (id),
    ordem                    int         NOT NULL,
    user_id                  uuid        NOT NULL REFERENCES users (id),
    status                   text        NOT NULL DEFAULT 'PENDENTE',
    slot                     int,
    recebido_em              timestamptz,                  -- virou ATUAL
    assinado_em              timestamptz,                  -- hora do servidor (= /M do PDF)
    certificate_id           uuid,
    versao_assinada_id       uuid        REFERENCES document_versions (id),
    declaracao_leitura_em    timestamptz,                  -- aceite do termo de leitura (RF18)
    reenvio_de_id            uuid        REFERENCES signature_steps (id),

    CONSTRAINT uq_step_ordem       UNIQUE (document_id, ordem),
    CONSTRAINT uq_step_slot        UNIQUE (document_id, slot),
    CONSTRAINT fk_step_certificado FOREIGN KEY (certificate_id, user_id)
                                   REFERENCES user_certificates (id, user_id),
    CONSTRAINT ck_step_ordem       CHECK (ordem >= 1),
    CONSTRAINT ck_step_slot        CHECK (slot IS NULL OR slot >= 1),
    CONSTRAINT ck_step_status      CHECK (status IN ('PENDENTE', 'ATUAL', 'ASSINADA', 'PULADA', 'CANCELADA')),
    -- Etapa assinada tem que ter tudo; etapa não assinada não pode ter nada de assinatura.
    CONSTRAINT ck_step_assinada    CHECK (
        (status = 'ASSINADA') = (slot IS NOT NULL
                                 AND assinado_em IS NOT NULL
                                 AND certificate_id IS NOT NULL
                                 AND versao_assinada_id IS NOT NULL
                                 AND declaracao_leitura_em IS NOT NULL)
    )
);

-- Regra de negócio central: no máximo UMA etapa ATUAL por documento.
CREATE UNIQUE INDEX uq_step_uma_atual ON signature_steps (document_id) WHERE status = 'ATUAL';
CREATE INDEX ix_step_user        ON signature_steps (user_id);
CREATE INDEX ix_step_certificado ON signature_steps (certificate_id) WHERE certificate_id IS NOT NULL;


-- -------------------------------------------------------------------------------------
-- LEASES DE ASSINATURA (reserva exclusiva entre prepare e finalize, 2 min)
-- encerrado_em preenchido quando finaliza, expira ou é descartado.
-- -------------------------------------------------------------------------------------
CREATE TABLE signing_leases (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id         uuid        NOT NULL REFERENCES documents (id),
    step_id             uuid        NOT NULL REFERENCES signature_steps (id),
    user_id             uuid        NOT NULL REFERENCES users (id),
    certificate_id      uuid        NOT NULL,              -- certificado cujo nome vai no card
    versao_base         int         NOT NULL,
    revisao_fluxo       int         NOT NULL,
    slot                int         NOT NULL,
    caminho_preparado   text        NOT NULL,              -- tmp/<leaseId>.pdf
    criado_em           timestamptz NOT NULL DEFAULT now(),
    expira_em           timestamptz NOT NULL,
    encerrado_em        timestamptz,
    resultado           text,

    CONSTRAINT fk_lease_certificado FOREIGN KEY (certificate_id, user_id)
                                    REFERENCES user_certificates (id, user_id),
    CONSTRAINT ck_lease_resultado CHECK (resultado IS NULL OR resultado IN ('FINALIZADO', 'EXPIRADO', 'DESCARTADO')),
    CONSTRAINT ck_lease_encerrado CHECK ((encerrado_em IS NULL) = (resultado IS NULL)),
    CONSTRAINT ck_lease_expira    CHECK (expira_em > criado_em)
);

-- No máximo um lease em aberto por documento (o expirado é encerrado na mesma transação
-- do novo prepare, sob SELECT ... FOR UPDATE em documents).
CREATE UNIQUE INDEX uq_lease_aberto ON signing_leases (document_id) WHERE encerrado_em IS NULL;


-- -------------------------------------------------------------------------------------
-- TOKENS REVOGADOS (logout). Linhas podem ser apagadas depois de expira_em.
-- -------------------------------------------------------------------------------------
CREATE TABLE revoked_tokens (
    jti         text        PRIMARY KEY,
    user_id     uuid        NOT NULL REFERENCES users (id),
    revogado_em timestamptz NOT NULL DEFAULT now(),
    expira_em   timestamptz NOT NULL
);

CREATE INDEX ix_revoked_expira ON revoked_tokens (expira_em);


-- -------------------------------------------------------------------------------------
-- AUDITORIA (só inserção pela aplicação; imutabilidade forte fica para o futuro)
-- -------------------------------------------------------------------------------------
CREATE TABLE audit_events (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ocorrido_em   timestamptz NOT NULL DEFAULT now(),
    evento        text        NOT NULL,                    -- LOGIN, AUTOCADASTRO, NOVO_CERTIFICADO, UPLOAD, ASSINATURA, RECOLHER...
    user_id       uuid        REFERENCES users (id),
    document_id   uuid        REFERENCES documents (id),
    certificate_id uuid       REFERENCES user_certificates (id),
    ip            inet,
    detalhes      jsonb       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX ix_audit_documento ON audit_events (document_id, ocorrido_em) WHERE document_id IS NOT NULL;
CREATE INDEX ix_audit_usuario   ON audit_events (user_id, ocorrido_em)     WHERE user_id IS NOT NULL;

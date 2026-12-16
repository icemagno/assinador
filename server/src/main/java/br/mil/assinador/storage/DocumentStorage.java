package br.mil.assinador.storage;

import java.time.Instant;
import java.util.UUID;

/**
 * Armazenamento dos PDFs fora do banco: UM ARQUIVO POR DOCUMENTO.
 *
 * <p>Regra do documento assinado: nunca é apagado e o que já está nele nunca é alterado. Cada
 * assinatura PAdES só ACRESCENTA bytes ao fim do arquivo (atualização incremental) — e
 * {@link #append} recusa qualquer conteúdo novo que não comece exatamente com o conteúdo atual.
 *
 * <p>As gravações ficam pendentes até a transação do banco terminar: {@link PendingWrite#commit()}
 * confirma, {@link PendingWrite#rollback()} desfaz (apaga o arquivo novo ou restaura o anterior).
 */
public interface DocumentStorage {

    record FileInfo(String relativePath, byte[] sha256, long size) {}

    interface PendingWrite {
        FileInfo info();

        void commit();

        void rollback();
    }

    /** Caminho relativo do arquivo de um documento. */
    String pathFor(UUID documentId, Instant documentCreatedAt);

    /** Grava o arquivo de um documento novo (não pode existir). */
    PendingWrite create(String relativePath, byte[] content);

    /**
     * Acrescenta uma revisão ao arquivo (ex.: uma assinatura). {@code newContent} precisa começar
     * exatamente com o conteúdo atual, cujo SHA-256 é conferido. A troca do arquivo é atômica.
     */
    PendingWrite append(String relativePath, byte[] expectedCurrentSha256, byte[] newContent);

    /** Lê o arquivo conferindo o SHA-256 guardado no banco. */
    byte[] read(String relativePath, byte[] expectedSha256);

    /** PDF preparado de um lease de assinatura (temporário, em tmp/; apagado ao finalizar ou expirar). */
    String savePrepared(UUID leaseId, byte[] content);

    byte[] readPrepared(String relativePath);

    void deletePrepared(String relativePath);
}

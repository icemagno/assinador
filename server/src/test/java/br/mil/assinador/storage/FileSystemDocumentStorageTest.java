package br.mil.assinador.storage;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.mil.assinador.storage.DocumentStorage.PendingWrite;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FileSystemDocumentStorageTest {

    @TempDir
    Path dir;

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    void umArquivoPorDocumentoQueSoRecebeAcrescimos() throws Exception {
        FileSystemDocumentStorage st = new FileSystemDocumentStorage(dir.toString());
        String path = st.pathFor(UUID.randomUUID(), Instant.parse("2026-12-16T10:00:00Z"));
        assertThat(path).startsWith("documents/2026/12/").endsWith(".pdf");

        PendingWrite v0 = st.create(path, b("%PDF-original"));
        v0.commit();
        PendingWrite v1 = st.append(path, v0.info().sha256(), b("%PDF-original+assinatura1"));
        v1.commit();

        assertThat(st.read(path, v1.info().sha256())).isEqualTo(b("%PDF-original+assinatura1"));
        try (var files = Files.list(dir.resolve("documents/2026/12"))) {
            assertThat(files.count()).isEqualTo(1);              // sem cópias
        }
        try (var files = Files.list(dir.resolve("tmp"))) {
            assertThat(files.count()).isZero();                  // sem sobras
        }
    }

    @Test
    void recusaQualquerAlteracaoDoQueJaExiste() throws Exception {
        FileSystemDocumentStorage st = new FileSystemDocumentStorage(dir.toString());
        String path = st.pathFor(UUID.randomUUID(), Instant.now());
        PendingWrite v0 = st.create(path, b("%PDF-original"));
        v0.commit();

        assertThatThrownBy(() -> st.append(path, v0.info().sha256(), b("%PDF-ORIGINAL+assinatura")))
                .hasMessageContaining("não preserva");
        assertThatThrownBy(() -> st.append(path, v0.info().sha256(), b("%PDF-orig")))
                .hasMessageContaining("não preserva");
        assertThat(st.read(path, v0.info().sha256())).isEqualTo(b("%PDF-original"));
    }

    @Test
    void rollbackDevolveOArquivoAnterior() throws Exception {
        FileSystemDocumentStorage st = new FileSystemDocumentStorage(dir.toString());
        String path = st.pathFor(UUID.randomUUID(), Instant.now());
        PendingWrite v0 = st.create(path, b("%PDF-original"));
        v0.commit();

        PendingWrite v1 = st.append(path, v0.info().sha256(), b("%PDF-original+assinatura"));
        v1.rollback();
        assertThat(st.read(path, v0.info().sha256())).isEqualTo(b("%PDF-original"));

        // Arquivo alterado por fora do sistema é detectado na leitura.
        assertThatThrownBy(() -> st.read(path, v1.info().sha256())).hasMessageContaining("Integridade");
    }
}

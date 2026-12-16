package br.mil.assinador.storage;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * PDFs em disco, em {@code <raiz>/documents/AAAA/MM/<documentId>.pdf} (um arquivo por documento).
 * Gravação sempre via arquivo temporário + fsync + rename atômico; o arquivo fica somente leitura.
 */
@Component
public class FileSystemDocumentStorage implements DocumentStorage {

    private static final Logger log = LoggerFactory.getLogger(FileSystemDocumentStorage.class);

    private final Path root;
    private final Path tmp;

    public FileSystemDocumentStorage(@Value("${assinador.storage.root}") String root) throws IOException {
        this.root = Path.of(root).toAbsolutePath().normalize();
        this.tmp = this.root.resolve("tmp");
        Files.createDirectories(this.root.resolve("documents"));
        Files.createDirectories(this.tmp);
        log.info("Armazenamento de PDFs em {}", this.root);
    }

    @Override
    public String pathFor(UUID documentId, Instant documentCreatedAt) {
        ZonedDateTime when = documentCreatedAt.atZone(ZoneOffset.UTC);
        return String.format("documents/%04d/%02d/%s.pdf", when.getYear(), when.getMonthValue(), documentId);
    }

    @Override
    public PendingWrite create(String relativePath, byte[] content) {
        Path target = resolve(relativePath);
        if (Files.exists(target)) {
            throw new IllegalStateException("Arquivo do documento já existe: " + relativePath);
        }
        try {
            Files.createDirectories(target.getParent());
            Path part = writeTemp(content);
            move(part, target);
            target.toFile().setReadOnly();
        } catch (IOException e) {
            throw new UncheckedIOException("Falha ao gravar " + relativePath, e);
        }
        FileInfo info = new FileInfo(relativePath, sha256(content), content.length);
        return new Pending(info, () -> { }, () -> deleteQuietly(target));
    }

    @Override
    public PendingWrite append(String relativePath, byte[] expectedCurrentSha256, byte[] newContent) {
        byte[] current = read(relativePath, expectedCurrentSha256);
        if (newContent.length <= current.length
                || !Arrays.equals(newContent, 0, current.length, current, 0, current.length)) {
            throw new IllegalStateException(
                    "Recusado: o novo conteúdo não preserva o documento atual byte a byte (" + relativePath + ").");
        }
        Path target = resolve(relativePath);
        Path backup = tmp.resolve(UUID.randomUUID() + ".bak");
        try {
            Path part = writeTemp(newContent);
            move(target, backup);                  // tira o atual do lugar (guardado até o commit)
            try {
                move(part, target);                // coloca o novo
            } catch (IOException e) {
                move(backup, target);              // falhou: devolve o atual
                throw e;
            }
            target.toFile().setReadOnly();
        } catch (IOException e) {
            throw new UncheckedIOException("Falha ao acrescentar revisão em " + relativePath, e);
        }
        FileInfo info = new FileInfo(relativePath, sha256(newContent), newContent.length);
        return new Pending(info,
                () -> deleteQuietly(backup),
                () -> {
                    deleteQuietly(target);
                    try {
                        move(backup, target);
                    } catch (IOException e) {
                        log.error("ATENÇÃO: não foi possível restaurar {} a partir de {}: {}", relativePath, backup, e.getMessage());
                    }
                });
    }

    @Override
    public byte[] read(String relativePath, byte[] expectedSha256) {
        byte[] data;
        try {
            data = Files.readAllBytes(resolve(relativePath));
        } catch (IOException e) {
            throw new UncheckedIOException("Falha ao ler " + relativePath, e);
        }
        if (!MessageDigest.isEqual(sha256(data), expectedSha256)) {
            log.error("INTEGRIDADE: SHA-256 divergente em {} — arquivo alterado fora do sistema.", relativePath);
            throw new IllegalStateException("Integridade do arquivo comprometida: " + relativePath);
        }
        return data;
    }

    @Override
    public String savePrepared(UUID leaseId, byte[] content) {
        String relative = "tmp/" + leaseId + ".pdf";
        try {
            Path part = writeTemp(content);
            move(part, resolveTmp(relative));
        } catch (IOException e) {
            throw new UncheckedIOException("Falha ao gravar " + relative, e);
        }
        return relative;
    }

    @Override
    public byte[] readPrepared(String relativePath) {
        try {
            return Files.readAllBytes(resolveTmp(relativePath));
        } catch (IOException e) {
            throw new UncheckedIOException("PDF preparado não encontrado: " + relativePath, e);
        }
    }

    @Override
    public void deletePrepared(String relativePath) {
        deleteQuietly(resolveTmp(relativePath));
    }

    private Path resolveTmp(String relative) {
        Path p = root.resolve(relative).normalize();
        if (!p.getParent().equals(tmp)) {
            throw new IllegalArgumentException("Caminho temporário inválido: " + relative);
        }
        return p;
    }

    private record Pending(FileInfo info, Runnable onCommit, Runnable onRollback) implements PendingWrite {
        @Override
        public void commit() {
            onCommit.run();
        }

        @Override
        public void rollback() {
            onRollback.run();
        }
    }

    private Path writeTemp(byte[] content) throws IOException {
        Path part = tmp.resolve(UUID.randomUUID() + ".part");
        try (FileChannel ch = FileChannel.open(part, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer buf = ByteBuffer.wrap(content);
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        } catch (IOException e) {
            Files.deleteIfExists(part);
            throw e;
        }
        return part;
    }

    private static void move(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to);
        }
    }

    private static void deleteQuietly(Path p) {
        try {
            p.toFile().setWritable(true);
            Files.deleteIfExists(p);
        } catch (Exception e) {
            log.warn("Não foi possível remover {}: {}", p, e.getMessage());
        }
    }

    /** Caminhos são sempre gerados pelo servidor; ainda assim, nunca saem da raiz. */
    private Path resolve(String relative) {
        Path p = root.resolve(relative).normalize();
        if (!p.startsWith(root.resolve("documents"))) {
            throw new IllegalArgumentException("Caminho fora do armazenamento: " + relative);
        }
        return p;
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

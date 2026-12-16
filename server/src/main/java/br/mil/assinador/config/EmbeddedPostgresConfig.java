package br.mil.assinador.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * PostgreSQL embutido (zonky) para desenvolvimento e testes, enquanto não há servidor PostgreSQL.
 *
 * <p>Ativo com {@code assinador.db.embedded.enabled=true} (padrão). Para usar um PostgreSQL de verdade
 * (contêiner {@code postgres:16} em produção), basta {@code assinador.db.embedded.enabled=false} e as
 * propriedades padrão do Spring ({@code SPRING_DATASOURCE_URL}, {@code _USERNAME}, {@code _PASSWORD}):
 * esta classe sai de cena e o Spring Boot cria o DataSource sozinho. O Flyway aplica as mesmas
 * migrações nos dois casos.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "assinador.db.embedded", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(EmbeddedPostgresConfig.Props.class)
public class EmbeddedPostgresConfig {

    private static final Logger log = LoggerFactory.getLogger(EmbeddedPostgresConfig.class);

    /**
     * @param dataDir  pasta persistente dos dados; vazia = pasta temporária apagada ao encerrar (testes)
     * @param port     porta local fixa (para conectar com psql/DBeaver); 0 = porta livre aleatória
     * @param database nome do banco da aplicação (o mesmo da produção)
     */
    @ConfigurationProperties(prefix = "assinador.db.embedded")
    public record Props(boolean enabled, String dataDir, int port, String database) {}

    @Bean(destroyMethod = "close")
    public EmbeddedPostgres embeddedPostgres(Props props) throws IOException {
        EmbeddedPostgres.Builder builder = EmbeddedPostgres.builder();
        if (props.port() > 0) {
            builder.setPort(props.port());
        }
        if (props.dataDir() != null && !props.dataDir().isBlank()) {
            Path dir = Path.of(props.dataDir()).toAbsolutePath().normalize();
            Files.createDirectories(dir);
            builder.setDataDirectory(dir).setCleanDataDirectory(false);
            log.info("PostgreSQL embutido: dados persistentes em {}", dir);
        } else {
            log.warn("PostgreSQL embutido: sem data-dir — dados temporários, apagados ao encerrar.");
        }
        EmbeddedPostgres pg = builder.start();
        log.info("PostgreSQL embutido iniciado na porta {} (somente localhost).", pg.getPort());
        return pg;
    }

    @Bean
    public DataSource dataSource(EmbeddedPostgres pg, Props props) throws SQLException {
        String db = props.database() == null || props.database().isBlank() ? "assinador" : props.database();
        createDatabaseIfMissing(pg, db);

        HikariConfig cfg = new HikariConfig();
        cfg.setJdbcUrl(pg.getJdbcUrl("postgres", db));
        cfg.setUsername("postgres");
        cfg.setMaximumPoolSize(10);
        cfg.setPoolName("assinador-embedded");
        return new HikariDataSource(cfg);
    }

    private static void createDatabaseIfMissing(EmbeddedPostgres pg, String db) throws SQLException {
        if (!db.matches("[a-z_][a-z0-9_]*")) {
            throw new IllegalArgumentException("Nome de banco inválido: " + db);
        }
        try (Connection c = pg.getPostgresDatabase().getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT 1 FROM pg_database WHERE datname = ?")) {
            ps.setString(1, db);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return;
                }
            }
            try (Statement st = c.createStatement()) {
                st.execute("CREATE DATABASE " + db);
            }
            log.info("PostgreSQL embutido: banco '{}' criado.", db);
        }
    }
}

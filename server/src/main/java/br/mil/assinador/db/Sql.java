package br.mil.assinador.db;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.NoSuchElementException;
import java.util.UUID;

/** Conversões utilitárias entre tipos Java e colunas PostgreSQL. */
public final class Sql {

    private Sql() {}

    public static OffsetDateTime ts(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }

    public static Instant instant(ResultSet rs, String col) throws SQLException {
        OffsetDateTime o = rs.getObject(col, OffsetDateTime.class);
        return o == null ? null : o.toInstant();
    }

    public static UUID uuid(ResultSet rs, String col) throws SQLException {
        return rs.getObject(col, UUID.class);
    }

    /** Converte um id vindo da API; id malformado é tratado como "não encontrado". */
    public static UUID parseId(String id, String what) {
        try {
            return UUID.fromString(id);
        } catch (RuntimeException e) {
            throw new NoSuchElementException(what + " não encontrado: " + id);
        }
    }

    /** "AB:CD:…" ou "abcd…" → bytes. */
    public static byte[] hexToBytes(String hex) {
        return HexFormat.of().parseHex(hex.replace(":", "").trim().toLowerCase());
    }

    /** Fingerprint completo no formato de exibição AB:CD:EF:… */
    public static String fpHex(byte[] fp) {
        return fp == null ? null : HexFormat.ofDelimiter(":").withUpperCase().formatHex(fp);
    }

    /** Fingerprint abreviado para telas e logs: AB:CD:EF:12…9A:BC */
    public static String shortFp(byte[] fp) {
        String full = fpHex(fp);
        if (full == null || full.length() <= 17) {
            return full;
        }
        return full.substring(0, 11) + "…" + full.substring(full.length() - 5);
    }
}

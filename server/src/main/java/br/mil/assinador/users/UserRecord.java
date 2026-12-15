package br.mil.assinador.users;

public record UserRecord(
        String id,
        String fullName,
        String cpf,
        String maskedCpf,
        String issuerCn,
        String certFingerprint
) {}

package br.mil.assinador.users;

import br.mil.assinador.auth.CertificateInspector;
import java.util.UUID;

public record UserRecord(UUID id, String fullName, String cpf) {

    public String maskedCpf() {
        return CertificateInspector.maskCpf(cpf);
    }
}

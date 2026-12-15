package br.mil.assinador.auth;

import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import br.mil.assinador.documents.DocumentDtos.UserDto;
import java.time.Instant;
import java.util.List;

public final class AuthDtos {

    private AuthDtos() {}

    public record ChallengeResponse(
            String nonce,
            Instant expiresAt
    ) {}

    public record LoginRequest(
            String certificatePem,
            List<String> chainPem,
            String publicKeyPem,
            String nonce,
            String signatureBase64
    ) {}

    public record LoginResponse(
            String accessToken,
            boolean newlyRegistered,
            UserDto user,
            TreeResponseDto tree
    ) {}
}

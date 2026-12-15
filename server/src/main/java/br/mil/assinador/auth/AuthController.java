package br.mil.assinador.auth;

import br.mil.assinador.auth.AuthDtos.ChallengeResponse;
import br.mil.assinador.auth.AuthDtos.LoginRequest;
import br.mil.assinador.auth.AuthDtos.LoginResponse;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);
    private final AuthService authService;
    private final TokenService tokenService;

    public AuthController(AuthService authService, TokenService tokenService) {
        this.authService = authService;
        this.tokenService = tokenService;
    }

    @GetMapping("/challenge")
    public ChallengeResponse challenge(HttpServletRequest request) {
        return authService.issueChallenge(request.getRemoteAddr());
    }

    @PostMapping("/login")
    public LoginResponse login(@RequestBody LoginRequest body, HttpServletRequest request) {
        return authService.login(body, request.getRemoteAddr());
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(@RequestHeader(value = "Authorization", required = false) String authHeader) {
        String userId = tokenService.verifyAndExtractUserId(authHeader);
        if (userId != null) {
            log.info("Logout notificado pelo agente local para userId={}.", userId);
        }
        return Map.of("ok", true);
    }
}

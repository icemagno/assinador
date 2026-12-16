package br.mil.assinador.documents;

import br.mil.assinador.auth.TokenService;
import br.mil.assinador.documents.DocumentDtos.DocumentDetailDto;
import br.mil.assinador.documents.DocumentDtos.ReinviteRequestDto;
import br.mil.assinador.documents.DocumentDtos.FinalizeSignatureRequestDto;
import br.mil.assinador.documents.DocumentDtos.PrepareSignatureRequestDto;
import br.mil.assinador.documents.DocumentDtos.PrepareSignatureResponseDto;
import br.mil.assinador.documents.DocumentDtos.TreeResponseDto;
import br.mil.assinador.documents.DocumentDtos.UserDto;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class DocumentController {

    private final DocumentService documentService;
    private final TokenService tokenService;
    private final ObjectMapper objectMapper;

    public DocumentController(DocumentService documentService, TokenService tokenService, ObjectMapper objectMapper) {
        this.documentService = documentService;
        this.tokenService = tokenService;
        this.objectMapper = objectMapper;
    }

    @GetMapping("/users")
    public Map<String, List<UserDto>> listUsers(@RequestHeader(value = "Authorization", required = false) String auth) {
        String userId = requireUserId(auth);
        return Map.of("users", documentService.listUsers(userId));
    }

    @GetMapping("/tree")
    public TreeResponseDto tree(@RequestHeader(value = "Authorization", required = false) String auth) {
        String userId = requireUserId(auth);
        return documentService.getTree(userId);
    }

    @PostMapping(value = "/documents", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<DocumentDetailDto> createDocument(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "signers", required = false) String signersJson) throws IOException {
        String userId = requireUserId(auth);
        List<String> signerIds = signersJson == null || signersJson.isBlank()
                ? List.of() : objectMapper.readValue(signersJson, new TypeReference<>() {});
        DocumentDetailDto created = documentService.createDocument(
                userId, file.getOriginalFilename(), file.getBytes(), signerIds);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/documents/{id}")
    public DocumentDetailDto getDocument(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id) {
        String userId = requireUserId(auth);
        return documentService.getDocument(id, userId);
    }

    @GetMapping("/documents/{id}/content")
    public ResponseEntity<byte[]> downloadContent(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id) {
        requireUserId(auth);
        DocumentService.DownloadedPdf pdf = documentService.getContent(id);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentDisposition(ContentDisposition.attachment().filename(pdf.filename()).build());
        return new ResponseEntity<>(pdf.bytes(), headers, HttpStatus.OK);
    }

    @PostMapping("/documents/{id}/signatures/prepare")
    public PrepareSignatureResponseDto prepareSignature(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id,
            @RequestBody PrepareSignatureRequestDto body) {
        String userId = requireUserId(auth);
        DocumentService.PreparedSignature p = documentService.prepareSignature(
                id, userId, body == null ? null : body.certFingerprint());
        return new PrepareSignatureResponseDto(p.leaseId(), p.baseVersion(), p.baseSha256(), p.signingTime(),
                Base64.getEncoder().encodeToString(p.pdf()));
    }

    @PostMapping("/documents/{id}/signatures/finalize")
    public DocumentDetailDto finalizeSignature(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id,
            @RequestBody FinalizeSignatureRequestDto body) {
        String userId = requireUserId(auth);
        if (body == null || !Boolean.TRUE.equals(body.readDeclarationAccepted())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "A assinatura exige o aceite da declaração de leitura do documento.");
        }
        if (body.leaseId() == null || body.cmsBase64() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Informe leaseId e cmsBase64.");
        }
        byte[] cms;
        try {
            cms = Base64.getDecoder().decode(body.cmsBase64());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cmsBase64 inválido.");
        }
        return documentService.finalizeSignature(id, userId, body.leaseId(), cms);
    }

    @PostMapping("/documents/{id}/cancel")
    public DocumentDetailDto cancel(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id) {
        return documentService.cancelDocument(id, requireUserId(auth));
    }

    @PostMapping("/documents/{id}/recall")
    public DocumentDetailDto recall(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id) {
        return documentService.recallDocument(id, requireUserId(auth));
    }

    @PostMapping("/documents/{id}/resend")
    public DocumentDetailDto resend(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id) {
        return documentService.resendDocument(id, requireUserId(auth));
    }

    @PostMapping("/documents/{id}/forward")
    public DocumentDetailDto forward(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id) {
        return documentService.forwardDocument(id, requireUserId(auth));
    }

    @PostMapping("/documents/{id}/reinvite")
    public DocumentDetailDto reinvite(
            @RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable String id,
            @RequestBody ReinviteRequestDto body) {
        if (body == null || body.userId() == null || body.userId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Informe userId.");
        }
        return documentService.reinviteSkipped(id, requireUserId(auth), body.userId());
    }

    private String requireUserId(String authHeader) {
        String userId = tokenService.verifyAndExtractUserId(authHeader);
        if (userId == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token de autenticação ausente ou inválido.");
        }
        return userId;
    }
}

package br.mil.assinador.documents;

import java.time.Instant;
import java.util.List;

public final class DocumentDtos {

    private DocumentDtos() {}

    public record UserDto(
            String id,
            String fullName,
            boolean isSelf
    ) {}

    public record SignatureStepDto(
            int order,
            Integer slot,
            String userId,
            String userName,
            String status,
            Instant receivedAt,
            Instant signedAt,
            String certFingerprint
    ) {}

    public record DocumentSummaryDto(
            String id,
            String title,
            String status,
            String senderId,
            String senderName,
            String holderId,
            String holderName,
            Instant receivedAt,
            long daysWithUser,
            String agingLevel,
            int currentStep,
            int totalSteps,
            boolean canSign,
            boolean isSender
    ) {}

    public record DocumentDetailDto(
            String id,
            String title,
            String status,
            String senderId,
            String senderName,
            String holderId,
            String holderName,
            Instant receivedAt,
            long daysWithUser,
            String agingLevel,
            int currentStep,
            int totalSteps,
            boolean canSign,
            boolean isSender,
            Instant createdAt,
            String sha256,
            int slotCapacity,
            int slotsUsed,
            List<SignatureStepDto> steps,
            boolean canCancel,
            boolean canRecall,
            boolean canResend,
            boolean canForward,
            List<UserDto> skippedUsers
    ) {}

    public record TreeFolderDto(
            UserDto user,
            List<DocumentSummaryDto> documents
    ) {}

    public record TreeResponseDto(
            String currentUserId,
            Instant generatedAt,
            List<TreeFolderDto> folders
    ) {}

    public record PrepareSignatureRequestDto(
            String certFingerprint
    ) {}

    public record PrepareSignatureResponseDto(
            String leaseId,
            int baseVersion,
            String baseSha256,
            Instant signingTime,
            String preparedPdfBase64
    ) {}

    public record FinalizeSignatureRequestDto(
            String leaseId,
            String cmsBase64,
            Boolean readDeclarationAccepted
    ) {}

    public record ReinviteRequestDto(
            String userId
    ) {}
}

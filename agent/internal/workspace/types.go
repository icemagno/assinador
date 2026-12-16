package workspace

import (
	"context"
	"errors"
	"time"
)

type DocumentStatus string

const (
	StatusInSigning DocumentStatus = "EM_ASSINATURA"
	StatusRecalled  DocumentStatus = "RECOLHIDO"
	StatusCompleted DocumentStatus = "CONCLUIDO"
	StatusCanceled  DocumentStatus = "CANCELADO"
)

type StepStatus string

const (
	StepPending  StepStatus = "PENDENTE"
	StepCurrent  StepStatus = "ATUAL"
	StepSigned   StepStatus = "ASSINADA"
	StepSkipped  StepStatus = "PULADA"
	StepCanceled StepStatus = "CANCELADA"
)

var (
	ErrNotFound          = errors.New("documento não encontrado")
	ErrForbidden         = errors.New("operação não permitida para o seu papel neste documento")
	ErrInvalidState      = errors.New("ação incompatível com o estado atual do documento")
	ErrInvalidPDF        = errors.New("arquivo inválido: apenas documentos PDF válidos (%PDF-) são aceitos")
	ErrInvalidSigners    = errors.New("selecione ao menos um signatário válido, sem repetições")
	ErrNoSlotsAvailable  = errors.New("limite de slots da página de assinaturas atingido")
	ErrStepNotSkipped    = errors.New("signatário informado não possui etapa pulada neste documento")
)

const DefaultSlotCapacity = 20

// User representa um usuário cadastrado no sistema (nível 0 da árvore de pastas).
type User struct {
	ID       string `json:"id"`
	FullName string `json:"fullName"`
	RankOrRole string `json:"rankOrRole,omitempty"`
	IsSelf   bool   `json:"isSelf"`
}

// SignatureStep representa uma etapa ordenada do fluxo de assinatura.
type SignatureStep struct {
	Order           int        `json:"order"`
	Slot            int        `json:"slot,omitempty"`
	UserID          string     `json:"userId"`
	UserName        string     `json:"userName"`
	Status          StepStatus `json:"status"`
	ReceivedAt      *time.Time `json:"receivedAt,omitempty"`
	SignedAt        *time.Time `json:"signedAt,omitempty"`
	CertFingerprint string     `json:"certFingerprint,omitempty"`
}

// DocumentSummary resume um documento exibido sob a pasta do seu detentor atual (nível 1).
type DocumentSummary struct {
	ID            string         `json:"id"`
	Title         string         `json:"title"`
	Status        DocumentStatus `json:"status"`
	SenderID      string         `json:"senderId"`
	SenderName    string         `json:"senderName"`
	HolderID      string         `json:"holderId"`
	HolderName    string         `json:"holderName"`
	ReceivedAt    time.Time      `json:"receivedAt"`
	DaysWithUser  int            `json:"daysWithUser"`
	AgingLevel    string         `json:"agingLevel"` // "none" | "ok" | "warn5" | "warn10" | "warn15"
	CurrentStep   int            `json:"currentStep"`
	TotalSteps    int            `json:"totalSteps"`
	CanSign       bool           `json:"canSign"`
	IsSender      bool           `json:"isSender"`
}

// DocumentDetail traz os metadados completos e a linha do tempo do fluxo.
type DocumentDetail struct {
	DocumentSummary
	CreatedAt     time.Time       `json:"createdAt"`
	SHA256        string          `json:"sha256"`
	SlotCapacity  int             `json:"slotCapacity"`
	SlotsUsed     int             `json:"slotsUsed"`
	Steps         []SignatureStep `json:"steps"`
	CanCancel     bool            `json:"canCancel"`
	CanRecall     bool            `json:"canRecall"`
	CanResend     bool            `json:"canResend"`
	CanForward    bool            `json:"canForward"`
	SkippedUsers  []User          `json:"skippedUsers,omitempty"`
}

// PreparedSignature é a resposta do prepare: o PDF atual + campo de assinatura com o card
// e o /Contents reservado, mais os dados para o agente conferir o acréscimo.
type PreparedSignature struct {
	LeaseID     string    `json:"leaseId"`
	BaseVersion int       `json:"baseVersion"`
	BaseSHA256  string    `json:"baseSha256"`
	SigningTime time.Time `json:"signingTime"`
	PreparedPDF []byte    `json:"preparedPdfBase64"`
}

// TreeFolder representa uma pasta de usuário (nível 0) e os documentos em sua posse (nível 1).
type TreeFolder struct {
	User      User              `json:"user"`
	Documents []DocumentSummary `json:"documents"`
}

// TreeResponse é o payload principal da tela de pastas.
type TreeResponse struct {
	CurrentUserID string       `json:"currentUserId"`
	GeneratedAt   time.Time    `json:"generatedAt"`
	Folders       []TreeFolder `json:"folders"`
}

// Repository abstrai a comunicação com o backend para gestão de usuários, árvore e documentos.
type Repository interface {
	ListUsers(ctx context.Context) ([]User, error)
	Tree(ctx context.Context) (TreeResponse, error)
	GetDocument(ctx context.Context, docID string) (DocumentDetail, error)
	GetDocumentContent(ctx context.Context, docID string) (filename string, data []byte, err error)
	CreateDocument(ctx context.Context, title string, pdfBytes []byte, signerIDs []string) (DocumentDetail, error)
	// PrepareSignature reserva a assinatura (2 min) e devolve o PDF preparado pelo servidor.
	PrepareSignature(ctx context.Context, docID string, certFingerprint string) (PreparedSignature, error)
	// FinalizeSignature envia o CMS assinado no agente; o servidor confere e grava no PDF.
	FinalizeSignature(ctx context.Context, docID string, leaseID string, cms []byte) (DocumentDetail, error)
	CancelDocument(ctx context.Context, docID string) (DocumentDetail, error)
	RecallDocument(ctx context.Context, docID string) (DocumentDetail, error)
	ResendDocument(ctx context.Context, docID string) (DocumentDetail, error)
	ForwardDocument(ctx context.Context, docID string) (DocumentDetail, error)
	ReinviteSkipped(ctx context.Context, docID string, userID string) (DocumentDetail, error)
}

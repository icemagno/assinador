package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"assinador/agent/internal/keys"
)

const maxPDFBytes = 50 * 1024 * 1024 // 50 MB

type storedDoc struct {
	id           string
	title        string
	status       DocumentStatus
	senderID     string
	holderID     string
	holderSince  time.Time
	createdAt    time.Time
	slotCapacity int
	slotsUsed    int
	pdfBytes     []byte
	sha256Hex    string
	steps        []SignatureStep
}

// MemoryRepository implementa Repository em memória com registros de exemplo
// autorizados para desenvolvimento da tela principal antes do backend Spring Boot.
type MemoryRepository struct {
	mu            sync.RWMutex
	currentUserID string
	users         map[string]User
	docs          map[string]*storedDoc
	nextDocNum    int
	seeded        bool
}

func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{
		users:      make(map[string]User),
		docs:       make(map[string]*storedDoc),
		nextDocNum: 100,
	}
}

// SyncCurrentUser cadastra/atualiza o usuário real autenticado pelo certificado
// e inicializa os registros de exemplo vinculados a ele na primeira vez.
func (r *MemoryRepository) SyncCurrentUser(id keys.Identity) User {
	r.mu.Lock()
	defer r.mu.Unlock()

	uid := "usr-self"
	self := User{
		ID:       uid,
		FullName: id.FullName,
		IsSelf:   true,
	}
	r.currentUserID = uid
	r.users[uid] = self

	if !r.seeded {
		r.seedExamplesLocked(self)
		r.seeded = true
	} else {
		// Atualiza o nome exibido caso outro certificado tenha feito login nesta execução.
		for _, doc := range r.docs {
			for i := range doc.steps {
				if doc.steps[i].UserID == uid {
					doc.steps[i].UserName = self.FullName
				}
			}
		}
	}
	return self
}

func (r *MemoryRepository) seedExamplesLocked(self User) {
	now := time.Now()
	daysAgo := func(d int, hour, min int) time.Time {
		t := now.AddDate(0, 0, -d)
		return time.Date(t.Year(), t.Month(), t.Day(), hour, min, 0, 0, t.Location())
	}

	examples := []User{
		{ID: "usr-ana", FullName: "ANA PAULA SOUZA"},
		{ID: "usr-bruno", FullName: "BRUNO HENRIQUE REIS"},
		{ID: "usr-carlos", FullName: "CARLOS EDUARDO LIMA"},
		{ID: "usr-daniela", FullName: "DANIELA FERREIRA MELO"},
		{ID: "usr-eduardo", FullName: "EDUARDO NOGUEIRA SANTOS"},
	}
	for _, u := range examples {
		r.users[u.ID] = u
	}

	ptrTime := func(t time.Time) *time.Time { return &t }

	addDoc := func(d *storedDoc) {
		d.pdfBytes = buildMinimalPDF(d.title, d.id, r.users[d.senderID].FullName)
		sum := sha256.Sum256(d.pdfBytes)
		d.sha256Hex = hex.EncodeToString(sum[:])
		if d.slotCapacity == 0 {
			d.slotCapacity = DefaultSlotCapacity
		}
		r.docs[d.id] = d
	}

	// 1. Documento na pasta do usuário logado há 2 dias (verde 🟢), pronto para assinar.
	t1Rec := daysAgo(2, 14, 20)
	t1Signed := daysAgo(2, 14, 18)
	addDoc(&storedDoc{
		id:          "DOC-2026-001",
		title:       "Termo_de_Recebimento_Material.pdf",
		status:      StatusInSigning,
		senderID:    "usr-ana",
		holderID:    self.ID,
		holderSince: t1Rec,
		createdAt:   daysAgo(3, 10, 0),
		slotsUsed:   1,
		steps: []SignatureStep{
			{Order: 1, Slot: 1, UserID: "usr-ana", UserName: "ANA PAULA SOUZA", Status: StepSigned, ReceivedAt: ptrTime(daysAgo(3, 10, 0)), SignedAt: ptrTime(t1Signed), CertFingerprint: "4A:11:9C:…:E2:01"},
			{Order: 2, UserID: self.ID, UserName: self.FullName, Status: StepCurrent, ReceivedAt: ptrTime(t1Rec)},
			{Order: 3, UserID: "usr-carlos", UserName: "CARLOS EDUARDO LIMA", Status: StepPending},
		},
	})

	// 2. Documento na pasta do usuário logado há 7 dias (amarelo 🟡), pronto para assinar (última etapa).
	t2Rec := daysAgo(7, 9, 45)
	addDoc(&storedDoc{
		id:          "DOC-2026-002",
		title:       "Ordem_de_Servico_042.pdf",
		status:      StatusInSigning,
		senderID:    "usr-carlos",
		holderID:    self.ID,
		holderSince: t2Rec,
		createdAt:   daysAgo(9, 8, 30),
		slotsUsed:   2,
		steps: []SignatureStep{
			{Order: 1, Slot: 1, UserID: "usr-carlos", UserName: "CARLOS EDUARDO LIMA", Status: StepSigned, ReceivedAt: ptrTime(daysAgo(9, 8, 30)), SignedAt: ptrTime(daysAgo(8, 16, 10)), CertFingerprint: "91:08:FA:…:44:7B"},
			{Order: 2, Slot: 2, UserID: "usr-bruno", UserName: "BRUNO HENRIQUE REIS", Status: StepSigned, ReceivedAt: ptrTime(daysAgo(8, 16, 10)), SignedAt: ptrTime(t2Rec), CertFingerprint: "7C:22:0F:…:11:9A"},
			{Order: 3, UserID: self.ID, UserName: self.FullName, Status: StepCurrent, ReceivedAt: ptrTime(t2Rec)},
		},
	})

	// 3. Documento enviado PELO usuário logado, parado com Ana Souza há 12 dias (laranja 🟠) — permite testar Recolher / Encaminhar / Cancelar.
	t3Rec := daysAgo(12, 11, 5)
	addDoc(&storedDoc{
		id:          "DOC-2026-003",
		title:       "Plano_Manutencao_Frota_2026.pdf",
		status:      StatusInSigning,
		senderID:    self.ID,
		holderID:    "usr-ana",
		holderSince: t3Rec,
		createdAt:   daysAgo(14, 15, 0),
		slotsUsed:   1,
		steps: []SignatureStep{
			{Order: 1, Slot: 1, UserID: self.ID, UserName: self.FullName, Status: StepSigned, ReceivedAt: ptrTime(daysAgo(14, 15, 0)), SignedAt: ptrTime(t3Rec), CertFingerprint: "SELF:CERT"},
			{Order: 2, UserID: "usr-ana", UserName: "ANA PAULA SOUZA", Status: StepCurrent, ReceivedAt: ptrTime(t3Rec)},
			{Order: 3, UserID: "usr-daniela", UserName: "DANIELA FERREIRA MELO", Status: StepPending},
			{Order: 4, UserID: "usr-eduardo", UserName: "EDUARDO NOGUEIRA SANTOS", Status: StepPending},
		},
	})

	// 4. Documento de outro remetente parado com Bruno Reis há 18 dias (vermelho 🔴) — somente acompanhamento e download.
	t4Rec := daysAgo(18, 16, 40)
	addDoc(&storedDoc{
		id:          "DOC-2026-004",
		title:       "Oficio_118_Inspecao_Logistica.pdf",
		status:      StatusInSigning,
		senderID:    "usr-daniela",
		holderID:    "usr-bruno",
		holderSince: t4Rec,
		createdAt:   daysAgo(18, 16, 40),
		slotsUsed:   0,
		steps: []SignatureStep{
			{Order: 1, UserID: "usr-bruno", UserName: "BRUNO HENRIQUE REIS", Status: StepCurrent, ReceivedAt: ptrTime(t4Rec)},
			{Order: 2, UserID: "usr-eduardo", UserName: "EDUARDO NOGUEIRA SANTOS", Status: StepPending},
		},
	})

	// 5. Documento concluído de autoria do usuário logado (retornou à pasta dele), com 1 etapa pulada (permite testar Reenviar a pulado).
	t5Done := daysAgo(1, 17, 12)
	addDoc(&storedDoc{
		id:          "DOC-2026-005",
		title:       "Ata_Reuniao_Comissao_Tecnica.pdf",
		status:      StatusCompleted,
		senderID:    self.ID,
		holderID:    self.ID,
		holderSince: t5Done,
		createdAt:   daysAgo(6, 9, 0),
		slotsUsed:   2,
		steps: []SignatureStep{
			{Order: 1, Slot: 1, UserID: "usr-ana", UserName: "ANA PAULA SOUZA", Status: StepSigned, ReceivedAt: ptrTime(daysAgo(6, 9, 0)), SignedAt: ptrTime(daysAgo(5, 10, 30)), CertFingerprint: "4A:11:9C:…:E2:01"},
			{Order: 2, UserID: "usr-eduardo", UserName: "EDUARDO NOGUEIRA SANTOS", Status: StepSkipped, ReceivedAt: ptrTime(daysAgo(5, 10, 30))},
			{Order: 3, Slot: 2, UserID: "usr-daniela", UserName: "DANIELA FERREIRA MELO", Status: StepSigned, ReceivedAt: ptrTime(daysAgo(3, 14, 0)), SignedAt: ptrTime(t5Done), CertFingerprint: "5E:90:B1:…:3D:88"},
		},
	})

	// 6. Documento recolhido pelo usuário logado — permite testar Reenviar / Encaminhar / Cancelar.
	t6Rec := daysAgo(3, 13, 15)
	addDoc(&storedDoc{
		id:          "DOC-2026-006",
		title:       "Convenio_Cooperacao_TI.pdf",
		status:      StatusRecalled,
		senderID:    self.ID,
		holderID:    self.ID,
		holderSince: t6Rec,
		createdAt:   daysAgo(5, 11, 20),
		slotsUsed:   1,
		steps: []SignatureStep{
			{Order: 1, Slot: 1, UserID: "usr-bruno", UserName: "BRUNO HENRIQUE REIS", Status: StepSigned, ReceivedAt: ptrTime(daysAgo(5, 11, 20)), SignedAt: ptrTime(daysAgo(4, 15, 0)), CertFingerprint: "7C:22:0F:…:11:9A"},
			{Order: 2, UserID: "usr-carlos", UserName: "CARLOS EDUARDO LIMA", Status: StepPending},
			{Order: 3, UserID: "usr-daniela", UserName: "DANIELA FERREIRA MELO", Status: StepPending},
		},
	})
}

func (r *MemoryRepository) ListUsers(_ context.Context) ([]User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]User, 0, len(r.users))
	for _, u := range r.users {
		u.IsSelf = (u.ID == r.currentUserID)
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToUpper(out[i].FullName) < strings.ToUpper(out[j].FullName)
	})
	return out, nil
}

func (r *MemoryRepository) Tree(_ context.Context) (TreeResponse, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	now := time.Now()
	users := make([]User, 0, len(r.users))
	for _, u := range r.users {
		u.IsSelf = (u.ID == r.currentUserID)
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool {
		return strings.ToUpper(users[i].FullName) < strings.ToUpper(users[j].FullName)
	})

	docsByHolder := make(map[string][]DocumentSummary)
	for _, d := range r.docs {
		sum := r.buildSummaryLocked(d, now)
		docsByHolder[d.holderID] = append(docsByHolder[d.holderID], sum)
	}
	for hid := range docsByHolder {
		sort.Slice(docsByHolder[hid], func(i, j int) bool {
			return docsByHolder[hid][i].ReceivedAt.After(docsByHolder[hid][j].ReceivedAt)
		})
	}

	folders := make([]TreeFolder, 0, len(users))
	for _, u := range users {
		docs := docsByHolder[u.ID]
		if docs == nil {
			docs = []DocumentSummary{}
		}
		folders = append(folders, TreeFolder{
			User:      u,
			Documents: docs,
		})
	}

	return TreeResponse{
		CurrentUserID: r.currentUserID,
		GeneratedAt:   now,
		Folders:       folders,
	}, nil
}

func (r *MemoryRepository) GetDocument(_ context.Context, docID string) (DocumentDetail, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	return r.buildDetailLocked(d, time.Now()), nil
}

func (r *MemoryRepository) GetDocumentContent(_ context.Context, docID string) (string, []byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	d, ok := r.docs[docID]
	if !ok {
		return "", nil, ErrNotFound
	}
	cp := make([]byte, len(d.pdfBytes))
	copy(cp, d.pdfBytes)
	return d.title, cp, nil
}

func (r *MemoryRepository) CreateDocument(_ context.Context, title string, pdfBytes []byte, signerIDs []string) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(pdfBytes) < 5 || len(pdfBytes) > maxPDFBytes || !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		return DocumentDetail{}, ErrInvalidPDF
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "documento.pdf"
	}
	if !strings.HasSuffix(strings.ToLower(title), ".pdf") {
		return DocumentDetail{}, ErrInvalidPDF
	}

	if len(signerIDs) == 0 {
		return DocumentDetail{}, ErrInvalidSigners
	}
	seen := make(map[string]struct{}, len(signerIDs))
	steps := make([]SignatureStep, 0, len(signerIDs))
	now := time.Now()
	for idx, sid := range signerIDs {
		u, exists := r.users[sid]
		if !exists {
			return DocumentDetail{}, ErrInvalidSigners
		}
		if _, dup := seen[sid]; dup {
			return DocumentDetail{}, ErrInvalidSigners
		}
		seen[sid] = struct{}{}

		st := StepPending
		var rec *time.Time
		if idx == 0 {
			st = StepCurrent
			t := now
			rec = &t
		}
		steps = append(steps, SignatureStep{
			Order:      idx + 1,
			UserID:     u.ID,
			UserName:   u.FullName,
			Status:     st,
			ReceivedAt: rec,
		})
	}

	r.nextDocNum++
	id := fmt.Sprintf("DOC-%d-%03d", now.Year(), r.nextDocNum)

	cp := make([]byte, len(pdfBytes))
	copy(cp, pdfBytes)
	sum := sha256.Sum256(cp)

	capacity := DefaultSlotCapacity
	if len(steps) > capacity {
		pages := int(math.Ceil(float64(len(steps)) / float64(DefaultSlotCapacity)))
		capacity = pages * DefaultSlotCapacity
	}

	doc := &storedDoc{
		id:           id,
		title:        title,
		status:       StatusInSigning,
		senderID:     r.currentUserID,
		holderID:     steps[0].UserID,
		holderSince:  now,
		createdAt:    now,
		slotCapacity: capacity,
		slotsUsed:    0,
		pdfBytes:     cp,
		sha256Hex:    hex.EncodeToString(sum[:]),
		steps:        steps,
	}
	r.docs[id] = doc
	return r.buildDetailLocked(doc, now), nil
}

func (r *MemoryRepository) SignDocument(_ context.Context, docID string, certFingerprint string, _ []byte) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	if d.status != StatusInSigning || d.holderID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}
	if d.slotsUsed >= d.slotCapacity {
		return DocumentDetail{}, ErrNoSlotsAvailable
	}

	curIdx := findCurrentStepIndex(d.steps)
	if curIdx < 0 || d.steps[curIdx].UserID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}

	now := time.Now()
	d.slotsUsed++
	d.steps[curIdx].Status = StepSigned
	d.steps[curIdx].Slot = d.slotsUsed
	d.steps[curIdx].SignedAt = &now
	d.steps[curIdx].CertFingerprint = keys.ShortFingerprint(certFingerprint)

	r.advanceToNextOrCompleteLocked(d, now)
	return r.buildDetailLocked(d, now), nil
}

func (r *MemoryRepository) CancelDocument(_ context.Context, docID string) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	if d.senderID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}
	if d.status != StatusInSigning && d.status != StatusRecalled {
		return DocumentDetail{}, ErrInvalidState
	}

	now := time.Now()
	for i := range d.steps {
		if d.steps[i].Status == StepCurrent || d.steps[i].Status == StepPending {
			d.steps[i].Status = StepCanceled
		}
	}
	d.status = StatusCanceled
	d.holderID = d.senderID
	d.holderSince = now
	return r.buildDetailLocked(d, now), nil
}

func (r *MemoryRepository) RecallDocument(_ context.Context, docID string) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	if d.senderID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}
	if d.status != StatusInSigning {
		return DocumentDetail{}, ErrInvalidState
	}

	now := time.Now()
	if idx := findCurrentStepIndex(d.steps); idx >= 0 {
		d.steps[idx].Status = StepPending
	}
	d.status = StatusRecalled
	d.holderID = d.senderID
	d.holderSince = now
	return r.buildDetailLocked(d, now), nil
}

func (r *MemoryRepository) ResendDocument(_ context.Context, docID string) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	if d.senderID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}
	if d.status != StatusRecalled {
		return DocumentDetail{}, ErrInvalidState
	}

	now := time.Now()
	nextIdx := findNextPendingStepIndex(d.steps)
	if nextIdx < 0 {
		d.status = StatusCompleted
		d.holderID = d.senderID
		d.holderSince = now
		return r.buildDetailLocked(d, now), nil
	}

	d.steps[nextIdx].Status = StepCurrent
	d.steps[nextIdx].ReceivedAt = &now
	d.status = StatusInSigning
	d.holderID = d.steps[nextIdx].UserID
	d.holderSince = now
	return r.buildDetailLocked(d, now), nil
}

func (r *MemoryRepository) ForwardDocument(_ context.Context, docID string) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	if d.senderID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}
	if d.status != StatusInSigning && d.status != StatusRecalled {
		return DocumentDetail{}, ErrInvalidState
	}

	now := time.Now()
	targetIdx := findCurrentStepIndex(d.steps)
	if targetIdx < 0 {
		targetIdx = findNextPendingStepIndex(d.steps)
	}
	if targetIdx < 0 {
		return DocumentDetail{}, ErrInvalidState
	}

	d.steps[targetIdx].Status = StepSkipped
	r.advanceToNextOrCompleteLocked(d, now)
	return r.buildDetailLocked(d, now), nil
}

func (r *MemoryRepository) ReinviteSkipped(_ context.Context, docID string, userID string) (DocumentDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	d, ok := r.docs[docID]
	if !ok {
		return DocumentDetail{}, ErrNotFound
	}
	if d.senderID != r.currentUserID {
		return DocumentDetail{}, ErrForbidden
	}
	if d.status == StatusCanceled {
		return DocumentDetail{}, ErrInvalidState
	}
	if d.slotsUsed >= d.slotCapacity {
		return DocumentDetail{}, ErrNoSlotsAvailable
	}

	u, exists := r.users[userID]
	if !exists {
		return DocumentDetail{}, ErrStepNotSkipped
	}
	hasSkipped := false
	for _, st := range d.steps {
		if st.UserID == userID && st.Status == StepSkipped {
			hasSkipped = true
		}
		if st.UserID == userID && (st.Status == StepCurrent || st.Status == StepPending || st.Status == StepSigned) {
			return DocumentDetail{}, ErrInvalidState
		}
	}
	if !hasSkipped {
		return DocumentDetail{}, ErrStepNotSkipped
	}

	now := time.Now()
	newStep := SignatureStep{
		Order:    len(d.steps) + 1,
		UserID:   u.ID,
		UserName: u.FullName,
		Status:   StepPending,
	}

	if d.status == StatusCompleted || d.status == StatusRecalled {
		newStep.Status = StepCurrent
		newStep.ReceivedAt = &now
		d.steps = append(d.steps, newStep)
		d.status = StatusInSigning
		d.holderID = u.ID
		d.holderSince = now
	} else {
		d.steps = append(d.steps, newStep)
	}

	return r.buildDetailLocked(d, now), nil
}

func (r *MemoryRepository) advanceToNextOrCompleteLocked(d *storedDoc, now time.Time) {
	nextIdx := findNextPendingStepIndex(d.steps)
	if nextIdx >= 0 {
		d.steps[nextIdx].Status = StepCurrent
		d.steps[nextIdx].ReceivedAt = &now
		d.status = StatusInSigning
		d.holderID = d.steps[nextIdx].UserID
		d.holderSince = now
		return
	}
	// Última etapa concluída (ou todas as restantes puladas): posse volta ao remetente.
	d.status = StatusCompleted
	d.holderID = d.senderID
	d.holderSince = now
}

func (r *MemoryRepository) buildSummaryLocked(d *storedDoc, now time.Time) DocumentSummary {
	sender := r.users[d.senderID]
	holder := r.users[d.holderID]

	days := int(now.Sub(d.holderSince).Hours() / 24)
	if days < 0 {
		days = 0
	}

	aging := "none"
	if d.status == StatusInSigning {
		switch {
		case days >= 15:
			aging = "warn15"
		case days >= 10:
			aging = "warn10"
		case days >= 5:
			aging = "warn5"
		default:
			aging = "ok"
		}
	}

	curStep := 0
	signedCount := 0
	for _, st := range d.steps {
		if st.Status == StepCurrent {
			curStep = st.Order
		}
		if st.Status == StepSigned {
			signedCount++
		}
	}
	if curStep == 0 {
		curStep = signedCount
	}

	isSender := d.senderID == r.currentUserID
	canSign := d.status == StatusInSigning && d.holderID == r.currentUserID

	return DocumentSummary{
		ID:           d.id,
		Title:        d.title,
		Status:       d.status,
		SenderID:     d.senderID,
		SenderName:   sender.FullName,
		HolderID:     d.holderID,
		HolderName:   holder.FullName,
		ReceivedAt:   d.holderSince,
		DaysWithUser: days,
		AgingLevel:   aging,
		CurrentStep:  curStep,
		TotalSteps:   len(d.steps),
		CanSign:      canSign,
		IsSender:     isSender,
	}
}

func (r *MemoryRepository) buildDetailLocked(d *storedDoc, now time.Time) DocumentDetail {
	sum := r.buildSummaryLocked(d, now)
	stepsCopy := make([]SignatureStep, len(d.steps))
	copy(stepsCopy, d.steps)

	var skipped []User
	if sum.IsSender && d.status != StatusCanceled && d.slotsUsed < d.slotCapacity {
		seenSkipped := make(map[string]bool)
		activeOrSigned := make(map[string]bool)
		for _, st := range d.steps {
			if st.Status == StepCurrent || st.Status == StepPending || st.Status == StepSigned {
				activeOrSigned[st.UserID] = true
			}
		}
		for _, st := range d.steps {
			if st.Status == StepSkipped && !activeOrSigned[st.UserID] && !seenSkipped[st.UserID] {
				seenSkipped[st.UserID] = true
				if u, ok := r.users[st.UserID]; ok {
					skipped = append(skipped, u)
				}
			}
		}
	}

	return DocumentDetail{
		DocumentSummary: sum,
		CreatedAt:       d.createdAt,
		SHA256:          d.sha256Hex,
		SlotCapacity:    d.slotCapacity,
		SlotsUsed:       d.slotsUsed,
		Steps:           stepsCopy,
		CanCancel:       sum.IsSender && (d.status == StatusInSigning || d.status == StatusRecalled),
		CanRecall:       sum.IsSender && d.status == StatusInSigning,
		CanResend:       sum.IsSender && d.status == StatusRecalled,
		CanForward:      sum.IsSender && (d.status == StatusInSigning || d.status == StatusRecalled),
		SkippedUsers:    skipped,
	}
}

func findCurrentStepIndex(steps []SignatureStep) int {
	for i := range steps {
		if steps[i].Status == StepCurrent {
			return i
		}
	}
	return -1
}

func findNextPendingStepIndex(steps []SignatureStep) int {
	for i := range steps {
		if steps[i].Status == StepPending {
			return i
		}
	}
	return -1
}

// buildMinimalPDF gera um PDF 1.4 válido mínimo para permitir o download funcional
// dos registros de exemplo autorizados enquanto o backend não está conectado.
func buildMinimalPDF(title, docID, sender string) []byte {
	esc := func(s string) string {
		r := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`)
		return r.Replace(s)
	}
	stream := fmt.Sprintf(
		"BT /F1 14 Tf 50 760 Td (%s) Tj 0 -24 Td /F1 11 Tf (ID: %s) Tj 0 -18 Td (Remetente: %s) Tj 0 -26 Td (Documento de exemplo para validacao da tela principal do Assinador Digital.) Tj ET",
		esc(title), esc(docID), esc(sender),
	)

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, 0, 5)
	writeObj := func(num int, body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", num, body)
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	writeObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeObj(5, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream))

	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xrefOffset)
	return buf.Bytes()
}

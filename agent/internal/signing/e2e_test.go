package signing_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"assinador/agent/internal/keys"
	"assinador/agent/internal/keys/pkcs12"
	"assinador/agent/internal/serverapi"
	"assinador/agent/internal/signing"
)

// TestE2EAssinaturaContraServidor exercita o fluxo principal contra um servidor real:
// login com o p12 do Soldado Ryan → upload sem signatários → prepare → CMS em Go → finalize → download.
// Só roda com ASSINADOR_E2E_URL definido (ex.: http://127.0.0.1:8080).
func TestE2EAssinaturaContraServidor(t *testing.T) {
	baseURL := os.Getenv("ASSINADOR_E2E_URL")
	if baseURL == "" {
		t.Skip("defina ASSINADOR_E2E_URL para rodar o teste ponta a ponta")
	}
	ctx := context.Background()
	root := filepath.Join("..", "..", "..", "test")

	sess, err := pkcs12.New(nil).Open(ctx, keys.KeySource{
		Type: keys.ProviderType("pkcs12"),
		Path: filepath.Join(root, "SOLDADO RYAN12345678911.p12"),
	}, []byte("ryan"))
	if err != nil {
		t.Fatalf("abrir p12: %v", err)
	}
	defer sess.Close()

	client := serverapi.NewClient(baseURL, nil)
	if _, err := client.Authenticate(ctx, sess); err != nil {
		t.Fatalf("login: %v", err)
	}
	defer client.Logout(ctx)

	pdf, err := os.ReadFile(filepath.Join(root, "jamii-compare.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	// Sem fluxo não há processo: só comigo é recusado; eu em 1º + outra pessoa é aceito.
	users, err := client.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var me, other string
	for _, u := range users {
		if u.IsSelf {
			me = u.ID
		} else if other == "" {
			other = u.ID
		}
	}
	if _, err := client.CreateDocument(ctx, "jamii-compare.pdf", pdf, []string{me}); err == nil {
		t.Fatal("upload só comigo deveria ser recusado")
	}
	doc, err := client.CreateDocument(ctx, "jamii-compare.pdf", pdf, []string{me, other})
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if !doc.CanSign || doc.HolderID != doc.SenderID {
		t.Fatalf("documento deveria ficar comigo para assinar: %+v", doc)
	}

	_, base, err := client.GetDocumentContent(ctx, doc.ID)
	if err != nil {
		t.Fatalf("download antes: %v", err)
	}

	cert := sess.Certificate()
	signer, err := sess.Signer()
	if err != nil {
		t.Fatal(err)
	}
	prep, err := client.PrepareSignature(ctx, doc.ID, keys.ExtractIdentity(cert).FingerprintSHA256)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	content, err := signing.VerifyPrepared(base, prep.BaseSHA256, prep.PreparedPDF)
	if err != nil {
		t.Fatalf("verificar preparado: %v", err)
	}
	cms, err := signing.BuildCMS(content, cert, sess.Chain(), signer)
	if err != nil {
		t.Fatalf("CMS: %v", err)
	}
	done, err := client.FinalizeSignature(ctx, doc.ID, prep.LeaseID, cms)
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if done.Status != "EM_ASSINATURA" || done.HolderID != other {
		t.Fatalf("esperado seguir para o próximo: status=%s holder=%s", done.Status, done.HolderName)
	}

	_, signed, err := client.GetDocumentContent(ctx, doc.ID)
	if err != nil {
		t.Fatalf("download depois: %v", err)
	}
	if len(signed) <= len(base) || string(signed[:len(base)]) != string(base) {
		t.Fatal("o PDF assinado deveria estender o anterior byte a byte")
	}
	out := filepath.Join(root, "saida", "e2e-jamii-assinado-ryan.pdf")
	_ = os.MkdirAll(filepath.Dir(out), 0o755)
	if err := os.WriteFile(out, signed, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("documento %s assinado: %d → %d bytes, salvo em %s", doc.ID, len(base), len(signed), out)
}

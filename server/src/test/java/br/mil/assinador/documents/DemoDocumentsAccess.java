package br.mil.assinador.documents;

/** Acesso de teste ao gerador de PDF mínimo dos dados fictícios. */
public final class DemoDocumentsAccess {
    private DemoDocumentsAccess() {}

    public static byte[] pdf(String title) {
        return DemoDocuments.minimalPdf(title, "teste");
    }
}

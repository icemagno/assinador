(function () {
  "use strict";

  const loginView = document.getElementById("login-view");
  const sessionView = document.getElementById("session-view");
  const keystoreInput = document.getElementById("keystore-path");
  const btnSelect = document.getElementById("btn-select-keystore");
  const btnLogin = document.getElementById("btn-login");
  const btnLogout = document.getElementById("btn-logout");
  const loginFeedback = document.getElementById("login-feedback");
  const sessionFeedback = document.getElementById("session-feedback");
  const headerBadge = document.getElementById("header-key-badge");
  const sessionBadge = document.getElementById("session-key-badge");

  const elFullName = document.getElementById("user-fullname");
  const elKeystore = document.getElementById("user-keystore");
  const elCpf = document.getElementById("user-cpf");
  const elIssuer = document.getElementById("user-issuer");
  const elValidity = document.getElementById("user-validity");
  const elFp = document.getElementById("user-fp");

  let busy = false;

  function showAlert(el, kind, text) {
    if (!text) {
      el.className = "alert hidden";
      el.textContent = "";
      return;
    }
    el.className = "alert alert-" + kind;
    el.textContent = text;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleDateString("pt-BR");
    } catch {
      return iso;
    }
  }

  function setBusy(state) {
    busy = state;
    btnSelect.disabled = state;
    btnLogin.disabled = state || !keystoreInput.value;
    btnLogout.disabled = state;
  }

  function renderStatus(st) {
    if (st.selectedKeystore) {
      keystoreInput.value = st.selectedKeystore;
    }

    if (!st.loggedIn) {
      loginView.classList.remove("hidden");
      sessionView.classList.add("hidden");
      headerBadge.classList.add("hidden");
      btnLogin.disabled = busy || !st.selectedKeystore;
      return;
    }

    loginView.classList.add("hidden");
    sessionView.classList.remove("hidden");
    headerBadge.classList.remove("hidden");

    const badgeText = st.keyOpen
      ? "🔓 Chave aberta (" + st.secondsLeft + " s)"
      : "🔒 Chave fechada (pedirá PIN)";
    const badgeClass = st.keyOpen ? "badge badge-open" : "badge badge-locked";

    headerBadge.textContent = badgeText;
    headerBadge.className = badgeClass;
    sessionBadge.textContent = badgeText;
    sessionBadge.className = badgeClass;

    if (st.user) {
      elFullName.textContent = st.user.fullName || st.user.commonName || "—";
      elKeystore.textContent = st.selectedKeystore || "—";
      elCpf.textContent = st.user.maskedCpf || "Não informado no certificado";
      elIssuer.textContent = st.user.issuerCn || "—";
      elValidity.textContent =
        formatDate(st.user.notBefore) + " até " + formatDate(st.user.notAfter);
      elFp.textContent = st.user.fingerprintSha256 || "—";
    }
  }

  async function api(method, path) {
    const res = await fetch(path, {
      method: method,
      credentials: "same-origin",
      headers: { "Accept": "application/json" },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "Erro na comunicação com o agente (HTTP " + res.status + ")");
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function refreshStatus() {
    try {
      const st = await api("GET", "/local/api/status");
      renderStatus(st);
    } catch (e) {
      if (e.status === 401) {
        showAlert(
          loginFeedback,
          "error",
          "Sessão local não autorizada. Abra a página pelo link gerado pelo agente."
        );
      }
    }
  }

  btnSelect.addEventListener("click", async () => {
    setBusy(true);
    showAlert(loginFeedback, "info", "Aguardando seleção do arquivo de keystore na janela do sistema...");
    try {
      const res = await api("POST", "/local/api/keystore/select");
      keystoreInput.value = res.label || "";
      showAlert(loginFeedback, "ok", "Keystore selecionado: " + res.label);
      await refreshStatus();
    } catch (e) {
      showAlert(loginFeedback, "error", e.message);
    } finally {
      setBusy(false);
    }
  });

  btnLogin.addEventListener("click", async () => {
    setBusy(true);
    showAlert(
      loginFeedback,
      "info",
      "Digite a senha (PIN) do certificado na janela nativa aberta pelo agente..."
    );
    try {
      const res = await api("POST", "/local/api/login");
      showAlert(loginFeedback, "", "");
      showAlert(
        sessionFeedback,
        "ok",
        "Login confirmado para " + (res.user && res.user.fullName ? res.user.fullName : "usuário") + "."
      );
      renderStatus(res);
    } catch (e) {
      showAlert(loginFeedback, "error", e.message);
    } finally {
      setBusy(false);
    }
  });

  btnLogout.addEventListener("click", async () => {
    setBusy(true);
    try {
      await api("POST", "/local/api/logout");
      showAlert(sessionFeedback, "", "");
      showAlert(loginFeedback, "info", "Sessão encerrada com sucesso.");
      await refreshStatus();
    } catch (e) {
      showAlert(sessionFeedback, "error", e.message);
    } finally {
      setBusy(false);
    }
  });

  refreshStatus();
  setInterval(refreshStatus, 1000);
})();

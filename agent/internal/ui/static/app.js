(function () {
  "use strict";

  // Elementos globais / cabeçalho
  const loginContainer = document.getElementById("login-container");
  const workspaceContainer = document.getElementById("workspace-container");
  const summaryBar = document.getElementById("summary-bar");
  const workspaceGrid = document.getElementById("workspace-grid");
  const agentConnBadge = document.getElementById("agent-conn-badge");
  const headerUserName = document.getElementById("header-user-name");
  const headerKeyBadge = document.getElementById("header-key-badge");
  const btnHeaderLogout = document.getElementById("btn-header-logout");

  // Login
  const keystoreInput = document.getElementById("keystore-path");
  const btnSelect = document.getElementById("btn-select-keystore");
  const btnLogin = document.getElementById("btn-login");
  const loginFeedback = document.getElementById("login-feedback");

  // Tela principal — filtros e árvore
  const workspaceFeedback = document.getElementById("workspace-feedback");
  const treeTbody = document.getElementById("tree-tbody");
  const searchInput = document.getElementById("search-input");
  const agingFilter = document.getElementById("aging-filter");
  const hideFinished = document.getElementById("hide-finished");
  const btnExpandAll = document.getElementById("btn-expand-all");
  const btnCollapseAll = document.getElementById("btn-collapse-all");
  const btnRefreshTree = document.getElementById("btn-refresh-tree");
  const btnNewDoc = document.getElementById("btn-new-doc");

  // Painel lateral de detalhes
  const detailPanel = document.getElementById("detail-panel");
  const statMyPending = document.getElementById("stat-my-pending");
  const statTotalActive = document.getElementById("stat-total-active");
  const btnCloseDetail = document.getElementById("btn-close-detail");
  const detailTitle = document.getElementById("detail-title");
  const detailId = document.getElementById("detail-id");
  const detailStatus = document.getElementById("detail-status");
  const detailSender = document.getElementById("detail-sender");
  const detailHolder = document.getElementById("detail-holder");
  const detailReceived = document.getElementById("detail-received");
  const detailSlots = document.getElementById("detail-slots");
  const detailSha = document.getElementById("detail-sha");
  const btnDetailSign = document.getElementById("btn-detail-sign");
  const btnDetailDownload = document.getElementById("btn-detail-download");
  const senderActionsBox = document.getElementById("sender-actions-box");
  const btnRecall = document.getElementById("btn-recall");
  const btnResend = document.getElementById("btn-resend");
  const btnForward = document.getElementById("btn-forward");
  const btnCancel = document.getElementById("btn-cancel");
  const reinviteBox = document.getElementById("reinvite-box");
  const reinviteSelect = document.getElementById("reinvite-select");
  const btnReinvite = document.getElementById("btn-reinvite");
  const detailTimeline = document.getElementById("detail-timeline");

  // Modal Novo Documento
  const uploadModal = document.getElementById("upload-modal");
  const btnCloseModal = document.getElementById("btn-close-modal");
  const btnCancelUpload = document.getElementById("btn-cancel-upload");
  const btnSubmitUpload = document.getElementById("btn-submit-upload");
  const pdfDropzone = document.getElementById("pdf-dropzone");
  const pdfFileInput = document.getElementById("pdf-file-input");
  const pdfDropzoneLabel = document.getElementById("pdf-dropzone-label");
  const availableUsersList = document.getElementById("available-users-list");
  const selectedSignersList = document.getElementById("selected-signers-list");
  const signerSlotInfo = document.getElementById("signer-slot-info");
  const uploadFeedback = document.getElementById("upload-feedback");

  let busy = false;
  let agentOnline = true;
  let wasLoggedIn = false;
  let treeData = null;
  let expandedFolders = new Set();
  let expandedInitialized = false;
  let selectedDocId = null;
  let selectedDocDetail = null;

  // Estado do modal de upload
  let allUsers = [];
  let chosenSignerIds = [];
  let chosenFile = null;

  const STATUS_LABELS = {
    EM_ASSINATURA: "Em assinatura",
    CONCLUIDO: "Concluído ✔",
    RECOLHIDO: "Recolhido",
    CANCELADO: "Cancelado",
  };

  const STEP_LABELS = {
    PENDENTE: "Pendente",
    ATUAL: "Em posse atual",
    ASSINADA: "Assinada ✔",
    PULADA: "Pulada",
    CANCELADA: "Cancelada",
  };

  function showAlert(el, kind, text) {
    if (!text) {
      el.className = "alert hidden";
      el.textContent = "";
      return;
    }
    el.className = "alert alert-" + kind;
    el.textContent = text;
  }

  function formatDateBR(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return d.toLocaleDateString("pt-BR");
  }

  function formatTimeBR(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
  }

  function formatDateTimeBR(iso) {
    if (!iso) return "—";
    return formatDateBR(iso) + " " + formatTimeBR(iso);
  }

  async function api(method, path, body) {
    const opts = {
      method: method,
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    };
    if (body !== undefined) {
      if (body instanceof FormData) {
        opts.body = body;
      } else {
        opts.headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(body);
      }
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "Erro na comunicação com o agente (HTTP " + res.status + ")");
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function setBusy(state) {
    busy = state;
    btnSelect.disabled = state || !agentOnline;
    btnLogin.disabled = state || !agentOnline || !keystoreInput.value;
    btnHeaderLogout.disabled = state || !agentOnline;
    btnNewDoc.disabled = state || !agentOnline;
  }

  function resetToLoginScreen(reasonKind, reasonText) {
    closeUploadModal();
    loginContainer.classList.remove("hidden");
    workspaceContainer.classList.add("hidden");
    summaryBar.classList.add("hidden");
    headerUserName.classList.add("hidden");
    headerKeyBadge.classList.add("hidden");
    btnHeaderLogout.classList.add("hidden");

    wasLoggedIn = false;
    treeData = null;
    selectedDocId = null;
    selectedDocDetail = null;
    renderDocumentDetail(null);
    expandedInitialized = false;

    btnSelect.disabled = busy || !agentOnline;
    btnLogin.disabled = busy || !agentOnline || !keystoreInput.value;

    if (reasonText) {
      showAlert(loginFeedback, reasonKind || "error", reasonText);
    }
  }

  function setAgentConnection(connected, label) {
    agentOnline = connected;
    if (connected) {
      agentConnBadge.textContent = "🟢 Agente conectado";
      agentConnBadge.className = "badge badge-open";
      btnSelect.disabled = busy;
      btnLogin.disabled = busy || !keystoreInput.value;
    } else {
      agentConnBadge.textContent = label || "🔴 Agente desconectado";
      agentConnBadge.className = "badge badge-offline";
      btnSelect.disabled = true;
      btnLogin.disabled = true;
    }
  }

  // ---------- Status de autenticação & chave ----------

  function renderAuthStatus(st) {
    const wasOffline = !agentOnline;
    setAgentConnection(true);
    if (wasOffline) {
      showAlert(loginFeedback, "", "");
    }

    if (st.selectedKeystore) {
      keystoreInput.value = st.selectedKeystore;
    }

    if (!st.loggedIn) {
      resetToLoginScreen();
      return;
    }

    loginContainer.classList.add("hidden");
    workspaceContainer.classList.remove("hidden");
    summaryBar.classList.remove("hidden");
    headerUserName.classList.remove("hidden");
    headerKeyBadge.classList.remove("hidden");
    btnHeaderLogout.classList.remove("hidden");

    if (st.user) {
      headerUserName.textContent = st.user.fullName || st.user.commonName || "";
    }

    const badgeText = st.keyOpen
      ? "🔓 Chave aberta (" + st.secondsLeft + " s)"
      : "🔒 Chave fechada (pedirá PIN)";
    headerKeyBadge.textContent = badgeText;
    headerKeyBadge.className = st.keyOpen ? "badge badge-open" : "badge badge-locked";

    if (!wasLoggedIn) {
      wasLoggedIn = true;
      loadTree();
    }
  }

  async function refreshStatus() {
    try {
      const st = await api("GET", "/local/api/status");
      renderAuthStatus(st);
    } catch (e) {
      if (e.status === 401) {
        setAgentConnection(false, "🔴 Sessão encerrada");
        resetToLoginScreen(
          "error",
          "Sessão com o agente encerrada ou reiniciada. Reabra a página pelo ícone na bandeja do sistema."
        );
      } else {
        setAgentConnection(false, "🔴 Agente desconectado");
        resetToLoginScreen(
          "error",
          "Agente local desconectado ou encerrado. Inicie o Assinador Digital e abra a página pela bandeja do sistema."
        );
      }
    }
  }

  // ---------- Árvore de pastas ----------

  async function loadTree() {
    try {
      treeData = await api("GET", "/local/api/tree");
      if (!expandedInitialized && treeData && treeData.folders) {
        expandedFolders.clear();
        for (const f of treeData.folders) {
          if (f.user.isSelf || f.documents.length > 0) {
            expandedFolders.add(f.user.id);
          }
        }
        expandedInitialized = true;
      }
      renderTree();
      if (selectedDocId) {
        await loadDocumentDetail(selectedDocId);
      }
    } catch (e) {
      showAlert(workspaceFeedback, "error", e.message);
    }
  }

  function agingBadgeElement(doc) {
    const span = document.createElement("span");
    span.className = "aging-badge aging-" + doc.agingLevel;

    if (doc.agingLevel === "none") {
      span.textContent = "—";
      span.title = "Documento não está aguardando assinatura";
      return span;
    }

    const daysLabel = doc.daysWithUser === 1 ? "1 dia" : doc.daysWithUser + " dias";
    span.title = "Em posse de " + doc.holderName + " há " + daysLabel;

    if (doc.agingLevel === "warn15") {
      span.textContent = "🔴 " + doc.daysWithUser + "d";
    } else if (doc.agingLevel === "warn10") {
      span.textContent = "🟠 " + doc.daysWithUser + "d";
    } else if (doc.agingLevel === "warn5") {
      span.textContent = "🟡 " + doc.daysWithUser + "d";
    } else {
      span.textContent = "🟢 " + doc.daysWithUser + "d";
    }
    return span;
  }

  function docMatchesFilters(doc) {
    if (hideFinished.checked && (doc.status === "CONCLUIDO" || doc.status === "CANCELADO")) {
      return false;
    }
    const minDays = agingFilter.value;
    if (minDays !== "all") {
      if (doc.status !== "EM_ASSINATURA" || doc.daysWithUser < Number(minDays)) {
        return false;
      }
    }
    const q = searchInput.value.trim().toLowerCase();
    if (q) {
      const hay = (doc.title + " " + doc.senderName + " " + doc.holderName + " " + doc.id).toLowerCase();
      if (!hay.includes(q)) {
        return false;
      }
    }
    return true;
  }

  function renderTree() {
    if (!treeData) return;

    let myPendingCount = 0;
    let totalActiveCount = 0;

    treeTbody.textContent = "";
    const frag = document.createDocumentFragment();

    for (const folder of treeData.folders) {
      for (const d of folder.documents) {
        if (d.status === "EM_ASSINATURA") {
          totalActiveCount++;
          if (d.canSign) myPendingCount++;
        }
      }

      const visibleDocs = folder.documents.filter(docMatchesFilters);
      const isExpanded = expandedFolders.has(folder.user.id);

      // Linha Nível 0 — Pasta do usuário (todos os usuários cadastrados sempre visíveis)
      const trFolder = document.createElement("tr");
      trFolder.className = "folder-row" + (folder.user.isSelf ? " folder-self" : "");
      trFolder.addEventListener("click", () => {
        if (expandedFolders.has(folder.user.id)) {
          expandedFolders.delete(folder.user.id);
        } else {
          expandedFolders.add(folder.user.id);
        }
        renderTree();
      });

      const tdFolder = document.createElement("td");
      tdFolder.colSpan = 8;

      const wrap = document.createElement("div");
      wrap.className = "folder-cell";

      const caret = document.createElement("span");
      caret.className = "folder-caret";
      caret.textContent = isExpanded ? "▾" : "▸";

      const icon = document.createElement("span");
      icon.textContent = isExpanded ? "📂" : "📁";

      const name = document.createElement("span");
      name.textContent = folder.user.fullName;

      wrap.append(caret, icon, name);

      if (folder.user.isSelf) {
        const selfPill = document.createElement("span");
        selfPill.className = "pill-self";
        selfPill.textContent = "você";
        wrap.appendChild(selfPill);
      }

      const count = document.createElement("span");
      count.className = "folder-count";
      count.textContent = String(visibleDocs.length);
      wrap.appendChild(count);

      tdFolder.appendChild(wrap);
      trFolder.appendChild(tdFolder);
      frag.appendChild(trFolder);

      if (!isExpanded) continue;

      if (visibleDocs.length === 0) {
        const trEmpty = document.createElement("tr");
        trEmpty.className = "empty-folder-row";
        const tdEmpty = document.createElement("td");
        tdEmpty.colSpan = 8;
        tdEmpty.textContent =
          folder.documents.length === 0
            ? "Nenhum documento em posse deste usuário."
            : "Nenhum documento corresponde aos filtros ativos.";
        trEmpty.appendChild(tdEmpty);
        frag.appendChild(trEmpty);
        continue;
      }

      // Linhas Nível 1 — Documentos em posse do usuário
      for (const doc of visibleDocs) {
        const trDoc = document.createElement("tr");
        trDoc.className = "doc-row" + (doc.id === selectedDocId ? " selected" : "");
        trDoc.addEventListener("click", () => selectDocument(doc.id));

        const tdName = document.createElement("td");
        tdName.className = "doc-name-cell";
        const docIcon = document.createElement("span");
        docIcon.textContent = "📄";
        const docTitle = document.createElement("span");
        docTitle.className = "doc-title-text";
        docTitle.textContent = doc.title;
        tdName.append(docIcon, docTitle);

        const tdAging = document.createElement("td");
        tdAging.appendChild(agingBadgeElement(doc));

        const tdDate = document.createElement("td");
        tdDate.textContent = formatDateBR(doc.receivedAt);

        const tdTime = document.createElement("td");
        tdTime.textContent = formatTimeBR(doc.receivedAt);

        const tdSender = document.createElement("td");
        tdSender.textContent = doc.isSender ? "você" : doc.senderName;

        const tdStep = document.createElement("td");
        tdStep.textContent = doc.currentStep + "/" + doc.totalSteps;

        const tdStatus = document.createElement("td");
        const pill = document.createElement("span");
        pill.className = "status-pill status-" + doc.status;
        pill.textContent = STATUS_LABELS[doc.status] || doc.status;
        tdStatus.appendChild(pill);

        const tdAction = document.createElement("td");
        if (doc.canSign) {
          const btnSign = document.createElement("button");
          btnSign.type = "button";
          btnSign.className = "btn btn-accent btn-sm";
          btnSign.textContent = "Assinar";
          btnSign.addEventListener("click", (ev) => {
            ev.stopPropagation();
            signDocument(doc.id, doc.title);
          });
          tdAction.appendChild(btnSign);
        } else {
          const btnView = document.createElement("button");
          btnView.type = "button";
          btnView.className = "btn btn-secondary btn-sm";
          btnView.textContent = "Detalhes";
          btnView.addEventListener("click", (ev) => {
            ev.stopPropagation();
            selectDocument(doc.id);
          });
          tdAction.appendChild(btnView);
        }

        trDoc.append(tdName, tdAging, tdDate, tdTime, tdSender, tdStep, tdStatus, tdAction);
        frag.appendChild(trDoc);
      }
    }

    treeTbody.appendChild(frag);
    statMyPending.textContent = String(myPendingCount);
    statTotalActive.textContent = String(totalActiveCount);
  }

  // ---------- Painel lateral de acompanhamento ----------

  async function selectDocument(docId) {
    selectedDocId = docId;
    renderTree();
    await loadDocumentDetail(docId);
  }

  async function loadDocumentDetail(docId) {
    try {
      const detail = await api("GET", "/local/api/documents/" + encodeURIComponent(docId));
      selectedDocDetail = detail;
      renderDocumentDetail(detail);
    } catch (e) {
      showAlert(workspaceFeedback, "error", e.message);
    }
  }

  function renderDocumentDetail(doc) {
    if (!doc) {
      detailPanel.classList.add("hidden");
      workspaceGrid.classList.remove("has-detail");
      return;
    }

    detailPanel.classList.remove("hidden");
    workspaceGrid.classList.add("has-detail");

    detailTitle.textContent = doc.title;
    detailId.textContent = doc.id;

    detailStatus.textContent = "";
    const pill = document.createElement("span");
    pill.className = "status-pill status-" + doc.status;
    pill.textContent = STATUS_LABELS[doc.status] || doc.status;
    detailStatus.appendChild(pill);

    detailSender.textContent = doc.isSender ? doc.senderName + " (você)" : doc.senderName;
    const daysTxt = doc.status === "EM_ASSINATURA" ? " (há " + doc.daysWithUser + " dia(s))" : "";
    detailHolder.textContent = doc.holderName + daysTxt;
    detailReceived.textContent = formatDateTimeBR(doc.receivedAt);
    detailSlots.textContent = doc.slotsUsed + " de " + doc.slotCapacity + " slots preenchidos";
    detailSha.textContent = doc.sha256 ? doc.sha256.slice(0, 20) + "…" : "—";
    detailSha.title = doc.sha256 || "";

    btnDetailDownload.href = "/local/api/documents/" + encodeURIComponent(doc.id) + "/download";
    btnDetailSign.classList.toggle("hidden", !doc.canSign);

    // Controles do remetente
    const hasSenderActions =
      doc.canRecall || doc.canResend || doc.canForward || doc.canCancel || (doc.skippedUsers && doc.skippedUsers.length > 0);
    senderActionsBox.classList.toggle("hidden", !hasSenderActions);
    btnRecall.classList.toggle("hidden", !doc.canRecall);
    btnResend.classList.toggle("hidden", !doc.canResend);
    btnForward.classList.toggle("hidden", !doc.canForward);
    btnCancel.classList.toggle("hidden", !doc.canCancel);

    if (doc.skippedUsers && doc.skippedUsers.length > 0) {
      reinviteBox.classList.remove("hidden");
      reinviteSelect.textContent = "";
      for (const u of doc.skippedUsers) {
        const opt = document.createElement("option");
        opt.value = u.id;
        opt.textContent = u.fullName;
        reinviteSelect.appendChild(opt);
      }
    } else {
      reinviteBox.classList.add("hidden");
    }

    // Linha do tempo
    detailTimeline.textContent = "";
    for (const step of doc.steps) {
      const li = document.createElement("li");
      li.className = "timeline-item step-" + step.status;

      const top = document.createElement("div");
      top.className = "timeline-top";

      const who = document.createElement("span");
      who.textContent = step.order + ". " + step.userName;

      const stSpan = document.createElement("span");
      stSpan.textContent = STEP_LABELS[step.status] || step.status;

      top.append(who, stSpan);
      li.appendChild(top);

      const sub = document.createElement("div");
      sub.className = "timeline-sub";
      if (step.status === "ASSINADA") {
        sub.textContent =
          "Assinado em " + formatDateTimeBR(step.signedAt) +
          (step.slot ? " · Slot " + step.slot : "") +
          (step.certFingerprint ? " · Cert. " + step.certFingerprint : "");
      } else if (step.status === "ATUAL") {
        sub.textContent = "Recebido em " + formatDateTimeBR(step.receivedAt);
      } else if (step.status === "PULADA") {
        sub.textContent = "Etapa pulada pelo remetente (sem assinatura)";
      } else if (step.status === "CANCELADA") {
        sub.textContent = "Cancelada pelo remetente";
      } else {
        sub.textContent = "Aguardando etapas anteriores";
      }
      li.appendChild(sub);
      detailTimeline.appendChild(li);
    }
  }

  // ---------- Ações sobre documentos ----------

  async function signDocument(docId, title) {
    showAlert(
      workspaceFeedback,
      "info",
      "Aguardando confirmação (ou senha, caso o prazo de 1 minuto tenha expirado) na janela nativa do agente para assinar " + title + "..."
    );
    try {
      const updated = await api("POST", "/local/api/documents/" + encodeURIComponent(docId) + "/sign");
      const msg =
        updated.status === "CONCLUIDO"
          ? "Documento " + updated.title + " assinado e CONCLUÍDO! Posse devolvida a " + updated.holderName + "."
          : "Documento " + updated.title + " assinado e enviado automaticamente para " + updated.holderName + ".";
      showAlert(workspaceFeedback, "ok", msg);
      selectedDocId = updated.id;
      await refreshStatus();
      await loadTree();
    } catch (e) {
      showAlert(workspaceFeedback, "error", e.message);
      await refreshStatus();
    }
  }

  async function runWorkflowAction(actionPath, confirmText, successText, body) {
    if (!selectedDocDetail) return;
    if (confirmText && !window.confirm(confirmText)) return;
    try {
      const updated = await api(
        "POST",
        "/local/api/documents/" + encodeURIComponent(selectedDocDetail.id) + "/" + actionPath,
        body
      );
      showAlert(workspaceFeedback, "ok", successText(updated));
      await loadTree();
    } catch (e) {
      showAlert(workspaceFeedback, "error", e.message);
    }
  }

  // ---------- Modal Novo Documento ----------

  async function openUploadModal() {
    chosenFile = null;
    chosenSignerIds = [];
    pdfFileInput.value = "";
    pdfDropzoneLabel.innerHTML = 'Clique aqui ou arraste um arquivo <strong>.pdf</strong>';
    showAlert(uploadFeedback, "", "");

    try {
      const data = await api("GET", "/local/api/users");
      allUsers = data.users || [];
    } catch (e) {
      showAlert(workspaceFeedback, "error", e.message);
      return;
    }

    renderSignerPicker();
    uploadModal.classList.remove("hidden");
  }

  function closeUploadModal() {
    uploadModal.classList.add("hidden");
  }

  function setChosenFile(file) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".pdf")) {
      chosenFile = null;
      showAlert(uploadFeedback, "error", "Apenas arquivos com extensão .pdf são permitidos.");
      updateUploadButton();
      return;
    }
    chosenFile = file;
    pdfDropzoneLabel.textContent = "📄 " + file.name + " (" + (file.size / 1024).toFixed(1) + " KB)";
    showAlert(uploadFeedback, "", "");
    updateUploadButton();
  }

  function updateUploadButton() {
    btnSubmitUpload.disabled = !chosenFile || chosenSignerIds.length === 0;
    const pages = Math.max(1, Math.ceil(chosenSignerIds.length / 20));
    const cap = pages * 20;
    signerSlotInfo.textContent =
      "(" + chosenSignerIds.length + " selecionado(s) · página reservada: " + cap + " slots)";
  }

  function renderSignerPicker() {
    availableUsersList.textContent = "";
    selectedSignersList.textContent = "";

    const selectedSet = new Set(chosenSignerIds);
    for (const u of allUsers) {
      if (selectedSet.has(u.id)) continue;
      const row = document.createElement("div");
      row.className = "signer-item";

      const label = document.createElement("span");
      label.className = "signer-item-name";
      const fullTxt = u.fullName + (u.isSelf ? " (você)" : "");
      label.textContent = fullTxt;
      label.title = fullTxt;

      const btnAdd = document.createElement("button");
      btnAdd.type = "button";
      btnAdd.className = "icon-btn";
      btnAdd.textContent = "+";
      btnAdd.title = "Adicionar à fila de assinatura";
      btnAdd.style.flexShrink = "0";
      btnAdd.addEventListener("click", () => {
        chosenSignerIds.push(u.id);
        renderSignerPicker();
      });

      row.append(label, btnAdd);
      availableUsersList.appendChild(row);
    }

    if (chosenSignerIds.length === 0) {
      const empty = document.createElement("div");
      empty.style.cssText = "color:#94a3b8; font-size:0.82rem; padding:0.4rem;";
      empty.textContent = "Clique em '+ Adicionar' ao lado para montar a ordem de assinatura.";
      selectedSignersList.appendChild(empty);
    } else {
      const userMap = new Map(allUsers.map((u) => [u.id, u]));
      chosenSignerIds.forEach((uid, idx) => {
        const u = userMap.get(uid);
        if (!u) return;
        const row = document.createElement("div");
        row.className = "signer-item";

        const label = document.createElement("span");
        label.className = "signer-item-name";
        const fullTxt = (idx + 1) + ". " + u.fullName + (u.isSelf ? " (você)" : "");
        label.textContent = fullTxt;
        label.title = fullTxt;

        const acts = document.createElement("div");
        acts.className = "signer-item-actions";

        const up = document.createElement("button");
        up.type = "button";
        up.className = "icon-btn";
        up.textContent = "↑";
        up.disabled = idx === 0;
        up.addEventListener("click", () => {
          [chosenSignerIds[idx - 1], chosenSignerIds[idx]] = [chosenSignerIds[idx], chosenSignerIds[idx - 1]];
          renderSignerPicker();
        });

        const down = document.createElement("button");
        down.type = "button";
        down.className = "icon-btn";
        down.textContent = "↓";
        down.disabled = idx === chosenSignerIds.length - 1;
        down.addEventListener("click", () => {
          [chosenSignerIds[idx + 1], chosenSignerIds[idx]] = [chosenSignerIds[idx], chosenSignerIds[idx + 1]];
          renderSignerPicker();
        });

        const rem = document.createElement("button");
        rem.type = "button";
        rem.className = "icon-btn";
        rem.textContent = "×";
        rem.addEventListener("click", () => {
          chosenSignerIds.splice(idx, 1);
          renderSignerPicker();
        });

        acts.append(up, down, rem);
        row.append(label, acts);
        selectedSignersList.appendChild(row);
      });
    }

    updateUploadButton();
  }

  // ---------- Eventos ----------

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
    showAlert(loginFeedback, "info", "Digite a senha (PIN) do certificado na janela nativa aberta pelo agente...");
    try {
      const res = await api("POST", "/local/api/login");
      showAlert(loginFeedback, "", "");
      renderAuthStatus(res);
    } catch (e) {
      showAlert(loginFeedback, "error", e.message);
    } finally {
      setBusy(false);
    }
  });

  btnHeaderLogout.addEventListener("click", async () => {
    setBusy(true);
    try {
      await api("POST", "/local/api/logout");
      showAlert(workspaceFeedback, "", "");
      showAlert(loginFeedback, "info", "Sessão encerrada com sucesso.");
      await refreshStatus();
    } catch (e) {
      showAlert(workspaceFeedback, "error", e.message);
    } finally {
      setBusy(false);
    }
  });

  searchInput.addEventListener("input", renderTree);
  agingFilter.addEventListener("change", renderTree);
  hideFinished.addEventListener("change", renderTree);
  btnRefreshTree.addEventListener("click", loadTree);

  btnExpandAll.addEventListener("click", () => {
    if (!treeData) return;
    for (const f of treeData.folders) expandedFolders.add(f.user.id);
    renderTree();
  });

  btnCollapseAll.addEventListener("click", () => {
    expandedFolders.clear();
    renderTree();
  });

  btnCloseDetail.addEventListener("click", () => {
    selectedDocId = null;
    selectedDocDetail = null;
    renderDocumentDetail(null);
    renderTree();
  });

  btnDetailSign.addEventListener("click", () => {
    if (selectedDocDetail) signDocument(selectedDocDetail.id, selectedDocDetail.title);
  });

  btnRecall.addEventListener("click", () =>
    runWorkflowAction(
      "recall",
      "Deseja recolher este documento de volta para a sua pasta?",
      (u) => "Documento " + u.title + " recolhido para a sua pasta."
    )
  );

  btnResend.addEventListener("click", () =>
    runWorkflowAction(
      "resend",
      "Deseja reenviar o documento ao próximo signatário pendente?",
      (u) => "Documento " + u.title + " reenviado para " + u.holderName + "."
    )
  );

  btnForward.addEventListener("click", () =>
    runWorkflowAction(
      "forward",
      "A etapa atual será marcada como PULADA (sem assinatura) e o documento seguirá para o próximo da fila. Confirmar?",
      (u) =>
        u.status === "CONCLUIDO"
          ? "Etapa pulada. Sem mais pendentes, o documento " + u.title + " foi concluído e devolvido a você."
          : "Etapa pulada. Documento " + u.title + " encaminhado para " + u.holderName + "."
    )
  );

  btnCancel.addEventListener("click", () =>
    runWorkflowAction(
      "cancel",
      "Cancelar este fluxo é irreversível (assinaturas já feitas permanecem no PDF). Confirmar?",
      (u) => "Fluxo do documento " + u.title + " cancelado."
    )
  );

  btnReinvite.addEventListener("click", () => {
    const uid = reinviteSelect.value;
    const uname = reinviteSelect.options[reinviteSelect.selectedIndex]?.textContent || "signatário";
    runWorkflowAction(
      "reinvite",
      "Reenviar o documento para " + uname + " (etapa anteriormente pulada)?",
      (u) => "Documento " + u.title + " reincluído para " + uname + " (detentor atual: " + u.holderName + ").",
      { userId: uid }
    );
  });

  // Upload modal events
  btnNewDoc.addEventListener("click", openUploadModal);
  btnCloseModal.addEventListener("click", closeUploadModal);
  btnCancelUpload.addEventListener("click", closeUploadModal);
  uploadModal.addEventListener("click", (ev) => {
    if (ev.target === uploadModal) closeUploadModal();
  });

  pdfDropzone.addEventListener("click", () => pdfFileInput.click());
  pdfFileInput.addEventListener("change", () => {
    if (pdfFileInput.files && pdfFileInput.files[0]) setChosenFile(pdfFileInput.files[0]);
  });
  pdfDropzone.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    pdfDropzone.classList.add("dragover");
  });
  pdfDropzone.addEventListener("dragleave", () => pdfDropzone.classList.remove("dragover"));
  pdfDropzone.addEventListener("drop", (ev) => {
    ev.preventDefault();
    pdfDropzone.classList.remove("dragover");
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
      setChosenFile(ev.dataTransfer.files[0]);
    }
  });

  btnSubmitUpload.addEventListener("click", async () => {
    if (!chosenFile || chosenSignerIds.length === 0) return;
    btnSubmitUpload.disabled = true;
    showAlert(uploadFeedback, "info", "Enviando PDF e iniciando fluxo...");
    try {
      const fd = new FormData();
      fd.append("file", chosenFile);
      fd.append("signers", JSON.stringify(chosenSignerIds));
      const created = await api("POST", "/local/api/documents", fd);
      closeUploadModal();
      showAlert(
        workspaceFeedback,
        "ok",
        "Documento " + created.title + " criado (" + created.id + ") e enviado para " + created.holderName + "."
      );
      expandedFolders.add(created.holderId);
      selectedDocId = created.id;
      await loadTree();
    } catch (e) {
      showAlert(uploadFeedback, "error", e.message);
      updateUploadButton();
    }
  });

  refreshStatus();
  setInterval(refreshStatus, 1000);
})();

/**
 * Router Agent Mesh Inspector (GUI-01) - Read-Only Observer Client
 *
 * Security & Architectural Constraints:
 * - 0 external network requests (strict CSP compliance, no CDN, no fonts).
 * - ABSOLUTE BAN on innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, new Function.
 * - All dynamic DOM built strictly via document.createElement and textContent.
 * - Observer token is never saved to localStorage, sessionStorage, URL, or DOM attributes.
 * - The token input field is cleared immediately upon form submission.
 * - Only UI preferences (selectedTaskId, filters) are stored in localStorage under 'mesh_gui_ui_prefs_v1'.
 * - Out-of-order snapshots (sequence < lastAppliedSequence) are rejected to prevent late-response tearing.
 * - Exposes window.__meshGuiApp for deterministic testing and automation.
 */

(function () {
  "use strict";

  // Configuration & State
  const PREFS_STORAGE_KEY = "mesh_gui_ui_prefs_v1";
  const POLL_INTERVAL_MS = 3000;

  let refreshInFlight = false;
  let lastAppliedSequence = 0;
  let rejectedSnapshotsCount = 0;
  let connectionState = "connecting"; // "connecting" | "online" | "stale" | "offline"
  let pollTimerId = null;

  let currentSnapshot = null;
  let currentSelectedTaskId = null;
  let currentOffset = 0;
  let activeDetailTab = "timeline"; // "timeline" | "output"

  // Event Journal state
  let eventsNextCursor = 0;
  let eventsDedupSet = new Set();
  let eventsInFlight = false;
  let eventsGeneration = 0;
  let eventsAbort = null;
  let eventsSourceId = null;
  let currentEventsTaskId = null;

  // DOM Elements Cache
  let loginPanel = null;
  let loginForm = null;
  let tokenInput = null;
  let loginSubmitBtn = null;
  let loginErrorBanner = null;

  let appShell = null;
  let connectionBadge = null;
  let rejectedSnapshotsBadge = null;
  let freshnessTimestamp = null;
  let refreshBtn = null;
  let logoutBtn = null;

  let sourceStateBanner = null;
  let sourceMessageText = null;
  let sourceWarningsContainer = null;

  let capabilitiesList = null;
  let profilesList = null;
  let sessionsPanel = null;
  let sessionsUnavailableMsg = null;
  let sessionsList = null;
  let supervisorInfo = null;

  let summaryCounts = null;
  let filterStatus = null;
  let filterOutcome = null;
  let filterCleanup = null;
  let filterAgent = null;
  let filterQuery = null;
  let filterLimit = null;
  let filterApplyBtn = null;
  let filterResetBtn = null;

  let pagePrevBtn = null;
  let pageNextBtn = null;
  let paginationInfo = null;
  let tasksEmptyState = null;
  let tasksTable = null;
  let tasksTbody = null;

  let taskDetailPanel = null;
  let detailPlaceholder = null;
  let detailContentArea = null;
  let detailTaskId = null;
  let detailStatusBadge = null;
  let detailCleanupBadge = null;
  let detailState = null;
  let detailOutcome = null;
  let detailStopConfirmed = null;
  let detailCancelRequested = null;
  let detailBudget = null;
  let detailErrorCause = null;
  let detailArtifactRefs = null;

  let tabBtnTimeline = null;
  let tabBtnOutput = null;
  let tabPanelTimeline = null;
  let tabPanelOutput = null;
  let eventsList = null;
  let eventsLoadMoreBtn = null;
  let eventsUnavailableMsg = null;
  let attemptsContainer = null;

  /* ==========================================================================
     DOM Helper Utilities (Safe DOM Construction, NO innerHTML)
     ========================================================================== */

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatTimeOnly(epochSeconds) {
    if (typeof epochSeconds !== "number" || isNaN(epochSeconds) || epochSeconds <= 0) {
      return "--:--:--";
    }
    const d = new Date(epochSeconds * 1000);
    return d.toLocaleTimeString("ru-RU", { hour12: false });
  }

  function formatDateTime(epochSeconds) {
    if (typeof epochSeconds !== "number" || isNaN(epochSeconds) || epochSeconds <= 0) {
      return "нет данных";
    }
    const d = new Date(epochSeconds * 1000);
    return d.toLocaleString("ru-RU", { hour12: false });
  }

  /* ==========================================================================
     Local Storage Preferences (Key: mesh_gui_ui_prefs_v1)
     ========================================================================== */

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          return {
            selectedTaskId: typeof parsed.selectedTaskId === "string" ? parsed.selectedTaskId : null,
            filters: parsed.filters && typeof parsed.filters === "object" ? parsed.filters : {},
          };
        }
      }
    } catch (_) {
      // Ignore storage errors
    }
    return { selectedTaskId: null, filters: {} };
  }

  function savePrefs() {
    try {
      const prefs = {
        selectedTaskId: currentSelectedTaskId,
        filters: getFilterValues(),
      };
      localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(prefs));
    } catch (_) {
      // Ignore storage errors
    }
  }

  function getFilterValues() {
    return {
      status: filterStatus ? filterStatus.value.trim() : "",
      outcome: filterOutcome ? filterOutcome.value.trim() : "",
      cleanup_state: filterCleanup ? filterCleanup.value.trim() : "",
      agent: filterAgent ? filterAgent.value.trim() : "",
      q: filterQuery ? filterQuery.value.trim() : "",
      limit: filterLimit ? filterLimit.value.trim() : "100",
    };
  }

  function setFilterValues(filters) {
    if (!filters) return;
    if (filterStatus && filters.status !== undefined) filterStatus.value = filters.status;
    if (filterOutcome && filters.outcome !== undefined) filterOutcome.value = filters.outcome;
    if (filterCleanup && filters.cleanup_state !== undefined) filterCleanup.value = filters.cleanup_state;
    if (filterAgent && filters.agent !== undefined) filterAgent.value = filters.agent;
    if (filterQuery && filters.q !== undefined) filterQuery.value = filters.q;
    if (filterLimit && filters.limit !== undefined) filterLimit.value = filters.limit;
  }

  /* ==========================================================================
     Display Severity Computation (Strict Safety Rules)
     ========================================================================== */

  function getEffectiveSeverity(task) {
    const state = String(task.state || "").toLowerCase();
    const outcome = String(task.outcome || "").toLowerCase();
    const cleanup = String(task.cleanup_state || "").toLowerCase();

    // Invariant: error / failed / input-required / UNKNOWN / completed+cleanup_state=unknown
    // NEVER receive data-severity="success"
    if (
      state === "failed" ||
      state === "error" ||
      state === "unknown" ||
      outcome === "failed" ||
      outcome === "timed_out" ||
      outcome === "error"
    ) {
      return "error";
    }

    if (
      state === "input-required" ||
      state === "cancel_unconfirmed" ||
      cleanup === "unknown" ||
      cleanup === "quarantined" ||
      cleanup === "failed" ||
      (outcome === "completed" && cleanup !== "verified")
    ) {
      return "warning";
    }

    if (task.display_severity && task.display_severity !== "success") {
      return task.display_severity;
    }

    if (outcome === "completed" && cleanup === "verified" && task.stop_confirmed === true) {
      return "success";
    }

    if (state === "running" || state === "working") {
      return "info";
    }

    return "neutral";
  }

  function getCleanupSeverity(cleanupState) {
    const norm = String(cleanupState || "").toLowerCase();
    if (norm === "verified") return "success";
    if (norm === "quarantined" || norm === "unknown") return "warning";
    if (norm === "failed") return "error";
    return "neutral";
  }

  function formatBudgetDisplay(budget) {
    if (!budget || typeof budget !== "object") {
      return {
        sourceLabel: "Недоступно",
        detailText: "Данные о бюджете отсутствуют",
      };
    }

    const isMonotonic = budget.monotonic_verified === true;
    let sourceLabel = "Недоступно";
    if (isMonotonic) {
      sourceLabel = "guardian_monotonic (подтверждено)";
    } else if (
      budget.source === "legacy_wall_clock_estimate" ||
      budget.source === "task_record" ||
      (budget.effective_budget_s !== null && budget.effective_budget_s !== undefined)
    ) {
      sourceLabel = "Оценочный (legacy_wall_clock_estimate — не monotonic)";
    } else {
      sourceLabel = "Недоступно";
    }

    const parts = [];
    if (budget.effective_budget_s !== null && budget.effective_budget_s !== undefined) {
      parts.push("Лимит: " + budget.effective_budget_s + " с");
    }
    if (budget.remaining_s !== null && budget.remaining_s !== undefined) {
      parts.push("Остаток (authoritative): " + budget.remaining_s + " с");
    } else if (budget.estimated_remaining_s !== null && budget.estimated_remaining_s !== undefined) {
      parts.push("Остаток (оценка): " + budget.estimated_remaining_s + " с");
    }

    return {
      sourceLabel: sourceLabel,
      detailText: parts.length > 0 ? parts.join(" | ") : "Лимит не сконфигурирован",
    };
  }

  /* ==========================================================================
     Header & Banner Updates
     ========================================================================== */

  function updateConnectionBadge() {
    if (!connectionBadge) return;
    connectionBadge.setAttribute("data-connection-state", connectionState);
    if (connectionState === "online") {
      connectionBadge.textContent = "[OK] На связи";
    } else if (connectionState === "connecting") {
      connectionBadge.textContent = "[...] Подключение";
    } else if (connectionState === "stale") {
      connectionBadge.textContent = "[!] Данные устарели";
    } else {
      connectionBadge.textContent = "[X] Не в сети";
    }
  }

  function updateFreshnessTimestamp(observedAt) {
    if (!freshnessTimestamp) return;
    freshnessTimestamp.textContent = "Снимок: " + formatTimeOnly(observedAt);
  }

  function renderSourceBanner(source, warnings) {
    if (!sourceStateBanner || !sourceMessageText) return;
    const status = source && source.status ? source.status : "unknown";
    sourceStateBanner.setAttribute("data-source-status", status);

    let msg = "";
    if (status === "ok") {
      msg = "База данных tasks.sqlite3 подключена в режиме только чтения (mode=ro, query_only=ON).";
    } else if (status === "empty_uninitialized") {
      msg = "База данных tasks.sqlite3 ещё не создана (задач пока не поступало).";
    } else if (status === "state_dir_missing") {
      msg = "Каталог состояния отсутствует на диске (state_dir_missing).";
    } else if (status === "schema_unknown") {
      msg = "Неизвестная схема SQLite (schema_unknown). " + (source.message || "");
    } else if (status === "read_error") {
      msg = "Ошибка чтения базы данных SQLite: " + (source.message || "");
    } else if (status === "offline") {
      msg = "Связь с сервером наблюдения потеряна (backend недоступен).";
    } else {
      msg = source && source.message ? source.message : "Статус источника: " + status;
    }
    sourceMessageText.textContent = msg;

    if (sourceWarningsContainer) {
      clearNode(sourceWarningsContainer);
      if (Array.isArray(warnings) && warnings.length > 0) {
        sourceWarningsContainer.hidden = false;
        warnings.forEach((w) => {
          const div = document.createElement("div");
          div.className = "source-warning-item";
          div.textContent = "[!] Предупреждение: " + w;
          sourceWarningsContainer.appendChild(div);
        });
      } else {
        sourceWarningsContainer.hidden = true;
      }
    }
  }

  /* ==========================================================================
     Sidebar Rendering: Capabilities, Profiles, Sessions, Supervisor
     ========================================================================== */

  function renderCapabilities(caps) {
    if (!capabilitiesList) return;
    clearNode(capabilitiesList);
    if (!caps || typeof caps !== "object") return;

    const capabilityLabels = {
      tasks_snapshot: "Снимок задач (Tasks Snapshot)",
      terminal_history: "История завершений (Terminal History)",
      sessions_list: "Список сессий (Sessions List)",
      canonical_event_journal: "Канонический журнал событий (Event Journal)",
      monotonic_budget_proof: "Монотонный бюджет (Monotonic Budget)",
      operator_actions_gui02: "Операторские действия GUI-02 (Operator Actions)",
    };

    Object.keys(caps).forEach((key) => {
      const cap = caps[key];
      const li = document.createElement("li");
      li.className = "capability-item";
      li.setAttribute("data-capability", key);
      const isSupported = Boolean(cap && cap.supported);
      li.setAttribute("data-supported", isSupported ? "true" : "false");

      const nameEl = document.createElement("span");
      nameEl.className = "capability-name";
      nameEl.textContent = capabilityLabels[key] || key;
      li.appendChild(nameEl);

      const statusEl = document.createElement("span");
      statusEl.className = "capability-status";
      if (isSupported) {
        statusEl.textContent = "[OK] Поддерживается (" + (cap.source || "ядро") + ")";
      } else {
        const reasonText = cap.reason || "Не поддерживается этой версией ядра";
        statusEl.textContent = "[!] " + reasonText;
      }
      li.appendChild(statusEl);

      capabilitiesList.appendChild(li);
    });
  }

  function renderProfiles(profiles) {
    if (!profilesList) return;
    clearNode(profilesList);

    if (!Array.isArray(profiles) || profiles.length === 0) {
      const emptyDiv = document.createElement("div");
      emptyDiv.className = "unavailable-notice";
      emptyDiv.textContent = "Профили агентов не настроены в workspace.";
      profilesList.appendChild(emptyDiv);
      return;
    }

    profiles.forEach((prof) => {
      const card = document.createElement("div");
      card.className = "profile-card";

      const header = document.createElement("div");
      header.className = "detail-prop-label";
      header.textContent = prof.agent_id || prof.name || "Профиль";
      card.appendChild(header);

      if (prof.role) {
        const role = document.createElement("div");
        role.className = "text-muted";
        role.textContent = "Роль: " + prof.role;
        card.appendChild(role);
      }

      if (prof.budget_limit_s !== undefined && prof.budget_limit_s !== null) {
        const budget = document.createElement("div");
        budget.className = "text-muted";
        budget.textContent = "Бюджет: " + prof.budget_limit_s + " с";
        card.appendChild(budget);
      }

      if (prof.blocked || prof.unsupported) {
        const blockedBadge = document.createElement("span");
        blockedBadge.className = "badge";
        blockedBadge.setAttribute("data-severity", "warning");
        blockedBadge.textContent = "[!] Заблокирован / не поддерживается";
        card.appendChild(blockedBadge);
      }

      profilesList.appendChild(card);
    });
  }

  function renderSessions(sessions) {
    if (!sessionsList || !sessionsUnavailableMsg) return;
    clearNode(sessionsList);

    const isSupported = Boolean(sessions && sessions.supported);
    if (!isSupported) {
      sessionsUnavailableMsg.hidden = false;
      sessionsUnavailableMsg.textContent =
        (sessions && sessions.reason) ||
        "Не поддерживается этой версией ядра (таблица сессий отсутствует в БД)";
      sessionsList.hidden = true;
      return;
    }

    sessionsUnavailableMsg.hidden = true;
    sessionsList.hidden = false;

    const items = sessions.items;
    if (!Array.isArray(items) || items.length === 0) {
      const emptyDiv = document.createElement("div");
      emptyDiv.className = "unavailable-notice";
      emptyDiv.textContent = "Активных или сохранённых сессий пока нет.";
      sessionsList.appendChild(emptyDiv);
      return;
    }

    items.forEach((sess) => {
      const card = document.createElement("div");
      card.className = "session-card session-item";

      const title = document.createElement("div");
      title.className = "mono-val";
      title.textContent = sess.session_id || "сессия";
      card.appendChild(title);

      const agent = document.createElement("div");
      agent.className = "text-muted";
      agent.textContent = "Агент: " + (sess.agent_id || "не указан");
      card.appendChild(agent);

      // Invariant: Never call a session healthy without health_status === "verified_alive"
      const healthBadge = document.createElement("span");
      healthBadge.className = "badge";
      if (sess.health_status === "verified_alive") {
        healthBadge.setAttribute("data-severity", "success");
        healthBadge.textContent = "[OK] Здорова (verified_alive)";
      } else {
        healthBadge.setAttribute("data-severity", "warning");
        healthBadge.textContent = "[!] Статус: " + (sess.health_status || "не проверен");
      }
      card.appendChild(healthBadge);

      sessionsList.appendChild(card);
    });
  }

  function renderSupervisor(sup) {
    if (!supervisorInfo) return;
    clearNode(supervisorInfo);

    if (!sup || typeof sup !== "object" || Object.keys(sup).length === 0) {
      const emptyDiv = document.createElement("div");
      emptyDiv.className = "unavailable-notice";
      emptyDiv.textContent = "Супервизор Qwen не активен или не настроен.";
      supervisorInfo.appendChild(emptyDiv);
      return;
    }

    const card = document.createElement("div");
    card.className = "supervisor-card";

    const st = document.createElement("div");
    st.className = "mono-val";
    st.textContent = "Статус: " + (sup.status || sup.state || "неизвестно");
    card.appendChild(st);

    if (sup.pid !== undefined && sup.pid !== null) {
      const pid = document.createElement("div");
      pid.className = "text-muted mono-val";
      pid.textContent = "PID: " + sup.pid;
      card.appendChild(pid);
    }

    if (sup.health_status) {
      const h = document.createElement("div");
      h.className = "text-muted";
      h.textContent = "Здоровье: " + sup.health_status;
      card.appendChild(h);
    }

    if (sup.uptime_s !== undefined && sup.uptime_s !== null) {
      const up = document.createElement("div");
      up.className = "text-muted";
      up.textContent = "Аптайм: " + sup.uptime_s + " с";
      card.appendChild(up);
    }

    supervisorInfo.appendChild(card);
  }

  /* ==========================================================================
     Summary Counts Rendering
     ========================================================================== */

  function renderSummaryCounts(counts) {
    if (!summaryCounts) return;
    clearNode(summaryCounts);
    if (!counts || typeof counts !== "object") return;

    const countConfigs = [
      { key: "total", label: "Всего", symbol: "[∑]" },
      { key: "queued", label: "В очереди", symbol: "[…]" },
      { key: "running", label: "Выполняются", symbol: "[▶]" },
      { key: "input_required", label: "Требуется ввод", symbol: "[?]" },
      { key: "completed", label: "Завершены", symbol: "[OK]" },
      { key: "failed", label: "С ошибкой", symbol: "[X]" },
      { key: "canceled", label: "Отменены", symbol: "[Ø]" },
      { key: "cancel_unconfirmed", label: "Отмена не подтверждена", symbol: "[!]" },
      { key: "cleanup_unknown", label: "Очистка неизвестна", symbol: "[!]" },
      { key: "quarantined", label: "На карантине", symbol: "[☣]" },
    ];

    countConfigs.forEach((cfg) => {
      const pill = document.createElement("div");
      pill.className = "summary-pill";
      pill.setAttribute("data-count-key", cfg.key);

      const labelWrap = document.createElement("div");
      labelWrap.className = "summary-label-wrap";

      const symbol = document.createElement("span");
      symbol.className = "summary-symbol";
      symbol.textContent = cfg.symbol;
      labelWrap.appendChild(symbol);

      const label = document.createElement("span");
      label.textContent = cfg.label;
      labelWrap.appendChild(label);

      pill.appendChild(labelWrap);

      const value = document.createElement("span");
      value.className = "summary-value";
      value.id = "count-" + cfg.key;
      value.textContent = String(counts[cfg.key] !== undefined ? counts[cfg.key] : 0);
      pill.appendChild(value);

      summaryCounts.appendChild(pill);
    });
  }

  /* ==========================================================================
     Tasks Table & Pagination Rendering
     ========================================================================== */

  function renderTasksTable(tasks, pagination, source) {
    if (!tasksTbody || !tasksEmptyState || !tasksTable) return;
    clearNode(tasksTbody);

    const taskList = Array.isArray(tasks) ? tasks : [];

    // Empty state handling
    if (taskList.length === 0) {
      tasksTable.hidden = true;
      tasksEmptyState.hidden = false;
      clearNode(tasksEmptyState);

      const title = document.createElement("strong");
      const desc = document.createElement("p");
      desc.className = "text-muted";

      if (source && source.status === "schema_unknown") {
        title.textContent = "[X] Ошибка схемы базы данных tasks.sqlite3";
        desc.textContent =
          "Неизвестная структура или версия схемы SQLite. Отображение списка задач заблокировано.";
      } else if (pagination && pagination.total_all > 0 && pagination.total_filtered === 0) {
        title.textContent = "[?] Задачи не найдены по текущим фильтрам";
        desc.textContent =
          "Попробуйте изменить параметры фильтрации или нажать «Сбросить» для возврата к полному списку.";
      } else {
        title.textContent = "[…] Хранилище задач пусто";
        desc.textContent = "В базе данных tasks.sqlite3 пока нет ни одной зарегистрированной задачи.";
      }

      tasksEmptyState.appendChild(title);
      tasksEmptyState.appendChild(desc);
      return;
    }

    // Has tasks
    tasksEmptyState.hidden = true;
    tasksTable.hidden = false;

    taskList.forEach((task) => {
      const tr = document.createElement("tr");
      const taskId = String(task.task_id || "");
      const severity = getEffectiveSeverity(task);

      tr.setAttribute("data-task-id", taskId);
      tr.setAttribute("data-severity", severity);
      tr.setAttribute("data-state", String(task.state || "unknown"));
      tr.setAttribute("data-outcome", String(task.outcome || ""));
      tr.setAttribute("data-cleanup", String(task.cleanup_state || "unknown"));
      tr.setAttribute("data-stop-confirmed", task.stop_confirmed ? "true" : "false");
      tr.setAttribute("tabindex", "0");

      if (taskId === currentSelectedTaskId) {
        tr.className = "is-selected";
      }

      // 1. Task ID Cell
      const idTd = document.createElement("td");
      const idSpan = document.createElement("span");
      idSpan.className = "mono-val";
      idSpan.textContent = taskId;
      idTd.appendChild(idSpan);
      tr.appendChild(idTd);

      // 2. State & Outcome Cell
      const statusTd = document.createElement("td");
      const statusWrap = document.createElement("div");
      statusWrap.className = "detail-badges-row";

      const stBadge = document.createElement("span");
      stBadge.className = "badge status-badge";
      stBadge.setAttribute("data-severity", severity);

      let sym = "[?]";
      if (severity === "success") sym = "[OK]";
      else if (severity === "warning") sym = "[!]";
      else if (severity === "error") sym = "[X]";
      else if (severity === "info") sym = "[▶]";
      else sym = "[·]";

      stBadge.textContent = sym + " " + (task.display_status_label || task.state || "unknown");
      statusWrap.appendChild(stBadge);

      if (task.outcome) {
        const outBadge = document.createElement("span");
        outBadge.className = "badge outcome-badge";
        outBadge.textContent = "outcome: " + task.outcome;
        statusWrap.appendChild(outBadge);
      }

      statusTd.appendChild(statusWrap);
      tr.appendChild(statusTd);

      // 3. Cleanup Cell
      const cleanupTd = document.createElement("td");
      const clBadge = document.createElement("span");
      clBadge.className = "badge cleanup-badge";

      const clSeverity = getCleanupSeverity(task.cleanup_state);
      clBadge.setAttribute("data-severity", clSeverity);

      let clSym = "[?]";
      if (clSeverity === "success") clSym = "[OK]";
      else if (clSeverity === "warning") clSym = "[!]";
      else if (clSeverity === "error") clSym = "[X]";

      clBadge.textContent = clSym + " " + (task.cleanup_label || task.cleanup_state || "unknown");
      cleanupTd.appendChild(clBadge);
      tr.appendChild(cleanupTd);

      // 4. Agent / Context Cell
      const agentTd = document.createElement("td");
      const agentDiv = document.createElement("div");
      agentDiv.textContent = task.agent_id || "default";
      const ctxDiv = document.createElement("div");
      ctxDiv.className = "text-muted mono-val";
      ctxDiv.textContent = task.context_id || "default";
      agentTd.appendChild(agentDiv);
      agentTd.appendChild(ctxDiv);
      tr.appendChild(agentTd);

      // 5. Budget Cell
      const budgetTd = document.createElement("td");
      const bInfo = formatBudgetDisplay(task.budget);
      const bSrc = document.createElement("div");
      bSrc.className = "text-muted";
      bSrc.textContent = bInfo.sourceLabel;
      const bTxt = document.createElement("div");
      bTxt.className = "mono-val";
      bTxt.textContent = bInfo.detailText;
      budgetTd.appendChild(bSrc);
      budgetTd.appendChild(bTxt);
      tr.appendChild(budgetTd);

      // 6. Created At Cell
      const createdTd = document.createElement("td");
      createdTd.className = "mono-val text-muted";
      createdTd.textContent = formatDateTime(task.created_at);
      tr.appendChild(createdTd);

      // Event Listeners for Interaction & Accessibility
      tr.addEventListener("click", () => {
        selectTask(task, true);
      });
      tr.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectTask(task, true);
        }
      });

      tasksTbody.appendChild(tr);
    });
  }

  function renderPagination(pagination) {
    if (!pagePrevBtn || !pageNextBtn || !paginationInfo) return;

    const offset = pagination && typeof pagination.offset === "number" ? pagination.offset : 0;
    const returned = pagination && typeof pagination.returned === "number" ? pagination.returned : 0;
    const totalFiltered =
      pagination && typeof pagination.total_filtered === "number" ? pagination.total_filtered : 0;
    const totalAll = pagination && typeof pagination.total_all === "number" ? pagination.total_all : 0;
    const hasMore = Boolean(pagination && pagination.has_more);

    pagePrevBtn.disabled = offset <= 0;
    pageNextBtn.disabled = !hasMore;

    if (totalFiltered === 0) {
      paginationInfo.textContent = "0 из 0 (всего в БД: " + totalAll + ")";
    } else {
      const from = offset + 1;
      const to = offset + returned;
      paginationInfo.textContent =
        from + "–" + to + " из " + totalFiltered + " (всего в БД: " + totalAll + ")";
    }
  }

  /* ==========================================================================
     Task Selection & Detail Rendering
     ========================================================================== */

  function selectTask(task, saveToStorage) {
    if (!task) return;
    currentSelectedTaskId = task.task_id;

    if (saveToStorage) {
      savePrefs();
    }

    if (taskDetailPanel) {
      taskDetailPanel.setAttribute("data-selected-task-id", task.task_id);
    }

    // Update row highlighting
    if (tasksTbody) {
      const rows = tasksTbody.querySelectorAll("tr");
      rows.forEach((r) => {
        if (r.getAttribute("data-task-id") === task.task_id) {
          r.className = "is-selected";
        } else {
          r.className = "";
        }
      });
    }

    if (detailPlaceholder) detailPlaceholder.hidden = true;
    if (detailContentArea) detailContentArea.hidden = false;

    // Populate Fields
    if (detailTaskId) detailTaskId.textContent = task.task_id;

    const severity = getEffectiveSeverity(task);
    if (detailStatusBadge) {
      detailStatusBadge.setAttribute("data-severity", severity);
      let sym = "[?]";
      if (severity === "success") sym = "[OK]";
      else if (severity === "warning") sym = "[!]";
      else if (severity === "error") sym = "[X]";
      else if (severity === "info") sym = "[▶]";
      detailStatusBadge.textContent =
        sym + " " + (task.display_status_label || task.state || "unknown");
    }

    if (detailCleanupBadge) {
      const clSev = getCleanupSeverity(task.cleanup_state);
      detailCleanupBadge.setAttribute("data-severity", clSev);
      let clSym = "[?]";
      if (clSev === "success") clSym = "[OK]";
      else if (clSev === "warning") clSym = "[!]";
      else if (clSev === "error") clSym = "[X]";
      detailCleanupBadge.textContent =
        clSym + " " + (task.cleanup_label || "Очистка: " + (task.cleanup_state || "unknown"));
    }

    if (detailState) detailState.textContent = task.state || "unknown";
    if (detailOutcome) detailOutcome.textContent = task.outcome || "не задан (none)";

    if (detailStopConfirmed) {
      detailStopConfirmed.textContent = task.stop_confirmed
        ? "[OK] Да (true — подтверждена)"
        : "[!] Нет (false — не подтверждена)";
    }

    if (detailCancelRequested) {
      detailCancelRequested.textContent = task.cancel_requested
        ? "[!] Запрошена отмена"
        : "Нет (не запрашивалась)";
    }

    // Budget
    if (detailBudget) {
      clearNode(detailBudget);
      const bInfo = formatBudgetDisplay(task.budget);
      const srcEl = document.createElement("div");
      srcEl.className = "text-muted";
      srcEl.textContent = "Источник: " + bInfo.sourceLabel;
      const detEl = document.createElement("div");
      detEl.className = "mono-val";
      detEl.textContent = bInfo.detailText;
      detailBudget.appendChild(srcEl);
      detailBudget.appendChild(detEl);
    }

    // Error cause with explicit truncation tag
    if (detailErrorCause) {
      clearNode(detailErrorCause);
      if (task.error_cause) {
        const p = document.createElement("div");
        p.className = "mono-val";
        p.textContent = task.error_cause;
        detailErrorCause.appendChild(p);

        if (task.error_cause_truncated) {
          const truncBadge = document.createElement("span");
          truncBadge.className = "badge trunc-badge";
          truncBadge.setAttribute("data-severity", "warning");
          truncBadge.textContent = "[!] Текст усечён до 4096 символов";
          detailErrorCause.appendChild(truncBadge);
        }
      } else {
        const p = document.createElement("div");
        p.className = "text-muted";
        p.textContent = "Ошибок не зафиксировано.";
        detailErrorCause.appendChild(p);
      }
    }

    // Artifact refs metadata
    if (detailArtifactRefs) {
      clearNode(detailArtifactRefs);
      const refs = task.artifact_refs;
      if (Array.isArray(refs) && refs.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "capabilities-list";
        refs.forEach((ref) => {
          const li = document.createElement("li");
          li.className = "capability-item";

          const name = document.createElement("strong");
          name.textContent = ref.name || "Артефакт";
          li.appendChild(name);

          if (ref.reference_label) {
            const lbl = document.createElement("span");
            lbl.className = "mono-val text-muted";
            lbl.textContent = " (" + ref.reference_label + ")";
            li.appendChild(lbl);
          }

          if (Array.isArray(ref.part_kinds) && ref.part_kinds.length > 0) {
            const kinds = document.createElement("div");
            kinds.className = "text-muted";
            kinds.textContent = "Типы: [" + ref.part_kinds.join(", ") + "]";
            li.appendChild(kinds);
          }

          if (ref.sha256) {
            const h = document.createElement("div");
            h.className = "mono-val text-muted";
            h.textContent = "SHA256: " + ref.sha256;
            li.appendChild(h);
          }

          if (ref.execution_evidence) {
            const ev = document.createElement("pre");
            ev.className = "event-payload";
            try {
              ev.textContent = JSON.stringify(ref.execution_evidence, null, 2);
            } catch (_) {
              ev.textContent = String(ref.execution_evidence);
            }
            li.appendChild(ev);
          }

          ul.appendChild(li);
        });
        detailArtifactRefs.appendChild(ul);

        const note = document.createElement("div");
        note.className = "field-hint";
        note.textContent = "Режим GUI-01: только метаданные артефактов (файловый браузер недоступен).";
        detailArtifactRefs.appendChild(note);
      } else {
        const emptyDiv = document.createElement("div");
        emptyDiv.className = "text-muted";
        emptyDiv.textContent = "Артефакты отсутствуют.";
        detailArtifactRefs.appendChild(emptyDiv);
      }
    }

    // Active tab updates
    if (activeDetailTab === "timeline") {
      loadEventsForSelectedTask(task.task_id, currentEventsTaskId !== task.task_id);
    } else {
      renderAttempts(task);
    }
  }

  async function fetchTaskDetail(taskId) {
    if (!taskId) return;
    try {
      const res = await fetch("/gui/api/tasks/" + encodeURIComponent(taskId));
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.task) {
        selectTask(data.task, false);
      }
    } catch (_) {
      // Ignore network errors on background detail fetch
    }
  }

  /* ==========================================================================
     Event Journal Tab Handling (Canonical Journal Cursor & Dedup)
     ========================================================================== */

  async function loadEventsForSelectedTask(taskId, reset) {
    if (!taskId) return;
    if (reset) {
      eventsGeneration++;
      if(eventsAbort) eventsAbort.abort();
      eventsInFlight = false;
      eventsDedupSet.clear();
      eventsNextCursor = 0;
      currentEventsTaskId = taskId;
      if (eventsList) clearNode(eventsList);
    }

    if (eventsInFlight) return;
    eventsInFlight = true;
    const generation = eventsGeneration;
    eventsAbort = new AbortController();

    try {
      const url =
        "/gui/api/events?after_id=" +
        eventsNextCursor +
        "&task_id=" +
        encodeURIComponent(taskId) +
        "&limit=100&provenance=" + encodeURIComponent(document.getElementById("event-provenance-filter").value) + "&producer=" + encodeURIComponent(document.getElementById("event-producer-filter").value) + "&kind=" + encodeURIComponent(document.getElementById("event-kind-filter").value);
      const res = await fetch(url, {signal: eventsAbort.signal});
      if(generation !== eventsGeneration) return;

      if (!res.ok) {
        if (eventsUnavailableMsg) {
          eventsUnavailableMsg.hidden = false;
          eventsUnavailableMsg.textContent = "Ошибка загрузки журнала событий: HTTP " + res.status;
        }
        if (eventsList) eventsList.hidden = true;
        if (eventsLoadMoreBtn) eventsLoadMoreBtn.hidden = true;
        return;
      }

      const data = await res.json();
      if(generation !== eventsGeneration) return;
      if(data.source_id) {
        const sourceId = String(data.source_id);
        const changed = eventsSourceId !== null && eventsSourceId !== sourceId;
        eventsSourceId = sourceId;
        if(changed) {
          // A cursor belongs to a DB incarnation, never to an arbitrary file path.
          eventsInFlight = false;
          return await loadEventsForSelectedTask(taskId, true);
        }
      }

      if (data.supported === false) {
        if (eventsUnavailableMsg) {
          eventsUnavailableMsg.hidden = false;
          eventsUnavailableMsg.textContent =
            data.reason ||
            "Не поддерживается этой версией ядра (degraded snapshot-only mode)";
        }
        if (eventsList) eventsList.hidden = true;
        if (eventsLoadMoreBtn) eventsLoadMoreBtn.hidden = true;
        return;
      }

      // Canonical event journal supported
      if (eventsUnavailableMsg) eventsUnavailableMsg.hidden = true;
      if (eventsList) eventsList.hidden = false;

      if (Array.isArray(data.events)) {
        data.events.forEach((ev) => {
          const seq = String(ev.seq ?? ev.sequence);
          const identity = String(ev.id ?? ev.event_id ?? seq);
          if (eventsDedupSet.has(identity)) {
            return; // deduplicate
          }
          eventsDedupSet.add(identity);

          const li = document.createElement("li");
          li.className = "event-item";
          li.setAttribute("data-event-seq", seq);
          li.setAttribute("data-event-id", identity);
          const provRaw = String(ev.provenance || "unknown");
          li.setAttribute("data-provenance", provRaw);

          // Event Header
          const header = document.createElement("div");
          header.className = "event-header";

          const seqBadge = document.createElement("span");
          seqBadge.className = "badge event-seq-badge";
          seqBadge.textContent = "#" + seq;
          header.appendChild(seqBadge);

          const provBadge = document.createElement("span");
          provBadge.className = "badge provenance-badge";
          provBadge.textContent = "[" + provRaw + "]";
          header.appendChild(provBadge);

          const kindBadge = document.createElement("span");
          kindBadge.className = "badge kind-badge";
          kindBadge.textContent = ev.kind || "event";
          header.appendChild(kindBadge);

          if (ev.created_at) {
            const timeSpan = document.createElement("span");
            timeSpan.className = "text-muted mono-val";
            timeSpan.textContent = formatDateTime(ev.created_at);
            header.appendChild(timeSpan);
          }

          li.appendChild(header);
          const correlation = document.createElement("p"); correlation.className = "event-correlation";
          correlation.textContent = ["producer=" + (ev.producer || "unknown"), "event_schema=" + (ev.schema_version ?? "unknown"), "task=" + (ev.task_id || "—"), "session=" + (ev.session_id || "—"), "turn=" + (ev.turn_id || "—"), "scope=" + JSON.stringify(ev.event_scope || null)].join(" | ");
          li.appendChild(correlation);

          // Event Payload
          if (ev.payload !== null && ev.payload !== undefined) {
            const pre = document.createElement("pre");
            pre.className = "event-payload";
            let payloadText = "";
            if (typeof ev.payload === "object") {
              try {
                payloadText = JSON.stringify(ev.payload, null, 2);
              } catch (_) {
                payloadText = String(ev.payload);
              }
            } else {
              payloadText = String(ev.payload);
            }
            pre.textContent = payloadText;
            li.appendChild(pre);
          }

          if (ev.payload_truncated) {
            const trunc = document.createElement("span");
            trunc.className = "badge trunc-badge";
            trunc.setAttribute("data-severity", "warning");
            trunc.textContent = "[Усечено]";
            li.appendChild(trunc);
          }

          eventsList.appendChild(li);
        });
      }

      if (data.next_after_id !== undefined || data.next_cursor !== undefined) {
        eventsNextCursor = String(data.next_after_id ?? data.next_cursor);
      }

      if (eventsLoadMoreBtn) {
        if (data.has_more) {
          eventsLoadMoreBtn.hidden = false;
          eventsLoadMoreBtn.disabled = false;
        } else {
          eventsLoadMoreBtn.hidden = true;
        }
      }
    } catch (_) {
      if(generation !== eventsGeneration) return;
      if (eventsUnavailableMsg) {
        eventsUnavailableMsg.hidden = false;
        eventsUnavailableMsg.textContent = "Сетевая ошибка при загрузке журнала событий.";
      }
    } finally {
      if(generation === eventsGeneration) eventsInFlight = false;
    }
  }

  function renderAttempts(task) {
    if (!attemptsContainer) return;
    clearNode(attemptsContainer);

    const attempts = task.attempts;
    if (!Array.isArray(attempts) || attempts.length === 0) {
      const emptyDiv = document.createElement("div");
      emptyDiv.className = "unavailable-notice";
      emptyDiv.textContent = "Попытки исполнения (attempts) для данной задачи не зафиксированы.";
      attemptsContainer.appendChild(emptyDiv);
      return;
    }

    attempts.forEach((att, idx) => {
      const card = document.createElement("div");
      card.className = "attempt-card";

      const title = document.createElement("strong");
      title.textContent = "Попытка #" + (idx + 1) + ": " + (att.nonce || "recorded-attempt");
      card.appendChild(title);

      const grid = document.createElement("div");
      grid.className = "detail-props-grid";

      function addRow(lbl, val) {
        const item = document.createElement("div");
        item.className = "detail-prop-item";
        const l = document.createElement("span");
        l.className = "detail-prop-label";
        l.textContent = lbl;
        const v = document.createElement("span");
        v.className = "detail-prop-value mono-val";
        v.textContent = val !== null && val !== undefined ? String(val) : "нет";
        item.appendChild(l);
        item.appendChild(v);
        grid.appendChild(item);
      }

      addRow("PID guardian:", att.guardian_pid);
      addRow("Job Name:", att.job_name);
      addRow("CLI Exit code:", att.cli_exit);
      addRow("Результат:", att.committed_outcome);
      addRow("Очистка:", att.cleanup_state);
      addRow("Начало:", formatDateTime(att.started_at));

      card.appendChild(grid);

      if (att.budget) {
        const bBox = document.createElement("div");
        bBox.className = "budget-display-box";
        const bInfo = formatBudgetDisplay(att.budget);
        bBox.textContent = "Бюджет: " + bInfo.sourceLabel + " (" + bInfo.detailText + ")";
        card.appendChild(bBox);
      }

      if (att.reason) {
        const rBox = document.createElement("div");
        rBox.className = "error-cause-box";
        rBox.textContent = "Причина: " + att.reason;
        if (att.reason_truncated) {
          const trBadge = document.createElement("span");
          trBadge.className = "badge trunc-badge";
          trBadge.setAttribute("data-severity", "warning");
          trBadge.textContent = "[Усечено]";
          rBox.appendChild(trBadge);
        }
        card.appendChild(rBox);
      }

      attemptsContainer.appendChild(card);
    });
  }

  /* ==========================================================================
     Single-Flight Polling & Late Snapshot Protection (G06 Contract)
     ========================================================================== */

  function applySnapshotPayload(snap) {
    if (!snap || typeof snap !== "object") return false;

    // Invariant: Reject late responses (sequence < lastAppliedSequence)
    if (typeof snap.sequence === "number" && snap.sequence < lastAppliedSequence) {
      rejectedSnapshotsCount++;
      if (rejectedSnapshotsBadge) {
        rejectedSnapshotsBadge.setAttribute(
          "data-rejected-snapshots",
          String(rejectedSnapshotsCount)
        );
        rejectedSnapshotsBadge.textContent = "Отклонено снимков: " + rejectedSnapshotsCount;
      }
      return false;
    }

    if (typeof snap.sequence === "number") {
      lastAppliedSequence = snap.sequence;
    }

    currentSnapshot = snap;
    connectionState = "online";

    updateConnectionBadge();
    updateFreshnessTimestamp(snap.observed_at);
    renderSourceBanner(snap.source, snap.warnings);
    renderCapabilities(snap.capabilities);
    renderProfiles(snap.profiles);
    renderSessions(snap.sessions);
    renderSupervisor(snap.supervisor);
    renderSummaryCounts(snap.summary_counts);
    renderTasksTable(snap.tasks, snap.pagination, snap.source);
    renderPagination(snap.pagination);

    // Re-highlight or fetch selected task
    if (currentSelectedTaskId) {
      const found = Array.isArray(snap.tasks)
        ? snap.tasks.find((t) => t.task_id === currentSelectedTaskId)
        : null;
      if (found) {
        selectTask(found, false);
      } else {
        fetchTaskDetail(currentSelectedTaskId);
      }
    }

    return true;
  }

  function setOfflineState(message) {
    connectionState = "offline";
    updateConnectionBadge();
    if (sourceStateBanner && sourceMessageText) {
      sourceStateBanner.setAttribute("data-source-status", "offline");
      sourceMessageText.textContent = message || "Связь с сервером наблюдения потеряна (backend недоступен).";
    }
  }

  async function refreshNow() {
    if (refreshInFlight) return;
    refreshInFlight = true;

    try {
      const filters = getFilterValues();
      const params = new URLSearchParams();
      if (filters.status) params.set("status", filters.status);
      if (filters.outcome) params.set("outcome", filters.outcome);
      if (filters.cleanup_state) params.set("cleanup_state", filters.cleanup_state);
      if (filters.agent) params.set("agent", filters.agent);
      if (filters.q) params.set("q", filters.q);

      const limitNum = parseInt(filters.limit, 10) || 100;
      params.set("limit", String(limitNum));
      params.set("offset", String(currentOffset));

      const res = await fetch("/gui/api/snapshot?" + params.toString());

      if (res.status === 401) {
        stopPolling();
        if (appShell) appShell.hidden = true;
        if (loginPanel) loginPanel.hidden = false;
        showLoginError("Сессия истекла. Пожалуйста, выполните вход с observer-токеном повторно.");
        return;
      }

      if (!res.ok) {
        setOfflineState("Ошибка сервера при получении снимка: HTTP " + res.status);
        return;
      }

      const snap = await res.json();
      applySnapshotPayload(snap);
      await Promise.all([refreshObserverSections(), refreshDrivers()]);
    } catch (_) {
      setOfflineState("Сетевая ошибка: потеряна связь с сервером наблюдения.");
    } finally {
      refreshInFlight = false;
    }
  }

  function startPolling() {
    stopPolling();
    pollTimerId = setInterval(() => {
      refreshNow();
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (pollTimerId !== null) {
      clearInterval(pollTimerId);
      pollTimerId = null;
    }
  }

  /* ==========================================================================
     Authentication Flow (Token Never Stored in Storage / URLs / Attributes)
     ========================================================================== */

  function showLoginError(msg) {
    if (!loginErrorBanner) return;
    loginErrorBanner.hidden = false;
    loginErrorBanner.textContent = msg;
  }

  function hideLoginError() {
    if (!loginErrorBanner) return;
    loginErrorBanner.hidden = true;
    loginErrorBanner.textContent = "";
  }

  async function handleLoginSubmit(e) {
    e.preventDefault();
    if (!tokenInput) return;

    const rawToken = tokenInput.value ? tokenInput.value.trim() : "";
    // INVARIANT: Immediately clear the password input field from memory
    tokenInput.value = "";

    if (!rawToken) {
      showLoginError("Пожалуйста, введите токен наблюдателя.");
      return;
    }

    hideLoginError();
    if (loginSubmitBtn) loginSubmitBtn.disabled = true;

    try {
      const operatorLogin = document.getElementById("operator-login-mode").checked;
      const res = await fetch(operatorLogin ? "/gui/operator/session" : "/gui/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rawToken }),
      });

      if (res.ok) {
        const data = await res.json();
        if (data && data.authenticated) {
          operatorRole = data.role === "operator";
          operatorCsrf = operatorRole ? data.csrf : null;
          await operatorAccess();
          if (loginPanel) loginPanel.hidden = true;
          if (appShell) appShell.hidden = false;

          const prefs = loadPrefs();
          if (prefs.filters) setFilterValues(prefs.filters);
          if (prefs.selectedTaskId) currentSelectedTaskId = prefs.selectedTaskId;

          startPolling();
          refreshNow();
        } else {
          showLoginError("Аутентификация не удалась (сессия не создана).");
        }
      } else {
        let errMsg = "Неверный токен наблюдателя";
        try {
          const errData = await res.json();
          if (errData && errData.message) errMsg = errData.message;
        } catch (_) {}
        showLoginError(errMsg);
      }
    } catch (_) {
      showLoginError("Сетевая ошибка: невозможно связаться с сервером наблюдения.");
    } finally {
      if (loginSubmitBtn) loginSubmitBtn.disabled = false;
    }
  }

  async function handleLogout() {
    stopPolling();
    try {
      await fetch(operatorRole ? "/gui/operator/logout" : "/gui/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Mesh-CSRF": operatorCsrf || "" },
        body: "{}",
      });
    } catch (_) {
      // Ignore errors on logout
    }
    operatorRole = false; operatorCsrf = null; operatorPending = null;
    document.getElementById("operator-panel").hidden = true;
    const driversOpActions = document.getElementById("drivers-operator-actions");
    if (driversOpActions) driversOpActions.hidden = true;

    if (appShell) appShell.hidden = true;
    if (loginPanel) loginPanel.hidden = false;
    hideLoginError();

    document.getElementById("core-observer-panels").hidden = true;
    eventsGeneration++; if(eventsAbort) eventsAbort.abort();
    eventsSourceId = null;
    currentEventsTaskId = null;
    eventsNextCursor = 0;
    eventsDedupSet.clear();

    connectionState = "connecting";
    updateConnectionBadge();
  }

  /* ==========================================================================
     Application Initialization
     ========================================================================== */

  function initApp() {
    // Cache DOM Elements
    loginPanel = document.getElementById("login-panel");
    loginForm = document.getElementById("login-form");
    tokenInput = document.getElementById("observer-token-input");
    loginSubmitBtn = document.getElementById("login-submit-btn");
    loginErrorBanner = document.getElementById("login-error-banner");

    appShell = document.getElementById("app-shell");
    connectionBadge = document.getElementById("connection-badge");
    rejectedSnapshotsBadge = document.getElementById("rejected-snapshots-badge");
    freshnessTimestamp = document.getElementById("freshness-timestamp");
    refreshBtn = document.getElementById("refresh-btn");
    logoutBtn = document.getElementById("logout-btn");

    sourceStateBanner = document.getElementById("source-state-banner");
    sourceMessageText = document.getElementById("source-message-text");
    sourceWarningsContainer = document.getElementById("source-warnings-container");

    capabilitiesList = document.getElementById("capabilities-list");
    profilesList = document.getElementById("profiles-list");
    sessionsPanel = document.getElementById("sessions-panel");
    sessionsUnavailableMsg = document.getElementById("sessions-unavailable-msg");
    sessionsList = document.getElementById("sessions-list");
    supervisorInfo = document.getElementById("supervisor-info");

    summaryCounts = document.getElementById("summary-counts");
    filterStatus = document.getElementById("filter-status");
    filterOutcome = document.getElementById("filter-outcome");
    filterCleanup = document.getElementById("filter-cleanup");
    filterAgent = document.getElementById("filter-agent");
    filterQuery = document.getElementById("filter-query");
    filterLimit = document.getElementById("filter-limit");
    filterApplyBtn = document.getElementById("filter-apply-btn");
    filterResetBtn = document.getElementById("filter-reset-btn");

    pagePrevBtn = document.getElementById("page-prev-btn");
    pageNextBtn = document.getElementById("page-next-btn");
    paginationInfo = document.getElementById("pagination-info");
    tasksEmptyState = document.getElementById("tasks-empty-state");
    tasksTable = document.getElementById("tasks-table");
    tasksTbody = document.getElementById("tasks-tbody");

    taskDetailPanel = document.getElementById("task-detail-panel");
    detailPlaceholder = document.getElementById("detail-empty-placeholder");
    detailContentArea = document.getElementById("detail-content-area");
    detailTaskId = document.getElementById("detail-task-id");
    detailStatusBadge = document.getElementById("detail-status-badge");
    detailCleanupBadge = document.getElementById("detail-cleanup-badge");
    detailState = document.getElementById("detail-state");
    detailOutcome = document.getElementById("detail-outcome");
    detailStopConfirmed = document.getElementById("detail-stop-confirmed");
    detailCancelRequested = document.getElementById("detail-cancel-requested");
    detailBudget = document.getElementById("detail-budget");
    detailErrorCause = document.getElementById("detail-error-cause");
    detailArtifactRefs = document.getElementById("detail-artifact-refs");

    tabBtnTimeline = document.getElementById("tab-btn-timeline");
    tabBtnOutput = document.getElementById("tab-btn-output");
    tabPanelTimeline = document.getElementById("tab-panel-timeline");
    tabPanelOutput = document.getElementById("tab-panel-output");
    eventsList = document.getElementById("events-list");
    eventsLoadMoreBtn = document.getElementById("events-load-more-btn");
    eventsUnavailableMsg = document.getElementById("events-unavailable-msg");
    attemptsContainer = document.getElementById("attempts-container");

    // Event Bindings
    const filtersForm = document.getElementById("filters-form");
    if (filtersForm) {
      filtersForm.addEventListener("submit", (e) => e.preventDefault());
    }
    if (loginForm) loginForm.addEventListener("submit", handleLoginSubmit);
    if (logoutBtn) logoutBtn.addEventListener("click", handleLogout);
    if (refreshBtn) refreshBtn.addEventListener("click", () => refreshNow());

    if (filterApplyBtn) {
      filterApplyBtn.addEventListener("click", () => {
        currentOffset = 0;
        savePrefs();
        refreshNow();
      });
    }

    if (filterResetBtn) {
      filterResetBtn.addEventListener("click", () => {
        if (filterStatus) filterStatus.value = "";
        if (filterOutcome) filterOutcome.value = "";
        if (filterCleanup) filterCleanup.value = "";
        if (filterAgent) filterAgent.value = "";
        if (filterQuery) filterQuery.value = "";
        if (filterLimit) filterLimit.value = "100";
        currentOffset = 0;
        savePrefs();
        refreshNow();
      });
    }

    if (pagePrevBtn) {
      pagePrevBtn.addEventListener("click", () => {
        const limitVal = parseInt(filterLimit ? filterLimit.value : "100", 10) || 100;
        currentOffset = Math.max(0, currentOffset - limitVal);
        refreshNow();
      });
    }

    if (pageNextBtn) {
      pageNextBtn.addEventListener("click", () => {
        const limitVal = parseInt(filterLimit ? filterLimit.value : "100", 10) || 100;
        currentOffset += limitVal;
        refreshNow();
      });
    }

    if (tabBtnTimeline && tabBtnOutput) {
      tabBtnTimeline.addEventListener("click", () => {
        activeDetailTab = "timeline";
        tabBtnTimeline.className = "tab-btn is-active";
        tabBtnTimeline.setAttribute("aria-selected", "true");
        tabBtnOutput.className = "tab-btn";
        tabBtnOutput.setAttribute("aria-selected", "false");
        if (tabPanelTimeline) tabPanelTimeline.hidden = false;
        if (tabPanelOutput) tabPanelOutput.hidden = true;
        if (currentSelectedTaskId) {
          loadEventsForSelectedTask(
            currentSelectedTaskId,
            currentEventsTaskId !== currentSelectedTaskId
          );
        }
      });

      tabBtnOutput.addEventListener("click", () => {
        activeDetailTab = "output";
        tabBtnOutput.className = "tab-btn is-active";
        tabBtnOutput.setAttribute("aria-selected", "true");
        tabBtnTimeline.className = "tab-btn";
        tabBtnTimeline.setAttribute("aria-selected", "false");
        if (tabPanelOutput) tabPanelOutput.hidden = false;
        if (tabPanelTimeline) tabPanelTimeline.hidden = true;

        if (currentSelectedTaskId && currentSnapshot && Array.isArray(currentSnapshot.tasks)) {
          const t = currentSnapshot.tasks.find((item) => item.task_id === currentSelectedTaskId);
          if (t) renderAttempts(t);
        }
      });
    }

    if (eventsLoadMoreBtn) {
      eventsLoadMoreBtn.addEventListener("click", () => {
        if (currentSelectedTaskId) {
          loadEventsForSelectedTask(currentSelectedTaskId, false);
        }
      });
    }

    observerInit();
    operatorInit();

    // Startup Session Check
    checkInitialSession();
  }

  async function checkInitialSession() {
    try {
      const res = await fetch("/gui/session/status");
      if (res.ok) {
        const status = await res.json();
        if (status && status.authenticated) {
          operatorRole = status.role === "operator";
          operatorCsrf = operatorRole ? status.csrf : null;
          await operatorAccess();
          if (loginPanel) loginPanel.hidden = true;
          if (appShell) appShell.hidden = false;

          const prefs = loadPrefs();
          if (prefs.filters) setFilterValues(prefs.filters);
          if (prefs.selectedTaskId) currentSelectedTaskId = prefs.selectedTaskId;

          startPolling();
          refreshNow();
          return;
        }
      }
    } catch (_) {
      // Backend not yet reachable or server down
    }

    // Unauthenticated initial state
    if (appShell) appShell.hidden = true;
    if (loginPanel) loginPanel.hidden = false;
  }


  const observerSpecs = [
    ["permissions", "Разрешения", "/gui/api/permissions?limit=100", ["permission_id", "operation", "status", "observed_expired", "expires_at", "options", "selected_option_id"]],
    ["board", "Доска сообщений", "/gui/api/board?limit=100", ["channel", "sender", "summary", "artifact_path", "tags"]],
    ["forum", "Форум", "/gui/api/forum?limit=100", ["project", "topic", "author", "kind", "text"]],
    ["stagekits", "StageKit Стадии", "/gui/api/stage-kits?limit=50", ["agent_id", "task_id", "kit", "rev", "assigned_by"]],
    ["worktrees", "Worktrees Diff", "/gui/api/worktrees", ["name", "status", "diff_stat"]],
    ["leases", "Блокировки файлов", "/gui/api/leases?limit=100", ["raw_path", "owner_label", "fencing_token", "is_expired", "lease_until"]],
    ["memory", "Память", "/gui/api/memory/summary?limit=100", ["scope", "key", "revision", "verification_status", "is_expired", "content"]],
    ["pool", "Опубликованный пул", "/gui/api/pool", ["profile_id", "state", "queue_size", "current_task_id", "current_turn_id"]],
    ["inbox", "Входящие", "/gui/api/inbox?limit=100", ["channel", "recipient", "summary", "status"]]
  ];
  function renderLiveKanban(boardData) {
    const statusEl = document.getElementById("live-board-status");
    const buckets = {
      "desktop:author": document.getElementById("board-col-desktop"),
      "cli:verify": document.getElementById("board-col-cli"),
      "worktree:wave": document.getElementById("board-col-wave"),
      "user:directives": document.getElementById("board-col-user"),
    };
    if (!statusEl || !buckets["desktop:author"]) return;
    Object.values(buckets).forEach((el) => clearNode(el));
    const items = Array.isArray(boardData && boardData.items) ? boardData.items : [];
    statusEl.textContent = "сообщений: " + items.length;
    items.slice(0, 60).forEach((item) => {
      const ch = String(item.channel || "worktree:wave");
      const target = buckets[ch] || buckets["worktree:wave"];
      const card = document.createElement("div");
      card.className = "driver-card board-card";
      const meta = document.createElement("div");
      meta.className = "text-muted mono-val";
      meta.textContent = "[" + String(item.sender || "?") + "] #" + String(item.seq || "");
      const body = document.createElement("div");
      body.textContent = String(item.summary || "");
      card.appendChild(meta);
      card.appendChild(body);
      target.appendChild(card);
    });
  }
  async function refreshLiveBoard() {
    try {
      const response = await fetch("/gui/api/board?limit=100");
      if (response.ok) {
        renderLiveKanban(await response.json());
      }
    } catch (_) {}
  }
  let observerBusy = false;
  function observerInit() {
    const tabs = document.getElementById("observer-tabs");
    const sections = document.getElementById("observer-sections");
    observerSpecs.forEach(([id, title]) => {
      const button = document.createElement("button"); button.type = "button"; button.textContent = title;
      button.id = "observer-tab-" + id;
      const section = document.createElement("section"); section.id = "observer-panel-" + id; section.hidden = id !== "permissions";
      const heading = document.createElement("h3"); heading.textContent = title; section.appendChild(heading);
      const status = document.createElement("p"); status.className = "observer-status"; status.textContent = "Нет наблюдения"; section.appendChild(status);
      const rows = document.createElement("div"); rows.className = "observer-rows"; section.appendChild(rows);
      button.addEventListener("click", () => observerSpecs.forEach(([other]) => {document.getElementById("observer-panel-" + other).hidden = other !== id;}));
      tabs.appendChild(button); sections.appendChild(section);
    });
    document.getElementById("event-filter-apply").addEventListener("click", () => {if(currentSelectedTaskId) loadEventsForSelectedTask(currentSelectedTaskId, true);});
    setInterval(() => document.querySelectorAll("[data-permission-expires]").forEach(el => {
      const seconds = Math.ceil(Number(el.dataset.permissionExpires) - Date.now()/1000);
      el.textContent = seconds > 0 ? "До истечения: " + seconds + " с" : "Истекло (наблюдение, без решения)";
    }), 1000);
  }
  async function refreshObserverSections() {
    if (observerBusy) return; observerBusy = true;
    document.getElementById("core-observer-panels").hidden = false;
    try { await Promise.all(observerSpecs.map(async ([id, title, endpoint, fields]) => {
      const panel = document.getElementById("observer-panel-" + id);
      const status = panel.querySelector(".observer-status"); const rows = panel.querySelector(".observer-rows");
      try {
        const response = await fetch(endpoint); if (!response.ok) throw new Error("HTTP " + response.status);
        const data = await response.json(); panel.dataset.availability = data.availability || "unknown";
        status.textContent = (data.availability || "unknown") + (data.reason ? ": " + data.reason : "");
        if(id === "memory" && data.supported) status.textContent += " | Всего: " + data.total_rows + ", активных: " + data.active_count + ", проверенных: " + data.verified_count + ", истёкших: " + data.expired_count + " | " + data.revision_note;
        if(id === "pool" && data.instance_id) status.textContent += " | " + data.instance_id + " | epoch=" + data.owner_epoch + " | publication=" + data.publication_sequence;
        clearNode(rows);
        (data.items || data.slots || data.posts || data.assignments || data.worktrees || []).forEach(item => {
          const card = document.createElement("article"); card.className = "observer-card";
          fields.forEach(field => { const value=item[field]; if(value === undefined || value === null) return;
            const line=document.createElement("p"); const label=document.createElement("strong"); label.textContent=field + ": "; line.appendChild(label);
            line.appendChild(document.createTextNode(typeof value === "object" ? JSON.stringify(value) : String(value))); card.appendChild(line);
          });
          if(id === "permissions" && item.status === "pending" && item.expires_at) {const ttl=document.createElement("p"); ttl.dataset.permissionExpires=String(item.expires_at); ttl.textContent="До истечения: " + Math.max(0,Math.ceil(item.expires_at-Date.now()/1000)) + " с"; card.appendChild(ttl);}
          rows.appendChild(card);
        });
        if (id === "board") renderLiveKanban(data);
      } catch(error) {panel.dataset.availability="error"; status.textContent="Ошибка чтения: " + error.message; clearNode(rows);}
    })); } finally {observerBusy=false;}
  }

  function renderDrivers(data) {
    const summaryEl = document.getElementById("drivers-status-summary");
    const listEl = document.getElementById("drivers-list");
    if (!summaryEl || !listEl) return;
    clearNode(summaryEl);
    clearNode(listEl);

    if (!data || typeof data !== "object" || data.supported === false || data.error) {
      const notice = document.createElement("div");
      notice.className = "unavailable-notice";
      notice.textContent =
        (data && (data.message || data.reason)) ||
        "Данные о драйверах CLI и протоколах временно недоступны.";
      summaryEl.appendChild(notice);
      return;
    }

    const addBadge = (text, severity) => {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.setAttribute("data-severity", severity);
      badge.textContent = text;
      summaryEl.appendChild(badge);
    };

    addBadge(
      data.has_override ? "Override: активен" : "Override: базовый",
      data.has_override ? "info" : "neutral"
    );
    addBadge(
      data.has_staged ? "Staged: ожидает применения" : "Staged: нет",
      data.has_staged ? "warning" : "neutral"
    );
    addBadge(
      data.has_rollback ? "Rollback: доступен" : "Rollback: нет",
      data.has_rollback ? "info" : "neutral"
    );

    const a2a = Array.isArray(data.supported_a2a_versions) ? data.supported_a2a_versions.join(", ") : "";
    const acp = Array.isArray(data.supported_acp_versions) ? data.supported_acp_versions.join(", ") : "";
    if (a2a || acp) {
      addBadge("A2A: [" + (a2a || "-") + "] | ACP: [" + (acp || "-") + "]", "neutral");
    }

    const scan = data.last_scan && typeof data.last_scan === "object" ? data.last_scan : null;
    if (scan) {
      const cls = String(scan.classification || scan.status || scan.overall_status || "unknown");
      const norm = cls.toLowerCase();
      let sev = "info";
      if (norm.includes("break") || norm.includes("fail") || norm.includes("error")) {
        sev = "error";
      } else if (
        norm === "compatible" ||
        norm === "ok" ||
        norm === "clean" ||
        norm === "unchanged" ||
        norm === "up_to_date"
      ) {
        sev = "success";
      } else if (
        norm.includes("new_feature") ||
        norm.includes("update") ||
        norm.includes("warn") ||
        norm === "missing"
      ) {
        sev = "warning";
      }
      addBadge("Последний скан: " + cls, sev);
    } else {
      addBadge("Последний скан: не выполнялся", "neutral");
    }

    const versions =
      data.effective_cli_versions && typeof data.effective_cli_versions === "object"
        ? data.effective_cli_versions
        : {};
    const entries = Object.entries(versions);
    if (entries.length === 0) {
      const emptyNotice = document.createElement("div");
      emptyNotice.className = "unavailable-notice";
      emptyNotice.textContent = "Профили CLI-драйверов не настроены.";
      listEl.appendChild(emptyNotice);
      return;
    }

    const scanCliMap =
      (scan && (scan.cli || scan.cli_results || scan.clis || scan.drivers)) || {};
    entries.forEach(([cliId, ver]) => {
      const card = document.createElement("div");
      card.className = "driver-card";
      card.setAttribute("data-driver-id", String(cliId));

      const title = document.createElement("span");
      title.className = "mono-val driver-name";
      title.textContent = String(cliId);
      card.appendChild(title);

      const verBadge = document.createElement("span");
      verBadge.className = "badge";
      verBadge.setAttribute("data-severity", ver ? "info" : "neutral");
      verBadge.textContent = ver ? "v" + String(ver) : "unknown";
      card.appendChild(verBadge);

      const cliScan = scanCliMap && typeof scanCliMap === "object" ? scanCliMap[cliId] : null;
      if (cliScan && typeof cliScan === "object") {
        const cliCls = cliScan.classification || cliScan.status || cliScan.version || cliScan.detected_version;
        if (cliCls) {
          const scanNote = document.createElement("span");
          scanNote.className = "text-muted mono-val";
          scanNote.textContent = String(cliCls);
          card.appendChild(scanNote);
        }
      }

      listEl.appendChild(card);
    });
  }

  async function refreshDrivers() {
    const panel = document.getElementById("drivers-panel");
    if (!panel) return;
    try {
      const response = await fetch("/gui/api/drivers");
      if (!response.ok) {
        renderDrivers({ supported: false, message: "Драйверы недоступны (HTTP " + response.status + ")" });
        return;
      }
      const data = await response.json();
      renderDrivers(data);
    } catch (_) {
      renderDrivers({ supported: false, message: "Не удалось загрузить статус драйверов." });
    }
  }

  // Safe Export for Automation & Deterministic Browser Testing
  let operatorRole = false;
  let operatorCsrf = null;
  let operatorPending = null;
  let operatorPermissions = [];

  async function operatorAccess() {
    const response = await fetch("/gui/operator/status");
    if (!response.ok) return;
    const status = await response.json();
    document.getElementById("operator-login-choice").hidden = !status.enabled;
    document.getElementById("operator-panel").hidden = !status.authenticated;
    const driversOpActions = document.getElementById("drivers-operator-actions");
    if (driversOpActions) driversOpActions.hidden = !status.authenticated;
    if (!status.authenticated) return;
    operatorRole = true; operatorCsrf = status.csrf;
    const profiles = document.getElementById("operator-profile"); clearNode(profiles);
    (status.profiles || []).forEach((id) => {
      const option = document.createElement("option"); option.value = id; option.textContent = id; profiles.appendChild(option);
    });
    const notice = document.getElementById("inspector-mode-notice");
    if (notice) notice.textContent = "[GUI-02] Роль operator: команды требуют отдельной подготовки и подтверждения. Наблюдение остаётся read-only.";
    await operatorLoadPermissions();
  }

  async function operatorLoadPermissions() {
    if (!operatorRole) return;
    const response = await fetch("/gui/api/permissions?limit=100&pending_only=true");
    if (!response.ok) return;
    const data = await response.json();
    operatorPermissions = (data.items || []).filter((item) => item.status === "pending" && !item.observed_expired);
    const select = document.getElementById("operator-permission"); clearNode(select);
    operatorPermissions.forEach((item) => {
      const option = document.createElement("option"); option.value = item.permission_id;
      option.textContent = item.operation + " | " + item.permission_id; select.appendChild(option);
    });
    operatorPermissionOptions();
  }

  function operatorPermissionOptions() {
    const id = document.getElementById("operator-permission").value;
    const item = operatorPermissions.find((entry) => entry.permission_id === id);
    const select = document.getElementById("operator-option"); clearNode(select);
    ((item && item.options) || []).filter((option) => ["allow_once", "reject_once"].includes(option.kind)).forEach((entry) => {
      const option = document.createElement("option"); option.value = entry.optionId; option.textContent = entry.kind + " | " + entry.optionId;
      select.appendChild(option);
    });
  }

  async function operatorPost(path, body) {
    const response = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json", "X-Mesh-CSRF": operatorCsrf || ""}, body: JSON.stringify(body)});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Операция отклонена");
    return result;
  }

  async function operatorPrepare(action, payload) {
    if (!operatorRole) return;
    operatorPending = null;
    document.getElementById("operator-confirm").disabled = true;
    const body = {request_id: crypto.randomUUID(), action, payload};
    try {
      const result = await operatorPost("/gui/operator/prepare", body);
      operatorPending = {...body, confirmation: result.confirmation};
      document.getElementById("operator-preview").textContent = JSON.stringify({action, payload: result.preview, expires_in_s: result.expires_in_s}, null, 2);
      document.getElementById("operator-confirm").disabled = false;
      document.getElementById("operator-result").textContent = "Проверьте команду и срок. Затем подтвердите её отдельно.";
    } catch (error) {
      document.getElementById("operator-result").textContent = error.message;
    }
  }

  function operatorInit() {
    operatorAccess().catch(() => {});
    document.getElementById("operator-start").addEventListener("click", () => operatorPrepare("start", {
      profile_id: document.getElementById("operator-profile").value,
      prompt: document.getElementById("operator-prompt").value,
      budget_s: Number(document.getElementById("operator-budget").value)
    }));
    document.getElementById("operator-cancel").addEventListener("click", () => operatorPrepare("cancel", {task_id: currentSelectedTaskId}));
    document.getElementById("operator-resolve").addEventListener("click", () => operatorPrepare("resolve_permission", {
      permission_id: document.getElementById("operator-permission").value,
      option_id: document.getElementById("operator-option").value
    }));
    const boardPostBtn = document.getElementById("operator-board-post");
    if (boardPostBtn) {
      boardPostBtn.addEventListener("click", () => operatorPrepare("board_post", {
        channel: (document.getElementById("operator-board-channel").value || "user:directives").trim(),
        summary: document.getElementById("operator-board-summary").value,
      }));
    }
    const driversScanBtn = document.getElementById("drivers-scan-btn");
    if (driversScanBtn) {
      driversScanBtn.addEventListener("click", () => operatorPrepare("drivers_scan", {}));
    }
    const driversApplyBtn = document.getElementById("drivers-apply-btn");
    if (driversApplyBtn) {
      driversApplyBtn.addEventListener("click", () => operatorPrepare("drivers_apply", {}));
    }
    const driversRollbackBtn = document.getElementById("drivers-rollback-btn");
    if (driversRollbackBtn) {
      driversRollbackBtn.addEventListener("click", () => operatorPrepare("drivers_rollback", {}));
    }
    document.getElementById("operator-permissions-refresh").addEventListener("click", () => operatorLoadPermissions().catch(() => {}));
    document.getElementById("operator-permission").addEventListener("change", operatorPermissionOptions);
    document.getElementById("operator-confirm").addEventListener("click", async () => {
      const body = operatorPending; operatorPending = null;
      document.getElementById("operator-confirm").disabled = true;
      if (!body || !operatorRole) return;
      try {
        const result = await operatorPost("/gui/operator/commit", body);
        document.getElementById("operator-result").textContent = JSON.stringify(result);
        await refreshNow(); await operatorLoadPermissions();
      } catch (error) {
        document.getElementById("operator-result").textContent = error.message;
      }
    });
  }

  window.__meshGuiApp = {
    applySnapshotPayload,
    refreshNow,
    loadEventsForSelectedTask,
    getDiagnostics: () => ({
      lastAppliedSequence,
      rejectedSnapshotsCount,
      connectionState,
    }),
  };

  // Run initialization when DOM is ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initApp);
  } else {
    initApp();
  }
})();

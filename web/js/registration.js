/* AI Registration Center (#page-registration) */
(() => {
  "use strict";

  const regState = {
    tab: "tasks",
    resTab: "emails",
    tasks: [],
    attempts: [],
    takeovers: [],
    emails: [],
    phones: [],
    personas: [],
    templates: [],
    pollTimer: null,
    badgeTimer: null,
    loading: false,
  };

  if (typeof window.loadProfiles !== "function") {
    window.loadProfiles = async function loadProfiles() {
      if (typeof refresh === "function") {
        await refresh({ silent: true });
      } else {
        const res = await api("/profiles?page=1&page_size=200");
        state.profiles = Array.isArray(res?.items) ? res.items : [];
      }
      return state.profiles;
    };
  }

  const TASK_STATUS_LABEL = {
    queued: "排队中",
    running: "运行中",
    paused: "已暂停",
    completed: "已完成",
    cancelled: "已取消",
    failed: "失败",
  };

  const TASK_STATUS_CLASS = {
    queued: "is-warn",
    running: "is-accent",
    paused: "is-warn",
    completed: "is-ok",
    cancelled: "",
    failed: "is-err",
  };

  const RES_STATUS_LABEL = {
    available: "可用",
    leased: "已租用",
    consumed: "已使用",
    disabled: "已停用",
    cooldown: "冷却中",
  };

  const RES_STATUS_CLASS = {
    available: "is-ok",
    leased: "is-accent",
    consumed: "",
    disabled: "is-err",
    cooldown: "is-warn",
  };

  const TAKEOVER_STATUS_LABEL = {
    pending: "待处理",
    resumed: "已交还 AI",
    abandoned: "已放弃",
    timeout: "已超时",
  };

  const TAKEOVER_STATUS_CLASS = {
    pending: "is-warn",
    resumed: "is-ok",
    abandoned: "is-err",
    timeout: "is-err",
  };

  const ATTEMPT_STATUS_LABEL = {
    queued: "排队中",
    preflight: "预检中",
    running: "执行中",
    awaiting_takeover: "等待人工接管",
    completed: "成功",
    succeeded: "成功",
    failed: "失败",
    cancelled: "已取消",
    abandoned: "已放弃",
  };

  const ATTEMPT_STATUS_CLASS = {
    queued: "is-warn",
    preflight: "is-accent",
    running: "is-accent",
    awaiting_takeover: "is-warn",
    completed: "is-ok",
    succeeded: "is-ok",
    failed: "is-err",
    cancelled: "",
    abandoned: "is-err",
  };

  const PROVIDER_LABEL = {
    imap: "IMAP",
    microsoft_graph: "Graph OAuth",
    webmail_profile: "Webmail 窗口",
    webhook: "Webhook",
    custom_api: "HTTP API",
    twilio: "Twilio",
    plugin: "扩展插件",
  };

  const VERTICAL_LABEL = {
    ai: "AI 服务",
    ai_services: "AI 服务",
    social: "社媒与内容",
    social_content: "社媒与内容",
    ecommerce: "电商与支付",
    ecommerce_payment: "电商与支付",
    custom: "通用自定义",
  };

  function _badge(text, cls = "") {
    return `<span class="reg-badge${cls ? " " + cls : ""}">${esc(text)}</span>`;
  }

  function _updateTakeoverBadges() {
    const pendingCnt = regState.takeovers.filter((t) => String(t.status || "").toLowerCase() === "pending").length;
    if (typeof setNavBadge === "function") {
      setNavBadge("navRegTakeover", pendingCnt);
    } else if ($("navRegTakeover")) {
      $("navRegTakeover").textContent = String(pendingCnt);
      $("navRegTakeover").hidden = pendingCnt <= 0;
    }
    const tabBadge = $("regTakeoverTabBadge");
    if (tabBadge) {
      tabBadge.textContent = String(pendingCnt);
      tabBadge.hidden = pendingCnt <= 0;
    }
  }

  function _renderKpis() {
    const runningTasks = regState.tasks.filter((t) => t.status === "running").length;
    const pendingTakeovers = regState.takeovers.filter((t) => t.status === "pending").length;
    const availEmails = regState.emails.filter((e) => e.status === "available").length;
    const availPhones = regState.phones.filter((p) => p.status === "available").length;
    const availPersonas = regState.personas.filter((p) => !p.status || p.status === "available").length;
    const okAttempts = regState.attempts.filter((a) => a.status === "completed" || a.status === "succeeded").length;

    if ($("regKpiTasks")) $("regKpiTasks").textContent = String(regState.tasks.length);
    if ($("regKpiTasksSub")) $("regKpiTasksSub").textContent = `${runningTasks} 运行中`;
    if ($("regKpiTakeovers")) $("regKpiTakeovers").textContent = String(pendingTakeovers);
    if ($("regKpiTakeoversSub")) $("regKpiTakeoversSub").textContent = pendingTakeovers ? "请及时处理验证" : "Live View 队列";
    if ($("regKpiResources")) $("regKpiResources").textContent = String(availEmails + availPhones + availPersonas);
    if ($("regKpiResourcesSub")) $("regKpiResourcesSub").textContent = `${availEmails} 邮箱 · ${availPhones} 号码`;
    if ($("regKpiSuccess")) $("regKpiSuccess").textContent = String(okAttempts);
    if ($("regKpiSuccessSub")) $("regKpiSuccessSub").textContent = `共 ${regState.attempts.length} 次尝试`;

    if ($("regEmailsBadge")) $("regEmailsBadge").textContent = String(regState.emails.length);
    if ($("regPhonesBadge")) $("regPhonesBadge").textContent = String(regState.phones.length);
    if ($("regPersonasBadge")) $("regPersonasBadge").textContent = String(regState.personas.length);
    if ($("regAttemptsBadge")) $("regAttemptsBadge").textContent = String(regState.attempts.length);
  }

  function _renderTasks() {
    const tbody = $("regTasksRows");
    const empty = $("regTasksEmpty");
    if (!tbody) return;
    const q = ($("regTaskSearch")?.value || "").trim().toLowerCase();
    const stFilter = $("regTaskStatusFilter")?.value || "all";
    const filtered = regState.tasks.filter((t) => {
      if (stFilter !== "all" && t.status !== stFilter) return false;
      if (q) {
        const hay = `${t.name || ""} ${t.platform || ""} ${t.template_key || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    if ($("regTasksCount")) $("regTasksCount").textContent = `共 ${filtered.length} 条`;
    if (empty) empty.hidden = filtered.length > 0;
    tbody.innerHTML = filtered.map((t) => {
      const target = Number(t.target_count || 0);
      const ok = Number(t.succeeded_count || 0);
      const fail = Number(t.failed_count || 0);
      const st = String(t.status || "queued");
      const actions = [];
      if (st === "running" || st === "queued") {
        actions.push(`<button type="button" class="btn small" data-reg-task-act="pause" data-reg-task-id="${esc(t.id)}">暂停</button>`);
        actions.push(`<button type="button" class="btn small danger" data-reg-task-act="cancel" data-reg-task-id="${esc(t.id)}">取消</button>`);
      } else if (st === "paused") {
        actions.push(`<button type="button" class="btn small primary" data-reg-task-act="resume" data-reg-task-id="${esc(t.id)}">继续</button>`);
        actions.push(`<button type="button" class="btn small danger" data-reg-task-act="cancel" data-reg-task-id="${esc(t.id)}">取消</button>`);
      }
      return `<tr data-reg-task-row="${esc(t.id)}">
        <td>
          <strong>${esc(t.name || t.id)}</strong>
          <div class="reg-sub mono">${esc(t.id)}</div>
        </td>
        <td>
          <span class="mono">${esc(t.platform || "—")}</span>
          <div class="reg-sub mono">${esc(t.template_key || "default")}</div>
        </td>
        <td>
          <strong>${ok} / ${target}</strong>
          <div class="reg-sub">失败 ${fail}</div>
        </td>
        <td>
          <span>并发 ${Number(t.max_concurrency || 1)} 窗</span>
          <div class="reg-sub">${t.auto_retry_clean_ip ? "自动换干净 IP 重试" : "不自动重试"} · 超时 ${Number(t.takeover_timeout_sec || 300)}s</div>
        </td>
        <td>${_badge(TASK_STATUS_LABEL[st] || st, TASK_STATUS_CLASS[st] || "")}</td>
        <td><div class="reg-actions-inline">${actions.join("") || '<span class="muted">—</span>'}</div></td>
      </tr>`;
    }).join("");
  }

  function _renderAttempts() {
    const tbody = $("regAttemptsRows");
    const empty = $("regAttemptsEmpty");
    if (!tbody) return;
    const taskMap = new Map(regState.tasks.map((t) => [t.id, t]));
    const list = regState.attempts.slice(0, 50);
    if (empty) empty.hidden = list.length > 0;
    tbody.innerHTML = list.map((a) => {
      const st = String(a.status || "running");
      const plat = a.platform || taskMap.get(a.task_id)?.platform || "—";
      const openBtn = a.profile_id
        ? `<button type="button" class="btn small" data-reg-takeover-open="${esc(a.profile_id)}">Live View</button>`
        : '<span class="muted">—</span>';
      return `<tr>
        <td>
          <span class="mono">${esc(a.id)}</span>
          <div class="reg-sub mono">${esc(a.profile_id || "未创建窗口")}</div>
        </td>
        <td class="mono">${esc(plat)}</td>
        <td class="mono">${esc(a.exit_ip || "未解析")}</td>
        <td>
          ${_badge(ATTEMPT_STATUS_LABEL[st] || st, ATTEMPT_STATUS_CLASS[st] || "")}
          ${a.current_step ? `<div class="reg-sub mono">${esc(a.current_step)}</div>` : ""}
        </td>
        <td>
          <span class="mono">${esc(a.attribution_code || "—")}</span>
          ${a.error_message ? `<div class="reg-sub">${esc(a.error_message)}</div>` : ""}
        </td>
        <td>${openBtn}</td>
      </tr>`;
    }).join("");
  }

  function _renderTakeovers() {
    const container = $("regTakeoversList");
    const empty = $("regTakeoversEmpty");
    if (!container) return;
    const filter = $("regTakeoverFilter")?.value || "pending";
    const items = regState.takeovers.filter((item) => filter === "all" || item.status === "pending");
    if (empty) empty.hidden = items.length > 0;
    container.innerHTML = items.map((item) => {
      const st = String(item.status || "pending");
      const isPending = st === "pending";
      const challenge = item.challenge_kind || "人机验证";
      return `<article class="reg-takeover-item" data-reg-takeover-id="${esc(item.id)}">
        <div class="reg-takeover-main">
          <div class="reg-takeover-title">
            <span class="mono">${esc(item.platform || "unknown")}</span>
            ${_badge(challenge, "is-warn")}
            ${_badge(TAKEOVER_STATUS_LABEL[st] || st, TAKEOVER_STATUS_CLASS[st] || "")}
          </div>
          <div class="reg-takeover-reason">${esc(item.reason || "检测到人机验证或风控拦截，请通过 Live View 手动处理")}</div>
          <div class="reg-takeover-meta">
            <span>窗口: <code class="mono">${esc(item.profile_id || "—")}</code></span>
            <span>出口 IP: <code class="mono">${esc(item.exit_ip || "—")}</code></span>
            ${item.expires_at ? `<span>截止: ${esc(fmtTime(item.expires_at))}</span>` : ""}
            ${item.created_at ? `<span>触发: ${esc(relTime(item.created_at))}</span>` : ""}
          </div>
        </div>
        <div class="reg-takeover-actions">
          <button type="button" class="btn small primary" data-reg-takeover-open="${esc(item.profile_id || "")}" ${item.profile_id ? "" : "disabled"}>接管窗口</button>
          <button type="button" class="btn small" data-reg-takeover-resume="${esc(item.id)}" ${isPending ? "" : "disabled"}>交还 AI 继续</button>
          <button type="button" class="btn small danger" data-reg-takeover-abandon="${esc(item.id)}" ${isPending ? "" : "disabled"}>放弃并换 IP 重试</button>
        </div>
      </article>`;
    }).join("");
  }

  function _renderEmails() {
    const tbody = $("regEmailRows");
    const empty = $("regEmailsEmpty");
    if (!tbody) return;
    if (empty) empty.hidden = regState.emails.length > 0;
    tbody.innerHTML = regState.emails.map((e) => {
      const st = String(e.status || "available");
      const targetInfo = e.provider === "webmail_profile"
        ? (e.email_profile_id || "未绑定窗口")
        : (e.imap_host ? `${e.imap_host}:${e.imap_port || 993}` : "默认配置");
      const authFlags = [
        e.has_password ? "密码" : "",
        e.has_oauth ? "OAuth" : "",
      ].filter(Boolean).join(" / ");
      return `<tr>
        <td>
          <strong class="mono">${esc(e.email)}</strong>
          ${authFlags ? `<div class="reg-sub">${esc(authFlags)}</div>` : ""}
        </td>
        <td>${esc(PROVIDER_LABEL[e.provider] || e.provider || "IMAP")}</td>
        <td class="mono">${esc(targetInfo)}</td>
        <td>${_badge(RES_STATUS_LABEL[st] || st, RES_STATUS_CLASS[st] || "")}</td>
        <td>
          <span class="mono">${esc(e.bound_platform || "—")}</span>
          ${e.bound_profile_id ? `<div class="reg-sub mono">${esc(e.bound_profile_id)}</div>` : ""}
        </td>
        <td>
          <button type="button" class="btn small danger" data-reg-del-email="${esc(e.id)}" ${st === "leased" ? "disabled" : ""}>删除</button>
        </td>
      </tr>`;
    }).join("");
  }

  function _renderPhones() {
    const tbody = $("regPhoneRows");
    const empty = $("regPhonesEmpty");
    if (!tbody) return;
    if (empty) empty.hidden = regState.phones.length > 0;
    tbody.innerHTML = regState.phones.map((p) => {
      const st = String(p.status || "available");
      return `<tr>
        <td class="mono"><strong>${esc(p.phone)}</strong></td>
        <td class="mono">${esc(p.country_code || "—")}</td>
        <td>${esc(PROVIDER_LABEL[p.provider_type] || p.provider_type || "Webhook")}</td>
        <td class="mono">${esc(p.provider_ref || "—")}</td>
        <td>${_badge(RES_STATUS_LABEL[st] || st, RES_STATUS_CLASS[st] || "")}</td>
        <td>
          <button type="button" class="btn small danger" data-reg-del-phone="${esc(p.id)}" ${st === "leased" ? "disabled" : ""}>删除</button>
        </td>
      </tr>`;
    }).join("");
  }

  function _renderPersonas() {
    const tbody = $("regPersonaRows");
    const empty = $("regPersonasEmpty");
    if (!tbody) return;
    if (empty) empty.hidden = regState.personas.length > 0;
    tbody.innerHTML = regState.personas.map((ps) => {
      const st = String(ps.status || "available");
      const usernames = ps.username_hint
        || (Array.isArray(ps.username_candidates) ? ps.username_candidates.slice(0, 2).join(", ") : "")
        || ps.username
        || "—";
      return `<tr>
        <td><strong>${esc(ps.full_name || `${ps.first_name || ""} ${ps.last_name || ""}`.trim() || "—")}</strong></td>
        <td class="mono">${esc(usernames)}</td>
        <td>
          <span>${esc(ps.country_code || "—")} · ${esc(ps.locale || "en-US")}</span>
          <div class="reg-sub mono">${esc(ps.timezone || "")}</div>
        </td>
        <td>${esc(ps.birth_date || "—")} · ${esc(ps.gender || "—")}</td>
        <td>${_badge(RES_STATUS_LABEL[st] || st, RES_STATUS_CLASS[st] || "")}</td>
      </tr>`;
    }).join("");
  }

  function _renderTemplates() {
    const grid = $("regTemplatesList");
    const empty = $("regTemplatesEmpty");
    if (!grid) return;
    if (empty) empty.hidden = regState.templates.length > 0;
    grid.innerHTML = regState.templates.map((tpl) => {
      const tplKey = tpl.key || tpl.template_key || "";
      const tplName = tpl.label || tpl.name || tplKey;
      const stepsCount = Array.isArray(tpl.steps) ? tpl.steps.length : Number(tpl.steps_count || 0);
      const vert = VERTICAL_LABEL[tpl.vertical] || tpl.vertical || "通用";
      return `<article class="reg-tpl-card">
        <div class="reg-tpl-head">
          <strong>${esc(tplName)}</strong>
          ${_badge(vert, "is-accent")}
        </div>
        <div class="reg-sub mono">${esc(tplKey)} · ${esc(tpl.platform || "custom")} · ${stepsCount} 步</div>
        <div class="reg-tpl-desc">${esc(tpl.description || tpl.start_url || "双轨确定性 SOP 流程，遇异常自动切换 DOM/视觉侧边 Agent")}</div>
        <div class="reg-tpl-foot">
          <span class="muted" style="font-size:11.5px">${tpl.distilled ? "自定义模板" : (tpl.is_builtin === false ? "自定义模板" : "内置模板")}</span>
          <button type="button" class="btn small primary" data-reg-use-template="${esc(tplKey)}" data-reg-use-platform="${esc(tpl.platform || "custom")}">套用发起</button>
        </div>
      </article>`;
    }).join("");
    _syncTaskTemplateOptions();
  }

  function _syncTaskTemplateOptions() {
    const platSel = $("regTaskPlatform");
    const tplSel = $("regTaskTemplateKey");
    if (!tplSel) return;
    const plat = platSel?.value || "";
    const prev = tplSel.value;
    const matching = regState.templates.filter((t) => !plat || t.platform === plat || t.platform === "custom");
    const list = matching.length ? matching : regState.templates;
    if (!list.length) {
      tplSel.innerHTML = `<option value="${esc(plat || "custom")}">${esc((plat || "custom") + "_default")}</option>`;
      return;
    }
    tplSel.innerHTML = list.map((t) => {
      const k = t.key || t.template_key || "";
      const lbl = t.label || t.name || k;
      return `<option value="${esc(k)}">${esc(lbl)} (${esc(k)})</option>`;
    }).join("");
    if (prev && [...tplSel.options].some((o) => o.value === prev)) {
      tplSel.value = prev;
    } else if (plat) {
      const exact = list.find((t) => t.platform === plat);
      if (exact) tplSel.value = exact.key || exact.template_key || "";
    }
  }

  function renderAllRegistration() {
    _updateTakeoverBadges();
    _renderKpis();
    _renderTasks();
    _renderAttempts();
    _renderTakeovers();
    _renderEmails();
    _renderPhones();
    _renderPersonas();
    _renderTemplates();
  }

  async function refreshRegistrationData({ quiet = false } = {}) {
    if (regState.loading) return;
    regState.loading = true;
    try {
      const [tasksRes, attemptsRes, takeoversRes, emailsRes, phonesRes, personasRes, templatesRes] =
        await Promise.allSettled([
          api("/registration/tasks"),
          api("/registration/attempts"),
          api("/registration/takeovers"),
          api("/registration/emails"),
          api("/registration/phones"),
          api("/registration/personas"),
          api("/registration/templates"),
        ]);
      if (tasksRes.status === "fulfilled") regState.tasks = tasksRes.value?.items || [];
      if (attemptsRes.status === "fulfilled") regState.attempts = attemptsRes.value?.items || [];
      if (takeoversRes.status === "fulfilled") regState.takeovers = takeoversRes.value?.items || [];
      if (emailsRes.status === "fulfilled") regState.emails = emailsRes.value?.items || [];
      if (phonesRes.status === "fulfilled") regState.phones = phonesRes.value?.items || [];
      if (personasRes.status === "fulfilled") regState.personas = personasRes.value?.items || [];
      if (templatesRes.status === "fulfilled") regState.templates = templatesRes.value?.items || [];
      renderAllRegistration();
    } catch (err) {
      if (!quiet) toast(err.message || "加载注册中心数据失败", true);
    } finally {
      regState.loading = false;
    }
  }

  async function refreshTakeoverBadgeOnly() {
    try {
      const res = await api("/registration/takeovers");
      regState.takeovers = res?.items || [];
      _updateTakeoverBadges();
      if (state.page === "registration") {
        _renderKpis();
        _renderTakeovers();
      }
    } catch (_) {
      /* ignore when backend router not yet active or offline */
    }
  }

  function switchRegTab(tabKey) {
    regState.tab = tabKey || "tasks";
    document.querySelectorAll("#regTabsBar [data-reg-tab]").forEach((btn) => {
      const active = btn.dataset.regTab === regState.tab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
      btn.tabIndex = active ? 0 : -1;
    });
    document.querySelectorAll("#page-registration [data-reg-pane]").forEach((pane) => {
      const active = pane.dataset.regPane === regState.tab;
      pane.hidden = !active;
      pane.classList.toggle("active", active);
    });
    if (regState.tab === "attribution") {
      if (typeof window.loadRegAttribution === "function") {
        window.loadRegAttribution();
      }
      document.dispatchEvent(new CustomEvent("moltskin:reg-attribution-show"));
    }
  }

  function switchRegResTab(resKey) {
    regState.resTab = resKey || "emails";
    document.querySelectorAll("#regResSubTabs [data-reg-res]").forEach((btn) => {
      const active = btn.dataset.regRes === regState.resTab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll("#regTabResources [data-reg-res-pane]").forEach((pane) => {
      pane.hidden = pane.dataset.regResPane !== regState.resTab;
    });
  }

  async function openTakeoverLive(profileId) {
    if (!profileId) {
      toast("该接管项尚未绑定浏览器窗口", true);
      return;
    }
    try {
      await window.loadProfiles();
      if (!state.profiles.some((x) => x.id === profileId)) {
        try {
          const prof = await api(`/profiles/${encodeURIComponent(profileId)}`);
          if (prof && prof.id) state.profiles.push(prof);
        } catch (_) {}
      }
    } catch (_) {}
    if (typeof openLiveViewport === "function") {
      openLiveViewport(profileId);
    }
  }

  function openNewTaskModal(presetPlatform = "", presetTemplate = "") {
    if ($("regTaskPlatform") && presetPlatform) {
      $("regTaskPlatform").value = presetPlatform;
    }
    _syncTaskTemplateOptions();
    if ($("regTaskTemplateKey") && presetTemplate) {
      $("regTaskTemplateKey").value = presetTemplate;
    }
    if ($("regTaskName") && !$("regTaskName").value.trim()) {
      const p = $("regTaskPlatform")?.value || "custom";
      $("regTaskName").value = `${p.toUpperCase()} 批量注册任务`;
    }
    openModal("regTaskModal", $("regTaskName"));
  }

  function _startActivePoll() {
    if (regState.pollTimer) return;
    regState.pollTimer = setInterval(() => {
      if (state.page !== "registration") return;
      if (document.querySelector("dialog[open]")) return;
      refreshRegistrationData({ quiet: true });
    }, 5000);
  }

  function _stopActivePoll() {
    if (regState.pollTimer) {
      clearInterval(regState.pollTimer);
      regState.pollTimer = null;
    }
  }

  window.loadRegistrationPage = async function loadRegistrationPage() {
    await refreshRegistrationData({ quiet: true });
    if (regState.tab === "attribution" && typeof window.loadRegAttribution === "function") {
      window.loadRegAttribution();
    }
    _startActivePoll();
  };

  if (typeof window.registerPageHooks === "function") {
    window.registerPageHooks("registration", {
      open: () => {
        window.loadRegistrationPage();
      },
      leave: () => {
        _stopActivePoll();
      },
      onRefresh: () => {
        if (state.page === "registration") refreshRegistrationData({ quiet: true });
      },
    });
  }

  const pageEl = $("page-registration");
  if (pageEl) {
    pageEl.addEventListener("click", async (e) => {
      const tabBtn = e.target.closest("[data-reg-tab]");
      if (tabBtn) {
        switchRegTab(tabBtn.dataset.regTab);
        return;
      }
      const resBtn = e.target.closest("[data-reg-res]");
      if (resBtn) {
        switchRegResTab(resBtn.dataset.regRes);
        return;
      }
      if (e.target.closest("#regRefreshBtn")) {
        await refreshRegistrationData({ quiet: false });
        toast("已刷新注册中心数据");
        return;
      }
      if (e.target.closest("#regNewTaskBtn") || e.target.closest("#regEmptyNewTaskBtn")) {
        openNewTaskModal();
        return;
      }
      if (e.target.closest("#regOpenEmailImportBtn")) {
        openModal("regEmailImportModal", $("regEmailLines"));
        return;
      }
      if (e.target.closest("#regOpenPhoneImportBtn")) {
        openModal("regPhoneImportModal", $("regPhoneLines"));
        return;
      }
      if (e.target.closest("#regOpenTemplateModalBtn")) {
        openModal("regTemplateModal", $("regTplKey"));
        return;
      }

      const useTplBtn = e.target.closest("[data-reg-use-template]");
      if (useTplBtn) {
        openNewTaskModal(useTplBtn.dataset.regUsePlatform || "", useTplBtn.dataset.regUseTemplate || "");
        return;
      }

      const taskActBtn = e.target.closest("[data-reg-task-act]");
      if (taskActBtn) {
        const taskId = taskActBtn.dataset.regTaskId;
        const action = taskActBtn.dataset.regTaskAct;
        taskActBtn.disabled = true;
        try {
          await api(`/registration/tasks/${encodeURIComponent(taskId)}/${encodeURIComponent(action)}`, {
            method: "POST",
            body: "{}",
          });
          toast("任务状态已更新");
          await refreshRegistrationData({ quiet: true });
        } catch (err) {
          toast(err.message || "任务操作失败", true);
        } finally {
          taskActBtn.disabled = false;
        }
        return;
      }

      const openLiveBtn = e.target.closest("[data-reg-takeover-open]");
      if (openLiveBtn) {
        await openTakeoverLive(openLiveBtn.dataset.regTakeoverOpen);
        return;
      }

      const resumeBtn = e.target.closest("[data-reg-takeover-resume]");
      if (resumeBtn) {
        const id = resumeBtn.dataset.regTakeoverResume;
        resumeBtn.disabled = true;
        try {
          await api(`/registration/takeovers/${encodeURIComponent(id)}/resume`, {
            method: "POST",
            body: "{}",
          });
          toast("已交还 AI 继续执行");
          await refreshRegistrationData({ quiet: true });
        } catch (err) {
          toast(err.message || "交还 AI 失败", true);
        } finally {
          resumeBtn.disabled = false;
        }
        return;
      }

      const abandonBtn = e.target.closest("[data-reg-takeover-abandon]");
      if (abandonBtn) {
        const id = abandonBtn.dataset.regTakeoverAbandon;
        abandonBtn.disabled = true;
        try {
          await api(`/registration/takeovers/${encodeURIComponent(id)}/abandon`, {
            method: "POST",
            body: "{}",
          });
          toast("已放弃当前接管并隔离出口 IP");
          await refreshRegistrationData({ quiet: true });
        } catch (err) {
          toast(err.message || "放弃操作失败", true);
        } finally {
          abandonBtn.disabled = false;
        }
        return;
      }

      const delEmailBtn = e.target.closest("[data-reg-del-email]");
      if (delEmailBtn) {
        const id = delEmailBtn.dataset.regDelEmail;
        delEmailBtn.disabled = true;
        try {
          await api(`/registration/emails/${encodeURIComponent(id)}`, { method: "DELETE" });
          toast("已删除邮箱");
          await refreshRegistrationData({ quiet: true });
        } catch (err) {
          toast(err.message || "删除邮箱失败", true);
        } finally {
          delEmailBtn.disabled = false;
        }
        return;
      }

      const delPhoneBtn = e.target.closest("[data-reg-del-phone]");
      if (delPhoneBtn) {
        const id = delPhoneBtn.dataset.regDelPhone;
        delPhoneBtn.disabled = true;
        try {
          await api(`/registration/phones/${encodeURIComponent(id)}`, { method: "DELETE" });
          toast("已删除手机号");
          await refreshRegistrationData({ quiet: true });
        } catch (err) {
          toast(err.message || "删除手机号失败", true);
        } finally {
          delPhoneBtn.disabled = false;
        }
      }
    });
  }

  $("regTaskSearch")?.addEventListener("input", _renderTasks);
  $("regTaskStatusFilter")?.addEventListener("change", _renderTasks);
  $("regTakeoverFilter")?.addEventListener("change", _renderTakeovers);
  $("regTaskPlatform")?.addEventListener("change", _syncTaskTemplateOptions);

  $("regTaskForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("regTaskSubmitBtn");
    if (btn) btn.disabled = true;
    try {
      await api("/registration/tasks", {
        method: "POST",
        body: JSON.stringify({
          name: ($("regTaskName")?.value || "").trim(),
          platform: $("regTaskPlatform")?.value || "claude",
          template_key: $("regTaskTemplateKey")?.value || "claude",
          target_count: Math.max(1, Number($("regTaskTargetCount")?.value) || 1),
          max_concurrency: Math.max(1, Math.min(20, Number($("regTaskMaxConc")?.value) || 3)),
          takeover_timeout_sec: Math.max(30, Number($("regTaskTimeoutSec")?.value) || 300),
          auto_retry_clean_ip: Boolean($("regTaskAutoRetry")?.checked),
          options: {},
        }),
      });
      closeModal("regTaskModal");
      if ($("regTaskName")) $("regTaskName").value = "";
      toast("批量注册任务已创建并启动");
      switchRegTab("tasks");
      await refreshRegistrationData({ quiet: true });
    } catch (err) {
      toast(err.message || "创建注册任务失败", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("regEmailImportForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("regEmailImportSubmit");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/registration/emails", {
        method: "POST",
        body: JSON.stringify({
          lines: $("regEmailLines")?.value || "",
          default_provider: $("regEmailProvider")?.value || "imap",
          default_imap_host: ($("regEmailImapHost")?.value || "").trim(),
          default_imap_port: Math.max(1, Number($("regEmailImapPort")?.value) || 993),
        }),
      });
      closeModal("regEmailImportModal");
      if ($("regEmailLines")) $("regEmailLines").value = "";
      const cnt = Number(res?.imported_count ?? res?.items?.length ?? 0);
      toast(cnt ? `已成功导入 ${cnt} 条邮箱` : "邮箱导入完成");
      switchRegTab("resources");
      switchRegResTab("emails");
      await refreshRegistrationData({ quiet: true });
    } catch (err) {
      toast(err.message || "导入邮箱失败", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("regPhoneImportForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("regPhoneImportSubmit");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/registration/phones", {
        method: "POST",
        body: JSON.stringify({
          lines: $("regPhoneLines")?.value || "",
          default_country_code: ($("regPhoneCountry")?.value || "US").trim().toUpperCase(),
          default_provider_type: $("regPhoneProviderType")?.value || "webhook",
          default_provider_ref: ($("regPhoneProviderRef")?.value || "").trim(),
        }),
      });
      closeModal("regPhoneImportModal");
      if ($("regPhoneLines")) $("regPhoneLines").value = "";
      const cnt = Number(res?.imported_count ?? res?.items?.length ?? 0);
      toast(cnt ? `已成功导入 ${cnt} 个接码手机号` : "手机号导入完成");
      switchRegTab("resources");
      switchRegResTab("phones");
      await refreshRegistrationData({ quiet: true });
    } catch (err) {
      toast(err.message || "导入手机号失败", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("regPersonaGenForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("regPersonaGenBtn");
    if (btn) btn.disabled = true;
    try {
      const countryCode = $("regPersonaCountry")?.value || "US";
      const count = Math.max(1, Math.min(50, Number($("regPersonaCount")?.value) || 5));
      await api("/registration/personas/generate", {
        method: "POST",
        body: JSON.stringify({ country_code: countryCode, count }),
      });
      toast(`已生成 ${count} 组 ${countryCode} 地区人设`);
      await refreshRegistrationData({ quiet: true });
    } catch (err) {
      toast(err.message || "生成人设失败", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("regTemplateForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("regTplSubmitBtn");
    let steps;
    try {
      steps = JSON.parse($("regTplStepsJson")?.value || "[]");
      if (!Array.isArray(steps)) throw new Error("SOP 步骤必须是 JSON 数组");
    } catch (err) {
      toast(err.message || "SOP 步骤 JSON 格式无效", true);
      return;
    }
    if (btn) btn.disabled = true;
    try {
      const firstNav = steps.find((s) => s && typeof s.url === "string" && s.url.trim());
      await api("/registration/templates", {
        method: "POST",
        body: JSON.stringify({
          key: ($("regTplKey")?.value || "").trim(),
          label: ($("regTplName")?.value || "").trim(),
          platform: ($("regTplPlatform")?.value || "custom").trim(),
          vertical: $("regTplVertical")?.value || "custom",
          start_url: firstNav ? firstNav.url.trim() : "about:blank",
          steps,
        }),
      });
      closeModal("regTemplateModal");
      toast("自定义 SOP 模板已保存");
      switchRegTab("templates");
      await refreshRegistrationData({ quiet: true });
    } catch (err) {
      toast(err.message || "保存模板失败", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  setTimeout(refreshTakeoverBadgeOnly, 1200);
  regState.badgeTimer = setInterval(refreshTakeoverBadgeOnly, 15000);
  if (state.page === "registration") {
    window.loadRegistrationPage();
  }
})();

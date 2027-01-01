/* ---------------- IPGuard-Core 代理深度评估、/24 网段分组与取证抽屉 ---------------- */
(() => {
  "use strict";

  const _DIM_META = [
    { key: "exit", label: "出口连通", max: 20 },
    { key: "reputation", label: "声誉情报", max: 35 },
    { key: "location", label: "归属一致", max: 10 },
    { key: "environment", label: "浏览器环境", max: 25 },
    { key: "web", label: "真实站点", max: 10 },
  ];

  const _ipgState = {
    status: null,
    projectionsById: {},
    subnets: [],
    subnetView: false,
    subnetFilter: "",
    activeRunId: "",
    activeProxyId: "",
    blobUrls: [],
    pollTimer: null,
  };

  function _verdictLabel(v) {
    const k = String(v || "").toLowerCase();
    if (k === "pass") return "通过";
    if (k === "review") return "待复核";
    if (k === "fail") return "未通过";
    if (k === "pending") return "评估中";
    return "未评估";
  }

  function _verdictClass(v) {
    const k = String(v || "").toLowerCase();
    if (k === "pass") return "is-good";
    if (k === "review" || k === "pending") return "is-warn";
    if (k === "fail") return "is-bad";
    return "is-unk";
  }

  function _computeSubnet24(ip) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(String(ip || "").trim());
    return m ? `${m[1]}.${m[2]}.${m[3]}.0/24` : "";
  }

  function _mergedProxyIpguard(p) {
    if (!p) return {};
    const proj = _ipgState.projectionsById[p.id] || {};
    return {
      ipguard_run_id: proj.ipguard_run_id ?? p.ipguard_run_id ?? "",
      ipguard_verdict: proj.ipguard_verdict ?? p.ipguard_verdict ?? "",
      ipguard_score: proj.ipguard_score ?? p.ipguard_score ?? null,
      ipguard_dimensions: proj.ipguard_dimensions ?? p.ipguard_dimensions ?? {},
      ipguard_l1_status: proj.ipguard_l1_status ?? p.ipguard_l1_status ?? "",
      ipguard_l2_status: proj.ipguard_l2_status ?? p.ipguard_l2_status ?? "",
      ipguard_l3_status: proj.ipguard_l3_status ?? p.ipguard_l3_status ?? "",
      ipguard_subnet24: proj.ipguard_subnet24 ?? p.ipguard_subnet24 ?? _computeSubnet24(p.exit_ip),
      ipguard_asn: proj.ipguard_asn ?? p.ipguard_asn ?? 0,
      ipguard_mode_tag: proj.ipguard_mode_tag ?? p.ipguard_mode_tag ?? "direct",
      ipguard_platform_checks: proj.ipguard_platform_checks ?? p.ipguard_platform_checks ?? {},
      ipguard_artifacts: proj.ipguard_artifacts ?? p.ipguard_artifacts ?? [],
      ipguard_checked_at: proj.ipguard_checked_at ?? p.ipguard_checked_at ?? null,
    };
  }

  function _renderSidecarPill() {
    const pill = $("ipguardSidecarPill");
    if (!pill) return;
    const st = _ipgState.status;
    if (!st) {
      pill.className = "ipg-sidecar-pill";
      pill.textContent = "IPGuard · 待检测";
      return;
    }
    if (st.mode === "disabled") {
      pill.className = "ipg-sidecar-pill is-off";
      pill.textContent = "IPGuard · 已停用";
      pill.title = "IPGuard 引擎已在配置中停用";
      return;
    }
    if (st.healthy) {
      pill.className = "ipg-sidecar-pill is-ok";
      pill.textContent = st.mode === "remote" ? "IPGuard · 远端在线" : "IPGuard · 就绪";
      pill.title = st.mode === "remote"
        ? `远端 IPGuard 集群：${st.base_url || ""}`
        : `本地 Go Sidecar 运行中 (PID ${st.pid || "-"})`;
      return;
    }
    pill.className = "ipg-sidecar-pill is-warn";
    pill.textContent = st.binary_available ? "IPGuard · 未就绪" : "IPGuard · 缺二进制";
    pill.title = st.last_error || "IPGuard 引擎尚未启动";
  }

  function _renderSubnetBar() {
    const bar = $("proxySubnetBar");
    if (!bar) return;
    const subnets = (_ipgState.subnets || []).filter((s) => s.subnet24 && s.subnet24 !== "unverified");
    if (!_ipgState.subnetView || !subnets.length) {
      bar.hidden = true;
      bar.replaceChildren();
      return;
    }
    bar.hidden = false;
    const chips = [
      `<button type="button" class="ipg-subnet-chip${!_ipgState.subnetFilter ? " is-active" : ""}" data-ipg-subnet="">全部网段 (${subnets.length})</button>`,
      ...subnets.map((s) => {
        const active = _ipgState.subnetFilter === s.subnet24;
        const avg = s.avg_score != null ? ` · ${s.avg_score}分` : "";
        return `<button type="button" class="ipg-subnet-chip${active ? " is-active" : ""}" data-ipg-subnet="${esc(s.subnet24)}" title="通过 ${s.pass_count} / 复核 ${s.review_count} / 失败 ${s.fail_count}">${esc(s.subnet24)} <span>${s.proxy_count}${esc(avg)}</span></button>`;
      }),
    ];
    bar.innerHTML = chips.join("");
  }

  function _tierPillHtml(label, status) {
    const st = String(status || "").toLowerCase();
    const cls = st === "pass" ? "is-good" : (st === "review" ? "is-warn" : (st === "fail" ? "is-bad" : "is-unk"));
    const title = `${label}: ${_verdictLabel(st)}`;
    return `<span class="ipg-tier-pill ${cls}" title="${esc(title)}">${esc(label)}</span>`;
  }

  function _dimMiniBarsHtml(dims) {
    if (!dims || typeof dims !== "object" || !Object.keys(dims).length) return "";
    const bars = _DIM_META.map((d) => {
      const info = dims[d.key] || {};
      const st = String(info.state || "review").toLowerCase();
      const weight = Number(info.weight || d.max) || d.max;
      const earned = Number(info.earned || 0);
      const pct = Math.max(0, Math.min(100, Math.round((earned / weight) * 100)));
      const cls = st === "pass" ? "is-good" : (st === "fail" ? "is-bad" : "is-warn");
      return `<span class="ipg-dim-seg ${cls}" title="${esc(d.label)}: ${earned}/${weight} (${_verdictLabel(st)})"><i style="width:${pct}%"></i></span>`;
    }).join("");
    return `<span class="ipg-dim-bars" aria-label="五维评估条">${bars}</span>`;
  }

  window.renderProxyIpguardCell = (p) => {
    const g = _mergedProxyIpguard(p);
    const hasScore = g.ipguard_score != null && Number.isFinite(Number(g.ipguard_score));
    const hasVerdict = Boolean(g.ipguard_verdict);
    const hasTiers = Boolean(g.ipguard_l1_status || g.ipguard_l2_status || g.ipguard_l3_status);
    const isBridged = g.ipguard_mode_tag === "bridged_relay";

    if (!hasScore && !hasVerdict && !hasTiers && !isBridged) {
      return "";
    }

    const scoreTxt = hasScore ? `${Number(g.ipguard_score).toFixed(1)}` : "";
    const verdictCls = _verdictClass(g.ipguard_verdict);
    const verdictBadge = hasVerdict
      ? `<span class="ipg-verdict-pill ${verdictCls}">${esc(_verdictLabel(g.ipguard_verdict))}${scoreTxt ? ` ${esc(scoreTxt)}` : ""}</span>`
      : "";
    const tiersHtml = hasTiers
      ? `<span class="ipg-tiers-row">${_tierPillHtml("L1", g.ipguard_l1_status)}${_tierPillHtml("L2", g.ipguard_l2_status)}${_tierPillHtml("L3", g.ipguard_l3_status)}</span>`
      : "";
    const relayTag = isBridged
      ? `<span class="ipg-relay-badge" title="经本地代理桥中转（tunnel_netprobe 已降级为提示项，不误判串联隧道扣分）">bridged_relay</span>`
      : "";
    const dimBars = _dimMiniBarsHtml(g.ipguard_dimensions);
    const reportBtn = g.ipguard_run_id
      ? `<button type="button" class="ipg-report-btn" data-ipg-evidence="${esc(p.id)}" title="查看五维评分、平台风控矩阵与真实内核截图">深度报告</button>`
      : "";

    return `<div class="ipg-cell-wrap">${verdictBadge}${tiersHtml}${relayTag}${dimBars}${reportBtn}</div>`;
  };

  window.filterAndGroupProxiesForIpguard = (matched) => {
    let list = Array.isArray(matched) ? matched.slice() : [];
    if (_ipgState.subnetView && _ipgState.subnetFilter) {
      list = list.filter((p) => {
        const g = _mergedProxyIpguard(p);
        return (g.ipguard_subnet24 || _computeSubnet24(p.exit_ip)) === _ipgState.subnetFilter;
      });
    }
    if (_ipgState.subnetView) {
      list.sort((a, b) => {
        const sa = _mergedProxyIpguard(a).ipguard_subnet24 || _computeSubnet24(a.exit_ip) || "zzz";
        const sb = _mergedProxyIpguard(b).ipguard_subnet24 || _computeSubnet24(b.exit_ip) || "zzz";
        if (sa !== sb) return sa.localeCompare(sb);
        return String(a.name || "").localeCompare(String(b.name || ""));
      });
    }
    return list;
  };

  window.renderProxySubnetRowHeader = (p, prevP) => {
    if (!_ipgState.subnetView) return "";
    const sCur = _mergedProxyIpguard(p).ipguard_subnet24 || _computeSubnet24(p.exit_ip) || "未解析网段";
    const sPrev = prevP
      ? (_mergedProxyIpguard(prevP).ipguard_subnet24 || _computeSubnet24(prevP.exit_ip) || "未解析网段")
      : "";
    if (sCur === sPrev) return "";
    const meta = (_ipgState.subnets || []).find((x) => x.subnet24 === sCur);
    const stats = meta
      ? ` · ${meta.proxy_count} 节点 · 通过 ${meta.pass_count}${meta.avg_score != null ? ` · 均分 ${meta.avg_score}` : ""}`
      : "";
    return `<tr class="ipg-subnet-group-row"><td colspan="8"><span class="ipg-subnet-group-label">/24 网段</span><strong class="mono">${esc(sCur)}</strong><span class="muted">${esc(stats)}</span></td></tr>`;
  };

  window.syncProxyIpguardUi = () => {
    _renderSidecarPill();
    _renderSubnetBar();
  };

  async function refreshIpguardState({ silent = true } = {}) {
    const [stRes, projRes, subRes] = await Promise.allSettled([
      api("/ipguard/status"),
      api("/ipguard/projections"),
      api("/ipguard/subnets"),
    ]);
    if (stRes.status === "fulfilled" && stRes.value) {
      _ipgState.status = stRes.value;
    }
    if (projRes.status === "fulfilled" && projRes.value?.by_proxy_id) {
      _ipgState.projectionsById = projRes.value.by_proxy_id;
    }
    if (subRes.status === "fulfilled" && Array.isArray(subRes.value?.subnets)) {
      _ipgState.subnets = subRes.value.subnets;
    }
    _renderSidecarPill();
    _renderSubnetBar();
    if (!silent && typeof renderProxies === "function") {
      renderProxies();
    } else if (typeof renderProxies === "function" && $("page-proxies")?.classList.contains("active")) {
      renderProxies();
    }
  }
  window.refreshIpguardState = refreshIpguardState;

  async function submitBatchIpguard(mode, proxyIds, { force = false } = {}) {
    if (!proxyIds || !proxyIds.length) return toast("请先选择至少一条代理", true);
    try {
      const res = await api("/ipguard/runs", {
        method: "POST",
        body: JSON.stringify({ proxy_ids: proxyIds, mode, force }),
      });
      const queued = (res?.runs || []).length;
      const skipped = (res?.skipped || []).length;
      const errCnt = (res?.errors || []).length;
      const modeLabel = mode.toUpperCase();
      toast(
        queued
          ? `已提交 ${queued} 条代理执行 IPGuard ${modeLabel} 评估${skipped ? `（${skipped} 条命中冷却跳过）` : ""}`
          : `未提交新任务（跳过 ${skipped} / 错误 ${errCnt}）`,
        queued === 0
      );
      await refreshIpguardState({ silent: false });
      _scheduleRunPoll();
    } catch (err) {
      toast(err.message || "提交 IPGuard 评估失败", true);
    }
  }

  function _scheduleRunPoll() {
    if (_ipgState.pollTimer) return;
    let ticks = 0;
    _ipgState.pollTimer = setInterval(async () => {
      ticks += 1;
      await refreshIpguardState({ silent: false });
      const stillPending = Object.values(_ipgState.projectionsById).some(
        (x) => x.ipguard_verdict === "pending"
      );
      if (!stillPending || ticks >= 24) {
        clearInterval(_ipgState.pollTimer);
        _ipgState.pollTimer = null;
      }
    }, 2500);
  }

  function _revokeBlobUrls() {
    for (const url of _ipgState.blobUrls) {
      try { URL.revokeObjectURL(url); } catch (_) {}
    }
    _ipgState.blobUrls = [];
  }

  async function _loadArtifactImage(runId, name, imgEl, statusEl) {
    try {
      const tok = window.__MOLTSKIN_API_TOKEN__ || "";
      const resp = await fetch(
        `/api/v1/ipguard/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(name)}`,
        { headers: tok ? { Authorization: `Bearer ${tok}` } : {} }
      );
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const objUrl = URL.createObjectURL(blob);
      _ipgState.blobUrls.push(objUrl);
      imgEl.src = objUrl;
      imgEl.hidden = false;
      if (statusEl) statusEl.hidden = true;
    } catch (err) {
      if (statusEl) statusEl.textContent = `加载失败 (${err.message || "error"})`;
    }
  }

  function _renderEvidenceContent(proxyRow, proj, runData) {
    const titleEl = $("peDrawerTitle");
    const metaEl = $("peDrawerMeta");
    const sumEl = $("peDrawerSummary");
    const dimsEl = $("peDrawerDims");
    const platEl = $("peDrawerPlatforms");
    const artEl = $("peDrawerArtifacts");

    const runId = runData?.id || proj.ipguard_run_id || "";
    const status = String(runData?.status || (proj.ipguard_verdict === "pending" ? "running" : "completed")).toLowerCase();
    const verdict = status === "running" || status === "queued"
      ? "pending"
      : String(runData?.verdict || proj.ipguard_verdict || "review").toLowerCase();
    const ass = runData?.result?.assessment || {};
    const score = ass.score != null ? Number(ass.score) : (proj.ipguard_score != null ? Number(proj.ipguard_score) : null);
    const attrs = runData?.result?.attributes || {};
    const subnet24 = proj.ipguard_subnet24 || _computeSubnet24(runData?.address || proxyRow?.exit_ip);
    const asn = attrs.asn || proj.ipguard_asn || 0;
    const isBridged = Boolean(runData?.candidate?.bridged_relay || proj.ipguard_mode_tag === "bridged_relay");

    if (titleEl) titleEl.textContent = `IPGuard 深度评估 · ${proxyRow?.name || runData?.address || runId}`;
    if (metaEl) {
      metaEl.textContent = [
        runData?.address || proxyRow?.exit_ip || "",
        subnet24 ? `网段 ${subnet24}` : "",
        asn ? `AS${asn}${attrs.asn_org ? " · " + attrs.asn_org : ""}` : "",
        runId ? `Run ${runId.slice(0, 8)}` : "",
      ].filter(Boolean).join(" · ");
    }

    if (sumEl) {
      const advisory = isBridged
        ? `<div class="ipg-advisory-note">当前节点运行在 <b>bridged_relay</b> 本地代理桥中转模式，<code>tunnel_netprobe</code> 已降级为参考提示项，不会触发串联隧道误报扣分。</div>`
        : "";
      sumEl.innerHTML = `
        <div class="ipg-sum-row">
          <span class="ipg-verdict-pill ${_verdictClass(verdict)}">${esc(_verdictLabel(verdict))}</span>
          <strong class="ipg-sum-score">${score != null && Number.isFinite(score) ? `${score.toFixed(1)} / 100` : "暂无总分"}</strong>
          <span class="muted">${esc(runData?.profile || "")}</span>
        </div>
        ${advisory}`;
    }

    const dimsMap = {};
    if (Array.isArray(ass.dimensions)) {
      for (const d of ass.dimensions) {
        if (d?.name) dimsMap[d.name] = d;
      }
    } else if (proj.ipguard_dimensions && typeof proj.ipguard_dimensions === "object") {
      Object.assign(dimsMap, proj.ipguard_dimensions);
    }

    if (dimsEl) {
      dimsEl.innerHTML = _DIM_META.map((d) => {
        const item = dimsMap[d.key] || {};
        const w = Number(item.weight || d.max) || d.max;
        const earned = Number(item.earned || 0);
        const st = String(item.state || "review").toLowerCase();
        const pct = Math.max(0, Math.min(100, Math.round((earned / w) * 100)));
        const reasons = Array.isArray(item.reasons) && item.reasons.length ? item.reasons.join(", ") : "";
        return `<div class="ipg-dim-card">
          <div class="ipg-dim-head"><span>${esc(d.label)}</span><strong>${earned} / ${w}</strong></div>
          <div class="ipg-dim-track"><span class="ipg-dim-fill ${_verdictClass(st)}" style="width:${pct}%"></span></div>
          ${reasons ? `<div class="ipg-dim-reason mono">${esc(reasons)}</div>` : `<div class="ipg-dim-reason muted">${esc(_verdictLabel(st))}</div>`}
        </div>`;
      }).join("");
    }

    const pchecks = { ...(proj.ipguard_platform_checks || {}), ...(attrs.platform_checks || {}) };
    if (platEl) {
      const entries = Object.entries(pchecks);
      platEl.innerHTML = entries.length
        ? entries.map(([k, v]) => {
            const val = String(v || "").toLowerCase();
            const cls = (val === "pass" || val === "ok" || val === "clean")
              ? "is-good"
              : ((val === "fail" || val === "blocked" || val === "challenge") ? "is-bad" : "is-warn");
            return `<div class="ipg-plat-chip ${cls}"><span>${esc(k)}</span><b>${esc(String(v))}</b></div>`;
          }).join("")
        : `<span class="muted">暂无平台风控矩阵数据（可执行 L3 或 Full 全量浏览器探针）</span>`;
    }

    const artifacts = Array.isArray(runData?.artifacts) && runData.artifacts.length
      ? runData.artifacts
      : (Array.isArray(proj.ipguard_artifacts) ? proj.ipguard_artifacts : []);
    if (artEl) {
      artEl.replaceChildren();
      if (!artifacts.length || !runId) {
        artEl.innerHTML = `<span class="muted">暂无浏览器取证截图（可执行 Full 模式评估生成多站点截图）</span>`;
      } else {
        for (const name of artifacts) {
          const card = document.createElement("div");
          card.className = "ipg-art-card";
          const label = document.createElement("div");
          label.className = "ipg-art-name mono";
          label.textContent = name;
          const statusEl = document.createElement("div");
          statusEl.className = "ipg-art-status muted";
          statusEl.textContent = "加载中…";
          const img = document.createElement("img");
          img.alt = name;
          img.hidden = true;
          card.append(label, statusEl, img);
          artEl.appendChild(card);
          _loadArtifactImage(runId, name, img, statusEl);
        }
      }
    }
  }

  async function openProxyEvidenceDrawer(proxyId) {
    const proxyRow = (state.proxies || []).find((x) => x.id === proxyId);
    const proj = _mergedProxyIpguard(proxyRow);
    const runId = proj.ipguard_run_id;
    _revokeBlobUrls();
    _ipgState.activeProxyId = proxyId;
    _ipgState.activeRunId = runId;

    _renderEvidenceContent(proxyRow, proj, null);
    openModal("proxyEvidenceDrawer", $("peDrawerClose"));

    if (runId) {
      try {
        const runData = await api(`/ipguard/runs/${encodeURIComponent(runId)}`);
        if (_ipgState.activeRunId === runId) {
          _renderEvidenceContent(proxyRow, proj, runData);
          await refreshIpguardState({ silent: true });
        }
      } catch (_) {
        /* keep cached projection view if sidecar is unavailable */
      }
    }
  }

  $("proxySubnetToggle")?.addEventListener("click", () => {
    _ipgState.subnetView = !_ipgState.subnetView;
    const btn = $("proxySubnetToggle");
    if (btn) {
      btn.setAttribute("aria-pressed", String(_ipgState.subnetView));
      btn.classList.toggle("primary", _ipgState.subnetView);
    }
    if (!_ipgState.subnetView) _ipgState.subnetFilter = "";
    _renderSubnetBar();
    if (typeof renderProxies === "function") renderProxies();
  });

  $("proxySubnetBar")?.addEventListener("click", (e) => {
    const chip = e.target.closest("[data-ipg-subnet]");
    if (!chip) return;
    _ipgState.subnetFilter = chip.dataset.ipgSubnet || "";
    _renderSubnetBar();
    if (typeof renderProxies === "function") renderProxies();
  });

  $("proxyRows")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-ipg-evidence]");
    if (!btn) return;
    openProxyEvidenceDrawer(btn.dataset.ipgEvidence);
  });

  const _bindBatchTier = (btnId, mode) => {
    $(btnId)?.addEventListener("click", async () => {
      const ids = [...document.querySelectorAll("#proxyRows [data-proxy-select]:checked")]
        .map((cb) => cb.dataset.proxySelect)
        .filter(Boolean);
      const btn = $(btnId);
      if (btn) btn.disabled = true;
      try {
        await submitBatchIpguard(mode, ids);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  };
  _bindBatchTier("proxyBatchL1Btn", "l1");
  _bindBatchTier("proxyBatchL2Btn", "l2");
  _bindBatchTier("proxyBatchL3Btn", "l3");
  _bindBatchTier("proxyBatchOverviewBtn", "overview");

  $("proxyEvidenceDrawer")?.addEventListener("close", _revokeBlobUrls);

  const _submitDecision = async (decision, note = "") => {
    const runId = _ipgState.activeRunId;
    if (!runId) return toast("当前代理尚无评估记录", true);
    const verdict = decision === "accept" || decision === "accepted" ? "accepted" : "rejected";
    const effNote = String(note || "").trim() || `operator ${verdict} via panel`;
    try {
      await api(`/ipguard/runs/${encodeURIComponent(runId)}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision: verdict, note: effNote }),
      });
      toast(verdict === "accepted" ? "已确认通过该 IP 评估" : "已标记拒绝该 IP");
      await refreshIpguardState({ silent: false });
    } catch (err) {
      toast(err.message || "提交决策失败", true);
    }
  };
  $("peDrawerAcceptBtn")?.addEventListener("click", () => _submitDecision("accepted"));
  $("peDrawerRejectBtn")?.addEventListener("click", () => _submitDecision("rejected"));
  $("peDrawerRecheckBtn")?.addEventListener("click", async () => {
    if (!_ipgState.activeProxyId) return;
    await submitBatchIpguard("full", [_ipgState.activeProxyId], { force: true });
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => refreshIpguardState({ silent: true }), { once: true });
  } else {
    queueMicrotask(() => refreshIpguardState({ silent: true }));
  }
})();

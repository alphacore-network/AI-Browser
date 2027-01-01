/* Registration Attribution Dashboard (Milestone 4 — mounted inside #regAttributionPanel) */
(() => {
  "use strict";

  const GROUP_DIMENSIONS = [
    { key: "supplier", label: "代理供应商" },
    { key: "subnet24", label: "/24 网段" },
    { key: "asn", label: "ASN" },
    { key: "platform", label: "目标平台" },
    { key: "template_key", label: "SOP 模板" },
  ];

  const attrState = {
    groupBy: "supplier",
    loading: false,
    data: null,
    error: "",
  };

  function _toPctValue(rawRate, part, total) {
    const num = Number(part || 0);
    const den = Number(total || 0);
    if (rawRate != null && Number.isFinite(Number(rawRate))) {
      const v = Number(rawRate);
      if (den > 0 && v > 0 && v <= 1 && Math.abs((num / den) - v) < 0.02) {
        return Math.max(0, Math.min(100, v * 100));
      }
      return Math.max(0, Math.min(100, v));
    }
    return den > 0 ? Math.max(0, Math.min(100, (num / den) * 100)) : 0;
  }

  function _fmtPct(rawRate, part, total) {
    const pct = _toPctValue(rawRate, part, total);
    return `${pct.toFixed(1).replace(/\.0$/, "")}%`;
  }

  function _codeToneClass(code) {
    const k = String(code || "").toUpperCase();
    if (k === "SUCCESS" || k === "COMPLETED") return "is-ok";
    if (k.startsWith("CAPTCHA_") || k.startsWith("TAKEOVER_")) return "is-warn";
    if (k.includes("FAIL") || k.includes("SUSPENDED") || k.includes("REJECT") || k.includes("TIMEOUT")) return "is-err";
    return "is-accent";
  }

  function _dimLabel(key) {
    return GROUP_DIMENSIONS.find((d) => d.key === key)?.label || key;
  }

  function _renderPanel() {
    const host = $("regAttributionPanel");
    if (!host) return;

    const payload = attrState.data || {};
    const activeGroupBy = payload.group_by || attrState.groupBy;
    const summary = payload.summary || {};
    const total = Number(summary.total_attempts ?? summary.total ?? payload.total_attempts ?? 0);
    const succeeded = Number(summary.succeeded ?? 0);
    const failed = Number(summary.failed ?? 0);
    const captchaTriggers = Number(summary.captcha_triggers ?? 0);
    const successPctVal = _toPctValue(summary.success_rate, succeeded, total);
    const successPctText = _fmtPct(summary.success_rate, succeeded, total);
    const captchaPctVal = _toPctValue(summary.captcha_rate, captchaTriggers, total);
    const captchaPctText = _fmtPct(summary.captcha_rate, captchaTriggers, total);

    const groupsRaw = Array.isArray(payload.groups)
      ? payload.groups
      : (Array.isArray(payload.rows)
        ? payload.rows
        : (Array.isArray(payload.items) ? payload.items : []));
    const codesRaw = Array.isArray(payload.codes)
      ? payload.codes
      : Object.entries(payload.by_attribution_code || {}).map(([attribution_code, count]) => ({
          attribution_code,
          count,
        }));

    const tabsHtml = GROUP_DIMENSIONS.map((d) => {
      const active = d.key === activeGroupBy;
      return `<button type="button" class="cx-seg-btn${active ? " active" : ""}" role="tab" aria-selected="${active}" data-reg-attr-group="${esc(d.key)}">${esc(d.label)}</button>`;
    }).join("");

    const groupsRowsHtml = groupsRaw.map((g) => {
      const gTotal = Number(g.total_attempts ?? g.total ?? 0);
      const gOk = Number(g.succeeded || 0);
      const gFail = Number(g.failed || 0);
      const gCap = Number(g.captcha_triggers || 0);
      const gSuccVal = _toPctValue(g.success_rate, gOk, gTotal);
      const gSuccTxt = _fmtPct(g.success_rate, gOk, gTotal);
      const gCapTxt = _fmtPct(g.captcha_rate, gCap, gTotal);
      const topCodes = Array.isArray(g.top_codes) ? g.top_codes : [];
      const topHtml = topCodes.length
        ? topCodes.slice(0, 4).map((tc) => {
            const codeName = typeof tc === "string" ? tc : (tc?.attribution_code || tc?.code || "");
            const codeCnt = typeof tc === "object" && tc?.count != null ? ` ×${tc.count}` : "";
            return `<span class="reg-badge ${_codeToneClass(codeName)} mono">${esc(codeName)}${esc(codeCnt)}</span>`;
          }).join(" ")
        : '<span class="muted">—</span>';

      return `<tr>
        <td><strong class="mono">${esc(g.key || "unknown")}</strong></td>
        <td>
          <strong>${gTotal}</strong>
          <div class="reg-sub">${gOk} 成功 · ${gFail} 失败</div>
        </td>
        <td>
          <div class="reg-actions-inline">
            <strong>${esc(gSuccTxt)}</strong>
            <div class="quota-track" style="width:72px" aria-hidden="true"><span style="width:${gSuccVal.toFixed(1)}%;background:var(--ok)"></span></div>
          </div>
        </td>
        <td>
          <span>${gCap} 次</span>
          <div class="reg-sub">${esc(gCapTxt)}</div>
        </td>
        <td><div class="reg-actions-inline">${topHtml}</div></td>
      </tr>`;
    }).join("");

    const codesRowsHtml = codesRaw.map((c) => {
      const code = String(c.attribution_code || c.code || "UNKNOWN");
      const count = Number(c.count || 0);
      const shareVal = total > 0 ? Math.max(0, Math.min(100, (count / total) * 100)) : 0;
      const shareTxt = `${shareVal.toFixed(1).replace(/\.0$/, "")}%`;
      return `<tr>
        <td><span class="reg-badge ${_codeToneClass(code)} mono">${esc(code)}</span></td>
        <td><strong>${count}</strong></td>
        <td>
          <div class="reg-actions-inline">
            <span class="mono">${esc(shareTxt)}</span>
            <div class="quota-track" style="width:110px" aria-hidden="true"><span style="width:${shareVal.toFixed(1)}%;background:var(--accent)"></span></div>
          </div>
        </td>
      </tr>`;
    }).join("");

    const statusLine = attrState.loading
      ? "正在统计归因数据…"
      : (attrState.error ? attrState.error : `维度：${_dimLabel(activeGroupBy)}`);

    host.innerHTML = `
      <div class="card reg-card">
        <div class="reg-toolbar">
          <div class="reg-toolbar-copy">
            <strong>供应商 / /24 网段 / ASN 归因看板</strong>
            <span class="muted" id="regAttrStatusText">${esc(statusLine)}</span>
          </div>
          <div class="cx-seg" id="regAttrGroupTabs" role="tablist" aria-label="归因聚合维度">
            ${tabsHtml}
          </div>
          <div class="reg-actions-inline">
            <button type="button" class="btn small" id="regAttrRefreshBtn" ${attrState.loading ? "disabled" : ""}>
              <svg class="i" aria-hidden="true"><use href="#i-refresh"/></svg>
              <span>刷新归因</span>
            </button>
            <button type="button" class="btn small primary" id="regAttrExportBtn">
              <svg class="i" aria-hidden="true"><use href="#i-export"/></svg>
              <span>导出 CSV</span>
            </button>
          </div>
        </div>
      </div>

      <section class="quota in-scroll reg-kpi-grid" id="regAttrSummaryCards" aria-label="归因核心指标">
        <div class="quota-card">
          <div class="quota-top"><span class="quota-label">总尝试次数</span><span class="quota-meta">全维度样本</span></div>
          <div class="quota-main"><div class="quota-value"><strong id="regAttrTotalVal">${total}</strong><span class="quota-limit">${succeeded} 成功 · ${failed} 失败</span></div></div>
        </div>
        <div class="quota-card">
          <div class="quota-top"><span class="quota-label">整体成功率</span><span class="quota-meta">通过并锁定 IP</span></div>
          <div class="quota-main"><div class="quota-value"><strong id="regAttrSuccessRateVal">${esc(successPctText)}</strong><span class="quota-limit">${succeeded} / ${total}</span></div></div>
          <div class="quota-track" aria-hidden="true"><span style="width:${successPctVal.toFixed(1)}%;background:var(--ok)"></span></div>
        </div>
        <div class="quota-card">
          <div class="quota-top"><span class="quota-label">人机验证触发</span><span class="quota-meta">CAPTCHA / 挑战率</span></div>
          <div class="quota-main"><div class="quota-value"><strong id="regAttrCaptchaVal">${captchaTriggers}</strong><span class="quota-limit">${esc(captchaPctText)}</span></div></div>
          <div class="quota-track" aria-hidden="true"><span style="width:${captchaPctVal.toFixed(1)}%;background:#d97706"></span></div>
        </div>
        <div class="quota-card">
          <div class="quota-top"><span class="quota-label">归因分组数</span><span class="quota-meta">${esc(_dimLabel(activeGroupBy))}</span></div>
          <div class="quota-main"><div class="quota-value"><strong id="regAttrGroupCountVal">${groupsRaw.length}</strong><span class="quota-limit">${codesRaw.length} 类归因码</span></div></div>
        </div>
      </section>

      <div class="card reg-card">
        <div class="panel-head">
          <span>维度归因明细 <span class="panel-count" id="regAttrGroupCount">${groupsRaw.length}</span></span>
          <span class="muted" style="font-size:12px">对比各供应商、/24 子网与 ASN 存活率及验证触发率</span>
        </div>
        <div class="reg-table-wrap">
          <table class="grid reg-table" id="regAttrGroupsTable" aria-label="维度归因明细列表">
            <thead>
              <tr>
                <th scope="col">${esc(_dimLabel(activeGroupBy))}</th>
                <th scope="col">尝试 / 成功 / 失败</th>
                <th scope="col">成功率</th>
                <th scope="col">验证码触发</th>
                <th scope="col">主要归因码</th>
              </tr>
            </thead>
            <tbody id="regAttrGroupsRows">${groupsRowsHtml}</tbody>
          </table>
        </div>
        <div class="panel-empty-clean" id="regAttrGroupsEmpty" ${groupsRaw.length ? "hidden" : ""}>
          <span class="empty-badge"><svg class="i"><use href="#i-spark"/></svg></span>
          <strong>暂无归因分组统计</strong>
          <span>执行批量注册任务后，系统将自动按所选维度聚合成功与风控归因数据</span>
        </div>
      </div>

      <div class="card reg-card">
        <div class="panel-head">
          <span>归因码分布统计 <span class="panel-count" id="regAttrCodesCount">${codesRaw.length}</span></span>
          <span class="muted" style="font-size:12px">区分站点前网络故障与站点后风控隔离</span>
        </div>
        <div class="reg-table-wrap">
          <table class="grid reg-table" id="regAttrCodesTable" aria-label="归因码分布统计列表">
            <thead>
              <tr>
                <th scope="col">归因码</th>
                <th scope="col">次数</th>
                <th scope="col">占比</th>
              </tr>
            </thead>
            <tbody id="regAttrCodesRows">${codesRowsHtml}</tbody>
          </table>
        </div>
        <div class="panel-empty-clean" id="regAttrCodesEmpty" ${codesRaw.length ? "hidden" : ""}>
          <span class="empty-badge"><svg class="i"><use href="#i-log"/></svg></span>
          <strong>暂无归因码分布数据</strong>
          <span>完成或失败的注册尝试都会记录精确的结构化归因码</span>
        </div>
      </div>
    `;
  }

  async function loadRegAttribution(groupByOverride = "") {
    if (groupByOverride) attrState.groupBy = groupByOverride;
    attrState.loading = true;
    attrState.error = "";
    _renderPanel();
    try {
      const data = await api(`/registration/attribution?group_by=${encodeURIComponent(attrState.groupBy)}`);
      attrState.data = data || {};
    } catch (err) {
      attrState.error = err?.message || "加载归因统计失败";
      if (state.page === "registration") {
        toast(attrState.error, true);
      }
    } finally {
      attrState.loading = false;
      _renderPanel();
    }
  }

  async function exportAttributionCsv() {
    try {
      const res = await authedFetch(
        `/registration/attribution/export.csv?group_by=${encodeURIComponent(attrState.groupBy)}`
      );
      if (!res.ok) throw new Error(`导出失败 (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `registration-attribution-${attrState.groupBy}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("已导出归因统计 CSV");
    } catch (err) {
      toast(err?.message || "导出归因 CSV 失败", true);
    }
  }

  window.loadRegAttribution = loadRegAttribution;

  const host = $("regAttributionPanel");
  if (host) {
    host.addEventListener("click", (e) => {
      const grpBtn = e.target.closest("[data-reg-attr-group]");
      if (grpBtn) {
        const next = grpBtn.dataset.regAttrGroup;
        if (next && next !== attrState.groupBy) {
          loadRegAttribution(next);
        }
        return;
      }
      if (e.target.closest("#regAttrRefreshBtn")) {
        loadRegAttribution();
        return;
      }
      if (e.target.closest("#regAttrExportBtn")) {
        exportAttributionCsv();
      }
    });
  }

  document.addEventListener("moltskin:reg-attribution-show", () => {
    if (!attrState.data && !attrState.loading) {
      loadRegAttribution();
    } else {
      _renderPanel();
    }
  });

  if ($("regTabAttribution") && !$("regTabAttribution").hidden) {
    loadRegAttribution();
  }
})();

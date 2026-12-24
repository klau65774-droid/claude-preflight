(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri?.core?.invoke;
  const listen = tauri?.event?.listen;

  const state = {
    config: null,
    persistent: null,
    lastReport: null,
    mihomoLive: null,
    selectedGroup: null,
    busy: false,
    dismissTimer: null,
    modalResolve: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function profileLabel(profile) {
    return profile === "paranoid" ? "偏执锁定" : "严格分层";
  }

  function severityLabel(sev) {
    const map = { pass: "通过", info: "提示", warn: "警告", fail: "拦截" };
    return map[sev] || sev;
  }

  function verdictShortLabel(verdict) {
    const map = { green: "放行", yellow: "警告", red: "拦截" };
    return map[verdict] || verdict;
  }

  function riskTierLabel(tier) {
    const map = { low: "低风险", medium: "中风险", high: "高风险", unknown: "未知" };
    return map[tier] || "未知";
  }

  function mihomoModeLabel(mode) {
    const map = { rule: "规则模式", global: "全局模式", direct: "直连模式" };
    return map[String(mode || "").toLowerCase()] || mode || "未知";
  }

  function proxyTargetLabel(name) {
    if (name === null || name === undefined) return "";
    const raw = String(name);
    const map = {
      DIRECT: "直连",
      REJECT: "拒绝",
      "REJECT-DROP": "静默丢弃",
      PASS: "放行",
      GLOBAL: "全局",
    };
    return map[raw.toUpperCase()] || raw;
  }

  function formatEndpointLabel(endpoint) {
    const raw = String(endpoint || "");
    if (raw.startsWith("pipe:")) {
      return `命名管道 ${raw.slice(5)}`;
    }
    return raw;
  }

  function groupTypeLabel(t) {
    const key = String(t || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    const map = {
      selector: "手动选择",
      urltest: "自动测速",
      fallback: "故障转移",
      loadbalance: "负载均衡",
      relay: "链式代理",
      direct: "直连",
      reject: "拒绝",
      rejectdrop: "静默丢弃",
      pass: "放行",
      compatible: "兼容",
      unknown: "未知",
    };
    return map[key] || t;
  }

  function ruleTypeLabel(t) {
    const key = String(t || "").toLowerCase().replace(/[^a-z]/g, "");
    const map = {
      domain: "完整域名",
      domainsuffix: "域名后缀",
      domainkeyword: "域名关键词",
      domainregex: "正则域名",
      domainwildcard: "通配域名",
      geosite: "地理域名集",
      ruleset: "规则集",
      match: "兜底规则",
      modedirect: "直连模式",
      modeglobal: "全局模式",
      implicitmatch: "默认兜底",
    };
    return map[key] || t;
  }

  function formatRuleMatch(ruleType, payload) {
    const label = ruleTypeLabel(ruleType);
    const norm = String(ruleType || "").toLowerCase().replace(/[^a-z]/g, "");
    const p = String(payload || "").trim();
    if (!p || norm === "modedirect" || norm === "modeglobal" || norm === "implicitmatch") {
      return label;
    }
    return `${label} ${p}`;
  }

  function healActionLabel(action) {
    const map = {
      kill_claude_processes: "终止残留 Claude 进程",
      close_anthropic_connections: "关闭 Anthropic 连接",
      switch_proxy_node: "切换代理节点",
      flush_dns: "刷新 DNS 缓存",
      reverify_candidate: "复检候选节点",
      rollback_proxy_node: "回滚代理节点",
      reverify_full: "全量环境复检",
    };
    return map[action] || action;
  }

  function modeDisplayName(mode) {
    if (mode === "desktop") return "Claude Desktop";
    if (mode === "code") return "Claude Code";
    return "环境自检";
  }

  function showToast(elId, msg, isErr = false) {
    const el = $(elId);
    if (!el) return;
    el.textContent = msg;
    el.style.color = isErr ? "var(--red)" : "var(--green)";
    clearTimeout(el._timer);
    el._timer = setTimeout(() => {
      el.textContent = "";
    }, 5000);
  }

  function openModal(title, bodyText) {
    closeModal(false);
    $("modalTitle").textContent = title;
    $("modalBody").textContent = bodyText;
    const footer = $("modalFooter");
    if (footer) {
      footer.innerHTML = `<button id="btnModalOk" class="btn primary">知道了</button>`;
      $("btnModalOk").addEventListener("click", () => closeModal(false));
    }
    $("modalOverlay").classList.remove("hidden");
  }

  function openConfirmModal(title, bodyText, confirmLabel = "确认继续") {
    closeModal(false);
    $("modalTitle").textContent = title;
    $("modalBody").textContent = bodyText;
    const footer = $("modalFooter");
    return new Promise((resolve) => {
      state.modalResolve = resolve;
      if (footer) {
        footer.innerHTML = `
          <button id="btnModalCancel" class="btn secondary">取消</button>
          <button id="btnModalConfirm" class="btn warn">${esc(confirmLabel)}</button>`;
        $("btnModalCancel").addEventListener("click", () => closeModal(false));
        $("btnModalConfirm").addEventListener("click", () => closeModal(true));
      }
      $("modalOverlay").classList.remove("hidden");
    });
  }

  function closeModal(result = false) {
    $("modalOverlay").classList.add("hidden");
    if (state.modalResolve) {
      const resolver = state.modalResolve;
      state.modalResolve = null;
      resolver(Boolean(result));
    }
  }

  function cancelDismissCountdown() {
    if (state.dismissTimer) {
      clearInterval(state.dismissTimer);
      state.dismissTimer = null;
    }
  }

  function setBusy(flag) {
    state.busy = flag;
    for (const id of [
      "btnProfileStrict",
      "btnProfileParanoid",
      "btnActionDesktop",
      "btnActionCode",
      "btnActionCheckHeal",
      "btnActionReadOnly",
      "btnQuickSwitch",
      "btnManualKill",
      "btnManualCloseConn",
      "btnManualFlushDns",
      "btnManualLaunchCode",
    ]) {
      const btn = $(id);
      if (btn) btn.disabled = flag;
    }
    $("verdictActions")
      ?.querySelectorAll("button")
      .forEach((btn) => {
        btn.disabled = flag;
      });
    if (!flag) {
      updateManualLaunchCodeState();
    }
    $("progressCard").classList.toggle("hidden", !flag);
    if (flag) {
      $("progressMsg").textContent = "正在执行启动前检查...";
      $("progressPct").textContent = "5%";
      $("progressFill").style.width = "5%";
    }
  }

  function updateManualLaunchCodeState() {
    const btn = $("btnManualLaunchCode");
    if (!btn) return;
    const report = state.lastReport;
    const profileMismatch = Boolean(report && report.profile !== currentProfile());
    const isRed = Boolean(report && report.verdict === "red");
    const isUnlaunchableYellow = Boolean(
      report && report.verdict === "yellow" && !report.can_force_launch
    );
    const canLaunch = Boolean(report && !profileMismatch && !isRed && !isUnlaunchableYellow);
    btn.disabled = state.busy || !canLaunch;
    if (!report) {
      btn.title = "请先完成环境检查后再启动 Claude Code";
    } else if (profileMismatch) {
      btn.title = "策略档位已切换，请先完成当前档位复检后再启动 Claude Code";
    } else if (isRed) {
      btn.title = "当前存在硬红灯阻断，禁止启动 Claude Code；请先修复并复检";
    } else if (isUnlaunchableYellow) {
      btn.title = "当前策略不允许在警告状态下强行启动 Claude Code；请先修复并复检";
    } else if (report.verdict === "yellow") {
      btn.title = "当前存在软警告，点击后需确认风险再以隔离代理启动 Claude Code";
    } else {
      btn.title = "以隔离干净代理环境变量启动 Claude Code（不污染全局环境变量）";
    }
  }

  function invalidateReport(title, desc) {
    cancelDismissCountdown();
    state.lastReport = null;
    $("verdictBanner").className = "verdict-banner idle";
    $("verdictBadge").textContent = "待复检";
    $("verdictTitle").textContent = title;
    $("verdictDesc").textContent = desc;
    $("verdictActions").innerHTML = "";
    updateManualLaunchCodeState();
  }

  function invalidateReportForProfileChange(profile) {
    const profLabel = profileLabel(profile);
    invalidateReport(
      `已切换至「${profLabel}」— 正在按新策略重新检查`,
      "旧策略档位的检查结果与启动按钮已立即失效，等待新策略复检完成。"
    );
  }

  function buildSessionSnapshotFromReport(report) {
    if (!report?.ip_check?.anthropic_exit_ip || !report?.ip_check?.anthropic_country) {
      return null;
    }
    return {
      timestamp: report.timestamp || new Date().toISOString(),
      exit_ip: report.ip_check.anthropic_exit_ip,
      country_code: report.ip_check.anthropic_country,
      asn: report.ip_check.anthropic_asn ?? null,
      org: report.ip_check.anthropic_org ?? null,
      selector_group: report.routing?.primary_selector_group ?? null,
      selected_node: report.routing?.primary_selected_node ?? null,
      leaf_node: report.routing?.primary_leaf_node ?? null,
      purity_score: report.ip_check.purity_score ?? 0,
    };
  }

  function parseCommandArgs(raw) {
    const text = String(raw ?? "").trim();
    if (!text) return [];
    const args = [];
    let cur = "";
    let quote = null;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (quote) {
        if (ch === quote) {
          quote = null;
        } else {
          cur += ch;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (/\s/.test(ch)) {
        if (cur.length > 0) {
          args.push(cur);
          cur = "";
        }
      } else {
        cur += ch;
      }
    }
    if (cur.length > 0) args.push(cur);
    return args;
  }

  function formatCommandArgs(args) {
    return (args || [])
      .map((a) => (/\s/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))
      .join(" ");
  }

  function currentProfile() {
    return state.config?.policy_profile === "paranoid" ? "paranoid" : "strict";
  }

  function applyHeaderConfigToUi() {
    const c = state.config;
    if (!c) return;
    const prof = currentProfile();
    $("btnProfileStrict").classList.toggle("active", prof === "strict");
    $("btnProfileParanoid").classList.toggle("active", prof === "paranoid");
    $("chkAutoHeal").checked = Boolean(c.auto_heal_enabled);
    $("chkSentinel").checked = Boolean(c.session_sentinel_enabled);
  }

  function applySettingsFormFromConfig() {
    const c = state.config;
    if (!c) return;

    // Settings form fields
    $("cfgWhitelistedCountries").value = (c.whitelisted_countries || []).join(",");
    $("cfgRestrictedCountries").value = (c.restricted_countries || []).join(",");
    $("cfgPinnedAsns").value = (c.pinned_asns || []).join(",");
    $("cfgStrictPurity").value = c.strict_min_purity ?? 65;
    $("cfgParanoidPurity").value = c.paranoid_min_purity ?? 80;
    $("cfgSentinelInterval").value = c.sentinel_interval_secs ?? 30;
    $("cfgMaxClockDrift").value = c.max_clock_drift_secs ?? 30;
    $("cfgParanoidIpDrift").checked = Boolean(c.paranoid_block_ip_drift);
    $("cfgParanoidTzBlock").checked = Boolean(c.paranoid_block_timezone_mismatch);
    $("cfgSentinelAutoKill").checked = Boolean(c.sentinel_auto_kill_in_paranoid);
    $("cfgAutoDismiss").checked = Boolean(c.auto_dismiss_after_launch);

    $("cfgDesktopAumid").value = c.claude_desktop_aumid || "";
    $("cfgDesktopCustomPath").value = c.claude_desktop_custom_path || "";
    $("cfgCodeCustomPath").value = c.claude_code_custom_path || "";
    $("cfgCodeWorkdir").value = c.claude_code_workdir || "";
    $("cfgCodeArgs").value = formatCommandArgs(c.claude_code_args);
    $("cfgCodeInjectProxy").checked = Boolean(c.claude_code_inject_proxy);
    $("cfgCodeStripBadEnv").checked = Boolean(c.claude_code_strip_bad_env);

    $("cfgKeyIpqs").value = c.api_keys?.ipqs_api_key || "";
    $("cfgKeyAbuse").value = c.api_keys?.abuseipdb_api_key || "";
    $("cfgKeyIpinfo").value = c.api_keys?.ipinfo_token || "";
    $("cfgKeyIpapi").value = c.api_keys?.ipapi_is_key || "";

    $("cfgClashDir").value = c.clash_verge_dir || "";
    $("cfgMihomoEndpoint").value = c.mihomo_endpoint_override || "";
    $("cfgMihomoSecret").value = c.mihomo_secret_override || "";
    $("cfgMixedPort").value = c.mixed_port_override ?? "";
  }

  function applyConfigToUi() {
    applyHeaderConfigToUi();
    applySettingsFormFromConfig();
    renderWhitelist();
  }

  async function persistConfigPartial(patchFn) {
    if (!state.config) return false;
    try {
      patchFn(state.config);
      state.config = await invoke("save_config", { config: state.config });
      // Only update header toggles & whitelist so unsaved Settings form edits are not clobbered
      applyHeaderConfigToUi();
      renderWhitelist();
      return true;
    } catch (e) {
      openModal("保存配置失败", String(e));
      return false;
    }
  }

  async function switchPolicyProfile(nextProfile) {
    if (state.busy || !state.config) return;
    if (currentProfile() === nextProfile) return;
    const saved = await persistConfigPartial((c) => {
      c.policy_profile = nextProfile;
    });
    if (!saved) return;
    invalidateReportForProfileChange(nextProfile);
    await runWorkflow("checkonly", false, false);
  }

  async function autoSaveWhitelist(msg) {
    try {
      state.config = await invoke("save_config", { config: state.config });
      renderWhitelist();
      renderNodesTab();
      if (msg) showToast("nodesToast", msg);
    } catch (e) {
      showToast("nodesToast", `白名单保存失败：${e}`, true);
    }
  }

  async function loadConfigAndState() {
    state.config = await invoke("get_config");
    state.persistent = await invoke("get_state");
    applyConfigToUi();
    renderStateHistory();
    const sentStatus = await invoke("get_sentinel_status_cmd");
    renderSentinelStatus(sentStatus);
  }

  async function refreshMihomoGroups() {
    try {
      const live = await invoke("fetch_mihomo_groups_cmd");
      state.mihomoLive = live;
      $("mihomoHeaderMeta").textContent =
        `Mihomo ${live.version} · ${proxyTargetLabel(live.primary_anthropic_group) || "?"} -> ${proxyTargetLabel(live.primary_leaf_node) || "?"}`;
      $("nodesEndpointInfo").textContent =
        `已连接 ${formatEndpointLabel(live.endpoint)}（Mihomo ${live.version}）| 当前 AI 出站：${proxyTargetLabel(live.primary_leaf_node) || "?"}`;

      if (!state.selectedGroup || !live.groups.some((g) => g.name === state.selectedGroup)) {
        state.selectedGroup =
          live.recommended_group ||
          live.groups.find((g) => g.selectable)?.name ||
          live.groups[0]?.name ||
          null;
      }
      renderQuickSwitcher();
      renderNodesTab();
    } catch (e) {
      $("nodesEndpointInfo").textContent = `无法连接 Mihomo：${e}`;
    }
  }

  function renderQuickSwitcher() {
    const live = state.mihomoLive;
    const gSel = $("quickGroupSelect");
    const nSel = $("quickNodeSelect");
    if (!live || !gSel || !nSel) return;

    const selectable = live.groups.filter((g) => g.selectable);
    const prevGroup = gSel.value || live.recommended_group || selectable[0]?.name || "";
    gSel.innerHTML = selectable
      .map(
        (g) =>
          `<option value="${esc(g.name)}" ${g.name === prevGroup ? "selected" : ""}>${esc(proxyTargetLabel(g.name))}（${esc(proxyTargetLabel(g.now) || "-")}）</option>`
      )
      .join("");

    populateQuickNodes();
  }

  function populateQuickNodes() {
    const live = state.mihomoLive;
    const gSel = $("quickGroupSelect");
    const nSel = $("quickNodeSelect");
    if (!live || !gSel || !nSel) return;
    const grp = live.groups.find((g) => g.name === gSel.value);
    if (!grp) {
      nSel.innerHTML = "";
      return;
    }
    nSel.innerHTML = grp.nodes
      .map((n) => {
        const tag = n.is_restricted_region
          ? " [受限!]"
          : n.inferred_region
            ? ` [${n.inferred_region}]`
            : "";
        const delay = n.delay_ms ? ` · ${n.delay_ms}ms` : "";
        return `<option value="${esc(n.name)}" ${n.name === grp.now ? "selected" : ""}>${esc(proxyTargetLabel(n.name))}${tag}${delay}</option>`;
      })
      .join("");
  }

  function renderNodesTab() {
    const live = state.mihomoLive;
    if (!live) return;
    const showAll = $("chkShowAllGroups").checked;
    const groups = live.groups.filter((g) => showAll || g.selectable);

    $("groupsList").innerHTML = groups
      .map(
        (g) => `
      <div class="group-item ${g.name === state.selectedGroup ? "active" : ""}" data-group="${esc(g.name)}">
        <div class="node-name">${esc(proxyTargetLabel(g.name))}</div>
        <div class="node-meta">${esc(groupTypeLabel(g.group_type))} · 当前：${esc(proxyTargetLabel(g.now) || "-")}（${g.nodes.length}）</div>
      </div>`
      )
      .join("");

    $("groupsList").querySelectorAll(".group-item").forEach((el) => {
      el.addEventListener("click", () => {
        state.selectedGroup = el.dataset.group;
        renderNodesTab();
      });
    });

    const grp = live.groups.find((g) => g.name === state.selectedGroup);
    if (!grp) {
      $("groupNodesList").innerHTML = `<div class="empty-hint">请选择左侧策略组</div>`;
      return;
    }

    const filter = ($("nodeSearchInput").value || "").trim().toLowerCase();
    const filtered = grp.nodes.filter((n) => {
      if (!filter) return true;
      return (
        n.name.toLowerCase().includes(filter) ||
        proxyTargetLabel(n.name).toLowerCase().includes(filter) ||
        (n.inferred_region || "").toLowerCase().includes(filter) ||
        n.node_type.toLowerCase().includes(filter) ||
        groupTypeLabel(n.node_type).toLowerCase().includes(filter)
      );
    });

    const wl = state.config?.whitelist_nodes || [];
    $("groupNodesList").innerHTML = filtered
      .map((n) => {
        const isCurrent = grp.now === n.name;
        const inWl = wl.some((w) => w.group === grp.name && w.node === n.name);
        const nodeTypeText = groupTypeLabel(n.node_type);
        const regionBadge = n.is_restricted_region
          ? `<span class="pill fail">受限 ${esc(n.inferred_region || "")}</span>`
          : n.inferred_region
            ? `<span class="pill pass">${esc(n.inferred_region)}</span>`
            : `<span class="pill info">${esc(nodeTypeText)}</span>`;
        const delayStr = n.delay_ms ? `${n.delay_ms}ms` : "未测速";
        const typeMeta = n.inferred_region ? ` <span>${esc(nodeTypeText)}</span>` : "";
        return `
        <div class="node-item ${isCurrent ? "current" : ""} ${n.is_restricted_region ? "restricted" : ""}">
          <div style="min-width:0;flex:1;">
            <div class="node-name">${isCurrent ? "● " : ""}${esc(proxyTargetLabel(n.name))}</div>
            <div class="node-meta">${regionBadge}${typeMeta} · <span>${esc(delayStr)}</span>${n.now ? ` · &rarr; ${esc(proxyTargetLabel(n.now))}` : ""}</div>
          </div>
          <div class="row-gap" style="flex-shrink:0;">
            ${grp.selectable ? `<button class="btn small secondary btn-node-switch" data-group="${esc(grp.name)}" data-node="${esc(n.name)}">切换</button>` : ""}
            ${
              grp.selectable
                ? `<button class="btn small ${inWl ? "secondary" : "primary"} btn-node-wl" data-group="${esc(grp.name)}" data-node="${esc(n.name)}" ${inWl ? "disabled" : ""}>${inWl ? "已在白名单" : "+ 白名单"}</button>`
                : ""
            }
          </div>
        </div>`;
      })
      .join("");

    $("groupNodesList").querySelectorAll(".btn-node-switch").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (state.busy) return;
        try {
          const res = await invoke("manual_switch_node_cmd", {
            group: btn.dataset.group,
            node: btn.dataset.node,
          });
          showToast("nodesToast", res.message, !res.ok);
          if (res.ok) {
            invalidateReport(
              "代理节点已手动切换 — 需要重新检查",
              "出站节点已变更，旧检查报告与启动按钮已立即失效。请返回主面板执行环境检查后再启动。"
            );
          }
          await refreshMihomoGroups();
        } catch (e) {
          showToast("nodesToast", `切换失败：${e}`, true);
        }
      });
    });

    $("groupNodesList").querySelectorAll(".btn-node-wl").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const group = btn.dataset.group;
        const node = btn.dataset.node;
        if (!state.config.whitelist_nodes) state.config.whitelist_nodes = [];
        if (!state.config.whitelist_nodes.some((w) => w.group === group && w.node === node)) {
          state.config.whitelist_nodes.push({ group, node });
          await autoSaveWhitelist(`已添加并保存白名单节点：${proxyTargetLabel(node)}`);
        }
      });
    });
  }

  function renderWhitelist() {
    const wl = state.config?.whitelist_nodes || [];
    const el = $("whitelistList");
    if (!el) return;
    if (wl.length === 0) {
      el.innerHTML = `<div class="empty-hint">尚未添加白名单节点。<br/>从中间列表点击「+ 白名单」按优先级添加。</div>`;
      return;
    }
    el.innerHTML = wl
      .map(
        (w, i) => `
      <div class="wl-item">
        <div style="min-width:0;flex:1;">
          <div class="node-name">#${i + 1} ${esc(proxyTargetLabel(w.node))}</div>
          <div class="node-meta">策略组：${esc(proxyTargetLabel(w.group))}</div>
        </div>
        <div class="row-gap" style="flex-shrink:0;">
          <button class="btn small secondary btn-wl-up" data-idx="${i}" ${i === 0 ? "disabled" : ""}>▲</button>
          <button class="btn small secondary btn-wl-dn" data-idx="${i}" ${i === wl.length - 1 ? "disabled" : ""}>▼</button>
          <button class="btn small danger-outline btn-wl-del" data-idx="${i}">✕</button>
        </div>
      </div>`
      )
      .join("");

    el.querySelectorAll(".btn-wl-up").forEach((b) => {
      b.addEventListener("click", async () => {
        const idx = Number(b.dataset.idx);
        if (idx > 0) {
          [wl[idx - 1], wl[idx]] = [wl[idx], wl[idx - 1]];
          await autoSaveWhitelist("已更新白名单优先级顺序");
        }
      });
    });
    el.querySelectorAll(".btn-wl-dn").forEach((b) => {
      b.addEventListener("click", async () => {
        const idx = Number(b.dataset.idx);
        if (idx < wl.length - 1) {
          [wl[idx + 1], wl[idx]] = [wl[idx], wl[idx + 1]];
          await autoSaveWhitelist("已更新白名单优先级顺序");
        }
      });
    });
    el.querySelectorAll(".btn-wl-del").forEach((b) => {
      b.addEventListener("click", async () => {
        const idx = Number(b.dataset.idx);
        wl.splice(idx, 1);
        await autoSaveWhitelist("已移除白名单节点并保存");
      });
    });
  }

  function renderReport(report, intendedLaunchMode) {
    state.lastReport = report;
    updateManualLaunchCodeState();
    const banner = $("verdictBanner");
    banner.className = `verdict-banner ${report.verdict}`;

    const badgeMap = { green: "全部通过", yellow: "软警告", red: "已拦截" };
    $("verdictBadge").textContent = badgeMap[report.verdict] || "已完成";

    const profLabel = profileLabel(report.profile);
    if (report.verdict === "green") {
      $("verdictTitle").textContent = `全部合规放行（${profLabel} · ${report.duration_ms}ms）`;
      $("verdictDesc").textContent =
        "Anthropic 出口 IP、纯净度、全域名分流、残留隔离与网络卫生均通过验证。";
    } else if (report.verdict === "yellow") {
      $("verdictTitle").textContent = `存在 ${report.warning_reasons.length} 项软警告 — 需手动确认（${profLabel}）`;
      $("verdictDesc").textContent = report.warning_reasons.slice(0, 2).join(" | ");
    } else {
      $("verdictTitle").textContent = `硬拦截：存在 ${report.blocking_reasons.length} 项高危问题（${profLabel}）`;
      $("verdictDesc").textContent = report.blocking_reasons.slice(0, 2).join(" | ");
    }

    // Verdict contextual action buttons
    const actEl = $("verdictActions");
    actEl.innerHTML = "";
    if (report.verdict === "green") {
      actEl.innerHTML = `
        <button id="btnLaunchNowDesktop" class="btn primary">启动 Claude Desktop</button>
        <button id="btnLaunchNowCode" class="btn secondary">启动 Claude Code</button>`;
      $("btnLaunchNowDesktop").addEventListener("click", () => doLaunch("desktop", report));
      $("btnLaunchNowCode").addEventListener("click", () => doLaunch("code", report));
    } else if (report.verdict === "yellow" && report.can_force_launch) {
      if (intendedLaunchMode === "desktop" || intendedLaunchMode === "code") {
        const label =
          intendedLaunchMode === "code"
            ? "确认风险并启动 Claude Code"
            : "确认风险并启动 Claude Desktop";
        actEl.innerHTML = `<button id="btnConfirmYellowLaunch" class="btn warn">${label}</button>`;
        $("btnConfirmYellowLaunch").addEventListener("click", () =>
          doLaunch(intendedLaunchMode, report)
        );
      } else {
        actEl.innerHTML = `
          <button id="btnConfirmYellowDesktop" class="btn warn">确认风险并启动 Claude Desktop</button>
          <button id="btnConfirmYellowCode" class="btn secondary">确认风险并启动 Claude Code</button>`;
        $("btnConfirmYellowDesktop").addEventListener("click", () => doLaunch("desktop", report));
        $("btnConfirmYellowCode").addEventListener("click", () => doLaunch("code", report));
      }
    } else if (report.verdict === "red") {
      actEl.innerHTML = `<span class="pill fail">禁止强行启动 · 请先修复</span>`;
    }

    // Telemetry Cards
    const ip = report.ip_check;
    $("metricIp").textContent = ip.anthropic_exit_ip
      ? `${ip.anthropic_exit_ip} (${ip.anthropic_country || "??"})`
      : "探测失败";
    $("metricIpSub").textContent =
      `CF 节点 ${ip.anthropic_colo || "?"} · AS${ip.anthropic_asn || "?"} ${ip.anthropic_org || ""} | 默认出口：${ip.default_country || "?"}`;

    $("metricPurity").textContent = `${ip.purity_score} / 100（${riskTierLabel(ip.risk_tier)}）`;
    $("metricPurity").style.color =
      ip.risk_tier === "unknown"
        ? "var(--yellow)"
        : ip.purity_score >= 80
          ? "var(--green)"
          : ip.purity_score >= 55
            ? "var(--yellow)"
            : "var(--red)";
    $("metricPuritySub").textContent = ip.purity_reasons.join("；") || "多源验证";

    const rt = report.routing;
    $("metricNode").textContent = proxyTargetLabel(rt.primary_leaf_node) || "未知";
    $("metricNodeSub").textContent = rt.mihomo_connected
      ? `${proxyTargetLabel(rt.primary_anthropic_group) || "?"} · 手动选择组：${proxyTargetLabel(rt.primary_selector_group) || "?"}（${rt.primary_inferred_region || "?"}）`
      : rt.mihomo_error || "Mihomo 未连接";

    const net = report.network;
    const procs = report.residual.claude_desktop_processes.length + report.residual.claude_code_processes.length;
    const conns = report.residual.active_anthropic_connections.length;
    $("metricHygiene").textContent =
      `TUN ${net.tun_adapter_up ? "运行中" : "未开启"} · 残留 ${procs} 进程 / ${conns} 连接`;
    $("metricHygieneSub").textContent =
      `代理端口 :${net.mixed_port}（${net.mixed_port_listening ? "正常" : "未监听"}）· Fake-IP：${net.fake_ip_active ? "已生效" : "未生效"} · IPv6 泄漏：${ip.ipv6_leak_detected ? "是" : "否"}`;

    // Auto-Heal Log
    const hl = report.heal_log;
    $("healLogCard").classList.toggle("hidden", !hl || !hl.triggered);
    if (hl && hl.triggered) {
      $("healLogBadge").className = `pill ${hl.succeeded ? "pass" : "fail"}`;
      $("healLogBadge").textContent = hl.succeeded
        ? `修复成功（共 ${hl.steps.length} 步）`
        : `修复未完全通过（共 ${hl.steps.length} 步）`;
      $("healStepsList").innerHTML = hl.steps
        .map(
          (s) => `
        <div class="heal-step">
          <div style="display:flex;align-items:center;gap:8px;min-width:0;">
            <span class="pill ${s.success ? "pass" : "fail"}">${s.success ? "成功" : "失败"}</span>
            <strong>${esc(healActionLabel(s.action))}</strong>
            ${s.target ? `<span class="muted">（${esc(s.target)}）</span>` : ""}
            <span>${esc(s.detail)}</span>
          </div>
          <span class="muted mono" style="flex-shrink:0;">${s.duration_ms}ms</span>
        </div>`
        )
        .join("");
    }

    // Checks List
    const fails = report.checks.filter((c) => c.severity === "fail").length;
    const warns = report.checks.filter((c) => c.severity === "warn").length;
    const passes = report.checks.filter((c) => c.severity === "pass").length;
    $("checksSummary").textContent = `通过 ${passes} · 警告 ${warns} · 拦截 ${fails}`;

    $("checksList").innerHTML = report.checks
      .map(
        (c) => `
      <div class="check-row ${c.severity}">
        <span class="pill ${c.severity}">${esc(severityLabel(c.severity))}</span>
        <div class="check-body">
          <div class="check-title">${esc(c.title)}</div>
          <div class="check-summary">${esc(c.summary)}</div>
          ${c.detail ? `<div class="check-detail">${esc(c.detail)}</div>` : ""}
          ${c.remediation ? `<div class="check-rem">建议：${esc(c.remediation)}</div>` : ""}
        </div>
      </div>`
      )
      .join("");

    // Routing Table
    $("routingMeta").textContent = rt.mihomo_connected
      ? `模式：${mihomoModeLabel(rt.mihomo_mode)} · 核心泄漏：${rt.core_leaks.length}`
      : "未连接";
    if (!rt.domains || rt.domains.length === 0) {
      $("routingTableBody").innerHTML = `<tr><td colspan="4" class="empty-cell">无路由审计数据</td></tr>`;
    } else {
      $("routingTableBody").innerHTML = rt.domains
        .map((d) => {
          const bad = d.is_direct_or_reject || d.is_restricted_node;
          const badge = bad
            ? `<span class="pill fail">泄漏</span>`
            : d.is_core
              ? `<span class="pill pass">核心正常</span>`
              : `<span class="pill info">辅助</span>`;
          return `
          <tr>
            <td class="mono">${esc(d.domain)}</td>
            <td class="muted">${esc(formatRuleMatch(d.matched_rule_type, d.matched_rule_payload))}</td>
            <td>${esc(d.proxy_chain.map(proxyTargetLabel).join(" → "))} ${d.inferred_region ? `<span class="pill info">${esc(d.inferred_region)}</span>` : ""}</td>
            <td>${badge}</td>
          </tr>`;
        })
        .join("");
    }

    // Multi-source IP Intel Table
    const okCount = ip.sources.filter((s) => s.ok).length;
    $("ipIntelMeta").textContent = `${okCount}/${ip.sources.length} 源响应`;
    $("ipSourcesBody").innerHTML = ip.sources
      .map((s) => {
        if (!s.ok) {
          return `
          <tr>
            <td>${esc(s.source)}</td>
            <td colspan="3" class="muted">失败：${esc(s.error || "请求超时")}</td>
          </tr>`;
        }
        const flags = [];
        if (s.is_datacenter === true) flags.push(`<span class="pill warn">机房</span>`);
        if (s.is_vpn === true) flags.push(`<span class="pill fail">VPN</span>`);
        if (s.is_proxy === true) flags.push(`<span class="pill fail">代理</span>`);
        if (s.is_tor === true) flags.push(`<span class="pill fail">洋葱路由</span>`);
        if (s.is_abuser === true) flags.push(`<span class="pill fail">滥用</span>`);
        if (s.risk_score !== null && s.risk_score !== undefined) {
          flags.push(`<span class="pill info">风险分：${s.risk_score}</span>`);
        }
        if (flags.length === 0) flags.push(`<span class="pill pass">纯净</span>`);

        return `
        <tr>
          <td><strong>${esc(s.source)}</strong></td>
          <td>${esc(s.country_code || "-")} ${s.city ? `<span class="muted">(${esc(s.city)})</span>` : ""}</td>
          <td>${s.asn ? `AS${s.asn} ` : ""}${esc(s.org || s.isp || "-")}</td>
          <td>${flags.join(" ")}</td>
        </tr>`;
      })
      .join("");
  }

  function renderStateHistory() {
    const st = state.persistent;
    if (!st) return;

    const snap = st.last_safe_snapshot;
    if (snap) {
      $("snapshotBox").innerHTML = `
        <div><strong>出口 IP：</strong><span class="mono">${esc(snap.exit_ip)}</span> (${esc(snap.country_code)})</div>
        <div><strong>ASN / 运营商：</strong>AS${snap.asn || "?"} ${esc(snap.org || "-")}</div>
        <div><strong>节点：</strong>${esc(proxyTargetLabel(snap.leaf_node || snap.selected_node) || "-")} <span class="muted">（策略组：${esc(proxyTargetLabel(snap.selector_group) || "-")}）</span></div>
        <div><strong>纯净度：</strong>${snap.purity_score}/100 · <span class="muted">${new Date(snap.timestamp).toLocaleString("zh-CN")}</span></div>`;
    } else {
      $("snapshotBox").textContent = "尚未建立安全基线（首次全绿通过后自动记录）。";
    }

    const hist = st.history || [];
    if (hist.length === 0) {
      $("historyTableBody").innerHTML = `<tr><td colspan="8" class="empty-cell">暂无审计历史</td></tr>`;
    } else {
      $("historyTableBody").innerHTML = hist
        .slice(0, 40)
        .map(
          (h) => `
        <tr>
          <td class="muted">${new Date(h.timestamp).toLocaleString("zh-CN")}</td>
          <td><span class="pill ${esc(h.verdict)}">${esc(verdictShortLabel(h.verdict))}</span></td>
          <td>${esc(profileLabel(h.profile))}</td>
          <td class="mono">${esc(h.exit_ip || "-")}</td>
          <td>${esc(h.country || "-")} ${h.asn ? `/ AS${h.asn}` : ""}</td>
          <td>${esc(proxyTargetLabel(h.leaf_node) || "-")}</td>
          <td>${h.purity_score}/100</td>
          <td>${h.auto_healed ? "已修复" : "-"}</td>
        </tr>`
        )
        .join("");
    }
  }

  function renderSentinelStatus(status) {
    if (!status) return;
    $("sentinelPill").classList.toggle("hidden", !status.active);
    $("sentinelStatusBox").innerHTML = status.active
      ? `<span class="pill pass">运行中</span> 策略：<strong>${esc(profileLabel(status.profile))}</strong> · 已记录告警 ${status.alerts.length} 条（关闭窗口将最小化至托盘）`
      : `<span class="pill info">未运行</span> 可勾选顶部「持续哨兵」在启动 Claude 后自动托盘守卫，或点击上方按钮手动启动。`;

    $("sentinelAlertsList").innerHTML = (status.alerts || [])
      .slice(0, 10)
      .map(
        (a) => `
      <div class="heal-step">
        <div>
          <span class="pill ${esc(a.severity)}">${esc(severityLabel(a.severity))}</span>
          <strong>${esc(a.title)}</strong> — ${esc(a.message)}
        </div>
        <span class="muted">${new Date(a.timestamp).toLocaleTimeString("zh-CN")}</span>
      </div>`
      )
      .join("");
  }

  async function doLaunch(mode, report) {
    const activeReport = report || state.lastReport;
    if (!activeReport || activeReport.profile !== currentProfile()) {
      openModal(
        "需要重新检查",
        "当前检查报告不存在或与已选策略档位不匹配，已阻止启动。请先重新检查。"
      );
      return;
    }
    if (
      activeReport.verdict === "red" ||
      (activeReport.verdict === "yellow" && !activeReport.can_force_launch)
    ) {
      openModal("硬拦截阻止启动", "当前检查结果不允许启动客户端，请先修复问题并复检。");
      return;
    }

    cancelDismissCountdown();
    const startSentinel = $("chkSentinel").checked;
    const sessionSnapshot = buildSessionSnapshotFromReport(activeReport);
    const saveSafeSnapshot = activeReport.verdict === "green";
    let res;
    try {
      res = await invoke("launch_client_cmd", {
        actionMode: mode,
        profile: currentProfile(),
        workdir: state.config?.claude_code_workdir || null,
        // Note: backend launcher already prepends cfg.claude_code_args; pass only ad-hoc extraArgs here!
        extraArgs: [],
        mixedPort: activeReport?.network?.mixed_port || 7897,
        startSentinel,
        sessionSnapshot,
        saveSafeSnapshot,
      });
    } catch (e) {
      openModal("启动失败", String(e));
      return;
    }

    if (!res.launched) {
      if (res.install_guidance) {
        openModal("未检测到 Claude Code — Windows 原生安装指引", res.install_guidance);
      } else {
        openModal("启动失败", res.error || "无法启动目标客户端。");
      }
      return;
    }

    if (saveSafeSnapshot) {
      try {
        state.persistent = await invoke("get_state");
        renderStateHistory();
      } catch (_) {}
    }

    if (startSentinel) {
      const sent = await invoke("get_sentinel_status_cmd");
      renderSentinelStatus(sent);
      showToast("manualActionToast", `已启动 ${modeDisplayName(mode)}，持续哨兵已转入系统托盘监控。`);
      return;
    }

    // Default post-launch lifecycle: briefly show success and exit cleanly if configured
    if (state.config?.auto_dismiss_after_launch) {
      let secs = Math.max(2, state.config.auto_dismiss_delay_secs || 4);
      const actEl = $("verdictActions");
      const updateBanner = () => {
        $("verdictTitle").textContent = `已安全启动 ${mode === "desktop" ? "Claude Desktop" : "Claude Code"} — ${secs} 秒后自动关闭`;
        $("verdictDesc").textContent = res.command_summary;
        actEl.innerHTML = `<button id="btnCancelDismiss" class="btn secondary">保持窗口打开</button>`;
        $("btnCancelDismiss").addEventListener("click", () => {
          cancelDismissCountdown();
          $("verdictTitle").textContent = `已安全启动 ${mode === "desktop" ? "Claude Desktop" : "Claude Code"}`;
          actEl.innerHTML = "";
        });
      };
      updateBanner();
      state.dismissTimer = setInterval(async () => {
        secs -= 1;
        if (secs <= 0) {
          cancelDismissCountdown();
          await invoke("dismiss_app");
        } else {
          updateBanner();
        }
      }, 1000);
    } else {
      showToast("manualActionToast", `已启动：${res.command_summary}`);
    }
  }

  async function runWorkflow(actionMode, autoHeal, autoLaunch) {
    if (state.busy) return;
    cancelDismissCountdown();
    // Switch to Overview tab automatically so user sees live progress
    switchTab("overview");
    setBusy(true);
    try {
      const report = await invoke("run_preflight_cmd", {
        actionMode,
        profile: currentProfile(),
        autoHeal,
        saveSafeIfGreen: autoLaunch || autoHeal,
      });
      renderReport(report, actionMode);
      state.persistent = await invoke("get_state");
      renderStateHistory();
      await refreshMihomoGroups();

      if (autoLaunch && report.verdict === "green") {
        await doLaunch(actionMode, report);
      }
    } catch (e) {
      openModal("检查执行异常", String(e));
    } finally {
      setBusy(false);
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
    if (tabName === "nodes" && !state.mihomoLive) {
      refreshMihomoGroups();
    }
  }

  function bindEvents() {
    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Profile Switcher
    $("btnProfileStrict").addEventListener("click", () => switchPolicyProfile("strict"));
    $("btnProfileParanoid").addEventListener("click", () => switchPolicyProfile("paranoid"));
    $("chkAutoHeal").addEventListener("change", (e) =>
      persistConfigPartial((c) => {
        c.auto_heal_enabled = e.target.checked;
      })
    );
    $("chkSentinel").addEventListener("change", (e) =>
      persistConfigPartial((c) => {
        c.session_sentinel_enabled = e.target.checked;
      })
    );

    // Action Deck
    $("btnActionDesktop").addEventListener("click", () =>
      runWorkflow("desktop", $("chkAutoHeal").checked, true)
    );
    $("btnActionCode").addEventListener("click", () =>
      runWorkflow("code", $("chkAutoHeal").checked, true)
    );
    $("btnActionCheckHeal").addEventListener("click", () =>
      runWorkflow("checkonly", $("chkAutoHeal").checked, false)
    );
    $("btnActionReadOnly").addEventListener("click", () =>
      runWorkflow("checkonly", false, false)
    );

    // Manual Intervention
    $("quickGroupSelect").addEventListener("change", populateQuickNodes);
    $("btnQuickSwitch").addEventListener("click", async () => {
      if (state.busy) return;
      const group = $("quickGroupSelect").value;
      const node = $("quickNodeSelect").value;
      if (!group || !node) return;
      setBusy(true);
      let ok = false;
      try {
        const res = await invoke("manual_switch_node_cmd", { group, node });
        showToast("manualActionToast", res.message, !res.ok);
        ok = Boolean(res.ok);
        if (ok) {
          invalidateReport(
            "代理节点已切换 — 正在重新检查",
            "旧检查结果已立即失效，正在按新节点重新执行环境检查。"
          );
        }
      } catch (e) {
        showToast("manualActionToast", `切换失败：${e}`, true);
      } finally {
        setBusy(false);
      }
      if (ok) {
        await runWorkflow("checkonly", false, false);
      }
    });
    $("btnManualKill").addEventListener("click", async () => {
      try {
        const res = await invoke("manual_kill_claude_cmd");
        showToast("manualActionToast", `${res.message}（建议复检）`, !res.ok);
      } catch (e) {
        showToast("manualActionToast", `终止进程失败：${e}`, true);
      }
    });
    $("btnManualCloseConn").addEventListener("click", async () => {
      try {
        const res = await invoke("manual_close_connections_cmd");
        showToast("manualActionToast", `${res.message}（建议复检）`, !res.ok);
      } catch (e) {
        showToast("manualActionToast", `关闭连接失败：${e}`, true);
      }
    });
    $("btnManualFlushDns").addEventListener("click", async () => {
      try {
        const res = await invoke("manual_flush_dns_cmd");
        showToast("manualActionToast", res.message, !res.ok);
      } catch (e) {
        showToast("manualActionToast", `刷新 DNS 失败：${e}`, true);
      }
    });
    $("btnManualLaunchCode").addEventListener("click", async () => {
      if (state.busy) return;
      const report = state.lastReport;
      if (!report || report.profile !== currentProfile()) {
        openModal(
          "需要重新检查",
          "尚未完成与当前策略档位匹配的环境检查，禁止直接启动 Claude Code。请先等待或执行检查。"
        );
        return;
      }
      if (report.verdict === "red") {
        openModal(
          "硬拦截阻止启动",
          "当前存在高危红灯阻断，禁止启动 Claude Code。请先修复问题并重新检查。"
        );
        return;
      }
      if (report.verdict === "yellow") {
        if (!report.can_force_launch) {
          openModal(
            "策略禁止启动",
            "当前策略不允许在警告状态下强行启动 Claude Code。请先修复警告并重新检查。"
          );
          return;
        }
        const warningList = (report.warning_reasons || [])
          .map((w, idx) => `${idx + 1}. ${w}`)
          .join("\n");
        const confirmed = await openConfirmModal(
          "确认软警告并启动 Claude Code",
          `当前处于「${profileLabel(report.profile)}」模式，存在 ${(report.warning_reasons || []).length} 项软警告：\n\n${warningList || "存在未完全通过的软警告项。"}\n\n确认自行承担风险，并以隔离干净代理环境变量启动 Claude Code？`,
          "确认风险并启动"
        );
        if (!confirmed) return;
      }
      await doLaunch("code", report);
    });

    // Nodes & Whitelist Tab
    $("btnRefreshNodes").addEventListener("click", refreshMihomoGroups);
    $("chkShowAllGroups").addEventListener("change", renderNodesTab);
    $("nodeSearchInput").addEventListener("input", renderNodesTab);
    $("btnSaveWhitelist").addEventListener("click", async () => {
      try {
        state.config = await invoke("save_config", { config: state.config });
        applyConfigToUi();
        showToast("nodesToast", "有序节点白名单已保存！");
      } catch (e) {
        showToast("nodesToast", `保存失败：${e}`, true);
      }
    });

    // History & Sentinel Tab
    $("btnClearSnapshot").addEventListener("click", async () => {
      try {
        state.persistent = await invoke("clear_snapshot");
        renderStateHistory();
      } catch (e) {
        openModal("重置基线失败", String(e));
      }
    });
    $("btnRefreshHistory").addEventListener("click", async () => {
      try {
        state.persistent = await invoke("get_state");
        renderStateHistory();
      } catch (e) {
        openModal("刷新历史失败", String(e));
      }
    });
    $("btnStartSentinel").addEventListener("click", async () => {
      try {
        const st = await invoke("start_sentinel_cmd", {
          profile: currentProfile(),
          minimizeToTray: false,
          sessionSnapshot: buildSessionSnapshotFromReport(state.lastReport),
        });
        renderSentinelStatus(st);
      } catch (e) {
        openModal("启动哨兵失败", String(e));
      }
    });
    $("btnStartSentinelTray").addEventListener("click", async () => {
      try {
        const st = await invoke("start_sentinel_cmd", {
          profile: currentProfile(),
          minimizeToTray: true,
          sessionSnapshot: buildSessionSnapshotFromReport(state.lastReport),
        });
        renderSentinelStatus(st);
      } catch (e) {
        openModal("启动托盘哨兵失败", String(e));
      }
    });
    const stopSentinel = async () => {
      try {
        const st = await invoke("stop_sentinel_cmd");
        renderSentinelStatus(st);
      } catch (e) {
        openModal("停止哨兵失败", String(e));
      }
    };
    $("btnStopSentinel").addEventListener("click", stopSentinel);
    $("btnQuickStopSentinel").addEventListener("click", stopSentinel);

    // Settings Save
    $("btnSaveSettings").addEventListener("click", async () => {
      try {
        const splitCsv = (v) =>
          v
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean);

        const parseNum = (raw, fallback) => {
          const t = String(raw ?? "").trim();
          if (!t) return fallback;
          const n = Number(t);
          return Number.isFinite(n) ? n : fallback;
        };

        const c = state.config;
        c.whitelisted_countries = splitCsv($("cfgWhitelistedCountries").value);
        c.restricted_countries = splitCsv($("cfgRestrictedCountries").value);
        c.pinned_asns = splitCsv($("cfgPinnedAsns").value)
          .map((x) => Number(x.replace(/^AS/i, "")))
          .filter((n) => Number.isFinite(n) && n > 0);
        c.strict_min_purity = Math.max(0, Math.min(100, Math.round(parseNum($("cfgStrictPurity").value, 65))));
        c.paranoid_min_purity = Math.max(0, Math.min(100, Math.round(parseNum($("cfgParanoidPurity").value, 80))));
        c.sentinel_interval_secs = Math.max(5, Math.round(parseNum($("cfgSentinelInterval").value, 30)));
        c.max_clock_drift_secs = Math.max(1, parseNum($("cfgMaxClockDrift").value, 30));
        c.paranoid_block_ip_drift = $("cfgParanoidIpDrift").checked;
        c.paranoid_block_timezone_mismatch = $("cfgParanoidTzBlock").checked;
        c.sentinel_auto_kill_in_paranoid = $("cfgSentinelAutoKill").checked;
        c.auto_dismiss_after_launch = $("cfgAutoDismiss").checked;

        c.claude_desktop_aumid = $("cfgDesktopAumid").value.trim();
        c.claude_desktop_custom_path = $("cfgDesktopCustomPath").value.trim();
        c.claude_code_custom_path = $("cfgCodeCustomPath").value.trim();
        c.claude_code_workdir = $("cfgCodeWorkdir").value.trim();
        c.claude_code_args = parseCommandArgs($("cfgCodeArgs").value);
        c.claude_code_inject_proxy = $("cfgCodeInjectProxy").checked;
        c.claude_code_strip_bad_env = $("cfgCodeStripBadEnv").checked;

        c.api_keys = {
          ipqs_api_key: $("cfgKeyIpqs").value.trim(),
          abuseipdb_api_key: $("cfgKeyAbuse").value.trim(),
          ipinfo_token: $("cfgKeyIpinfo").value.trim(),
          ipapi_is_key: $("cfgKeyIpapi").value.trim(),
        };

        c.clash_verge_dir = $("cfgClashDir").value.trim();
        c.mihomo_endpoint_override = $("cfgMihomoEndpoint").value.trim();
        c.mihomo_secret_override = $("cfgMihomoSecret").value.trim();
        const mpRaw = String($("cfgMixedPort").value ?? "").trim();
        if (!mpRaw) {
          c.mixed_port_override = null;
        } else {
          const mp = Number(mpRaw);
          if (!Number.isInteger(mp) || mp < 1 || mp > 65535) {
            showToast("settingsToast", "混合代理端口必须为 1 到 65535 之间的整数。", true);
            return;
          }
          c.mixed_port_override = mp;
        }

        state.config = await invoke("save_config", { config: c });
        applyConfigToUi();
        invalidateReport(
          "策略与路径设置已更新 — 需要重新检查",
          "新配置已保存，旧检查结果与启动按钮已立即失效，请返回主面板重新检查。"
        );
        await refreshMihomoGroups();
        showToast("settingsToast", "全部设置已保存到 config.toml（旧检查结果已失效，请复检）！");
      } catch (e) {
        showToast("settingsToast", `保存失败：${e}`, true);
      }
    });

    // Modal
    $("btnModalClose").addEventListener("click", () => closeModal(false));
    $("btnModalOk").addEventListener("click", () => closeModal(false));
    $("modalOverlay").addEventListener("click", (e) => {
      if (e.target === $("modalOverlay")) closeModal(false);
    });
  }

  async function init() {
    bindEvents();
    updateManualLaunchCodeState();
    if (!invoke) {
      $("verdictTitle").textContent = "桌面通信接口未初始化（请在桌面客户端内运行）";
      return;
    }

    if (listen) {
      await listen("preflight-progress", (ev) => {
        const p = ev.payload || {};
        $("progressMsg").textContent = p.message || "正在执行...";
        $("progressPct").textContent = `${p.progress_pct || 0}%`;
        $("progressFill").style.width = `${p.progress_pct || 0}%`;
      });
      await listen("sentinel-status", (ev) => {
        renderSentinelStatus(ev.payload);
      });
      await listen("sentinel-alert", (ev) => {
        const a = ev.payload;
        if (a) {
          showToast("manualActionToast", `[哨兵告警] ${a.message}`, true);
        }
      });
    }

    await loadConfigAndState();
    await refreshMihomoGroups();
    // Perform an initial strictly read-only inspection so the dashboard shows live status immediately
    await runWorkflow("checkonly", false, false);
  }

  window.addEventListener("DOMContentLoaded", init);
})();

const initialPayload = JSON.parse(document.getElementById("initial-payload").textContent);
const currentUser = JSON.parse(document.getElementById("current-user").textContent);

const tacticLabels = {
  Reconnaissance: "侦察",
  "Resource Development": "资源准备",
  "Initial Access": "初始访问",
  Execution: "执行",
  Persistence: "持久化",
  "Privilege Escalation": "权限提升",
  "Defense Evasion": "防御绕过",
  "Credential Access": "凭据获取",
  Discovery: "发现",
  "Lateral Movement": "横向移动",
  Collection: "数据收集",
  "Command and Control": "命令控制",
  Exfiltration: "数据外传",
  Impact: "影响破坏",
};

const tactics = Object.keys(tacticLabels);
const privilegeOptions = [
  { value: "user", label: "普通用户" },
  { value: "service", label: "服务账号" },
  { value: "local_admin", label: "本地管理员" },
  { value: "domain_admin", label: "域管理员" },
];
const workflowOptions = ["待研判", "调查中", "待升级", "已遏制", "已关闭", "已抑制"];

const defaultPolicy = {
  severity_multiplier: 4.2,
  asset_criticality_multiplier: 3.2,
  threat_intelligence_multiplier: 0.12,
  sensor_confidence_multiplier: 0.08,
  false_positive_penalty_multiplier: 0.18,
  duplicate_bonus_multiplier: 1.5,
  evidence_cap: 8,
  behavior_tag_bonus_limit: 10,
  case_stage_bonus_multiplier: 4,
  case_stage_bonus_limit: 16,
  case_host_spread_bonus: 2.5,
  case_user_spread_bonus: 1.5,
  case_spread_bonus_limit: 12,
  case_intel_bonus_multiplier: 0.05,
  case_intel_bonus_limit: 5,
  case_privileged_bonus: 5,
  duplicate_window_minutes: 45,
  correlation_window_hours: 18,
  benign_context_false_positive_threshold: 70,
  high_noise_false_positive_threshold: 85,
  low_intel_threshold: 20,
  low_criticality_threshold: 3,
  thresholds: { p1: 85, p2: 70, p3: 55 },
  tactic_weights: {
    "Credential Access": 12,
    "Lateral Movement": 11,
    "Command and Control": 11,
    Exfiltration: 12,
  },
  privilege_weights: {
    domain_admin: 10,
    local_admin: 7,
  },
};

const state = {
  dashboard: initialPayload,
  user: currentUser,
  policy: structuredClone(defaultPolicy),
  allAlerts: [],
  actionableAlerts: [],
  suppressedAlerts: [],
  selectedPriority: "ALL",
  selectedAlertId: null,
  caseDetails: {},
  expandedCaseId: null,
};

const refs = {
  messageBar: document.getElementById("messageBar"),
  summaryGrid: document.getElementById("summaryGrid"),
  generatedAt: document.getElementById("generatedAt"),
  authState: document.getElementById("authState"),
  priorityBars: document.getElementById("priorityBars"),
  tacticList: document.getElementById("tacticList"),
  suppressionList: document.getElementById("suppressionList"),
  timeline: document.getElementById("timeline"),
  casesList: document.getElementById("casesList"),
  caseCount: document.getElementById("caseCount"),
  alertTableBody: document.getElementById("alertTableBody"),
  suppressedTableBody: document.getElementById("suppressedTableBody"),
  priorityFilters: document.getElementById("priorityFilters"),
  detailEmpty: document.getElementById("detailEmpty"),
  detailCard: document.getElementById("detailCard"),
  detailPriority: document.getElementById("detailPriority"),
  detailTitle: document.getElementById("detailTitle"),
  detailReason: document.getElementById("detailReason"),
  detailHost: document.getElementById("detailHost"),
  detailUser: document.getElementById("detailUser"),
  detailTactic: document.getElementById("detailTactic"),
  detailScore: document.getElementById("detailScore"),
  detailCase: document.getElementById("detailCase"),
  detailSla: document.getElementById("detailSla"),
  detailTriage: document.getElementById("detailTriage"),
  componentList: document.getElementById("componentList"),
  detailWorkflowMeta: document.getElementById("detailWorkflowMeta"),
  alertWorkflowForm: document.getElementById("alertWorkflowForm"),
  alertWorkflowStatus: document.getElementById("alertWorkflowStatus"),
  alertWorkflowOwner: document.getElementById("alertWorkflowOwner"),
  alertWorkflowNote: document.getElementById("alertWorkflowNote"),
  datasetForm: document.getElementById("datasetForm"),
  datasetFile: document.getElementById("datasetFile"),
  resetDatasetButton: document.getElementById("resetDatasetButton"),
  datasetHint: document.getElementById("datasetHint"),
  policyForm: document.getElementById("policyForm"),
  policyHint: document.getElementById("policyHint"),
  adHocForm: document.getElementById("adHocForm"),
  adHocResult: document.getElementById("adHocResult"),
  ingestHint: document.getElementById("ingestHint"),
  tacticSelect: document.getElementById("tacticSelect"),
  privilegeSelect: document.getElementById("privilegeSelect"),
};

function isAuthenticated() {
  return Boolean(state.user);
}

function isAdmin() {
  return state.user?.role === "admin";
}

function showMessage(text, type = "success") {
  refs.messageBar.hidden = false;
  refs.messageBar.className = `message-bar ${type === "error" ? "message-error" : "message-success"}`;
  refs.messageBar.textContent = text;
}

function priorityClass(priority) {
  return `priority-${String(priority).replace(/\s+/g, "")}`;
}

function tacticLabel(value) {
  return tacticLabels[value] || value;
}

function formatTime(value) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString("zh-CN", { hour12: false });
}

function formatScore(value) {
  return Number(value).toFixed(1);
}

function workflowOptionsHtml(selected) {
  return workflowOptions
    .map((item) => `<option value="${item}" ${item === selected ? "selected" : ""}>${item}</option>`)
    .join("");
}

async function fetchJson(url, options = {}) {
  const config = { ...options, headers: { ...(options.headers || {}) } };
  if (config.body && !(config.body instanceof FormData) && !config.headers["Content-Type"]) {
    config.headers["Content-Type"] = "application/json";
  }

  const response = await fetch(url, config);
  if (response.status === 401) {
    window.location.href = "/login?next=/console";
    throw new Error("登录状态已失效，正在跳转到登录页。");
  }
  if (!response.ok) {
    let message = `请求失败：${response.status}`;
    try {
      const payload = await response.json();
      message = payload.detail || payload.message || message;
    } catch {
      message = response.statusText || message;
    }
    throw new Error(message);
  }
  return response.json();
}

function metricCard(title, value, meta) {
  return `
    <article class="metric-card">
      <h3>${title}</h3>
      <div class="metric-value">${value}</div>
      <div class="metric-meta">${meta}</div>
    </article>
  `;
}

function renderAuthState() {
  const roleLabels = {
    admin: "管理员",
    analyst: "分析员",
    responder: "应急响应",
  };
  refs.authState.innerHTML = `
    当前登录：<strong>${state.user.display_name}</strong><br>
    角色权限：${roleLabels[state.user.role] || state.user.role}<br>
    用户名：${state.user.username}
  `;
}

function setSelectOptions() {
  refs.tacticSelect.innerHTML = tactics
    .map((item) => `<option value="${item}" ${item === "Credential Access" ? "selected" : ""}>${tacticLabel(item)}</option>`)
    .join("");

  refs.privilegeSelect.innerHTML = privilegeOptions
    .map((item) => `<option value="${item.value}" ${item.value === "domain_admin" ? "selected" : ""}>${item.label}</option>`)
    .join("");

  refs.alertWorkflowStatus.innerHTML = workflowOptionsHtml("待研判");
}

function setDefaultAdHocTimestamp() {
  const input = refs.adHocForm.elements.namedItem("timestamp");
  if (!input.value) {
    const current = new Date();
    current.setMinutes(current.getMinutes() - current.getTimezoneOffset());
    input.value = current.toISOString().slice(0, 16);
  }
}

function renderSummary() {
  const summary = state.dashboard.summary;
  refs.summaryGrid.innerHTML = [
    metricCard("原始告警", summary.total_alerts, "进入系统的总告警量"),
    metricCard("可研判", summary.actionable_alerts, "当前分析员工作量"),
    metricCard("已压制", summary.suppressed_alerts, `压制率 ${summary.suppression_rate}%`),
    metricCard("P1 / P2", `${summary.p1_alerts} / ${summary.p2_alerts}`, "需优先升级的高危告警"),
    metricCard("活跃案件", summary.active_cases, `最高案件分值 ${summary.highest_case_score}`),
    metricCard("平均分值", summary.mean_actionable_score, "可研判告警平均风险分"),
  ].join("");
  refs.generatedAt.textContent = formatTime(state.dashboard.generated_at);
}

function renderCharts() {
  const maxPriority = Math.max(...state.dashboard.priority_distribution.map((item) => item.value), 1);
  refs.priorityBars.innerHTML = state.dashboard.priority_distribution
    .map(
      (item) => `
        <div class="bar-row">
          <div class="bar-labels">
            <strong>${item.label}</strong>
            <span>${item.value}</span>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width: ${(item.value / maxPriority) * 100}%"></div>
          </div>
        </div>
      `
    )
    .join("");

  refs.tacticList.innerHTML = state.dashboard.tactic_distribution
    .map((item) => `<div class="mini-item"><strong>${tacticLabel(item.label)}</strong><span>${item.value} 条告警</span></div>`)
    .join("");

  refs.suppressionList.innerHTML = state.dashboard.suppression_reasons
    .map((item) => `<div class="mini-item"><strong>${item.label}</strong><span>${item.value} 次命中</span></div>`)
    .join("");

  const peak = Math.max(...state.dashboard.timeline.map((item) => Math.max(item.actionable, item.suppressed)), 1);
  refs.timeline.innerHTML = state.dashboard.timeline
    .map((item) => {
      const actionableHeight = Math.max((item.actionable / peak) * 84, item.actionable ? 10 : 0);
      const suppressedHeight = Math.max((item.suppressed / peak) * 84, item.suppressed ? 10 : 0);
      return `
        <div class="timeline-item">
          <div class="timeline-label">${item.bucket}</div>
          <div class="timeline-bars">
            <span class="timeline-actionable" style="height: ${actionableHeight}px"></span>
            <span class="timeline-suppressed" style="height: ${suppressedHeight}px"></span>
          </div>
          <div class="timeline-values">
            <span>可研判 ${item.actionable}</span>
            <span>已压制 ${item.suppressed}</span>
          </div>
        </div>
      `;
    })
    .join("");
}

function applyPermissions() {
  const adminOnlyElements = [
    ...refs.datasetForm.querySelectorAll("input, button"),
    ...refs.policyForm.querySelectorAll("input, button"),
  ];
  adminOnlyElements.forEach((element) => {
    element.disabled = !isAdmin();
  });

  const workflowControls = refs.alertWorkflowForm.querySelectorAll("input, select, textarea, button");
  workflowControls.forEach((element) => {
    element.disabled = !isAuthenticated();
  });

  refs.datasetHint.textContent = isAdmin() ? "当前账号具备数据集管理权限。" : "仅管理员可上传或重置数据集。";
  refs.policyHint.textContent = isAdmin() ? "当前账号具备策略修改权限。" : "仅管理员可修改评分策略。";
  refs.ingestHint.textContent = isAuthenticated()
    ? "当前账号可将手工录入的告警写入当前数据集。"
    : "“仅评分”无需登录；“写入数据集”需要已登录账号。";
}

function renderFilterButtons() {
  const priorities = [
    { id: "ALL", label: "全部" },
    { id: "P1", label: "P1" },
    { id: "P2", label: "P2" },
    { id: "P3", label: "P3" },
    { id: "P4", label: "P4" },
  ];

  refs.priorityFilters.innerHTML = priorities
    .map(
      (item) => `
        <button data-priority="${item.id}" class="${item.id === state.selectedPriority ? "active" : ""}">
          ${item.label}
        </button>
      `
    )
    .join("");

  refs.priorityFilters.querySelectorAll("button").forEach((button) => {
    button.addEventListener("click", () => {
      state.selectedPriority = button.dataset.priority;
      renderFilterButtons();
      renderAlertTables();
    });
  });
}

function getVisibleActionableAlerts() {
  if (state.selectedPriority === "ALL") {
    return state.actionableAlerts;
  }
  return state.actionableAlerts.filter((alert) => alert.priority === state.selectedPriority);
}

function renderAlertTables() {
  const actionableRows = getVisibleActionableAlerts();
  refs.alertTableBody.innerHTML = actionableRows
    .map(
      (alert) => `
        <tr class="table-row-button ${alert.alert_id === state.selectedAlertId ? "active" : ""}" data-alert-id="${alert.alert_id}">
          <td>${alert.alert_id}</td>
          <td><span class="priority-inline ${priorityClass(alert.priority)}">${alert.priority}</span></td>
          <td class="table-score">${formatScore(alert.score)}</td>
          <td>${alert.workflow_status}</td>
          <td>${tacticLabel(alert.tactic)}</td>
          <td>${alert.rule_name}</td>
          <td>${alert.host}</td>
          <td>${alert.case_id || "-"}</td>
        </tr>
      `
    )
    .join("");

  refs.alertTableBody.querySelectorAll("tr").forEach((row) => {
    row.addEventListener("click", () => {
      state.selectedAlertId = row.dataset.alertId;
      renderAlertTables();
      renderAlertDetail();
    });
  });

  const visibleIds = actionableRows.map((item) => item.alert_id);
  if (!visibleIds.includes(state.selectedAlertId)) {
    state.selectedAlertId = visibleIds[0] || null;
  }

  refs.suppressedTableBody.innerHTML = state.suppressedAlerts
    .map(
      (alert) => `
        <tr>
          <td>${alert.alert_id}</td>
          <td><span class="priority-inline ${priorityClass(alert.priority)}">${alert.priority}</span></td>
          <td class="table-score">${formatScore(alert.score)}</td>
          <td>${alert.rule_name}</td>
          <td>${alert.host}</td>
          <td>${alert.suppression_reasons?.[0] || "-"}</td>
        </tr>
      `
    )
    .join("");
}

function renderExpandedCase(caseDetail) {
  if (!caseDetail) {
    return `<div class="case-detail">正在加载案件时间轴...</div>`;
  }

  const disabled = isAuthenticated() ? "" : "disabled";
  return `
    <div class="case-detail">
      <div class="case-meta">当前流转：${caseDetail.case.workflow_status} / 负责人：${caseDetail.case.workflow_owner || "未指定"}</div>
      <form class="workflow-form case-workflow-form" data-case-id="${caseDetail.case.case_id}">
        <div class="workflow-grid">
          <label>
            <span>案件流转状态</span>
            <select name="workflow_status" ${disabled}>${workflowOptionsHtml(caseDetail.case.workflow_status)}</select>
          </label>
          <label>
            <span>负责人</span>
            <input name="workflow_owner" value="${caseDetail.case.workflow_owner || ""}" ${disabled}>
          </label>
        </div>
        <label>
          <span>案件备注</span>
          <textarea name="workflow_note" rows="3" ${disabled}>${caseDetail.case.workflow_note || ""}</textarea>
        </label>
        <div class="button-row">
          <button type="submit" class="primary-button" ${disabled}>保存案件流转</button>
        </div>
      </form>
      <div class="inline-tip">${caseDetail.case.workflow_updated_by ? `最近更新：${caseDetail.case.workflow_updated_by} / ${formatTime(caseDetail.case.workflow_updated_at)}` : "尚未写入案件流转记录。"}</div>
      <div class="mini-list">
        ${caseDetail.alerts
          .map(
            (alert) => `
              <div class="timeline-event">
                <div class="timeline-event-top">
                  <strong>${formatTime(alert.timestamp)}</strong>
                  <span class="priority-inline ${priorityClass(alert.priority)}">${alert.priority}</span>
                </div>
                <div>${tacticLabel(alert.tactic)} · ${alert.rule_name}</div>
                <div class="case-meta">${alert.host} / ${alert.user} / 分值 ${formatScore(alert.score)} / 流转 ${alert.workflow_status}</div>
              </div>
            `
          )
          .join("")}
      </div>
    </div>
  `;
}

function renderCases() {
  refs.caseCount.textContent = `${state.dashboard.cases.length} 个案件`;
  refs.casesList.innerHTML = state.dashboard.cases
    .map((item) => {
      const expanded = state.expandedCaseId === item.case_id;
      return `
        <article class="case-card">
          <div class="case-top">
            <div>
              <span class="section-kicker">${item.case_id}</span>
              <h3>${item.case_name}</h3>
            </div>
            <span class="priority-pill ${priorityClass(item.priority)}">${item.priority}</span>
          </div>
          <div class="case-meta">案件分值 ${formatScore(item.score)} / ${item.alert_count} 条告警 / ${item.host_count} 台主机 / 推荐 ${item.recommended_owner}</div>
          <div class="case-story">${item.tactics.map((tactic) => tacticLabel(tactic)).join(" -> ")}</div>
          <div class="case-chip-row">${item.tactics.map((tactic) => `<span class="case-chip">${tacticLabel(tactic)}</span>`).join("")}</div>
          <ul class="case-actions">${item.recommended_actions.map((action) => `<li>${action}</li>`).join("")}</ul>
          <div class="button-row">
            <button type="button" class="ghost-button toggle-case-button" data-case-id="${item.case_id}">
              ${expanded ? "收起案件时间轴" : "展开案件时间轴"}
            </button>
          </div>
          ${expanded ? renderExpandedCase(state.caseDetails[item.case_id]) : ""}
        </article>
      `;
    })
    .join("");

  refs.casesList.querySelectorAll(".toggle-case-button").forEach((button) => {
    button.addEventListener("click", async () => {
      const caseId = button.dataset.caseId;
      if (state.expandedCaseId === caseId) {
        state.expandedCaseId = null;
        renderCases();
        return;
      }
      state.expandedCaseId = caseId;
      renderCases();
      if (!state.caseDetails[caseId]) {
        try {
          state.caseDetails[caseId] = await fetchJson(`/api/cases/${caseId}`);
          renderCases();
        } catch (error) {
          showMessage(error.message, "error");
        }
      }
    });
  });

  refs.casesList.querySelectorAll(".case-workflow-form").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const caseId = form.dataset.caseId;
      const formData = new FormData(form);
      try {
        await fetchJson(`/api/cases/${caseId}/workflow`, {
          method: "PATCH",
          body: JSON.stringify({
            workflow_status: formData.get("workflow_status"),
            workflow_owner: formData.get("workflow_owner") || null,
            workflow_note: formData.get("workflow_note") || "",
          }),
        });
        await loadDashboardData();
        state.caseDetails[caseId] = await fetchJson(`/api/cases/${caseId}`);
        renderCases();
        showMessage(`案件 ${caseId} 的流转状态已更新。`);
      } catch (error) {
        showMessage(error.message, "error");
      }
    });
  });
}

function getSelectedAlert() {
  return state.actionableAlerts.find((alert) => alert.alert_id === state.selectedAlertId);
}

function renderAlertDetail() {
  const alert = getSelectedAlert();
  if (!alert) {
    refs.detailEmpty.hidden = false;
    refs.detailCard.hidden = true;
    refs.detailPriority.textContent = "-";
    refs.detailPriority.className = "priority-pill";
    return;
  }

  refs.detailEmpty.hidden = true;
  refs.detailCard.hidden = false;
  refs.detailPriority.textContent = alert.priority;
  refs.detailPriority.className = `priority-pill ${priorityClass(alert.priority)}`;
  refs.detailTitle.textContent = `${alert.alert_id} · ${alert.rule_name}`;
  refs.detailReason.textContent = alert.primary_reason;
  refs.detailHost.textContent = alert.host;
  refs.detailUser.textContent = alert.user;
  refs.detailTactic.textContent = `${tacticLabel(alert.tactic)} / ${alert.technique_id}`;
  refs.detailScore.textContent = formatScore(alert.score);
  refs.detailCase.textContent = alert.case_id ? `${alert.case_id} · ${alert.case_name}` : "-";
  refs.detailSla.textContent = `${alert.sla_minutes} 分钟`;
  refs.detailTriage.textContent = alert.triage_recommendation;
  refs.alertWorkflowForm.dataset.alertId = alert.alert_id;
  refs.alertWorkflowStatus.innerHTML = workflowOptionsHtml(alert.workflow_status);
  refs.alertWorkflowOwner.value = alert.workflow_owner || "";
  refs.alertWorkflowNote.value = alert.workflow_note || "";
  refs.detailWorkflowMeta.textContent = alert.workflow_updated_by
    ? `最近更新：${alert.workflow_updated_by} / ${formatTime(alert.workflow_updated_at)}`
    : "尚未写入该告警的流转记录。";

  refs.componentList.innerHTML = alert.score_components
    .map(
      (component) => `
        <div class="component-item">
          <div class="component-top">
            <strong>${component.label}</strong>
            <span class="component-points">${component.points > 0 ? "+" : ""}${formatScore(component.points)}</span>
          </div>
          <div class="detail-text">${component.reason}</div>
        </div>
      `
    )
    .join("");
}

function renderPolicyForm() {
  const form = refs.policyForm.elements;
  const policy = state.policy;
  form.namedItem("severity_multiplier").value = policy.severity_multiplier;
  form.namedItem("asset_criticality_multiplier").value = policy.asset_criticality_multiplier;
  form.namedItem("threat_intelligence_multiplier").value = policy.threat_intelligence_multiplier;
  form.namedItem("sensor_confidence_multiplier").value = policy.sensor_confidence_multiplier;
  form.namedItem("false_positive_penalty_multiplier").value = policy.false_positive_penalty_multiplier;
  form.namedItem("duplicate_window_minutes").value = policy.duplicate_window_minutes;
  form.namedItem("threshold_p1").value = policy.thresholds.p1;
  form.namedItem("threshold_p2").value = policy.thresholds.p2;
  form.namedItem("threshold_p3").value = policy.thresholds.p3;
  form.namedItem("tactic_credential_access").value = policy.tactic_weights["Credential Access"];
  form.namedItem("tactic_lateral_movement").value = policy.tactic_weights["Lateral Movement"];
  form.namedItem("tactic_command_and_control").value = policy.tactic_weights["Command and Control"];
  form.namedItem("tactic_exfiltration").value = policy.tactic_weights.Exfiltration;
  form.namedItem("priv_domain_admin").value = policy.privilege_weights.domain_admin;
  form.namedItem("priv_local_admin").value = policy.privilege_weights.local_admin;
  form.namedItem("behavior_tag_bonus_limit").value = policy.behavior_tag_bonus_limit;
}

function readPolicyForm() {
  const form = refs.policyForm.elements;
  const policy = structuredClone(state.policy);
  policy.severity_multiplier = Number(form.namedItem("severity_multiplier").value);
  policy.asset_criticality_multiplier = Number(form.namedItem("asset_criticality_multiplier").value);
  policy.threat_intelligence_multiplier = Number(form.namedItem("threat_intelligence_multiplier").value);
  policy.sensor_confidence_multiplier = Number(form.namedItem("sensor_confidence_multiplier").value);
  policy.false_positive_penalty_multiplier = Number(form.namedItem("false_positive_penalty_multiplier").value);
  policy.duplicate_window_minutes = Number(form.namedItem("duplicate_window_minutes").value);
  policy.thresholds = {
    p1: Number(form.namedItem("threshold_p1").value),
    p2: Number(form.namedItem("threshold_p2").value),
    p3: Number(form.namedItem("threshold_p3").value),
  };
  policy.tactic_weights["Credential Access"] = Number(form.namedItem("tactic_credential_access").value);
  policy.tactic_weights["Lateral Movement"] = Number(form.namedItem("tactic_lateral_movement").value);
  policy.tactic_weights["Command and Control"] = Number(form.namedItem("tactic_command_and_control").value);
  policy.tactic_weights.Exfiltration = Number(form.namedItem("tactic_exfiltration").value);
  policy.privilege_weights.domain_admin = Number(form.namedItem("priv_domain_admin").value);
  policy.privilege_weights.local_admin = Number(form.namedItem("priv_local_admin").value);
  policy.behavior_tag_bonus_limit = Number(form.namedItem("behavior_tag_bonus_limit").value);
  return policy;
}

function parseAdHocForm() {
  const formData = new FormData(refs.adHocForm);
  return {
    alert_id: formData.get("alert_id"),
    timestamp: new Date(formData.get("timestamp")).toISOString(),
    source: formData.get("source"),
    rule_name: formData.get("rule_name"),
    tactic: formData.get("tactic"),
    technique_id: formData.get("technique_id"),
    technique_name: formData.get("technique_name"),
    severity: Number(formData.get("severity")),
    host: formData.get("host"),
    user: formData.get("user"),
    src_ip: formData.get("src_ip"),
    dest_ip: formData.get("dest_ip") || null,
    asset_criticality: Number(formData.get("asset_criticality")),
    sensor_confidence: Number(formData.get("sensor_confidence")),
    intel_confidence: Number(formData.get("intel_confidence")),
    false_positive_likelihood: Number(formData.get("false_positive_likelihood")),
    privilege_level: formData.get("privilege_level"),
    evidence_count: Number(formData.get("evidence_count")),
    tags: String(formData.get("tags") || "")
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean),
    indicator: formData.get("indicator") || null,
    environment: formData.get("environment"),
    business_unit: formData.get("business_unit"),
    campaign: formData.get("campaign") || null,
    description: formData.get("description"),
  };
}

function renderAdHocResult(alert) {
  refs.adHocResult.className = "result-card";
  refs.adHocResult.innerHTML = `
    <h3>${alert.alert_id} · ${alert.priority} · ${formatScore(alert.score)} 分</h3>
    <p class="detail-text">${alert.primary_reason}</p>
    <div class="case-chip-row">
      <span class="case-chip">战术：${tacticLabel(alert.tactic)}</span>
      <span class="case-chip">SLA：${alert.sla_minutes} 分钟</span>
      <span class="case-chip">状态：${alert.suppressed ? "已压制" : "可研判"}</span>
    </div>
    <div class="detail-text">${alert.triage_recommendation}</div>
  `;
}

async function loadPolicy() {
  try {
    const payload = await fetchJson("/api/policy");
    state.policy = payload.policy;
  } catch (error) {
    state.policy = structuredClone(defaultPolicy);
    showMessage(error.message, "error");
  }
  renderPolicyForm();
}

async function loadDashboardData() {
  const [dashboard, alerts] = await Promise.all([fetchJson("/api/dashboard"), fetchJson("/api/alerts")]);
  state.dashboard = dashboard;
  state.allAlerts = alerts;
  state.actionableAlerts = alerts.filter((alert) => !alert.suppressed);
  state.suppressedAlerts = alerts.filter((alert) => alert.suppressed);
  if (!state.selectedAlertId || !state.actionableAlerts.find((alert) => alert.alert_id === state.selectedAlertId)) {
    state.selectedAlertId = state.actionableAlerts[0]?.alert_id || null;
  }
  renderSummary();
  renderCharts();
  renderFilterButtons();
  renderCases();
  renderAlertTables();
  renderAlertDetail();
}

function registerEvents() {
  refs.datasetForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = refs.datasetFile.files[0];
    if (!file) {
      showMessage("请先选择一个 JSON 或 CSV 文件。", "error");
      return;
    }
    const formData = new FormData();
    formData.append("file", file);
    try {
      const payload = await fetchJson("/api/datasets/upload", {
        method: "POST",
        body: formData,
      });
      state.caseDetails = {};
      state.expandedCaseId = null;
      await loadDashboardData();
      showMessage(payload.message);
    } catch (error) {
      showMessage(error.message, "error");
    }
  });

  refs.resetDatasetButton.addEventListener("click", async () => {
    try {
      const payload = await fetchJson("/api/datasets/reset", { method: "POST" });
      state.caseDetails = {};
      state.expandedCaseId = null;
      await loadDashboardData();
      showMessage(payload.message);
    } catch (error) {
      showMessage(error.message, "error");
    }
  });

  refs.policyForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const payload = await fetchJson("/api/policy", {
        method: "PUT",
        body: JSON.stringify(readPolicyForm()),
      });
      state.policy = payload.policy;
      await loadDashboardData();
      renderPolicyForm();
      showMessage(payload.message);
    } catch (error) {
      showMessage(error.message, "error");
    }
  });

  refs.adHocForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const mode = event.submitter?.dataset?.mode || "score";
    try {
      const alert = await fetchJson(mode === "ingest" ? "/api/alerts/ingest" : "/api/score", {
        method: "POST",
        body: JSON.stringify(parseAdHocForm()),
      });
      renderAdHocResult(alert);
      if (mode === "ingest") {
        state.caseDetails = {};
        state.expandedCaseId = null;
        await loadDashboardData();
        state.selectedAlertId = alert.alert_id;
        renderAlertTables();
      }
      showMessage(mode === "ingest" ? `告警 ${alert.alert_id} 已写入当前数据集并重新计算。` : `已完成告警 ${alert.alert_id} 的即时评分。`);
    } catch (error) {
      showMessage(error.message, "error");
    }
  });

  refs.alertWorkflowForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const alertId = refs.alertWorkflowForm.dataset.alertId;
    if (!alertId) {
      return;
    }
    try {
      await fetchJson(`/api/alerts/${alertId}/workflow`, {
        method: "PATCH",
        body: JSON.stringify({
          workflow_status: refs.alertWorkflowStatus.value,
          workflow_owner: refs.alertWorkflowOwner.value || null,
          workflow_note: refs.alertWorkflowNote.value || "",
        }),
      });
      await loadDashboardData();
      state.selectedAlertId = alertId;
      renderAlertTables();
      showMessage(`告警 ${alertId} 的流转状态已更新。`);
    } catch (error) {
      showMessage(error.message, "error");
    }
  });
}

async function bootstrap() {
  renderAuthState();
  setSelectOptions();
  setDefaultAdHocTimestamp();
  renderSummary();
  renderCharts();
  applyPermissions();
  registerEvents();
  await loadPolicy();
  await loadDashboardData();
}

bootstrap().catch((error) => {
  showMessage(error.message, "error");
});

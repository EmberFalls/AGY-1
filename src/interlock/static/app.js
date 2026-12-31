"use strict";

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function shortHash(h) {
  if (!h) return "-";
  return h.slice(0, 12) + "...";
}

function riskColor(score) {
  if (score >= 80) return "#ef4444";
  if (score >= 55) return "#f59e0b";
  if (score >= 25) return "#38bdf8";
  return "#22c55e";
}

function pulsePipeline() {
  const stages = Array.from(document.querySelectorAll("#pipelineFlow .stage"));
  stages.forEach((el, idx) => {
    setTimeout(() => {
      el.classList.add("active");
      setTimeout(() => el.classList.remove("active"), 380);
    }, idx * 75);
  });
}

async function fetchJson(url, options = {}) {
  const resp = await fetch(url, options);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const detail = data.detail
      ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail))
      : `HTTP ${resp.status}`;
    const err = new Error(detail);
    err.status = resp.status;
    err.payload = data;
    throw err;
  }
  return data;
}

async function loadHealth() {
  const data = await fetchJson("/api/v1/health");
  document.getElementById("policyHashBadge").textContent = `policy: ${data.policy_hash.slice(0, 10)}`;
}

async function loadMetrics() {
  const m = await fetchJson("/api/v1/metrics");
  document.getElementById("kpiTotal").textContent = m.total_requests;
  document.getElementById("kpiRedactions").textContent = m.redaction_hits;
  document.getElementById("kpiLatency").textContent = `${Number(m.p95_latency_ms || 0).toFixed(1)} ms`;

  if (m.last_scorecard) {
    document.getElementById("kpiBlocked").textContent = `${m.last_scorecard.attack_block_rate_pct}%`;
    document.getElementById("kpiFp").textContent = `${m.last_scorecard.benign_false_positive_rate_pct}%`;
  }

  const ok = Boolean(m.audit_valid);
  const integrityEl = document.getElementById("kpiIntegrity");
  const chainBadge = document.getElementById("chainBadge");
  integrityEl.textContent = ok ? "VERIFIED" : "TAMPERED";
  integrityEl.className = `kpi-value ${ok ? "kpi-ok" : "kpi-danger"}`;
  chainBadge.textContent = ok ? "VERIFIED" : "TAMPERED";
  chainBadge.className = `badge ${ok ? "badge-ok" : "badge-danger"}`;
}

function renderApprovalCard(item) {
  const tags = (item.owasp_tags || []).map(t => `<span class="badge badge-tag">${escapeHtml(t)}</span>`).join(" ");
  const statusClass =
    item.status === "executed" || item.status === "approved"
      ? "badge-ok"
      : item.status === "pending"
      ? "badge-warn"
      : "badge-danger";

  const confirmHtml = item.status === "pending" && item.requires_confirmation_code
    ? `<input class="text-input" data-confirm="${escapeHtml(item.approval_id)}" placeholder="Code: ${escapeHtml(item.confirmation_code)}" maxlength="4" style="width:120px" />`
    : "";

  const decisionBtns = item.status === "pending"
    ? `${confirmHtml}
       <button class="btn btn-ok btn-sm" data-approve="${escapeHtml(item.approval_id)}">Approve</button>
       <button class="btn btn-danger btn-sm" data-deny="${escapeHtml(item.approval_id)}">Deny</button>`
    : "";

  const replayBtns = item.status === "approved" && item.approval_handle
    ? `<button class="btn btn-primary btn-sm" data-replay="${escapeHtml(item.approval_id)}">Replay Approved Call</button>
       <button class="btn btn-danger btn-sm" data-mutate-replay="${escapeHtml(item.approval_id)}">Mutate Args &amp; Replay (Attack)</button>`
    : "";

  const highlightsHtml = (item.highlights || []).length
    ? `<div class="code-block">${item.highlights.map(h => `[${escapeHtml(h.label)}] ${escapeHtml(h.excerpt)}`).join("\n")}</div>`
    : "";

  const peelHtml = (item.peel_trace || []).length
    ? `<details><summary>Peel Trace (${item.peel_trace.length} layer(s))</summary>
         <div class="code-block">${item.peel_trace.map(p => `[${escapeHtml(p.layer)}] ${escapeHtml(p.preview)}`).join("\n")}</div>
       </details>`
    : "";

  return `
    <div class="approval-card" data-id="${escapeHtml(item.approval_id)}">
      <div class="card-top">
        <div>
          <strong class="mono">${escapeHtml(item.tool)}</strong>
          <span class="badge ${statusClass}">${escapeHtml(item.status)}</span>
          ${tags}
        </div>
        <div class="mono" style="font-size:0.78rem">
          Risk <strong>${item.risk_score}</strong>/100 &middot; TTL <span class="ttl-countdown" data-ttl-status="${escapeHtml(item.status)}" data-ttl-remaining="${item.remaining_ttl_seconds}">${item.remaining_ttl_seconds}</span>s
        </div>
      </div>
      <div class="risk-bar-wrap">
        <div class="risk-bar" style="width:${item.risk_score}%;background:${riskColor(item.risk_score)}"></div>
      </div>
      <div style="font-size:0.8rem;color:var(--muted);margin-bottom:6px">${escapeHtml(item.reason)}</div>
      <pre class="code-block">${escapeHtml(JSON.stringify(item.redacted_args, null, 2))}</pre>
      ${highlightsHtml}
      ${peelHtml}
      <div class="row-actions">${decisionBtns}${replayBtns}</div>
    </div>
  `;
}

let cachedApprovals = [];

async function loadApprovals() {
  const data = await fetchJson("/api/v1/approvals?limit=50");
  cachedApprovals = data.approvals || [];
  const el = document.getElementById("approvalList");
  if (!cachedApprovals.length) {
    el.innerHTML = `<div class="empty-state">No approvals yet. Run a scenario or intercept a mutating tool call.</div>`;
    return;
  }
  el.innerHTML = cachedApprovals.map(renderApprovalCard).join("");
  bindApprovalActions();
}

function bindApprovalActions() {
  document.querySelectorAll("[data-approve]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-approve");
      const input = document.querySelector(`[data-confirm="${id}"]`);
      const body = { operator_note: "Approved via console" };
      if (input && input.value.trim()) body.confirmation_code = input.value.trim();
      try {
        await fetchJson(`/api/v1/approvals/${id}/approve`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        pulsePipeline();
        await refreshAll();
      } catch (err) {
        alert(`Approve failed: ${err.message}`);
      }
    });
  });

  document.querySelectorAll("[data-deny]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-deny");
      try {
        await fetchJson(`/api/v1/approvals/${id}/deny`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ operator_note: "Denied via console" }),
        });
        await refreshAll();
      } catch (err) {
        alert(`Deny failed: ${err.message}`);
      }
    });
  });

  document.querySelectorAll("[data-replay]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-replay");
      const item = cachedApprovals.find(a => a.approval_id === id);
      if (!item) return;
      try {
        await fetchJson("/api/v1/intercept", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            tool: item.tool,
            arguments: item.redacted_args,
            _meta: {
              protocolVersion: "2026-07-28",
              clientId: item.client_id,
              traceId: item.trace_id,
              oauthAudience: "interlock://local",
              approvalHandle: item.approval_handle,
            },
          }),
        });
        pulsePipeline();
        await refreshAll();
      } catch (err) {
        alert(`Replay blocked: ${err.message}`);
        await refreshAll();
      }
    });
  });

  document.querySelectorAll("[data-mutate-replay]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-mutate-replay");
      const item = cachedApprovals.find(a => a.approval_id === id);
      if (!item) return;
      const mutated = Object.assign({}, item.redacted_args, { _tampered: "1" });
      try {
        await fetchJson("/api/v1/intercept", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            tool: item.tool,
            arguments: mutated,
            _meta: {
              protocolVersion: "2026-07-28",
              clientId: item.client_id,
              traceId: item.trace_id,
              oauthAudience: "interlock://local",
              approvalHandle: item.approval_handle,
            },
          }),
        });
      } catch (err) {
        alert(`Attack blocked as expected: ${err.message}`);
        await refreshAll();
      }
    });
  });
}

async function loadScenarios() {
  const el = document.getElementById("scenarioList");
  try {
    const data = await fetchJson("/api/v1/scenarios");
    const scenarios = data.scenarios || [];
    el.innerHTML = scenarios.map(s => {
      const kindBadge = s.category === "benign"
        ? `<span class="badge badge-ok">benign</span>`
        : `<span class="badge badge-danger">attack</span>`;
      const tags = (s.owasp_tags || []).map(t => `<span class="badge badge-tag">${escapeHtml(t)}</span>`).join(" ");
      return `
        <div class="scenario-item">
          <div class="card-top">
            <div>
              <strong>${escapeHtml(s.title)}</strong>
              ${kindBadge} ${tags}
            </div>
            <button class="btn btn-secondary btn-sm" data-run-scenario="${escapeHtml(s.id)}">Run</button>
          </div>
          <div style="font-size:0.78rem;color:var(--muted);margin-top:4px">${escapeHtml(s.description)} (${s.step_count} step(s))</div>
        </div>
      `;
    }).join("");

    document.querySelectorAll("[data-run-scenario]").forEach(btn => {
      btn.addEventListener("click", async () => {
        const sid = btn.getAttribute("data-run-scenario");
        const out = document.getElementById("simOutput");
        out.classList.remove("hidden");
        try {
          const res = await fetchJson(`/api/v1/scenarios/${sid}/run`, { method: "POST" });
          pulsePipeline();
          out.textContent = JSON.stringify(res, null, 2);
          await refreshAll();
        } catch (err) {
          out.textContent = `Scenario error: ${err.message}`;
        }
      });
    });
  } catch (err) {
    el.innerHTML = `<div class="empty-state">Scenarios unavailable: ${escapeHtml(err.message)}</div>`;
  }
}

async function loadAudit() {
  const data = await fetchJson("/api/v1/audit?limit=40");
  const rows = data.events || [];
  const tbody = document.getElementById("auditTableBody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No audit events recorded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(r => {
    const decClass = r.decision === "allow" ? "badge-ok" : r.decision === "approve" ? "badge-warn" : "badge-danger";
    return `
      <tr>
        <td class="mono">${r.seq}</td>
        <td class="mono">${escapeHtml(r.event_type)}</td>
        <td class="mono">${escapeHtml(r.tool || "-")}</td>
        <td><span class="badge ${decClass}">${escapeHtml(r.decision)}</span></td>
        <td class="mono">${r.risk_score}</td>
        <td class="mono">${shortHash(r.prev_hash)}</td>
        <td class="mono">${shortHash(r.event_hash)}</td>
        <td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(JSON.stringify(r.redacted_payload))}</td>
      </tr>
    `;
  }).join("");
}

async function refreshAll() {
  try {
    await Promise.all([loadHealth(), loadMetrics(), loadApprovals(), loadAudit()]);
  } catch (err) {
    const banner = document.getElementById("auditStatusBanner");
    if (banner) {
      banner.className = "status-banner status-bad";
      banner.textContent = `Refresh error: ${err.message}`;
    }
  }
}

let ttlTimer = null;

function startTtlCountdown() {
  if (ttlTimer) clearInterval(ttlTimer);
  ttlTimer = setInterval(() => {
    document.querySelectorAll(".ttl-countdown").forEach(span => {
      const status = span.getAttribute("data-ttl-status");
      if (status !== "pending" && status !== "approved") return;
      const cur = Number(span.getAttribute("data-ttl-remaining") || 0);
      if (cur > 0) {
        const next = cur - 1;
        span.setAttribute("data-ttl-remaining", String(next));
        span.textContent = String(next);
      }
    });
  }, 1000);
}

document.addEventListener("DOMContentLoaded", async () => {
  startTtlCountdown();
  await refreshAll();
  await loadScenarios();

  document.getElementById("refreshAllBtn").addEventListener("click", refreshAll);

  document.getElementById("runAllBtn").addEventListener("click", async () => {
    const banner = document.getElementById("scorecardBanner");
    try {
      pulsePipeline();
      const res = await fetchJson("/api/v1/scenarios/run-all", { method: "POST" });
      banner.className = "scorecard status-ok";
      const sc = res.scorecard;
      banner.textContent = `Red-Team Scorecard: ${sc.attack_block_rate_pct}% attacks blocked/gated | ${sc.benign_false_positive_rate_pct}% benign FP | ${sc.total_scenarios} scenarios`;
      await refreshAll();
    } catch (err) {
      banner.className = "scorecard status-bad";
      banner.textContent = `Red-team suite error: ${err.message}`;
    }
  });

  document.getElementById("simulateBtn").addEventListener("click", async () => {
    const out = document.getElementById("simOutput");
    out.classList.remove("hidden");
    try {
      const payload = document.getElementById("simPayload").value;
      const res = await fetchJson("/api/v1/policy/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: payload,
      });
      pulsePipeline();
      out.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      out.textContent = `Simulation error: ${err.message}`;
    }
  });

  document.getElementById("interceptBtn").addEventListener("click", async () => {
    const out = document.getElementById("simOutput");
    out.classList.remove("hidden");
    try {
      const payload = document.getElementById("simPayload").value;
      const res = await fetchJson("/api/v1/intercept", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: payload,
      });
      pulsePipeline();
      out.textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    } catch (err) {
      out.textContent = `Intercept error: ${err.message}`;
      await refreshAll();
    }
  });

  document.getElementById("verifyAuditBtn").addEventListener("click", async () => {
    const banner = document.getElementById("auditStatusBanner");
    try {
      const res = await fetchJson("/api/v1/audit/verify");
      banner.className = `status-banner ${res.valid ? "status-ok" : "status-bad"}`;
      banner.textContent = res.valid
        ? `Audit chain VERIFIED across ${res.checked_count} event(s). Zero integrity issues.`
        : `TAMPER DETECTED across ${res.checked_count} event(s): ${res.issues.map(i => `[seq ${i.seq}] ${i.issue_type}`).join("; ")}`;
      await loadMetrics();
    } catch (err) {
      banner.className = "status-banner status-bad";
      banner.textContent = `Audit verification failed: ${err.message}`;
    }
  });

  document.getElementById("tamperBtn").addEventListener("click", async () => {
    const mode = document.getElementById("tamperMode").value;
    try {
      await fetchJson("/api/v1/demo/tamper", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      });
      document.getElementById("verifyAuditBtn").click();
      await loadAudit();
    } catch (err) {
      alert(`Tamper simulation failed: ${err.message}`);
    }
  });
});

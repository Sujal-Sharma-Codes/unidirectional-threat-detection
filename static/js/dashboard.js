// dashboard.js
// Consumes /api/stream (SSE) for real events and /api/status for system
// state. Every number rendered here comes from the backend, which in turn
// only reports what event_bus.py received from live_monitor.py's real
// classifications. Nothing in this file invents data.

const MAX_ROWS = 200;
const timelinePoints = []; // {t, type: 'normal'|'attack'}
const MAX_TIMELINE_POINTS = 120;

const el = (id) => document.getElementById(id);

function fmtTime(unixSeconds) {
  const d = new Date(unixSeconds * 1000);
  return d.toLocaleTimeString([], { hour12: false });
}

function setPill(pillId, textId, state, text) {
  const pill = el(pillId);
  pill.classList.remove("ok", "warn", "bad");
  pill.classList.add(state);
  el(textId).textContent = text;
}

async function refreshStatus() {
  try {
    const res = await fetch("/api/status");
    const s = await res.json();

    setPill("pill-system", "pill-system-text", s.system_online ? "ok" : "bad",
            s.system_online ? "ONLINE" : "OFFLINE");
    setPill("pill-model", "pill-model-text", s.model_loaded ? "ok" : "warn",
            s.model_loaded ? "LOADED" : "NOT LOADED");
    setPill("pill-monitor", "pill-monitor-text", s.monitor_running ? "ok" : "warn",
            s.monitor_running ? "ACTIVE" : "IDLE");

    el("banner-model-missing").classList.toggle("hidden", !!s.model_loaded);

    el("stat-total").textContent = s.total_events ?? 0;
    el("stat-normal").textContent = s.normal_events ?? 0;
    el("stat-attack").textContent = s.attack_events ?? 0;

    const threatEl = el("stat-threat");
    threatEl.textContent = s.threat_level || "LOW";
    threatEl.style.color = s.threat_level === "HIGH" ? "var(--red)"
                          : s.threat_level === "MEDIUM" ? "var(--amber)"
                          : "var(--green)";
  } catch (e) {
    setPill("pill-system", "pill-system-text", "bad", "OFFLINE");
  }
}

function severityClass(risk) {
  return "sev-" + (risk || "NONE");
}

function addEventRow(evt) {
  const tbody = el("event-table-body");
  const tr = document.createElement("tr");
  tr.className = evt.prediction === "ATTACK" ? "row-attack" : "row-normal";
  tr.dataset.features = JSON.stringify(evt.features || {});

  const reason = evt.prediction === "ATTACK"
    ? (evt.pattern_hint ? evt.pattern_hint + " - " : "") + (evt.evidence?.[0] || "anomalous pattern")
    : "Normal behaviour";

  const confidenceText = typeof evt.confidence === "number"
    ? Math.round(evt.confidence * 100) + "%"
    : "--";

  tr.innerHTML = `
    <td>${fmtTime(evt.timestamp)}</td>
    <td>${evt.source_ip}</td>
    <td>${evt.event_type || "Login Attempts"}</td>
    <td>${evt.prediction}</td>
    <td>${confidenceText}</td>
    <td class="${severityClass(evt.risk)}">${evt.risk}</td>
    <td>${reason}</td>
  `;
  tr.addEventListener("click", () => showFeatures(evt));

  tbody.prepend(tr);
  while (tbody.children.length > MAX_ROWS) {
    tbody.removeChild(tbody.lastChild);
  }
}

function showFeatures(evt) {
  const container = el("feature-list");
  const feat = evt.features || {};
  const keys = Object.keys(feat);
  if (keys.length === 0) {
    container.innerHTML = `<div class="feature-empty">No feature data for this event.</div>`;
    return;
  }
  const rows = keys.map((k) => {
    const v = typeof feat[k] === "number" ? feat[k].toFixed(3) : feat[k];
    return `<dt>${k}</dt><dd>${v}</dd>`;
  }).join("");
  container.innerHTML = `<dl>${rows}</dl>`;
}

function updateLatestDetection(evt) {
  if (!evt || evt.prediction !== "ATTACK") return;
  const container = el("latest-detection");
  const feat = evt.features || {};
  const evidence = (evt.evidence || []).map((e) => `<li>${e}</li>`).join("");
  container.innerHTML = `
    <div class="detection-card">
      <div class="dc-title">${evt.pattern_hint || "Attack Detected"}</div>
      <dl>
        <dt>Source</dt><dd>${evt.source_ip}</dd>
        <dt>Time</dt><dd>${fmtTime(evt.timestamp)}</dd>
        <dt>Prediction</dt><dd>${evt.prediction}</dd>
        <dt>Confidence</dt><dd>${Math.round((evt.confidence || 0) * 100)}%</dd>
        <dt>Severity</dt><dd class="${severityClass(evt.risk)}">${evt.risk}</dd>
        <dt>Attempts</dt><dd>${feat.attempts_in_window ?? "--"} in window</dd>
      </dl>
      <ul class="evidence-list">${evidence}</ul>
    </div>
  `;
}

// --- Timeline (plain canvas, no chart library needed) -----------------------
function pushTimelinePoint(evt) {
  timelinePoints.push({ t: evt.timestamp, type: evt.prediction === "ATTACK" ? "attack" : "normal" });
  while (timelinePoints.length > MAX_TIMELINE_POINTS) timelinePoints.shift();
  drawTimeline();
}

function drawTimeline() {
  const canvas = el("timeline-canvas");
  const ctx = canvas.getContext("2d");
  const rect = canvas.getBoundingClientRect();
  canvas.width = rect.width * devicePixelRatio;
  canvas.height = rect.height * devicePixelRatio;
  ctx.scale(devicePixelRatio, devicePixelRatio);
  const w = rect.width, h = rect.height;

  ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = "#1f2a37";
  ctx.beginPath();
  ctx.moveTo(0, h - 20);
  ctx.lineTo(w, h - 20);
  ctx.stroke();

  if (timelinePoints.length === 0) return;

  const n = timelinePoints.length;
  const stepX = w / Math.max(n - 1, 1);

  timelinePoints.forEach((p, i) => {
    const x = i * stepX;
    const isAttack = p.type === "attack";
    ctx.fillStyle = isAttack ? "#ff4d5e" : "#33d17a";
    const y = isAttack ? h - 40 : h - 22;
    const radius = isAttack ? 4 : 2.5;
    ctx.beginPath();
    ctx.arc(x, y, radius, 0, Math.PI * 2);
    ctx.fill();
  });
}

window.addEventListener("resize", drawTimeline);

// --- SSE ---------------------------------------------------------------------
function connectStream() {
  const src = new EventSource("/api/stream");
  src.onmessage = (msg) => {
    try {
      const evt = JSON.parse(msg.data);
      addEventRow(evt);
      pushTimelinePoint(evt);
      updateLatestDetection(evt);
    } catch (e) {
      console.error("bad event payload", e);
    }
  };
  src.onerror = () => {
    // EventSource auto-reconnects; just reflect it in the system pill.
    setPill("pill-system", "pill-system-text", "warn", "RECONNECTING");
  };
}

// --- Controls ------------------------------------------------------------
function flashMessage(text) {
  const m = el("control-msg");
  m.textContent = text;
  setTimeout(() => { if (m.textContent === text) m.textContent = ""; }, 4000);
}

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return res.json();
}

el("btn-start-monitor").addEventListener("click", async () => {
  const r = await postJSON("/api/control/start_monitor");
  flashMessage(r.ok ? "Monitor starting..." : (r.error || "Could not start monitor"));
  refreshStatus();
});

el("btn-stop-monitor").addEventListener("click", async () => {
  await postJSON("/api/control/stop_monitor");
  flashMessage("Monitor stopping...");
  refreshStatus();
});

el("btn-clear").addEventListener("click", async () => {
  await postJSON("/api/control/clear_events");
  el("event-table-body").innerHTML = "";
  timelinePoints.length = 0;
  drawTimeline();
  el("latest-detection").innerHTML = `<div class="detection-empty">No attacks detected yet.</div>`;
  flashMessage("Event history cleared");
});

document.querySelectorAll("[data-action]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const action = btn.dataset.action;
    const r = await postJSON("/api/control/traffic", { action });
    flashMessage(r.ok ? `Launched: ${r.launched}` : (r.error || "Failed to launch"));
  });
});

// --- Boot ------------------------------------------------------------------
drawTimeline();
refreshStatus();
setInterval(refreshStatus, 3000);
connectStream();
// Note: /api/stream itself replays the last 100 events before switching to
// live mode, so no separate history fetch is needed here - avoids double-
// counting the timeline/table on load.

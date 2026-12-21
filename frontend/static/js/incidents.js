let incOffset = 0;
const INC_LIMIT = 25;

function escapeHtml(val) {
  return String(val || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function riskClass(level) {
  if (level === "Critical Risk") { return "risk-critical"; }
  if (level === "High Risk") { return "risk-high"; }
  if (level === "Medium Risk") { return "risk-medium"; }
  return "risk-low";
}

function incidentQuery() {
  const params = new URLSearchParams();
  ["q", "user_id", "severity", "risk_level"].forEach(function (id) {
    const val = document.getElementById(id).value.trim();
    if (val) { params.set(id, val); }
  });
  params.set("limit", String(INC_LIMIT));
  params.set("offset", String(incOffset));
  return params.toString();
}

async function showIncidentTimeline(incidentId) {
  const inc = await api("/api/incidents/" + encodeURIComponent(incidentId));
  const panel = document.getElementById("incidentDetailPanel");
  panel.classList.remove("hidden");
  document.getElementById("incidentDetailTitle").textContent =
    inc.incident_id + " · " + inc.title + " (" + inc.user_id + ")";
  document.getElementById("incidentDetailSummary").textContent =
    inc.summary + " Incident risk: " + inc.risk_score + "/100 (" + inc.risk_level + ").";

  document.getElementById("incidentEventRows").innerHTML = (inc.events || []).map(function (ev) {
    const href = "/events/" + encodeURIComponent(ev.user_id) + "/" + encodeURIComponent(ev.event_id);
    return '<tr><td class="mono">' + formatTime(ev.timestamp) + '</td><td class="mono"><a href="' + href + '">' +
      escapeHtml(ev.event_id) + "</a></td><td>" + escapeHtml(ev.event_type) + '</td><td class="mono">' +
      escapeHtml(ev.ip_address) + "</td><td>" + severityBadge(ev.severity) + "</td><td>" +
      (ev.risk_score || 0) + "/100</td><td>" + escapeHtml(ev.description) + "</td></tr>";
  }).join("");
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function loadIncidents() {
  const data = await api("/api/incidents?" + incidentQuery());
  const body = document.getElementById("incidentRows");
  const items = data.items || [];
  if (!items.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty">No correlated incidents match these filters.</td></tr>';
  } else {
    body.innerHTML = items.map(function (inc) {
      return '<tr><td class="mono">' + escapeHtml(inc.incident_id) + "</td><td>" + escapeHtml(inc.user_id) +
        "</td><td>" + escapeHtml(inc.title) + "</td><td>" + severityBadge(inc.severity) +
        '</td><td class="' + riskClass(inc.risk_level) + '">' + inc.risk_score + "/100 · " + inc.risk_level +
        "</td><td>" + inc.event_count + '</td><td class="mono">' + formatTime(inc.start_time) +
        '</td><td><button class="secondary view-inc" data-id="' + escapeHtml(inc.incident_id) + '" type="button">Timeline</button></td></tr>';
    }).join("");
    body.querySelectorAll(".view-inc").forEach(function (btn) {
      btn.addEventListener("click", function () {
        showIncidentTimeline(this.dataset.id).catch(function (err) { showToast(err.message, "error"); });
      });
    });
  }
  document.getElementById("prevPage").disabled = incOffset <= 0;
  document.getElementById("nextPage").disabled = !data.has_more;
}

document.addEventListener("DOMContentLoaded", function () {
  loadIncidents().catch(function (err) { showToast(err.message, "error"); });
  document.getElementById("applyFilters").addEventListener("click", function () {
    incOffset = 0;
    loadIncidents().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("clearFilters").addEventListener("click", function () {
    ["q", "user_id", "severity", "risk_level"].forEach(function (id) { document.getElementById(id).value = ""; });
    incOffset = 0;
    loadIncidents().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("prevPage").addEventListener("click", function () {
    incOffset = Math.max(0, incOffset - INC_LIMIT);
    loadIncidents().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("nextPage").addEventListener("click", function () {
    incOffset += INC_LIMIT;
    loadIncidents().catch(function (err) { showToast(err.message, "error"); });
  });
});

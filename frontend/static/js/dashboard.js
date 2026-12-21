let liveEnabled = true;
let previousEventCount = null;
let previousAlertCount = null;

function eventRows(events) {
  if (!events.length) {
    return '<tr><td colspan="5" class="empty">No events stored yet.</td></tr>';
  }
  return events.map(function (event) {
    const href = "/events/" + encodeURIComponent(event.user_id) + "/" + encodeURIComponent(event.event_id);
    return "<tr><td class=\"mono\">" + formatTime(event.timestamp) + "</td><td>" + event.user_id +
      "</td><td>" + event.event_type + "</td><td>" + severityBadge(event.severity) +
      "</td><td><a href=\"" + href + "\">Details</a></td></tr>";
  }).join("");
}

function alertRows(alerts) {
  if (!alerts.length) {
    return '<tr><td colspan="4" class="empty">No alerts yet.</td></tr>';
  }
  return alerts.map(function (alert) {
    return "<tr><td class=\"mono\">" + formatTime(alert.timestamp) + "</td><td>" + alert.user_id +
      "</td><td>" + severityBadge(alert.severity) + "</td><td>" + statusText(alert.notification_status) + "</td></tr>";
  }).join("");
}

function renderEmptyCharts() {
  drawBarChart(getEl("severityChart"), []);
  drawBarChart(getEl("loginChart"), []);
  drawBarChart(getEl("typeChart"), []);
  drawLineChart(getEl("trendChart"), []);
}

async function loadDashboard() {
  const data = await api("/api/dashboard/stats");
  if (!data) {
    return;
  }
  const bySeverity = data.by_severity || {};
  const byType = data.by_type || {};

  setText("totalEvents", data.total_events || 0);
  setText("loginSuccess", data.login_success || 0);
  setText("loginFailed", data.login_failed || 0);
  setText("highEvents", data.high || 0);
  setText("criticalEvents", data.critical || 0);
  setText("totalIncidents", data.total_incidents || 0);
  setText("suspiciousUsers", data.suspicious_users || 0);
  setText("highRiskIncidents", data.high_risk_incidents || 0);
  setText("mlAnomalies", data.ml_anomalies || 0);
  setText("alertCount", (data.total_alerts || 0) + " alerts");
  setText("lastUpdated", "Updated: " + formatTime(data.generated_at || new Date().toISOString().slice(0, 19) + "Z"));

  if (previousEventCount !== null && data.total_events > previousEventCount) {
    const delta = data.total_events - previousEventCount;
    if (previousAlertCount !== null && data.total_alerts > previousAlertCount) {
      showToast("Live update: +" + delta + " event(s), new HIGH/CRITICAL alert detected.", "error");
    } else {
      showToast("Live update: +" + delta + " new simulated event(s) ingested.");
    }
  }
  previousEventCount = data.total_events;
  previousAlertCount = data.total_alerts;

  setHtml("recentEvents", eventRows(data.recent_events || []));
  setHtml("recentAlerts", alertRows(data.recent_alerts || []));

  drawBarChart(getEl("severityChart"), [
    { label: "LOW", value: bySeverity.LOW || 0, color: "#22C55E" },
    { label: "MEDIUM", value: bySeverity.MEDIUM || 0, color: "#3B82F6" },
    { label: "HIGH", value: bySeverity.HIGH || 0, color: "#F59E0B" },
    { label: "CRITICAL", value: bySeverity.CRITICAL || 0, color: "#F43F5E" }
  ]);
  drawBarChart(getEl("loginChart"), [
    { label: "Success", value: data.login_success || 0, color: "#22C55E" },
    { label: "Failed", value: data.login_failed || 0, color: "#F43F5E" }
  ]);
  drawBarChart(getEl("typeChart"), [
    { label: "Success", value: byType.LOGIN_SUCCESS || 0, color: "#27C7B8" },
    { label: "Failed", value: byType.LOGIN_FAILED || 0, color: "#3B82F6" },
    { label: "Password", value: byType.PASSWORD_CHANGED || 0, color: "#91A4BD" },
    { label: "Denied", value: byType.UNAUTHORIZED_ACCESS || 0, color: "#F43F5E" },
    { label: "IP", value: byType.SUSPICIOUS_IP_ACTIVITY || 0, color: "#F59E0B" },
    { label: "Burst", value: byType.MULTIPLE_FAILED_LOGINS || 0, color: "#EAB308" }
  ]);
  drawLineChart(getEl("trendChart"), data.over_time || []);
}

async function downloadQuickReport() {
  const button = document.getElementById("quickReportButton");
  if (!button) { return; }
  button.disabled = true;
  const originalText = button.textContent;
  button.textContent = "Generating PDF…";
  try {
    const meta = document.querySelector('meta[name="csrf-token"]');
    const headers = { "Content-Type": "application/json" };
    if (meta) {
      headers["X-CSRF-Token"] = meta.content;
    }
    const response = await fetch("/api/reports/generate", {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify({ period: "all" })
    });
    if (response.status === 401) {
      window.location = "/login";
      return;
    }
    if (!response.ok) {
      const errData = await response.json().catch(function () { return {}; });
      throw new Error(errData.error || "Could not generate the PDF report.");
    }
    const blob = await response.blob();
    const today = new Date().toISOString().slice(0, 10);
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "CC0502_Security_Report_" + today + ".pdf";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
    showToast("Security report downloaded.");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    button.disabled = false;
    button.textContent = originalText;
  }
}

document.addEventListener("DOMContentLoaded", function () {
  const reportBtn = getEl("quickReportButton");
  if (reportBtn) {
    reportBtn.addEventListener("click", downloadQuickReport);
  }
  const toggleBtn = getEl("toggleLiveButton");
  const livePill = getEl("liveIndicator");
  if (toggleBtn && livePill) {
    toggleBtn.addEventListener("click", function () {
      liveEnabled = !liveEnabled;
      toggleBtn.textContent = liveEnabled ? "Pause Live" : "Resume Live";
      livePill.classList.toggle("paused", !liveEnabled);
      livePill.innerHTML = '<span class="live-dot"></span> ' + (liveEnabled ? "LIVE MONITORING" : "PAUSED");
    });
  }

  function refreshDashboard() {
    return loadDashboard().catch(function (error) {
      showToast(error.message, "error");
      renderEmptyCharts();
      const safeMsg = String(error.message || "Could not load data.").replace(/&/g, "&amp;").replace(/</g, "&lt;");
      setHtml(
        "recentEvents",
        '<tr><td colspan="5" class="error-text">' + safeMsg +
          ' <a href="/upload">Generate synthetic data or upload a CSV</a>.</td></tr>'
      );
      setHtml("recentAlerts", '<tr><td colspan="4" class="empty">Alerts unavailable.</td></tr>');
    });
  }

  refreshDashboard();
  setInterval(function () {
    if (liveEnabled && !document.hidden) {
      refreshDashboard();
    }
  }, 5000);
});

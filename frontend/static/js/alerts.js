let alertCursors = [null];

function filters(cursor) {
  const params = new URLSearchParams();
  const severity = document.getElementById("severity").value;
  const start = document.getElementById("start").value;
  const end = document.getElementById("end").value;
  if (severity) { params.set("severity", severity); }
  if (start) { params.set("start", start); }
  if (end) { params.set("end", end); }
  if (cursor) { params.set("cursor", cursor); }
  return params.toString();
}

function render(alerts) {
  const body = document.getElementById("alertRows");
  if (!alerts.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty">No alerts match these filters.</td></tr>';
    return;
  }
  body.innerHTML = alerts.map(function (alert) {
    const href = "/events/" + encodeURIComponent(alert.user_id) + "/" + encodeURIComponent(alert.event_id);
    return "<tr><td class=\"mono\">" + alert.alert_id + "</td><td><a href=\"" + href + "\">" +
      alert.event_id + "</a></td><td>" + alert.user_id + "</td><td>" + severityBadge(alert.severity) +
      "</td><td>" + escapeText(alert.message) + "</td><td class=\"mono\">" + formatTime(alert.timestamp) +
      "</td><td>" + statusText(alert.notification_status) + "</td></tr>";
  }).join("");
}

function escapeText(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

async function loadAlerts(cursor, reset) {
  if (reset) {
    alertCursors = [null];
  }
  const data = await api("/api/alerts?" + filters(cursor));
  render(data.items || []);
  document.getElementById("nextPage").disabled = !data.next_cursor;
  document.getElementById("prevPage").disabled = alertCursors.length <= 1;
  document.getElementById("nextPage").dataset.cursor = data.next_cursor || "";
}

document.addEventListener("DOMContentLoaded", function () {
  const params = new URLSearchParams(window.location.search);
  if (params.get("severity")) {
    document.getElementById("severity").value = params.get("severity");
  }
  loadAlerts(null, true).catch(function (error) { showToast(error.message, "error"); });
  document.getElementById("applyFilters").addEventListener("click", function () {
    loadAlerts(null, true).catch(function (error) { showToast(error.message, "error"); });
  });
  document.getElementById("nextPage").addEventListener("click", function () {
    const cursor = this.dataset.cursor;
    if (!cursor) { return; }
    alertCursors.push(cursor);
    loadAlerts(cursor, false).catch(function (error) { showToast(error.message, "error"); });
  });
  document.getElementById("prevPage").addEventListener("click", function () {
    if (alertCursors.length <= 1) { return; }
    alertCursors.pop();
    loadAlerts(alertCursors[alertCursors.length - 1], false).catch(function (error) {
      showToast(error.message, "error");
    });
  });
});

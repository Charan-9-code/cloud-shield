let lastHeatmapData = null;
let selectedCellKey = null;

function escapeHtml(val) {
  return String(val || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function heatmapQuery(day, hour) {
  const params = new URLSearchParams();
  ["user_id", "event_type", "severity", "start", "end"].forEach(function (id) {
    const el = getEl(id);
    if (el && el.value.trim()) {
      params.set(id, el.value.trim());
    }
  });
  if (day !== undefined && day !== null && hour !== undefined && hour !== null) {
    params.set("day", String(day));
    params.set("hour", String(hour));
  }
  return params.toString();
}

function cellBg(count, maxCount, mode) {
  if (!count) { return "#0B1424"; }
  const ratio = Math.min(1, count / Math.max(maxCount, 1));
  const alpha = (0.18 + ratio * 0.72).toFixed(2);
  if (mode === "suspicious") {
    return "rgba(244, 63, 94, " + alpha + ")";
  }
  return "rgba(39, 199, 184, " + alpha + ")";
}

function renderGrid(data) {
  const container = getEl("heatmapGrid");
  if (!container) { return; }
  const mode = (getEl("viewMode") && getEl("viewMode").value) || "total";
  const maxVal = Math.max(
    1,
    Math.max.apply(
      null,
      data.grid.flat().map(function (c) { return c[mode] || 0; })
    )
  );

  let html = "<div></div>";
  data.hours.forEach(function (h) {
    html += '<div class="heatmap-hour">' + String(h).padStart(2, "0") + "</div>";
  });

  data.grid.forEach(function (row, dayIdx) {
    html += '<div class="heatmap-day">' + escapeHtml(data.days[dayIdx]) + "</div>";
    row.forEach(function (cell) {
      const val = cell[mode] || 0;
      const key = cell.day_index + "-" + cell.hour;
      const classes = ["heatmap-cell"];
      if (cell.suspicious > 0) { classes.push("has-suspicious"); }
      if (selectedCellKey === key) { classes.push("selected"); }
      const title = cell.day + " " + String(cell.hour).padStart(2, "0") +
        ":00 UTC · Total: " + cell.total + " (Normal: " + cell.normal + ", Suspicious: " + cell.suspicious + ")";
      html += '<button type="button" class="' + classes.join(" ") + '" data-day="' + cell.day_index +
        '" data-hour="' + cell.hour + '" title="' + escapeHtml(title) + '" style="background:' +
        cellBg(val, maxVal, mode) + '">' + (val > 0 ? val : "") + "</button>";
    });
  });

  container.innerHTML = html;
  container.querySelectorAll(".heatmap-cell").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const d = Number(this.dataset.day);
      const h = Number(this.dataset.hour);
      selectedCellKey = d + "-" + h;
      loadCellEvents(d, h).catch(function (err) { showToast(err.message, "error"); });
    });
  });
}

async function loadCellEvents(day, hour) {
  const data = await api("/api/analytics/heatmap?" + heatmapQuery(day, hour));
  if (!data) { return; }
  lastHeatmapData = data;
  renderGrid(data);
  const panel = getEl("cellPanel");
  if (panel) { panel.classList.remove("hidden"); }
  const label = data.selected_cell
    ? data.selected_cell.day + " " + String(data.selected_cell.hour).padStart(2, "0") + ":00–" +
      String(data.selected_cell.hour).padStart(2, "0") + ":59 UTC (" + data.cell_events_total + " events)"
    : "Selected interval";
  setText("cellTitle", label);

  const events = data.cell_events || [];
  if (!events.length) {
    setHtml("cellRows", '<tr><td colspan="7" class="empty">No events in this hourly interval.</td></tr>');
    return;
  }
  setHtml("cellRows", events.map(function (ev) {
    const href = "/events/" + encodeURIComponent(ev.user_id) + "/" + encodeURIComponent(ev.event_id);
    return '<tr><td class="mono">' + formatTime(ev.timestamp) + '</td><td class="mono"><a href="' + href + '">' +
      escapeHtml(ev.event_id) + "</a></td><td>" + escapeHtml(ev.user_id) + "</td><td>" +
      escapeHtml(ev.event_type) + '</td><td class="mono">' + escapeHtml(ev.ip_address) + "</td><td>" +
      severityBadge(ev.severity) + "</td><td>" + escapeHtml(ev.description) + "</td></tr>";
  }).join(""));
}

async function loadHeatmap() {
  setText("heatmapStatus", "Loading security activity heatmap…");
  const data = await api("/api/analytics/heatmap?" + heatmapQuery());
  if (!data) { return; }
  lastHeatmapData = data;
  const s = data.summary || {};
  setText("hmTotal", s.total_events || 0);
  setText("hmNormal", s.normal_events || 0);
  setText("hmSuspicious", s.suspicious_events || 0);
  setText("hmPeak", s.max_cell_total || 0);
  setText(
    "heatmapStatus",
    s.total_events
      ? "Amber border indicates suspicious events occurred in that hour. Click any cell to inspect events."
      : "No events match the selected filters."
  );
  renderGrid(data);
}

document.addEventListener("DOMContentLoaded", function () {
  loadHeatmap().catch(function (err) { showToast(err.message, "error"); });
  setInterval(function () {
    if (document.hidden) { return; }
    if (selectedCellKey) {
      const parts = selectedCellKey.split("-");
      loadCellEvents(Number(parts[0]), Number(parts[1])).catch(function () {});
    } else {
      loadHeatmap().catch(function () {});
    }
  }, 5000);
  getEl("viewMode").addEventListener("change", function () {
    if (lastHeatmapData) { renderGrid(lastHeatmapData); }
  });
  getEl("applyFilters").addEventListener("click", function () {
    selectedCellKey = null;
    if (getEl("cellPanel")) { getEl("cellPanel").classList.add("hidden"); }
    loadHeatmap().catch(function (err) { showToast(err.message, "error"); });
  });
  getEl("clearFilters").addEventListener("click", function () {
    ["user_id", "event_type", "severity", "start", "end"].forEach(function (id) {
      if (getEl(id)) { getEl(id).value = ""; }
    });
    selectedCellKey = null;
    if (getEl("cellPanel")) { getEl("cellPanel").classList.add("hidden"); }
    loadHeatmap().catch(function (err) { showToast(err.message, "error"); });
  });
});

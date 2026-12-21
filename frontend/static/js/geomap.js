let leafletMap = null;
let markerLayer = null;
let currentMarkers = [];
let hasFittedBounds = false;

function escapeHtml(val) {
  return String(val || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function severityColor(sev) {
  if (sev === "CRITICAL") { return "#F43F5E"; }
  if (sev === "HIGH") { return "#F59E0B"; }
  if (sev === "MEDIUM") { return "#3B82F6"; }
  return "#22C55E";
}

function geoQuery() {
  const params = new URLSearchParams();
  ["user_id", "severity", "start", "end"].forEach(function (id) {
    const el = getEl(id);
    if (el && el.value.trim()) {
      params.set(id, el.value.trim());
    }
  });
  return params.toString();
}

function showLocationEvents(marker) {
  const panel = getEl("locationDetailPanel");
  if (panel) { panel.classList.remove("hidden"); }
  setText(
    "locationDetailTitle",
    marker.label + " — " + marker.event_count + " event(s)"
  );
  setHtml("locationEventRows", (marker.events || []).map(function (ev) {
    const href = "/events/" + encodeURIComponent(ev.user_id) + "/" + encodeURIComponent(ev.event_id);
    return '<tr><td class="mono">' + formatTime(ev.timestamp) + '</td><td class="mono">' +
      escapeHtml(ev.ip_address) + '</td><td><a href="' + href + '">' + escapeHtml(ev.user_id) +
      "</a></td><td>" + escapeHtml(ev.event_type) + "</td><td>" + severityBadge(ev.severity) +
      "</td><td>" + escapeHtml(ev.description) + "</td></tr>";
  }).join(""));
  if (panel) { panel.scrollIntoView({ behavior: "smooth", block: "nearest" }); }
}

function initMap() {
  if (leafletMap || typeof L === "undefined") {
    return;
  }
  leafletMap = L.map("geoMap").setView([20.5937, 78.9629], 5);
  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution: "&copy; OpenStreetMap contributors",
    maxZoom: 18
  }).addTo(leafletMap);
  markerLayer = L.layerGroup().addTo(leafletMap);
}

function renderMapMarkers(markers) {
  if (!leafletMap || !markerLayer) {
    setText("geoNotice", "Leaflet map library is offline; use the Location Summary table below to inspect all coordinates and events.");
    return;
  }
  markerLayer.clearLayers();
  const bounds = [];
  markers.forEach(function (marker) {
    const color = severityColor(marker.max_severity);
    const radius = Math.min(22, 8 + Math.sqrt(marker.event_count));
    const circle = L.circleMarker([marker.latitude, marker.longitude], {
      radius: radius,
      color: color,
      fillColor: color,
      fillOpacity: 0.65,
      weight: 2
    });
    const sample = (marker.events || [])[0] || {};
    const popupHtml =
      "<strong>" + escapeHtml(marker.label) + "</strong><br>" +
      "Events: " + marker.event_count + " (Max: " + escapeHtml(marker.max_severity) + ")<br>" +
      (sample.ip_address ? "Latest IP: " + escapeHtml(sample.ip_address) + "<br>" : "") +
      (sample.user_id ? "User: " + escapeHtml(sample.user_id) + " · " + escapeHtml(sample.event_type) + "<br>" : "") +
      (sample.timestamp ? "Time: " + formatTime(sample.timestamp) : "");
    circle.bindPopup(popupHtml);
    circle.on("click", function () {
      showLocationEvents(marker);
    });
    circle.addTo(markerLayer);
    bounds.push([marker.latitude, marker.longitude]);
  });
  if (bounds.length && !hasFittedBounds) {
    leafletMap.fitBounds(bounds, { padding: [30, 30], maxZoom: 7 });
    hasFittedBounds = true;
  }
  setTimeout(function () {
    if (leafletMap) { leafletMap.invalidateSize(); }
  }, 100);
}

async function loadGeoMap() {
  initMap();
  setText("geoNotice", "Loading IP location markers…");
  const data = await api("/api/analytics/geo-map?" + geoQuery());
  if (!data) { return; }
  const s = data.summary || {};
  setText("geoMapped", s.mapped_events || 0);
  setText("geoSimulated", s.simulated_events || 0);
  setText("geoReal", s.geolite2_events || 0);
  setText("geoMarkers", s.marker_count || 0);

  currentMarkers = data.markers || [];
  renderMapMarkers(currentMarkers);
  if (leafletMap && markerLayer) {
    setText(
      "geoNotice",
      currentMarkers.length
        ? "Click a marker to inspect IP addresses, users, event types, severities, and timestamps."
        : "No mapped locations match the selected filters."
    );
  }

  if (!currentMarkers.length) {
    setHtml("locationRows", '<tr><td colspan="6" class="empty">No mapped locations match these filters.</td></tr>');
    return;
  }
  setHtml("locationRows", currentMarkers.map(function (m, idx) {
    const sourceBadge = m.is_simulated ? "Simulated (Indian City)" : "GeoLite2 Approximate";
    return "<tr><td>" + escapeHtml(m.city) + "</td><td>" + escapeHtml(sourceBadge) + "</td><td>" +
      m.event_count + "</td><td>" + severityBadge(m.max_severity) + '</td><td class="mono">' +
      escapeHtml((m.unique_ips || []).slice(0, 3).join(", ")) +
      '</td><td><button type="button" class="secondary view-loc" data-idx="' + idx + '">Events</button></td></tr>';
  }).join(""));

  const body = getEl("locationRows");
  if (body) {
    body.querySelectorAll(".view-loc").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const marker = currentMarkers[Number(this.dataset.idx)];
        if (marker) { showLocationEvents(marker); }
      });
    });
  }
}

document.addEventListener("DOMContentLoaded", function () {
  loadGeoMap().catch(function (err) { showToast(err.message, "error"); });
  setInterval(function () {
    if (!document.hidden) {
      loadGeoMap().catch(function () {});
    }
  }, 5000);
  getEl("applyFilters").addEventListener("click", function () {
    loadGeoMap().catch(function (err) { showToast(err.message, "error"); });
  });
  getEl("clearFilters").addEventListener("click", function () {
    ["user_id", "severity", "start", "end"].forEach(function (id) {
      if (getEl(id)) { getEl(id).value = ""; }
    });
    loadGeoMap().catch(function (err) { showToast(err.message, "error"); });
  });
});

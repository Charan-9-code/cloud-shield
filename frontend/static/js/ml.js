let mlOffset = 0;
const ML_LIMIT = 25;
let currentPredictions = {};

function escapeHtml(val) {
  return String(val || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function mlQuery() {
  const params = new URLSearchParams();
  ["q", "user_id", "prediction", "severity"].forEach(function (id) {
    const val = document.getElementById(id).value.trim();
    if (val) { params.set(id, val); }
  });
  params.set("limit", String(ML_LIMIT));
  params.set("offset", String(mlOffset));
  return params.toString();
}

function showExplanation(eventId) {
  const pred = currentPredictions[eventId];
  if (!pred) { return; }
  const panel = document.getElementById("explainPanel");
  panel.classList.remove("hidden");
  document.getElementById("explainTitle").textContent =
    pred.event_id + " · ML: " + pred.ml_prediction + " (" + pred.ml_confidence + "%) vs Label: " + pred.ground_truth_severity;
  document.getElementById("explainMethod").textContent =
    "Method: " + pred.explanation_method + (pred.detection_reason ? " | Rule: " + pred.detection_reason : "");
  document.getElementById("explainReasons").innerHTML = (pred.explanations || []).map(function (r) {
    return "<li>" + escapeHtml(r) + "</li>";
  }).join("");
  document.getElementById("explainFeatures").textContent = JSON.stringify(pred.features || {}, null, 2);
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function loadPredictions() {
  const data = await api("/api/ml/predictions?" + mlQuery());
  const summary = data.model_summary || {};
  document.getElementById("modelMeta").textContent =
    (summary.algorithm || "RandomForestClassifier") + " · Trained on " + (summary.trained_samples || 0) + " CSV events.";

  const importances = data.feature_importances || {};
  document.getElementById("featureImportances").innerHTML = Object.keys(importances).map(function (key) {
    return '<span class="badge">' + escapeHtml(key) + ": " + (importances[key] * 100).toFixed(1) + "%</span>";
  }).join("");

  const body = document.getElementById("mlRows");
  const items = data.items || [];
  currentPredictions = {};
  if (!items.length) {
    body.innerHTML = '<tr><td colspan="9" class="empty">No events match these filters.</td></tr>';
  } else {
    body.innerHTML = items.map(function (p) {
      currentPredictions[p.event_id] = p;
      const href = "/events/" + encodeURIComponent(p.user_id) + "/" + encodeURIComponent(p.event_id);
      return '<tr><td class="mono">' + formatTime(p.timestamp) + '</td><td class="mono"><a href="' + href + '">' +
        escapeHtml(p.event_id) + "</a></td><td>" + escapeHtml(p.user_id) + "</td><td>" +
        escapeHtml(p.event_type) + '</td><td><span class="ml-pill ml-' + p.ml_prediction + '">' +
        p.ml_prediction + "</span></td><td>" + p.ml_confidence + "%</td><td>" +
        severityBadge(p.ground_truth_severity) + "</td><td>" + (p.risk_score || 0) +
        '/100</td><td><button class="secondary explain-btn" data-id="' + escapeHtml(p.event_id) + '" type="button">Explain</button></td></tr>';
    }).join("");
    body.querySelectorAll(".explain-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        showExplanation(this.dataset.id);
      });
    });
  }
  document.getElementById("prevPage").disabled = mlOffset <= 0;
  document.getElementById("nextPage").disabled = !data.has_more;
}

document.addEventListener("DOMContentLoaded", function () {
  loadPredictions().catch(function (err) { showToast(err.message, "error"); });
  document.getElementById("applyFilters").addEventListener("click", function () {
    mlOffset = 0;
    loadPredictions().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("clearFilters").addEventListener("click", function () {
    ["q", "user_id", "prediction", "severity"].forEach(function (id) { document.getElementById(id).value = ""; });
    mlOffset = 0;
    loadPredictions().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("prevPage").addEventListener("click", function () {
    mlOffset = Math.max(0, mlOffset - ML_LIMIT);
    loadPredictions().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("nextPage").addEventListener("click", function () {
    mlOffset += ML_LIMIT;
    loadPredictions().catch(function (err) { showToast(err.message, "error"); });
  });
});

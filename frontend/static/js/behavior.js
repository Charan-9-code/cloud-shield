let ubaOffset = 0;
const UBA_LIMIT = 25;

function escapeHtml(val) {
  return String(val || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function riskClass(level) {
  if (level === "Critical Risk") { return "risk-critical"; }
  if (level === "High Risk") { return "risk-high"; }
  if (level === "Medium Risk") { return "risk-medium"; }
  return "risk-low";
}

function ubaQuery() {
  const params = new URLSearchParams();
  ["q", "risk_level", "suspicious_only"].forEach(function (id) {
    const val = document.getElementById(id).value.trim();
    if (val) { params.set(id, val); }
  });
  params.set("limit", String(UBA_LIMIT));
  params.set("offset", String(ubaOffset));
  return params.toString();
}

async function showProfile(userId) {
  const p = await api("/api/behavior/users/" + encodeURIComponent(userId));
  const panel = document.getElementById("profilePanel");
  panel.classList.remove("hidden");
  document.getElementById("profileTitle").textContent = p.display_name + " (" + p.user_id + ")";
  const rows = [
    ["User ID", p.user_id],
    ["Name", p.display_name],
    ["Total events", p.total_events],
    ["Total logins", p.total_logins + " (" + p.login_success + " success / " + p.login_failed + " failed)"],
    ["Suspicious events", p.suspicious_events],
    ["Correlated incidents", p.incident_count],
    ["Normal active hours", p.normal_hours],
    ["Average events / day", p.avg_events_per_day],
    ["Primary IPs", (p.primary_ips || []).join(", ") || "None"],
    ["Risk score", p.risk_score + "/100 (" + p.risk_level + ")"]
  ];
  document.getElementById("profileDetails").innerHTML = rows.map(function (r) {
    return "<dt>" + r[0] + "</dt><dd>" + escapeHtml(r[1]) + "</dd>";
  }).join("");

  const list = document.getElementById("profileDeviations");
  if (!p.deviations || !p.deviations.length) {
    list.innerHTML = '<li class="muted">No behavioral deviations detected for this user.</li>';
  } else {
    list.innerHTML = p.deviations.map(function (d) {
      return "<li>" + escapeHtml(d) + "</li>";
    }).join("");
  }
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function loadBehavior() {
  const data = await api("/api/behavior/users?" + ubaQuery());
  const body = document.getElementById("behaviorRows");
  const items = data.items || [];
  if (!items.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty">No user profiles match these filters.</td></tr>';
  } else {
    body.innerHTML = items.map(function (p) {
      return '<tr><td class="mono"><a href="/timeline?user_id=' + encodeURIComponent(p.user_id) + '">' +
        escapeHtml(p.user_id) + "</a></td><td>" + escapeHtml(p.display_name) + "</td><td>" +
        p.total_logins + " (" + p.login_success + " / " + p.login_failed + ")</td><td>" +
        p.suspicious_events + '</td><td class="mono">' + escapeHtml(p.normal_hours) +
        '</td><td class="mono">' + escapeHtml((p.primary_ips || []).join(", ")) +
        '</td><td class="' + riskClass(p.risk_level) + '">' + p.risk_score + "/100 · " + p.risk_level +
        '</td><td><button class="secondary view-uba" data-id="' + escapeHtml(p.user_id) + '" type="button">Profile</button></td></tr>';
    }).join("");
    body.querySelectorAll(".view-uba").forEach(function (btn) {
      btn.addEventListener("click", function () {
        showProfile(this.dataset.id).catch(function (err) { showToast(err.message, "error"); });
      });
    });
  }
  document.getElementById("prevPage").disabled = ubaOffset <= 0;
  document.getElementById("nextPage").disabled = !data.has_more;
}

document.addEventListener("DOMContentLoaded", function () {
  loadBehavior().catch(function (err) { showToast(err.message, "error"); });
  document.getElementById("applyFilters").addEventListener("click", function () {
    ubaOffset = 0;
    loadBehavior().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("clearFilters").addEventListener("click", function () {
    ["q", "risk_level", "suspicious_only"].forEach(function (id) { document.getElementById(id).value = ""; });
    ubaOffset = 0;
    loadBehavior().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("prevPage").addEventListener("click", function () {
    ubaOffset = Math.max(0, ubaOffset - UBA_LIMIT);
    loadBehavior().catch(function (err) { showToast(err.message, "error"); });
  });
  document.getElementById("nextPage").addEventListener("click", function () {
    ubaOffset += UBA_LIMIT;
    loadBehavior().catch(function (err) { showToast(err.message, "error"); });
  });
});

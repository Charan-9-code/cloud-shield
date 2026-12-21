function getEl(id) {
  return document.getElementById(id);
}

function setText(id, value) {
  const el = getEl(id);
  if (!el) {
    return false;
  }
  el.textContent = value === undefined || value === null ? "" : String(value);
  return true;
}

function setHtml(id, html) {
  const el = getEl(id);
  if (!el) {
    return false;
  }
  el.innerHTML = html;
  return true;
}

async function api(path, options) {
  const opts = Object.assign({ method: "GET", credentials: "same-origin", cache: "no-store" }, options || {});
  const headers = Object.assign({}, opts.headers || {});
  const method = String(opts.method || "GET").toUpperCase();
  if (opts.body && !(opts.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    if (typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
    }
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) {
      headers["X-CSRF-Token"] = meta.content;
    }
  }
  opts.headers = headers;
  const response = await fetch(path, opts);
  if (response.status === 401) {
    window.location = "/login";
    return null;
  }
  const data = await response.json().catch(function () { return {}; });
  if (!response.ok) {
    throw new Error(data.error || "The request could not be completed.");
  }
  return data;
}

function showToast(message, kind) {
  const toast = document.getElementById("toast");
  if (!toast) {
    return;
  }
  toast.textContent = message;
  toast.className = "toast" + (kind === "error" ? " error" : "");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(function () {
    toast.className = "toast hidden";
  }, 4500);
}

function formatTime(value) {
  if (!value) {
    return "";
  }
  return String(value).replace("T", " ").replace("Z", " UTC");
}

function severityBadge(severity) {
  const safe = ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(severity) ? severity : "LOW";
  return '<span class="sev sev-' + safe + '">' + safe + "</span>";
}

function statusText(status) {
  const labels = {
    SENT: "Sent",
    FAILED: "Failed",
    PENDING: "Pending",
    DISABLED: "SNS Disabled",
    NOT_REQUIRED: "Not required"
  };
  const key = labels[status] ? status : "DISABLED";
  return '<span class="status-' + key + '">' + (labels[status] || status || "") + "</span>";
}

async function loadRuntimeBadge() {
  const badge = document.getElementById("runtimeBadge");
  if (!badge) {
    return;
  }
  try {
    const data = await fetch("/api/health").then(function (response) { return response.json(); });
    const sns = data.sns === "enabled" ? "SNS enabled" : "SNS Disabled";
    if (data.data_source === "csv" || data.database_mode === "csv") {
      const count = typeof data.loaded_events === "number" ? data.loaded_events + " events loaded" : "0 events";
      const state = data.status === "ok" ? count : "CSV load error";
      badge.textContent = "CSV Data Mode · " + state + " · " + sns;
      return;
    }
    const database = data.database_mode === "aws-dynamodb" ? "Amazon DynamoDB" : "DynamoDB Local";
    const ready = data.dynamodb === "ok" ? "" : " · database unavailable";
    badge.textContent = database + " · " + sns + ready;
  } catch (error) {
    badge.textContent = "Status unavailable";
  }
}

function drawBarChart(canvas, rows) {
  if (!canvas || !canvas.getContext) {
    return;
  }
  const context = canvas.getContext("2d");
  const width = canvas.width = Math.max(canvas.clientWidth || 0, 320) * 2;
  const height = canvas.height = 440;
  context.clearRect(0, 0, width, height);
  const safeRows = (rows || []).map(function (row) {
    return { label: row.label, value: Number(row.value) || 0, color: row.color || "#27C7B8" };
  });
  if (!safeRows.length || safeRows.every(function (row) { return row.value === 0; })) {
    context.fillStyle = "#91A4BD";
    context.font = "28px Segoe UI";
    context.fillText("No data yet", 24, 60);
    return;
  }
  const max = Math.max.apply(null, safeRows.map(function (row) { return row.value; })) || 1;
  const step = (width - 80) / safeRows.length;
  const barWidth = Math.max(18, Math.min(120, step - 24));
  safeRows.forEach(function (row, index) {
    const barHeight = Math.max(4, (row.value / max) * 280);
    const x = 50 + index * step;
    const y = 340 - barHeight;
    context.fillStyle = row.color;
    context.fillRect(x, y, barWidth, barHeight);
    context.fillStyle = "#E5EDF7";
    context.font = "24px Segoe UI";
    context.fillText(String(row.value), x, y - 12);
    context.fillStyle = "#91A4BD";
    context.font = "22px Segoe UI";
    context.fillText(row.label, x, 390);
  });
}

function drawLineChart(canvas, rows) {
  if (!canvas || !canvas.getContext) {
    return;
  }
  const context = canvas.getContext("2d");
  const width = canvas.width = Math.max(canvas.clientWidth || 0, 320) * 2;
  const height = canvas.height = 440;
  context.clearRect(0, 0, width, height);
  const safeRows = (rows || []).map(function (row) {
    return { date: String(row.date || ""), total: Number(row.total) || 0 };
  });
  if (safeRows.length < 1) {
    context.fillStyle = "#91A4BD";
    context.font = "28px Segoe UI";
    context.fillText("No data yet", 24, 60);
    return;
  }
  const max = Math.max.apply(null, safeRows.map(function (row) { return row.total; })) || 1;
  context.strokeStyle = "#1C2D48";
  context.lineWidth = 2;
  context.beginPath();
  context.moveTo(40, 40);
  context.lineTo(40, 340);
  context.lineTo(width - 20, 340);
  context.stroke();
  context.beginPath();
  context.strokeStyle = "#27C7B8";
  context.lineWidth = 4;
  const points = safeRows.map(function (row, index) {
    const x = safeRows.length === 1
      ? width / 2
      : 40 + (index * (width - 80)) / (safeRows.length - 1);
    const y = 340 - (row.total / max) * 280;
    if (index === 0) {
      context.moveTo(x, y);
    } else {
      context.lineTo(x, y);
    }
    return { x: x, y: y, row: row };
  });
  context.stroke();
  points.forEach(function (pt) {
    context.fillStyle = "#27C7B8";
    context.beginPath();
    context.arc(pt.x, pt.y, 6, 0, Math.PI * 2);
    context.fill();
  });
  context.fillStyle = "#91A4BD";
  context.font = "20px Segoe UI";
  context.fillText(safeRows[0].date.slice(5), 40, 380);
  if (safeRows.length > 1) {
    context.fillText(safeRows[safeRows.length - 1].date.slice(5), width - 120, 380);
  }
}

document.addEventListener("DOMContentLoaded", function () {
  loadRuntimeBadge();
  const logout = document.getElementById("logoutButton");
  if (logout) {
    logout.addEventListener("click", async function () {
      try {
        await api("/api/auth/logout", { method: "POST" });
      } finally {
        window.location = "/login";
      }
    });
  }
});

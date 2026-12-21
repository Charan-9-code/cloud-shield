function toggleCustomDates() {
  const isCustom = document.getElementById("period").value === "custom";
  document.getElementById("startWrap").classList.toggle("hidden", !isCustom);
  document.getElementById("endWrap").classList.toggle("hidden", !isCustom);
}

async function loadReportUsers() {
  const data = await api("/api/users");
  const select = document.getElementById("user_id");
  select.innerHTML = '<option value="">All users</option>' + (data.users || []).map(function (user) {
    return '<option value="' + user.user_id + '">' + user.user_id + " (" + user.event_count + ")</option>";
  }).join("");
}

function downloadPdfBlob(blob, fallbackName) {
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fallbackName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}

async function generateReport() {
  const button = document.getElementById("generatePdfButton");
  const status = document.getElementById("reportStatus");
  const errorBox = document.getElementById("reportError");
  errorBox.textContent = "";
  status.textContent = "Generating PDF report…";
  button.disabled = true;

  const payload = {
    period: document.getElementById("period").value,
    start: document.getElementById("start").value,
    end: document.getElementById("end").value,
    user_id: document.getElementById("user_id").value,
    event_type: document.getElementById("event_type").value,
    severity: document.getElementById("severity").value
  };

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
      body: JSON.stringify(payload)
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
    const filename = "CC0502_Security_Report_" + today + ".pdf";
    downloadPdfBlob(blob, filename);
    status.textContent = "Downloaded " + filename;
    showToast("Security report downloaded.");
  } catch (error) {
    status.textContent = "";
    errorBox.textContent = error.message;
    showToast(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", function () {
  toggleCustomDates();
  document.getElementById("period").addEventListener("change", toggleCustomDates);
  document.getElementById("generatePdfButton").addEventListener("click", generateReport);
  loadReportUsers().catch(function (error) {
    document.getElementById("reportError").textContent = error.message;
  });
});

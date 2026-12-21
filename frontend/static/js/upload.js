function renderReport(report) {
  const notes = report.notifications || {};
  document.getElementById("resultPanel").classList.remove("hidden");
  document.getElementById("resultSummary").innerHTML = [
    ["Total records", report.total],
    ["Valid records", report.valid],
    ["Invalid records", report.invalid],
    ["Duplicate records", report.duplicates],
    ["Stored records", report.stored],
    ["Derived events", report.derived_events],
    ["Alerts created", report.alerts_created],
    ["Emails sent", notes.sent || 0],
    ["Notification failures", notes.failed || 0],
    ["Notifications disabled", notes.disabled || 0]
  ].map(function (pair) {
    return "<div class=\"card\"><span>" + pair[0] + "</span><strong>" + pair[1] + "</strong></div>";
  }).join("");

  const errors = report.errors || [];
  const body = document.getElementById("errorRows");
  if (!errors.length) {
    body.innerHTML = '<tr><td colspan="3" class="empty">No record errors.</td></tr>';
    return;
  }
  body.innerHTML = errors.map(function (error) {
    return "<tr><td>" + (error.record || "") + "</td><td class=\"mono\">" +
      escapeHtml(error.event_id || "") + "</td><td>" + escapeHtml(error.message || "") + "</td></tr>";
  }).join("");
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setProgress(percent, label) {
  document.getElementById("progressLabel").textContent = label;
  document.getElementById("progressBar").style.width = percent + "%";
}

function uploadFile(file, replaceDataset) {
  return new Promise(function (resolve, reject) {
    const form = new FormData();
    form.append("file", file);
    if (replaceDataset) {
      form.append("replace", "true");
    }
    const request = new XMLHttpRequest();
    request.open("POST", "/api/logs/upload");
    const token = document.querySelector('meta[name="csrf-token"]');
    if (token) {
      request.setRequestHeader("X-CSRF-Token", token.content);
    }
    request.upload.addEventListener("progress", function (event) {
      if (!event.lengthComputable) {
        return;
      }
      const percent = Math.round((event.loaded / event.total) * 70);
      setProgress(percent, "Uploading file…");
    });
    request.addEventListener("load", function () {
      if (request.status === 401) {
        window.location = "/login";
        return;
      }
      let data = {};
      try {
        data = JSON.parse(request.responseText || "{}");
      } catch (error) {
        reject(new Error("The server returned an unreadable response."));
        return;
      }
      if (request.status >= 200 && request.status < 300) {
        resolve(data);
      } else {
        reject(new Error(data.error || "Upload failed."));
      }
    });
    request.addEventListener("error", function () {
      reject(new Error("Upload failed."));
    });
    setProgress(5, "Starting upload…");
    request.send(form);
  });
}

document.addEventListener("DOMContentLoaded", function () {
  const uploadButton = document.getElementById("uploadButton");
  const generateButton = document.getElementById("generateButton");

  uploadButton.addEventListener("click", async function () {
    const file = document.getElementById("logFile").files[0];
    if (!file) {
      showToast("Choose a CSV or JSON file first.", "error");
      return;
    }
    uploadButton.disabled = true;
    try {
      setProgress(10, "Uploading file…");
      const replaceDataset = Boolean(
        document.getElementById("replaceDataset") && document.getElementById("replaceDataset").checked
      );
      const report = await uploadFile(file, replaceDataset);
      setProgress(100, "Processing complete.");
      renderReport(report);
      loadRuntimeBadge();
      showToast("Log processing finished.");
    } catch (error) {
      setProgress(0, "Processing did not finish.");
      showToast(error.message, "error");
    } finally {
      uploadButton.disabled = false;
    }
  });

  generateButton.addEventListener("click", async function () {
    generateButton.disabled = true;
    setProgress(35, "Generating and storing synthetic events…");
    try {
      const report = await api("/api/synthetic/generate", {
        method: "POST",
        body: {
          count: Number(document.getElementById("eventCount").value),
          seed: Number(document.getElementById("eventSeed").value)
        }
      });
      setProgress(100, "Synthetic events processed.");
      renderReport(report);
      showToast("Synthetic events processed. Repeated seeds are stored once.");
    } catch (error) {
      setProgress(0, "Generation did not finish.");
      showToast(error.message, "error");
    } finally {
      generateButton.disabled = false;
    }
  });

  const resetBtn = document.getElementById("resetDatasetButton");
  if (resetBtn) {
    resetBtn.addEventListener("click", async function () {
      resetBtn.disabled = true;
      try {
        const res = await api("/api/logs/reset", { method: "POST" });
        if (res) {
          loadRuntimeBadge();
          showToast("Dataset reset to sample_logs.csv (" + res.loaded_events + " events).");
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        resetBtn.disabled = false;
      }
    });
  }
});

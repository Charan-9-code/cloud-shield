let cursorStack = [null];

function selectedUser() {
  return document.getElementById("userSelect").value;
}

function queryString(cursor) {
  const params = new URLSearchParams();
  const user = selectedUser();
  if (user) {
    params.set("user_id", user);
  }
  ["event_type", "severity", "start", "end"].forEach(function (name) {
    const value = document.getElementById(name).value;
    if (value) {
      params.set(name, value);
    }
  });
  params.set("order", document.getElementById("order").value || "asc");
  if (cursor) {
    params.set("cursor", cursor);
  }
  return params.toString();
}

function renderEvents(events) {
  const body = document.getElementById("eventRows");
  if (!events.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty">No events match these filters.</td></tr>';
    return;
  }
  body.innerHTML = events.map(function (event) {
    const href = "/events/" + encodeURIComponent(event.user_id) + "/" + encodeURIComponent(event.event_id);
    return "<tr><td class=\"mono\">" + formatTime(event.timestamp) + "</td><td class=\"mono\">" +
      event.event_id + "</td><td>" + event.user_id + "</td><td>" + event.event_type +
      "</td><td class=\"mono\">" + event.ip_address + "</td><td>" + severityBadge(event.severity) +
      "</td><td><a href=\"" + href + "\">" + escapeText(event.description) + "</a></td></tr>";
  }).join("");
}

function escapeText(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

async function loadUsers() {
  const data = await api("/api/users");
  const select = document.getElementById("userSelect");
  const current = select.value;
  select.innerHTML = '<option value="">All users</option>' + (data.users || []).map(function (user) {
    return '<option value="' + user.user_id + '">' + user.user_id + " (" + user.event_count + ")</option>";
  }).join("");
  if (current) {
    select.value = current;
  }
}

async function loadEvents(cursor, resetStack) {
  if (resetStack) {
    cursorStack = [null];
  }
  const data = await api("/api/events?" + queryString(cursor));
  renderEvents(data.items || []);
  document.getElementById("nextPage").disabled = !data.next_cursor;
  document.getElementById("prevPage").disabled = cursorStack.length <= 1;
  document.getElementById("nextPage").dataset.cursor = data.next_cursor || "";
  const user = selectedUser();
  document.getElementById("timelineTitle").textContent = user
    ? "Activity sequence for " + user
    : "All security events";
}

document.addEventListener("DOMContentLoaded", function () {
  const params = new URLSearchParams(window.location.search);
  ["severity", "event_type", "start", "end", "user_id"].forEach(function (name) {
    if (!params.get(name)) {
      return;
    }
    const field = document.getElementById(name === "user_id" ? "userSelect" : name);
    if (field) {
      field.value = params.get(name);
    }
  });

  loadUsers().then(function () {
    if (params.get("user_id")) {
      document.getElementById("userSelect").value = params.get("user_id");
    }
    return loadEvents(null, true);
  }).catch(function (error) {
    showToast(error.message, "error");
  });

  document.getElementById("applyFilters").addEventListener("click", function () {
    loadEvents(null, true).catch(function (error) { showToast(error.message, "error"); });
  });
  document.getElementById("clearFilters").addEventListener("click", function () {
    document.getElementById("userSelect").value = "";
    document.getElementById("event_type").value = "";
    document.getElementById("severity").value = "";
    document.getElementById("start").value = "";
    document.getElementById("end").value = "";
    document.getElementById("order").value = "asc";
    loadEvents(null, true).catch(function (error) { showToast(error.message, "error"); });
  });
  document.getElementById("nextPage").addEventListener("click", function () {
    const cursor = this.dataset.cursor;
    if (!cursor) {
      return;
    }
    cursorStack.push(cursor);
    loadEvents(cursor, false).catch(function (error) { showToast(error.message, "error"); });
  });
  document.getElementById("prevPage").addEventListener("click", function () {
    if (cursorStack.length <= 1) {
      return;
    }
    cursorStack.pop();
    loadEvents(cursorStack[cursorStack.length - 1], false).catch(function (error) {
      showToast(error.message, "error");
    });
  });
});

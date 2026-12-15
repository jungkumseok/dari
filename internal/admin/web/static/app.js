// dari admin: refreshes states every 5 seconds, adds tunnel rows on the
// New client page, asks before risky changes, copies the join command, and
// closes open menus on a click elsewhere or Escape. No framework.
"use strict";

document.addEventListener("submit", function (e) {
  var b = e.submitter;
  if (b && b.dataset.confirm && !window.confirm(b.dataset.confirm)) {
    e.preventDefault();
  }
});

function setText(sel, text) {
  document.querySelectorAll(sel).forEach(function (el) {
    if (el.textContent !== text) el.textContent = text;
  });
}

function refresh() {
  if (!document.querySelector("[data-client-state], [data-tunnel-state]")) return;
  fetch("/state.json", { credentials: "same-origin" })
    .then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    })
    .then(function (clients) {
      clients.forEach(function (c) {
        setText('[data-client-state="' + c.id + '"]', c.state_text);
        setText('[data-client-address="' + c.id + '"]', c.address);
        setText('[data-client-version="' + c.id + '"]', c.version);
        setText('[data-client-seen="' + c.id + '"]', c.last_seen);
        c.tunnels.forEach(function (t) {
          setText('[data-tunnel-state="' + t.name + '"]', t.state_text);
          setText('[data-tunnel-endpoint="' + t.name + '"]', t.endpoint);
        });
      });
      setTimeout(refresh, 5000);
    })
    .catch(function () {
      // Signed out or offline: stop until the page is loaded again.
    });
}

function setupRows() {
  var table = document.getElementById("tunnel-rows");
  var add = document.getElementById("add-row");
  if (!table || !add) return;
  var next = parseInt(table.dataset.nextPort, 10) || 0;
  add.addEventListener("click", function () {
    var rows = table.querySelectorAll(".tunnel-row");
    var last = rows[rows.length - 1];
    var row = last.cloneNode(true);
    row.querySelector('input[name="name"]').value = "";
    row.querySelector('select[name="kind"]').value = "web";
    var used = [];
    table.querySelectorAll(".tunnel-row").forEach(function (r) {
      if (r.querySelector('select[name="kind"]').value === "tcp") {
        used.push(parseInt(r.querySelector('input[name="port"]').value, 10) || 0);
      }
    });
    var p = next;
    while (p && used.indexOf(p) >= 0) p++;
    row.querySelector('input[name="port"]').value = p ? String(p) : "";
    last.parentNode.appendChild(row);
    showPorts();
    row.querySelector('input[name="name"]').focus();
  });
  // Removing the only row just clears it: the form needs one row to copy.
  table.addEventListener("click", function (e) {
    var b = e.target.closest(".remove-row");
    if (!b) return;
    var rows = table.querySelectorAll(".tunnel-row");
    var row = b.closest(".tunnel-row");
    if (rows.length > 1) {
      row.remove();
    } else {
      row.querySelector('input[name="name"]').value = "";
    }
  });
}

document.addEventListener("click", function (e) {
  var b = e.target.closest("[data-copy]");
  if (!b || !navigator.clipboard) return;
  var text = document.getElementById(b.dataset.copy).innerText.trim();
  navigator.clipboard.writeText(text).then(function () {
    b.textContent = "Copied";
    setTimeout(function () { b.textContent = "Copy"; }, 2000);
  });
});

// A port box only matters for a TCP tunnel, so it shows only then.
function showPorts() {
  document.querySelectorAll("form").forEach(function (f) {
    f.querySelectorAll('select[name="kind"]').forEach(function (sel) {
      var scope = sel.closest(".tunnel-row") || f;
      var port = scope.querySelector('input[name="port"]');
      if (port) port.classList.toggle("inactive", sel.value !== "tcp");
    });
  });
}

document.addEventListener("change", function (e) {
  if (e.target.matches('select[name="kind"]')) showPorts();
});
showPorts();

setupRows();
setTimeout(refresh, 5000);

document.addEventListener("click", function (e) {
  document.querySelectorAll("details.menu[open]").forEach(function (d) {
    if (!d.contains(e.target)) d.open = false;
  });
});

document.addEventListener("keydown", function (e) {
  if (e.key !== "Escape") return;
  document.querySelectorAll("details.menu[open]").forEach(function (d) {
    d.open = false;
    d.querySelector("summary").focus();
  });
});

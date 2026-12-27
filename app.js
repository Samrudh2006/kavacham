/* kavacham site: renders the measurement, the grade distribution, the host
 * table, the rubric and the MISP read-back. Every number comes from a file in
 * results/. Nothing is hardcoded here. */
(function () {
  "use strict";

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  function getJSON(path) {
    return fetch(path, { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(path + " " + r.status);
      return r.json();
    });
  }

  function renderStats(m) {
    var graded = Object.keys(m.grades).reduce(function (sum, k) { return sum + m.grades[k]; }, 0);
    var findings = Object.keys(m.by_check).reduce(function (sum, k) { return sum + m.by_check[k]; }, 0);
    var hostsWithFindings = m.results.filter(function (r) {
      return r.reachable && r.findings && r.findings.length;
    }).length;

    document.getElementById("stats").innerHTML = [
      stat(m.hosts.reachable + "/" + m.hosts.listed, "hosts that completed a handshake"),
      stat(graded, "graded hosts, each audited twice in the same run"),
      stat(findings, "findings across " + hostsWithFindings + " hosts"),
      stat(m.determinism.mismatches + "/" + m.determinism.hosts_compared, "grade mismatches between the two passes"),
    ].join("");

    document.getElementById("method").innerHTML =
      "Run " + esc(m.generated) + ", kavacham " + esc(m.tool.version) + ", " + m.elapsed_s + " s. " +
      "Every host is probed for TLS 1.0/1.1 acceptance and for weak cipher suites from the client side, its " +
      "certificate chain is read against the system trust store, and its HSTS header is read twice. " +
      "Unreachable: " + (m.hosts.unreachable.length ? m.hosts.unreachable.map(esc).join(", ") : "none") +
      ". Grades are counted only over hosts that answered.";
  }

  function renderGrades(m) {
    var order = ["A+", "A", "B", "C", "D", "F"];
    var max = Math.max.apply(null, order.map(function (g) { return m.grades[g] || 0; }).concat([1]));
    document.getElementById("grades").innerHTML = order.filter(function (g) {
      return m.grades[g];
    }).map(function (g) {
      var n = m.grades[g];
      var w = Math.max(2, Math.round((n / max) * 100));
      return '<div class="bar-row"><div class="bar-label">' + esc(g) + '</div>' +
        '<div class="bar-track"><div class="bar-fill g-' + esc(g.replace("+", "p")) + '" style="width:' + w + '%"></div></div>' +
        '<div class="bar-num">' + n + '</div></div>';
    }).join("");
  }

  function renderHosts(m) {
    var rows = m.results.map(function (r) {
      if (!r.reachable) {
        return "<tr class='unreachable'><td class='id'>" + esc(r.host) + "</td><td class='num'>-</td><td class='num'>-</td>" +
          "<td>-</td><td>-</td><td class='num'>-</td><td>no handshake</td></tr>";
      }
      var found = r.findings.length
        ? r.findings.map(function (f) { return "<span class='tag'>" + esc(f) + "</span>"; }).join(" ")
        : "<span class='clean'>none</span>";
      return "<tr><td class='id'>" + esc(r.host) + "</td><td class='num grade g-" +
        esc(String(r.grade).replace("+", "p")) + "'>" + esc(r.grade) + "</td><td class='num'>" + r.score +
        "</td><td>" + esc(r.version || "-") + "</td><td>" + esc(r.cipher || "-") + "</td><td class='num'>" +
        (r.days_left === null || r.days_left === undefined ? "-" : r.days_left) + "</td><td>" + found + "</td></tr>";
    }).join("");
    document.getElementById("hosts-table").innerHTML =
      "<tr><th>Host</th><th class='num'>Grade</th><th class='num'>Score</th><th>Negotiated</th><th>Cipher</th>" +
      "<th class='num'>Cert days</th><th>Findings</th></tr>" + rows;
  }

  function renderRubric(m) {
    var keys = Object.keys(m.rubric).sort(function (a, b) {
      return m.rubric[b].points - m.rubric[a].points;
    });
    var rows = keys.map(function (k) {
      var hit = m.by_check[k] || 0;
      return "<tr><td class='id'>" + esc(k) + "</td><td class='num'>-" + m.rubric[k].points + "</td><td>" +
        esc(m.rubric[k].title) + "</td><td class='num'>" + (hit || "-") + "</td></tr>";
    }).join("");
    document.getElementById("rubric-table").innerHTML =
      "<tr><th>Check</th><th class='num'>Cost</th><th>What it means</th><th class='num'>Fired on</th></tr>" + rows;
  }

  function renderMisp(misp) {
    var rows = misp.checks.map(function (c) {
      return "<tr><td class='id'>" + esc(c.check) + "</td><td class='num'>" + (c.ok ? "ok" : "fail") + "</td></tr>";
    }).join("");
    var types = Object.keys(misp.attributes_by_type).map(function (t) {
      return t + " " + misp.attributes_by_type[t];
    }).join(", ");
    rows = "<tr><th>Read-back check</th><th class='num'>Result</th></tr>" +
      "<tr><td class='id'>attributes</td><td class='num'>" + misp.attributes + " (" + esc(types) + ")</td></tr>" +
      "<tr><td class='id'>hosts carrying a finding</td><td class='num'>" + misp.hosts_with_findings.length + "</td></tr>" +
      rows;
    document.getElementById("misp-table").innerHTML = rows;
  }

  getJSON("results/measurement.json")
    .then(function (m) {
      renderStats(m);
      renderGrades(m);
      renderHosts(m);
      renderRubric(m);
      return getJSON("results/misp.json");
    })
    .then(renderMisp)
    .catch(function (err) {
      document.getElementById("stats").innerHTML =
        '<div class="stat"><div class="n">!</div><div class="l">could not load results: ' + esc(err.message) + "</div></div>";
    });
})();

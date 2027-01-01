/* kavacham site: renders the measurement, the grade distribution, the host
 * table, the rubric and the MISP read-back. Every number comes from a file in
 * results/. Nothing is hardcoded here. */
(function () {
  "use strict";

  showBuild();

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }


  function mechRubric(m) {
    var host = null;
    for (var i = 0; i < m.results.length; i++) {
      var r = m.results[i];
      if (r.host === "sbi.co.in") { host = r; break; }
    }
    if (!host) { return "<p class='mech-note'>sbi.co.in is not in this run.</p>"; }
    var parts = host.findings.map(function (f) {
      return "<span class='ded'>-" + m.rubric[f].points + " " + esc(f) + "</span>";
    }).join(" ");
    return "<p class='mech-eq'><code>" + esc(host.host) + "</code> " + esc(host.grade) + " " +
      host.score + "/100 = 100 " + parts + "</p>" +
      "<p class='mech-note'>Re-add the deductions from the table below and you get the same " + host.score +
      ". Source: <code>results/measurement.json</code>.</p>";
  }

  function mechHsts(h) {
    var row = null;
    for (var i = 0; i < h.hosts.length; i++) {
      if (!h.hosts[i].consistent) { row = h.hosts[i]; break; }
    }
    if (!row) {
      return "<p class='mech-note'>Every host answered the same way on every read in this run.</p>";
    }
    var counts = {};
    row.reads.forEach(function (r) {
      var key = r.value || "no header";
      counts[key] = (counts[key] || 0) + 1;
    });
    var lines = Object.keys(counts).map(function (k) {
      return "<span class='read'><b>" + counts[k] + "x</b> " + esc(k) + "</span>";
    }).join("");
    return "<p class='mech-eq'><code>" + esc(row.host) + "</code>, " + row.count +
      " fresh connections</p><p class='reads'>" + lines + "</p>" +
      "<p class='mech-note'>A single-read scanner reports whichever it hit. kavacham reads twice and reports " +
      "<code>HSTS_INCONSISTENT</code>. Source: <code>results/hsts-reads.json</code>.</p>";
  }

  function mechProbe(d) {
    var rows = d.hosts.map(function (h) {
      function cell(k) {
        var r = h[k];
        if (r.outcome === "negotiated") { return "<span class='ok'>" + esc(r.version) + "</span>"; }
        if (r.outcome === "refused") { return "<span class='no'>refused</span>"; }
        return "<span class='no'>unreachable</span>";
      }
      return "<tr><td class='id'>" + esc(h.host) + "</td><td>" + cell("tls10") + "</td><td>" + cell("tls11") +
        "</td><td>" + cell("tls12") + "</td><td>" + (h.finding_fires ? "<span class='tag'>TLS_BELOW_12</span>" : "none") + "</td></tr>";
    }).join("");
    return "<table class='mini'><tr><th>Host</th><th>1.0</th><th>1.1</th><th>1.2</th><th>Finding</th></tr>" + rows + "</table>" +
      "<p class='mech-note'>" + d.summary.tls12_completed + "/" + d.summary.hosts +
      " completed TLS 1.2, so a refusal below it is the server's answer, not a broken client. Source: " +
      "<code>results/probe-discrimination.json</code>.</p>";
  }

  function mechCert(m) {
    var rows = m.results.filter(function (r) { return r.reachable; }).slice().sort(function (a, b) {
      return (a.days_left === null ? 9999 : a.days_left) - (b.days_left === null ? 9999 : b.days_left);
    }).slice(0, 3).map(function (r) {
      var fired = r.findings.indexOf("CERT_EXPIRING") !== -1;
      return "<tr><td class='id'>" + esc(r.host) + "</td><td class='num'>" + r.days_left + " days</td><td>" +
        (fired ? "<span class='tag'>CERT_EXPIRING</span>" : "no finding") + "</td></tr>";
    }).join("");
    return "<table class='mini'><tr><th>Host</th><th>Left at probe time</th><th>Finding</th></tr>" + rows + "</table>" +
      "<p class='mech-note'>The three shortest-lived certificates in the run. The check fires at 14 days or less for -10; days remaining is measured when the probe runs. " +
      "Source: <code>results/measurement.json</code>.</p>";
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
      stat(m.hosts.reachable + "/" + m.hosts.listed, "hosts that completed a handshake, as of " + esc((m.generated || "").slice(0, 16)) + "Z"),
      stat(graded, "graded hosts, each audited twice in the same run"),
      stat(findings, "findings across " + hostsWithFindings + " hosts"),
      stat(m.determinism.grade_mismatches + "/" + m.determinism.hosts_compared, "hosts whose grade moved between the two passes"),
    ].join("");

    var probe = m.weak_probe || {};
    document.getElementById("method").innerHTML =
      "Run " + esc(m.generated) + ", kavacham " + esc(m.tool.version) + ", " + m.elapsed_s + " s. " +
      "Every host is probed for TLS 1.0/1.1 acceptance and for weak cipher suites from the client side, its " +
      "certificate chain is read against the system trust store, and its HSTS header is read twice. " +
      "Unreachable: " + (m.hosts.unreachable.length ? m.hosts.unreachable.map(esc).join(", ") : "none") +
      ((m.hosts.unresolved || []).length
        ? " Names with no DNS record: " + m.hosts.unresolved.map(esc).join(", ") +
          " - that is a defect in the host list, not a host that refused."
        : "") +
      ". Grades are counted only over hosts that answered. " +
      (probe.suites_offered
        ? "The weak-cipher probe offered " + probe.suites_offered + " weak suites" +
          (probe.absent && probe.absent.length
            ? "; " + probe.absent.join(", ") + " are not built into this OpenSSL, so those families are untested here rather than clean."
            : ".")
        : "The weak-cipher probe could not offer a weak suite on this interpreter, so that check is untested, not clean.") +
      (function () {
        var s = m.silent || {};
        if (!s.hosts || !s.hosts.length) return "";
        return " " + s.hosts.map(esc).join(", ") + (s.hosts.length > 1 ? " have" : " has") +
          " not answered in any of the " + s.runs + " runs that recorded which host was silent, so this is not a" +
          " one-run outage.";
      })() +
      (m.determinism.finding_mismatches
        ? " " + m.determinism.finding_mismatches + " host named a different finding on the second pass; " +
          "the grade was the same on both."
        : "");
  }

  // A bar that grows from zero once it is in the page. The value is in the DOM
  // before the animation starts, so a reader with animations off, a print, or a
  // full-page screenshot sees the number rather than an empty track.
  function growBars(root) {
    var fills = root.querySelectorAll(".chart-fill");
    Array.prototype.forEach.call(fills, function (fill) {
      var target = fill.getAttribute("data-w");
      fill.style.width = "0%";
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { fill.style.width = target + "%"; });
      });
    });
  }

  // one pill per check, filled when a control has made it fire: the claim above
  // the pills is that every check has one, so the strip is the claim's evidence
  function renderControlsStrip(controls) {
    var box = document.getElementById("controls-strip");
    if (!box || !controls || !controls.checks) return;
    var names = Object.keys(controls.checks);
    box.innerHTML = names.map(function (name) {
      var proven = controls.checks[name].proven;
      return '<span class="check-pill' + (proven ? " proven" : " unproven") + '" title="' +
        esc(proven ? (controls.checks[name].reason || "proven") : "no control makes this fire") + '">' +
        esc(name) + '</span>';
    }).join("");
  }

  function renderExpiryChart(m) {
    var box = document.getElementById("expiry-chart");
    if (!box) return;
    var rows = m.results.filter(function (r) { return r.reachable && r.days_left !== null && r.days_left !== undefined; })
      .sort(function (x, y) { return x.days_left - y.days_left; });
    if (!rows.length) { box.innerHTML = '<p class="chart-empty">no certificate lifetime in this run</p>'; return; }
    var max = Math.max.apply(null, rows.map(function (r) { return r.days_left; }).concat([1]));
    box.innerHTML = rows.map(function (r) {
      var w = Math.max(1, Math.round((r.days_left / max) * 100));
      var soon = r.days_left <= 14;
      return '<div class="chart-row">' +
        '<span class="chart-label">' + esc(r.host) + '</span>' +
        '<span class="chart-track"><span class="chart-fill' + (soon ? " soon" : "") + '" data-w="' + w + '"></span></span>' +
        '<span class="chart-value">' + r.days_left + '</span></div>';
    }).join("");
    growBars(box);
  }

  // Which build is this page? The stamp is written at deploy, so a measurement can name the
  // commit it measured instead of arguing about which deploy it read.
  function showBuild() {
    var link = document.getElementById("build-sha");
    var at = document.getElementById("build-at");
    if (!link) return;
    fetch("build.json", {cache: "no-store"}).then(function (r) {
      if (!r.ok) throw new Error("no build.json");
      return r.json();
    }).then(function (b) {
      if (!b || !b.sha) throw new Error("empty build.json");
      link.textContent = "commit " + (b.short || b.sha.slice(0, 7));
      link.href = b.commit || link.href;
      if (at && b.written_at) at.textContent = ", stamped " + b.written_at;
    }).catch(function () {
      link.textContent = "an unstamped build";
      link.removeAttribute("href");
    });
  }

  function renderHstsChart(doc) {
    var box = document.getElementById("hsts-chart");
    if (!box || !doc || !doc.hosts) return;
    var rows = [];
    doc.hosts.forEach(function (h) {
      (h.reads || []).forEach(function (read, i) {
        rows.push({host: h.host, n: i + 1, value: read.value || "", status: read.status});
      });
    });
    if (!rows.length) { box.innerHTML = '<p class="chart-empty">no header reads in this file</p>'; return; }
    box.innerHTML = rows.map(function (r) {
      var present = !!r.value;
      return '<div class="chart-row">' +
        '<span class="chart-label">' + esc(r.host) + " read " + r.n + '</span>' +
        '<span class="chart-track"><span class="chart-fill' + (present ? "" : " none") +
          '" data-w="' + (present ? 100 : 100) + '"></span></span>' +
        '<span class="chart-value">' + esc(present ? r.value : "no header") + '</span></div>';
    }).join("");
    growBars(box);
  }

  function renderFireChart(m) {
    var box = document.getElementById("fire-chart");
    if (!box || !m.history || !m.history.per_check) return;
    var per = m.history.per_check;
    var names = Object.keys(per).sort(function (x, y) { return (per[y].runs_fired / per[y].runs) - (per[x].runs_fired / per[x].runs); });
    box.innerHTML = names.map(function (name) {
      var row = per[name];
      var w = Math.round((row.runs_fired / row.runs) * 100);
      return '<div class="chart-row">' +
        '<span class="chart-label">' + esc(name) + '</span>' +
        '<span class="chart-track"><span class="chart-fill' + (row.runs_fired ? "" : " none") + '" data-w="' + w + '"></span></span>' +
        '<span class="chart-value">' + row.runs_fired + "/" + row.runs + '</span></div>';
    }).join("");
    growBars(box);
  }

  function renderGrades(m) {
    var order = ["A+", "A", "B", "C", "D", "F"];
    // the two numbers the hub publishes as sentences, printed from the same file
    // the bars come from, so they cannot drift from the run
    var graded = order.reduce(function (sum, g) { return sum + (m.grades[g] || 0); }, 0);
    var top = m.grades["A+"] || 0;
    var spot = m.spot_check;
    var line = top + " of the " + graded + " hosts that answered graded A+.";
    if (spot) {
      line += " Spot check: " + spot.host + " graded " + spot.grade + " " + spot.score + "/100, " +
        (spot.findings && spot.findings.length ? spot.findings.join(", ") : "no findings") +
        (spot.version ? ", " + spot.version : "") + ".";
    }
    document.getElementById("grades-line").textContent = line;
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

  function renderHostSet() {
    // the fixed list has a history, and a rate computed today was not computed
    // over the names that were there before a change
    var box = document.getElementById("hostset-line");
    if (!box) return;
    getJSON("results/hostset.json").then(function (doc) {
      var change = (doc.changes || [])[0];
      if (!change) { box.textContent = ""; return; }
      var moved = [];
      if ((change.added || []).length) moved.push("added " + change.added.join(", "));
      if ((change.dropped || []).length) moved.push("dropped " + change.dropped.join(", "));
      box.textContent = "The measured set changed on " + change.date + ": " + moved.join("; ") +
        ". " + (change.why ? change.why.charAt(0).toUpperCase() + change.why.slice(1) + "." : "") +
        (change.correction ? " That is a correction of the list, not a host that recovered." : "") +
        " Every figure above was measured over the set as it stood on that run's date.";
    }).catch(function () { box.textContent = ""; });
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
    labelTables();
  }

  // Every cell of a findings table carries the column heading it sits under, so the phone
  // layout can stack a row as label/value pairs instead of scrolling 811px of table inside a
  // 390px screen. The headings are read off the row the renderer just wrote, so this cannot
  // drift from the columns.
  function labelTables() {
    var tables = document.querySelectorAll("table.findings-table");
    for (var t = 0; t < tables.length; t++) {
      var rows = tables[t].rows;
      if (!rows.length) continue;
      var heads = [];
      for (var c = 0; c < rows[0].cells.length; c++) heads.push(rows[0].cells[c].textContent);
      for (var r = 1; r < rows.length; r++) {
        for (var i = 0; i < rows[r].cells.length; i++) {
          if (heads[i]) rows[r].cells[i].setAttribute("data-label", heads[i]);
        }
      }
    }
  }

  // The rubric is a property of the engine, not of a run. The check list, the costs and the
  // titles come from results/rubric.json, which kavacham.py exports from the same dict it
  // grades with (scripts/check_rubric_source.py fails if the two ever differ). Only the
  // "fired on" column comes from the measurement, because only that is a fact about hosts.
  function renderRubric(m, engine) {
    var rubric = engine.rubric;
    var keys = Object.keys(rubric).sort(function (a, b) {
      return rubric[b].points - rubric[a].points;
    });
    var rows = keys.map(function (k) {
      var hit = (m.by_check || {})[k] || 0;
      return "<tr><td class='id'>" + esc(k) + "</td><td class='num'>-" + rubric[k].points + "</td><td>" +
        esc(rubric[k].title) + "</td><td class='num'>" + (hit || "-") + "</td></tr>";
    }).join("");
    document.getElementById("rubric-table").innerHTML =
      "<tr><th>Check</th><th class='num'>Cost</th><th>What it means</th><th class='num'>Hosts today</th></tr>" + rows;
    labelTables();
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
    labelTables();
  }

  function renderHistory(hist, ctrl) {
    var el = document.getElementById("history-table");
    if (!el) return;
    var proven = {};
    (ctrl && ctrl.checks ? Object.keys(ctrl.checks) : []).forEach(function (k) {
      proven[k] = ctrl.checks[k].proven;
    });
    var runs = hist.runs || 1;
    var keys = Object.keys(hist.per_check || {});
    var rows = keys.map(function (k) {
      var h = hist.per_check[k];
      var stopped = (hist.regression || []).indexOf(k) !== -1;
      var missed = (hist.stopped_firing || []).indexOf(k) !== -1;
      var control = proven[k] === true ? "<span class='clean'>yes</span>"
        : proven[k] === false ? "<span class='tag'>unproven</span>" : "-";
      var fired = h.runs_fired + " of " + h.runs;
      var lastCell = h.last_fired ? esc(h.last_fired.slice(0, 10)) : "never";
      if (missed && !stopped) lastCell += " <span class='quiet'>(intermittent)</span>";
      return "<tr" + (stopped ? " class='unreachable'" : "") + "><td class='id'>" + esc(k) + "</td><td>" + control +
        "</td><td class='num'>" + fired + "</td><td>" + lastCell + "</td></tr>";
    }).join("");
    el.innerHTML = "<tr><th>Check</th><th>Control proves it</th><th class='num'>Fired in runs</th><th>Last fired</th></tr>" + rows;
    labelTables();
    var box = document.getElementById("history-changes");
    if (box) {
      var ch = hist.host_changes || {};
      var parts = [];
      if (!ch.compared_with) {
        parts.push("This is the first recorded run, so there is nothing to compare it with yet.");
      } else {
        var moves = (ch.changed || []).map(function (c) {
          return "<code>" + esc(c.host) + "</code> " + esc(c.before) + " &rarr; " + esc(c.after) + (c.worse ? " (worse)" : "");
        });
        (ch.newly_unreachable || []).forEach(function (h) {
          moves.push("<code>" + esc(h) + "</code> answered last run, did not this run");
        });
        (ch.newly_reachable || []).forEach(function (h) {
          moves.push("<code>" + esc(h) + "</code> did not answer last run, answered this run");
        });
        var setNote = "";
        if ((ch.added || []).length || (ch.dropped || []).length) {
          var bits = [];
          if ((ch.added || []).length) bits.push("added " + ch.added.map(function (h) { return "<code>" + esc(h) + "</code>"; }).join(", "));
          if ((ch.dropped || []).length) bits.push("dropped " + ch.dropped.map(function (h) { return "<code>" + esc(h) + "</code>"; }).join(", ") + " (a dropped host is not a host that recovered)");
          setNote = " The measured set changed: " + bits.join("; ") + ".";
        }
        parts.push((moves.length
          ? "Since the previous run (" + esc(String(ch.compared_with).slice(0, 16)) + "Z): " + moves.join("; ") + "."
          : "No host changed grade or reachability since the previous run (" + esc(String(ch.compared_with).slice(0, 16)) + "Z).") + setNote);
      }
      box.innerHTML = parts.join(" ");
    }
  }

  var measurement = null;

  getJSON("results/measurement.json")
    .then(function (m) {
      measurement = m;
      renderHostSet();
      var stamp = document.getElementById("run-stamp");
      if (stamp) stamp.textContent = String(m.generated || "").slice(0, 16) + "Z";
      renderStats(m);
      renderGrades(m);
      renderExpiryChart(m);
      renderFireChart(m);
      renderHosts(m);
      // counts in the prose come from the engine's own export, not from a sentence someone has
      // to remember to edit when a check is added, and not from the last measurement
      var count = document.getElementById("rubric-count");
      getJSON("results/rubric.json").then(function (engine) {
        renderRubric(m, engine);
        if (count) count.textContent = Object.keys(engine.rubric || {}).length + " checks";
      }).catch(function (err) {
        if (count) count.textContent = "the rubric could not be loaded";
        var table = document.getElementById("rubric-table");
        if (table) table.innerHTML = "<tr><td>the engine's rubric could not be loaded: " + esc(err.message) + "</td></tr>";
      });
      document.getElementById("mech-rubric").innerHTML = mechRubric(m);
      document.getElementById("mech-cert").innerHTML = mechCert(m);
      return Promise.all([
        getJSON("results/misp.json"),
        getJSON("results/hsts-reads.json"),
        getJSON("results/probe-discrimination.json"),
        getJSON("results/controls.json").catch(function () { return null; })
      ]);
    })
    .then(function (loaded) {
      renderMisp(loaded[0]);
      if (measurement && measurement.history) renderHistory(measurement.history, loaded[3]);
      renderHstsChart(loaded[1]);
      document.getElementById("mech-hsts").innerHTML = mechHsts(loaded[1]);
      document.getElementById("mech-probe").innerHTML = mechProbe(loaded[2]);
      renderControlsStrip(loaded[3]);
      var ctl = document.getElementById("controls-count");
      if (ctl && loaded[3]) {
        var c = loaded[3];
        ctl.textContent = c.controls_passed + " of " + c.controls_total + " controls passed" +
          (c.controls_skipped ? ", " + c.controls_skipped + " skipped (this OpenSSL builds no cipher it needs)" : "") +
          ", " + c.checks_proven + " of " + c.checks_total + " checks proven";
      }
    })
    .catch(function (err) {
      document.getElementById("stats").innerHTML =
        '<div class="stat"><div class="n">!</div><div class="l">could not load results: ' + esc(err.message) + "</div></div>";
    });
})();

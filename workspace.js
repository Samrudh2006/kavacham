/* kavacham workspace: audit a host from the page and draw its chain of trust.
 * The engine is the same kavacham.py the CLI runs, on a small public service.
 * Nothing here is pre-computed: the host in the box is the host that is probed. */
(function () {
  "use strict";

  var API = "https://kavacham-api-ljt2.onrender.com";

  var STAGES = [
    { id: "handshake", name: "Handshake", checks: ["TLS_BELOW_12", "WEAK_CIPHER", "NO_FORWARD_SECRECY"] },
    { id: "certificate", name: "Certificate", checks: ["CERT_EXPIRED", "CERT_EXPIRING", "WEAK_KEY", "SHA1_SIGNATURE"] },
    { id: "chain", name: "Chain", checks: ["CHAIN_INVALID"] },
    { id: "header", name: "Header", checks: ["NO_HSTS", "SHORT_HSTS", "HSTS_INCONSISTENT"] }
  ];

  var slots = ["slot-a", "slot-b"];
  var STORE = "kavacham.audits.v1";
  var KEEP = 6;
  // the page states this number in prose; it comes from here rather than from a
  // sentence someone has to remember to edit when the number changes
  var keepLabel = document.getElementById("keep-count");
  if (keepLabel) keepLabel.textContent = String(KEEP);
  var audits = [];

  function loadSaved() {
    try {
      var raw = localStorage.getItem(STORE);
      var saved = raw ? JSON.parse(raw) : [];
      return Array.isArray(saved) ? saved.slice(0, KEEP) : [];
    } catch (err) {
      return [];
    }
  }

  function saveAll() {
    try {
      localStorage.setItem(STORE, JSON.stringify(audits.slice(0, KEEP)));
    } catch (err) {
      // a full or blocked store is not a reason to lose the result on screen
    }
  }

  function paint() {
    slots.forEach(function (id, index) {
      var slot = document.getElementById(id);
      if (!slot) return;
      var record = audits[index];
      if (record) {
        slot.innerHTML = card(record);
      } else {
        slot.innerHTML = index === 0
          ? "<p class='slot-empty'>Run a host and its chain appears here: handshake, certificate, chain, header, verdict.</p>"
          : "<p class='slot-empty'>A second host sits beside the first, so two results can be compared without losing either.</p>";
      }
    });
    var note = document.getElementById("now-saved");
    if (note) {
      note.textContent = audits.length
        ? audits.length + " saved in this browser, newest first" + (audits.length > 2 ? " - the two newest are shown" : "")
        : "nothing saved yet";
    }
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function findingsFor(result) {
    var out = {};
    (result.findings || []).forEach(function (f) { out[f.check] = f; });
    return out;
  }

  function stageMarkup(stage, fired, certFired) {
    var hits = stage.checks.filter(function (c) { return fired[c]; });
    var state = hits.length ? "fires" : "clear";
    var detail = hits.length
      ? hits.map(function (c) {
          var f = fired[c];
          return "<span class='hit'>-" + f.points + " " + esc(c) + "</span> <span class='hit-why'>" + esc(f.detail || f.title) + "</span>";
        }).join("")
      : "<span class='quiet'>" + esc(quietLine(stage.id, certFired)) + "</span>";
    return "<li class='node " + state + "'><span class='dot'></span><div class='node-body'>" +
      "<span class='node-name'>" + esc(stage.name) + "</span>" + detail + "</div></li>";
  }

  function quietLine(id, certFired) {
    if (id === "handshake") return "modern version, ephemeral suite";
    if (id === "certificate") return "valid, not expiring, sound key and signature";
    if (id === "chain") {
      return certFired
        ? "no chain fault of its own; the certificate problem above is counted once, where it belongs"
        : "validates against the system trust store";
    }
    return "HSTS header consistent across two reads";
  }

  // The page's own build, so one result names both commits in one fact: the commit the
  // service answered from, and the commit build.json names for the page. They are one
  // commit apart by design - the stamp lands in the commit after the one it names - and
  // two bare hashes in two places read as a disagreement rather than as that relationship.
  var pageBuild = "";
  fetch("build.json", {cache: "no-store"}).then(function (r) {
    return r.ok ? r.json() : null;
  }).then(function (b) {
    pageBuild = (b && (b.short || String(b.sha || "").slice(0, 7))) || "";
    if (pageBuild) paint();
  }).catch(function () { pageBuild = ""; });

  function card(result) {
    var fired = findingsFor(result);
    var cert = result.cert || {};
    var verdict = result.reachable === false
      ? "<div class='verdict'><span class='grade g-f'>no answer</span><p class='verdict-line'>" + esc(result.error || "the host did not complete a handshake") + "</p></div>"
      : "<div class='verdict'><span class='grade g-" + esc(String(result.grade).replace("+", "p").toLowerCase()) + "'>" +
        esc(result.grade) + "</span><span class='score'>" + result.score + "/100</span>" +
        "<p class='verdict-line'>100 " + (result.findings && result.findings.length
          ? result.findings.map(function (f) { return "- " + f.points; }).join(" ") + " = " + result.score
          : "and nothing deducted") + "</p></div>";

    return "<header class='slot-head'><span class='slot-host'>" + esc(result.host) + "</span>" +
      "<span class='slot-meta'>" + esc(result.version || "-") + " · " + esc(result.cipher || "-") + "</span></header>" +
      "<ol class='chain'>" + STAGES.map(function (s) {
        var certFired = ["CERT_EXPIRED", "CERT_EXPIRING", "WEAK_KEY", "SHA1_SIGNATURE"].some(function (c) { return fired[c]; });
        return stageMarkup(s, fired, certFired);
      }).join("") +
      "<li class='node verdict-node'><span class='dot'></span><div class='node-body'>" +
      "<span class='node-name'>Verdict</span>" + verdict + "</div></li></ol>" +
      "<footer class='slot-foot'>" + esc(cert.subject || "") + (cert.issuer ? " · issued by " + esc(cert.issuer) : "") +
      (cert.days_left != null ? " · " + cert.days_left + " days left" : "") +
      (result.portNote ? "<br><span class='slot-src'>" + esc(result.portNote) + "</span>" : "") +
      (result.typedNote ? "<br><span class='slot-src'>" + esc(result.typedNote) + "</span>" : "") +
      "<br><span class='slot-src'>served by commit " + esc((result.serving_commit || "").slice(0, 7)) +
      (pageBuild ? " (page build " + esc(pageBuild) + ")" : "") +
      (result.savedAt ? " · kept from " + esc(String(result.savedAt).slice(0, 16)) + "Z" : "") + "</span></footer>";
  }

  function render(result) {
    result.savedAt = new Date().toISOString();
    audits.unshift(result);
    audits = audits.slice(0, KEEP);
    saveAll();
    paint();
  }

  function fail(message) {
    var slot = document.getElementById("slot-a");
    if (slot) slot.innerHTML = "<p class='slot-error'>" + esc(message) + "</p>";
  }

  function setHint(text, busy) {
    var hint = document.getElementById("now-hint");
    if (hint) {
      hint.textContent = text;
      hint.className = "now-hint" + (busy ? " busy" : "");
    }
  }

  var form = document.getElementById("now-form");
  if (!form) return;

  audits = loadSaved();
  paint();

  var clear = document.getElementById("now-clear");
  if (clear) {
    clear.addEventListener("click", function (event) {
      event.preventDefault();
      audits = [];
      try { localStorage.removeItem(STORE); } catch (err) { /* nothing to clear */ }
      paint();
      setHint("cleared what this browser had saved", false);
    });
  }
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var input = document.getElementById("now-host");
    var host = (input && input.value || "").trim();
    if (!host) { input && input.focus(); return; }
    // A host typed as name:port is audited on 443 whatever the port says. Saying so is the
    // difference between a card the reader can trust and one that quietly answers a different
    // question from the one asked.
    var portMatch = host.match(/^([^:]+):(\d{1,5})$/);
    var portNote = portMatch ? "port " + portMatch[2] + " ignored - this audits 443 only" : "";
    if (portMatch) host = portMatch[1];
    setHint("probing " + host + (portNote ? " (" + portNote + ")" : "") +
      " — the first request after a quiet period can take up to a minute", true);
    var started = Date.now();
    fetch(API + "/audit?host=" + encodeURIComponent(host))
      .then(function (r) { return r.json().then(function (body) { return { ok: r.ok, body: body }; }); })
      .then(function (res) {
        if (!res.ok) { fail(res.body.error || "the auditor refused that host"); setHint("refused: " + (res.body.error || "no reason given"), false); return; }
        if (portNote) res.body.portNote = portNote;
        // The engine answers for the name it resolved, which is not always the name typed:
        // an internationalised name comes back as punycode and a name is lowercased. Say which
        // name the grade belongs to rather than leaving the reader to work it out.
        if (res.body && res.body.host && res.body.host.toLowerCase() !== host.toLowerCase()) {
          res.body.typedNote = "you typed " + host + " - audited as " + res.body.host;
        }
        render(res.body);
        var limits = res.body && res.body.limits ? " · " + res.body.limits : "";
        setHint("probed in " + ((Date.now() - started) / 1000).toFixed(1) + " s" + limits + " · the host is not logged", false);
      })
      .catch(function () {
        fail("the auditor did not answer. If it was asleep, try once more: the first request wakes it.");
        setHint("no answer from the auditor", false);
      });
  });
})();

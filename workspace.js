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
  var next = 0;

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

  function render(result) {
    var id = slots[next % slots.length];
    next += 1;
    var slot = document.getElementById(id);
    if (!slot) return;
    var fired = findingsFor(result);
    var cert = result.cert || {};
    var verdict = result.reachable === false
      ? "<div class='verdict'><span class='grade g-f'>no answer</span><p class='verdict-line'>" + esc(result.error || "the host did not complete a handshake") + "</p></div>"
      : "<div class='verdict'><span class='grade g-" + esc(String(result.grade).replace("+", "p").toLowerCase()) + "'>" +
        esc(result.grade) + "</span><span class='score'>" + result.score + "/100</span>" +
        "<p class='verdict-line'>100 " + (result.findings && result.findings.length
          ? result.findings.map(function (f) { return "- " + f.points; }).join(" ") + " = " + result.score
          : "and nothing deducted") + "</p></div>";

    slot.innerHTML =
      "<header class='slot-head'><span class='slot-host'>" + esc(result.host) + "</span>" +
      "<span class='slot-meta'>" + esc(result.version || "-") + " · " + esc(result.cipher || "-") + "</span></header>" +
      "<ol class='chain'>" + STAGES.map(function (s) {
        var certFired = ["CERT_EXPIRED", "CERT_EXPIRING", "WEAK_KEY", "SHA1_SIGNATURE"].some(function (c) { return fired[c]; });
        return stageMarkup(s, fired, certFired);
      }).join("") +
      "<li class='node verdict-node'><span class='dot'></span><div class='node-body'>" +
      "<span class='node-name'>Verdict</span>" + verdict + "</div></li></ol>" +
      "<footer class='slot-foot'>" + esc(cert.subject || "") + (cert.issuer ? " · issued by " + esc(cert.issuer) : "") +
      (cert.days_left != null ? " · " + cert.days_left + " days left" : "") +
      "<br><span class='slot-src'>served by commit " + esc((result.serving_commit || "").slice(0, 7)) + "</span></footer>";
  }

  function fail(message) {
    var id = slots[next % slots.length];
    next += 1;
    var slot = document.getElementById(id);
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
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var input = document.getElementById("now-host");
    var host = (input && input.value || "").trim();
    if (!host) { input && input.focus(); return; }
    setHint("probing " + host + " — the first request after a quiet period can take up to a minute", true);
    var started = Date.now();
    fetch(API + "/audit?host=" + encodeURIComponent(host))
      .then(function (r) { return r.json().then(function (body) { return { ok: r.ok, body: body }; }); })
      .then(function (res) {
        if (!res.ok) { fail(res.body.error || "the auditor refused that host"); setHint("refused: " + (res.body.error || "no reason given"), false); return; }
        render(res.body);
        setHint("probed in " + ((Date.now() - started) / 1000).toFixed(1) + " s · the host is not logged", false);
      })
      .catch(function () {
        fail("the auditor did not answer. If it was asleep, try once more: the first request wakes it.");
        setHint("no answer from the auditor", false);
      });
  });
})();

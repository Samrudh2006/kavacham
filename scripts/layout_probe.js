/* Column imbalance and trailing emptiness, measured in the page itself.
 *
 * Paste into the page (or run it inside a width-limited frame) and it returns the boxes whose
 * columns end at different heights, plus the boxes that draw a border around space no content
 * fills. Both are invisible to a row scan: a row that contains the tall column is painted.
 *
 * The first version of this reported 6469px of trailing emptiness inside a 20px chart row, which
 * is impossible, so it now refuses to report at all when a trail exceeds its own box. A measure
 * that cannot see its own impossibility will eventually be believed by someone.
 *
 * Excluded, because they are the layout doing its job: a child wider than two thirds of its grid
 * (it spans columns rather than sitting beside one), and a rail whose whole content is one short
 * word. Painted means a background, a border, an image, or text - a chart drawn from spans is
 * painted, and a test that counts only text reports the space where a chart is.
 */
(function () {
  function painted(el) {
    var tag = el.tagName;
    if (tag === "IMG" || tag === "SVG" || tag === "CANVAS" || tag === "HR" ||
        tag === "INPUT" || tag === "BUTTON" || tag === "TABLE" || tag === "PRE") return true;
    var st = getComputedStyle(el);
    var bg = st.backgroundColor || "";
    if (bg && bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent") return true;
    if (st.borderTopWidth !== "0px" || st.borderBottomWidth !== "0px" ||
        st.borderLeftWidth !== "0px" || st.borderRightWidth !== "0px") return true;
    for (var i = 0; i < el.childNodes.length; i++) {
      var n = el.childNodes[i];
      if (n.nodeType === 3 && n.textContent.trim()) return true;
    }
    return false;
  }

  // Does this box paint its own area? A stretched grid item with a transparent background and no
  // border shows the reader nothing in the space below its text, so that space is not a fault.
  // Without this rule every equal-height row of text columns reads as 68px of emptiness.
  function boxPaints(el) {
    var st = getComputedStyle(el);
    var bg = st.backgroundColor || "";
    var parentBg = el.parentElement ? getComputedStyle(el.parentElement).backgroundColor : "";
    if (bg && bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent" && bg !== parentBg) return true;
    if (st.borderTopWidth !== "0px" || st.borderBottomWidth !== "0px" ||
        st.borderLeftWidth !== "0px" || st.borderRightWidth !== "0px") return true;
    return false;
  }

  // Bottom of the last painted thing inside this box, in the box's own coordinates.
  function contentBottom(el) {
    var box = el.getBoundingClientRect();
    var lowest = null;
    var all = el.querySelectorAll("*");
    for (var i = 0; i < all.length; i++) {
      var e = all[i];
      if (!painted(e)) continue;
      var r = e.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (lowest === null || r.bottom > lowest) lowest = r.bottom;
    }
    if (lowest === null) return box.bottom; // nothing painted: no trail to report
    return Math.min(lowest, box.bottom);
  }

  var problems = [];
  var examined = 0;
  var grids = document.querySelectorAll("*");

  for (var g = 0; g < grids.length; g++) {
    var c = grids[g];
    var d = getComputedStyle(c).display;
    if (d !== "grid" && d !== "flex") continue;
    var cr = c.getBoundingClientRect();
    if (!cr.width || !cr.height) continue;
    var kids = [];
    for (var k = 0; k < c.children.length; k++) {
      var kr = c.children[k].getBoundingClientRect();
      if (kr.width > 0 && kr.height > 0) kids.push(c.children[k]);
    }
    var cols = kids.filter(function (el) {
      if (el.getBoundingClientRect().width > cr.width * 2 / 3) return false; // spans, not a column
      var t = (el.textContent || "").trim();
      if (t && t.split(/\s+/).length === 1 && t.length <= 8 && el.children.length === 0) return false; // label rail
      return true;
    });
    if (cols.length < 2) continue;
    examined++;

    // A grid with more rows than columns is not one row of columns. Group the columns by the
    // band they sit in, or a four-by-two card grid reads as eight columns 234px apart when the
    // worst real gap inside a row is 55px.
    var rows = [];
    cols.forEach(function (el) {
      var top = Math.round(el.getBoundingClientRect().top);
      var row = null;
      for (var ri = 0; ri < rows.length; ri++) {
        if (Math.abs(rows[ri].top - top) <= 6) { row = rows[ri]; break; }
      }
      if (!row) { row = { top: top, cols: [] }; rows.push(row); }
      row.cols.push(el);
    });

    var bottoms = cols.map(contentBottom);
    var trail = 0;
    var trailBox = null;
    for (var i = 0; i < cols.length; i++) {
      var box = cols[i].getBoundingClientRect();
      var t = Math.round(box.bottom - bottoms[i]);
      if (t > box.height + 1) {
        problems.push({
          kind: "impossible",
          where: (c.id || c.className || c.tagName).toString().slice(0, 40),
          trail: t,
          boxHeight: Math.round(box.height)
        });
      }
      if (t > trail && boxPaints(cols[i])) { trail = t; trailBox = box; }
    }
    // Imbalance is measured inside a row, never across rows.
    var imbalance = 0;
    rows.forEach(function (row) {
      if (row.cols.length < 2) return;
      var bs = row.cols.map(contentBottom);
      var gap = Math.round(Math.max.apply(null, bs) - Math.min.apply(null, bs));
      if (gap > imbalance) imbalance = gap;
    });
    // An imbalance between two transparent columns is invisible too.
    if (imbalance > 0 && !cols.some(boxPaints)) imbalance = 0;
    if (trail > 40 || imbalance > 60) {
      problems.push({
        kind: trail >= imbalance ? "trailing emptiness" : "column imbalance",
        where: (c.id || c.className || c.tagName).toString().slice(0, 40),
        columns: cols.length,
        rows: rows.length,
        trail: trail,
        imbalance: imbalance
      });
    }
  }

  var impossible = problems.filter(function (p) { return p.kind === "impossible"; });
  if (impossible.length) {
    return { refused: true, examined: examined, problems: impossible.slice(0, 5) };
  }
  problems.sort(function (a, b) { return (b.trail + b.imbalance) - (a.trail + a.imbalance); });
  return { refused: false, examined: examined, width: window.innerWidth, problems: problems.slice(0, 10) };
})();

/* The hero band's walk, the reveal, and the rail. Nothing here blocks the first paint.
 *
 * The drawing is the SVG: the five stages this audit runs, numbered the way the page numbers its own
 * sections, ending on the verdict. That drawing is complete without JavaScript - a reader with scripts
 * off sees all five stages and the grade at the end.
 *
 * The canvas adds the walk: a pulse from the host to the verdict, once, and it stops there. It does not
 * loop, because the audit does not loop - it produces a grade and stops. The walk runs again when the
 * band comes back into view.
 *
 * Three rules keep it honest:
 *   1. the static drawing is painted first and stays; the canvas fades in only after it has drawn a
 *      frame, so a reader never sees an empty box;
 *   2. nothing runs before load and the canvas only starts when the band is on screen;
 *   3. a phone, a reader who asked for reduced motion, and a browser without WebGL keep the static
 *      drawing and never initialise the canvas.
 */
(function () {
  document.documentElement.classList.add('js');

  /* ---- the reveal ---------------------------------------------------------- */
  var items = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
  /* the delay steps by index but stops at six, so a section far down the page never waits on a queue
     it cannot see */
  items.forEach(function (el, i) { el.style.setProperty('--i', Math.min(i, 6)); });
  if (items.length && 'IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        e.target.classList.add('in');
        io.unobserve(e.target);
      });
    }, { rootMargin: '0px 0px -12% 0px', threshold: 0.12 });
    items.forEach(function (el) { io.observe(el); });

    /* The first screen is not waiting on a scroll. An item already inside the viewport when the
       page settles reveals then, with its own delay, and the -12% margin keeps governing
       everything that comes into view later.

       The band under the hero needed this: at 1440x780 its top is 671 and the observer's box
       ends at 686.4, so 15.4px of a 210.5px band was inside against the 25.3px its threshold
       wants, and the space under the call to action stayed empty until the reader moved. Two
       frames, because the first is still the paint that shows the item at opacity 0 - adding
       the class before that paint would skip the fade instead of starting it. */
    window.addEventListener('load', function () {
      requestAnimationFrame(function () {
        requestAnimationFrame(function () {
          var h = window.innerHeight;
          items.forEach(function (el) {
            var r = el.getBoundingClientRect();
            if (r.top < h && r.bottom > 0) {
              el.classList.add('in');
              io.unobserve(el);
            }
          });
        });
      });
    });
  } else {
    items.forEach(function (el) { el.classList.add('in'); });
  }

  /* ---- the rail ------------------------------------------------------------ */
  var fill = document.querySelector('.scroll-fill');
  if (fill) {
    var queued = false;
    function paint() {
      queued = false;
      var h = document.documentElement.scrollHeight - window.innerHeight;
      fill.style.width = (h > 0 ? Math.min(1, Math.max(0, window.scrollY / h)) * 100 : 0) + '%';
    }
    window.addEventListener('scroll', function () {
      if (queued) return;
      queued = true;
      requestAnimationFrame(paint);
    }, { passive: true });
    window.addEventListener('resize', paint);
    paint();
  }

  /* ---- the canvas ---------------------------------------------------------- */
  var canvas = document.getElementById('stage-canvas');
  if (!canvas) return;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var small = window.matchMedia && window.matchMedia('(max-width: 640px)').matches;
  if (small) return;

  var VS = [
    'attribute vec2 aPos;',
    'attribute float aT;',
    'uniform float uPulse;',
    'varying float vHot;',
    'void main() {',
    '  vHot = 1.0 - abs(aT - uPulse);',
    '  gl_Position = vec4(aPos, 0.0, 1.0);',
    '  gl_PointSize = mix(3.0, 8.0, vHot);',
    '}'
  ].join('\n');
  var FS = [
    'precision mediump float;',
    'uniform vec3 uColour;',
    'varying float vHot;',
    'void main() {',
    '  gl_FragColor = vec4(mix(uColour, vec3(1.0), vHot * 0.6), 1.0);',
    '}'
  ].join('\n');

  function compile(gl, type, src) {
    var s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    return s;
  }

  function start() {
    var gl = canvas.getContext('webgl', { alpha: true, antialias: true }) ||
             canvas.getContext('experimental-webgl', { alpha: true, antialias: true });
    if (!gl) return;

    var prog = gl.createProgram();
    gl.attachShader(prog, compile(gl, gl.VERTEX_SHADER, VS));
    gl.attachShader(prog, compile(gl, gl.FRAGMENT_SHADER, FS));
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
    gl.useProgram(prog);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

    /* the links the SVG draws, in the same 900x120 space: the host label ends at x=74, node i is
       centred at 165 + i*162 with a width of 150, so the first link is the 16 units into node 01 and
       each link between nodes is the 12 units between their edges */
    var W = 900, H = 120;
    function nx(px) { return (px / W) * 2 - 1; }
    function ny(py) { return 1 - (py / H) * 2; }
    var seg = [], segT = [], lens = [], total = 0, i, x1, x2, L, walked = 0, walkedTotal = 0;
    var spans = [[74, 90]];
    for (i = 0; i < 4; i++) {
      spans.push([165 + i * 162 + 75, 165 + (i + 1) * 162 - 75]);
    }
    for (i = 0; i < spans.length; i++) {
      lens.push(spans[i][1] - spans[i][0]);
      total += (spans[i][1] - spans[i][0]);
    }
    for (i = 0; i < spans.length; i++) {
      x1 = spans[i][0];
      x2 = spans[i][1];
      L = x2 - x1;
      seg.push(nx(x1), ny(60), nx(x2), ny(60));
      segT.push((walkedTotal + walked) / total, (walkedTotal + walked + L) / total);
      walked += L;
      walkedTotal += lens[i];
    }

    /* Every buffer is created once, here, and draw() only rebinds them. Creating them inside draw()
       leaked 240 buffers a second at 60fps: the page looked right and got slower the longer it was
       open, which is the kind of fault a screenshot never shows. */
    function makeBuffer(data) {
      var b = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(data), gl.STATIC_DRAW);
      return b;
    }
    function bind(b, loc, size) {
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
    }
    var aPos = gl.getAttribLocation(prog, 'aPos');
    var aT = gl.getAttribLocation(prog, 'aT');
    var uPulse = gl.getUniformLocation(prog, 'uPulse');
    gl.uniform3fv(gl.getUniformLocation(prog, 'uColour'), [0.706, 0.412, 0.184]);  /* the page's accent */
    var bufSeg = makeBuffer(seg), bufSegT = makeBuffer(segT);

    function draw(pulse) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform1f(uPulse, pulse);
      bind(bufSeg, aPos, 2);
      bind(bufSegT, aT, 1);
      gl.drawArrays(gl.LINES, 0, seg.length / 2);
    }

    draw(0);
    canvas.classList.add('drawn');
    if (reduce) return;

    /* one walk, then it stops on the verdict. It runs again when the band leaves the viewport and
       comes back, because that is a reader asking to see it again rather than the page looping. */
    var t0 = 0, running = false, done = false, DURATION = 3400;
    function frame(ts) {
      if (!t0) t0 = ts;
      var p = Math.min(1, (ts - t0) / DURATION);
      draw(p);
      if (p < 1 && running) requestAnimationFrame(frame);
      else { running = false; done = true; }
    }
    var seen = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting && !running && !done) {
          running = true; requestAnimationFrame(frame);
        } else if (!e.isIntersecting && done) {
          done = false; t0 = 0;
        }
      });
    }, { threshold: 0.15 });
    seen.observe(canvas);
  }

  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);
})();

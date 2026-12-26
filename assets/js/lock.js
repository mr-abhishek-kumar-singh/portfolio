/*
 * The practice lock.
 *
 * A laminated padlock with its face cut away, hanging from the name. The pointer is the
 * tip of the pick: up and down chooses a pin, right pushes it. Hold a pin where its split
 * meets the shear line and it sets. Five set pins open the lock.
 *
 * Drawn with the Hairline kernel (HL in hairline.js): its camera, rounded solids, springs
 * and frame loop. World units: x to the right, y towards you, z up, 0 at the top of the body.
 */
(() => {
  'use strict';
  const { Cam, proj, rrect, ringAt, run, facing, hull, poly, open, seg, spring, stepS, register, mk, clamp, r2, reducedMotion } = HL;

  /* the code, bottom pin first: how many notches each pin has to be pushed. The key further down the page is cut to it. */
  const CODE = [3, 5, 2, 4, 1];
  const NOTCH = 6, FIRST = 4;
  const depth = (n) => (n ? FIRST + n * NOTCH : 0);

  const W = 236, T = 84, H = 216;                 // the body
  const LEG = 66, ROD = 11.5, NECK = 30;          // the shackle: half its span, its radius, how far it stands before it bends
  const SEATED = 20, POP = 34;                    // how deep the free leg sits, how far the body drops when it opens
  const WIN = [-98, -186, 92, -24];               // the window cut in the face: x0, z0, x1, z1
  const ROWS = [-168, -139.5, -111, -82.5, -54];  // the pins, bottom first
  const TIP = -74, SHEAR = -12, WALL = 86, R = 9.2, DRIVER = 40, REACH = 44;
  const TOL = 3.7, HOLD = 0.075;                   // how close to the shear line counts, and for how long (s)

  const cam = Cam(22, 0.3, 1);
  const cos = Math.cos(cam.az), sin = Math.sin(cam.az), zf = Math.sqrt(1 - cam.k * cam.k);

  const hero = document.querySelector('.hero');
  const art = hero && hero.querySelector('.lock-art');
  if (!art) return;

  let P, front, S = 1, at = { x: 0, y: 0 }, apex = [0, 0], stageH = 0, hookW = 10;
  let state = 'locked', how = 'picked', keyedAt = 0, stacked = false, openedAt = 0, active = -1, reach = 0, source = '', held = 0, seen = false;
  const swing = spring(0, { k: 46, c: 2.6, eps: 0.004 });
  const pop = spring(0, { k: 240, c: 15 });
  const tipX = spring(TIP - 2, { k: 420, c: 34 }), tipZ = spring(ROWS[2], { k: 420, c: 34 });
  const pins = CODE.map((n, i) => ({ n, d: depth(n), z: ROWS[i], set: false, notch: 0, push: spring(0, { k: 420, c: 30 }), drv: spring(0, { k: 520, c: 20 }) }));
  const listeners = { set: [], open: [], lock: [] };
  const tell = (what, detail) => listeners[what].forEach((fn) => fn(detail));

  /* ---- drawing helpers ---- */
  const disc = (x, r, n = 26) => Array.from({ length: n }, (_, i) => { const a = i / n * Math.PI * 2; return P(x, r * Math.cos(a), r * Math.sin(a)); });
  const shift = (pts, z) => { const dy = -z * zf * S; return pts.map((p) => [p[0], p[1] + dy]); };
  const barrel = (z, stations) => poly(hull(shift(stations.flatMap(([x, r]) => disc(x, r)), z)));
  const cap = (z, x, r) => poly(shift(disc(x, r), z));
  const flat = (x0, z0, x1, z1, y = 0) => poly([P(x0, y, z0), P(x1, y, z0), P(x1, y, z1), P(x0, y, z1)]);
  const face = (x0, z0, x1, z1, r, y) => poly(rrect(x0, z0, x1, z1, r, 6).map((q) => P(q.u, y, q.v)));
  const d = (el, s) => { if (el.__d !== s) { el.__d = s; el.setAttribute('d', s); } };
  const lace = (pts, off) => pts.map((p, i) => {      // a line that runs alongside another, off to one side
    const a = pts[Math.max(0, i - 1)], b = pts[Math.min(pts.length - 1, i + 1)], l = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
    return [p[0] - (b[1] - a[1]) / l * off, p[1] + (b[0] - a[0]) / l * off];
  });

  /* ---- the parts, back to front ---- */
  const defs = mk('defs', {}, art);
  const hatchA = mk('pattern', { id: 'cut-a', width: 7, height: 7, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' }, defs);
  mk('path', { class: 'hatch', d: 'M0 0V7' }, hatchA);
  const hatchB = mk('pattern', { id: 'cut-b', width: 7, height: 7, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(-45)' }, defs);
  mk('path', { class: 'hatch', d: 'M0 0V7' }, hatchB);
  const clip = mk('path', {}, mk('clipPath', { id: 'cut' }, defs));

  const lock = mk('g', { class: 'lock-body' }, art);
  const wrench = [mk('path', { class: 'tube sil' }, lock), mk('path', { class: 'bore' }, lock)];
  const under = mk('g', { class: 'pick' }, lock);
  const stem = mk('path', { class: 'tube' }, under), grip = mk('path', {}, under);
  const keyOut = mk('g', { class: 'keyed', visibility: 'hidden' }, lock);
  const stock = mk('path', { class: 'sil' }, keyOut), bow = mk('path', { class: 'sil', 'fill-rule': 'evenodd' }, keyOut);
  const body = mk('g', {}, lock);
  const plates = [0, 1, 2].map(() => [mk('path', { class: 'sil' }, body), mk('path', { class: 'nf lo' }, body)]);
  const layers = mk('path', { class: 'nf lo' }, body);
  const holes = mk('path', {}, body);
  const pane = mk('path', { class: 'sil' }, body);
  const inside = mk('g', { 'clip-path': 'url(#cut)' }, body);
  const recess = mk('path', { class: 'nf' }, inside);
  const webA = [mk('path', { class: 'fo' }, inside), mk('path', { class: 'nf' }, inside)];
  const webB = [mk('path', { class: 'fo' }, inside), mk('path', { class: 'nf' }, inside)];
  webA[0].style.fill = 'url(#cut-a)'; webB[0].style.fill = 'url(#cut-b)';
  const blade = mk('path', { class: 'sil', visibility: 'hidden' }, inside);
  const hook = mk('g', { class: 'pick' }, inside);
  const shank = mk('path', { class: 'tube' }, hook);
  pins.forEach((p) => {
    p.g = mk('g', { class: 'pin' }, inside);
    p.key = mk('path', {}, p.g); p.keyCap = mk('path', { class: 'nf' }, p.g);
    p.top = mk('path', {}, p.g); p.topCap = mk('path', { class: 'nf' }, p.g);
    p.coil = mk('path', { class: 'nf spring' }, p.g);
  });
  const shears = pins.map(() => mk('path', { class: 'nf shear' }, inside));
  const ring = mk('path', { class: 'nf ring', visibility: 'hidden' }, inside);
  const frame = mk('path', { class: 'nf sil' }, body);
  const loop = mk('g', {}, lock);
  const rod = [mk('path', { class: 'tube sil' }, loop), mk('path', { class: 'bore' }, loop), mk('path', { class: 'nf lo' }, loop)];
  const feet = [mk('path', { class: 'sil' }, loop), mk('path', { class: 'sil' }, loop)];
  const hit = mk('path', { class: 'hit' }, lock);
  const over = mk('g', { class: 'over' }, art);                       // the piece of the letter that passes in front of the shackle
  const patch = [mk('path', { class: 'bore' }, over), mk('path', { class: 'tube sil' }, over)];

  const tube = (pair, dPath, w, lw) => { d(pair[0], dPath); d(pair[1], dPath); pair[0].style.strokeWidth = r2(w + lw); pair[1].style.strokeWidth = r2(Math.max(0.5, w - lw)); };

  /* ---- everything that only changes when the page is resized ---- */
  function layout() {
    const word = [...hero.querySelectorAll('.name svg[data-hook]')].find((s) => getComputedStyle(s).getPropertyValue('--hang').trim() === '1') || hero.querySelector('.name svg[data-hook]');
    const box = hero.getBoundingClientRect(), wb = word.getBoundingClientRect(), vb = word.viewBox.baseVal;
    if (!box.width || !wb.width) return;
    const u = wb.width / vb.width;
    const [hx, hy] = word.dataset.hook.match(/^M(-?[\d.]+) (-?[\d.]+)/).slice(1).map(Number);
    const px = wb.left - box.left + (hx - vb.x) * u, py = wb.top - box.top + (hy - vb.y) * u;
    hookW = parseFloat(getComputedStyle(word).strokeWidth) * u;
    stageH = box.height;
    art.setAttribute('viewBox', `0 0 ${r2(box.width)} ${r2(box.height)}`);

    stacked = getComputedStyle(word).getPropertyValue('--hang').trim() === '1';
    const beside = Math.min((box.width - px - 8) / 130, (px - 8) / 130);
    S = clamp(stacked ? Math.min(beside, 0.88) : Math.min((box.height * 0.93 - py) / 344, beside, 1.5), 0.62, 1.5);
    cam.S = S; cam.ox = 0; cam.oy = 0;
    P = proj(cam); front = facing(cam);

    const top = arc(0, 0).reduce((a, b) => (b[1] < a[1] ? b : a));
    apex = top;
    at = { x: px - top[0], y: py - hookW / 2 - ROD * S - top[1] };

    const ring = rrect(-W / 2, -T / 2, W / 2, T / 2, 16, 6), small = rrect(-W / 2 + 5, -T / 2 + 5, W / 2 - 5, T / 2 - 5, 13, 6), inner = rrect(-W / 2 + 8, -T / 2 + 8, W / 2 - 8, T / 2 - 8, 11, 6);
    [[small, -H, -H + 10, null], [ring, -H + 9, -9, null], [small, -10, 0, inner]].forEach(([rg, z0, z1, crease], i) => {
      d(plates[i][0], poly(hull(ringAt(P, rg, z1).concat(ringAt(P, rg, z0)))));
      d(plates[i][1], crease ? open(ringAt(P, run(crease, front), z1)) : open(ringAt(P, run(rg, front), z1)));
    });
    let lines = '';
    for (let i = 1; i < 12; i++) lines += open(ringAt(P, run(ring, front), -9 - (H - 18) * i / 12));
    d(layers, lines);
    d(holes, [-LEG, LEG].map((x) => poly(Array.from({ length: 30 }, (_, i) => { const a = i / 30 * Math.PI * 2; return P(x + (ROD + 4) * Math.cos(a), (ROD + 4) * Math.sin(a), 0); }))).join(''));

    const pane0 = face(WIN[0], WIN[1], WIN[2], WIN[3], 11, T / 2);
    d(pane, pane0); d(frame, pane0); d(clip, pane0);
    d(recess, face(WIN[0], WIN[1], WIN[2], WIN[3], 9, 0));

    const gaps = [WIN[1] - 4, ...ROWS.flatMap((z) => [z - R - 1.4, z + R + 1.4]), WIN[3] + 4];
    let a = flat(WIN[0] - 14, WIN[1] - 4, -89, WIN[3] + 4), b = '';
    for (let i = 0; i < gaps.length; i += 2) { a += flat(-56, gaps[i], SHEAR - 1.6, gaps[i + 1]); b += flat(SHEAR + 1.6, gaps[i], WALL, gaps[i + 1]); }
    webA.forEach((el) => d(el, a)); webB.forEach((el) => d(el, b));
    ROWS.forEach((z, i) => d(shears[i], seg(P(SHEAR, 0, z - 14), P(SHEAR, 0, z + 14))));

    const bend = [P(-80, 0, -H + 30), P(-80, 0, -H - 16), P(-79, 0, -H - 20), P(-75, 0, -H - 22), P(58, 0, -H - 22), P(64, 0, -H - 20), P(66, 0, -H - 14), P(66, 0, -H - 8)];
    tube(wrench, open(bend), 5 * S, 1.5);
    d(hit, face(-W / 2 - 6, -H - 4, W / 2 + 6, 4, 14, T / 2));

    const left = P(-W / 2, T / 2, -H * 0.5);
    hero.style.setProperty('--lock-x', r2(at.x + left[0]) + 'px');
    hero.style.setProperty('--lock-y', r2(at.y + P(0, 0, WIN[1])[1]) + 'px');
    hero.style.setProperty('--lock-top', r2(at.y + P(WIN[0], 0, WIN[3])[1]) + 'px');

    if (stacked) hero.style.setProperty('--hang-room', r2(at.y + P(0, T / 2, -H)[1] + 30 - (word.parentNode.getBoundingClientRect().bottom - box.top)) + 'px');

    over.setAttribute('transform', `translate(${r2(wb.left - box.left - vb.x * u)} ${r2(wb.top - box.top - vb.y * u)}) scale(${u})`);
    d(patch[0], word.dataset.hook); d(patch[1], word.dataset.hook);
    patch[0].style.strokeWidth = r2((hookW + 7) / u); patch[1].style.strokeWidth = r2(hookW / u);
    patch[0].style.strokeDasharray = '0 0.2 2'; patch[0].setAttribute('pathLength', 1);
    patch[1].style.strokeLinecap = 'round';
  }

  /* the shackle's centre line: p, how far it has popped; q, how far the free leg has swung out (radians) */
  function arc(p, q, whole) {
    const pts = [], cq = Math.cos(q), sq = Math.sin(q);
    const add = (x, z) => pts.push(P(-LEG + (x + LEG) * cq, (x + LEG) * sq, z));
    if (whole) add(-LEG, 0);
    for (let i = 0; i <= 28; i++) { const a = Math.PI * (1 - i / 28); add(LEG * Math.cos(a), NECK + p + LEG * Math.sin(a)); }
    if (whole) add(LEG, Math.max(0, p - SEATED));
    return pts;
  }

  function drawShackle(p, q) {
    const pts = arc(p, q, true);
    tube(rod, open(pts), 2 * ROD * S, 1.75);
    d(rod[2], open(lace(pts, ROD * S * 0.45)));
    [pts[0], pts[pts.length - 1]].forEach(([x, y], i) => {
      const rx = ROD * S, ry = rx * cam.k;
      d(feet[i], `M${r2(x - rx)} ${r2(y)}A${r2(rx)} ${r2(ry)} 0 0 0 ${r2(x + rx)} ${r2(y)}`);
    });
  }

  function drawPins() {
    pins.forEach((p, i) => {
      const len = SHEAR - TIP - p.d, x0 = TIP + p.push.x, x1 = x0 + len, y0 = Math.max(p.drv.x, x1);
      d(p.key, barrel(p.z, [[x0, 2.4], [x0 + 7, R], [x1, R]]));
      d(p.keyCap, cap(p.z, x1, R));
      d(p.top, barrel(p.z, [[y0, R - 2], [y0 + 2.5, R], [y0 + DRIVER - 2.5, R], [y0 + DRIVER, R - 2]]));
      d(p.topCap, cap(p.z, y0 + DRIVER, R - 2));
      const a = y0 + DRIVER, coil = [];
      for (let t = 0; t <= 117; t++) { const w = t / 13 * Math.PI * 2; coil.push(P(a + (WALL + 6 - a) * t / 117, 8 * Math.cos(w), p.z + 7.4 * Math.sin(w))); }
      d(p.coil, open(coil));
      const near = p.set || state === 'opening' || state === 'falling' ? 1 : state === 'keyed' ? clamp(1 - Math.abs(p.push.x - p.d) / 5, 0, 1) : i === active ? clamp(1 - Math.abs(target(i) - p.d) / 13, 0, 1) ** 1.5 : 0;
      const hot = Math.round(near * 100);
      if (p.hot !== hot) { p.hot = hot; p.g.style.setProperty('--hot', hot + '%'); }
      shears[i].classList.toggle('is-set', p.set || (how === 'key' && state !== 'locked' && near > 0.8));
    });
  }

  /* the key: how far a cut lets a pin stand, t units back from the tip */
  const SEAT = ROWS[4] + 24, LONG = 186;
  const profile = (t) => (t <= 0 ? 0 : Math.min(38, t * 2.6, ...pins.map((p) => p.d + Math.max(0, Math.abs(t - (SEAT - p.z)) - 4) * 1.25)));
  let tipAt = -H - 60;
  function drawKey() {
    const edge = [];
    for (let t = 0; t <= LONG; t += 1.5) edge.push(P(TIP + profile(t), 0, tipAt - t));
    const line = poly([P(-87, 0, tipAt - LONG), P(-87, 0, tipAt - 12), P(-80, 0, tipAt - 1), ...edge]);
    d(blade, line); d(stock, line);
    const cz = tipAt - LONG - 50, cx = -56;
    const six = (r, turn) => HL.fillet(Array.from({ length: 6 }, (_, i) => { const a = (i + turn) * Math.PI / 3; return P(cx + r * Math.cos(a), 0, cz + r * Math.sin(a)); }), Array(6).fill(r * 0.34 * S), 5);
    d(bow, poly(six(58, 0.5)) + poly(rrect(cx - 11, cz - 40, cx + 11, cz - 18, 11, 8).map((q) => P(q.u, 0, q.v)).reverse()));
  }

  function drawPick() {
    const x = tipX.x, z = tipZ.x, foot = stacked ? -H - 26 : -H - 30 - (ROWS[4] - z) * 0.5;
    const sx = clamp(-82 + (x - TIP) * 0.42, -84, -62);
    const pts = [P(-76, 0, foot), P(sx, 0, z - 9), P(sx + 0.6, 0, z - 3.5), P(sx + 4, 0, z - 0.6), P(sx + 8, 0, z), P(Math.max(x, sx + 9), 0, z)];
    const line = open(pts);
    shank.style.strokeWidth = stem.style.strokeWidth = r2(4.6 * S); d(shank, line); d(stem, line);
    d(grip, stacked ? '' : face(-85, foot - 150, -67, foot, 7, 0));
  }

  /* ---- what the pointer, a finger or the keyboard is asking for ---- */
  const target = (i) => {
    if (active < 0) return 0;
    if (source === 'hand') { const dz = (handZ - ROWS[i]) / 12; return reach * Math.exp(-dz * dz); }
    return i === active ? reach : 0;
  };
  let handZ = 0;

  function setPin(i) {
    const p = pins[i];
    if (p.set || state !== 'locked') return;
    p.set = true; p.drv.t = SHEAR; p.drv.v = 60; swing.v -= 7; held = 0;
    const left = pins.filter((q) => !q.set).length;
    tell('set', { pin: i, left });
    if (!left) { how = 'picked'; state = 'opening'; openedAt = performance.now() + 240; board.wake(); }
  }

  function tick(dt, now) {
    if (!P) return false;
    let busy = false;
    const move = (sp) => { busy = stepS(sp, dt) || busy; };

    if (state === 'locked' && active >= 0) {
      const p = pins[active];
      if (!p.set && Math.abs(target(active) - p.d) < TOL) { held += dt; busy = true; if (held > HOLD || reducedMotion()) setPin(active); } else held = 0;
    }
    if (state === 'keyed') {
      const t = reducedMotion() ? 1 : clamp((now - keyedAt) / 1500, 0, 1);
      tipAt = -H - 60 + (SEAT + H + 60) * HL.EASE_LIFT(t);
      busy = true;
      if (t === 1) { state = 'opening'; openedAt = now + 420; }
    }
    pins.forEach((p, i) => {
      p.push.t = how === 'key' && state !== 'locked' ? profile(tipAt - p.z) : Math.min(target(i), p.set ? p.d : REACH);
      move(p.push);
      if (p.set) move(p.drv); else { p.drv.x = TIP + p.push.x + (SHEAR - TIP - p.d); p.drv.v = p.push.v; }
    });
    tipX.t = active < 0 ? TIP - 2 : TIP - 1.5 + Math.min(target(active), pins[active].set ? pins[active].d : REACH);
    tipZ.t = active < 0 ? ROWS[2] : source === 'hand' ? clamp(handZ, ROWS[0] - 8, ROWS[4] + 8) : ROWS[active];
    move(tipX); move(tipZ);

    let fall = 0, tilt = 0, q = 0;
    if (state === 'opening' || state === 'falling') {
      const t = (now - openedAt) / 1000;
      busy = true;
      if (reducedMotion()) { tell('open', { phase: 'fall', how }); return finish(); }
      if (t > 0) pop.t = POP;
      q = HL.EASE_LIFT(clamp((t - 0.34) / 0.5, 0, 1)) * 1.25;
      if (t > 0.78) {
        if (state === 'opening') { state = 'falling'; over.setAttribute('visibility', 'hidden'); swing.t = 0; tell('open', { phase: 'fall', how }); }
        const f = t - 0.78;
        fall = 1500 * f * f; tilt = -34 * f;
        if (at.y + fall > Math.max(stageH, innerHeight - hero.getBoundingClientRect().top) + 60 * S) return finish();
      }
    }
    move(pop); move(swing);

    drawPins(); if (how === 'key' && state !== 'locked') drawKey(); else drawPick();
    if (pop.x || q || !tick.shackle) { drawShackle(pop.x, q); tick.shackle = !(pop.x || q); }
    const drop = pop.x * zf * S;
    lock.setAttribute('transform', `translate(${r2(at.x)} ${r2(at.y + drop + fall)}) rotate(${r2(swing.x + tilt)} ${r2(apex[0])} ${r2(apex[1])})`);
    return busy;
  }

  function finish() {
    state = 'open'; active = -1;
    lock.setAttribute('visibility', 'hidden'); over.setAttribute('visibility', 'hidden');
    tell('open', { phase: 'done', how });
    return false;
  }

  /* ---- hands ---- */
  const world = (e) => {
    const b = art.getBoundingClientRect(), X = e.clientX - b.left - at.x, Y = e.clientY - b.top - at.y;
    const x = X / (S * cos);
    return [x, (x * sin * cam.k - Y / S) / zf];
  };
  const inWindow = (x, z) => x > WIN[0] - 34 && x < WIN[2] + 30 && z > WIN[1] - 22 && z < WIN[3] + 20;
  const nearest = (z) => ROWS.reduce((b, r, i) => (Math.abs(r - z) < Math.abs(ROWS[b] - z) ? i : b), 0);
  let touch = null, lastX = 0;

  function hold(x, z) {
    if (state !== 'locked') return;
    source = 'hand'; handZ = z; seen = true;
    const i = nearest(z);
    if (i !== active) held = 0;
    active = i; reach = clamp(x - TIP, 0, REACH);
    board.wake();
  }
  function letGo() { if (active < 0) return; active = -1; reach = 0; held = 0; board.wake(); }

  hit.addEventListener('pointermove', (e) => {
    const [x, z] = world(e);
    if (e.pointerType === 'mouse' || e.pointerType === 'pen') {
      if (state === 'locked') swing.v = clamp(swing.v - (e.clientX - lastX || 0) * 0.05, -14, 14);
      lastX = e.clientX;
      if (inWindow(x, z)) hold(x, z); else { letGo(); board.wake(); }
    } else if (touch) {
      if (Math.abs(x - touch.x) > 5) touch.moved = true;
      if (touch.moved) hold(TIP + touch.from + (x - touch.x), touch.z);
    }
  });
  hit.addEventListener('pointerenter', (e) => { lastX = e.clientX; });
  hit.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse') return;
    const [x, z] = world(e);
    if (!inWindow(x, z)) return;
    const i = nearest(z);
    touch = { x, z: ROWS[i], i, moved: false, from: depth(pins[i].notch) };
  });
  const lift = (e) => {
    if (e.pointerType === 'mouse') { letGo(); return; }
    if (touch && e.type === 'pointerup' && !touch.moved) nudge(touch.i);
    else if (touch) letGo();
    touch = null;
  };
  hit.addEventListener('pointerleave', lift);
  hit.addEventListener('pointerup', (e) => { if (e.pointerType !== 'mouse') lift(e); });
  hit.addEventListener('pointercancel', lift);

  /* one notch at a time: what a tap and the arrow keys do */
  function press(i, n) {
    if (state !== 'locked') return;
    source = 'keys'; active = i; pins[i].notch = n; reach = depth(n); seen = true;
    if (n === pins[i].n) setPin(i);
    board.wake();
  }
  function nudge(i) { if (!pins[i].set) press(i, (pins[i].notch + 1) % 7); }

  const board = register(hero, tick);
  const show = (el, on) => (on ? el.removeAttribute('visibility') : el.setAttribute('visibility', 'hidden'));
  const withKey = (on) => { show(keyOut, on); show(blade, on); show(under, !on); show(hook, !on); };

  function relock(quietly) {
    pins.forEach((p) => { p.set = false; p.notch = 0; p.push.x = p.push.t = p.push.v = 0; });
    pop.x = pop.t = pop.v = 0; active = -1; state = 'locked'; how = 'picked'; tick.shackle = false;
    withKey(false); show(lock, true); show(over, true);
    swing.x = reducedMotion() || quietly ? 0 : 5; swing.t = 0; tell('lock'); board.wake();
  }

  window.PracticeLock = {
    CODE, depth, pins: () => pins.map((p) => ({ set: p.set, notch: p.notch })), state: () => state,
    on: (what, fn) => listeners[what].push(fn),
    press, letGo,
    /* where a point of the cut plane is on screen */
    spot(x, z) { const b = art.getBoundingClientRect(), q = P(x, 0, z); return [b.left + at.x + q[0], b.top + at.y + q[1]]; },
    /* shows how it is done: the pick goes in, pushes one pin to the line, and comes back out */
    demo(i, done) {
      if (seen || state !== 'locked') return done && done();
      const p = pins[i];
      if (reducedMotion()) { setPin(i); board.wake(); return done && done(); }
      const from = performance.now(), run2 = register(hero, (dt, now) => {
        if (seen || state !== 'locked') { run2.unregister(); return false; }
        const t = (now - from) / 1000;
        source = 'keys'; active = i;
        reach = p.d * HL.EASE_LIFT(clamp((t - 0.25) / 0.75, 0, 1));
        board.wake();
        if (p.set && t > 1.25) { letGo(); run2.unregister(); done && done(); return false; }
        return true;
      });
      run2.wake();
    },
    relock: () => relock(false),
    /* the cuts on the key fit these pins, so it opens without any picking */
    useKey() {
      if (state !== 'locked' && state !== 'open') return;
      relock(true); seen = true;
      how = 'key'; state = 'keyed'; keyedAt = performance.now() + 150; tipAt = -H - 60;
      withKey(true); board.wake();
    },
    /* a ring round the pin the keyboard is on */
    focus(i) {
      show(ring, i >= 0);
      if (i >= 0) d(ring, face(TIP - 9, ROWS[i] - 13, WALL - 14, ROWS[i] + 13, 7, 0));
    },
    drop() { if (!reducedMotion()) { swing.x = -4.5; swing.v = 0; } board.wake(); }
  };

  const relay = () => { layout(); tick.shackle = false; tick(0, performance.now()); board.wake(); };
  new ResizeObserver(relay).observe(hero);
  relay();
  document.fonts?.ready.then(relay);
})();

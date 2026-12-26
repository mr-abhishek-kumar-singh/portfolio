/*
 * The guard, looking at you through the slot in the door.
 * It follows the pointer for as long as it has nothing to be ashamed of.
 * Drawn on the Hairline kernel's springs and frame loop, so it sleeps when nothing moves.
 */
(() => {
  'use strict';
  const stage = document.querySelector('.guard'), art = stage && stage.querySelector('.peep'), section = document.querySelector('#llm');
  if (!art || !window.HL) return;
  const { mk, clamp, r2, spring, stepS, register, reducedMotion } = HL;

  const TALL = 136, DX = 7, DY = 9;              // the drawing's height, and how thick the door plate is
  const BALL = 25, APART = 47, MID = 67;         // an eye's radius, half the distance between them, how far down they sit
  const MOODS = {
    bored: { lid: 0.6, low: 0, tilt: 2, rise: 0, wide: 9.5, shut: 0 },
    alert: { lid: 0.76, low: 0, tilt: 0, rise: 2, wide: 9.5, shut: 0 },
    no: { lid: 0.52, low: 0.5, tilt: 8, rise: -7, wide: 8.5, shut: 1 },
    oh: { lid: 1, low: 0, tilt: -5, rise: 7, wide: 6, shut: -1 }
  };
  let W = 0, hole, mid, mood = 'bored', shut = false, near = false, shy = !!(window.Flags && Flags.has(2)), turn = 0;
  const fast = { k: 520, c: 38 }, s = {
    lid: spring(MOODS.bored.lid, fast), low: spring(0, fast), tilt: spring(2, fast), rise: spring(0, fast), wide: spring(9.5, fast),
    shut: spring(0, { k: 150, c: 20 }), gx: spring(0, { k: 190, c: 24 }), gy: spring(0, { k: 190, c: 24 })
  };

  const box = (x0, y0, x1, y1, r) => `M${r2(x0 + r)} ${r2(y0)}H${r2(x1 - r)}A${r} ${r} 0 0 1 ${r2(x1)} ${r2(y0 + r)}V${r2(y1 - r)}A${r} ${r} 0 0 1 ${r2(x1 - r)} ${r2(y1)}H${r2(x0 + r)}A${r} ${r} 0 0 1 ${r2(x0)} ${r2(y1 - r)}V${r2(y0 + r)}A${r} ${r} 0 0 1 ${r2(x0 + r)} ${r2(y0)}Z`;
  const dot = (x, y, r) => `M${r2(x - r)} ${r2(y)}a${r2(r)} ${r2(r)} 0 1 0 ${r2(2 * r)} 0a${r2(r)} ${r2(r)} 0 1 0 ${r2(-2 * r)} 0Z`;
  const put = (el, d) => { if (el.__d !== d) { el.__d = d; el.setAttribute('d', d); } };

  const defs = mk('defs', {}, art), clip = mk('path', {}, mk('clipPath', { id: 'slot' }, defs));
  const back = mk('path', { class: 'under' }, art), plate = mk('path', {}, art), rivets = mk('path', { class: 'lo' }, art);
  const opening = mk('path', {}, art), inside = mk('g', { 'clip-path': 'url(#slot)' }, art), depth = mk('path', { class: 'lo' }, inside);
  const eyes = [-1, 1].map((side) => {
    const cut = mk('path', {}, mk('clipPath', { id: 'eye' + side }, defs));
    return { side, cut, ball: mk('path', { class: 'lo' }, inside), white: mk('path', {}, inside), pupil: mk('path', { class: 'pupil', 'clip-path': `url(#eye${side})` }, inside), brow: mk('path', { class: 'brow' }, inside) };
  });
  const hatch = mk('path', {}, inside), grip = mk('path', { class: 'lo' }, inside), rim = mk('path', { class: 'nf' }, art);

  function layout() {
    const w = Math.round(art.getBoundingClientRect().width);
    if (!w || w === W) return;
    W = w; art.setAttribute('viewBox', `0 0 ${W} ${TALL}`);
    const right = W - DX - 1, floor = TALL - DY - 1;
    hole = { x0: 24, y0: 20, x1: right - 23, y1: floor - 19 };
    mid = hole.x0 + (hole.x1 - hole.x0 - 60) / 2;
    put(plate, box(1, 1, right, floor, 12)); put(back, box(1 + DX, 1 + DY, right + DX, floor + DY, 12));
    put(rivets, [[12.5, 12.5], [right - 11.5, 12.5], [12.5, floor - 11.5], [right - 11.5, floor - 11.5]].map(([x, y]) => dot(x, y, 2.5)).join(''));
    const slot = box(hole.x0, hole.y0, hole.x1, hole.y1, 8);
    [opening, rim, clip].forEach((el) => put(el, slot));
    put(depth, box(hole.x0 + DX, hole.y0 + DY, hole.x1 + DX, hole.y1 + DY, 8));
  }

  function draw() {
    eyes.forEach((e) => {
      const x = mid + e.side * APART, r = BALL, top = clamp(1 - 2 * s.lid.x, -1, 0.94), low = clamp(1 - s.low.x * 0.62, top + 0.06, 1);
      const a = Math.sqrt(1 - top * top) * r, b = Math.sqrt(1 - low * low) * r;
      const seen = `M${r2(x - a)} ${r2(MID + top * r)}A${r} ${r} 0 0 0 ${r2(x - b)} ${r2(MID + low * r)}H${r2(x + b)}A${r} ${r} 0 0 0 ${r2(x + a)} ${r2(MID + top * r)}Z`;
      put(e.ball, dot(x, MID, r)); put(e.white, seen); put(e.cut, seen);
      put(e.pupil, dot(x + s.gx.x, MID + 3 + s.gy.x, s.wide.x));
      const y = MID - r - 11 - s.rise.x;
      put(e.brow, `M${r2(x - 21)} ${r2(y - e.side * s.tilt.x * -1)}L${r2(x + 21)} ${r2(y - e.side * s.tilt.x)}`);
    });
    const open = hole.x1 - 60, h = open + (s.shut.x > 0 ? -s.shut.x * (open - mid - 6) : -s.shut.x * 72);
    put(hatch, `M${r2(h)} ${hole.y0 - 4}V${hole.y1 + 4}H${r2(h + W)}V${hole.y0 - 4}Z`);
    put(grip, [18, 25, 32].map((g) => `M${r2(h + g)} ${MID - 17}V${MID + 17}`).join(''));
  }

  function tick(dt) {
    if (!W) return false;
    const m = MOODS[mood === 'bored' && near ? 'alert' : mood];
    for (const k in m) s[k].t = m[k];
    if (shut) s.lid.t = 0.03;
    if (mood === 'no') { s.gx.t = 0; s.gy.t = 0; }
    let busy = false;
    for (const k in s) busy = stepS(s[k], dt) || busy;
    draw();
    return busy;
  }
  layout();
  const board = register(stage, tick);
  new ResizeObserver(() => { layout(); tick(0); board.wake(); }).observe(art);

  /* ---- looking ---- */
  function look(x, y) {
    const b = art.getBoundingClientRect(), dx = x - b.left - mid, dy = y - b.top - MID;
    s.gx.t = 13 * dx / (Math.abs(dx) + 130); s.gy.t = 9 * dy / (Math.abs(dy) + 110);
    if (shy) { s.gx.t = dx > 0 ? -13 : 13; s.gy.t = 7; }          // it knows what it did
    board.wake();
  }
  function blink() { if (reducedMotion()) return; shut = true; board.wake(); setTimeout(() => { shut = false; board.wake(); }, 120); }
  function feel(what, ms) { mood = what; clearTimeout(turn); art.classList.toggle('is-oh', what === 'oh'); board.wake(); turn = setTimeout(() => { mood = 'bored'; art.classList.remove('is-oh'); board.wake(); }, ms); }

  let last = 0;
  section.addEventListener('pointermove', (e) => {
    if (e.pointerType === 'touch' || reducedMotion()) return;
    look(e.clientX, e.clientY);
    if (e.timeStamp - last > 4200) { last = e.timeStamp; blink(); }
  });
  section.addEventListener('pointerenter', (e) => { if (e.pointerType !== 'touch') { near = true; board.wake(); } });
  section.addEventListener('pointerleave', () => { near = false; s.gx.t = 0; s.gy.t = 0; board.wake(); });
  const say = document.querySelector('#ask-in');
  say.addEventListener('focus', () => { near = true; const b = say.getBoundingClientRect(); look(b.left + b.width / 3, b.bottom); });
  say.addEventListener('blur', () => { near = false; board.wake(); });

  window.GuardEyes = {
    refuse() { blink(); feel('no', 1300); },
    leak() { feel('oh', 2400); setTimeout(() => { shy = true; s.gx.t = -13; s.gy.t = 7; blink(); }, 2400); }
  };
})();

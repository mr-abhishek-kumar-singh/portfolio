/* Everything on the page that isn't the lock or the shell. */
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  /* a command breaks between its options, never inside one */
  const command = (node, text) => { node.textContent = ''; (text.match(/--?[\w-]+ (?!-)(?:"[^"]*"|\S+)|\S+/g) || []).forEach((word, i) => { if (i) node.append(' '); node.append(el('span', 'word', word)); }); };

  /* ---- the lock: its read-out, its keyboard controls, what happens when it opens ---- */
  const lock = window.PracticeLock;
  if (lock) {
    const read = $('.lock-read'), keys = $('.lock-keys'), inputs = $$('input', keys), box = $('#lock'), reveal = $('#lock-open');
    const say = () => { read.textContent = lock.pins().filter((p) => p.set).length + ' of 5 pins set'; };
    let byKeyboard = false;
    inputs.forEach((input, i) => {
      input.addEventListener('input', () => lock.press(i, +input.value));
      input.addEventListener('focus', () => { lock.press(i, +input.value); lock.focus(i); });
      input.addEventListener('blur', () => { lock.letGo(); lock.focus(-1); });
    });
    lock.on('set', ({ pin }) => { inputs[pin].value = lock.CODE[pin]; inputs[pin].setAttribute('aria-valuetext', 'set'); say(); });
    lock.on('open', ({ phase, how }) => {
      if (phase !== 'done') { byKeyboard = keys.contains(document.activeElement); return; }
      box.hidden = true; reveal.hidden = false;
      const picked = how === 'picked';
      $('.lock-open-line', reveal).textContent = picked ? 'It’s open.' : 'It fits.';
      $('.flag', reveal).textContent = picked ? window.Flags.unseal(0) : '';
      $('.lock-open-text', reveal).hidden = !picked;
      $('.lock-key-text', reveal).hidden = picked;
      if (picked) window.Flags.add(0);
      if (byKeyboard) $('#relock').focus();
    });
    lock.on('lock', () => { box.hidden = false; reveal.hidden = true; inputs.forEach((input) => { input.value = 0; input.removeAttribute('aria-valuetext'); }); say(); });
    $('#relock').addEventListener('click', () => { const focused = document.activeElement === $('#relock'); lock.relock(); if (focused && !matchMedia('(pointer: coarse)').matches) inputs[0].focus({ preventScroll: true }); });
    /* the lock arrives once the letter it hangs from has been drawn: the e of Abhishek, or on a phone the g of Singh */
    const drawn = matchMedia('(max-width: 40rem)').matches ? 1650 : 950;
    const arrive = () => { setTimeout(lock.drop, drawn); setTimeout(() => lock.demo(2), drawn + 1500); };
    if (still.matches) lock.demo(2);
    else if (document.hidden) document.addEventListener('visibilitychange', arrive, { once: true });   // opened in a background tab: wait to be looked at
    else arrive();

    $('#use-key').addEventListener('click', () => {
      scrollTo({ top: 0, behavior: still.matches ? 'auto' : 'smooth' });
      const t0 = performance.now(), wait = () => (scrollY > 40 && performance.now() - t0 < 2500 ? requestAnimationFrame(wait) : lock.useKey());
      wait();
    });
  }

  /* ---- about: the bio as the bytes it is made of, plus a few that aren't ---- */
  const bio = $('#bio'), dump = $('#dump');
  if (bio && dump) {
    const text = bio.textContent.trim(), enc = new TextEncoder(), owner = [];   // owner[byte] is the word it belongs to
    const words = [];
    bio.textContent = '';
    text.split(/(\s+)/).forEach((part) => {
      const n = enc.encode(part).length;
      if (/\S/.test(part)) { const w = el('span', 'w', part); w.dataset.from = owner.length; w.dataset.to = owner.length + n; words.push(w); bio.append(w); for (let i = 0; i < n; i++) owner.push(w); }
      else { bio.append(part); for (let i = 0; i < n; i++) owner.push(null); }
    });
    const bytes = [...enc.encode(text)];
    const cells = [];
    let wide = 0;
    const build = () => {
      const per = innerWidth < 640 ? 8 : 16;
      if (per === wide) return;
      wide = per; cells.length = 0; dump.textContent = '';
      const all = [...bytes];
      while (all.length % per) all.push(0);
      all.push(...enc.encode('synt{ernq_gur_olgrf}'));
      const real = all.length;
      while (all.length % per) all.push(0);
      for (let r = 0; r < all.length; r += per) {
        const line = el('div'), hex = el('span', 'hex'), chars = el('span', 'chars');
        line.append(el('span', 'off', r.toString(16).padStart(per === 8 ? 4 : 8, '0')), hex, chars);
        for (let i = r; i < r + per; i++) {
          const b = all[i], pad = (i >= bytes.length && b === 0) || i >= real;
          const h = el('i', pad ? 'pad' : '', b.toString(16).padStart(2, '0')), c = el('i', pad ? 'pad' : '', b >= 32 && b < 127 ? String.fromCharCode(b) : '.');
          h.dataset.b = c.dataset.b = i; hex.append(h); chars.append(c); cells[i] = [h, c];
        }
        dump.append(line);
      }
    };
    const flash = (nodes) => { nodes.forEach((n) => n && n.classList.add('lit')); requestAnimationFrame(() => requestAnimationFrame(() => nodes.forEach((n) => n && n !== held && n.classList.remove('lit')))); };
    let held = null;
    dump.addEventListener('pointermove', (e) => {
      const t = e.target.closest('[data-b]');
      if (!t || t === held) return;
      held = null; const i = +t.dataset.b;
      flash([...cells[i], owner[i]]);
    });
    bio.addEventListener('pointerover', (e) => {
      const w = e.target.closest('.w');
      if (w) flash(cells.slice(+w.dataset.from, +w.dataset.to).flat());
    });
    build(); addEventListener('resize', build);
  }

  /* ---- skills: a key cut to the lock's code, lined up with the list under it ---- */
  const key = $('.key'), keyArt = $('.key-art');
  if (key && lock) {
    const cuts = $$('.cut', key), { mk, fillet, poly, open } = HL;
    let parts = null;
    const draw = () => {
      const box = key.getBoundingClientRect(), upright = matchMedia('(max-width: 60rem)').matches;
      if (!box.width) return;
      keyArt.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
      keyArt.replaceChildren();
      const at = cuts.map((c) => { const b = c.getBoundingClientRect(); return upright ? b.top - box.top + 16 : b.left - box.left + Math.min(64, b.width / 2); });
      /* t runs from the bow to the tip, w from the spine to the cut edge */
      const spine = upright ? 14 : 58, blade = upright ? 62 : 118, step = upright ? 8.5 : 15, least = upright ? 6 : 10, flat = upright ? 8 : 20;
      const from = upright ? 128 : 206, to = upright ? box.height : box.width - 8;
      const xy = (t, w) => (upright ? [spine + w, t] : [t, spine + w]);
      const low = lock.CODE.map((n) => blade - least - (5 - n) * step);
      const shape = [], round = [], put = (t, w, r) => { shape.push(xy(t, w)); round.push(r); };
      put(from - 16, 0, 3); put(to - blade * 0.5, 0, 8); put(to, blade * 0.46, 10); put(Math.max(to - blade * 0.34, at[4] + flat + blade - low[4] + (upright ? 8 : 14)), blade, 4);
      const edges = [];
      for (let i = 4; i >= 0; i--) {
        const d = blade - low[i];
        put(at[i] + flat + d, blade, 3); put(at[i] + flat, low[i], 4); put(at[i] - flat, low[i], 4); put(at[i] - flat - d, blade, 3);
        edges[i] = [xy(at[i] - flat - d, blade), xy(at[i] - flat, low[i]), xy(at[i] + flat, low[i]), xy(at[i] + flat + d, blade)];
      }
      put(from - 16, blade, 3);
      const mid = blade * 0.5, big = upright ? 58 : 100, c = xy(from - 16 - big * 0.86, mid);
      const bow = Array.from({ length: 6 }, (_, i) => { const a = (i + (upright ? 0.5 : 0)) * Math.PI / 3; return [c[0] + big * Math.cos(a), c[1] + big * Math.sin(a)]; });
      const eye = (upright ? [c[0], c[1] - big * 0.36] : [c[0] - big * 0.36, c[1]]);
      const collar = [xy(from - 26, -12), xy(from + 2, -12), xy(from + 2, blade + 12), xy(from - 26, blade + 12)];
      const all = [[bow, Array(6).fill(big * 0.34)], [shape, round], [collar, [5, 5, 5, 5]]];
      const thick = upright ? [5, 6] : [7, 10];
      all.forEach(([p, r]) => mk('path', { class: 'under', d: poly(fillet(p.map((q) => [q[0] + thick[0], q[1] + thick[1]]), r, 6)) }, keyArt));
      all.forEach(([p, r]) => mk('path', { d: poly(fillet(p, r, 6)) }, keyArt));
      mk('path', { class: 'under', d: poly(HL.circ(big * 0.2, 40).map((q) => [eye[0] + q.u, eye[1] + q.v])) }, keyArt);
      [0.2, 0.31].forEach((f) => mk('path', { class: 'lo', d: open([xy(from + 14, blade * f), xy(to - blade * 0.42, blade * f)]) }, keyArt));
      parts = cuts.map((cut, i) => {
        const line = upright ? [xy(at[i], low[i] + 8), xy(at[i], blade + 32)] : [xy(at[i], low[i] + 10), [at[i], cut.getBoundingClientRect().top - box.top - 14]];
        return [mk('path', { class: 'edge', d: open(fillet([...edges[i]].concat([edges[i][3]]), [0, 4, 4, 0, 0], 5).slice(6, 18)) }, keyArt), mk('path', { class: 'lead-line', d: open(line) }, keyArt)];
      });
    };
    cuts.forEach((cut, i) => {
      cut.addEventListener('pointerenter', () => parts && parts[i].forEach((p) => p.classList.add('is-lit')));
      cut.addEventListener('pointerleave', () => parts && parts[i].forEach((p) => p.classList.remove('is-lit')));
    });
    new ResizeObserver(draw).observe(key);
    draw(); document.fonts?.ready.then(draw);
  }

  /* ---- projects: what each one looks like when it runs ---- */
  const rows = $$('.made-row'), out = $('.readout');
  if (out) {
    const cmd = $('.readout-cmd'), res = $('.readout-out');
    $$('.made-cmd').forEach((c) => command(c, c.textContent));
    const show = (row) => {
      rows.forEach((r) => r.classList.toggle('is-on', r === row));
      command(cmd, $('.made-cmd', row)?.textContent || '');
      res.textContent = $('.made-out', row).textContent;
      $('.readout-foot').textContent = $('a', row) ? 'Click the name to open it on GitHub' : '';
    };
    rows.forEach((row) => { row.addEventListener('pointerenter', () => show(row)); row.addEventListener('focusin', () => show(row)); });
    show(rows[0]);
  }

  /* ---- certifications: keys that press ---- */
  $$('.keycap').forEach((k) => k.addEventListener('click', () => { k.classList.add('is-down'); setTimeout(() => k.classList.remove('is-down'), 90); }));

  /* ---- contact ---- */
  const copy = $('#copy');
  copy?.addEventListener('click', async () => {
    const was = 'Copy the address';
    try { await navigator.clipboard.writeText(copy.dataset.copy); copy.textContent = 'Copied'; } catch { copy.textContent = 'Couldn’t copy it'; }
    setTimeout(() => { copy.textContent = was; }, 1800);
  });

  /* ---- where you are ---- */
  const links = new Map($$('.places a').map((a) => [a.hash.slice(1), a])), places = [...links.keys()].map((id) => document.getElementById(id));
  const here = () => {
    const line = Math.min(innerHeight * 0.3, 320), atEnd = scrollY + innerHeight > document.documentElement.scrollHeight - 2;
    const now = atEnd ? places.at(-1) : places.findLast((s) => s.getBoundingClientRect().top <= line);
    links.forEach((a, id) => (now?.id === id ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current')));
  };
  addEventListener('scroll', here, { passive: true }); addEventListener('resize', here); here();
})();

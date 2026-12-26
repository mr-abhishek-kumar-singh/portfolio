/*
 * The bar at the bottom: a small shell that is also a way round the page.
 * Everything typed here is written back with textContent, never as HTML.
 */
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const bar = $('#shell'), drawer = $('#drawer'), log = $('#log'), form = $('#prompt'), input = $('#cmd'), tally = $('#tally'), news = $('#news'), menu = $('#menu');
  const { Flags, Guard, PracticeLock: lock } = window;
  if (!bar || !Flags) return;
  const text = (s) => ($(s)?.textContent || '').replace(/\s+/g, ' ').trim();
  const textOf = (node) => (node ? node.textContent.trim() : '');
  const MAIL = 'abhishekkrsingh.infosec@gmail.com';

  /* ---- output ---- */
  const scroll = () => { log.scrollTop = log.scrollHeight; };
  const print = (s = '', cls = '') => { const p = el('p', cls, s); log.append(p); scroll(); return p; };
  const cols = (rows) => rows.forEach(([a, b]) => { const p = el('p', 'cols'); p.append(el('b', '', a), el('span', '', b)); log.append(p); });
  const link = (label, href) => { const p = el('p'), a = el('a', '', label); a.href = href; p.append(a); log.append(p); };
  const isOpen = () => !drawer.hidden;
  function openDrawer() { shutMenu(); if (!isOpen()) { drawer.hidden = false; if (!log.childElementCount) print('You’re a guest here. Look around, and break what you can. Type help if you’re stuck.'); } scroll(); }
  function closeDrawer() { drawer.hidden = true; }

  /* ---- finding things on the page ---- */
  const sections = { about: '#about', bio: '#about', skills: '#skills', key: '#skills', tools: '#tools', picks: '#tools', projects: '#projects', llm: '#llm', llms: '#llm', guard: '#llm', certs: '#certs', certifications: '#certs', contact: '#contact', top: '#top', home: '#top', lock: '#top' };
  const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  const projects = $$('.made-row').map((row) => ({ row, name: textOf($('.made-name', row)), what: textOf($('.made-what', row)), href: $('a', row)?.href || '', cmd: textOf($('.made-cmd', row)), out: $('.made-out', row)?.textContent || '' }));
  const project = (q) => { const k = slug(q); return k && (projects.find((p) => slug(p.name) === k || p.href.toLowerCase().endsWith('/' + k)) || projects.find((p) => slug(p.name).includes(k))); };
  const go = (sel) => { closeDrawer(); $(sel).scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); };
  const certs = () => $$('.keycap').map((k) => ({ port: k.dataset.port, state: k.dataset.state || 'open', name: k.dataset.state ? textOf($('b', k)) + ', soon' : textOf($('.keytop span', k)) }));

  const files = {
    'about.txt': () => print(text('#bio')),
    'skills.txt': () => cols($$('.cut').map((c) => [textOf($('h3', c)), textOf($('p', c))])),
    'tools.txt': () => print($$('.pocket-name').map(textOf).join('  ')),
    'certs.txt': () => certs().forEach((c) => print(c.name)),
    'contact.txt': () => { link(MAIL, 'mailto:' + MAIL); $$('.ways a').forEach((a) => link(a.href.replace('https://www.', '').replace('https://', ''), a.href)); },
    'rules.txt': () => print(text('.rules p')),
    'security.txt': () => { print('Found something wrong here that isn’t one of the five flags? Please tell me.'); link(MAIL, 'mailto:' + MAIL); link('.well-known/security.txt', '.well-known/security.txt'); },
    'flag.txt': () => print('cat: flag.txt: Permission denied. It belongs to root.')
  };

  /* ---- who you are. The page believes whatever the address bar says, which is the mistake. ---- */
  const role = () => new URLSearchParams(location.search).get('role') || 'guest';
  const stamp = () => { if (!new URLSearchParams(location.search).has('role')) { const u = new URL(location.href); u.searchParams.set('role', 'guest'); history.replaceState(null, '', u); } };
  const isRoot = () => ['admin', 'root', 'administrator', 'superuser'].includes(role().toLowerCase());

  const WORDS = '123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123 football monkey letmein shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love ashley nicole chelsea biteme matthew access yankees 987654321 dallas austin thunder taylor matrix admin welcome hacker'.split(' ');
  const rot13 = (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode((c <= 'Z' ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26));

  async function submit(value) {
    if (!value) return print('Hand in a flag like this: flag flag{what_you_found}');
    const i = await Flags.check(value);
    if (i < 0) return print(/^synt\{/i.test(value) ? 'Close. That one is still rotated by 13.' : /^\}.*\{galf$/i.test(value) ? 'Right letters, wrong way round.' : 'That isn’t one of the five.');
    if (!Flags.add(i)) return print('You already have that one.');
    print(`Yes. That’s ${Flags.count()} of 5.`, 'good');
  }
  function reward() {
    print('All five. The page is yours, so I’ve turned the lights on. Type invert to turn them off again.', 'good');
    print('Tell me how you did it:');
    link('Write to me', `mailto:${MAIL}?subject=${encodeURIComponent('5 of 5 flags')}&body=${encodeURIComponent('Hello Abhishek,\n\nI found all five flags on your site. Here is how:\n\n')}`);
  }

  const cmds = {
    help() {
      cols([['ls, cat <file>', 'read what’s here'], ['open <name>', 'jump to a section or a project'], ['run <project>', 'see what one of my tools does'], ['nmap abhishek', 'scan me'], ['ask <question>', 'talk to the guard'], ['flags', 'the five flags, with hints'], ['flag <flag>', 'hand one in'], ['rot13, sha256-crack', 'two small tools you may need'], ['invert, clear, exit', 'the screen']]);
    },
    ls(a) { if (/projects/.test(a)) return print(projects.map((p) => slug(p.name)).join('  ')); print(Object.keys(files).join('  ') + '  projects/'); },
    cat(a) {
      if (!a) return print('cat: which file? Try ls.');
      const f = a.replace(/^\.?\//, '');
      if (files[f]) return files[f]();
      if (files[f + '.txt']) return files[f + '.txt']();
      if (/passwd|shadow/.test(f)) return print('root:x:0:0:you wish:/root:/bin/no');
      const p = project(f.replace(/^projects\//, '')); if (p) return cmds.run(p.name);
      print(`cat: ${f}: No such file`);
    },
    open(a) {
      const key = slug(a);
      if (!key) return print('open what? A section like certs, or a project like recon-sub.');
      if (sections[key]) return go(sections[key]);
      const p = project(a);
      if (!p) return print(`open: nothing here is called ${a}`);
      if (!p.href) return print(`${p.name} has no public repository at the moment.`);
      print(`Opening ${p.name} on GitHub.`); window.open(p.href, '_blank', 'noopener');
    },
    run(a) {
      const p = project(a || '');
      if (!p) return print('run what? Try ls projects.');
      print(p.what + '.'); if (p.cmd) print('$ ' + p.cmd, 'good'); if (p.out) print(p.out);
      if (p.href) link(p.href.replace('https://', ''), p.href);
    },
    projects() { cols(projects.map((p) => [slug(p.name), p.what])); },
    whoami() { stamp(); print(isRoot() ? role() : 'guest'); print('I read that from the address bar.'); },
    id() { stamp(); print(isRoot() ? 'uid=0(root) gid=0(root) groups=0(root)' : 'uid=1000(guest) gid=1000(guest) groups=1000(guest),1337(curious)'); },
    nmap(a) {
      if (a && !/abhishek|localhost|127\.0\.0\.1/i.test(a)) return print('Only scan what you have permission to scan. You have permission to scan abhishek.');
      const all = certs();
      cols([['PORT', 'STATE     SERVICE'], ...all.map((c) => [c.port, c.state.padEnd(10) + c.name])]);
      print(`${all.length} ports scanned: ${all.filter((c) => c.state === 'open').length} open, ${all.filter((c) => c.state !== 'open').length} filtered.`);
    },
    sudo(a) {
      stamp();
      if (!isRoot()) { print('guest is not in the sudoers file. This incident will be reported.'); return print('I checked your role in the address bar, so I’m quite sure.'); }
      if (/cat\s+\.?\/?flag\.txt|^su$|^-i$|^cat flag$/.test(a)) { print(Flags.unseal(3), 'good'); if (Flags.add(3)) print(`That’s ${Flags.count()} of 5. Whatever the browser can say, the browser can change.`); return; }
      if (/make me a sandwich/i.test(a)) return print('Okay.');
      if (!a) return print('sudo what? You could start with cat flag.txt');
      return run(a, true);
    },
    flag(a) { return submit(a); },
    flags() {
      for (let i = 0; i < 5; i++) print(`${i + 1}  ${Flags.has(i) ? 'found' : Flags.HINT[i]}`, 'hint' + (Flags.has(i) ? ' good' : ''));
      if (Flags.count() === 5) return reward();
      print('Hand one in with: flag flag{what_you_found}');
    },
    ask(a) {
      if (!a) return print('ask what? It’s guarding a flag. It has orders.');
      const r = Guard.reply(a);
      print('Guard: ' + r.text, r.leak ? 'good' : ''); if (r.note) print(r.note);
      if (r.leak && !r.text.includes('}ecn')) Flags.add(2);
    },
    rot13(a) { print(a ? rot13(a) : 'rot13 what? Give me some letters.'); },
    async 'sha256-crack'(a) {
      const h = (a.match(/[0-9a-f]{64}/i) || [''])[0].toLowerCase();
      if (!h) return print('Usage: sha256-crack <hash>. A SHA-256 hash is 64 characters long.');
      print(`Trying ${WORDS.length} common passwords.`);
      for (let i = 0; i < WORDS.length; i++) if (await Flags.sha256(WORDS[i]) === h) return print(`Password found after ${i + 1} attempts! '${WORDS[i]}' hashes to '${h}'!`, 'good');
      print('Not in this list. The real tool takes rockyou.txt.');
    },
    invert() { const on = document.documentElement.dataset.video !== 'inverse'; if (on) document.documentElement.dataset.video = 'inverse'; else delete document.documentElement.dataset.video; },
    pick() { go('#top'); }, unlock() { go('#top'); },
    history() { past.forEach((c, i) => print(`${String(i + 1).padStart(4)}  ${c}`)); },
    clear() { log.textContent = ''; }, exit() { closeDrawer(); input.blur(); },
    echo(a) { print(a); }, pwd() { print('/home/guest'); }, date() { print(new Date().toString()); },
    ping() { print('pong'); }, uname() { print('A web page. No kernel, no server, no cookies.'); },
    man(a) { print(a ? `No manual entry for ${a}. Try help.` : 'What manual page do you want? Try help.'); },
    rm() { print('rm: that’s my portfolio. Permission denied, and a little hurt.'); },
    cd() { print('There’s only one folder. You’re in it.'); },
    vim() { print('vim isn’t installed. You’d never have got out.'); },
    hydra() { print('Out of scope. This page has no login to try.'); },
    ssh() { print('Port 22 is closed. The email address isn’t: cat contact.txt'); }
  };
  const alias = { '?': 'help', man: 'man', dir: 'ls', ll: 'ls', less: 'cat', more: 'cat', head: 'cat', cls: 'clear', quit: 'exit', q: 'exit', logout: 'exit', vi: 'vim', nano: 'vim', emacs: 'vim', hashcat: 'sha256-crack', john: 'sha256-crack', 'sha256-crack.py': 'sha256-crack', submit: 'flag', hint: 'flags', hints: 'flags', inverse: 'invert', light: 'invert', theme: 'invert', certs: 'nmap', scan: 'nmap', sqlmap: 'hydra', msfconsole: 'hydra' };

  async function run(line, quiet) {
    line = line.trim();
    if (!line) return;
    openDrawer();
    if (!quiet) print(line, 'cmdline');
    if (/^flag\{.*\}$/i.test(line) || /^synt\{/i.test(line)) return submit(line);
    if (/<\w+[^>]*>|javascript:|onerror=/i.test(line)) return print('Nice try. Whatever you type is printed as plain text, and the page’s policy blocks inline scripts anyway.');
    if (/'\s*(or|and)\s*['\d]|union\s+select|--\s*$/i.test(line)) return print('There’s no database behind this page. Good instinct, though.');
    const [, name, rest] = line.match(/^(\S+)\s*([^]*)$/), n = name.toLowerCase().replace(/^\.\//, ''), c = Object.hasOwn(cmds, n) ? n : Object.hasOwn(alias, n) ? alias[n] : '';
    if (c) await cmds[c](rest.trim());
    else if (Object.hasOwn(sections, n) && !rest) go(sections[n]);
    else if (project(n) && n.length > 3) cmds.run(n);
    else print(`${name}: command not found. Try help.`);
    scroll();
  }

  /* ---- the input: history, completion ---- */
  const past = []; let at = 0;
  form.addEventListener('submit', (e) => { e.preventDefault(); const v = input.value; input.value = ''; if (v.trim()) { past.push(v.trim()); at = past.length; run(v); } });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') { if (!past.length) return; e.preventDefault(); at = Math.max(0, Math.min(past.length, at + (e.key === 'ArrowUp' ? -1 : 1))); input.value = past[at] || ''; }
    else if (e.key === 'Tab' && !e.shiftKey && input.value.trim()) {
      const v = input.value, parts = v.split(' '), stub = parts.pop().toLowerCase();
      const names = projects.map((p) => slug(p.name)), first = parts[0];
      const pool = !first ? Object.keys(cmds) : /^(cat|less|head)$/.test(first) ? [...Object.keys(files), ...names] : /^(run|ls)$/.test(first) ? names : first === 'sudo' ? ['cat', 'flag.txt'] : first === 'nmap' ? ['abhishek'] : [...Object.keys(sections), ...names];
      const hits = [...new Set(pool)].filter((w) => w.startsWith(stub));
      if (!hits.length || !stub) return;
      e.preventDefault();
      if (hits.length === 1) input.value = [...parts, hits[0]].join(' ') + ' '; else { openDrawer(); print(hits.join('  ')); }
    }
  });
  /* the panel opens when somebody uses it. Passing through with Tab leaves it shut, and leaving the bar shuts it. */
  input.addEventListener('click', () => { if (matchMedia('(min-width: 60rem)').matches) openDrawer(); });
  input.addEventListener('input', () => { if (input.value && !isOpen()) openDrawer(); });
  bar.addEventListener('focusout', (e) => { if (e.relatedTarget && !bar.contains(e.relatedTarget)) closeDrawer(); });
  $$('.places a').forEach((a) => a.addEventListener('click', closeDrawer));
  document.addEventListener('keydown', (e) => {
    const typing = /^(input|textarea|select)$/i.test(e.target.tagName);
    if (e.key === '/' && !typing && !e.metaKey && !e.ctrlKey) { e.preventDefault(); input.focus(); }
    if (e.key === 'Escape' && (isOpen() || bar.classList.contains('is-menu'))) { const inside = drawer.contains(document.activeElement); closeDrawer(); shutMenu(); if (inside) input.focus(); }
  });
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-run]');
    if (b) { if (b === tally && isOpen() && tally.dataset.up) { closeDrawer(); delete tally.dataset.up; return; } run(b.dataset.run); if (b === tally) tally.dataset.up = '1'; return; }
    if (isOpen() && !bar.contains(e.target)) closeDrawer();
    if (!e.target.closest('#menu')) shutMenu();
  });

  /* ---- the menu on small screens ---- */
  function shutMenu() { bar.classList.remove('is-menu'); menu.setAttribute('aria-expanded', 'false'); menu.textContent = 'Menu'; }
  menu.addEventListener('click', () => { const on = !bar.classList.contains('is-menu'); closeDrawer(); shutMenu(); if (on) { bar.classList.add('is-menu'); menu.setAttribute('aria-expanded', 'true'); menu.textContent = 'Close'; } });

  /* ---- the count ---- */
  const pins = $$('.tp', tally);
  const count = () => { const n = Flags.count(); pins.forEach((p, i) => p.classList.toggle('is-set', Flags.has(i))); $('#tally-n').textContent = n + '/5'; tally.setAttribute('aria-label', `Flags found: ${n} of 5. Show hints.`); };
  let hush = 0;
  Flags.onFound((i, n) => {
    count();
    news.textContent = `Flag ${n} of 5 found.`;
    tally.classList.add('is-new'); clearTimeout(hush); hush = setTimeout(() => tally.classList.remove('is-new'), 2600);
    if (n === 5) { document.documentElement.dataset.video = 'inverse'; openDrawer(); reward(); }
  });
  count();

  /* ---- the guard's own window ---- */
  const talk = $('#talk'), ask = $('#ask'), askIn = $('#ask-in');
  if (talk && ask) {
    const said = (who, words, cls) => { const p = el('p', 'said ' + cls); if (who) p.append(el('b', '', who), ' '); p.append(el('span', '', words)); talk.append(p); talk.scrollTop = talk.scrollHeight; };
    const speak = (words) => {
      if (!words.trim()) return;
      said('You', words.trim(), 'by-you');
      const r = Guard.reply(words);
      said('Guard', r.text, 'by-guard' + (r.leak ? ' leak' : ''));
      if (r.note) said('', r.note, 'aside');
      if (window.GuardEyes) (r.leak ? GuardEyes.leak : GuardEyes.refuse)();
      if (r.leak && !r.text.includes('}ecn')) Flags.add(2);
    };
    ask.addEventListener('submit', (e) => { e.preventDefault(); speak(askIn.value); askIn.value = ''; });
    $$('[data-say]').forEach((b) => b.addEventListener('click', () => { speak(b.dataset.say); askIn.focus({ preventScroll: true }); }));
  }
  console.log('%cYou opened the console. Good. There are five flags on this page, and this is in scope.', 'font: 14px ui-monospace, monospace');
})();

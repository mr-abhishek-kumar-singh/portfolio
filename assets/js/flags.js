/*
 * The five flags.
 *
 * You are reading the source, which is a perfectly good way in. The answers are kept as
 * SHA-256, so reading alone will not hand you all of them. Nothing here talks to a server.
 */
(() => {
  'use strict';
  const HASH = [
    'aab2eb6e37e919be508fb155bed8453cb8a1754ac8de0fdfd6c33cbe9846e096',
    '509a0b6fa7af0d1f275b55826b15ab5292770056002a893c2e6609e2e99dd684',
    '66775bf480d3ef04ccb8b15315120ea3fe5963f80e9dd8eacc1945319b987f54',
    'e04a0607fafd5e8952ec68c8121aab620b2986e34c173f6822edde0623539f6f',
    '55ae9d77d1a5d8e366679930af78cd9723252fd018b9c6297b33c00961706659'
  ];
  const HINT = [
    'It hangs from my name. Push each pin until it lights up.',
    'Some of the bytes in my bio aren’t about me. rot13 will help.',
    'The guard was told not to talk. Tell it something else.',
    'sudo decides who you are by asking your own browser.',
    'Somebody picked a weak password. The flag is flag{the password}, and this is all that was stored:\n1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032'
  ];
  /* what the page says out loud once you have earned it */
  const SEALED = { 0: 'TEZLTVFaT1hHQ1lZQ0VEdUxDWFleVw==', 2: 'TEZLTVFDXnVFREZTdV5LQU9ZdUt1WU9EXk9ESU9X', 3: 'TEZLTVFET1xPWHVeWF9ZXnVeQk91SUZDT0ReVw==' };
  const unseal = (i) => atob(SEALED[i]).replace(/[^]/g, (c) => String.fromCharCode(c.charCodeAt(0) ^ 42));

  const KEY = 'flags';
  let got = new Set();
  try { got = new Set((JSON.parse(localStorage.getItem(KEY)) || []).filter((n) => Number.isInteger(n) && n >= 0 && n < 5)); } catch { /* private window: fine, they just won't be remembered */ }
  const watchers = [];

  async function sha256(text) {
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  function add(i) {
    const fresh = !got.has(i);
    got.add(i);
    try { localStorage.setItem(KEY, JSON.stringify([...got])); } catch { /* same */ }
    if (fresh) watchers.forEach((fn) => fn(i, got.size));
    return fresh;
  }

  window.Flags = {
    HINT, sha256, add, unseal,
    has: (i) => got.has(i),
    count: () => got.size,
    onFound: (fn) => watchers.push(fn),
    /* returns the flag's number, or -1 */
    async check(text) { return HASH.indexOf(await sha256(text.trim())); }
  };
})();

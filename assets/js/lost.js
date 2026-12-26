/* Says back what was asked for, as text. Reflected, yes. Executed, no. */
(() => {
  'use strict';
  const box = document.getElementById('asked');
  let path = location.pathname;
  try { path = decodeURIComponent(path); } catch { /* a broken escape is shown as it came */ }
  const ANSWERS = [
    [/<|>|script|onerror/i, 'Your payload arrived safely. It’s printed as text, so that’s as far as it goes.'],
    [/\.git|\.env|\.htaccess|\.ds_store|backup|\.bak|\.sql|\.old/i, 'Good habit, always check. Nothing was left lying around.'],
    [/admin|login|wp-|phpmyadmin|dashboard|console/i, 'There’s no login and no admin panel. It’s a folder of files.'],
    [/\.\.|etc\/passwd|%2e/i, 'There’s nothing above this folder that belongs to me.']
  ];
  const answer = ANSWERS.find(([re]) => re.test(path) || re.test(location.search));
  const asked = document.createElement('b');
  asked.textContent = path.length > 120 ? path.slice(0, 120) + '…' : path;
  box.textContent = 'You asked for ';
  box.append(asked, '. ' + (answer ? answer[1] : 'Either the address is wrong or I moved something.'));
})();

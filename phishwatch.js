/* The running sum on the page about PhishWatch. A ticked row is in the name. No score is worked out here: names.js holds the ones the tool gave. */
(function () {
  'use strict';
  const N = window.NAMES, sheet = document.querySelector('.count');
  if (!N || !sheet) return;
  const $ = (q) => document.querySelector(q), say = (k) => sheet.dataset[k];
  let at = +sheet.dataset.at;
  // a row runs from the sum before it to the sum after it
  function row(k, from, points, note, text) {
    const li = sheet.querySelector('.' + k), bar = li.querySelector('.v'), to = Math.min(100, from + points);
    bar.setAttribute('x', from); bar.setAttribute('width', Math.max(0, to - from));
    li.querySelector('b').textContent = text || (points ? '+' + +points.toFixed(1) : '0');
    li.classList.toggle('nil', !points); if (note) li.querySelector('.why').textContent = note;
    return to;
  }
  function show() {
    const r = N.names[at], part = {}, on = (bit) => !!(at >> bit & 1), odd = on(0);
    N.parts.forEach((k, i) => { part[k] = r[4 + i]; });
    const words = N.words.filter((w, i) => on(i + 1)), phishing = words.filter((w) => w !== 'scada').length, many = words.length > 3;
    const full = $('.full'); full.textContent = '';
    for (const c of [odd ? 'd\u0430zza' : N.brand, ...words].join('-') + N.ending) if (c === '\u0430') full.append(Object.assign(document.createElement('mark'), { textContent: c })); else full.append(c);
    $('.log span').textContent = r[0];
    let sum = row('brand', 0, part.similarity);
    sum = row('false', sum, odd ? part.homograph : 0);
    const each = phishing ? Math.min(5, (part.patterns - (many ? 3 : 0)) / phishing) : 0;
    N.words.slice(0, 4).forEach((w, i) => { sum = row(w, sum, on(i + 1) ? each : 0); });
    sum = row('hyph', sum, many ? 3 : 0, many ? say('hyph') : say('few'));
    sum = row('end', sum, part.tld);
    sum = row('rand', sum, part.entropy, part.entropy ? say('rand') : say('calm'));
    sum = row('dns', sum, part.dns);
    row('scada', sum, on(5) ? r[1] - sum : 0, null, on(5) ? '× ' + r[3] : '0');
    $('.all b').textContent = r[1];
    document.querySelectorAll('.levels li').forEach((l) => l.classList.toggle('now', l.dataset.k === r[2]));
  }
  sheet.querySelectorAll('input').forEach((box) => { box.disabled = false; box.checked = !!(at >> +box.dataset.bit & 1); box.addEventListener('change', () => { at ^= 1 << +box.dataset.bit; show(); }); });
  document.documentElement.classList.add('live');
  show();
}());

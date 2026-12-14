/* Owner dashboard — runs only in the owner's browser. Customer data arrives ENCRYPTED; this page unlocks the
   owner's private key with the owner password and decrypts it here. Nothing readable is stored on any server. */
(function () {
  'use strict';
  var cfg = JSON.parse(document.getElementById('owner-cfg').textContent);
  var S = window.crypto && window.crypto.subtle;
  var $ = function (id) { return document.getElementById(id); };
  var KEY_PW = 'wmb_owner_pw_' + cfg.topic, KEY_EV = 'wmb_owner_ev_' + cfg.topic, KEY_ST = 'wmb_owner_status_' + cfg.topic;
  var priv = null, cmdKey = null, pub = null, timer = null;
  var enc = new TextEncoder(), dec = new TextDecoder();
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var unb64 = function (s) { var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; };
  var b64 = function (buf) { var a = new Uint8Array(buf), s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); };
  var load = function (k, d) { try { return JSON.parse(localStorage.getItem(k)) || d; } catch (e) { return d; } };
  var save = function (k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} };
  var digits = function (p) { return String(p || '').replace(/\D/g, ''); };
  var waNum = function (p) { var d = digits(p); return d.length === 10 ? '91' + d : d; };
  var when = function (t) { var d = new Date(t * 1000); return d.toLocaleDateString('en-IN', { day: 'numeric', month: 'short' }) + ' ' + d.toLocaleTimeString('en-IN', { hour: 'numeric', minute: '2-digit' }); };

  if (!S) {
    $('unlock-msg').textContent = 'This page needs a secure (https) link. Open the website on its https:// address (or on this PC at http://localhost).';
    $('unlock-form').querySelector('button').disabled = true;
    return;
  }

  async function unlock(pw) {
    var b = cfg.bundle;
    var base = await S.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
    var k = await S.deriveKey({ name: 'PBKDF2', salt: unb64(b.salt), iterations: b.it, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    var pt = await S.decrypt({ name: 'AES-GCM', iv: unb64(b.iv) }, k, unb64(b.ct));
    var sec = JSON.parse(dec.decode(pt));
    priv = await S.importKey('jwk', sec.priv, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    cmdKey = await S.importKey('raw', unb64(sec.cmd), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    pub = await S.importKey('jwk', cfg.pub, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  }
  async function open_(m) {
    var raw = await S.decrypt({ name: 'RSA-OAEP' }, priv, unb64(m.k));
    var aes = await S.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    return JSON.parse(dec.decode(await S.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, aes, unb64(m.d))));
  }
  async function seal(o) {
    var aes = await S.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var k = await S.encrypt({ name: 'RSA-OAEP' }, pub, await S.exportKey('raw', aes));
    var d = await S.encrypt({ name: 'AES-GCM', iv: iv }, aes, enc.encode(JSON.stringify(o)));
    return JSON.stringify({ v: 1, k: b64(k), iv: b64(iv), d: b64(d) });
  }

  async function refresh() {
    $('sync').textContent = 'Checking for new customers…';
    var evs = load(KEY_EV, {});
    try {
      var res = await fetch('https://ntfy.sh/' + cfg.topic + '/json?poll=1&since=12h', { cache: 'no-store' });
      var lines = (await res.text()).split('\n');
      for (var i = 0; i < lines.length; i++) {
        if (!lines[i].trim()) continue;
        var m; try { m = JSON.parse(lines[i]); } catch (e) { continue; }
        if (m.event !== 'message' || evs[m.id]) continue;
        var body; try { body = JSON.parse(m.message); } catch (e) { continue; }
        if (!body || body.v !== 1) continue;
        try { var ev = await open_(body); } catch (e) { continue; }
        if (!ev || !ev.t) continue;
        if (ev.t === 'cmd') ev = { t: 'cmd', text: ev.text };
        ev.time = m.time; evs[m.id] = ev;
      }
      var ids = Object.keys(evs).sort(function (a, b) { return evs[b].time - evs[a].time; });
      if (ids.length > 3000) ids.slice(3000).forEach(function (id) { delete evs[id]; });
      save(KEY_EV, evs);
      $('sync').textContent = 'Updated ' + new Date().toLocaleTimeString('en-IN', { hour: 'numeric', minute: '2-digit' }) + ' · checks every 30 seconds';
    } catch (e) { $('sync').textContent = 'No internet — showing saved data.'; }
    draw(evs);
  }

  function draw(evs) {
    var list = Object.keys(evs).map(function (id) { var e = evs[id]; e.id = id; return e; }).sort(function (a, b) { return b.time - a.time; });
    var st = load(KEY_ST, {});
    var now = Date.now() / 1000, day = new Date(); day.setHours(0, 0, 0, 0); var today = day.getTime() / 1000;
    var count = function (t, since) { return list.filter(function (e) { return e.t === t && e.time >= since; }).length; };
    $('stats').innerHTML = [['Visitors today', count('visit', today)], ['Visitors (7 days)', count('visit', now - 7 * 86400)], ['Logins today', count('login', today)], ['New bookings', list.filter(function (e) { return e.t === 'book' && !st[e.id]; }).length]]
      .map(function (x) { return '<div class="o-stat"><b>' + x[1] + '</b><span>' + x[0] + '</span></div>'; }).join('');
    var books = list.filter(function (e) { return e.t === 'book'; });
    $('bookings').innerHTML = books.length ? books.map(function (b) {
      var s = st[b.id] || '';
      var lines = [b.d && ('🗓 ' + esc(b.d)), b.pl && ('📍 ' + esc(b.pl)), b.it && ('📦 ' + esc(b.it)), b.mo && ('🔧 ' + esc(b.mo)), b.msg && ('💬 ' + esc(b.msg))].filter(Boolean).join('<br>');
      return '<article class="o-card' + (s ? ' o-' + s : '') + '"><div class="o-row"><strong>' + esc(b.n || 'No name') + '</strong><span class="o-time">' + when(b.time) + '</span></div>' +
        '<div class="o-ph">' + esc(b.ph) + '</div>' + (lines ? '<p>' + lines + '</p>' : '') +
        '<div class="o-actions"><a class="btn btn-primary" href="tel:' + esc(digits(b.ph)) + '">Call</a><a class="btn btn-ghost" target="_blank" rel="noopener" href="https://wa.me/' + esc(waNum(b.ph)) + '?text=' + encodeURIComponent('Namaste ' + (b.n || '') + ' ji, ' + cfg.name + ' se baat kar rahe hain. Aapki booking ke baare mein…') + '">WhatsApp</a>' +
        '<select data-id="' + esc(b.id) + '" aria-label="Booking status"><option value="">New</option><option value="called"' + (s === 'called' ? ' selected' : '') + '>Called</option><option value="done"' + (s === 'done' ? ' selected' : '') + '>Confirmed</option><option value="no"' + (s === 'no' ? ' selected' : '') + '>Cancelled</option></select></div></article>';
    }).join('') : '<p class="o-empty">No booking requests yet. When a customer books on the website it appears here and on your Telegram.</p>';
    var seen = {}, custs = [];
    list.forEach(function (e) { if ((e.t === 'login' || e.t === 'book' || (e.t === 'visit' && e.ph)) && e.ph && !seen[digits(e.ph)]) { seen[digits(e.ph)] = 1; custs.push(e); } });
    $('customers').innerHTML = custs.length ? '<table class="o-table"><thead><tr><th>Name</th><th>Mobile</th><th>Last seen</th></tr></thead><tbody>' + custs.map(function (c) { return '<tr><td>' + esc(c.n) + '</td><td><a href="tel:' + esc(digits(c.ph)) + '">' + esc(c.ph) + '</a></td><td>' + when(c.time) + '</td></tr>'; }).join('') + '</tbody></table>' : '<p class="o-empty">No customers have logged in yet.</p>';
    var visits = list.filter(function (e) { return e.t === 'visit'; }).slice(0, 40);
    $('visits').innerHTML = visits.length ? '<ul class="o-list">' + visits.map(function (v) { return '<li><span>' + when(v.time) + '</span> ' + esc(v.p || 'home') + (v.m ? ' · 📱 phone' : ' · 💻 computer') + (v.r ? ' · from ' + esc(v.r) : '') + (v.n ? ' · <b>' + esc(v.n) + '</b>' : '') + '</li>'; }).join('') + '</ul>' : '<p class="o-empty">No visits recorded yet.</p>';
    var cmds = list.filter(function (e) { return e.t === 'cmd'; }).slice(0, 10);
    $('cmd-log').innerHTML = cmds.map(function (c) { return '<li><span>' + when(c.time) + '</span> ' + esc(c.text) + '</li>'; }).join('');
    $('bookings').querySelectorAll('select').forEach(function (sel) { sel.addEventListener('change', function () { var s2 = load(KEY_ST, {}); s2[sel.getAttribute('data-id')] = sel.value; save(KEY_ST, s2); draw(load(KEY_EV, {})); }); });
  }

  function csv(rows) { return rows.map(function (r) { return r.map(function (v) { return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; }).join(','); }).join('\r\n'); }
  function download() {
    var evs = load(KEY_EV, {}), st = load(KEY_ST, {});
    var rows = [['Type', 'Date', 'Name', 'Mobile', 'Event date', 'Place', 'Items', 'Service', 'Message', 'Status']];
    Object.keys(evs).map(function (id) { var e = evs[id]; e.id = id; return e; }).filter(function (e) { return e.t === 'book' || e.t === 'login'; }).sort(function (a, b) { return b.time - a.time; })
      .forEach(function (e) { rows.push([e.t === 'book' ? 'Booking' : 'Login', new Date(e.time * 1000).toLocaleString('en-IN'), e.n, e.ph, e.d, e.pl, e.it, e.mo, e.msg, st[e.id] || '']); });
    var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['﻿' + csv(rows)], { type: 'text/csv' })); a.download = 'customers.csv'; a.click();
  }

  async function sendChange(e) {
    e.preventDefault();
    var t = $('cmd-text').value.trim(), out = $('cmd-status');
    if (t.length < 4) { out.textContent = 'Please write what should change.'; return; }
    out.textContent = 'Sending…';
    try {
      var ts = Date.now();
      var sig = b64(await S.sign('HMAC', cmdKey, enc.encode(ts + '\n' + t)));
      var r = await fetch('https://ntfy.sh/' + cfg.topic, { method: 'POST', body: await seal({ t: 'cmd', text: t.slice(0, 1500), ts: ts, sig: sig }) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      $('cmd-text').value = '';
      out.innerHTML = '<span class="ok">Sent ✓ Your bot will make this change and message you on Telegram. Keep the bot running on your PC.</span>';
    } catch (err) { out.textContent = 'Could not send (' + err.message + '). Check internet and try again.'; }
  }

  function showDash() {
    $('lock').hidden = true; $('dash').hidden = false;
    draw(load(KEY_EV, {})); refresh();
    timer = setInterval(refresh, 30000);
  }

  $('unlock-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var pw = $('pw').value.trim().toUpperCase();
    $('unlock-msg').textContent = 'Unlocking…';
    try { await unlock(pw); } catch (err) { $('unlock-msg').textContent = 'Wrong password. The password was sent to you on Telegram (send /owner to the bot to see it again).'; return; }
    if ($('remember').checked) { try { localStorage.setItem(KEY_PW, pw); } catch (e2) {} }
    showDash();
  });
  $('lock-btn').addEventListener('click', function () { try { localStorage.removeItem(KEY_PW); } catch (e) {} clearInterval(timer); location.reload(); });
  $('csv-btn').addEventListener('click', download);
  $('refresh-btn').addEventListener('click', refresh);
  $('cmd-form').addEventListener('submit', sendChange);

  var saved = null; try { saved = localStorage.getItem(KEY_PW); } catch (e) {}
  if (saved) unlock(saved).then(showDash, function () { try { localStorage.removeItem(KEY_PW); } catch (e) {} });
})();

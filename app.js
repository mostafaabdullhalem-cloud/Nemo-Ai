/* Nemo AI web dashboard (also the Windows desktop shell and the Android web app). No inline handlers: CSP-safe. */
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const S = { token: sessionStorage.getItem('nemoToken'), me: null, page: 'dashboard', lang: localStorage.getItem('nemoLang') || 'en', chat: [], map: null, timers: [], incidents: [], live: false };
  const t = k => (I18N[S.lang] && I18N[S.lang][k]) || I18N.en[k] || k;
  const can = p => !!S.me && (S.me.role === 'super_admin' || S.me.perms.includes(p));
  const fmt = ts => { try { return new Date(ts).toLocaleString(S.lang === 'ar' ? 'ar-EG' : 'en-GB', { hour12: false }); } catch (e) { return ts; } };
  const num = (v, d = 0) => (v === null || v === undefined ? '—' : Number(v).toFixed(d));

  async function api(path, opts = {}) {
    const h = { 'Content-Type': 'application/json' };
    if (S.token) h.Authorization = 'Bearer ' + S.token;
    const r = await fetch('/api' + path, { method: opts.method || 'GET', headers: h, body: opts.body ? JSON.stringify(opts.body) : undefined });
    let j = null; try { j = await r.json(); } catch (e) { /* non-JSON */ }
    if (r.status === 401 && S.token && path !== '/auth/login') { logout(true); throw new Error('Session expired'); }
    if (!r.ok) throw new Error((j && j.error) || ('HTTP ' + r.status));
    return j;
  }
  function toast(msg, kind = 'info') {
    const el = document.createElement('div'); el.className = 'toast ' + kind; el.textContent = msg;
    $('#toasts').appendChild(el); setTimeout(() => el.remove(), kind === 'error' ? 7000 : 4500);
  }
  const fail = e => toast(e.message || String(e), 'error');
  const badge = (txt, cls) => `<span class="badge ${cls}">${esc(txt)}</span>`;
  const stBadge = s => badge(t('st_' + s) === 'st_' + s ? s : t('st_' + s), 'st-' + s);
  const riskBadge = r => badge(t('risk_' + r), 'risk-' + r);

  // ---------- auth / shell ----------
  function setDir() { document.documentElement.lang = S.lang; document.documentElement.dir = S.lang === 'ar' ? 'rtl' : 'ltr'; }
  function showLogin(msg) {
    setDir();
    $('#app').innerHTML = `<div class="login"><form class="card" data-form="login"><div class="brand big">🐠 ${t('app')}</div><p class="muted">${t('tagline')}</p>
      <label>${t('username')}<input name="username" autocomplete="username" autofocus required></label>
      <label>${t('password')}<input name="password" type="password" autocomplete="current-password" required></label>
      <button class="primary" type="submit">${t('login')}</button><div class="err" id="loginErr">${esc(msg || '')}</div>
      <button type="button" class="link" data-act="lang">${S.lang === 'ar' ? 'English' : 'العربية'}</button></form></div><div id="toasts"></div>`;
  }
  async function boot() {
    setDir();
    if (!S.token) return showLogin();
    try { S.me = await api('/auth/me'); } catch (e) { return showLogin(); }
    shell(); startStream(); loadIncidents(); route((location.hash || '#dashboard').slice(1));
  }
  function logout(silent) {
    if (S.token && !silent) api('/auth/logout', { method: 'POST' }).catch(() => {});
    S.token = null; S.me = null; sessionStorage.removeItem('nemoToken'); if (S.abort) S.abort.abort(); S.live = false; showLogin(silent ? t('error') + ': session expired' : '');
  }
  function navItems() {
    const base = ['dashboard', 'map', 'devices', 'ai', 'automation', 'monitoring', 'security', 'incidents', 'logs', 'settings'];
    const out = base.filter(p => p !== 'logs' || can('audit'));
    return out;
  }
  const ICON = { dashboard: '▦', map: '◎', devices: '🖧', ai: '✦', automation: '⚙', monitoring: '📈', security: '🛡', incidents: '⚠', logs: '☰', settings: '⚑' };
  function shell() {
    setDir();
    $('#app').innerHTML = `<aside class="side" id="side"><div class="brand">🐠 ${t('app')}</div><nav>${navItems().map(p => `<button data-act="nav" data-page="${p}"><span class="ic">${ICON[p]}</span>${t('nav_' + p)}</button>`).join('')}</nav>
      <div class="side-foot muted">v3.1 · ${esc(S.me.username)} (${esc(S.me.role)})</div></aside>
      <div class="main"><header class="top"><button class="menu" data-act="menu" aria-label="menu">☰</button><div class="title" id="pageTitle"></div>
      <span class="live ${S.live ? 'on' : ''}" id="liveDot" title="${t('live')}">● ${t('live')}</span>
      <button class="ghost" data-act="notify" title="${t('notify_enable')}">🔔</button><button class="ghost" data-act="lang">${S.lang === 'ar' ? 'EN' : 'ع'}</button>
      <button class="ghost" data-act="logout">${t('logout')}</button></header><div id="banner"></div><main id="view"></main></div><div id="toasts"></div>`;
    renderBanner();
  }
  function setLive(on) { S.live = on; const d = $('#liveDot'); if (d) { d.classList.toggle('on', on); d.lastChild.textContent = ' ' + (on ? t('live') : t('offline')); } }

  // ---------- routing ----------
  const pages = {};
  async function route(p) {
    if (!pages[p] || !navItems().includes(p)) p = 'dashboard';
    S.timers.forEach(clearInterval); S.timers = []; if (S.map) { S.map.stop(); S.map = null; }
    S.page = p; location.hash = p; $('#side') && $('#side').classList.remove('open');
    $$('#side nav button').forEach(b => b.classList.toggle('active', b.dataset.page === p));
    $('#pageTitle').textContent = t('nav_' + p);
    const v = $('#view'); v.innerHTML = '<div class="muted pad">…</div>';
    try { await pages[p](v); } catch (e) { v.innerHTML = `<div class="card err">${esc(e.message)}</div>`; }
  }
  let refreshT = null;
  function refreshSoon() { clearTimeout(refreshT); refreshT = setTimeout(() => { if (['dashboard', 'devices', 'automation', 'monitoring', 'security', 'incidents', 'logs'].includes(S.page) && !document.activeElement.matches('input,textarea,select')) pages[S.page]($('#view')).catch(() => {}); if (S.page === 'map' && S.reloadMap) S.reloadMap(); }, 700); }

  // ---------- live stream ----------
  async function startStream() {
    if (S.abort) S.abort.abort(); S.abort = new AbortController();
    try {
      const r = await fetch('/api/stream', { headers: { Authorization: 'Bearer ' + S.token }, signal: S.abort.signal });
      if (!r.ok) throw new Error('stream'); setLive(true);
      const rd = r.body.getReader(), dec = new TextDecoder(); let buf = '';
      for (;;) {
        const { value, done } = await rd.read(); if (done) break; buf += dec.decode(value, { stream: true });
        let i; while ((i = buf.indexOf('\n\n')) >= 0) { const chunk = buf.slice(0, i); buf = buf.slice(i + 2); const line = chunk.split('\n').find(l => l.startsWith('data: ')); if (line) { try { onEvent(JSON.parse(line.slice(6))); } catch (e) { /* ignore bad frame */ } } }
      }
    } catch (e) { /* fallthrough */ }
    setLive(false); if (S.token) setTimeout(startStream, 3000);
  }
  function onEvent(m) {
    if (m.type === 'incident') { toast(`${t('incident_banner')}: ${m.data.title}`, 'error'); notify(`${t('incident_banner')}: ${m.data.title}`); loadIncidents(); }
    else if (m.type === 'device_arrived') toast(`${t('new_device_on_port')}: ${m.data.hostname} · ${m.data.switch} ${m.data.port}`, m.data.new ? 'warn' : 'info');
    else if (m.type === 'alert') toast(`${m.data.severity.toUpperCase()}: ${m.data.title}`, m.data.severity === 'critical' ? 'error' : 'warn');
    else if (m.type === 'incident_updated') loadIncidents();
    refreshSoon();
  }
  function notify(msg) { try { if ('Notification' in window && Notification.permission === 'granted') new Notification('Nemo AI', { body: msg }); } catch (e) { /* ignore */ } }

  // ---------- incident banner (always visible) ----------
  async function loadIncidents() { try { S.incidents = await api('/incidents'); renderBanner(); if (S.page === 'incidents') refreshSoon(); } catch (e) { /* ignore */ } }
  function remaining(deadline) { return Math.max(0, Math.round((new Date(deadline) - Date.now()) / 1000)); }
  function incActions(i) {
    if (i.status !== 'open' || !can('incidents')) return '';
    return `<button class="primary sm" data-act="inc-handle" data-id="${esc(i.id)}">${t('handle')}</button><button class="sm" data-act="inc-ignore" data-id="${esc(i.id)}">${t('ignore')}</button>`;
  }
  function renderBanner() {
    const el = $('#banner'); if (!el) return;
    const open = S.incidents.filter(i => i.status === 'open');
    el.innerHTML = open.map(i => `<div class="alert-banner sev-${i.severity}"><div><b>⚠ ${t('incident_banner')}: ${esc(i.title)}</b> ${badge(i.severity, 'sev-' + i.severity)}
      <div class="muted">${esc(i.proposed_action ? i.proposed_action.description : t('no_action'))}</div></div>
      <div class="cd">${t('time_left')}: <b data-deadline="${esc(i.deadline)}">${remaining(i.deadline)}</b>s</div><div class="acts">${incActions(i)}</div></div>`).join('');
  }
  setInterval(() => {
    $$('[data-deadline]').forEach(el => { const r = remaining(el.dataset.deadline); el.textContent = r; if (r === 0 && !el.dataset.done) { el.dataset.done = 1; el.parentElement.innerHTML = `<b>${t('expired')}</b>`; setTimeout(loadIncidents, 2500); } });
  }, 1000);
  setInterval(() => { if (S.token) loadIncidents(); }, 20000);

  // ---------- shared renderers ----------
  function verifTable(v) {
    if (!v || !v.length) return '';
    return `<table class="mini"><tbody>${v.map(c => `<tr class="${c.ok ? 'ok' : 'bad'}"><td>${c.ok ? '✓' : '✗'}</td><td>${esc(c.check)}</td><td>${esc(JSON.stringify(c.expected))}</td><td>${esc(JSON.stringify(c.actual))}</td></tr>`).join('')}</tbody></table>`;
  }
  function taskCard(rec) {
    const p = rec.plan, steps = p.steps.map(s => `<div class="step"><b>${esc(s.hostname)}</b> ${riskBadge(s.risk)}<div class="muted">${esc(s.summary)}</div>${s.commands.length ? `<pre>${esc(s.commands.join('\n'))}</pre>` : ''}</div>`).join('');
    const res = (rec.results || []).map(r => `<div class="res ${r.success ? 'ok' : 'bad'}"><b>${r.success ? '✓' : '✗'} ${esc(r.hostname || '')}</b> ${r.rolled_back ? badge(t('rolled_back'), 'st-failed') : ''}${verifTable(r.verification)}${r.output ? `<pre class="out">${esc(r.output)}</pre>` : ''}</div>`).join('');
    let btns = '';
    if (rec.status === 'pending_approval') {
      if (can('approve') && can('execute')) btns += `<button class="primary" data-act="task-run" data-id="${esc(rec.id)}">${t('approve_run')}</button>`;
      else if (can('approve')) btns += `<button class="primary" data-act="task-approve" data-id="${esc(rec.id)}">${t('approve')}</button>`;
      if (can('approve')) btns += `<button data-act="task-reject" data-id="${esc(rec.id)}">${t('reject')}</button>`;
    } else if (rec.status === 'approved' && can('execute')) btns += `<button class="primary" data-act="task-exec" data-id="${esc(rec.id)}">${t('execute')}</button>`;
    return `<div class="card task" data-task="${rec.id}"><div class="row between"><div><b>${esc(rec.task.task_type)}</b> ${stBadge(rec.status)} ${riskBadge(rec.risk)}${rec.requires_super ? badge('Super Admin', 'risk-critical') : ''}</div><span class="muted">${fmt(rec.ts)} · ${esc(rec.requester)}</span></div>
      ${rec.request_text ? `<div class="muted q">“${esc(rec.request_text)}”</div>` : ''}${steps}
      ${p.errors.length ? `<div class="errbox"><b>${t('errors')}:</b><ul>${p.errors.map(e => `<li>${esc(e)}</li>`).join('')}</ul></div>` : ''}
      ${p.notes.length ? `<div class="notebox"><b>${t('notes')}:</b><ul>${p.notes.map(e => `<li>${esc(e)}</li>`).join('')}</ul></div>` : ''}
      ${res ? `<div class="results"><b>${t('results')}</b>${res}</div>` : ''}${btns ? `<div class="row gap">${btns}</div>` : ''}</div>`;
  }
  async function refreshCard(id) {
    const rec = await api('/tasks/' + id); $$(`.task[data-task="${id}"]`).forEach(el => { el.outerHTML = taskCard(rec); });
    loadIncidents(); return rec;
  }
  function diagCard(d) {
    const ic = { ok: '✓', fail: '✗', info: 'ℹ', not_checked: '–' };
    return `<div class="card diag"><b>${t('evidence')}</b> <span class="muted">${esc(d.source)} → ${esc(d.destination)}</span>
      <table class="mini"><tbody>${d.evidence.map(e => `<tr class="${e.status}"><td>${ic[e.status] || '?'}</td><td>${esc(e.check)}</td><td>${e.status === 'not_checked' ? `<i>${t('not_checked')}</i> — ` : ''}${esc(e.detail)}</td></tr>`).join('')}</tbody></table>
      ${d.root_cause ? `<div class="errbox"><b>${t('root_cause')}:</b> ${esc(d.root_cause)}</div>` : ''}</div>`;
  }
  function lineChart(canvas, sets, opts = {}) {
    const d = window.devicePixelRatio || 1, r = canvas.getBoundingClientRect(); canvas.width = Math.max(200, r.width * d); canvas.height = Math.max(120, r.height * d);
    const g = canvas.getContext('2d'), W = canvas.width, H = canvas.height, L = 44 * d, B = 18 * d, T = 12 * d, R = 8 * d;
    const css = getComputedStyle(canvas), muted = css.getPropertyValue('--muted').trim() || '#8b97ab';
    const all = sets.flatMap(s => s.data.map(p => p.value)); if (!all.length) { g.fillStyle = muted; g.font = `${12 * d}px sans-serif`; g.fillText('—', L, H / 2); return; }
    const max = opts.max || Math.max(1, ...all) * 1.15, n = Math.max(...sets.map(s => s.data.length));
    g.strokeStyle = 'rgba(140,160,190,0.2)'; g.lineWidth = d; g.fillStyle = muted; g.font = `${10 * d}px sans-serif`;
    for (let i = 0; i <= 4; i++) { const y = T + (H - T - B) * i / 4; g.beginPath(); g.moveTo(L, y); g.lineTo(W - R, y); g.stroke(); const v = max * (1 - i / 4); g.fillText(opts.fmt ? opts.fmt(v) : v.toFixed(0), 2 * d, y + 3 * d); }
    sets.forEach(s => { g.beginPath(); g.strokeStyle = s.color; g.lineWidth = 2 * d; s.data.forEach((p, i) => { const x = L + (W - L - R) * (n <= 1 ? 0 : i / (n - 1)), y = T + (H - T - B) * (1 - p.value / max); i ? g.lineTo(x, y) : g.moveTo(x, y); }); g.stroke(); });
    sets.forEach((s, i) => { g.fillStyle = s.color; g.fillText(s.name, L + 8 * d + i * 90 * d, H - 4 * d); });
  }
  const bar = (v, warn) => `<div class="bar"><i class="${v >= warn ? 'hot' : ''}" style="width:${Math.min(100, v || 0)}%"></i></div>`;

  // ---------- pages ----------
  pages.dashboard = async v => {
    const [s, al, tasks] = await Promise.all([api('/monitoring/summary'), api('/alerts'), api('/tasks')]);
    const pend = tasks.filter(x => x.status === 'pending_approval').length;
    v.innerHTML = `<div class="kpis">${[['kpi_devices', s.devices], ['kpi_available', `${s.available}/${s.devices}`], ['kpi_alerts', s.open_alerts], ['kpi_incidents', s.open_incidents], ['kpi_pending', pend]].map(([k, val]) => `<div class="kpi"><div class="v">${val}</div><div class="muted">${t(k)}</div></div>`).join('')}</div>
      <div class="grid2"><div class="card"><h3>${t('device_health')}</h3><table><thead><tr><th>${t('hostname')}</th><th>${t('cpu')}</th><th>${t('mem')}</th></tr></thead><tbody>
      ${s.devices_detail.map(d => `<tr><td>${d.available ? '' : '🔴 '}${esc(d.name || d.hostname)}</td><td>${num(d.cpu)}% ${bar(d.cpu, 85)}</td><td>${num(d.mem)}% ${bar(d.mem, 90)}</td></tr>`).join('') || `<tr><td colspan=3 class="muted">${t('no_data')}</td></tr>`}</tbody></table></div>
      <div class="card"><h3>${t('recent_alerts')}</h3>${al.slice(0, 8).map(a => `<div class="alert-row"><span>${badge(a.severity, 'sev-' + a.severity)} ${esc(a.title)}</span><span class="muted">${fmt(a.ts)}</span></div>`).join('') || `<div class="muted">${t('no_data')}</div>`}</div></div>`;
  };

  pages.devices = async v => {
    const ds = await api('/devices');
    v.innerHTML = `<div class="card scroll"><table><thead><tr><th>${t('hostname')}</th><th>${t('ip')}</th><th>${t('type')}</th><th>${t('layer')}</th><th>${t('vendor')}</th><th>${t('model')}</th><th>${t('status')}</th></tr></thead><tbody>
      ${ds.map(d => `<tr class="click" data-act="device-open" data-id="${esc(d.id)}"><td><b>${esc(d.name || d.hostname)}</b></td><td>${esc(d.ip)}</td><td>${esc(d.device_type)}</td><td>${esc(d.layer)}</td><td>${esc(d.vendor)}</td><td>${esc(d.model)}</td><td>${d.available === 0 ? badge('down', 'sev-critical') : badge('up', 'sev-low')}${d.approved ? '' : badge('unapproved', 'sev-high')}</td></tr>`).join('')}</tbody></table></div>
      ${can('devices') ? `<div class="card"><h3>${t('add_device')}</h3><form data-form="adddev" class="grid2">
        <label>${t('dev_type')}<select name="device_type"><option>Cisco IOS</option><option>Cisco IOS XE</option><option>3Com Comware</option><option>H3C Comware</option><option>D-Link DGS-3000</option><option>D-Link DES-3200</option></select></label>
        <label>${t('dev_hostname')}<input name="hostname" required></label>
        <label>${t('ip')}<input name="ip" required placeholder="10.0.0.2"></label>
        <label>${t('dev_port')}<input name="ssh_port" type="number" value="22"></label>
        <label>${t('dev_user')}<input name="username" required autocomplete="off"></label>
        <label>${t('dev_pass')}<input name="password" type="password" required autocomplete="new-password"></label>
        <label>${t('dev_mgmt_vlan')}<input name="mgmt_vlan" placeholder="default"></label>
        <div><button class="primary" type="submit">${t('dev_add')}</button></div>
        <p class="muted">${t('dev_note')}</p></form></div>` : ''}`;
  };
  async function openDevice(id) {
    const d = await api('/devices/' + id);
    const m = document.createElement('div'); m.className = 'modal'; m.id = 'modal';
    m.innerHTML = `<div class="card big"><div class="row between"><h3>${esc(d.name || d.hostname)}</h3><button class="ghost" data-act="modal-close">✕</button></div>
      <div class="kv"><span>${t('ip')}</span><b>${esc(d.ip)}</b><span>${t('type')}</span><b>${esc(d.device_type)} / ${esc(d.layer)}</b><span>${t('vendor')}</span><b>${esc(d.vendor)} ${esc(d.model)}</b><span>OS</span><b>${esc(d.os_version)}</b><span>MAC</span><b>${esc(d.mac)}</b><span>${t('cpu')}/${t('mem')}</span><b>${num(d.cpu)}% / ${num(d.mem)}%</b></div>
${can('devices') ? `<div class="row gap"><input id="devname" maxlength="48" value="${esc(d.display_name || '')}" placeholder="${esc(d.name || d.hostname)}" aria-label="${t('dev_name')}"><button data-act="dev-rename" data-id="${esc(d.id)}">${t('rename')}</button></div>` : ''}
      ${can('devices') ? `<button data-act="dev-refresh" data-id="${esc(d.id)}">${t('dev_refresh')}</button> <button data-act="dev-reach" data-id="${esc(d.id)}">${t('reach_check')}</button> <button class="danger" data-act="dev-delete" data-id="${esc(d.id)}">${t('dev_delete')}</button>` : ''}
      ${can('plan') && d.device_type !== 'endpoint' ? `<button data-act="backup-dev" data-name="${esc(d.name || d.hostname)}">${t('backup')}</button>` : ''}
      <h4>${t('connections')}</h4><table class="mini"><tbody>${d.connections.map(c => `<tr><td>${esc(c.local_if)}</td><td>→ ${esc(c.peer)} ${esc(c.peer_if)}</td><td>${c.confirmed ? '✔ ' + esc(c.source) : '≈ ' + esc(c.source)}</td></tr>`).join('') || `<tr><td class="muted">${t('no_data')}</td></tr>`}</tbody></table>
      <h4>${t('vlans')}</h4><div>${d.vlans.map(x => badge(`${x.vlan_id} ${esc(x.name || '')}`, 'st-approved')).join(' ') || `<span class="muted">${t('no_data')}</span>`}</div>
      <h4>${t('interfaces')}</h4><div class="scroll"><table class="mini"><thead><tr><th></th><th>${t('mode')}</th><th>${t('vlan')}</th><th>IP</th><th>${t('description')}</th></tr></thead><tbody>
      ${d.interfaces.map(i => `<tr><td>${i.status === 'up' ? '🟢' : (i.status === 'admin_down' ? '⛔' : '🔴')} ${esc(i.name)}</td><td>${esc(i.mode)}</td><td>${i.mode === 'trunk' ? (i.allowed_vlans ? esc(i.allowed_vlans.join(',')) : 'all') : esc(i.vlan)}</td><td>${esc(i.ip || '')}</td><td>${esc(i.description)}</td></tr>`).join('')}</tbody></table></div></div>`;
    document.body.appendChild(m);
  }

  const LAYER_AR = { edge: 'الحافة', core: 'النواة', distribution: 'التوزيع', access: 'الوصول', endpoint: 'الأجهزة الطرفية' };
  pages.map = async v => {
    v.innerHTML = `<div class="maptools"><input id="mq" placeholder="${t('search')}"><select id="ml"><option value="">${t('all_layers')}</option>${['edge', 'core', 'distribution', 'access', 'endpoint'].map(l => `<option>${l}</option>`).join('')}</select>
      <select id="mt"><option value="">${t('all_types')}</option>${['router', 'switch', 'firewall', 'ap', 'server', 'endpoint'].map(l => `<option>${l}</option>`).join('')}</select>
      <label class="chk"><input type="checkbox" id="ma" checked> ${t('auto_rotate')}</label><button data-act="map-reset">${t('reset_view')}</button></div>
      <div class="mapwrap"><canvas id="map3d"></canvas><div id="mapinfo" class="card"><div class="muted">${t('select_device')}</div></div></div>
      <div class="legend"><span><i class="dot" style="background:#3ddc97"></i>OK</span><span><i class="dot" style="background:#ffb020"></i>warning</span><span><i class="dot" style="background:#ff4d5e"></i>incident</span><span><i class="dot" style="background:#7a8394"></i>down</span><span><i class="dot" style="background:#b07cff"></i>unapproved</span><span>── ${t('confirmed_link')}</span><span>- - ${t('inferred_link')}</span></div>`;
    const cv = $('#map3d'); S.map = new Map3D(cv, async n => {
      const box = $('#mapinfo'); if (!n) { box.innerHTML = `<div class="muted">${t('select_device')}</div>`; return; }
      try {
        const d = await api('/devices/' + n.id);
        box.innerHTML = `<h3>${esc(d.name || d.hostname)}</h3><div class="kv"><span>${t('ip')}</span><b>${esc(d.ip)}</b><span>${t('type')}</span><b>${esc(d.device_type)} / ${esc(d.layer)}</b><span>${t('model')}</span><b>${esc(d.vendor)} ${esc(d.model)}</b><span>${t('cpu')}/${t('mem')}</span><b>${num(d.cpu)}% / ${num(d.mem)}%</b></div>
          <h4>${t('connections')}</h4>${d.connections.map(c => `<div class="muted">${c.confirmed ? '✔' : '≈'} ${esc(c.local_if)} → ${esc(c.peer)} (${esc(c.peer_if)})</div>`).join('')}<h4>${t('vlans')}</h4><div>${d.vlans.map(x => badge(`${x.vlan_id} ${esc(x.name || '')}`, 'st-approved')).join(' ')}</div>
          <button data-act="device-open" data-id="${esc(d.id)}">${t('interfaces')}</button>`;
      } catch (e) { fail(e); }
    });
    if (S.lang === 'ar') S.map.setLabels(LAYER_AR);
    S.reloadMap = async () => { const topo = await api('/topology'); S.map.setData(topo); };
    await S.reloadMap(); S.map.resize(); S.map.start();
    window.onresize = () => S.map && S.map.resize();
    const apply = () => { S.map.setFilter({ query: $('#mq').value, layer: $('#ml').value, type: $('#mt').value }); S.map.auto = $('#ma').checked; };
    ['mq', 'ml', 'mt', 'ma'].forEach(i => $('#' + i).addEventListener('input', () => { apply(); const q = $('#mq').value; if (q) { const n = S.map.nodes.find(x => S.map.matches(x)); if (n) S.map.focus(n.id); } }));
  };

  const EXAMPLES = { en: ['Create VLAN 20 named MANAGEMENT on all required access switches.', 'Assign FastEthernet0/3-5 on ACC-SW1 to VLAN 20', 'Shut down FastEthernet0/7 on ACC-SW2', 'Back up CORE-R1', 'The Finance department cannot access the company server', 'Show status of ACC-SW1'],
    ar: ['أنشئ VLAN 20 باسم MANAGEMENT على كل سويتشات الاكسس', 'اربط المنافذ fa0/3-5 على ACC-SW1 بـ VLAN 10', 'قسم المالية لا يستطيع الوصول إلى سيرفر الشركة', 'اعمل نسخة احتياطية لـ CORE-R1', 'كم جهاز في الشبكة؟'] };
  async function chatHtml() {
    const parts = [];
    for (const m of S.chat) {
      if (m.role === 'user') { parts.push(`<div class="msg user">${esc(m.text)}</div>`); continue; }
      let extra = '';
      if (m.diag) extra += diagCard(m.diag);
      if (m.taskId) { try { extra += taskCard(await api('/tasks/' + m.taskId)); } catch (e) { /* removed */ } }
      parts.push(`<div class="msg ai">${esc(m.text)}${m.meta ? `<div class="meta">${esc(m.meta)}</div>` : ''}${extra}</div>`);
    }
    return parts.join('');
  }
  pages.ai = async v => {
    if (!S.chat.length) S.chat.push({ role: 'ai', text: t('first_msg') });
    v.innerHTML = `<div class="chat card"><div class="muted">${t('ai_hint')}</div><div class="chips">${EXAMPLES[S.lang].map(x => `<button class="chip" data-act="ai-ex" data-text="${esc(x)}">${esc(x)}</button>`).join('')}</div>
      <div id="chatlog" class="chatlog"></div><form data-form="ai" class="row gap"><input name="message" id="aiin" maxlength="600" placeholder="${esc(t('ai_placeholder'))}" autocomplete="off"><button class="primary" type="submit">${t('send')}</button></form></div>`;
    const log = $('#chatlog'); log.innerHTML = await chatHtml(); log.scrollTop = log.scrollHeight;
  };
  async function sendAI(text) {
    S.chat.push({ role: 'user', text }); const log = $('#chatlog'); log.insertAdjacentHTML('beforeend', `<div class="msg user">${esc(text)}</div><div class="msg ai muted" id="thinking">${t('thinking')}</div>`); log.scrollTop = log.scrollHeight;
    try {
      const r = await api('/ai/chat', { method: 'POST', body: { message: text } });
      S.chat.push({ role: 'ai', text: r.reply, taskId: r.task_record && r.task_record.id, diag: r.diagnosis, meta: `${t('ai_source')}: ${r.source === 'ollama' ? 'Ollama (local AI)' : 'rule engine'}${r.fallback_reason && r.source !== 'ollama' ? ' — ' + r.fallback_reason : ''}` });
    } catch (e) { S.chat.push({ role: 'ai', text: t('error') + ': ' + e.message }); }
    log.innerHTML = await chatHtml(); log.scrollTop = log.scrollHeight;
  }

  pages.automation = async v => {
    const [tasks, cfgs, devs] = await Promise.all([api('/tasks'), api('/configs'), api('/devices')]);
    const man = devs.filter(d => d.device_type === 'router' || d.device_type === 'switch');
    v.innerHTML = `<div class="grid2"><div><h3>${t('auto_tasks')}</h3>${tasks.map(taskCard).join('') || `<div class="muted">${t('no_data')}</div>`}</div>
      <div><div class="card"><h3>${t('backups')}</h3>${can('plan') ? `<button data-act="backup-all">${t('backup')} (all)</button>` : ''}
        <div class="scroll short"><table class="mini"><tbody>${cfgs.map(c => `<tr><td><input type="checkbox" class="cfgsel" value="${c.id}"></td><td>#${c.id}</td><td>${esc(c.hostname)}</td><td>${esc(c.kind)}</td><td>${fmt(c.ts)}</td><td>${can('devices') ? `<button class="sm" data-act="cfg-view" data-id="${esc(c.id)}">${t('view')}</button>` : ''}<button class="sm" data-act="cfg-live" data-id="${esc(c.id)}">${t('vs_live')}</button></td></tr>`).join('')}</tbody></table></div>
        <button data-act="cfg-compare">${t('compare')}</button><pre id="cfgout" class="out"></pre></div>
      ${can('plan') ? `<div class="card"><h3>${t('manual_cmds')}</h3><form data-form="manual"><label>${t('device')}<select name="device">${man.map(d => `<option value="${esc(d.name || d.hostname)}">${esc(d.name || d.hostname)}</option>`).join('')}</select></label><label>${t('commands_lbl')}<textarea name="commands" rows="4" placeholder="show vlan brief"></textarea></label><button class="primary" type="submit">${t('submit_plan')}</button></form></div>` : ''}</div></div>`;
  };

  pages.monitoring = async v => {
    const [s, al] = await Promise.all([api('/monitoring/summary'), api('/alerts')]);
    const devs = s.devices_detail; const cur = devs.find(d => d.id === S.monDev) || devs[0]; if (!cur) { v.innerHTML = `<div class="muted">${t('no_data')}</div>`; return; } S.monDev = cur.id;
    const det = await api('/devices/' + cur.id); const ifs = det.interfaces.filter(i => i.kind === 'phys'); const ifn = ifs.find(i => i.name === S.monIf) ? S.monIf : (ifs.find(i => i.status === 'up') || ifs[0] || {}).name; S.monIf = ifn;
    v.innerHTML = `<div class="row gap wrap"><label>${t('pick_device')} <select id="mdev" data-change="mon">${devs.map(d => `<option value="${d.id}" ${d.id === cur.id ? 'selected' : ''}>${esc(d.name || d.hostname)}</option>`).join('')}</select></label>
      <label>${t('interfaces')} <select id="mif" data-change="mon">${ifs.map(i => `<option ${i.name === ifn ? 'selected' : ''}>${esc(i.name)}</option>`).join('')}</select></label></div>
      <div class="grid2"><div class="card"><h3>${t('cpu')} / ${t('mem')} (%)</h3><canvas id="c1" class="chart"></canvas></div><div class="card"><h3>${t('traffic')} (kbit/s)</h3><canvas id="c2" class="chart"></canvas></div></div>
      <div class="card"><h3>${t('alerts')}</h3><table><tbody>${al.slice(0, 15).map(a => `<tr><td>${badge(a.severity, 'sev-' + a.severity)}</td><td>${esc(a.title)}<div class="muted">${esc(a.details)}</div></td><td>${stBadge(a.status)}</td><td>${fmt(a.ts)}</td><td>${a.status === 'open' && can('plan') ? `<button class="sm" data-act="alert-resolve" data-id="${esc(a.id)}">${t('resolve')}</button>` : ''}</td></tr>`).join('') || `<tr><td class="muted">${t('no_data')}</td></tr>`}</tbody></table></div>`;
    const q = (m, i) => api(`/monitoring/series?device=${cur.id}&metric=${m}${i ? '&iface=' + encodeURIComponent(i) : ''}`);
    const [cpu, mem, tin, tout] = await Promise.all([q('cpu'), q('mem'), q('in_bps', ifn), q('out_bps', ifn)]);
    lineChart($('#c1'), [{ name: 'CPU', color: '#ffb020', data: cpu }, { name: 'MEM', color: '#7cc4ff', data: mem }], { max: 100 });
    const k = a => a.map(p => ({ value: p.value / 1000 }));
    lineChart($('#c2'), [{ name: 'in', color: '#3ddc97', data: k(tin) }, { name: 'out', color: '#b07cff', data: k(tout) }]);
  };

  pages.security = async v => {
    const [s, ev] = await Promise.all([api('/security/summary'), api('/security/events')]);
    const p = s.policy; const kinds = ['port_scan', 'brute_force', 'arp_spoof', 'abnormal_traffic', 'unauthorized_device'];
    v.innerHTML = `<div class="grid2"><div class="card"><h3>${t('detectors')}</h3><table class="mini"><tbody>${s.detectors.map(d => `<tr><td>${esc(d.title)}</td><td>${badge(d.base_severity, 'sev-' + d.base_severity)}</td><td>${(s.incidents_by_kind.find(x => x.kind === d.kind) || { n: 0 }).n}</td></tr>`).join('')}</tbody></table>
      <p class="muted">${s.events_total} events · rules + statistics (AI is not used for detection)</p></div>
      <div class="card"><h3>${t('policy')}</h3>${can('security') ? `<form data-form="policy"><label class="chk"><input type="checkbox" name="auto" ${p.auto_response_enabled ? 'checked' : ''}> ${t('auto_resp')} (${s.timeout_seconds}s)</label>
      <div class="chips">${kinds.map(k => `<label class="chk"><input type="checkbox" name="k_${k}" ${p.auto_response_kinds.includes(k) ? 'checked' : ''}> ${k}</label>`).join('')}</div><button class="primary" type="submit">${t('save')}</button></form>` : `<div class="muted">${p.auto_response_enabled ? 'ON' : 'OFF'}: ${esc(p.auto_response_kinds.join(', '))}</div>`}</div></div>
      <div class="card"><h3>${t('events')}</h3><div class="scroll"><table class="mini"><thead><tr><th>time</th><th>kind</th><th>src</th><th>dst</th><th>detected</th></tr></thead><tbody>${ev.slice(0, 80).map(e => `<tr><td>${fmt(e.ts)}</td><td>${esc(e.kind)}</td><td>${esc(e.src || '')}</td><td>${esc(e.dst || '')}</td><td>${e.detected_as ? badge(e.detected_as, 'sev-high') : ''}</td></tr>`).join('')}</tbody></table></div></div>`;
  };

  pages.incidents = async v => {
    const list = await api('/incidents'); S.incidents = list; renderBanner();
    v.innerHTML = list.map(i => {
      const det = (i.evidence.detections || []).map(d => `<div class="muted">• ${esc(d.kind)} ×${d.count || 1} ${esc(Object.entries(d).filter(([k]) => !['kind', 'ts', 'count', 'last'].includes(k)).map(([k, x]) => k + '=' + x).join(' '))}</div>`).join('');
      return `<div class="card inc sev-${i.severity}"><div class="row between"><div><b>${esc(i.title)}</b> ${badge(i.severity, 'sev-' + i.severity)} ${stBadge(i.status)}</div><span class="muted">${fmt(i.ts)}</span></div>
      <div class="muted">src: ${esc(i.source_ip || 'n/a')}</div>${det}<div class="proposed"><b>${t('proposed')}:</b> ${esc(i.proposed_action ? i.proposed_action.description : t('no_action'))}</div>
      ${i.status === 'open' ? `<div class="row gap"><span>${t('time_left')}: <b data-deadline="${esc(i.deadline)}">${remaining(i.deadline)}</b>s</span>${incActions(i)}</div>` : ''}
      ${i.decision ? `<div class="muted">${t('decision')}: <b>${esc(i.decision)}</b> ${t('by')} ${esc(i.decided_by)} · ${fmt(i.decided_at)}</div>` : ''}
      ${i.result ? `<div class="results">${i.result.note ? `<div>${esc(i.result.note)}</div>` : ''}${verifTable(i.result.verification)}${i.result.errors && i.result.errors.length ? `<div class="errbox">${esc(i.result.errors.join(' | '))}</div>` : ''}</div>` : ''}</div>`;
    }).join('') || `<div class="muted">${t('no_data')}</div>`;
  };

  pages.logs = async v => {
    const rows = await api('/audit?limit=300');
    v.innerHTML = `<div class="card"><input id="lf" placeholder="${t('filter')}"><div class="scroll tall"><table class="mini" id="lt"><thead><tr><th>time</th><th>actor</th><th>action</th><th>detail</th></tr></thead><tbody>${rows.map(r => `<tr class="lv-${r.level}"><td>${fmt(r.ts)}</td><td>${esc(r.actor)}</td><td>${esc(r.action)}</td><td>${esc(r.detail)}</td></tr>`).join('')}</tbody></table></div></div>`;
    $('#lf').addEventListener('input', e => { const q = e.target.value.toLowerCase(); $$('#lt tbody tr').forEach(tr => { tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none'; }); });
  };

  async function loadShareQr() {
    const el = document.getElementById('shareqr'); if (!el || !window.QRCodeLib) return;
    try {
      const info = await api('/download/info');
      const { QRCode, ErrorCorrectLevel } = window.QRCodeLib;
      const qr = new QRCode(-1, ErrorCorrectLevel.M);
      qr.addData(info.download_url); qr.make();
      const n = qr.getModuleCount(), quiet = 4; let d = '';
      for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c + quiet} ${r + quiet}h1v1h-1z`;
      const size = n + quiet * 2;
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="220" height="220" role="img" aria-label="${esc(info.download_url)}"><rect width="${size}" height="${size}" fill="#ffffff"/><path d="${d}" fill="#000000"/></svg>`;
      const warn = info.warnings.map(w => `<div class="warn">${esc(t('share_warn_' + w))}</div>`).join('');
      el.innerHTML = `<div style="display:inline-block;padding:8px;background:#fff;border-radius:8px">${svg}</div><div>${esc(info.download_url)}</div><div>${esc(t('share_hint'))}</div>${warn}`;
    } catch (e) { el.textContent = ''; }
  }

  pages.settings = async v => {
    const [st, ai, roles] = await Promise.all([api('/settings'), api('/ai/status'), api('/roles')]); const users = can('users') ? await api('/users') : [];
    const localNetworks = can('devices') ? await api('/discovery/local-networks') : [];
    v.innerHTML = `<div class="card"><h3>${t('share_title')}</h3><div id="shareqr" class="muted"></div></div><div class="grid2"><div class="card"><h3>${t('ai_status')}</h3>${ai.tiers ? `<ul class="tiers muted"><li>${t('tier_rules')}: ${t('tier_on')}</li><li>${t('tier_local')}: ${ai.tiers.local_model.available ? '🟢' : '⚪'} ${esc(ai.tiers.local_model.model)}</li><li>${t('tier_global')}: ${ai.tiers.global_model.configured ? '🟢 ' + esc(ai.tiers.global_model.host) + ' · ' + esc(ai.tiers.global_model.model) : '⚠ ' + t('tier_global_missing')}</li></ul>` : ''}<div>${ai.ollama_running ? '🟢 ' + t('ai_ollama') : '🟡 ' + t('ai_rules')} <span class="muted">(${esc(ai.model)})</span></div><div class="muted">${t('ai_no_keys')}</div></div>
      <div class="card"><h3>${t('settings_title')}</h3><form data-form="settings"><label>${t('allowed_ranges')}<textarea name="ranges" rows="3" ${can('settings') ? '' : 'disabled'}>${esc(st.allowed_ranges.join('\n'))}</textarea></label>
      <div class="row gap wrap">${['cpu', 'mem', 'loss', 'latency_ms'].map(k => `<label>${k}<input name="th_${k}" type="number" value="${st.thresholds[k]}" ${can('settings') ? '' : 'disabled'}></label>`).join('')}<label>max targets<input name="maxt" type="number" value="${st.max_targets_per_task}" ${can('settings') ? '' : 'disabled'}></label></div>
      ${can('settings') ? `<button class="primary" type="submit">${t('save')}</button>` : ''}</form><p class="muted">timeout ${st.incident_timeout_s}s · poll ${st.poll_interval_s}s · v${esc(st.version)}</p></div></div>
      ${can('devices') ? `<div class="card"><h3>${t('local_networks')}</h3><p class="muted">${t('local_networks_help')}</p><div class="scroll"><table class="mini"><thead><tr><th>${t('network_interface')}</th><th>${t('ip')}</th><th>${t('range')}</th><th>${t('status')}</th><th></th></tr></thead><tbody>${localNetworks.map(n => `<tr><td>${esc(n.interface)}</td><td>${esc(n.ip)}</td><td>${esc(n.cidr)}</td><td>${n.authorized ? t('authorized') : t('not_authorized')}</td><td>${n.authorized ? `<button type="button" data-act="scan-local" data-cidr="${esc(n.cidr)}">${t('scan_network')}</button>` : ''}</td></tr>`).join('') || `<tr><td colspan="5" class="muted">${t('no_data')}</td></tr>`}</tbody></table></div>
      <form data-form="discovery" class="row gap wrap"><label>${t('range')}<input name="range" placeholder="192.168.1.0/24" required></label><button type="submit">${t('run_discovery')}</button><button type="button" data-act="disc-managed">${t('discover_managed')}</button><button type="button" data-act="port-check">${t('port_check')}</button></form></div>` : ''}
      ${can('users') ? `<div class="card"><h3>${t('users')}</h3><table class="mini"><tbody>${users.map(u => `<tr><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td>${u.active ? '✓' : '✗'}</td><td>${fmt(u.last_login || '')}</td></tr>`).join('')}</tbody></table>
      <form data-form="adduser" class="row gap wrap"><input name="username" placeholder="${t('username')}" required><input name="password" type="password" placeholder="${t('password')} (10+)" required><select name="role">${roles.map(r => `<option value="${esc(r.name)}">${esc(r.name)}</option>`).join('')}</select><button class="primary" type="submit">${t('add_user')}</button></form></div>` : ''}`;
    loadShareQr();
  };

  // ---------- actions ----------
  const act = {
    nav: b => route(b.dataset.page), menu: () => $('#side').classList.toggle('open'),
    lang: () => { S.lang = S.lang === 'ar' ? 'en' : 'ar'; localStorage.setItem('nemoLang', S.lang); S.token ? (shell(), route(S.page)) : showLogin(); },
    logout: () => logout(), notify: async () => { try { const r = await Notification.requestPermission(); toast(r === 'granted' ? '🔔 OK' : '🔕'); } catch (e) { toast('Notifications are not supported here', 'warn'); } },
    'modal-close': () => $('#modal') && $('#modal').remove(), 'device-open': b => { $('#modal') && $('#modal').remove(); openDevice(b.dataset.id).catch(fail); },
    'task-approve': async b => { try { await api(`/tasks/${b.dataset.id}/approve`, { method: 'POST' }); await refreshCard(b.dataset.id); } catch (e) { fail(e); } },
    'task-reject': async b => { try { await api(`/tasks/${b.dataset.id}/reject`, { method: 'POST' }); await refreshCard(b.dataset.id); } catch (e) { fail(e); } },
    'task-exec': async b => { b.disabled = true; try { await api(`/tasks/${b.dataset.id}/execute`, { method: 'POST' }); const r = await refreshCard(b.dataset.id); toast(t('st_' + r.status), r.status === 'completed' ? 'ok' : 'error'); } catch (e) { fail(e); } },
    'task-run': async b => { b.disabled = true; try { await api(`/tasks/${b.dataset.id}/approve`, { method: 'POST' }); await api(`/tasks/${b.dataset.id}/execute`, { method: 'POST' }); const r = await refreshCard(b.dataset.id); toast(t('st_' + r.status), r.status === 'completed' ? 'ok' : 'error'); } catch (e) { fail(e); refreshCard(b.dataset.id).catch(() => {}); } },
    'inc-handle': async b => { b.disabled = true; try { await api(`/incidents/${b.dataset.id}/handle`, { method: 'POST' }); toast(t('st_resolved'), 'ok'); } catch (e) { fail(e); } loadIncidents(); },
    'inc-ignore': async b => { try { await api(`/incidents/${b.dataset.id}/ignore`, { method: 'POST' }); toast(t('st_ignored')); } catch (e) { fail(e); } loadIncidents(); },
    'ai-ex': b => { const i = $('#aiin'); if (i) { i.value = b.dataset.text; i.focus(); } },
    'alert-resolve': async b => { try { await api(`/alerts/${b.dataset.id}/resolve`, { method: 'POST' }); route('monitoring'); } catch (e) { fail(e); } },
    'backup-all': async () => { try { await api('/configs/backup', { method: 'POST', body: {} }); toast(t('saved'), 'ok'); route('automation'); } catch (e) { fail(e); } },
    'backup-dev': async b => { try { await api('/configs/backup', { method: 'POST', body: { devices: [b.dataset.name] } }); toast(t('saved'), 'ok'); } catch (e) { fail(e); } },
    'cfg-view': async b => { try { const c = await api('/configs/' + b.dataset.id); $('#cfgout').textContent = c.content; } catch (e) { fail(e); } },
    'cfg-live': async b => { try { const d = await api(`/configs/${b.dataset.id}/diff-live`); $('#cfgout').textContent = d.identical ? t('identical') : d.diff.join('\n'); } catch (e) { fail(e); } },
    'cfg-compare': async () => { const s = $$('.cfgsel:checked').map(x => x.value); if (s.length !== 2) return toast('Select exactly two configurations', 'warn'); try { const d = await api(`/configs/diff?a=${s[0]}&b=${s[1]}`); $('#cfgout').textContent = d.identical ? t('identical') : d.diff.join('\n'); } catch (e) { fail(e); } },
    'map-reset': () => { if (S.map) { S.map.resetView(); $('#ma').checked = true; S.map.select(null); } },
    'dev-rename': async b => { const v = (document.getElementById('devname') || {}).value || ''; try { await api(`/devices/${b.dataset.id}/name`, { method: 'PUT', body: { name: v.trim() } }); toast(t('saved'), 'ok'); await route(S.page); openDevice(b.dataset.id).catch(fail); } catch (e) { fail(e); } b.disabled = false; },
    'dev-reach': async b => { b.disabled = true; try { const r = await api(`/devices/${b.dataset.id}/reachability`); toast(`${t('reach_' + r.verdict)} · ping ${r.ping ? 'yes' : 'no'} · TCP ${r.port}: ${r.tcp}`, r.verdict === 'ssh_ok' ? 'ok' : 'warn'); } catch (e) { fail(e); } b.disabled = false; },
    'dev-refresh': async b => { b.disabled = true; try { const r = await api(`/devices/${b.dataset.id}/refresh`, { method: 'POST' }); const bad = Object.entries(r.refresh || {}).filter(([k, v]) => v); toast(bad.length ? bad.map(([k, v]) => `${k}: ${v}`).join(' · ') : t('saved'), bad.length ? 'warn' : 'ok'); $('#modal') && $('#modal').remove(); openDevice(b.dataset.id).catch(fail); } catch (e) { fail(e); } b.disabled = false; },
    'dev-delete': async b => { if (!confirm(t('dev_confirm_delete'))) return; try { await api(`/devices/${b.dataset.id}`, { method: 'DELETE' }); $('#modal') && $('#modal').remove(); route('devices'); } catch (e) { fail(e); } },
    'port-check': async () => { try { const r = await api('/portwatch/run', { method: 'POST' }); toast(`${r.arrived.length} new, ${r.moved.length} moved, ${r.known} known, ${r.failed.length} failed`, r.failed.length ? 'warn' : 'ok'); } catch (e) { fail(e); } },
    'disc-managed': async () => { try { const r = await api('/discovery/run', { method: 'POST', body: { mode: 'managed' } }); toast(`${r.refreshed} refreshed, ${r.endpoints} endpoints, ${r.failed.length} failed`, r.failed.length ? 'warn' : 'ok'); } catch (e) { fail(e); } },
    'scan-local': async b => { try { const r = await api('/discovery/run', { method: 'POST', body: { mode: 'real', range: b.dataset.cidr } }); toast(`${b.dataset.cidr}: ${r.alive} ${t('hosts_found')}, ${r.new.length} ${t('new_devices')}`, 'ok'); } catch (e) { fail(e); } },
  };
  document.addEventListener('click', e => { const b = e.target.closest('[data-act]'); if (b && act[b.dataset.act]) { if (b.tagName === 'A') e.preventDefault(); act[b.dataset.act](b, e); } else if (e.target.classList && e.target.classList.contains('modal')) act['modal-close'](); });
  document.addEventListener('change', e => { if (e.target.dataset && e.target.dataset.change === 'mon') { S.monDev = $('#mdev').value; if (e.target.id === 'mdev') S.monIf = null; else S.monIf = $('#mif').value; pages.monitoring($('#view')).catch(fail); } });
  document.addEventListener('submit', async e => {
    const f = e.target.closest('[data-form]'); if (!f) return; e.preventDefault(); const fd = Object.fromEntries(new FormData(f)); const kind = f.dataset.form;
    try {
      if (kind === 'login') { const r = await api('/auth/login', { method: 'POST', body: fd }); S.token = r.token; sessionStorage.setItem('nemoToken', r.token); boot(); }
      else if (kind === 'ai') { const txt = (fd.message || '').trim(); if (!txt) return; f.reset(); sendAI(txt); }
      else if (kind === 'manual') { const cmds = fd.commands.split('\n').map(x => x.trim()).filter(Boolean); await api('/tasks/manual', { method: 'POST', body: { device: fd.device, commands: cmds } }); toast(t('saved'), 'ok'); route('automation'); }
      else if (kind === 'settings') { await api('/settings', { method: 'PUT', body: { allowed_ranges: (fd.ranges || '').split('\n').map(x => x.trim()).filter(Boolean), max_targets_per_task: +fd.maxt, thresholds: { cpu: +fd.th_cpu, mem: +fd.th_mem, loss: +fd.th_loss, latency_ms: +fd.th_latency_ms } } }); toast(t('saved'), 'ok'); }
      else if (kind === 'adduser') { await api('/users', { method: 'POST', body: fd }); toast(t('saved'), 'ok'); route('settings'); }
      else if (kind === 'policy') { const ks = ['port_scan', 'brute_force', 'arp_spoof', 'abnormal_traffic', 'unauthorized_device'].filter(k => fd['k_' + k]); await api('/security/policy', { method: 'PUT', body: { auto_response_enabled: !!fd.auto, auto_response_kinds: ks } }); toast(t('saved'), 'ok'); }
      else if (kind === 'adddev') { const r = await api('/devices', { method: 'POST', body: { ...fd, ssh_port: +fd.ssh_port || 22 } }); f.reset(); const scan = r.auto_discovery; const summary = scan ? `; ${t('auto_scan_summary').replace('{managed}', scan.refreshed).replace('{endpoints}', scan.endpoints).replace('{failed}', scan.failed.length)}` : ''; toast(`${t('dev_added')}: ${r.connection}${summary}`, r.connection === 'connected' && (!scan || !scan.failed.length) ? 'ok' : 'warn'); route('devices'); }
      else if (kind === 'discovery') { const r = await api('/discovery/run', { method: 'POST', body: { mode: 'real', range: fd.range } }); toast(`${r.alive} alive, ${r.new.length} new`, 'ok'); }
    } catch (err) { if (kind === 'login') { const el = $('#loginErr'); if (el) el.textContent = err.message; } else fail(err); }
  });
  window.addEventListener('hashchange', () => { if (S.token && S.me) { const p = location.hash.slice(1); if (p && p !== S.page) route(p); } });
  boot();
})();

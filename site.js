/* Nemo AI public website. No inline scripts, no third-party requests: language, QR code, two dialogs. */
(function () {
  'use strict';
  var html = document.documentElement;
  var KEY = { lang: 'nemo.lang', intro: 'nemo.intro', addr: 'nemo.pc-address' };
  var ADDR = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::(\d{2,5}))?$/i;

  function store(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function keep(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode: keep going */ } }

  /* ---- language (English by default, Arabic when the browser asks for it, remembered afterwards) ---- */
  function setLang(lang) {
    lang = lang === 'ar' ? 'ar' : 'en';
    html.setAttribute('lang', lang);
    html.setAttribute('dir', lang === 'ar' ? 'rtl' : 'ltr');
    document.querySelectorAll('[data-en]').forEach(function (el) {
      var v = el.getAttribute('data-' + lang);
      if (v !== null) el.textContent = v;
    });
    var btn = document.getElementById('langbtn');
    if (btn) btn.textContent = lang === 'ar' ? 'English' : 'العربية';
    keep(KEY.lang, lang);
  }
  var first = store(KEY.lang) || ((navigator.language || '').toLowerCase().indexOf('ar') === 0 ? 'ar' : 'en');
  setLang(first);
  var langBtn = document.getElementById('langbtn');
  if (langBtn) langBtn.addEventListener('click', function () { setLang(html.getAttribute('lang') === 'ar' ? 'en' : 'ar'); });

  /* ---- QR code of this page's download address, drawn as SVG (no image requests) ---- */
  function qrSvg(text) {
    if (!window.QRCodeLib) return '';
    var L = window.QRCodeLib, qr = new L.QRCode(-1, L.ErrorCorrectLevel.M);
    qr.addData(text); qr.make();
    var n = qr.getModuleCount(), q = 4, d = '';
    for (var r = 0; r < n; r++) for (var c = 0; c < n; c++) if (qr.isDark(r, c)) d += 'M' + (c + q) + ' ' + (r + q) + 'h1v1h-1z';
    var s = n + 2 * q;
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + s + ' ' + s + '" role="img" aria-label="QR code"><rect width="' + s + '" height="' + s + '" fill="#fff"/><path d="' + d + '" fill="#111827"/></svg>';
  }
  var qrBox = document.getElementById('qr');
  if (qrBox) { var svg = qrSvg(qrBox.getAttribute('data-target')); if (svg) qrBox.innerHTML = svg; }

  /* ---- first-visit explanation: Nemo AI runs on a local server ---- */
  var intro = document.getElementById('intro');
  if (intro && !store(KEY.intro)) {
    try { intro.showModal(); } catch (e) { intro.setAttribute('open', ''); }
  }
  var introOk = document.getElementById('intro-ok');
  if (introOk && intro) introOk.addEventListener('click', function () { keep(KEY.intro, '1'); intro.close(); });

  /* ---- the local app address: asked once, kept in this browser only ---- */
  var addr = document.getElementById('addr'), form = document.getElementById('addr-form'), input = document.getElementById('addr-input'), err = document.getElementById('addr-err');
  function openApp() {
    var saved = store(KEY.addr);
    if (saved && ADDR.test(saved)) { window.open('http://' + saved + '/', '_blank', 'noopener'); return; }
    if (input) input.value = '';
    if (err) err.textContent = '';
    if (addr) { try { addr.showModal(); } catch (e) { addr.setAttribute('open', ''); } if (input) input.focus(); }
  }
  var btnOpen = document.getElementById('btn-open'), btnAndroid = document.getElementById('btn-android');
  if (btnOpen) btnOpen.addEventListener('click', openApp);
  if (btnAndroid) btnAndroid.addEventListener('click', openApp);
  if (form && input) form.addEventListener('submit', function (e) {
    e.preventDefault();
    var v = input.value.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    var m = ADDR.exec(v);
    var port = m && m[1] ? Number(m[1]) : 8000;
    if (!m || port < 1 || port > 65535) { if (err) err.textContent = document.documentElement.getAttribute('lang') === 'ar' ? 'أدخل اسم جهاز أو عنوان IP، مع منفذ اختياري.' : 'Enter a host name or IP address, with an optional port.'; return; }
    if (!m[1]) v += ':8000';
    keep(KEY.addr, v);
    addr.close();
    window.open('http://' + v + '/', '_blank', 'noopener');
  });
  var closeBtn = document.getElementById('addr-close');
  if (closeBtn && addr) closeBtn.addEventListener('click', function () { addr.close(); });
})();

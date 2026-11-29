/* Nemo 3D network map - dependency-free perspective renderer on Canvas 2D (works offline).
   Real topology data only: nodes/edges come from /api/topology. Drag = rotate, wheel/pinch = zoom, click = select. */
(function () {
  const HEALTH = { ok: '#3ddc97', warning: '#ffb020', incident: '#ff4d5e', down: '#7a8394', unapproved: '#b07cff' };
    const LAYER_Y = { edge: 3.2, core: 2.4, distribution: 1.0, access: -0.4, endpoint: -1.8, unknown: -1.8 };

  // Device icons. Each one sits on a rounded tile in its health colour, so a switch looks like a switch.
// Icon geometry is drawn in a 100 x 100 box centred on (0, 0) and scaled to the tile.
function roundRect(g, x, y, w, h, r) {
  g.moveTo(x + r, y); g.arcTo(x + w, y, x + w, y + h, r); g.arcTo(x + w, y + h, x, y + h, r);
  g.arcTo(x, y + h, x, y, r); g.arcTo(x, y, x + w, y, r); g.closePath();
}
function drawTile(g, x, y, s, col, stroke, lw) {
  const h = s / 2, grd = g.createLinearGradient(x - h, y - h, x + h, y + h);
  grd.addColorStop(0, col); grd.addColorStop(1, '#0b1220');
  g.beginPath(); roundRect(g, x - h, y - h, s, s, s * 0.22); g.fillStyle = grd; g.fill();
  g.lineWidth = lw; g.strokeStyle = stroke; g.stroke();
}
function drawIcon(g, type, x, y, s) {
  const k = s / 100, dark = '#06101e', green = '#3ddc97', amber = '#ffb020';
  g.save(); g.translate(x, y); g.scale(k, k); g.fillStyle = '#ffffff'; g.strokeStyle = '#ffffff'; g.lineCap = 'round';
  switch (type) {
    case 'switch':
      g.beginPath(); roundRect(g, -36, -14, 72, 30, 6); g.fill();
      for (let i = 0; i < 6; i++) { g.fillStyle = dark; g.fillRect(-28 + i * 10, -6, 7, 9); }
      g.fillStyle = green; g.beginPath(); g.arc(28, 1, 3.2, 0, 7); g.fill();
      break;
    case 'router':
      g.lineWidth = 4; g.beginPath(); g.moveTo(-16, -12); g.lineTo(-24, -40); g.moveTo(16, -12); g.lineTo(24, -40); g.stroke();
      g.beginPath(); g.arc(-24, -42, 4.5, 0, 7); g.arc(24, -42, 4.5, 0, 7); g.fill();
      g.beginPath(); roundRect(g, -38, -12, 76, 30, 7); g.fill();
      [green, amber, dark].forEach((c, i) => { g.fillStyle = c; g.beginPath(); g.arc(-18 + i * 18, 3, 3, 0, 7); g.fill(); });
      break;
    case 'firewall':
      g.beginPath(); g.moveTo(0, -40); g.lineTo(30, -28); g.lineTo(30, 0); g.quadraticCurveTo(30, 28, 0, 42);
      g.quadraticCurveTo(-30, 28, -30, 0); g.lineTo(-30, -28); g.closePath(); g.fill();
      g.strokeStyle = dark; g.lineWidth = 3.5; [-14, 0, 14].forEach(yy => { g.beginPath(); g.moveTo(-22, yy); g.lineTo(22, yy); g.stroke(); });
      break;
    case 'ap':
      g.beginPath(); g.ellipse(0, 18, 22, 9, 0, 0, 7); g.fill();
      g.lineWidth = 5; [20, 34, 48].forEach(rad => { g.beginPath(); g.arc(0, 18, rad, Math.PI * 1.2, Math.PI * 1.8); g.stroke(); });
      break;
    case 'server':
      g.beginPath(); roundRect(g, -22, -40, 44, 80, 6); g.fill();
      [-22, 0, 22].forEach(yy => { g.fillStyle = dark; g.beginPath(); roundRect(g, -14, yy - 7, 28, 6, 2); g.fill(); g.fillStyle = green; g.beginPath(); g.arc(14, yy - 4, 2.2, 0, 7); g.fill(); });
      break;
    case 'endpoint':
      g.beginPath(); roundRect(g, -32, -34, 64, 44, 6); g.fill();
      g.fillStyle = dark; g.beginPath(); roundRect(g, -27, -29, 54, 34, 3); g.fill();
      g.fillStyle = '#ffffff'; g.fillRect(-7, 10, 14, 10); g.beginPath(); roundRect(g, -18, 19, 36, 6, 3); g.fill();
      break;
    default:
      g.lineWidth = 6; g.beginPath(); g.arc(0, 0, 30, 0, 7); g.stroke();
      g.font = 'bold 40px sans-serif'; g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillText('?', 0, 2);
  }
  g.restore();
}
function drawNode(g, n, x, y, r, col, d, fg, active) {
  const s = r * 2.3;
  drawTile(g, x, y, s, col, active ? '#7cc4ff' : 'rgba(255,255,255,0.28)', (active ? 3 : 1.5) * d);
  drawIcon(g, n.device_type, x, y, s * 0.78);
  g.fillStyle = fg; g.font = `${Math.max(10 * d, 11 * d)}px sans-serif`; g.textAlign = 'center'; g.textBaseline = 'top';
  g.fillText(n.name || n.hostname, x, y + s / 2 + 4 * d); g.textAlign = 'start'; g.textBaseline = 'alphabetic';
}

class Map3D {
    constructor(canvas, onSelect) {
      this.c = canvas; this.ctx = canvas.getContext('2d'); this.onSelect = onSelect || (() => {});
      this.nodes = []; this.edges = []; this.byId = {}; this.screen = [];
      this.yaw = 0.45; this.pitch = 0.3; this.dist = 12; this.target = { x: 0, y: 0.7, z: 0 }; this.fitted = false;
      this.selected = null; this.hover = null; this.filter = { layer: '', type: '', query: '' };
      this.auto = true; this.running = false; this.pointers = new Map(); this.moved = 0; this.label = {};
      this._bind();
    }
    setLabels(l) { this.label = l || {}; }
    setData(topo) {
      this.nodes = topo.nodes || []; this.edges = topo.edges || []; this.byId = {};
      this.nodes.forEach(n => (this.byId[n.id] = n));
      if (this.selected && !this.byId[this.selected]) this.selected = null;
      this._bounds();
      if (!this.fitted && this.nodes.length) { this.resetView(); this.fitted = true; }
    }
    _bounds() {
      const xs = this.nodes.map(n => n.x), ys = this.nodes.map(n => n.y);
      this.b = { minX: Math.min(0, ...xs), maxX: Math.max(0, ...xs), minY: Math.min(0, ...ys), maxY: Math.max(0, ...ys) };
      const layers = {}; this.nodes.forEach(n => { (layers[n.layer || 'unknown'] = layers[n.layer || 'unknown'] || []).push(n.y); });
      this.layerY = Object.fromEntries(Object.entries(layers).map(([k, v]) => [k, v.reduce((a, c) => a + c, 0) / v.length]));
    }
    resetView() {
      const b = this.b || { minX: -3, maxX: 3, minY: -2, maxY: 3 };
      this.target = { x: (b.minX + b.maxX) / 2, y: (b.minY + b.maxY) / 2, z: 0 };
      this.dist = Math.max(8, (b.maxX - b.minX) * 0.46 + (b.maxY - b.minY) * 0.42 + 2.4);
      this.yaw = 0.45; this.pitch = 0.3; this.auto = true;
    }
    setFilter(f) { this.filter = Object.assign({}, this.filter, f); }
    matches(n) {
      const f = this.filter, q = (f.query || '').toLowerCase();
      if (f.layer && n.layer !== f.layer) return false;
      if (f.type && n.device_type !== f.type) return false;
      if (q && !(`${n.name || n.hostname} ${n.ip || ''} ${n.vendor || ''} ${n.model || ''}`.toLowerCase().includes(q))) return false;
      return true;
    }
    select(id) { this.selected = id; this.onSelect(id ? this.byId[id] : null); }
    focus(id) { const n = this.byId[id]; if (n) { this.target = { x: n.x, y: n.y, z: n.z }; this.dist = Math.min(this.dist, 9); this.auto = false; } }
    start() { if (this.running) return; this.running = true; const loop = t => { if (!this.running) return; this.draw(t); requestAnimationFrame(loop); }; requestAnimationFrame(loop); }
    stop() { this.running = false; }
    resize() {
      const r = this.c.getBoundingClientRect(), d = window.devicePixelRatio || 1;
      this.c.width = Math.max(300, r.width * d); this.c.height = Math.max(300, r.height * d); this.d = d;
    }
    project(p) {
      let x = p.x - this.target.x, y = p.y - this.target.y, z = p.z - this.target.z;
      const cy = Math.cos(this.yaw), sy = Math.sin(this.yaw), cp = Math.cos(this.pitch), sp = Math.sin(this.pitch);
      let x1 = x * cy + z * sy, z1 = -x * sy + z * cy;
      let y1 = y * cp - z1 * sp, z2 = y * sp + z1 * cp + this.dist;
      if (z2 < 0.5) return null;
      const f = this.c.height * 0.95, s = f / z2;
      return { x: this.c.width / 2 + x1 * s, y: this.c.height / 2 - y1 * s, s, z: z2 };
    }
    draw(t) {
      if (!this.c.width) this.resize();
      const g = this.ctx, W = this.c.width, H = this.c.height, d = this.d || 1, css = getComputedStyle(this.c);
      const fg = css.getPropertyValue('--fg').trim() || '#e6edf7', muted = css.getPropertyValue('--muted').trim() || '#8b97ab';
      g.clearRect(0, 0, W, H);
      if (this.auto && !this.pointers.size) this.yaw += 0.0025;
      // layer plates
      const hx = (this.b ? Math.max(Math.abs(this.b.minX), Math.abs(this.b.maxX)) : 6) + 1.6;
      Object.entries(this.layerY || {}).filter(([k]) => k !== 'unknown').forEach(([k, y]) => {
        const c = [[-hx, y - 0.55, -2.2], [hx, y - 0.55, -2.2], [hx, y - 0.55, 2.2], [-hx, y - 0.55, 2.2]].map(p => this.project({ x: p[0], y: p[1], z: p[2] }));
        if (c.some(p => !p)) return;
        g.beginPath(); c.forEach((p, i) => (i ? g.lineTo(p.x, p.y) : g.moveTo(p.x, p.y))); g.closePath();
        g.fillStyle = 'rgba(120,150,200,0.07)'; g.fill(); g.strokeStyle = 'rgba(120,150,200,0.22)'; g.lineWidth = d; g.stroke();
        g.fillStyle = muted; g.font = `${11 * d}px sans-serif`; g.fillText((this.label[k] || k).toUpperCase(), c[0].x + 6 * d, c[0].y - 4 * d);
      });
      const P = {}; this.nodes.forEach(n => { P[n.id] = this.project(n); });
      // edges
      this.edges.forEach(e => {
        const a = P[e.a], b = P[e.b]; if (!a || !b) return;
        const na = this.byId[e.a], nb = this.byId[e.b], on = this.matches(na) || this.matches(nb);
        const sel = this.selected && (e.a === this.selected || e.b === this.selected);
        g.beginPath(); g.moveTo(a.x, a.y); g.lineTo(b.x, b.y);
        g.setLineDash(e.confirmed ? [] : [6 * d, 5 * d]);
        g.strokeStyle = e.status !== 'up' ? '#ff4d5e' : (e.confirmed ? (sel ? '#7cc4ff' : 'rgba(90,160,255,0.65)') : (sel ? '#cfd8e6' : 'rgba(160,172,190,0.5)'));
        g.globalAlpha = on ? 1 : 0.15; g.lineWidth = (sel ? 3 : 1.6) * d; g.stroke(); g.setLineDash([]); g.globalAlpha = 1;
      });
      // nodes, far to near
      this.screen = [];
      this.nodes.filter(n => P[n.id]).sort((a, b) => P[b.id].z - P[a.id].z).forEach(n => {
        const p = P[n.id], r = Math.max(8 * d, 0.46 * p.s), on = this.matches(n), col = HEALTH[n.health] || HEALTH.ok;
        this.screen.push({ id: n.id, x: p.x, y: p.y, r });
        g.globalAlpha = on ? 1 : 0.18;
        if (n.health === 'incident' || n.health === 'down' || n.id === this.selected) {
          const pulse = n.health === 'incident' ? 0.5 + 0.5 * Math.sin(t / 220) : 0.6;
          g.beginPath(); g.arc(p.x, p.y, r * (1.5 + 0.35 * pulse), 0, 7); g.fillStyle = n.id === this.selected ? 'rgba(124,196,255,0.28)' : col + '44'; g.fill();
        }
        drawNode(g, n, p.x, p.y, r, col, d, fg, n.id === this.selected || n.id === this.hover);
        g.globalAlpha = 1;
      });
    }
    pick(ev) {
      const r = this.c.getBoundingClientRect(), d = this.d || 1, x = (ev.clientX - r.left) * d, y = (ev.clientY - r.top) * d;
      let best = null, bd = 1e9;
      this.screen.forEach(s => { const q = Math.hypot(s.x - x, s.y - y); if (q <= s.r + 8 * d && q < bd) { bd = q; best = s.id; } });
      return best;
    }
    _bind() {
      const c = this.c; c.style.touchAction = 'none';
      c.addEventListener('pointerdown', e => { c.setPointerCapture(e.pointerId); this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY }); this.moved = 0; });
      c.addEventListener('pointermove', e => {
        const p = this.pointers.get(e.pointerId);
        if (!p) { const h = this.pick(e); if (h !== this.hover) { this.hover = h; c.style.cursor = h ? 'pointer' : 'grab'; } return; }
        if (this.pointers.size === 2) {
          const [a, b] = [...this.pointers.values()], before = Math.hypot(a.x - b.x, a.y - b.y);
          p.x = e.clientX; p.y = e.clientY; const [a2, b2] = [...this.pointers.values()], after = Math.hypot(a2.x - b2.x, a2.y - b2.y);
          this.dist = Math.min(40, Math.max(4, this.dist * (before / (after || 1)))); this.moved += 10; return;
        }
        const dx = e.clientX - p.x, dy = e.clientY - p.y; p.x = e.clientX; p.y = e.clientY; this.moved += Math.abs(dx) + Math.abs(dy);
        this.yaw -= dx * 0.008; this.pitch = Math.max(-1.2, Math.min(1.2, this.pitch + dy * 0.006)); this.auto = false;
      });
      const up = e => { if (this.pointers.has(e.pointerId) && this.pointers.size === 1 && this.moved < 6) this.select(this.pick(e)); this.pointers.delete(e.pointerId); };
      c.addEventListener('pointerup', up); c.addEventListener('pointercancel', e => this.pointers.delete(e.pointerId));
      c.addEventListener('wheel', e => { e.preventDefault(); this.dist = Math.min(40, Math.max(4, this.dist * (e.deltaY > 0 ? 1.1 : 0.9))); }, { passive: false });
    }
  }
  window.Map3D = Map3D;
})();

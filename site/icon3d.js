/* AgentLeash 3D mark: a chrome shield with a floating leash ring, drawn with plain canvas 2D (no libraries, no requests).
   AL3D.draw(ctx, w, h, { yaw, pitch, scale, cx, cy }) draws one frame; the site spins `yaw`, the exporter fixes it. */
(() => {
  const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]], dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
  const norm = (a) => { const l = Math.hypot(a[0], a[1], a[2]) || 1; return [a[0] / l, a[1] / l, a[2] / l]; };
  const centre = (v) => v.reduce((s, p) => [s[0] + p[0] / v.length, s[1] + p[1] / v.length, s[2] + p[2] / v.length], [0, 0, 0]);

  // ---- shield outline (y up), same silhouette as the flat logo: peak, sloped shoulders, straight sides, curved to a tip ----
  const half = [[0, 1.0], [0.88, 0.72], [0.88, 0.04]];
  for (let i = 1; i <= 16; i++) { const u = i / 16, a = (1 - u) * (1 - u), b = 2 * (1 - u) * u, c = u * u; half.push([a * 0.88 + b * 0.84 + c * 0, a * 0.04 + b * -0.72 + c * -1.08]); }
  const coarse = half.concat(half.slice(1, -1).reverse().map((q) => [-q[0], q[1]]));
  const outline = []; coarse.forEach((p, i) => { const q = coarse[(i + 1) % coarse.length]; outline.push(p, [p[0] + (q[0] - p[0]) / 3, p[1] + (q[1] - p[1]) / 3], [p[0] + 2 * (q[0] - p[0]) / 3, p[1] + 2 * (q[1] - p[1]) / 3]); });

  const D = 0.26, B = 0.09, INSET = 0.86;
  const faces = [];
  const add = (v, kind, n) => faces.push({ v, kind, n });
  (() => {
    const inner = outline.map((q) => [q[0] * INSET, q[1] * INSET + 0.0]), n = outline.length;
    const P = (q, z) => [q[0], q[1], z];
    for (let i = 0; i < n; i++) {
      const j = (i + 1) % n;
      add([P(inner[i], D), P(inner[j], D), P(outline[j], D - B), P(outline[i], D - B)], 'bevel');
      add([P(outline[i], D - B), P(outline[j], D - B), P(outline[j], -D + B), P(outline[i], -D + B)], 'side');
      add([P(outline[i], -D + B), P(outline[j], -D + B), P(inner[j], -D), P(inner[i], -D)], 'bevel');
    }
    add(inner.map((q) => P(q, D)), 'front', [0, 0, 1]);
    add(inner.map((q) => P(q, -D)).reverse(), 'back', [0, 0, -1]);
    // orient every shield face away from the middle (convex solid), whatever its winding
    faces.forEach((f) => { if (!f.n) { f.n = norm(cross(sub(f.v[1], f.v[0]), sub(f.v[2], f.v[0]))); } if (dot(f.n, centre(f.v)) < 0 && f.kind !== 'front' && f.kind !== 'back') f.n = f.n.map((x) => -x); });
  })();
  // ---- leash ring (torus) and the short leash bar, floating in front of the plate ----
  (() => {
    const R = 0.34, r = 0.1, U = 72, Vn = 24, cz = D + 0.2, cx = 0.16, cy = 0.02;
    const tube = (u) => { const a = u / U * Math.PI * 2; return [cx + R * Math.cos(a), cy + R * Math.sin(a), cz]; };
    const pt = (u, v) => { const a = u / U * Math.PI * 2, b = v / Vn * Math.PI * 2, rr = R + r * Math.cos(b); return [cx + rr * Math.cos(a), cy + rr * Math.sin(a), cz + r * Math.sin(b)]; };
    for (let u = 0; u < U; u++) for (let v = 0; v < Vn; v++) { const q = [pt(u, v), pt(u + 1, v), pt(u + 1, v + 1), pt(u, v + 1)]; add(q, 'ring', norm(sub(centre(q), tube(u + 0.5)))); }
    const hx0 = -0.66, hx1 = cx - R + 0.02, hr = 0.075, S = 20, L = 8;
    const bp = (t, a) => [hx0 + (hx1 - hx0) * t, cy + hr * Math.cos(a), cz + hr * Math.sin(a)];
    for (let t = 0; t < L; t++) for (let k = 0; k < S; k++) { const a0 = k / S * Math.PI * 2, a1 = (k + 1) / S * Math.PI * 2, q = [bp(t / L, a0), bp((t + 1) / L, a0), bp((t + 1) / L, a1), bp(t / L, a1)]; const c = centre(q); add(q, 'ring', norm([0, c[1] - cy, c[2] - cz])); }
    const cap = []; for (let k = 0; k < S; k++) cap.push(bp(0, k / S * Math.PI * 2)); add(cap, 'ring', [-1, 0, 0]);
  })();

  const rot = (p, cy_, sy_, cp, sp) => { const x = p[0] * cy_ + p[2] * sy_, z = -p[0] * sy_ + p[2] * cy_; return [x, p[1] * cp - z * sp, p[1] * sp + z * cp]; };
  const L1 = norm([-0.45, 0.7, 0.75]), L2 = norm([0.8, -0.2, 0.4]), H = norm([L1[0], L1[1], L1[2] + 1]);

  function shade(kind, n) {
    const d1 = Math.max(0, dot(n, L1)), d2 = Math.max(0, dot(n, L2)), s = Math.pow(Math.max(0, dot(n, H)), kind === 'ring' ? 36 : 22);
    const env = 0.5 + 0.5 * n[1], rim = Math.pow(1 - Math.abs(n[2]), 3);
    let v;
    if (kind === 'front' || kind === 'back') v = 16 + 34 * d1 + 140 * s + 16 * env;
    else if (kind === 'bevel') v = 64 + 120 * d1 + 70 * d2 + 90 * s + 40 * env;
    else if (kind === 'side') v = 50 + 90 * d1 + 50 * d2 + 70 * rim;
    else v = 90 + 130 * d1 + 60 * d2 + 150 * s + 55 * env + 40 * rim;
    v = Math.max(0, Math.min(255, v));
    return `rgb(${Math.round(v)},${Math.round(v)},${Math.round(Math.min(255, v + 6))})`;
  }

  function draw(ctx, w, h, o = {}) {
    const yaw = o.yaw || 0, pitch = o.pitch == null ? -0.2 : o.pitch, sc = (o.scale || 0.42) * Math.min(w, h), cx = o.cx == null ? w / 2 : o.cx, cy = o.cy == null ? h / 2 : o.cy;
    const cyw = Math.cos(yaw), syw = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch), F = 4.2, out = [];
    for (const f of faces) {
      const n = rot(f.n, cyw, syw, cp, sp);
      if (n[2] <= 0.02) continue;
      const pts = f.v.map((p) => rot(p, cyw, syw, cp, sp));
      out.push({ f, n, pts, z: pts.reduce((s, p) => s + p[2], 0) / pts.length });
    }
    const frontIn = out.some((q) => q.f.kind === 'front'), byZ = (a, b) => a.z - b.z;
    const body = out.filter((q) => q.f.kind !== 'ring').sort(byZ), ring = out.filter((q) => q.f.kind === 'ring').sort(byZ);
    out.length = 0; (frontIn ? body.concat(ring) : ring.concat(body)).forEach((q) => out.push(q));
    ctx.save(); ctx.lineJoin = 'round';
    for (const q of out) {
      const plate = q.f.kind === 'front' || q.f.kind === 'back', col = plate ? '#0c0c0e' : shade(q.f.kind, q.n);
      ctx.beginPath();
      q.pts.forEach((p, i) => { const k = F / (F - p[2]), x = cx + p[0] * k * sc, y = cy - p[1] * k * sc; if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y); });
      ctx.closePath(); ctx.fillStyle = col; ctx.fill(); ctx.strokeStyle = col; ctx.lineWidth = Math.max(0.6, sc * 0.004); ctx.stroke();
      if (plate) { // dark glass: a soft light pool and a diagonal sheen that glide across the plate as it turns
        const side = q.f.kind === 'front' ? 1 : -1, P2 = (x, y) => { const r = rot([x, y, side * D], cyw, syw, cp, sp), k = F / (F - r[2]); return [cx + r[0] * k * sc, cy - r[1] * k * sc]; };
        ctx.save(); ctx.clip();
        const hx = -0.55 * Math.sin(yaw + 0.5) * side, hy = 0.42, hc = P2(hx, hy), hr = 0.95 * sc;
        const g = ctx.createRadialGradient(hc[0], hc[1], 0, hc[0], hc[1], hr); g.addColorStop(0, 'rgba(255,255,255,0.46)'); g.addColorStop(0.45, 'rgba(255,255,255,0.12)'); g.addColorStop(1, 'rgba(255,255,255,0)'); ctx.fillStyle = g; ctx.fillRect(cx - 2 * sc, cy - 2 * sc, 4 * sc, 4 * sc);
        const t = 0.5 + 0.5 * Math.sin(yaw * 1.0 + 1.2), a0 = P2(-0.9 + 1.8 * t - 0.5, 1), a1 = P2(-0.9 + 1.8 * t + 0.5, -1), sg = ctx.createLinearGradient(a0[0], a0[1], a1[0], a1[1]);
        sg.addColorStop(0, 'rgba(255,255,255,0)'); sg.addColorStop(0.5, 'rgba(255,255,255,0.20)'); sg.addColorStop(1, 'rgba(255,255,255,0)'); ctx.fillStyle = sg; ctx.fillRect(cx - 2 * sc, cy - 2 * sc, 4 * sc, 4 * sc);
        ctx.restore(); }
    }
    ctx.restore();
  }
  window.AL3D = { draw };
})();

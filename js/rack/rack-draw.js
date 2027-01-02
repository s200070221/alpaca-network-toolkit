// ── 機櫃設計器的設備前／後視圖與機櫃圖（RK1）──────────────────────────────
// 只把「要畫什麼」畫成 SVG 字串，不碰 DOM；所有文字一律跳脫。
// 座標單位為 mm：設備面板寬 483（19 吋含掛耳），掛耳各 EAR，機身 x 0～BODY_W（掛耳內側起算），
// 高 = U × 44.45 − 0.8（上下各留 0.4 間隙）。機型目錄（rack-catalog.js）的 front／rear 元件清單以機身座標描述。
// 元件 t：bays（硬碟槽格）、grille（進風格柵）、rect（色塊）、module（可抽換模組外框＋把手）、psu、fan、slots（PCIe 擋片）、
// ports（埠排）、led、btn（電源鍵）、usb、vga、label（型號等文字）、line、honey（蜂巢網）。
(function () {
  'use strict';
  const U_MM = 44.45, FACE_W = 482.6, EAR = 16, BODY_W = FACE_W - EAR * 2;
  const xe = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const n2 = v => Math.round(v * 100) / 100;
  const COLOR_RE = /^#[0-9a-fA-F]{3,8}$/;
  const col = (c, def) => (typeof c === 'string' && COLOR_RE.test(c) ? c : def);
  const R = (x, y, w, h, fill, o) => `<rect x="${n2(x)}" y="${n2(y)}" width="${n2(Math.max(0, w))}" height="${n2(Math.max(0, h))}"${o && o.rx ? ` rx="${o.rx}"` : ''} fill="${fill}"${o && o.stroke ? ` stroke="${o.stroke}" stroke-width="${o.sw || 0.5}"` : ''}${o && o.op != null ? ` opacity="${o.op}"` : ''}/>`;
  const C = (x, y, r, fill, o) => `<circle cx="${n2(x)}" cy="${n2(y)}" r="${n2(r)}" fill="${fill}"${o && o.stroke ? ` stroke="${o.stroke}" stroke-width="${o.sw || 0.5}"` : ''}/>`;
  const L = (x1, y1, x2, y2, st, w) => `<line x1="${n2(x1)}" y1="${n2(y1)}" x2="${n2(x2)}" y2="${n2(y2)}" stroke="${st}" stroke-width="${w || 0.5}"/>`;
  const T = (x, y, s, size, fill, anchor, weight) => `<text x="${n2(x)}" y="${n2(y)}" font-size="${size}" fill="${fill}" font-family="Arial,Helvetica,sans-serif"${anchor ? ` text-anchor="${anchor}"` : ''}${weight ? ` font-weight="${weight}"` : ''}>${xe(s)}</text>`;
  const heightMm = u => u * U_MM - 0.8;

  // 硬碟槽：cols×rows 格，vert＝托盤直立（2U 的 2.5 吋）；kind＝sff｜lff｜nvme｜dfm（Pure）｜blank；filled 為實際裝碟數（預設全裝）
  function bays(e, P) {
    const cols = e.cols || 1, rows = e.rows || 1, gap = e.gap == null ? 0.8 : e.gap;
    const cw = (e.w - gap * (cols - 1)) / cols, ch = (e.h - gap * (rows - 1)) / rows;
    const tray = col(e.color, P.tray), latch = col(e.latch, P.latch), led = col(e.led, '#22c55e');
    const filled = e.filled == null ? cols * rows : e.filled;
    let s = R(e.x - 0.6, e.y - 0.6, e.w + 1.2, e.h + 1.2, col(e.cage, P.cage));
    for (let r = 0, i = 0; r < rows; r++) for (let c = 0; c < cols; c++, i++) {
      const x = e.x + c * (cw + gap), y = e.y + r * (ch + gap);
      if (i >= filled) { s += R(x, y, cw, ch, col(e.empty, P.emptyBay), { rx: 0.6 }); s += vents(x + cw * 0.2, y + ch * 0.2, cw * 0.6, ch * 0.6, P.ventLine, e.vert); continue; }
      s += R(x, y, cw, ch, tray, { rx: 0.8 });
      if (e.kind === 'dfm') {
        // Pure DirectFlash：直立模組，上方把手、中段橘色細條
        s += R(x + cw * 0.15, y + ch * 0.06, cw * 0.7, ch * 0.08, latch, { rx: 0.5 }) + R(x + cw * 0.46, y + ch * 0.36, cw * 0.08, ch * 0.3, col(e.accent, '#fe5000'), { rx: 0.3 }) + C(x + cw / 2, y + ch * 0.88, Math.min(cw, ch) * 0.08, led);
      } else if (e.vert) {
        // 直立托盤：上方釋放鈕、下方把手長條、兩個 LED 在頂端
        s += R(x + cw * 0.18, y + ch * 0.62, cw * 0.64, ch * 0.32, latch, { rx: 0.6 }) + vents(x + cw * 0.22, y + ch * 0.14, cw * 0.56, ch * 0.42, P.ventLine, true)
          + C(x + cw * 0.32, y + ch * 0.06, Math.min(cw * 0.1, 0.9), led) + C(x + cw * 0.68, y + ch * 0.06, Math.min(cw * 0.1, 0.9), '#60a5fa');
      } else {
        // 橫放托盤：左側把手、右側 LED
        s += R(x + cw * 0.05, y + ch * 0.2, cw * 0.32, ch * 0.6, latch, { rx: 0.6 }) + vents(x + cw * 0.42, y + ch * 0.22, cw * 0.44, ch * 0.56, P.ventLine, false)
          + C(x + cw * 0.93, y + ch * 0.3, Math.min(ch * 0.09, 0.9), led) + C(x + cw * 0.93, y + ch * 0.7, Math.min(ch * 0.09, 0.9), '#60a5fa');
      }
    }
    return s;
  }
  // 托盤／擋板上的散熱細條
  function vents(x, y, w, h, st, vert) {
    let s = '';
    if (vert) { const n = Math.max(2, Math.floor(h / 2.2)); for (let i = 0; i < n; i++) s += L(x, y + (i + 0.5) * h / n, x + w, y + (i + 0.5) * h / n, st, 0.45); }
    else { const n = Math.max(2, Math.floor(w / 2.2)); for (let i = 0; i < n; i++) s += L(x + (i + 0.5) * w / n, y, x + (i + 0.5) * w / n, y + h, st, 0.45); }
    return s;
  }
  // 進風格柵：pat＝hex（蜂巢）｜slot（長條孔）｜dot（圓孔）｜mesh（細網）
  function grille(e, P) {
    const bg = col(e.color, P.grilleBg), hole = col(e.hole, P.hole);
    let s = R(e.x, e.y, e.w, e.h, bg, { rx: e.rx || 0 });
    const pat = e.pat || 'hex';
    if (pat === 'slot') {
      const pitch = e.pitch || 3.2, n = Math.floor((e.w - 2) / pitch);
      for (let i = 0; i < n; i++) s += R(e.x + 1.5 + i * pitch, e.y + e.h * 0.15, pitch * 0.45, e.h * 0.7, hole, { rx: 0.6 });
    } else if (pat === 'dot' || pat === 'mesh') {
      const p = e.pitch || (pat === 'mesh' ? 1.8 : 2.6), r = pat === 'mesh' ? 0.5 : 0.75;
      for (let y = e.y + p / 2, row = 0; y < e.y + e.h - r; y += p * 0.87, row++) for (let x = e.x + p / 2 + (row % 2) * p / 2; x < e.x + e.w - r; x += p) s += C(x, y, r, hole);
    } else {
      // 蜂巢：六角孔以小多邊形近似
      const p = e.pitch || 3.4, r = p * 0.42;
      for (let y = e.y + r + 0.6, row = 0; y < e.y + e.h - r * 0.8; y += p * 0.86, row++) {
        for (let x = e.x + r + 0.6 + (row % 2) * p / 2; x < e.x + e.w - r * 0.8; x += p) {
          const pts = [0, 1, 2, 3, 4, 5].map(k => { const a = Math.PI / 3 * k + Math.PI / 6; return n2(x + r * Math.cos(a)) + ',' + n2(y + r * Math.sin(a)); }).join(' ');
          s += `<polygon points="${pts}" fill="${hole}"/>`;
        }
      }
    }
    return s;
  }
  // 可抽換模組（控制器、IOM、節點）：外框、兩側把手、下方標籤條
  function modBox(e, P) {
    let s = R(e.x, e.y, e.w, e.h, col(e.color, P.module), { rx: 1, stroke: P.edge, sw: 0.5 });
    if (e.handle !== false) {
      const hw = Math.min(10, e.w * 0.05);
      s += R(e.x + 1.5, e.y + e.h * 0.2, hw, e.h * 0.6, col(e.latch, P.latch), { rx: 1 }) + R(e.x + e.w - 1.5 - hw, e.y + e.h * 0.2, hw, e.h * 0.6, col(e.latch, P.latch), { rx: 1 });
    }
    return s + (e.children || []).map(c => draw1(Object.assign({}, c, { x: e.x + c.x, y: e.y + c.y }), P)).join('');
  }
  // 電源供應器：外框、風扇圓、把手、C14 插座與狀態燈
  function psu(e, P) {
    const fill = col(e.color, P.psu);
    let s = R(e.x, e.y, e.w, e.h, fill, { rx: 0.8, stroke: P.edge, sw: 0.4 });
    const fr = Math.min(e.h * 0.38, e.w * 0.18), fx = e.x + fr + 2, fy = e.y + e.h / 2;
    s += C(fx, fy, fr, P.hole) + C(fx, fy, fr * 0.25, fill);
    for (let k = 0; k < 4; k++) { const a = Math.PI / 2 * k + 0.4; s += L(fx, fy, fx + fr * 0.95 * Math.cos(a), fy + fr * 0.95 * Math.sin(a), fill, 0.6); }
    const ix = fx + fr + 3, iw = Math.min(9, e.w * 0.22), ih = Math.min(e.h * 0.55, 7);
    s += R(ix, fy - ih / 2, iw, ih, '#0b0c0e', { rx: 1 }) + R(ix + iw * 0.25, fy - ih * 0.18, iw * 0.12, ih * 0.36, '#3f444a') + R(ix + iw * 0.63, fy - ih * 0.18, iw * 0.12, ih * 0.36, '#3f444a');
    s += C(ix + iw + 2.5, fy, 0.9, '#22c55e');
    if (e.w - (ix + iw + 6 - e.x) > 8) s += R(e.x + e.w - 7, e.y + e.h * 0.15, 4.5, e.h * 0.7, col(e.latch, P.latch), { rx: 1 });
    return s;
  }
  function fan(e, P) {
    const n = e.n || 1, w = e.w / n;
    let s = '';
    for (let i = 0; i < n; i++) {
      const x = e.x + i * w, r = Math.min(w, e.h) * 0.42, cx = x + w / 2, cy = e.y + e.h / 2;
      s += R(x + 0.4, e.y, w - 0.8, e.h, col(e.color, P.module), { rx: 1, stroke: P.edge, sw: 0.4 }) + C(cx, cy, r, P.hole);
      for (let k = 1; k <= 3; k++) s += C(cx, cy, r * k / 3.4, 'none', { stroke: P.ventLine, sw: 0.5 });
      s += C(cx, cy, r * 0.2, col(e.color, P.module));
    }
    return s;
  }
  // PCIe 擋片：直立（vert）或橫放長條，每片有通風孔與固定螺絲
  function slots(e, P) {
    const n = e.n || 1, vert = !!e.vert, gap = 1;
    const sw = vert ? (e.w - gap * (n - 1)) / n : e.w, sh = vert ? e.h : (e.h - gap * (n - 1)) / n;
    let s = '';
    for (let i = 0; i < n; i++) {
      const x = vert ? e.x + i * (sw + gap) : e.x, y = vert ? e.y : e.y + i * (sh + gap);
      s += R(x, y, sw, sh, col(e.color, P.slot), { rx: 0.4, stroke: P.edge, sw: 0.3 });
      s += vert ? vents(x + sw * 0.25, y + sh * 0.12, sw * 0.5, sh * 0.6, P.ventLine, true) : vents(x + sw * 0.1, y + sh * 0.25, sw * 0.7, sh * 0.5, P.ventLine, false);
      s += vert ? C(x + sw / 2, y + sh - 2, 0.9, P.latch) : C(x + sw - 2, y + sh / 2, 0.9, P.latch);
    }
    return s;
  }
  // 埠排：kind＝rj45｜sfp｜qsfp｜lc（光纖配線）｜sas｜usbc；rows＝1｜2（上下交錯，交換器常見）；n 為總數
  // 埠對埠接線（RK6）：rack() 畫某台設備前設定 PORT_CTX = {names:[[…]], used:Set(小寫埠名), pick:'埠名', k}
  let PORT_CTX = null;
  function ports(e, P) {
    const names = PORT_CTX ? (PORT_CTX.names[PORT_CTX.k++] || []) : [];
    const n = e.n || 1, rows = e.rows || 1, per = Math.ceil(n / rows), gap = e.gap == null ? 0.9 : e.gap, grp = e.group || 0;
    const groups = grp ? Math.ceil(per / grp) - 1 : 0, gg = grp ? 2.2 : 0;
    const pw = (e.w - gap * (per - 1) - groups * gg) / per, ph = (e.h - gap * (rows - 1)) / rows;
    let s = '';
    for (let r = 0, i = 0; r < rows; r++) for (let c = 0; c < per && i < n; c++, i++) {
      const x = e.x + c * (pw + gap) + (grp ? Math.floor(c / grp) * gg : 0), y = e.y + r * (ph + gap);
      s += port1(e.kind, x, y, pw, ph, r === 1, e, P);
      // 有名稱的埠加透明熱區；已接線綠框、接線模式選中的第一個埠亮框
      const nm = names[i];
      if (nm) {
        const lc = String(nm).toLowerCase(), on = PORT_CTX.pick && String(PORT_CTX.pick).toLowerCase() === lc, used = PORT_CTX.used && PORT_CTX.used.has(lc);
        s += `<rect class="rk-port" x="${n2(x - 0.4)}" y="${n2(y - 0.4)}" width="${n2(pw + 0.8)}" height="${n2(ph + 0.8)}" fill="transparent"${on ? ' stroke="#38bdf8" stroke-width="1.4"' : used ? ' stroke="#22c55e" stroke-width="0.9"' : ''} data-rk-port="${xe(nm)}"><title>${xe(nm)}</title></rect>`;
      }
    }
    return s;
  }
  function port1(kind, x, y, w, h, flip, e, P) {
    const hole = '#08090b', metal = col(e.metal, '#a7adb3');
    if (kind === 'sfp' || kind === 'qsfp' || kind === 'sas') {
      let s = R(x, y, w, h, metal, { rx: 0.3 }) + R(x + w * 0.1, y + h * 0.14, w * 0.8, h * 0.72, hole, { rx: 0.3 });
      if (kind === 'qsfp') s += R(x + w * 0.1, y + h * (flip ? 0.7 : 0.14), w * 0.8, h * 0.16, '#3b4148');
      return s + C(x + w * 0.5, flip ? y + h - 0.5 : y + 0.5, Math.min(0.5, w * 0.1), '#22c55e');
    }
    if (kind === 'lc') return R(x, y, w, h, '#e5e7eb', { rx: 0.5 }) + R(x + w * 0.12, y + h * 0.25, w * 0.32, h * 0.5, '#0b6aa2', { rx: 0.3 }) + R(x + w * 0.56, y + h * 0.25, w * 0.32, h * 0.5, '#0b6aa2', { rx: 0.3 });
    if (kind === 'usbc') return R(x, y + h * 0.3, w, h * 0.4, hole, { rx: h * 0.2 });
    // RJ45：外框、方形孔、卡榫缺口在上（第二排翻轉在下）、兩個 LED
    const lw = w, s0 = R(x, y, lw, h, col(e.frame, '#c9ced3'), { rx: 0.3 }) + R(x + lw * 0.12, y + h * 0.16, lw * 0.76, h * 0.7, hole, { rx: 0.2 });
    const nt = flip ? R(x + lw * 0.36, y + h * 0.72, lw * 0.28, h * 0.14, hole) : R(x + lw * 0.36, y + h * 0.04, lw * 0.28, h * 0.14, hole);
    const ly = flip ? y + h * 0.9 : y + h * 0.08;
    return s0 + nt + R(x + lw * 0.14, ly - 0.3, lw * 0.16, 0.6, '#22c55e') + R(x + lw * 0.7, ly - 0.3, lw * 0.16, 0.6, '#f59e0b');
  }
  function draw1(e, P) {
    switch (e.t) {
      case 'bays': return bays(e, P);
      case 'grille': return grille(e, P);
      case 'rect': return R(e.x, e.y, e.w, e.h, col(e.color, P.panel), { rx: e.rx || 0, stroke: e.stroke ? P.edge : null, op: e.op });
      case 'module': return modBox(e, P);
      case 'psu': return psu(e, P);
      case 'fan': return fan(e, P);
      case 'slots': return slots(e, P);
      case 'ports': return ports(e, P);
      case 'led': return C(e.x, e.y, e.r || 0.9, col(e.color, '#22c55e'));
      case 'btn': return C(e.x, e.y, e.r || 2.2, col(e.color, '#15171a'), { stroke: col(e.ring, '#9ca3af'), sw: 0.5 }) + C(e.x, e.y, (e.r || 2.2) * 0.4, 'none', { stroke: col(e.ring, '#9ca3af'), sw: 0.45 });
      case 'usb': return R(e.x, e.y, 5.5, 2.4, '#0b0c0e', { rx: 0.3 }) + R(e.x + 0.6, e.y + 0.4, 4.3, 0.8, '#3b82f6');
      case 'vga': return R(e.x, e.y, 13, 5.5, '#1d4ed8', { rx: 1.4 }) + R(e.x + 2, e.y + 1.2, 9, 3.1, '#0b0c0e', { rx: 1 });
      case 'label': return T(e.x, e.y, e.text, e.size || 3.2, col(e.color, P.text), e.anchor, e.bold ? '700' : null);
      case 'line': return L(e.x, e.y, e.x2, e.y2, col(e.color, P.edge), e.sw || 0.5);
      default: return '';
    }
  }

  // 主題色（機型目錄 theme）：機身、托盤、把手、格柵底、孔、模組、PSU、文字
  const THEMES = {
    generic: { body: '#4a5058', ear: '#565d66', tray: '#3a3f46', latch: '#8b939c', cage: '#1f2328', emptyBay: '#2a2e33', ventLine: '#1b1e22', grilleBg: '#3d434a', hole: '#16181b', panel: '#2d3238', module: '#3b4148', psu: '#454c54', slot: '#5d646c', edge: '#16191c', text: '#e5e7eb' },
    dell: { body: '#24272b', ear: '#2f3338', tray: '#33373c', latch: '#9aa3ab', cage: '#141619', emptyBay: '#1d2023', ventLine: '#121416', grilleBg: '#2c3035', hole: '#0c0d0f', panel: '#1b1e21', module: '#30343a', psu: '#2b2f34', slot: '#3a3f45', edge: '#0d0f11', text: '#d1d5db' },
    hpe: { body: '#3a3e42', ear: '#45494e', tray: '#2d3034', latch: '#6b7177', cage: '#1a1c1f', emptyBay: '#25282c', ventLine: '#17191c', grilleBg: '#33373b', hole: '#121417', panel: '#2a2d31', module: '#383c41', psu: '#43474c', slot: '#4a4f55', edge: '#141618', text: '#e5e7eb' },
    lenovo: { body: '#1d1e20', ear: '#26282b', tray: '#2a2b2e', latch: '#c8ccd0', cage: '#111214', emptyBay: '#1a1b1d', ventLine: '#0f1011', grilleBg: '#242528', hole: '#0a0a0b', panel: '#18191b', module: '#2a2c2f', psu: '#25272a', slot: '#33363a', edge: '#0b0c0d', text: '#e5e7eb' },
    smc: { body: '#1f2124', ear: '#b9bec4', tray: '#2b2e32', latch: '#b9bec4', cage: '#121315', emptyBay: '#1b1d20', ventLine: '#101113', grilleBg: '#26292c', hole: '#0b0c0d', panel: '#17181a', module: '#2c2f33', psu: '#2a2d31', slot: '#9ca3aa', edge: '#0d0e10', text: '#e5e7eb' },
    netapp: { body: '#2b2e33', ear: '#34383d', tray: '#c4c9ce', latch: '#7c858e', cage: '#16181b', emptyBay: '#2a2d31', ventLine: '#8d959d', grilleBg: '#26292d', hole: '#101114', panel: '#1d2023', module: '#33373c', psu: '#3a3e43', slot: '#454a50', edge: '#111316', text: '#e5e7eb' },
    dellemc: { body: '#1b1e23', ear: '#262a30', tray: '#2d3138', latch: '#8f98a2', cage: '#0f1114', emptyBay: '#1a1d21', ventLine: '#111316', grilleBg: '#23272d', hole: '#0b0c0e', panel: '#16191d', module: '#2a2e35', psu: '#30353c', slot: '#3b4148', edge: '#0c0e10', text: '#e5e7eb' },
    pure: { body: '#262626', ear: '#303030', tray: '#363636', latch: '#9a9a9a', cage: '#141414', emptyBay: '#1e1e1e', ventLine: '#141414', grilleBg: '#2c2c2c', hole: '#0e0e0e', panel: '#1c1c1c', module: '#323232', psu: '#383838', slot: '#444444', edge: '#0e0e0e', text: '#f3f4f6' },
    brocade: { body: '#2e3236', ear: '#3a3f44', tray: '#33373c', latch: '#9aa3ab', cage: '#121417', emptyBay: '#1f2226', ventLine: '#121416', grilleBg: '#2a2e32', hole: '#0c0d0f', panel: '#1a1c1f', module: '#34383d', psu: '#3a3f44', slot: '#41464c', edge: '#0d0f11', text: '#e5e7eb' },
    mds: { body: '#3a4652', ear: '#46525e', tray: '#33404c', latch: '#9fb0c0', cage: '#151b21', emptyBay: '#26303a', ventLine: '#18202a', grilleBg: '#323e4a', hole: '#0f1419', panel: '#26313c', module: '#3d4955', psu: '#44505c', slot: '#4d5966', edge: '#121820', text: '#e5e7eb' },
    cisco: { body: '#3b4652', ear: '#475360', tray: '#33404c', latch: '#a2b2c2', cage: '#151b21', emptyBay: '#26303a', ventLine: '#18202a', grilleBg: '#323e4a', hole: '#0f1419', panel: '#26313c', module: '#3d4955', psu: '#44505c', slot: '#4d5966', edge: '#121820', text: '#e5e7eb' },
    arista: { body: '#1c1d1f', ear: '#27292c', tray: '#2a2c2f', latch: '#a1a6ab', cage: '#101112', emptyBay: '#1a1b1d', ventLine: '#0f1011', grilleBg: '#232528', hole: '#0a0a0b', panel: '#151618', module: '#2a2c2f', psu: '#2e3033', slot: '#383a3e', edge: '#0b0c0d', text: '#e5e7eb' },
    juniper: { body: '#2c3034', ear: '#363b40', tray: '#33373c', latch: '#9aa3ab', cage: '#121417', emptyBay: '#1f2226', ventLine: '#121416', grilleBg: '#2a2e32', hole: '#0c0d0f', panel: '#1a1c1f', module: '#34383d', psu: '#3a3f44', slot: '#41464c', edge: '#0d0f11', text: '#e5e7eb' },
    light: { body: '#d6dade', ear: '#c5cad0', tray: '#bfc5cb', latch: '#6b7280', cage: '#9aa1a8', emptyBay: '#b8bec4', ventLine: '#8b939b', grilleBg: '#c8cdd2', hole: '#6b7177', panel: '#b5bbc1', module: '#c9ced3', psu: '#bcc2c8', slot: '#aab1b8', edge: '#7c848c', text: '#1f2937' },
  };
  // 型號資料機型的系列主題（RK2）：以深色（dell）或淺色（light）主題為底，只換機身、掛耳與面板色
  const dk = (body, ear, panel) => Object.assign({}, THEMES.dell, { body, ear, panel: panel || THEMES.dell.panel });
  const lt = (body, ear, panel) => Object.assign({}, THEMES.light, { body, ear, panel: panel || THEMES.light.panel });
  Object.assign(THEMES, {
    nexus: dk('#1e2227', '#2a2f35', '#15181c'),
    forti: dk('#2b2d30', '#36393d', '#1c1e21'),
    paloalto: dk('#3d4146', '#4a4f55', '#2a2d31'),
    sonicwall: dk('#18191b', '#242629', '#101113'),
    sophos: dk('#1f2a37', '#2a3746', '#16202b'),
    zyxel: dk('#26282b', '#323539', '#1a1c1e'),
    smb: dk('#2f3a46', '#3b4756', '#232c35'),
    hpelight: lt('#cfd3d7', '#bfc4c9', '#a9afb5'),
    ubnt: lt('#d9dcdf', '#c9cdd1', '#b9bec3'),
    checkpoint: lt('#e3e6e9', '#d2d6da', '#bcc1c6'),
    apc: dk('#1b1c1e', '#26282b', '#121315'),
    eaton: dk('#222529', '#2d3136', '#17191c'),
    vertiv: dk('#1f2124', '#2a2d31', '#141518'),
    cyberpower: dk('#202326', '#2b2f33', '#15171a'),
  });
  const themeOf = spec => Object.assign({}, THEMES.generic, THEMES[spec && spec.theme] || {}, (spec && spec.colors) || {});

  // 單台設備面板（不含外層 svg）：掛耳、機身、元件、型號文字；half＝半深設備在對面那側不畫（由機櫃圖處理）
  function deviceInner(spec, face) {
    const P = themeOf(spec), u = Math.max(1, Math.min(16, spec.u | 0 || 1)), H = heightMm(u);
    const els = (face === 'rear' ? spec.rear : spec.front) || [];
    let s = R(0, 0, FACE_W, H, col(spec.ear, P.ear), { rx: 1 });
    // 掛耳上的螺絲孔（每 U 上下兩個）
    for (let i = 0; i < u; i++) { const y0 = i * U_MM; [y0 + 6.35, y0 + U_MM - 6.35 - 0.8].forEach(y => { if (y < H) { s += C(EAR / 2, y, 1.6, '#0d0e10') + C(FACE_W - EAR / 2, y, 1.6, '#0d0e10'); } }); }
    s += R(EAR, 0, BODY_W, H, P.body);
    s += `<g transform="translate(${EAR},0)">` + els.map(e => draw1(e, P)).join('') + '</g>';
    // 掛耳元件（電源鍵、LED 等）以 earL／earR 描述，座標相對各掛耳
    if (face !== 'rear') {
      (spec.earL || []).forEach(e => { s += draw1(e, P); });
      (spec.earR || []).forEach(e => { s += `<g transform="translate(${FACE_W - EAR},0)">${draw1(e, P)}</g>`; });
    }
    return s;
  }
  // 獨立 SVG（機型預覽用）
  function device(spec, face, w) {
    const u = Math.max(1, Math.min(16, (spec && spec.u) | 0 || 1)), H = heightMm(u), W = w || 480;
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${FACE_W} ${n2(H)}" width="${W}" height="${n2(W * H / FACE_W)}" role="img" aria-label="${xe(spec && spec.name)}">${deviceInner(spec || {}, face)}</svg>`;
  }

  // ── 機櫃圖 ── rack = {name,u}；items = [{id,name,u(底部),h,spec,face('front'|'rear'|'full'),sel,bad,side?}]
  // 視圖 view＝front｜rear：全深設備兩面都畫；半深設備只畫在自己那面，另一面畫淺色佔位（可放另一台半深）
  const RACK_RAIL = 22, RULER = 34, SIDE = 30, TOP = 40, BOT = 14;
  // gutter 為真時右側多留跨櫃接線標籤欄（UX101）
  const GUTTER = 200;
  function rackSize(rack, gutter) { const u = rack.u || 42; return { w: RULER * 2 + RACK_RAIL * 2 + FACE_W + SIDE * 2 + (gutter ? GUTTER : 0), h: TOP + BOT + u * U_MM, u }; }
  const hasCross = cables => (cables || []).some(c => !c.b);
  function rack(rk, items, view, o) {
    const opt = o || {}, gut = hasCross(opt.cables), sz = rackSize(rk, gut), base = rackSize(rk).w, u = sz.u, x0 = RULER + SIDE + RACK_RAIL, yOf = (uBottom, h) => TOP + (u - (uBottom + h - 1)) * U_MM;
    const dark = !!opt.dark, frame = dark ? '#1f2937' : '#374151', inner = dark ? '#0b1220' : '#111827', txt = dark ? '#cbd5e1' : '#374151';
    let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n2(sz.w)} ${n2(sz.h)}" width="${n2((opt.width || base * 0.62) * sz.w / base)}" data-rk-rack="${xe(rk.id || '')}" role="img" aria-label="${xe(rk.name)}">`;
    s += T(base / 2, 22, rk.name + (opt.title ? ' · ' + opt.title : ''), 20, txt, 'middle', '700');
    s += R(RULER + SIDE, TOP - 6, FACE_W + RACK_RAIL * 2, u * U_MM + 12, frame, { rx: 3 });
    s += R(x0, TOP, FACE_W, u * U_MM, inner);
    // U 標尺（左右兩側）與每 U 的分隔線
    for (let i = 1; i <= u; i++) {
      const y = TOP + (u - i) * U_MM;
      s += T(RULER - 4, y + U_MM / 2 + 5, String(i), 14, txt, 'end') + T(base - RULER + 4, y + U_MM / 2 + 5, String(i), 14, txt);
      s += L(x0, y, x0 + FACE_W, y, dark ? '#1e293b' : '#1f2937', 0.4);
      s += `<rect x="${x0}" y="${n2(y)}" width="${FACE_W}" height="${n2(U_MM)}" fill="transparent" data-rk-u="${i}"/>`;
    }
    // 導軌方孔
    for (let i = 0; i < u * 3; i++) { const y = TOP + i * U_MM / 3 + 4; s += R(x0 - 12, y, 5, 5, '#0b0c0e') + R(x0 + FACE_W + 7, y, 5, 5, '#0b0c0e'); }
    // 預留 U 位（RK9 N6）：斜線底紋＋名稱，畫在設備之下
    (Array.isArray(rk.resv) ? rk.resv : []).forEach(v => {
      const from = Math.max(1, v.from), to = Math.min(u, v.to); if (from > to) return;
      const y = yOf(from, to - from + 1), h = (to - from + 1) * U_MM;
      s += `<g data-rk-resv="${from}-${to}" pointer-events="none"><rect x="${n2(x0)}" y="${n2(y)}" width="${FACE_W}" height="${n2(h)}" fill="rgba(245,158,11,.12)" stroke="#f59e0b" stroke-width="1.2" stroke-dasharray="6 4"/>`;
      for (let k = -h; k < FACE_W; k += 18) s += L(x0 + Math.max(0, k), y + (k < 0 ? -k : 0), x0 + Math.min(FACE_W, k + h), y + (k + h > FACE_W ? h - (k + h - FACE_W) : h), 'rgba(245,158,11,.35)', 0.8);
      s += T(x0 + FACE_W / 2, y + Math.min(h, U_MM) / 2 + 5, (v.name ? v.name + ' · ' : '') + 'U' + from + (to > from ? '-' + to : ''), 12, '#f59e0b', 'middle', '600') + '</g>';
    });
    (items || []).forEach(it => {
      if (it.side) {
        // 0U 側邊設備（直立 PDU）：只在背面視圖畫在機櫃兩側
        if (view !== 'rear') return;
        const x = it.side === 'left' ? RULER + 2 : base - RULER - SIDE + 2, h = u * U_MM * 0.92, y = TOP + u * U_MM * 0.04;
        s += `<g data-rk-item="${xe(it.id)}" class="rk-item${it.sel ? ' rk-sel' : ''}">` + pduV(x, y, SIDE - 4, h, it) + '</g>';
        return;
      }
      const y = yOf(it.u, it.h), mine = it.face === 'full' || it.face === view;
      s += `<g data-rk-item="${xe(it.id)}" class="rk-item${it.sel ? ' rk-sel' : ''}${it.bad ? ' rk-bad' : ''}" transform="translate(${n2(x0)},${n2(y)})">`;
      const pc = opt.ports && opt.ports[it.id];
      if (mine && pc) PORT_CTX = { names: (it.face === 'full' ? pc.names[view] : pc.names.front) || [], used: pc.used, pick: pc.pick, k: 0 };
      // 轉向（RK7）：埠朝後安裝的設備在前視圖畫背面、後視圖畫正面
      const fv = it.face === 'full' ? (it.flip ? (view === 'rear' ? 'front' : 'rear') : view) : 'front';
      if (mine) { s += deviceInner(Object.assign({}, it.spec, { u: it.h }), fv); PORT_CTX = null; }
      else s += R(EAR, 0, BODY_W, heightMm(it.h), dark ? '#334155' : '#4b5563', { op: 0.35 }) + T(FACE_W / 2, heightMm(it.h) / 2 + 4, it.name, 11, '#cbd5e1', 'middle');
      if (mine && opt.names !== false) s += R(FACE_W - EAR - 150, 1.2, 148, 13, 'rgba(0,0,0,0.6)', { rx: 2 }) + T(FACE_W - EAR - 4, 11, it.name, 11, '#f9fafb', 'end', '600');
      if (it.bad) s += R(0.5, 0.5, FACE_W - 1, heightMm(it.h) - 1, 'none', { stroke: '#ef4444', sw: 2.2 });
      if (it.sel) s += R(-1, -1, FACE_W + 2, heightMm(it.h) + 2, 'none', { stroke: '#38bdf8', sw: 2 });
      // 與選取設備有接線的另一端（RK2）
      if (it.peer) s += R(0, 0, FACE_W, heightMm(it.h), 'none', { stroke: '#f59e0b', sw: 2 });
      // 故障影響（RK7 N1）：故障項目紫色虛線、中斷紅框、剩單路橘框
      if (it.imp) s += `<rect x="1.5" y="1.5" width="${n2(FACE_W - 3)}" height="${n2(heightMm(it.h) - 3)}" fill="none" stroke="${it.imp === 'target' ? '#a855f7' : it.imp === 'down' ? '#dc2626' : '#f97316'}" stroke-width="3"${it.imp === 'target' ? ' stroke-dasharray="8 4"' : ''} data-rk-imp="${it.imp}"/>`;
      if (it.heavy) s += `<rect x="1" y="1" width="${n2(FACE_W - 2)}" height="${n2(heightMm(it.h) - 2)}" fill="none" stroke="#f59e0b" stroke-width="1.6" stroke-dasharray="6 4" data-rk-heavy="1"/>`;
      // 其他工具的注意事項（R15 N2／N3）：左上角紅色「!」徽章，說明放在 title
      if (it.xw) s += `<g data-rk-xw="1"><title>${xe(it.xw)}</title><circle cx="${n2(EAR + 9)}" cy="9" r="7.5" fill="#dc2626" stroke="#fff" stroke-width="1.2"/>${T(EAR + 9, 13, '!', 12, '#fff', 'middle', '700')}</g>`;
      s += '</g>';
    });
    // 機櫃接線（RK5）：opt.cables [{a:{u,h}, b:{u,h}|null, type, label, hl}]；同櫃畫在機櫃右側導軌外的彎線（依序分道），
    // 跨櫃（b 為 null）從設備右緣拉虛線到右側標籤欄，標籤畫在欄內不蓋住設備（UX101）；同一台多筆依序往下排
    const lanes = Math.max(1, Math.floor((SIDE + RACK_RAIL - 6) / 5));
    const stack = Object.create(null);
    (opt.cables || []).forEach((c, i) => {
      // 不穩定接線（R15 N1）：交換器分析回報的接線改畫紅色粗線
      const col = c.warn ? '#ef4444' : (CABLE_COLOR[c.type] || CABLE_COLOR.eth), wdt = c.hl || c.warn ? 2.6 : 1.4, un = c.warn ? ' data-rk-unstable="1"' : '', mid = e => yOf(e.u, e.h) + heightMm(e.h) / 2;
      if (c.b) {
        const xa = x0 + FACE_W - EAR, xl = x0 + FACE_W + 4 + (i % lanes) * 5, ya = mid(c.a), yb = mid(c.b);
        s += `<path d="M${n2(xa)} ${n2(ya)} H${n2(xl)} V${n2(yb)} H${n2(xa)}" fill="none" stroke="${col}" stroke-width="${wdt}" opacity=".9" data-rk-cable="${xe(c.id || '')}"${un}/>`;
      } else {
        const key = c.a.u + ':' + c.a.h, k = stack[key] = (stack[key] || 0) + 1;
        const y = yOf(c.a.u, c.a.h) + 2 + (k - 1) * 17, xd = x0 + FACE_W - EAR, gx = base + 4;
        let lab = String(c.label || ''); if (lab.length > 25) lab = lab.slice(0, 24) + '…';
        s += `<g data-rk-cable="${xe(c.id || '')}" data-rk-cross="1"${un}>${c.title ? `<title>${xe(c.title)}</title>` : ''}${R(xd - 4, y, 4, 13, col)}`
          + `<path d="M${n2(xd)} ${n2(y + 7)} H${n2(gx)}" fill="none" stroke="${col}" stroke-width="${wdt}" stroke-dasharray="4 3" opacity=".85"/>`
          + `${R(gx, y, Math.min(GUTTER - 8, 10 + lab.length * 7.2), 15, 'rgba(0,0,0,0.75)', { rx: 2 })}${T(gx + 4, y + 11.5, lab, 12, col, 'start', '700')}</g>`;
      }
    });
    return s + '</svg>';
  }
  const CABLE_COLOR = { eth: '#60a5fa', iscsi: '#22c55e', fc: '#f97316', wan: '#c084fc', mgmt: '#facc15', trunk: '#94a3b8' };
  // 直立 PDU：長條、插座（C13 為主、每 8 個一組 C19）與上方液晶
  function pduV(x, y, w, h, it) {
    let s = R(x, y, w, h, '#1f2226', { rx: 2, stroke: '#0b0c0e', sw: 0.6 }) + R(x + 3, y + 6, w - 6, 16, '#0f766e', { rx: 1 }) + T(x + w / 2, y + 17, it.label || 'PDU', 6, '#ecfeff', 'middle', '700');
    const n = Math.floor((h - 40) / 14);
    for (let i = 0; i < n; i++) {
      const yy = y + 30 + i * 14, c19 = i % 8 === 7;
      s += R(x + w / 2 - (c19 ? 8 : 6), yy, c19 ? 16 : 12, c19 ? 10 : 9, '#0b0c0e', { rx: 1.5 });
    }
    if (it.sel) s += R(x - 1.5, y - 1.5, w + 3, h + 3, 'none', { stroke: '#38bdf8', sw: 2 });
    return s;
  }

  // SVG 座標 y 對應的 U（拖曳用）；超出範圍時夾在 1～u
  const uAt = (rk, y) => Math.max(1, Math.min(rk.u || 42, (rk.u || 42) - Math.floor((y - TOP) / U_MM)));
  const api = { device, deviceInner, rack, rackSize, hasCross, uAt, heightMm, CABLE_COLOR, THEMES, U_MM, FACE_W, EAR, BODY_W };
  if (typeof window !== 'undefined') window.RackDraw = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();

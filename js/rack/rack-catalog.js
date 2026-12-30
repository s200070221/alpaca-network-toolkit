// ── 機櫃設計器的機型目錄（RK1）──────────────────────────────────────────
// 外觀依公開規格與產品照片整理成示意（不含廠商 logo 與商標圖形，只標型號文字）；功耗與重量為典型值，規劃時以原廠規格為準。
// 每筆：{id, kind, vendor, name, u, depth('full'|'half'), w:[典型, 最大](W), psu(電源數), kg, theme, front, rear, earL?, earR?, side?}
// 元件座標單位 mm，以機身（掛耳內側，寬 BODY_W≈450.6）為原點；高 = U × 44.45 − 0.8。元件種類見 rack-draw.js。
(function () {
  'use strict';
  const W = 450.6, H = u => u * 44.45 - 0.8;
  const KINDS = ['server', 'storage', 'shelf', 'switch', 'firewall', 'fcswitch', 'patch', 'cablemgr', 'blank', 'kvm', 'ups', 'pdu', 'tray', 'wan'];

  // ── 掛耳：各家前面板控制區 ──
  const EARS = {
    dell: u => ({ earL: [0, 1, 2, 3].map(i => ({ t: 'led', x: 8, y: 6 + i * 4.2, r: 0.9, color: i ? '#9ca3af' : '#38bdf8' })), earR: [{ t: 'btn', x: 8, y: 9, r: 3 }, { t: 'usb', x: 5.2, y: H(u) - 8 }] }),
    hpe: u => ({ earL: [{ t: 'rect', x: 3, y: 4, w: 10, h: Math.min(26, H(u) - 8), color: '#5b6168', rx: 1 }], earR: [{ t: 'btn', x: 8, y: 8, r: 2.6 }, { t: 'led', x: 8, y: 15, color: '#60a5fa' }, { t: 'led', x: 8, y: 19.5 }, { t: 'led', x: 8, y: 24, color: '#22c55e' }] }),
    lenovo: u => ({ earL: [{ t: 'rect', x: 3.5, y: 4, w: 9, h: 3, color: '#e11d48', rx: 0.8 }, { t: 'led', x: 8, y: 12, color: '#60a5fa' }], earR: [{ t: 'btn', x: 8, y: 9, r: 2.8 }, { t: 'led', x: 8, y: 16 }, { t: 'usb', x: 5.2, y: H(u) - 8 }] }),
    smc: u => ({ earL: [{ t: 'btn', x: 8, y: 8, r: 2.4 }, { t: 'led', x: 8, y: 15 }, { t: 'led', x: 8, y: 19, color: '#f59e0b' }], earR: [{ t: 'led', x: 8, y: 8, color: '#60a5fa' }] }),
    storage: u => ({ earL: [{ t: 'led', x: 8, y: 7, color: '#60a5fa' }, { t: 'led', x: 8, y: 12 }], earR: [{ t: 'led', x: 8, y: 7, color: '#f59e0b' }] }),
    none: () => ({}),
  };
  // ── 伺服器前面板 ──
  // bay：{kind:'sff'|'lff', cols, rows, vert, x, w, groups}；groups＞1 時分成幾個硬碟籠（DL380／SR650 的 3×8）
  function serverFront(u, bay, o) {
    const h = H(u), out = [], top = 2.6, bh = h - 5.2;
    const gN = bay.groups || 1, gGap = 5, gw = (bay.w - gGap * (gN - 1)) / gN;
    for (let g = 0; g < gN; g++) out.push({ t: 'bays', x: bay.x + g * (gw + gGap), y: top, w: gw, h: bh, cols: bay.cols / gN, rows: bay.rows, vert: bay.vert, kind: bay.kind });
    const end = bay.x + bay.w + 4;
    if (bay.x > 10) out.push({ t: 'grille', x: 3, y: top, w: bay.x - 7, h: bh, pat: o.pat || 'hex' });
    if (W - end > 8) out.push({ t: 'grille', x: end, y: top, w: W - end - 3, h: bh, pat: o.pat || 'hex' });
    if (o.vga && bay.x > 30) out.push({ t: 'vga', x: 6, y: h - 9 });
    return out;
  }
  // ── 伺服器背面 ── psu：'sides'（左右各一，Dell）｜'right'（右側並排，HPE／Lenovo）
  function serverRear(u, psu) {
    const h = H(u), out = [];
    if (u === 1) {
      const pw = 66;
      if (psu === 'sides') out.push({ t: 'psu', x: 2, y: 2, w: pw, h: h - 4 }, { t: 'psu', x: W - pw - 2, y: 2, w: pw, h: h - 4 });
      else out.push({ t: 'psu', x: W - pw * 2 - 4, y: 2, w: pw, h: h - 4 }, { t: 'psu', x: W - pw - 2, y: 2, w: pw, h: h - 4 });
      const x0 = psu === 'sides' ? pw + 6 : 4;
      out.push({ t: 'slots', x: x0, y: 2, w: 118, h: h - 4, n: 2 });
      out.push({ t: 'ports', x: x0 + 124, y: 4, w: 13, h: 10, n: 1, kind: 'rj45' }, { t: 'usb', x: x0 + 141, y: 5 }, { t: 'usb', x: x0 + 141, y: 9.5 }, { t: 'vga', x: x0 + 150, y: 4.5 });
      out.push({ t: 'module', x: x0 + 124, y: h - 21, w: 82, h: 18, handle: false, children: [{ t: 'ports', x: 6, y: 4, w: 40, h: 10, n: 4, kind: 'sfp' }] });
      return out;
    }
    // 2U 以上：上排三組直立擴充槽，下排電源、管理埠與 OCP
    const top = h * 0.52, bot = h - top - 6;
    out.push({ t: 'slots', x: 3, y: 2, w: 118, h: top, n: 3, vert: true }, { t: 'slots', x: 150, y: 2, w: 80, h: top, n: 2, vert: true }, { t: 'slots', x: W - 121, y: 2, w: 118, h: top, n: 3, vert: true });
    const py = top + 4, pw = 92;
    if (psu === 'sides') out.push({ t: 'psu', x: 3, y: py, w: pw, h: bot }, { t: 'psu', x: W - pw - 3, y: py, w: pw, h: bot });
    else out.push({ t: 'psu', x: W - pw * 2 - 6, y: py, w: pw, h: bot }, { t: 'psu', x: W - pw - 3, y: py, w: pw, h: bot });
    const x0 = psu === 'sides' ? pw + 8 : 6;
    out.push({ t: 'ports', x: x0, y: py + 2, w: 13, h: 10, n: 1, kind: 'rj45' }, { t: 'usb', x: x0 + 17, y: py + 3 }, { t: 'usb', x: x0 + 17, y: py + 7.5 }, { t: 'vga', x: x0 + 26, y: py + 2.5 });
    out.push({ t: 'module', x: x0, y: py + 15, w: 96, h: Math.max(14, bot - 16), handle: false, children: [{ t: 'ports', x: 8, y: 3, w: 46, h: 9, n: 4, kind: 'sfp' }] });
    return out;
  }
  function server(id, vendor, name, u, theme, bay, psu, w, kg, extra) {
    const ear = (EARS[theme] || EARS.none)(u), o = extra || {};
    return Object.assign({ id, kind: 'server', vendor, name, u, depth: 'full', w, psu: 2, kg, theme, front: serverFront(u, bay, o), rear: serverRear(u, psu) }, ear);
  }
  // ── 儲存：控制器（或 IOM）上下兩片，ports 為每片的資料埠 ──
  function ctrlPair(u, opt) {
    const h = H(u), ch = (h - 6) / 2, out = [];
    for (let i = 0; i < 2; i++) {
      const y = 2 + i * (ch + 2), kids = [];
      if (opt.psuIn) kids.push({ t: 'psu', x: 14, y: 2, w: 74, h: ch - 4 });
      let x = opt.psuIn ? 94 : 16;
      (opt.ports || []).forEach(p => { const pw = p.n * (p.kind === 'rj45' ? 13 : p.kind === 'qsfp' ? 17 : 12); kids.push({ t: 'ports', x, y: Math.max(2, ch / 2 - 5), w: pw, h: Math.min(10.5, ch - 4), n: p.n, kind: p.kind }); x += pw + 6; });
      if (opt.slots) kids.push({ t: 'slots', x, y: 2, w: Math.min(W - x - 18, opt.slots * 22), h: ch - 4, n: opt.slots, vert: true });
      kids.push({ t: 'label', x: W - 20, y: ch - 3, text: i ? 'B' : 'A', size: 4, anchor: 'end', bold: true });
      out.push({ t: 'module', x: 2, y, w: W - 4, h: ch, children: kids });
    }
    return out;
  }
  // 兩側電源、中間兩片 IOM 左右並排（DS224C、ENS24、DAE 等擴充櫃）
  function shelfRear(u, iomPorts, kind) {
    const h = H(u), pw = 86, iw = (W - pw * 2 - 12) / 2, out = [{ t: 'psu', x: 2, y: 2, w: pw, h: h - 4 }, { t: 'psu', x: W - pw - 2, y: 2, w: pw, h: h - 4 }];
    for (let i = 0; i < 2; i++) out.push({ t: 'module', x: pw + 6 + i * (iw + 2), y: 2, w: iw, h: h - 4, children: [{ t: 'ports', x: 14, y: h / 2 - 7, w: iomPorts * 13, h: 10, n: iomPorts, kind: kind || 'sas' }, { t: 'label', x: iw - 14, y: h - 9, text: i ? 'B' : 'A', size: 4, anchor: 'end', bold: true }] });
    return out;
  }
  function storage(id, vendor, name, u, theme, front, rear, w, kg, kind) {
    return Object.assign({ id, kind: kind || 'storage', vendor, name, u, depth: 'full', w, psu: 2, kg, theme, front, rear }, EARS.storage(u));
  }
  const fullBays = (u, cols, rows, vert, kind, x0, x1) => [{ t: 'bays', x: x0 == null ? 4 : x0, y: 2.6, w: (x1 == null ? W - 4 : x1) - (x0 == null ? 4 : x0), h: H(u) - 5.2, cols, rows, vert, kind }];
  // ── FC／乙太網路交換器：前面為埠側 ──
  function switchFront(u, groups, o) {
    const h = H(u), out = [], rowsPerU = 2;
    // 左側管理區：管理 RJ45、console、USB、狀態燈
    out.push({ t: 'rect', x: 2, y: 2, w: 34, h: h - 4, color: o && o.mgmtColor, rx: 1 });
    out.push({ t: 'ports', x: 5, y: 4, w: 11, h: 9, n: 1, kind: 'rj45' }, { t: 'ports', x: 19, y: 4, w: 11, h: 9, n: 1, kind: 'rj45', frame: '#6b7280' }, { t: 'usb', x: 6, y: h - 8 });
    [0, 1, 2].forEach(i => out.push({ t: 'led', x: 22 + i * 4, y: h - 6, color: i ? '#9ca3af' : '#22c55e' }));
    let x = 40;
    const avail = W - x - 4, total = groups.reduce((s, g) => s + g.w, 0), gap = 5, scale = Math.min(1, (avail - gap * (groups.length - 1)) / total);
    groups.forEach(g => {
      const gw = g.w * scale, rows = Math.min(g.rows || rowsPerU * u, rowsPerU * u), gh = Math.min(h - 6, rows * 11.5);
      out.push({ t: 'ports', x, y: (h - gh) / 2, w: gw, h: gh, n: g.n, kind: g.kind, rows, group: g.group || 0 });
      x += gw + gap;
    });
    return out;
  }
  function switchRear(u, nPsu, nFan) {
    const h = H(u), out = [], pw = 72;
    for (let i = 0; i < nPsu; i++) out.push({ t: 'psu', x: 3 + i * (pw + 3), y: 2, w: pw, h: Math.min(h - 4, 40) });
    out.push({ t: 'fan', x: W - 3 - nFan * 34, y: 2, w: nFan * 34, h: Math.min(h - 4, 40), n: nFan });
    if (u > 1) out.push({ t: 'grille', x: 3, y: 44, w: W - 6, h: h - 46, pat: 'slot' });
    return out;
  }
  const grp = (n, kind, rows, group) => ({ n, kind, rows: rows || 2, group: group || 0, w: Math.ceil(n / (rows || 2)) * (kind === 'qsfp' ? 18 : kind === 'rj45' ? 13.5 : 13.2) });
  function sw(id, vendor, name, u, theme, kind, groups, w, kg, nPsu, nFan) {
    // nPorts：機櫃接線的埠名建議用（FC 交換器 0～N-1）
    return { id, kind, vendor, name, u, depth: 'full', w, psu: nPsu || 2, kg, theme, nPorts: groups.reduce((a, g) => a + g.n, 0), front: switchFront(u, groups, {}), rear: switchRear(u, nPsu || 2, nFan || 4) };
  }

  // ── UPS（機架型）：前面為格柵＋控制面板（LCD、按鍵），背面為輸出插座、輸入、電池接頭與通訊卡槽 ──
  // lay：panel 位置 'left'｜'center'｜'right'，lcd 螢幕色，pat 格柵樣式，accent 面板飾條色，btns 按鍵數
  function upsFront(u, lay) {
    const h = H(u), out = [], pw = u === 1 ? 96 : 118, ph = h - 8, px = lay.panel === 'left' ? 4 : lay.panel === 'center' ? (W - pw) / 2 : W - pw - 4;
    // 面板兩側為格柵
    if (px > 12) out.push({ t: 'grille', x: 4, y: 4, w: px - 8, h: h - 8, pat: lay.pat || 'slot' });
    if (W - px - pw > 12) out.push({ t: 'grille', x: px + pw + 4, y: 4, w: W - px - pw - 8, h: h - 8, pat: lay.pat || 'slot' });
    out.push({ t: 'rect', x: px, y: 4, w: pw, h: ph, color: '#111315', rx: 2 });
    if (lay.accent) out.push({ t: 'rect', x: px, y: 4, w: 3, h: ph, color: lay.accent });
    const lw = u === 1 ? 40 : 52, lh = u === 1 ? 16 : Math.min(30, ph - 16), ly = 4 + (ph - lh) / 2 - (u === 1 ? 0 : 3);
    out.push({ t: 'rect', x: px + 10, y: ly, w: lw, h: lh, color: lay.lcd || '#0e7490', rx: 1 });
    // 螢幕上的顯示文字（示意線條）
    [0.3, 0.55, 0.8].slice(0, u === 1 ? 2 : 3).forEach((f, i) => out.push({ t: 'rect', x: px + 14, y: ly + lh * f - 1, w: lw * (i === 1 ? 0.5 : 0.7), h: 1.6, color: '#0b1220', op: 0.55 }));
    // 按鍵：螢幕右側直排（1U 橫排）
    const n = lay.btns || 4;
    for (let i = 0; i < n; i++) {
      if (u === 1) out.push({ t: 'btn', x: px + lw + 18 + i * 7, y: h / 2, r: 2 });
      else out.push({ t: 'btn', x: px + lw + 20 + (i % 2) * 8, y: ly + 5 + Math.floor(i / 2) * 9, r: 2.2 });
    }
    // 電源鍵與狀態燈
    out.push({ t: 'btn', x: px + pw - 12, y: u === 1 ? h / 2 : ly + lh / 2, r: u === 1 ? 3 : 4, ring: '#d1d5db' });
    ['#22c55e', '#f59e0b', '#ef4444'].forEach((c, i) => out.push({ t: 'led', x: px + 12 + i * 5, y: h - 7.5, color: c }));
    out.push({ t: 'label', x: px + pw - 4, y: h - 6, text: lay.model, size: u === 1 ? 2.6 : 3, anchor: 'end', color: '#cbd5e1' });
    return out;
  }
  function upsRear(u, outlets) {
    const h = H(u), out = [];
    // 輸出插座（IEC C13 為主）分兩組，3 kVA 另有 C19
    const n1 = Math.ceil(outlets / 2), oh = u === 1 ? 12 : 14;
    out.push({ t: 'ports', x: 14, y: 6, w: n1 * 14, h: oh, n: n1, kind: 'rj45', frame: '#111827' });
    out.push({ t: 'ports', x: 14, y: u === 1 ? 24 : 26, w: (outlets - n1) * 14, h: oh, n: outlets - n1, kind: 'rj45', frame: '#111827' });
    const x2 = 24 + n1 * 14;
    if (u > 1) out.push({ t: 'rect', x: x2, y: 10, w: 22, h: 18, color: '#111827', rx: 2 }, { t: 'rect', x: x2, y: 34, w: 22, h: 18, color: '#111827', rx: 2 });
    // 通訊卡槽、USB、RJ45（序列埠）
    out.push({ t: 'rect', x: W / 2 + 10, y: 6, w: 64, h: u === 1 ? 30 : 34, color: '#2a2e33', rx: 1, stroke: true }, { t: 'usb', x: W / 2 + 84, y: 8 }, { t: 'ports', x: W / 2 + 84, y: 16, w: 12, h: 9, n: 1, kind: 'rj45' });
    // 外接電池接頭與輸入（C14／C20）
    out.push({ t: 'rect', x: W - 92, y: u === 1 ? 8 : 18, w: 38, h: u === 1 ? 26 : 34, color: '#111827', rx: 2 }, { t: 'rect', x: W - 42, y: u === 1 ? 10 : 22, w: 26, h: 20, color: '#111827', rx: 2 });
    if (u > 1) out.push({ t: 'fan', x: W / 2 - 60, y: 8, w: 56, h: 56, n: 1 });
    return out;
  }
  // 外接電池箱：前面整片格柵＋狀態燈與型號文字，背面為電池連接器（輸入／串接輸出）與斷路器；不耗電（w 0）。for＝搭配的 UPS 機型 id
  function battery(id, vendor, name, theme, lay, kg, forIds) {
    const h = H(2), front = [{ t: 'grille', x: 4, y: 4, w: W - 8, h: h - 8, pat: lay.pat || 'slot' }];
    if (lay.accent) front.push({ t: 'rect', x: 4, y: 4, w: 3, h: h - 8, color: lay.accent });
    front.push({ t: 'rect', x: W - 92, y: h - 18, w: 84, h: 12, color: '#111315', rx: 2 }, { t: 'led', x: W - 84, y: h - 12, color: '#22c55e' }, { t: 'label', x: W - 12, y: h - 9.5, text: lay.model, size: 3, anchor: 'end', color: '#cbd5e1' });
    const rear = [
      { t: 'rect', x: 40, y: 22, w: 46, h: 36, color: '#111827', rx: 3 }, { t: 'label', x: 63, y: 64, text: 'IN', size: 3, anchor: 'middle', color: '#9ca3af' },
      { t: 'rect', x: 110, y: 22, w: 46, h: 36, color: '#111827', rx: 3 }, { t: 'label', x: 133, y: 64, text: 'OUT', size: 3, anchor: 'middle', color: '#9ca3af' },
      { t: 'rect', x: W - 90, y: 24, w: 30, h: 30, color: '#1f2937', rx: 2, stroke: true }, { t: 'rect', x: W - 81, y: 32, w: 12, h: 14, color: '#e5e7eb', rx: 1 },
      { t: 'grille', x: 180, y: 12, w: 160, h: h - 24, pat: 'slot' },
    ];
    return { id, kind: 'ups', vendor, name, u: 2, depth: 'full', w: [0, 0], psu: 0, kg, theme, battery: true, for: forIds, front, rear };
  }
  // w：[自身耗電（典型）, 額定輸出 W]；itemPower 只算典型（RK3）
  function ups(id, vendor, name, u, theme, lay, outlets, w, kg) {
    return { id, kind: 'ups', vendor, name, u, depth: 'full', w, psu: 0, kg, theme, front: upsFront(u, lay), rear: upsRear(u, outlets) };
  }

  const CAT = [
    // ── 伺服器 ──
    server('dell-r660', 'Dell', 'PowerEdge R660 (10×2.5")', 1, 'dell', { kind: 'sff', cols: 5, rows: 2, x: 4, w: 352 }, 'sides', [350, 1100], 21),
    server('dell-r660-lff', 'Dell', 'PowerEdge R660 (4×3.5")', 1, 'dell', { kind: 'lff', cols: 4, rows: 1, x: 4, w: 412 }, 'sides', [330, 1100], 22),
    server('dell-r760', 'Dell', 'PowerEdge R760 (24×2.5")', 2, 'dell', { kind: 'sff', cols: 24, rows: 1, vert: true, x: 4, w: 412 }, 'sides', [500, 1400], 28),
    server('dell-r760-lff', 'Dell', 'PowerEdge R760 (12×3.5")', 2, 'dell', { kind: 'lff', cols: 4, rows: 3, x: 4, w: 412 }, 'sides', [480, 1400], 30),
    server('hpe-dl360g11', 'HPE', 'ProLiant DL360 Gen11 (8 SFF)', 1, 'hpe', { kind: 'sff', cols: 4, rows: 2, x: 120, w: 292 }, 'right', [350, 1000], 16, { vga: true, pat: 'dot' }),
    server('hpe-dl380g11', 'HPE', 'ProLiant DL380 Gen11 (24 SFF)', 2, 'hpe', { kind: 'sff', cols: 24, rows: 1, vert: true, x: 4, w: 412, groups: 3 }, 'right', [450, 1600], 23, { pat: 'dot' }),
    server('hpe-dl380g11-lff', 'HPE', 'ProLiant DL380 Gen11 (12 LFF)', 2, 'hpe', { kind: 'lff', cols: 4, rows: 3, x: 4, w: 412 }, 'right', [430, 1600], 26, { pat: 'dot' }),
    server('lenovo-sr630v3', 'Lenovo', 'ThinkSystem SR630 V3 (10×2.5")', 1, 'lenovo', { kind: 'sff', cols: 5, rows: 2, x: 60, w: 352 }, 'right', [350, 1100], 19, { pat: 'slot' }),
    server('lenovo-sr650v3', 'Lenovo', 'ThinkSystem SR650 V3 (24×2.5")', 2, 'lenovo', { kind: 'sff', cols: 24, rows: 1, vert: true, x: 4, w: 412, groups: 3 }, 'right', [450, 1800], 25, { pat: 'slot' }),
    server('smc-1u', 'Supermicro', 'SuperServer 1U (4×3.5")', 1, 'smc', { kind: 'lff', cols: 4, rows: 1, x: 18, w: 412 }, 'right', [300, 860], 17, { pat: 'mesh' }),
    server('smc-2u', 'Supermicro', 'SuperServer 2U (12×3.5")', 2, 'smc', { kind: 'lff', cols: 4, rows: 3, x: 18, w: 412 }, 'right', [450, 1200], 26, { pat: 'mesh' }),
    server('gen-1u', '', '1U server', 1, 'generic', { kind: 'lff', cols: 4, rows: 1, x: 4, w: 412 }, 'right', [300, 800], 16),
    server('gen-2u', '', '2U server', 2, 'generic', { kind: 'sff', cols: 8, rows: 1, vert: true, x: 4, w: 150 }, 'right', [450, 1200], 24),
    server('gen-4u', '', '4U server', 4, 'generic', { kind: 'lff', cols: 4, rows: 4, x: 4, w: 412 }, 'right', [700, 2000], 40),

    // ── 儲存（控制器）──
    storage('netapp-a250', 'NetApp', 'AFF A250', 2, 'netapp', fullBays(2, 24, 1, true, 'nvme'), ctrlPair(2, { psuIn: true, ports: [{ n: 4, kind: 'sfp' }, { n: 2, kind: 'rj45' }], slots: 2 }), [750, 1600], 30),
    storage('netapp-a400', 'NetApp', 'AFF A400', 4, 'netapp', [{ t: 'grille', x: 4, y: 3, w: W - 8, h: H(4) - 6, pat: 'slot', pitch: 4 }, { t: 'rect', x: W / 2 - 40, y: H(4) / 2 - 8, w: 80, h: 16, color: '#1d2023', rx: 2 }, { t: 'label', x: W / 2, y: H(4) / 2 + 2, text: 'AFF A400', size: 6, anchor: 'middle', bold: true }],
      ctrlPair(4, { psuIn: true, ports: [{ n: 4, kind: 'qsfp' }, { n: 4, kind: 'sfp' }, { n: 2, kind: 'rj45' }], slots: 5 }), [1000, 1800], 45),
    storage('netapp-ns224', 'NetApp', 'NS224 (24 NVMe)', 2, 'netapp', fullBays(2, 24, 1, true, 'nvme'), ctrlPair(2, { psuIn: true, ports: [{ n: 2, kind: 'qsfp' }] }), [500, 900], 30, 'shelf'),
    storage('netapp-ds224c', 'NetApp', 'DS224C (24 SFF)', 2, 'netapp', fullBays(2, 24, 1, true, 'sff'), shelfRear(2, 4), [300, 600], 25, 'shelf'),
    storage('netapp-ds212c', 'NetApp', 'DS212C (12 LFF)', 2, 'netapp', fullBays(2, 4, 3, false, 'lff'), shelfRear(2, 4), [250, 500], 28, 'shelf'),
    storage('dell-ps500t', 'Dell', 'PowerStore 500T', 2, 'dellemc', fullBays(2, 25, 1, true, 'nvme'), ctrlPair(2, { psuIn: true, ports: [{ n: 4, kind: 'sfp' }, { n: 2, kind: 'rj45' }], slots: 1 }), [650, 1100], 34),
    storage('dell-ps1200t', 'Dell', 'PowerStore 1200T', 2, 'dellemc', fullBays(2, 25, 1, true, 'nvme'), ctrlPair(2, { psuIn: true, ports: [{ n: 4, kind: 'sfp' }, { n: 2, kind: 'rj45' }], slots: 2 }), [900, 1600], 41),
    storage('dell-ens24', 'Dell', 'PowerStore ENS24', 2, 'dellemc', fullBays(2, 24, 1, true, 'nvme'), shelfRear(2, 2, 'qsfp'), [300, 600], 25, 'shelf'),
    storage('dell-unity480', 'Dell', 'Unity XT 480 (DPE)', 2, 'dellemc', fullBays(2, 25, 1, true, 'sff'), ctrlPair(2, { psuIn: true, ports: [{ n: 4, kind: 'sfp' }, { n: 2, kind: 'sas' }, { n: 2, kind: 'rj45' }], slots: 1 }), [700, 1100], 33),
    storage('dell-unity-dae25', 'Dell', 'Unity 25-drive DAE', 2, 'dellemc', fullBays(2, 25, 1, true, 'sff'), shelfRear(2, 2), [300, 550], 21, 'shelf'),
    storage('pure-x-r4', 'Pure Storage', 'FlashArray//X R4', 3, 'pure', fullBays(3, 20, 1, true, 'dfm', 4, W - 4), ctrlPair(3, { psuIn: true, ports: [{ n: 4, kind: 'sfp' }, { n: 2, kind: 'rj45' }], slots: 3 }), [900, 1300], 44),
    storage('pure-c-r4', 'Pure Storage', 'FlashArray//C R4', 3, 'pure', fullBays(3, 20, 1, true, 'dfm', 4, W - 4), ctrlPair(3, { psuIn: true, ports: [{ n: 4, kind: 'sfp' }, { n: 2, kind: 'rj45' }], slots: 3 }), [1000, 1500], 46),
    storage('pure-dfs', 'Pure Storage', 'DirectFlash Shelf', 3, 'pure', fullBays(3, 28, 1, true, 'dfm', 4, W - 4), shelfRear(3, 2, 'qsfp'), [600, 900], 40, 'shelf'),

    // ── FC 交換器（前面為埠側）──
    sw('brocade-g620', 'Brocade', 'G620 (48×SFP + 4×QSFP)', 1, 'brocade', 'fcswitch', [grp(48, 'sfp', 2, 8), grp(4, 'qsfp', 2)], [100, 250], 9.5, 2, 3),
    sw('brocade-g720', 'Brocade', 'G720 (56×SFP)', 1, 'brocade', 'fcswitch', [grp(48, 'sfp', 2, 8), grp(8, 'sfp', 2, 4)], [150, 320], 10, 2, 3),
    sw('cisco-mds9148t', 'Cisco', 'MDS 9148T (48×SFP)', 1, 'mds', 'fcswitch', [grp(48, 'sfp', 2, 4)], [150, 300], 8.5, 2, 4),
    sw('cisco-mds9396t', 'Cisco', 'MDS 9396T (96×SFP)', 2, 'mds', 'fcswitch', [grp(96, 'sfp', 4, 4)], [300, 600], 18, 2, 6),

    // ── 配線、理線與其他 ──
    { id: 'patch-24', kind: 'patch', vendor: '', name: 'Patch panel 24×RJ45', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 1.2, theme: 'generic', front: [{ t: 'ports', x: 20, y: 8, w: 410, h: 15, n: 24, kind: 'rj45', group: 6 }, { t: 'rect', x: 20, y: 27, w: 410, h: 9, color: '#e5e7eb', rx: 0.5 }], rear: [{ t: 'rect', x: 20, y: 6, w: 410, h: 32, color: '#2a2e33' }, { t: 'ports', x: 20, y: 8, w: 410, h: 15, n: 24, kind: 'rj45', group: 6 , frame: '#6b7280' }] },
    { id: 'patch-48', kind: 'patch', vendor: '', name: 'Patch panel 48×RJ45', u: 2, depth: 'half', w: [0, 0], psu: 0, kg: 2, theme: 'generic', front: [{ t: 'ports', x: 20, y: 10, w: 410, h: 34, n: 48, kind: 'rj45', rows: 2, group: 6 }, { t: 'rect', x: 20, y: 50, w: 410, h: 9, color: '#e5e7eb', rx: 0.5 }], rear: [{ t: 'rect', x: 20, y: 6, w: 410, h: 74, color: '#2a2e33' }, { t: 'ports', x: 20, y: 10, w: 410, h: 34, n: 48, kind: 'rj45', rows: 2, group: 6 , frame: '#6b7280' }] },
    { id: 'patch-lc24', kind: 'patch', vendor: '', name: 'Fiber patch 24×LC duplex', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 1.5, theme: 'generic', front: [{ t: 'ports', x: 20, y: 10, w: 410, h: 14, n: 24, kind: 'lc', group: 6 }], rear: [{ t: 'rect', x: 20, y: 6, w: 410, h: 32, color: '#2a2e33' }, { t: 'ports', x: 20, y: 10, w: 410, h: 14, n: 24, kind: 'lc', group: 6 , frame: '#6b7280' }] },
    { id: 'cablemgr-1u', kind: 'cablemgr', vendor: '', name: 'Cable manager 1U', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 1, theme: 'generic', front: [0, 1, 2, 3, 4].map(i => ({ t: 'rect', x: 18 + i * 88, y: 5, w: 64, h: 34, color: '#1b1e22', rx: 8 })), rear: [] },
    { id: 'cablemgr-2u', kind: 'cablemgr', vendor: '', name: 'Cable manager 2U', u: 2, depth: 'half', w: [0, 0], psu: 0, kg: 1.8, theme: 'generic', front: [0, 1, 2, 3, 4].map(i => ({ t: 'rect', x: 18 + i * 88, y: 8, w: 64, h: 72, color: '#1b1e22', rx: 10 })), rear: [] },
    { id: 'brush-1u', kind: 'cablemgr', vendor: '', name: 'Brush panel 1U', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 0.8, theme: 'generic', front: [{ t: 'grille', x: 10, y: 15, w: W - 20, h: 14, pat: 'slot', pitch: 1.4, color: '#111315', hole: '#2b2f34' }], rear: [] },
    { id: 'blank-1u', kind: 'blank', vendor: '', name: 'Blank 1U', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 0.4, theme: 'generic', colors: { body: '#2b2f34' }, front: [{ t: 'line', x: 4, y: 21.8, x2: W - 4, y2: 21.8, color: '#1a1d21', sw: 1 }], rear: [] },
    { id: 'blank-2u', kind: 'blank', vendor: '', name: 'Blank 2U', u: 2, depth: 'half', w: [0, 0], psu: 0, kg: 0.7, theme: 'generic', colors: { body: '#2b2f34' }, front: [{ t: 'line', x: 4, y: 44, x2: W - 4, y2: 44, color: '#1a1d21', sw: 1 }], rear: [] },
    { id: 'kvm-1u', kind: 'kvm', vendor: '', name: 'KVM console 1U (17")', u: 1, depth: 'full', w: [40, 60], psu: 1, kg: 14, theme: 'generic', front: [{ t: 'rect', x: W / 2 - 60, y: 6, w: 120, h: 14, color: '#1b1e22', rx: 7 }, { t: 'grille', x: 20, y: 26, w: W - 40, h: 12, pat: 'slot' }, { t: 'led', x: W - 20, y: 10 }], rear: [{ t: 'ports', x: 30, y: 8, w: 220, h: 11, n: 16, kind: 'rj45' }, { t: 'psu', x: W - 80, y: 3, w: 74, h: 38 }] },
    { id: 'ups-2u', kind: 'ups', vendor: '', name: 'UPS 2U (3 kVA)', u: 2, depth: 'full', w: [150, 2700], psu: 0, kg: 38, theme: 'generic', front: [{ t: 'grille', x: 4, y: 4, w: W - 140, h: H(2) - 8, pat: 'dot' }, { t: 'rect', x: W - 130, y: 10, w: 120, h: 40, color: '#111827', rx: 3 }, { t: 'rect', x: W - 122, y: 16, w: 74, h: 28, color: '#0e7490', rx: 1 }, { t: 'btn', x: W - 30, y: 30, r: 4 }, { t: 'led', x: W - 30, y: 62 }],
      rear: [{ t: 'ports', x: 20, y: 14, w: 160, h: 14, n: 8, kind: 'rj45', frame: '#111827' }, { t: 'fan', x: 210, y: 8, w: 60, h: 60, n: 1 }, { t: 'rect', x: 300, y: 18, w: 60, h: 40, color: '#111827', rx: 3 }, { t: 'ports', x: 380, y: 30, w: 13, h: 10, n: 1, kind: 'rj45' }] },
    { id: 'ups-3u', kind: 'ups', vendor: '', name: 'UPS 3U (6 kVA)', u: 3, depth: 'full', w: [300, 5400], psu: 0, kg: 60, theme: 'generic', front: [{ t: 'grille', x: 4, y: 4, w: W - 140, h: H(3) - 8, pat: 'dot' }, { t: 'rect', x: W - 130, y: 14, w: 120, h: 50, color: '#111827', rx: 3 }, { t: 'rect', x: W - 122, y: 22, w: 74, h: 34, color: '#0e7490', rx: 1 }, { t: 'btn', x: W - 30, y: 40, r: 4 }],
      rear: [{ t: 'ports', x: 20, y: 20, w: 220, h: 16, n: 10, kind: 'rj45', frame: '#111827' }, { t: 'fan', x: 260, y: 20, w: 80, h: 80, n: 1 }, { t: 'rect', x: 360, y: 30, w: 70, h: 60, color: '#111827', rx: 3 }] },
    { id: 'ups-6u', kind: 'ups', vendor: '', name: 'UPS 6U (10 kVA)', u: 6, depth: 'full', w: [300, 9000], psu: 0, kg: 90, theme: 'generic', front: [{ t: 'grille', x: 4, y: 4, w: W - 140, h: H(6) - 8, pat: 'dot' }, { t: 'rect', x: W - 130, y: 20, w: 120, h: 60, color: '#111827', rx: 3 }, { t: 'rect', x: W - 122, y: 28, w: 74, h: 44, color: '#0e7490', rx: 1 }, { t: 'btn', x: W - 30, y: 50, r: 4 }],
      rear: [{ t: 'ports', x: 20, y: 20, w: 220, h: 16, n: 10, kind: 'rj45', frame: '#111827' }, { t: 'fan', x: 260, y: 20, w: 80, h: 80, n: 1 }, { t: 'rect', x: 360, y: 30, w: 70, h: 60, color: '#111827', rx: 3 }] },
    // 常見機架型 UPS（外觀為依產品照片整理的示意，只標型號文字）
    ups('apc-smt1500rmi1u', 'APC', 'Smart-UPS SMT1500RMI1U (1.5 kVA)', 1, 'apc', { panel: 'left', lcd: '#7dd3fc', pat: 'slot', btns: 3, model: 'SMT1500' }, 4, [50, 1000], 23),
    ups('apc-smt3000rmi2u', 'APC', 'Smart-UPS SMT3000RMI2U (3 kVA)', 2, 'apc', { panel: 'left', lcd: '#7dd3fc', pat: 'slot', btns: 4, model: 'SMT3000' }, 8, [110, 2700], 39),
    ups('apc-srt3000rmxli', 'APC', 'Smart-UPS SRT3000RMXLI (3 kVA, online)', 2, 'apc', { panel: 'center', lcd: '#67c6e8', pat: 'dot', btns: 4, model: 'SRT 3000' }, 9, [180, 2700], 29),
    ups('eaton-5p1550ir', 'Eaton', '5P 1550 1U (5P1550IR)', 1, 'eaton', { panel: 'right', lcd: '#93c5fd', pat: 'hex', btns: 4, accent: '#6b7280', model: '5P 1550' }, 6, [45, 1100], 19),
    ups('eaton-5px3000g2', 'Eaton', '5PX 3000 G2 (5PX3000IRT2UG2)', 2, 'eaton', { panel: 'right', lcd: '#93c5fd', pat: 'hex', btns: 4, accent: '#6b7280', model: '5PX 3000' }, 9, [100, 3000], 29),
    ups('eaton-9px3000', 'Eaton', '9PX 3000 (9PX3000IRT2U, online)', 2, 'eaton', { panel: 'left', lcd: '#bfdbfe', pat: 'slot', btns: 4, accent: '#9ca3af', model: '9PX 3000' }, 9, [160, 3000], 31),
    ups('vertiv-gxt5-3000', 'Vertiv', 'Liebert GXT5-3000IRT2UXL (online)', 2, 'vertiv', { panel: 'center', lcd: '#5eead4', pat: 'mesh', btns: 4, model: 'GXT5 3000' }, 8, [170, 3000], 31),
    ups('cyberpower-ol3000', 'CyberPower', 'OL3000ERTXL2U (online)', 2, 'cyberpower', { panel: 'right', lcd: '#60a5fa', pat: 'dot', btns: 4, model: 'OL3000' }, 8, [180, 2700], 28),
    // 外接電池箱（2U，搭配上面的長效型 UPS；重量為典型值）
    battery('apc-srt96rmbp', 'APC', 'SRT96RMBP battery pack (SRT 3000)', 'apc', { pat: 'dot', model: 'SRT96RMBP' }, 43, ['apc-srt3000rmxli']),
    battery('eaton-5pxebm72g2', 'Eaton', '5PX EBM 72V G2 (5PXEBM72RT2UG2)', 'eaton', { pat: 'hex', accent: '#6b7280', model: '5PX EBM 72V' }, 32, ['eaton-5px3000g2']),
    battery('eaton-9pxebm72', 'Eaton', '9PX EBM 72V (9PXEBM72RT2U)', 'eaton', { pat: 'slot', accent: '#9ca3af', model: '9PX EBM 72V' }, 32, ['eaton-9px3000']),
    battery('vertiv-gxt5-ebc72', 'Vertiv', 'Liebert GXT5 battery cabinet 72V (GXT5-EBC72VRT2U)', 'vertiv', { pat: 'mesh', model: 'GXT5 EBC 72V' }, 31, ['vertiv-gxt5-3000']),
    battery('cyberpower-bp72v-2u', 'CyberPower', 'External battery pack 72V 2U (OL3000ERTXL2U)', 'cyberpower', { pat: 'dot', model: 'BP 72V' }, 33, ['cyberpower-ol3000']),
    { id: 'tray-1u', kind: 'tray', vendor: '', name: 'Shelf 1U', u: 1, depth: 'full', w: [0, 0], psu: 0, kg: 3, theme: 'generic', front: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }], rear: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }] },
    // 對外線路設備（RK5）：桌上型 ATU-R／光纖數據機放在 1U 層板上，電信商路由器為 1U；放了這類設備的機櫃標為網路出口
    { id: 'atur-shelf', kind: 'wan', vendor: '', name: 'ATU-R / xDSL modem (on 1U shelf)', u: 1, depth: 'half', w: [8, 15], psu: 1, kg: 3.6, theme: 'generic', front: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }, { t: 'rect', x: 40, y: 6, w: 120, h: 28, color: '#e5e7eb', rx: 3 }, { t: 'led', x: 56, y: 14 }, { t: 'led', x: 70, y: 14 }, { t: 'led', x: 84, y: 14 }], rear: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }, { t: 'ports', x: 50, y: 14, w: 60, h: 11, n: 4, kind: 'rj45' }] },
    { id: 'ont-shelf', kind: 'wan', vendor: '', name: 'Fiber ONT (on 1U shelf)', u: 1, depth: 'half', w: [6, 12], psu: 1, kg: 3.4, theme: 'generic', front: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }, { t: 'rect', x: 40, y: 8, w: 100, h: 26, color: '#f3f4f6', rx: 3 }, { t: 'led', x: 56, y: 16 }, { t: 'led', x: 70, y: 16 }], rear: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }, { t: 'ports', x: 50, y: 14, w: 46, h: 11, n: 3, kind: 'rj45' }] },
    { id: 'carrier-rtr-1u', kind: 'wan', vendor: '', name: 'Carrier edge router 1U', u: 1, depth: 'half', w: [25, 60], psu: 1, kg: 4, theme: 'generic', front: [{ t: 'ports', x: 30, y: 14, w: 120, h: 12, n: 6, kind: 'rj45' }, { t: 'ports', x: 170, y: 14, w: 40, h: 12, n: 2, kind: 'sfp' }, { t: 'led', x: W - 30, y: 20 }], rear: [{ t: 'psu', x: W - 80, y: 3, w: 74, h: 38 }] },
    { id: 'pdu-v', kind: 'pdu', vendor: '', name: 'Vertical PDU (0U)', u: 0, side: true, outlets: 24, depth: 'full', w: [10, 20], psu: 0, kg: 6, theme: 'generic', front: [], rear: [] },
  ];

  // ── 乙太網路交換器與防火牆：由型號資料產生（RK2）──
  // 依廠牌系列套用版型（控制區位置、上行埠是否為獨立模組、埠號標籤條、背面電源與風扇配置），埠數與速率取自型號資料。
  // 埠分組：≤2.5G 與 10GBASE-T 為 RJ45，10G／25G 為 SFP，40G 以上為 QSFP。外觀為依規格推算的示意，不代表實機細節。
  // ctl：leds（狀態燈＋模式鍵，管理埠在背面）｜mgmtL／mgmtR（管理埠、console、USB 在左／右）｜lcd（小螢幕）
  // up：right（上行埠接在右側）｜module（上行埠在獨立模組框）；rear：psuR（電源在右）｜psuL｜sides（兩側電源、中間風扇）
  const SW_FAMILY = {
    catalyst: { theme: 'cisco', ctl: 'leds', up: 'module', rear: 'psuR', stack: true },
    nexus: { theme: 'nexus', ctl: 'mgmtR', up: 'right', rear: 'sides' },
    arista: { theme: 'arista', ctl: 'mgmtL', up: 'right', rear: 'psuL' },
    ex: { theme: 'juniper', ctl: 'leds', up: 'module', rear: 'psuR', stack: true },
    qfx: { theme: 'juniper', ctl: 'mgmtL', up: 'right', rear: 'sides' },
    hpe: { theme: 'hpelight', ctl: 'leds', up: 'right', rear: 'psuR', strip: true },
    forti: { theme: 'forti', ctl: 'mgmtL', up: 'right', rear: 'psuR' },
    mikrotik: { theme: 'light', ctl: 'lcd', up: 'right', rear: 'psuR' },
    ubnt: { theme: 'ubnt', ctl: 'lcd', up: 'right', rear: 'psuR' },
    smb: { theme: 'smb', ctl: 'leds', up: 'right', rear: 'psuR', strip: true },
    ent: { theme: 'generic', ctl: 'leds', up: 'module', rear: 'psuR', stack: true },
    generic: { theme: 'generic', ctl: 'mgmtL', up: 'right', rear: 'psuR' },
  };
  function swFamilyOf(vendor, label) {
    const l = String(label || '');
    if (vendor === 'cisco_nxos' || (vendor === 'cisco' && /nexus|\bN[3579]K|\bN9K|^9[23]\d{3}/i.test(l))) return 'nexus';
    if (vendor === 'cisco') return 'catalyst';
    if (vendor === 'arista') return 'arista';
    if (vendor === 'juniper') return /qfx|ptx|acx|mx\d/i.test(l) ? 'qfx' : 'ex';
    if (vendor === 'comware' || vendor === 'aruba' || vendor === 'procurve') return 'hpe';
    if (vendor === 'fortiswitch') return 'forti';
    if (vendor === 'routeros') return 'mikrotik';
    if (vendor === 'edgeswitch') return 'ubnt';
    if (vendor === 'netgear' || vendor === 'planet' || vendor === 'ruijie') return 'smb';
    if (vendor === 'extreme' || vendor === 'alcatel' || vendor === 'brocade') return 'ent';
    return 'generic';
  }
  // 控制區元件；回傳 {els, w}
  function ctlArea(kind, h, x, o) {
    const els = [], extra = (o && o.extra) || 0, cw = (kind === 'lcd' ? 62 : 36) + extra * 13;
    els.push({ t: 'rect', x, y: 2, w: cw, h: h - 4, color: o && o.color, rx: 1 });
    if (kind === 'leds') {
      const n = Math.min(6, Math.max(3, Math.floor((h - 8) / 5)));
      for (let i = 0; i < n; i++) els.push({ t: 'led', x: x + 6, y: 5 + i * ((h - 10) / Math.max(1, n - 1)), color: i ? '#9ca3af' : '#22c55e' });
      els.push({ t: 'btn', x: x + 16, y: h - 8, r: 2.2 }, { t: 'usb', x: x + 22, y: 4 });
    } else if (kind === 'lcd') {
      els.push({ t: 'rect', x: x + 4, y: 4, w: 30, h: Math.min(15, h - 12), color: '#0e7490', rx: 1 }, { t: 'btn', x: x + 42, y: 8, r: 2 }, { t: 'btn', x: x + 50, y: 8, r: 2 }, { t: 'usb', x: x + 40, y: h - 8 });
      for (let i = 0; i < 3; i++) els.push({ t: 'led', x: x + 6 + i * 5, y: h - 5, color: i ? '#9ca3af' : '#22c55e' });
    } else {
      els.push({ t: 'ports', x: x + 3, y: 4, w: 11, h: 9, n: 1, kind: 'rj45' }, { t: 'ports', x: x + 17, y: 4, w: 11, h: 9, n: 1, kind: 'rj45', frame: '#6b7280' }, { t: 'usb', x: x + 4, y: h - 8 });
      for (let i = 0; i < 3; i++) els.push({ t: 'led', x: x + 20 + i * 4, y: h - 6, color: i ? '#9ca3af' : '#22c55e' });
    }
    // 防火牆的 HA／專用管理埠：接在控制區右側
    if (extra) els.push({ t: 'ports', x: x + cw - extra * 13 - 2, y: h / 2 - 5, w: extra * 13 - 1, h: 10, n: extra, kind: 'rj45', frame: '#9ca3af' });
    return { els, w: cw };
  }
  // 系列版型前面板：groups 為 grp() 埠群；o.extra＝控制區附加埠數
  function famFront(u, groups, f, o) {
    // 多 U 防火牆（o.bays）：控制區與埠排只佔最上面 1U，下方畫網路模組槽
    const h = H(u), out = [], ctlRight = f.ctl === 'mgmtR', top = o && o.bays && u > 1 ? H(1) : h;
    const c = ctlArea(f.ctl, top, ctlRight ? 0 : 2, o);
    const cx = ctlRight ? W - c.w - 2 : 2;
    c.els.forEach(e => out.push(Object.assign({}, e, { x: e.x + (ctlRight ? cx : 0) })));
    let x = ctlRight ? 6 : c.w + 6;
    const end = ctlRight ? cx - 4 : W - 4, gap = 5;
    // 上行埠模組：所有非 RJ45 埠群共用一個模組框（只有在同時有 RJ45 埠時）
    const useMod = f.up === 'module' && groups.some(q => q.kind === 'rj45') && groups.some(q => q.kind !== 'rj45');
    const total = groups.reduce((s, g) => s + g.w, 0), scale = Math.min(1, (end - x - gap * (groups.length - 1) - (useMod ? 12 : 0)) / total);
    const maxRows = u * 2;
    let modAt = -1, modX = 0;
    groups.forEach(g => {
      const gw = g.w * scale, rows = Math.min(g.rows || 2, top === h ? maxRows : 2), gh = Math.min(top - 8, rows * 11.5), y = (top - gh) / 2;
      if (useMod && g.kind !== 'rj45' && modAt < 0) { modAt = out.length; modX = x; x += 4; }
      if (f.strip) out.push({ t: 'rect', x, y: Math.max(1, y - 3.2), w: gw, h: 2.2, color: '#e5e7eb', rx: 0.4 });
      out.push({ t: 'ports', x, y, w: gw, h: gh, n: g.n, kind: g.kind, rows, group: g.group || 0, frame: f.theme === 'hpelight' || f.theme === 'light' || f.theme === 'ubnt' ? '#9ca3af' : undefined });
      x += gw + gap;
    });
    // 模組化上行的系列但型號資料沒有上行埠：右側畫一個空的上行模組槽（擋板）
    if (f.up === 'module' && !groups.some(q => q.kind !== 'rj45') && end - x > 70) out.push({ t: 'module', x: end - 66, y: 2, w: 64, h: top - 4, handle: false, children: [{ t: 'grille', x: 6, y: 4, w: 52, h: top - 12, pat: 'slot' }] });
    if (modAt >= 0) out.splice(modAt, 0, { t: 'module', x: modX, y: 2, w: x - gap + 4 - modX, h: top - 4, handle: false });
    if (top < h) {
      // 網路模組槽：每 U 一排、每排兩槽（空槽為擋板）
      const rowsN = u - 1, bw = (W - 12) / 2, bh = (h - top - 4 - (rowsN - 1) * 2) / rowsN;
      for (let r = 0; r < rowsN; r++) for (let i = 0; i < 2; i++) out.push({ t: 'module', x: 4 + i * (bw + 4), y: top + 1 + r * (bh + 2), w: bw, h: bh, children: r === 0 && i === 0 ? [{ t: 'ports', x: 10, y: bh / 2 - 5, w: 8 * 12, h: 10, n: 8, kind: 'sfp' }] : [] });
    }
    return out;
  }
  function famRear(u, f, nPsu, nFan) {
    const h = H(u), out = [], ph = Math.min(h - 4, 40), pw = 66, fw = nFan * 30;
    if (f.rear === 'sides') {
      out.push({ t: 'psu', x: 3, y: 2, w: pw, h: ph });
      if (nPsu > 1) out.push({ t: 'psu', x: W - pw - 3, y: 2, w: pw, h: ph });
      out.push({ t: 'fan', x: W / 2 - fw / 2, y: 2, w: fw, h: ph, n: nFan });
    } else {
      const psuLeft = f.rear === 'psuL';
      for (let i = 0; i < nPsu; i++) out.push({ t: 'psu', x: psuLeft ? 3 + i * (pw + 3) : W - 3 - (i + 1) * (pw + 3) + 3, y: 2, w: pw, h: ph });
      out.push({ t: 'fan', x: psuLeft ? W - 3 - fw : 3 + (f.ctl === 'leds' ? 64 : 0), y: 2, w: fw, h: ph, n: nFan });
    }
    // 狀態燈版型：管理埠與 console 在背面；可堆疊系列有兩個堆疊埠
    if (f.ctl === 'leds' && f.rear !== 'sides') {
      out.push({ t: 'ports', x: 4, y: 4, w: 11, h: 9, n: 1, kind: 'rj45' }, { t: 'ports', x: 18, y: 4, w: 11, h: 9, n: 1, kind: 'rj45', frame: '#6b7280' });
      if (f.stack) out.push({ t: 'ports', x: 4, y: Math.min(h - 14, 20), w: 54, h: 10, n: 2, kind: 'qsfp', metal: '#6b7280' });
    }
    if (u > 1) out.push({ t: 'grille', x: 3, y: 44, w: W - 6, h: h - 46, pat: 'slot' });
    return out;
  }
  // 埠清單 → 埠群（RJ45 每 12 一組上下兩排；SFP 每 8 一組；QSFP 一或兩排）
  function portGroups(data, tBase) {
    // names：各類型的埠名（依型號資料順序），機櫃圖埠對埠接線用（RK6）
    const byKind = { rj45: 0, sfp: 0, qsfp: 0 }, names = { rj45: [], sfp: [], qsfp: [] };
    data.forEach(p => {
      const sp = String(p.speed || '').toUpperCase(), g = parseFloat(sp) * (/M$/.test(sp) ? 0.001 : 1) || 1;
      const fiber = p.media ? p.media !== 'copper' : null;
      const k = g >= 40 ? 'qsfp' : (fiber === true || (fiber == null && g >= 10 && !(tBase && g === 10 && byKind.rj45 && !byKind.sfp))) ? 'sfp' : 'rj45';
      byKind[k]++;
      if (p.name) names[k].push(String(p.name));
    });
    const groups = [];
    if (byKind.rj45) groups.push(grp(byKind.rj45, 'rj45', byKind.rj45 > 8 ? 2 : 1, byKind.rj45 > 8 ? 12 : 0));
    if (byKind.sfp) groups.push(grp(byKind.sfp, 'sfp', byKind.sfp > 4 ? 2 : 1, byKind.sfp > 8 ? 8 : 0));
    if (byKind.qsfp) groups.push(grp(byKind.qsfp, 'qsfp', byKind.qsfp > 2 ? 2 : 1));
    return { groups, byKind, names };
  }
  // 顯示用廠牌名稱（只有文字，id 仍用型號資料的廠牌鍵）
  const VENDOR_NAME = { cisco: 'Cisco', cisco_nxos: 'Cisco', arista: 'Arista', juniper: 'Juniper', comware: 'HPE', h3c: 'H3C', aruba: 'HPE Aruba', procurve: 'HPE Aruba', fortiswitch: 'Fortinet',
    routeros: 'MikroTik', edgeswitch: 'Ubiquiti', netgear: 'Netgear', planet: 'Planet', ruijie: 'Ruijie', extreme: 'Extreme', alcatel: 'Alcatel-Lucent', brocade: 'Ruckus', 'dell-os10': 'Dell',
    fortigate: 'Fortinet', paloalto: 'Palo Alto Networks', ciscoasa: 'Cisco', ciscoftd: 'Cisco', checkpoint: 'Check Point', sonicwall: 'SonicWall', sophos: 'Sophos', zyxel: 'Zyxel', edgerouter: 'Ubiquiti', mikrotik: 'MikroTik' };
  const vendorName = k => (Object.prototype.hasOwnProperty.call(VENDOR_NAME, k) ? VENDOR_NAME[k] : k);
  const uForPorts = n => (n > 168 ? 4 : n > 112 ? 3 : n > 56 ? 2 : 1);
  function ethSwitch(vendor, m, ports, label) {
    const data = (ports || []).filter(p => !p.mgmt);
    const tBase = /XGT|10GBASE-T|mGig|BASE-T|2\.5G|5G/i.test(label || '');
    const pg = portGroups(data, tBase), groups = pg.groups.length ? pg.groups : [grp(24, 'rj45', 2, 12)];
    const fam = swFamilyOf(vendor, label || m.label), f = SW_FAMILY[fam], u = uForPorts(data.length);
    const big = data.length > 48 || pg.byKind.qsfp > 4;
    // PoE 機型：最大功耗加上每個 RJ45 埠 15 W（上限 1500 W），推定值
    const poe = m.poe === true, wMax = (big ? 650 : 350) + (poe ? Math.min(1500, pg.byKind.rj45 * 15) : 0);
    return { id: 'sw:' + vendor + ':' + m.value, kind: 'switch', vendor: vendorName(vendor), vkey: vendor, name: label || m.label || m.value, u, depth: 'full', w: [big ? 250 : 80, wMax], poe, psu: big || poe ? 2 : 1, kg: u * 7, theme: f.theme, family: fam, pkinds: pg.names, pnames: (ports || []).map(p => p.name).filter(Boolean).slice(0, 600),
      front: famFront(u, groups, f), rear: famRear(u, f, big ? 2 : 1, big ? 5 : 2), est: true };
  }

  // ── 防火牆（FW_MODELS）：外型依各廠牌型號規則推定，桌上型畫在 1U 層板上 ──
  const FW_FAMILY = {
    fortigate: { theme: 'forti', ctl: 'mgmtL', rear: 'psuR' },
    paloalto: { theme: 'paloalto', ctl: 'mgmtL', rear: 'psuR' },
    ciscoasa: { theme: 'cisco', ctl: 'mgmtL', rear: 'psuR' },
    ciscoftd: { theme: 'cisco', ctl: 'mgmtL', rear: 'psuR' },
    juniper: { theme: 'juniper', ctl: 'mgmtL', rear: 'psuR' },
    checkpoint: { theme: 'checkpoint', ctl: 'lcd', rear: 'psuR' },
    sonicwall: { theme: 'sonicwall', ctl: 'mgmtL', rear: 'psuR' },
    sophos: { theme: 'sophos', ctl: 'lcd', rear: 'psuR' },
    zyxel: { theme: 'zyxel', ctl: 'mgmtL', rear: 'psuR' },
    edgerouter: { theme: 'ubnt', ctl: 'mgmtL', rear: 'psuR' },
    mikrotik: { theme: 'light', ctl: 'mgmtL', rear: 'psuR' },
  };
  const numIn = s => { const m = /(\d{2,4})/.exec(s); return m ? +m[1] : 0; };
  // 回傳 0（桌上型）或 U 數；判斷不出時 ≤10 埠視為桌上型
  function fwForm(vendor, id, nPorts) {
    const s = String(id || ''), n = numIn(s);
    switch (vendor) {
      case 'fortigate': return n < 100 ? 0 : n < 1000 ? 1 : n < 3600 ? 2 : 3;
      case 'paloalto': return n < 600 ? 0 : n < 3000 ? 1 : n >= 5200 && n < 5300 ? 3 : 2;
      case 'ciscoasa': case 'ciscoftd': return /5506|FPR1010/i.test(s) ? 0 : /5585/.test(s) ? 2 : 1;
      case 'juniper': return /SRX3[02]0/i.test(s) ? 0 : /SRX550/i.test(s) ? 2 : 1;
      case 'checkpoint': return n < 3000 ? 0 : n >= 9700 ? 2 : 1;
      case 'sonicwall': return /^TZ/i.test(s) || /NSa220\b/i.test(s) ? 0 : 1;
      case 'sophos': return 0;
      case 'zyxel': return /FLEX-200/i.test(s) ? 0 : 1;
      case 'edgerouter': return /^ER-X|ERLite|ERPoe|ER-6P|ER-10X/i.test(s) ? 0 : 1;
      case 'mikrotik': return /-RM\b|^CCR|^RB1100|^L009/i.test(s) ? 1 : 0;
      default: return nPorts <= 10 ? 0 : 1;
    }
  }
  const FW_SPECIAL = /^(mgmt|management|ha|ha\d.*|dedicated-ha\d*|hsci|sync|fxp0|mge-.*|aux-.*|ctl\d*|em\d*)$/i;
  function firewall(vendor, m) {
    const f = FW_FAMILY[vendor] || SW_FAMILY.generic, ports = m.ports || [];
    const special = ports.filter(p => FW_SPECIAL.test(p.name)), data = ports.filter(p => !FW_SPECIAL.test(p.name));
    const pg = portGroups(data, false), form = fwForm(vendor, m.id, ports.length);
    const base = { id: 'fw:' + vendor + ':' + m.id, kind: 'firewall', vendor: vendorName(vendor), vkey: vendor, name: m.label || m.id, depth: 'full', theme: f.theme, family: vendor, est: true, pnames: ports.map(p => p.name).filter(Boolean).slice(0, 600) };
    if (form === 0) {
      // 桌上型：1U 層板＋置中的設備外殼（前為埠面、後為電源孔與散熱孔）
      const n = ports.length, bw = Math.max(170, Math.min(360, 110 + n * 16)), bx = (W - bw) / 2, by = 9, bh = 25;
      const box = { t: 'rect', x: bx, y: by, w: bw, h: bh, color: (THEME_BODY[f.theme] || '#3a3f46'), rx: 2.5 };
      const tray = [{ t: 'rect', x: 0, y: 34.5, w: W, h: 8.5, color: '#4a5058' }, { t: 'line', x: 0, y: 34.5, x2: W, y2: 34.5, color: '#6b7280', sw: 0.6 }];
      let x = bx + 8;
      const front = tray.concat([box, { t: 'led', x: x, y: by + 6 }, { t: 'led', x: x, y: by + 11, color: '#9ca3af' }, { t: 'led', x: x, y: by + 16, color: '#9ca3af' }]);
      x += 6;
      pg.groups.concat(special.length ? [grp(special.length, 'rj45', 1)] : []).forEach(g => {
        const cols = Math.ceil(g.n / (g.rows || 1));
        const w = Math.min(cols * (g.kind === 'rj45' ? 12 : 11), bx + bw - 6 - x);
        if (w <= 4) return;
        front.push({ t: 'ports', x, y: by + 5, w, h: g.rows > 1 ? 17 : 10, n: g.n, kind: g.kind, rows: g.rows > 1 ? 2 : 1 });
        x += w + 4;
      });
      const rear = tray.concat([box, { t: 'grille', x: bx + 10, y: by + 5, w: bw * 0.45, h: bh - 10, pat: 'slot' }, { t: 'btn', x: bx + bw - 18, y: by + bh / 2, r: 3.2, color: '#0b0c0e' }, { t: 'rect', x: bx + bw - 40, y: by + bh / 2 - 3, w: 10, h: 6, color: '#0b0c0e', rx: 1 }]);
      return Object.assign(base, { u: 1, desk: true, w: [15, 60], psu: 1, kg: 4, colors: { body: '#14171b', ear: '#3a3f46' }, front, rear });
    }
    const u = form, big = u > 1 || data.length > 16;
    return Object.assign(base, { u, w: big ? [300, 800] : [100, 300], psu: big ? 2 : 1, kg: u * 9,
      front: famFront(u, pg.groups.length ? pg.groups : [grp(8, 'rj45', 1)], f, { extra: Math.min(4, special.length), bays: true }), rear: famRear(u, f, big ? 2 : 1, big ? 4 : 2) });
  }
  // 桌上型外殼顏色＝各主題機身色（rack-draw.js THEMES 的 body）
  const THEME_BODY = { forti: '#2b2d30', paloalto: '#3d4146', cisco: '#3b4652', juniper: '#2c3034', checkpoint: '#e3e6e9', sonicwall: '#18191b', sophos: '#1f2a37', zyxel: '#26282b', ubnt: '#d9dcdf', light: '#d6dade' };

  const byId = Object.create(null);
  CAT.forEach(c => { byId[c.id] = c; });
  // 型號資料機型：'sw:<廠牌>:<型號 value>' 需要頁面載入 SwPanel；'fw:<廠牌>:<型號 id>' 需要 FW_MODELS（未載入時回傳 null）
  const genCache = Object.create(null);
  const own = (o, k) => !!o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k);
  function get(id) {
    if (typeof id !== 'string') return null;
    if (byId[id]) return byId[id];
    const m = /^(sw|fw):([a-z0-9_-]{1,32}):(.{1,200})$/.exec(id);
    if (!m) return null;
    if (genCache[id]) return genCache[id];
    const w = typeof window !== 'undefined' ? window : {};
    // 廠牌鍵來自設計檔：只接受型號資料自己的鍵（擋 __proto__ 等）
    if (m[1] === 'fw') {
      if (!own(w.FW_MODELS, m[2]) || !Array.isArray(w.FW_MODELS[m[2]])) return null;
      const mod = w.FW_MODELS[m[2]].find(x => x && x.id === m[3]);
      return mod ? (genCache[id] = firewall(m[2], mod)) : null;
    }
    const sp = w.SwPanel;
    if (!sp || !(own(typeof DEVICE_MODELS === 'object' ? DEVICE_MODELS : null, m[2]) || own(w.NETBOX_SW_MODELS, m[2]))) return null;
    const mod = (sp.choicesFor(m[2]) || []).find(x => x.value === m[3]);
    if (!mod) return null;
    const label = typeof tkModelLabel === 'function' ? tkModelLabel(mod.label) : mod.label;
    return (genCache[id] = ethSwitch(m[2], mod, sp.expandPorts(mod), label));
  }
  const api = { CAT, KINDS, get, vendorName, ethSwitch, firewall, fwForm, swFamilyOf, SW_FAMILY, FW_FAMILY, list: kind => CAT.filter(c => !kind || c.kind === kind) };
  if (typeof window !== 'undefined') window.RackCatalog = api;
})();

// ── 機櫃設計器的機型目錄（RK1）──────────────────────────────────────────
// 外觀依公開規格與產品照片整理成示意（不含廠商 logo 與商標圖形，只標型號文字）；功耗與重量為典型值，規劃時以原廠規格為準。
// 每筆：{id, kind, vendor, name, u, depth('full'|'half'), w:[典型, 最大](W), psu(電源數), kg, theme, front, rear, earL?, earR?, side?}
// 元件座標單位 mm，以機身（掛耳內側，寬 BODY_W≈450.6）為原點；高 = U × 44.45 − 0.8。元件種類見 rack-draw.js。
(function () {
  'use strict';
  const W = 450.6, H = u => u * 44.45 - 0.8;
  const KINDS = ['server', 'storage', 'shelf', 'switch', 'fcswitch', 'patch', 'cablemgr', 'blank', 'kvm', 'ups', 'pdu', 'tray'];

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
    return { id, kind, vendor, name, u, depth: 'full', w, psu: nPsu || 2, kg, theme, front: switchFront(u, groups, {}), rear: switchRear(u, nPsu || 2, nFan || 4) };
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
    { id: 'patch-24', kind: 'patch', vendor: '', name: 'Patch panel 24×RJ45', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 1.2, theme: 'generic', front: [{ t: 'ports', x: 20, y: 8, w: 410, h: 15, n: 24, kind: 'rj45', group: 6 }, { t: 'rect', x: 20, y: 27, w: 410, h: 9, color: '#e5e7eb', rx: 0.5 }], rear: [{ t: 'rect', x: 20, y: 6, w: 410, h: 32, color: '#2a2e33' }] },
    { id: 'patch-48', kind: 'patch', vendor: '', name: 'Patch panel 48×RJ45', u: 2, depth: 'half', w: [0, 0], psu: 0, kg: 2, theme: 'generic', front: [{ t: 'ports', x: 20, y: 10, w: 410, h: 34, n: 48, kind: 'rj45', rows: 2, group: 6 }, { t: 'rect', x: 20, y: 50, w: 410, h: 9, color: '#e5e7eb', rx: 0.5 }], rear: [{ t: 'rect', x: 20, y: 6, w: 410, h: 74, color: '#2a2e33' }] },
    { id: 'patch-lc24', kind: 'patch', vendor: '', name: 'Fiber patch 24×LC duplex', u: 1, depth: 'half', w: [0, 0], psu: 0, kg: 1.5, theme: 'generic', front: [{ t: 'ports', x: 20, y: 10, w: 410, h: 14, n: 24, kind: 'lc', group: 6 }], rear: [{ t: 'rect', x: 20, y: 6, w: 410, h: 32, color: '#2a2e33' }] },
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
    { id: 'tray-1u', kind: 'tray', vendor: '', name: 'Shelf 1U', u: 1, depth: 'full', w: [0, 0], psu: 0, kg: 3, theme: 'generic', front: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }], rear: [{ t: 'rect', x: 0, y: 34, w: W, h: 9, color: '#1f2328' }] },
    { id: 'pdu-v', kind: 'pdu', vendor: '', name: 'Vertical PDU (0U)', u: 0, side: true, depth: 'full', w: [10, 20], psu: 0, kg: 6, theme: 'generic', front: [], rear: [] },
  ];

  // ── 乙太網路交換器：由交換器型號資料（SwPanel）產生 ──
  // 埠分組：≤2.5G 與 10GBASE-T 為 RJ45（上下兩排、每 12 一組），10G／25G 為 SFP，40G 以上為 QSFP；資料埠超過 56 用 2U
  const SW_THEME = { cisco: 'cisco', cisco_nxos: 'cisco', arista: 'arista', juniper: 'juniper' };
  function ethSwitch(vendor, m, ports, label) {
    const data = (ports || []).filter(p => !p.mgmt), byKind = { rj45: 0, sfp: 0, qsfp: 0 };
    const tBase = /XGT|10GBASE-T|mGig|BASE-T|2\.5G|5G/i.test(label || '');
    data.forEach(p => {
      const sp = String(p.speed || '').toUpperCase(), g = parseFloat(sp) * (/M$/.test(sp) ? 0.001 : 1);
      if (g >= 40) byKind.qsfp++; else if (g >= 10 && !(tBase && g === 10 && byKind.rj45 && !byKind.sfp)) byKind.sfp++; else byKind.rj45++;
    });
    const u = data.length > 56 ? 2 : 1, groups = [];
    if (byKind.rj45) groups.push(grp(byKind.rj45, 'rj45', 2, 12));
    if (byKind.sfp) groups.push(grp(byKind.sfp, 'sfp', byKind.sfp > 4 ? 2 : Math.min(2, byKind.sfp), byKind.sfp > 8 ? 8 : 0));
    if (byKind.qsfp) groups.push(grp(byKind.qsfp, 'qsfp', byKind.qsfp > 2 ? 2 : 1));
    if (!groups.length) groups.push(grp(24, 'rj45', 2, 12));
    const big = data.length > 48 || byKind.qsfp > 4;
    return { id: 'sw:' + vendor + ':' + m.value, kind: 'switch', vendor, name: label || m.label || m.value, u, depth: 'full', w: big ? [250, 650] : [80, 350], psu: big ? 2 : 1, kg: u * 7, theme: SW_THEME[vendor] || 'generic', front: switchFront(u, groups, {}), rear: switchRear(u, big ? 2 : 1, big ? 5 : 2), est: true };
  }
  const byId = Object.create(null);
  CAT.forEach(c => { byId[c.id] = c; });
  // 交換器機型以 'sw:<廠牌>:<型號 value>' 查詢，需要頁面載入 SwPanel（未載入時回傳 null）
  const swCache = Object.create(null);
  function get(id) {
    if (typeof id !== 'string') return null;
    if (byId[id]) return byId[id];
    const m = /^sw:([a-z0-9_-]{1,32}):(.{1,200})$/.exec(id);
    if (!m) return null;
    if (swCache[id]) return swCache[id];
    const sp = typeof window !== 'undefined' && window.SwPanel;
    // 廠牌鍵來自設計檔：只接受型號資料自己的鍵（擋 __proto__ 等）
    const own = o => !!o && Object.prototype.hasOwnProperty.call(o, m[1]);
    if (!sp || !(own(typeof DEVICE_MODELS === 'object' ? DEVICE_MODELS : null) || own(window.NETBOX_SW_MODELS))) return null;
    const mod = (sp.choicesFor(m[1]) || []).find(x => x.value === m[2]);
    if (!mod) return null;
    const label = typeof tkModelLabel === 'function' ? tkModelLabel(mod.label) : mod.label;
    return (swCache[id] = ethSwitch(m[1], mod, sp.expandPorts(mod), label));
  }
  const api = { CAT, KINDS, get, ethSwitch, list: kind => CAT.filter(c => !kind || c.kind === kind) };
  if (typeof window !== 'undefined') window.RackCatalog = api;
})();

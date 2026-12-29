// ── FC SAN 工具：設計檔 san 區段與機櫃帶入（SN1）─────────────────────────
// 狀態 S = {fabrics:[{id:'A'|'B', switch, vendor:'fos'|'mds', cfgName, vsan}], style, pattern,
//           hosts:[{name, wwpnA, wwpnB, portA, portB}], targets:[{name, portsA:[{wwpn,port}], portsB:[…]}]}
// 設計檔另外寫 links:[{a:{host,port},b:{host,port}}]（與拓樸設計檔的連線同格式），給機櫃設計器算 FC 線長。
(function () {
  'use strict';
  const MAX_HOSTS = 500, MAX_TARGETS = 64, MAX_PORTS = 32;
  const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
  const PORT_RE = /^[A-Za-z0-9][A-Za-z0-9/._-]{0,15}$/;
  const CFG_RE = /^[A-Za-z][A-Za-z0-9_$^-]{0,63}$/;
  const WWN_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){7}$/;
  const PAT_RE = /^[A-Za-z0-9_${}^-]{1,64}$/;
  const str = (v, re) => (typeof v === 'string' && re.test(v) ? v : '');
  const wwn = v => { const s = typeof v === 'string' ? v.trim().toLowerCase() : ''; return WWN_RE.test(s) ? s : ''; };

  function fresh() {
    return { fabrics: [{ id: 'A', switch: '', vendor: 'fos', cfgName: 'CFG_FABRIC_A', vsan: 10 }, { id: 'B', switch: '', vendor: 'fos', cfgName: 'CFG_FABRIC_B', vsan: 20 }], style: 'sist', pattern: '', hosts: [], targets: [] };
  }
  // FC 接線（主機 HBA／目標埠 → 該 fabric 交換器的埠）
  function links(S) {
    const out = [];
    S.fabrics.forEach(f => {
      if (!f.switch) return;
      S.hosts.forEach(h => { const p = f.id === 'A' ? h.portA : h.portB; if (p) out.push({ a: { host: h.name, port: 'HBA-' + f.id }, b: { host: f.switch, port: p } }); });
      S.targets.forEach(t => (f.id === 'A' ? t.portsA : t.portsB).forEach((x, i) => { if (x.port) out.push({ a: { host: t.name, port: f.id + i }, b: { host: f.switch, port: x.port } }); }));
    });
    return out;
  }
  function buildSan(S) {
    const port = list => list.map(x => (x.port ? { wwpn: x.wwpn, port: x.port } : { wwpn: x.wwpn }));
    return {
      fabrics: S.fabrics.map(f => ({ id: f.id, switch: f.switch, vendor: f.vendor, cfgName: f.cfgName, vsan: f.vsan })),
      style: S.style, ...(S.pattern ? { pattern: S.pattern } : {}),
      hosts: S.hosts.map(h => { const o = { name: h.name, wwpnA: h.wwpnA, wwpnB: h.wwpnB }; if (h.portA) o.portA = h.portA; if (h.portB) o.portB = h.portB; return o; }),
      targets: S.targets.map(t => ({ name: t.name, portsA: port(t.portsA), portsB: port(t.portsB) })),
      links: links(S),
    };
  }
  // 讀入：逐欄驗證，不合格的欄位清空或整筆略過（回傳 skipped）
  function parseSan(o) {
    const S = fresh(); let skipped = 0;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return { S, skipped };
    (Array.isArray(o.fabrics) ? o.fabrics : []).slice(0, 2).forEach(f => {
      if (!f || (f.id !== 'A' && f.id !== 'B')) { skipped++; return; }
      const d = S.fabrics.find(x => x.id === f.id);
      d.switch = str(f.switch, NAME_RE); d.vendor = f.vendor === 'mds' ? 'mds' : 'fos';
      d.cfgName = str(f.cfgName, CFG_RE) || d.cfgName; d.vsan = Number.isInteger(f.vsan) && f.vsan >= 1 && f.vsan <= 4093 ? f.vsan : d.vsan;
    });
    S.style = o.style === 'simt' ? 'simt' : 'sist'; S.pattern = str(o.pattern, PAT_RE);
    const seen = new Set();
    (Array.isArray(o.hosts) ? o.hosts : []).slice(0, MAX_HOSTS).forEach(h => {
      const name = h && str(h.name, NAME_RE);
      if (!name || seen.has(name.toLowerCase())) { skipped++; return; }
      seen.add(name.toLowerCase());
      S.hosts.push({ name, wwpnA: wwn(h.wwpnA), wwpnB: wwn(h.wwpnB), portA: str(h.portA, PORT_RE), portB: str(h.portB, PORT_RE) });
    });
    const ports = list => (Array.isArray(list) ? list : []).slice(0, MAX_PORTS).map(x => (x && typeof x === 'object' ? { wwpn: wwn(x.wwpn), port: str(x.port, PORT_RE) } : { wwpn: wwn(x), port: '' }));
    (Array.isArray(o.targets) ? o.targets : []).slice(0, MAX_TARGETS).forEach(t => {
      const name = t && str(t.name, NAME_RE);
      if (!name || seen.has(name.toLowerCase())) { skipped++; return; }
      seen.add(name.toLowerCase());
      S.targets.push({ name, portsA: ports(t.portsA), portsB: ports(t.portsB) });
    });
    return { S, skipped };
  }
  // 機櫃區段 → 主機、目標與交換器（依機型目錄的種類；目錄未載入時依型號前綴判斷）
  const kindOf = model => {
    const c = typeof window !== 'undefined' && window.RackCatalog, s = c && c.get(model);
    if (s) return s.kind;
    return /^(brocade|cisco-mds)/.test(model) ? 'fcswitch' : '';
  };
  const safeName = s => String(s || '').replace(/[^A-Za-z0-9_.-]+/g, '_').replace(/^[^A-Za-z0-9]+/, '').slice(0, 64);
  function fromRack(rack, base) {
    const S = base || fresh(), have = new Set(S.hosts.map(h => h.name.toLowerCase()).concat(S.targets.map(t => t.name.toLowerCase())));
    let hosts = 0, targets = 0;
    const items = rack && Array.isArray(rack.items) ? rack.items : [];
    const sws = [];
    items.forEach(it => {
      if (!it || typeof it.model !== 'string' || typeof it.name !== 'string') return;
      const k = kindOf(it.model), name = safeName(it.name);
      if (!name || !NAME_RE.test(name)) return;
      if (k === 'fcswitch') { sws.push({ name, mds: /^cisco-mds/.test(it.model) }); return; }
      if (have.has(name.toLowerCase())) return;
      if (k === 'server' && S.hosts.length < MAX_HOSTS) { S.hosts.push({ name, wwpnA: '', wwpnB: '', portA: '', portB: '' }); have.add(name.toLowerCase()); hosts++; }
      else if (k === 'storage' && S.targets.length < MAX_TARGETS) { S.targets.push({ name, portsA: [{ wwpn: '', port: '' }, { wwpn: '', port: '' }], portsB: [{ wwpn: '', port: '' }, { wwpn: '', port: '' }] }); have.add(name.toLowerCase()); targets++; }
    });
    // MDS 交換器的 fabric 預設輸出 MDS 指令
    sws.slice(0, 2).forEach((x, i) => { if (!S.fabrics[i].switch) { S.fabrics[i].switch = x.name; S.fabrics[i].vendor = x.mds ? 'mds' : 'fos'; } });
    return { S, hosts, targets, switches: Math.min(2, sws.length) };
  }
  // 範例：2 台主機、1 組陣列（每個 fabric 2 埠）；WWN 為合成值
  function demo() {
    const S = fresh();
    S.fabrics[0].switch = 'fc-sw-a'; S.fabrics[1].switch = 'fc-sw-b';
    const hx = n => n.toString(16).padStart(2, '0');
    ['esx01', 'esx02'].forEach((name, i) => S.hosts.push({ name, wwpnA: `10:00:00:00:c9:00:0a:${hx(i + 1)}`, wwpnB: `10:00:00:00:c9:00:0b:${hx(i + 1)}`, portA: String(i + 1), portB: String(i + 1) }));
    S.targets.push({ name: 'array01', portsA: [0, 1].map(i => ({ wwpn: `50:00:00:00:00:0a:01:${hx(i)}`, port: String(40 + i) })), portsB: [0, 1].map(i => ({ wwpn: `50:00:00:00:00:0b:01:${hx(i)}`, port: String(40 + i) })) });
    return S;
  }
  // 範例解析文字（cfgshow 格式，含一筆刻意的問題：未使用的 zone 與 alias）
  function demoText() {
    return [
      'Defined configuration:',
      ' cfg:\tCFG_FABRIC_A\t',
      '\t\tz_esx01_array01_0; z_esx01_array01_1; z_esx02_array01_0; z_esx02_array01_1',
      ' zone:\tz_esx01_array01_0\t',
      '\t\tesx01_a; array01_a0',
      ' zone:\tz_esx01_array01_1\t',
      '\t\tesx01_a; array01_a1',
      ' zone:\tz_esx02_array01_0\t',
      '\t\tesx02_a; array01_a0',
      ' zone:\tz_esx02_array01_1\t',
      '\t\tesx02_a; array01_a1',
      ' zone:\tz_old_backup\t',
      '\t\tbackup01_a; array01_a0; array01_a1',
      ' alias:\tarray01_a0\t',
      '\t\t50:00:00:00:00:0a:01:00',
      ' alias:\tarray01_a1\t',
      '\t\t50:00:00:00:00:0a:01:01',
      ' alias:\tbackup01_a\t',
      '\t\t10:00:00:00:c9:00:0a:09',
      ' alias:\tesx01_a\t',
      '\t\t10:00:00:00:c9:00:0a:01',
      ' alias:\tesx02_a\t',
      '\t\t10:00:00:00:c9:00:0a:02',
      ' alias:\tesx03_a\t',
      '\t\t10:00:00:00:c9:00:0a:03',
      '',
      'Effective configuration:',
      ' cfg:\tCFG_FABRIC_A\t',
      ' zone:\tz_esx01_array01_0\t',
      '\t\t10:00:00:00:c9:00:0a:01',
      '\t\t50:00:00:00:00:0a:01:00',
      ' zone:\tz_esx01_array01_1\t',
      '\t\t10:00:00:00:c9:00:0a:01',
      '\t\t50:00:00:00:00:0a:01:01',
      ' zone:\tz_esx02_array01_0\t',
      '\t\t10:00:00:00:c9:00:0a:02',
      '\t\t50:00:00:00:00:0a:01:00',
      ' zone:\tz_esx02_array01_1\t',
      '\t\t10:00:00:00:c9:00:0a:02',
      '\t\t50:00:00:00:00:0a:01:01',
      '',
    ].join('\n');
  }
  const api = { fresh, links, buildSan, parseSan, fromRack, demo, demoText, MAX_HOSTS, MAX_TARGETS, MAX_PORTS, NAME_RE, PORT_RE, CFG_RE };
  if (typeof window !== 'undefined') window.SanModel = api;
})();

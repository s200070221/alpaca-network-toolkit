// ── 終端定位與空 port 盤點（2026-09-29 新增，第六輪 WA/WB） ─────────────────
// 輸入：一台或多台交換器的 show 指令輸出文字（非設定檔），支援
//   Cisco IOS/IOS-XE/NX-OS：show mac address-table／show ip arp（show arp）／show interfaces status
//   Comware：display mac-address／display arp／display interface brief（bridge mode 區段）
// 以 CLI 提示字元（SW1#show ...、SW1>show ...、<SW1>display ...、[SW1]display ...）切分裝置與指令；
// 沒有提示字元時整段視為同一台（device-1），逐行依內容判斷是 MAC／ARP／介面狀態列。
// 純函式、無 DOM 依賴，頂層宣告一律用 ep 前綴避免與其他模組撞名（多個 classic <script>
// 共用同一個全域詞法作用域）。

const EP_UPLINK_MAC_MIN = 5; // 同一埠學到的 MAC 數達此門檻即視為上行／串接埠（終端不會在這裡）

// MAC 正規化為 12 碼小寫十六進位；支援 a1b2.c3d4.e5f6／0050-7966-6800／aa:bb:cc:dd:ee:ff／aa-bb-cc-dd-ee-ff
function epNormMac(s) {
  const t = String(s || '').trim().toLowerCase();
  if (/^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/.test(t) ||
      /^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$/.test(t) ||
      /^[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}$/.test(t)) return t.replace(/[.:-]/g, '');
  return '';
}
function epFmtMac(hex) { return hex ? hex.match(/../g).join(':') : ''; }
// 本機管理（隨機）MAC（XN75）：IEEE 802 第一個位元組的 U/L 位元（bit1）為 1，即第 2 個十六進位字為 2／6／A／E；
// 手機與筆電預設的隱私 MAC 屬於這類，重新連線會換位址。群播位址（bit0＝1）不算
function epIsRandomMac(hex) {
  const n = parseInt(String(hex || '').slice(0, 2), 16);
  return String(hex || '').length === 12 && !isNaN(n) && (n & 2) === 2 && (n & 1) === 0;
}

// 介面名稱正規化：Cisco 與 Comware 的全名／縮寫對應到同一個家族代號，方便跨輸出比對
// （show interfaces status 用 Gi1/0/1、設定檔用 GigabitEthernet1/0/1、Comware 用 GE1/0/1）
const EP_IFACE_FAMILIES = [
  [/^(ten-gigabitethernet|tengigabitethernet|xge|te)/, 'xge'],
  [/^(twenty-fivegige|twentyfivegige|wge|twe)/, '25ge'],
  [/^(fortygigabitethernet|fortygige|fge|fo)/, '40ge'],
  [/^(hundredgige|hundredgigabitethernet|hge|hu)/, '100ge'],
  [/^(gigabitethernet|ge|gi)/, 'ge'],
  [/^(fastethernet|fa)/, 'fe'],
  [/^(port-channel|bridge-aggregation|bagg|po)/, 'agg'],
  [/^(vlan-interface|vlanif|vlan|vl)/, 'vlan'],
  [/^(ethernet|eth|et)/, 'eth'],
  [/^(m-gigabitethernet|mgmt|mge)/, 'mgmt'],
  [/^(loopback|lo)/, 'lo'],
];
// Aruba CX 實體埠名稱（XN137）：1/1/1、1/1/49:1
const EP_CX_PORT_RE = /^\d+\/\d+\/\d+(?::\d+)?$/;
function epNormIface(s) {
  const t = String(s || '').trim().toLowerCase().replace(/\s+/g, '');
  const m = t.match(/^([a-z][a-z\-]*)(\d.*)$/);
  if (!m) return t;
  for (const [re, fam] of EP_IFACE_FAMILIES) if (re.test(m[1]) && m[1].replace(re, '') === '') return fam + m[2];
  return t;
}
function epIsPhysical(port) {
  // Aruba CX 的實體埠是純數字「成員/插槽/埠[:子埠]」（XN137）
  if (EP_CX_PORT_RE.test(String(port || '').trim())) return true;
  const fam = (epNormIface(port).match(/^([a-z]+|\d+ge)/) || [''])[0];
  return ['ge', 'xge', '25ge', '40ge', '100ge', 'fe', 'eth'].includes(fam);
}
function epIsAggregate(port) { return /^agg\d/.test(epNormIface(port)); }

// 看起來像介面名稱的 token：字母開頭、含數字（排除 DYNAMIC／Learned／ARPA 等純字母欄位）
const EP_IFACE_TOKEN_RE = /^[A-Za-z][A-Za-z\-]*\d[\d\/:.]*$/;
const EP_IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

// 提示字元＋指令列
const EP_PROMPT_RES = [
  /^\s*([A-Za-z0-9][\w.\-]*)[#>]\s*((?:sh|show)\b.*)$/i,   // Cisco
  /^\s*<([\w.\-]+)>\s*((?:dis|display)\b.*)$/i,            // Comware 使用者視圖
  /^\s*\[([\w.\-~]+)\]\s*((?:dis|display)\b.*)$/i,        // Comware 系統視圖
];
function epCmdKind(cmd) {
  const c = String(cmd || '').trim().toLowerCase().replace(/\s+/g, ' ');
  if (/^(sh|show) mac(-| )address-table\b/.test(c) || /^(dis|display) mac-address\b/.test(c)) return 'mac';
  if (/^(sh|show) (ip )?arp\b/.test(c) || /^(dis|display) arp\b/.test(c)) return 'arp';
  if (/^(sh|show) int(erfaces?)? status\b/.test(c) || /^(dis|display) int(erface)? brief\b/.test(c)) return 'status';
  // 光模組 DOM（XN5）：show interfaces transceiver [detail]（Cisco IOS／Arista）／show interface transceiver details（NX-OS）
  if (/^(sh|show) int(erfaces?)? transceiver( det(ails?)?)?$/.test(c)) return 'optics';
  // Aruba CX（XN137）：show interface [埠] dom detail、show interface 1/1/1
  if (/^(sh|show) int(erface)?( \d+\/\d+\/\d+(:\d+)?)? dom( detail)?$/.test(c)) return 'optics';
  if (/^(sh|show) int(erface)? \d+\/\d+\/\d+(:\d+)?$/.test(c)) return 'counters';
  // 完整介面輸出（計數器）：show interfaces／show interface（NX-OS）／display interface，可接單一介面名稱；
  // 接 trunk／description／transceiver 等其他子指令時不算
  if (/^(sh|show) int(erfaces?)?( [a-z][a-z\-]*\d[\d\/:.]*)?$/.test(c) || /^(dis|display) int(erface)?( [a-z][a-z\-]*\d[\d\/:.]*)?$/.test(c)) return 'counters';
  return 'other';
}

// ── 介面錯誤計數器（2026-10-21，第三十三輪 XN4）────────────────────────────
// 格式依 ntc-templates（Apache-2.0）測試資料中的真實輸出查證：
//   Cisco IOS／IOS-XE、Arista EOS：「Gi1/0/1 is up, line protocol is up (connected)」開頭，計數器為
//     「0 input errors, 0 CRC, 0 frame」「0 late collision」，另有「Total output drops: N」
//   NX-OS：「Ethernet1/1 is up」開頭，RX／TX 區段內「0 runts  0 giants  0 CRC」，名稱可能是單數（input error）
//   Comware：區塊第一行只有介面名稱、下一行「Current state:」，計數器「Input:  0 input errors, 0 runts」，
//     不支援的項目顯示「-」（視為無資料，不當 0）
// 計數器是「上次清除以來」的累計值，判斷只依錯誤類型、不設比例門檻；比例只供參考
const EP_CNT_HEAD_RE = /^(\S+) is (administratively down|up|down|reset|deleted|testing|disabled)\b(.*)$/i;
// Comware V5：「GigabitEthernet1/0/1 current state: UP」（可能有前導空白；「Line protocol current state」不會中）
const EP_CNT_HEAD_V5_RE = /^\s*(\S+) current state:\s*(.+)$/i;
const EP_CNT_FIELDS = [
  ['lateColl', /^late collisions?$/], ['coll', /^collisions?$/], ['inErr', /^input errors?$/], ['outErr', /^output errors?$/],
  ['crc', /^crc$/], ['runts', /^runts$/], ['giants', /^giants$/], ['frame', /^frame$/],
  ['inDiscards', /^input discards?$/], ['outDiscards', /^output discards?$/],
];
const EP_CNT_TOKEN_RE = /(\d+|-)\s+(late collisions?|collisions?|input errors?|output errors?|CRC|runts|giants|frame|input discards?|output discards?)\b/gi;

function epCounterStatus(s) {
  const t = String(s || '').toLowerCase();
  if (t.includes('administratively')) return 'admin-down';
  if (/^up\b/.test(t)) return 'up';
  return t ? 'down' : '';
}
function epParseCounterBlock(head, body) {
  const c = { port: head.port, status: head.status, desc: '', duplex: '', speed: '', lastClear: '', inPkts: null, outDrops: null };
  for (const [k] of EP_CNT_FIELDS) c[k] = null;
  for (const line of body) {
    const t = line.trim();
    let m;
    // Arista 描述前後帶雙引號
    if ((m = t.match(/^Description:\s*(.*)$/))) { c.desc = m[1].trim().replace(/^"(.*)"$/, '$1'); continue; }
    if ((m = t.match(/^Current state:\s*(.+)$/i))) { c.status = epCounterStatus(m[1]); continue; }
    if ((m = t.match(/^Last clearing of (?:"show interface" )?counters:?\s*(.+)$/i))) { c.lastClear = m[1].trim(); continue; }
    // 「Full-duplex」與 IOS 部分版本的「Full Duplex」兩種寫法
    if (!c.duplex && (m = t.match(/\b(full|half|auto|unknown)[- ]duplex\b/i))) {
      c.duplex = m[1].toLowerCase();
      const sp = t.match(/(\d+(?:\.\d+)?\s*[MG]b(?:\/s|ps))/i) || t.match(/^(\S+)-speed mode/i);
      if (sp) c.speed = sp[1].replace(/\s+/g, '');
    }
    if (c.inPkts === null && (m = t.match(/^(\d+) packets input\b|^(\d+) input packets\b|^Input(?: \(total\))?:\s+(\d+) packets\b/i))) c.inPkts = Number(m[1] || m[2] || m[3]);
    if ((m = t.match(/Total output drops:\s*(\d+)/i))) c.outDrops = Number(m[1]);
    for (const mm of t.matchAll(EP_CNT_TOKEN_RE)) {
      const name = mm[2].toLowerCase();
      const f = EP_CNT_FIELDS.find(([, re]) => re.test(name));
      if (f && c[f[0]] === null && mm[1] !== '-') c[f[0]] = Number(mm[1]);
    }
  }
  return c;
}
// lines：同一台裝置的計數器輸出行；回傳每個介面一筆
function epParseCounters(lines) {
  const out = [];
  let head = null, body = [];
  const flush = () => { if (head) out.push(head.cx ? epParseCxCounterBlock(head, body) : epParseCounterBlock(head, body)); head = null; body = []; };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let m = line.match(EP_CNT_HEAD_RE);
    if (m && EP_IFACE_TOKEN_RE.test(m[1])) { flush(); head = { port: m[1], status: epCounterStatus(m[2]) }; continue; }
    m = line.match(EP_CNT_HEAD_V5_RE);
    if (m && EP_IFACE_TOKEN_RE.test(m[1])) { flush(); head = { port: m[1], status: epCounterStatus(m[2]) }; continue; }
    // Comware V7：介面名稱獨佔一行，下一個非空行是 Current state:
    if (EP_IFACE_TOKEN_RE.test(line.trim()) && line.trim() === line.replace(/\s+$/, '') && /^\s*Current state:/i.test(lines[i + 1] || '')) {
      flush(); head = { port: line.trim(), status: '' }; continue;
    }
    // Aruba CX（XN137）：「Interface 1/1/1 is up」，區塊內容另由 epParseCxCounterBlock() 解析
    m = line.match(EP_CX_HEAD_RE);
    if (m) { flush(); head = { port: m[1], status: epCounterStatus(m[2]), cx: true }; continue; }
    if (head) body.push(line);
  }
  flush();
  return out;
}
// Aruba CX `show interface`（XN137）：格式依 ntc-templates（Apache-2.0）aruba_aoscx/show_interface 的真實輸出，兩種版面——
//   舊版：「 Rx」「 Tx」兩段，各有「N errors  N dropped」，Rx 另有「N CRC/FCS」、Tx 另有「N collision」
//   新版：「Statistic  RX  TX  Total」表格，列為 Packets／Dropped／Errors／CRC/FCS／Collision／Runts／Giants（不適用的欄位為 n/a）
// Admin state is down 視為 admin-down；vlan／lag 介面一樣解析，是否列入由 epIsPhysical() 決定
const EP_CX_HEAD_RE = /^Interface (\d+\/\d+\/\d+(?::\d+)?|lag\d+|vlan\d+) is (up|down)\b/i;
function epParseCxCounterBlock(head, body) {
  const c = { port: head.port, status: head.status, desc: '', duplex: '', speed: '', lastClear: '', inPkts: null, outDrops: null };
  for (const [k] of EP_CNT_FIELDS) c[k] = null;
  const num = v => /^\d+$/.test(v) ? Number(v) : null;
  let sec = '', table = false;
  for (const line of body) {
    const t = line.trim();
    let m;
    if ((m = t.match(/^Description:\s*(.*)$/))) { c.desc = m[1].trim(); continue; }
    if (/^Admin state is down\b/i.test(t)) { c.status = 'admin-down'; continue; }
    if ((m = t.match(/^(Full|Half)-duplex\b/i))) { c.duplex = m[1].toLowerCase(); continue; }
    if ((m = t.match(/^Speed (\d+) Mb\/s/i))) { if (m[1] !== '0') c.speed = m[1] + 'Mb/s'; continue; }
    if (/^Statistic\s+RX\s+TX\b/i.test(t)) { table = true; continue; }
    if (table) {
      if ((m = t.match(/^(Packets|Dropped|Errors|CRC\/FCS|Collision|Runts|Giants)\s+(\S+)\s+(\S+)/i))) {
        const k = m[1].toLowerCase(), rx = num(m[2]), tx = num(m[3]);
        if (k === 'packets') c.inPkts = rx;
        else if (k === 'dropped') { c.inDiscards = rx; c.outDiscards = tx; }
        else if (k === 'errors') { c.inErr = rx; c.outErr = tx; }
        else if (k === 'crc/fcs') c.crc = rx;
        else if (k === 'collision') c.coll = tx;
        else if (k === 'runts') c.runts = rx;
        else if (k === 'giants') c.giants = rx;
      }
      continue;
    }
    if (/^Rx$/i.test(t)) { sec = 'rx'; continue; }
    if (/^Tx$/i.test(t)) { sec = 'tx'; continue; }
    if (!sec) continue;
    if (sec === 'rx' && c.inPkts === null && (m = t.match(/^(\d+) total packets\b/))) c.inPkts = Number(m[1]);
    if ((m = t.match(/^(\d+) errors\s+(\d+) dropped\b/))) { if (sec === 'rx') { c.inErr = +m[1]; c.inDiscards = +m[2]; } else { c.outErr = +m[1]; c.outDiscards = +m[2]; } }
    if (sec === 'rx' && (m = t.match(/^(\d+) CRC\/FCS\b/))) c.crc = +m[1];
    if (sec === 'tx' && (m = t.match(/^(\d+) collision\b/))) c.coll = +m[1];
  }
  return c;
}

// 實體層問題：只看實體埠（聚合介面的計數是成員加總，會重複）
//   high：late collision、全雙工卻有 collision（雙工不一致的典型徵兆）
//   medium：CRC、CRC 以外的 input errors（runts／giants／frame 等）、output errors、已連線但為半雙工
//   low：只有 output drops／discards（多為壅塞）
function epPhyIssues(model) {
  const rows = [];
  const rank = { high: 0, medium: 1, low: 2 };
  for (const d of (model && model.devices) || []) {
    for (const c of d.counters || []) {
      if (!epIsPhysical(c.port)) continue;
      const n = k => c[k] || 0;
      const f = [];
      if (n('lateColl')) f.push('lateColl');
      if (n('coll') && c.duplex === 'full') f.push('collFull');
      if (n('crc')) f.push('crc');
      if (n('inErr') > n('crc')) f.push('inErr');
      if (n('outErr')) f.push('outErr');
      if (c.duplex === 'half' && c.status === 'up') f.push('half');
      const drops = n('outDrops') + n('inDiscards') + n('outDiscards');
      if (drops) f.push('drops');
      if (!f.length) continue;
      const severity = f.some(x => x === 'lateColl' || x === 'collFull') ? 'high' : f.some(x => x !== 'drops') ? 'medium' : 'low';
      const errs = Math.max(n('inErr'), n('crc'));
      rows.push({
        device: d.name, port: c.port, desc: c.desc, status: c.status, duplex: c.duplex, speed: c.speed, findings: f, severity,
        crc: c.crc, inErr: c.inErr, outErr: c.outErr, coll: c.coll, lateColl: c.lateColl, drops,
        rate: c.inPkts ? errs / c.inPkts : null, lastClear: c.lastClear,
      });
    }
  }
  rows.sort((a, b) => (rank[a.severity] - rank[b.severity]) || (Math.max(b.crc || 0, b.inErr || 0, b.lateColl || 0) - Math.max(a.crc || 0, a.inErr || 0, a.lateColl || 0)));
  return rows;
}
// 配線表／log 對照用的單埠摘要（計數器名稱本身是 CLI 術語，不翻譯）
function epPhySummary(c) {
  if (!c) return '';
  const p = [];
  if (c.crc) p.push('CRC ' + c.crc);
  if ((c.inErr || 0) > (c.crc || 0)) p.push('input errors ' + c.inErr);
  if (c.outErr) p.push('output errors ' + c.outErr);
  if (c.lateColl) p.push('late collision ' + c.lateColl);
  else if (c.coll && c.duplex === 'full') p.push('collisions ' + c.coll);
  if (c.duplex === 'half' && c.status === 'up') p.push('half-duplex');
  return p.join(' · ');
}

// ── 光模組 DOM（2026-10-22，第三十三輪 XN5）──────────────────────────────────
// 格式依 ntc-templates（Apache-2.0）測試資料中的真實輸出查證（副本 test_config/ntc_*transceiver*.txt）：
//   Cisco IOS／IOS-XE `show interfaces transceiver`：單一表格（Temperature／Voltage／[Current]／Tx／Rx），沒有門檻值，
//     超出時裝置在數值後加 ++（高告警）／+（高警告）／-（低警告）／--（低告警）
//   NX-OS `show interface transceiver details`：每埠一段（介面名稱獨占一行），每項一列「目前值 [旗標] 高告警 低告警 高警告 低警告」，
//     多通道模組另有 Lane Number
//   Arista `show interfaces transceiver detail`：每個項目一張表，欄位為「目前值 高告警 高警告 低告警 低警告」（順序與 NX-OS 不同）
// 判斷只用裝置自帶的門檻與旗標，不內建任何數值；超出告警門檻或旗標 ++／-- 為 alarm，超出警告門檻或 +／- 為 warn
const EP_OPT_METRICS = { temperature: 'temp', voltage: 'volt', current: 'curr', 'tx power': 'tx', 'rx power': 'rx' };
// Aruba CX 的項目名稱（Tx Bias＝雷射偏壓電流）；功率單位是 mW（其他廠牌為 dBm），顯示時用設備輸出的單位
const EP_CX_OPT_METRICS = { temperature: 'temp', voltage: 'volt', 'tx bias': 'curr', 'rx power': 'rx', 'tx power': 'tx' };
const EP_OPT_UNITS = { temp: '°C', volt: 'V', curr: 'mA', tx: 'dBm', rx: 'dBm' };
const EP_OPT_FLAG = { '++': ['alarm', 'high'], '+': ['warn', 'high'], '--': ['alarm', 'low'], '-': ['warn', 'low'] };
function _epOptNum(s) { return /^-?\d+(\.\d+)?$/.test(s) ? Number(s) : null; }
function epParseOptics(lines) {
  const byPort = new Map(), out = [];
  const get = port => { if (!byPort.has(port)) { const o = { port }; byPort.set(port, o); out.push(o); } return byPort.get(port); };
  let iosCols = null, nxPort = null, nxLane = '', aristaMetric = null, cxPort = null, cxBase = null;
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    if (!line.trim()) continue;
    let m;
    // Aruba CX `show interface dom detail`（XN137，格式依 ntc-templates aruba_aoscx/show_interface_dom_detail）：
    // 「Transceiver in 1/1/34」開頭，每項一行目前值，另有四個旗標（high／low alarm／warning: On／Off）與四個門檻
    if ((m = line.match(/^Transceiver in (\d+\/\d+\/\d+(?::\d+)?)\s*$/))) { cxPort = m[1]; cxBase = m[1]; nxPort = null; iosCols = null; aristaMetric = null; continue; }
    // 多通道模組（QSFP）：「 Channel N:」之後的偏壓與功率各自一筆，溫度與電壓在通道之前、屬於整個模組
    if (cxBase && (m = line.match(/^\s+Channel (\d+):\s*$/))) { cxPort = `${cxBase} (lane ${m[1]})`; continue; }
    if (cxPort && (m = line.match(/^\s+(Temperature|Voltage|Tx Bias|Rx Power|Tx Power)(?: (high|low) (alarm|warning)( threshold)?)?:\s*(\S+)/i))) {
      const k = EP_CX_OPT_METRICS[m[1].toLowerCase()], o = get(cxPort);
      const x = o[k] || (o[k] = { v: null, flag: '', ha: null, la: null, hw: null, lw: null, unit: '' });
      const val = m[5], nm = val.match(/^(-?\d+(?:\.\d+)?)([A-Za-z]*)$/);
      if (!m[2]) { if (nm) { x.v = Number(nm[1]); x.unit = nm[2]; } }
      else if (m[4]) { if (nm) x[(m[2].toLowerCase() === 'high' ? 'h' : 'l') + (m[3].toLowerCase() === 'alarm' ? 'a' : 'w')] = Number(nm[1]); }
      else if (/^on$/i.test(val)) {
        // 設備自己的旗標：告警優先於警告
        const f = m[3].toLowerCase() === 'alarm' ? (m[2].toLowerCase() === 'high' ? '++' : '--') : (m[2].toLowerCase() === 'high' ? '+' : '-');
        if (!x.flag || f.length > x.flag.length) x.flag = f;
      }
      continue;
    }
    if (cxPort && /^\S/.test(line)) { cxPort = null; cxBase = null; }
    // Cisco IOS：欄位標題列決定有沒有 Current 欄
    if (/^\s*Temperature\s+Voltage\b/i.test(line)) { iosCols = /Current/i.test(line) ? ['temp', 'volt', 'curr', 'tx', 'rx'] : ['temp', 'volt', 'tx', 'rx']; continue; }
    // Arista：每張表第二列標題「<項目> Threshold Threshold…」
    if ((m = line.match(/^\s+(Temperature|Voltage|Current|Tx Power|Rx Power)\s+Threshold\b/i))) { aristaMetric = EP_OPT_METRICS[m[1].toLowerCase()]; iosCols = null; continue; }
    // NX-OS：介面名稱獨占一行（不縮排）開始新的一段
    if ((m = line.match(/^(Ethernet\S+|Eth\S+)$/))) { nxPort = m[1]; nxLane = ''; iosCols = null; aristaMetric = null; continue; }
    if (nxPort && (m = line.match(/Lane Number:\s*(\d+)/i))) { nxLane = m[1]; continue; }
    if (nxPort && (m = line.match(/^\s+(Temperature|Voltage|Current|Tx Power|Rx Power)\s+(N\/?A|-?\d+(?:\.\d+)?)\s*(?:C|V|mA|dBm)?\s*(\+\+|--|\+|-)?\s+(-?\d+(?:\.\d+)?)\s*\S*\s+(-?\d+(?:\.\d+)?)\s*\S*\s+(-?\d+(?:\.\d+)?)\s*\S*\s+(-?\d+(?:\.\d+)?)/i))) {
      const o = get(nxLane ? `${nxPort} (lane ${nxLane})` : nxPort);
      o[EP_OPT_METRICS[m[1].toLowerCase()]] = { v: _epOptNum(m[2]), flag: m[3] || '', ha: +m[4], la: +m[5], hw: +m[6], lw: +m[7] };
      continue;
    }
    if (/^-+(\s+-+)*$/.test(line.trim()) || /^\s*Port\b/i.test(line)) continue;
    const toks = line.trim().split(/\s+/);
    if (!EP_IFACE_TOKEN_RE.test(toks[0])) continue;
    if (aristaMetric) {
      // 目前值後面可能有括號內的 A2D 讀值，略過
      const rest = toks.slice(1).filter(t => !/^\(.*\)$/.test(t));
      if (rest.length >= 5) get(toks[0])[aristaMetric] = { v: _epOptNum(rest[0]), flag: '', ha: +rest[1], hw: +rest[2], la: +rest[3], lw: +rest[4] };
      continue;
    }
    if (iosCols) {
      // 數值後的旗標可能是獨立欄位（-3.0 --）或緊接數值（-40.0--）
      const vals = [];
      for (const t of toks.slice(1)) {
        if (EP_OPT_FLAG[t] && vals.length) { vals[vals.length - 1].flag = t; continue; }
        const x = t.match(/^(N\/?A|-?\d+(?:\.\d+)?)(\+\+|--|\+|-)?$/i);
        if (x) vals.push({ v: _epOptNum(x[1]), flag: x[2] || '' });
      }
      if (vals.length !== iosCols.length) continue;
      const o = get(toks[0]);
      iosCols.forEach((k, i) => { o[k] = { v: vals[i].v, flag: vals[i].flag, ha: null, la: null, hw: null, lw: null }; });
    }
  }
  return out;
}
// 單一項目判斷：回傳 {level:'alarm'|'warn', dir:'high'|'low'} 或 null；門檻缺漏（null／NaN）時只看旗標
function epOptLevel(x) {
  if (!x) return null;
  const ok = n => typeof n === 'number' && !isNaN(n);
  let res = null;
  const set = (level, dir) => { if (!res || (level === 'alarm' && res.level === 'warn')) res = { level, dir }; };
  if (EP_OPT_FLAG[x.flag]) set(...EP_OPT_FLAG[x.flag]);
  // 四個門檻全為 0＝模組沒有提供這一項的門檻（Aruba CX 的 QSFP Tx Power 實際輸出，XN137），不拿來判斷
  const noTh = [x.ha, x.la, x.hw, x.lw].every(n => n === 0);
  if (!noTh && x.v !== null && x.v !== undefined) {
    if (ok(x.ha) && x.v > x.ha) set('alarm', 'high'); else if (ok(x.la) && x.v < x.la) set('alarm', 'low');
    else if (ok(x.hw) && x.v > x.hw) set('warn', 'high'); else if (ok(x.lw) && x.v < x.lw) set('warn', 'low');
  }
  return res;
}
// 有告警的埠為 high、只有警告為 medium；回傳 [{device, port, severity, findings:[{metric, level, dir, v, unit, ha, la, hw, lw}]}]
function epOpticsIssues(model) {
  const rows = [];
  for (const d of (model && model.devices) || []) {
    for (const o of d.optics || []) {
      const findings = [];
      for (const k of ['rx', 'tx', 'temp', 'volt', 'curr']) {
        const lv = epOptLevel(o[k]);
        if (lv) findings.push(Object.assign({ metric: k }, lv, o[k], { unit: (o[k] && o[k].unit === 'C' ? '°C' : (o[k] && o[k].unit)) || EP_OPT_UNITS[k] }));
      }
      if (findings.length) rows.push({ device: d.name, port: o.port, severity: findings.some(f => f.level === 'alarm') ? 'high' : 'medium', findings });
    }
  }
  rows.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'high' ? -1 : 1));
  return rows;
}

// Cisco show interfaces status 的 Status 欄位可能值（含被截斷的寫法）
// Name 欄位用貪婪比對，取「最後一個」狀態關鍵字，避免描述文字內剛好含 up／down 被誤判
const EP_CISCO_STATUS_RE = /^(\S+)\s+(?:(.*\S)\s+)?(connected|notconnect|notconnec|disabled|err-disabled|err-disable|inactive|monitoring|suspended|sfpAbsent|xcvrAbsen|xcvrAbsent|noOperMem|linkFlapE|channelDo|down|up)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/;
const EP_COMWARE_BRIEF_RE = /^(\S+)\s+(UP|DOWN|ADM|Stby|\*DOWN)\s+(\S+)\s+(\S+)\s+([ATH])\s+(\d+)\s*(.*)$/;

function epStatusNorm(raw) {
  const s = String(raw || '').toLowerCase();
  if (s === 'connected' || s === 'up') return 'connected';
  if (s === 'disabled' || s === 'adm') return 'disabled';
  if (s.startsWith('err-disable')) return 'err-disabled';
  if (s === 'notconnect' || s === 'notconnec' || s === 'down' || s === '*down' || s === 'sfpabsent' || s.startsWith('xcvrabsen')) return 'notconnect';
  return s;
}

function epParseMacRow(line) {
  const toks = line.trim().split(/\s+/);
  const mi = toks.findIndex(t => epNormMac(t));
  if (mi < 0) return null;
  let vlan = '';
  for (let i = mi - 1; i >= 0; i--) if (/^\d{1,4}$/.test(toks[i])) { vlan = toks[i]; break; }
  if (!vlan && /^\d{1,4}$/.test(toks[mi + 1] || '')) vlan = toks[mi + 1];
  const after = toks.slice(mi + 1);
  const type = (after.find(t => /^[A-Za-z]+$/.test(t)) || '');
  const ports = after.filter(t => EP_IFACE_TOKEN_RE.test(t));
  if (!vlan || !ports.length) return null; // CPU／Router／All 等非終端項目
  return { mac: epNormMac(toks[mi]), vlan, type, port: ports[ports.length - 1] };
}
function epParseArpRow(line) {
  const toks = line.trim().split(/\s+/);
  const ii = toks.findIndex(t => EP_IPV4_RE.test(t));
  const mi = toks.findIndex(t => epNormMac(t));
  if (ii < 0 || mi < 0) return null;
  const after = toks.slice(mi + 1);
  let vlan = /^\d{1,4}$/.test(after[0] || '') ? after[0] : '';  // Comware：MAC 後面緊接 VLAN ID
  const iface = after.find(t => EP_IFACE_TOKEN_RE.test(t)) || '';
  if (!vlan) { const vm = epNormIface(iface).match(/^vlan(\d+)$/); if (vm) vlan = vm[1]; }
  return { ip: toks[ii], mac: epNormMac(toks[mi]), vlan, iface };
}
function epParseStatusRow(line) {
  let m = line.match(EP_COMWARE_BRIEF_RE);
  if (m) return { port: m[1], name: m[7].trim(), statusRaw: m[2], status: epStatusNorm(m[2]), vlan: m[6], duplex: m[4], speed: m[3], type: '', trunk: m[5] === 'T' || m[5] === 'H' };
  m = line.match(EP_CISCO_STATUS_RE);
  if (m && EP_IFACE_TOKEN_RE.test(m[1])) {
    const name = (m[2] || '').trim() === '--' ? '' : (m[2] || '').trim();
    return { port: m[1], name, statusRaw: m[3], status: epStatusNorm(m[3]), vlan: m[4], duplex: m[5], speed: m[6], type: m[7].trim(), trunk: m[4].toLowerCase() === 'trunk' };
  }
  return null;
}

// 主解析：回傳 {devices:[{name,macs,arps,ports}]}
function parseEndpointText(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const devices = [];
  // 設備與埠名稱來自貼上的文字，當物件鍵時一律用沒有原型的物件（RV13：名稱為 __proto__ 時原本會出錯）
  const byName = Object.create(null);
  const getDev = name => {
    const key = name.toLowerCase();
    if (!byName[key]) { byName[key] = { name, macs: [], arps: [], ports: [], counters: [], optics: [], _cntLines: [], _optLines: [] }; devices.push(byName[key]); }
    return byName[key];
  };
  let dev = null, kind = 'auto', inBridgeBrief = false;
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    let pm = null;
    for (const re of EP_PROMPT_RES) { pm = line.match(re); if (pm) break; }
    if (pm) { dev = getDev(pm[1]); kind = epCmdKind(pm[2]); inBridgeBrief = false; continue; }
    if (kind === 'counters') { (dev || getDev('device-1'))._cntLines.push(line); continue; }
    if (kind === 'optics') { (dev || getDev('device-1'))._optLines.push(line); continue; }
    if (!line.trim()) continue;
    if (kind === 'other') continue;
    // 沒有提示字元時，看到計數器區塊開頭就把之後的內容都當計數器輸出（避免「address is …」等行被誤判成 MAC 表）
    if (kind === 'auto') {
      // 沒有提示字元時以光模組輸出的特徵行判斷（IOS 旗標說明、NX-OS transceiver is present、Arista 門檻表頭）
      if (/^\+\+ : high alarm/.test(line.trim()) || /^\s*transceiver is present/i.test(line) || /High Alarm\s+High Warn/i.test(line) ||
        (/^(Ethernet|Eth)\S+$/.test(line) && /transceiver is/i.test(lines[li + 1] || ''))) {
        kind = 'optics'; (dev || getDev('device-1'))._optLines.push(line); continue;
      }
      if (/^Transceiver in \d+\/\d+\/\d+/.test(line)) { kind = 'optics'; (dev || getDev('device-1'))._optLines.push(line); continue; }
      const hm = line.match(EP_CNT_HEAD_RE);
      const isHead = EP_CX_HEAD_RE.test(line) || (hm && EP_IFACE_TOKEN_RE.test(hm[1]) && /line protocol|^\s*$|\(/.test(hm[3] + ' ')) ||
        (EP_IFACE_TOKEN_RE.test(line.trim()) && /^\s*Current state:/i.test(lines[li + 1] || '')) ||
        (() => { const v = line.match(EP_CNT_HEAD_V5_RE); return !!(v && EP_IFACE_TOKEN_RE.test(v[1])); })();
      if (isHead) { kind = 'counters'; (dev || getDev('device-1'))._cntLines.push(line); continue; }
    }
    // Comware display interface brief 先輸出 route mode 區段（Link/Protocol/IP），只取含 PVID 的 bridge mode 區段
    if (/\bPVID\b/.test(line) && /\bLink\b/.test(line)) { inBridgeBrief = true; continue; }
    if (/\bProtocol\b/.test(line) && /\bLink\b/.test(line)) { inBridgeBrief = false; continue; }
    const d = dev || getDev('device-1');
    if (kind === 'mac' || kind === 'auto') { const r = epParseMacRow(line); if (r && !(kind === 'auto' && line.split(/\s+/).some(t => EP_IPV4_RE.test(t)))) { d.macs.push(r); continue; } }
    if (kind === 'arp' || kind === 'auto') { const r = epParseArpRow(line); if (r) { d.arps.push(r); continue; } }
    if (kind === 'status' || kind === 'auto') {
      const r = epParseStatusRow(line);
      if (r && (!EP_COMWARE_BRIEF_RE.test(line) || inBridgeBrief || kind === 'auto')) d.ports.push(r);
    }
  }
  for (const d of devices) { d.counters = epParseCounters(d._cntLines); d.optics = epParseOptics(d._optLines); delete d._cntLines; delete d._optLines; }
  return { devices: devices.filter(d => d.macs.length || d.arps.length || d.ports.length || d.counters.length || d.optics.length) };
}

// 每台裝置每個埠學到幾個不同 MAC（判斷上行／串接埠用）
function epMacCountByPort(dev) {
  const cnt = Object.create(null);
  const seen = Object.create(null);
  for (const m of dev.macs) {
    const k = epNormIface(m.port);
    seen[k] = seen[k] || new Set();
    seen[k].add(m.mac);
  }
  for (const k in seen) cnt[k] = seen[k].size;
  return cnt;
}
// 每埠隨機 MAC 數（XN75）：只列 ≥ EP_RANDOM_PORT_MIN 個、且不是上行／串接埠的埠
const EP_RANDOM_PORT_MIN = 3;
function epRandomMacPorts(model) {
  const out = [];
  for (const d of (model && model.devices) || []) {
    const all = epMacCountByPort(d), rnd = Object.create(null);
    for (const m of d.macs) if (epIsRandomMac(m.mac)) { const k = epNormIface(m.port); (rnd[k] = rnd[k] || { port: m.port, macs: new Set() }).macs.add(m.mac); }
    for (const k in rnd) {
      const n = rnd[k].macs.size, total = all[k] || n;
      if (n >= EP_RANDOM_PORT_MIN && total < EP_UPLINK_MAC_MIN && !epIsAggregate(rnd[k].port)) out.push({ device: d.name, port: rnd[k].port, random: n, total });
    }
  }
  return out.sort((a, b) => b.random - a.random || a.device.localeCompare(b.device));
}
function epPortInfo(dev, port) {
  const k = epNormIface(port);
  return dev.ports.find(p => epNormIface(p.port) === k) || null;
}
// cfgIfaces（選填）：已載入設定檔的 parsed.interfaces，用來補描述與辨識 trunk
function epCfgIface(cfgIfaces, port) {
  if (!Array.isArray(cfgIfaces)) return null;
  const k = epNormIface(port);
  return cfgIfaces.find(i => epNormIface(i.name) === k) || null;
}

// 查詢 IP 或 MAC（MAC 可部分比對，至少 4 碼十六進位）
// cfgByDevice（選填）：{裝置名稱小寫: parsed.interfaces}
function epLookup(model, query, cfgByDevice) {
  const q = String(query || '').trim();
  const res = { query: q, kind: '', macs: [], arpSeen: [], locations: [] };
  if (!q || !model) return res;
  const devs = model.devices || [];
  let macSet = new Set();
  if (EP_IPV4_RE.test(q)) {
    res.kind = 'ip';
    for (const d of devs) for (const a of d.arps) if (a.ip === q) { res.arpSeen.push({ device: d.name, ...a }); macSet.add(a.mac); }
  } else {
    const full = epNormMac(q);
    const part = full || q.toLowerCase().replace(/[.:\-\s]/g, '');
    if (!/^[0-9a-f]{4,12}$/.test(part)) return res;
    res.kind = 'mac';
    for (const d of devs) {
      for (const m of d.macs) if (full ? m.mac === full : m.mac.includes(part)) macSet.add(m.mac);
      for (const a of d.arps) if (full ? a.mac === full : a.mac.includes(part)) { macSet.add(a.mac); }
    }
    for (const d of devs) for (const a of d.arps) if (macSet.has(a.mac)) res.arpSeen.push({ device: d.name, ...a });
  }
  res.macs = [...macSet];
  res.randomMac = res.macs.some(epIsRandomMac);
  for (const d of devs) {
    const counts = epMacCountByPort(d);
    const cfg = cfgByDevice ? cfgByDevice[d.name.toLowerCase()] : null;
    for (const m of d.macs) {
      if (!macSet.has(m.mac)) continue;
      const st = epPortInfo(d, m.port);
      const ci = epCfgIface(cfg, m.port);
      const macCount = counts[epNormIface(m.port)] || 0;
      const uplink = macCount >= EP_UPLINK_MAC_MIN || epIsAggregate(m.port) || !!(st && st.trunk) || !!(ci && ci.mode === 'trunk');
      res.locations.push({
        device: d.name, mac: m.mac, vlan: m.vlan, port: m.port, type: m.type, macCount, uplink, random: epIsRandomMac(m.mac),
        status: st ? st.status : '', desc: (st && st.name) || (ci && ci.desc) || '', speed: st ? st.speed : '',
      });
    }
  }
  // 終端埠優先，再依裝置名稱排序
  res.locations.sort((a, b) => (a.uplink - b.uplink) || a.device.localeCompare(b.device));
  return res;
}

// 空 port 盤點：只看實體埠
//   free：未連線（notconnect／disabled）、沒有描述、VLAN 為預設（1 或空）、MAC 表中沒看到任何 MAC
//   stale：未連線，但有描述或非預設 VLAN（有設定卻沒接線，可能是搬走的設備或該回收的埠）
//   errdisabled：err-disabled
// 僅反映擷取當下狀態，無法得知「多久沒接線」
function epFreePorts(model, cfgByDevice) {
  const rows = [];
  const stats = [];
  for (const d of (model && model.devices) || []) {
    const counts = epMacCountByPort(d);
    const cfg = cfgByDevice ? cfgByDevice[d.name.toLowerCase()] : null;
    const st = { device: d.name, total: 0, connected: 0, free: 0, stale: 0, errdisabled: 0 };
    for (const p of d.ports) {
      if (!epIsPhysical(p.port)) continue;
      st.total++;
      const ci = epCfgIface(cfg, p.port);
      const desc = p.name || (ci && ci.desc) || '';
      let category = '';
      if (p.status === 'connected') { st.connected++; continue; }
      if (p.status === 'err-disabled') category = 'errdisabled';
      else if (p.status === 'notconnect' || p.status === 'disabled') {
        const nonDefaultVlan = p.vlan && !/^(1|trunk|routed|unassigned)$/i.test(p.vlan);
        const hasMac = (counts[epNormIface(p.port)] || 0) > 0;
        category = (desc || nonDefaultVlan || p.trunk || hasMac) ? 'stale' : 'free';
      } else continue;
      st[category]++;
      rows.push({ device: d.name, port: p.port, status: p.status, vlan: p.vlan, speed: p.speed, type: p.type, desc, category });
    }
    if (d.ports.length) stats.push(st);
  }
  return { rows, stats };
}

// ── 配線表（2026-09-30 新增，第八輪 XD） ───────────────────────────────────
// 每個實體／聚合介面一列：描述、模式、VLAN、管理狀態，加上已解析的 LLDP／CDP 鄰居（parsed.lldp），
// 以及終端定位資料（epModel，選填）中「主機名稱與設定檔相同」那台的連線狀態與該埠學到的 MAC／IP。
// 同一埠學到的 MAC 達 EP_UPLINK_MAC_MIN 個、或是 trunk／聚合埠時不逐一列出，只標上行與數量。
// 介面名稱一律經 epNormIface() 比對（設定檔全名、LLDP 與 show 輸出的縮寫可互相對上）。
// 回傳 { rows, device }，device 為對上的終端定位裝置名稱（沒對上為空字串）。
// log → 交換器介面對照（2026-10-02，第九輪發想 YH）：q={host,iface}（log 分析帶入），沿用配線表的
// 整理結果找出該埠；配線表略過的 SVI／Loopback 退回設定檔介面本身。log 的設備名稱是 IP 時不比對主機名稱，
// 是 FQDN 時只比第一段
function epPortLookup(parsed, epModel, q) {
  const k = epNormIface(q && q.iface);
  let row = epBuildCablingSheet(parsed, epModel).rows.find(r => epNormIface(r.port) === k) || null;
  if (!row) {
    const i = ((parsed && parsed.interfaces) || []).find(x => epNormIface(x.name) === k);
    if (i) row = { port: i.name, desc: i.desc || '', mode: i.mode || (i.ip ? 'routed' : ''), vlan: i.ip || '', shutdown: !!i.shutdown, link: '', neighbor: '', macCount: 0, uplink: false, endpoints: [] };
  }
  const cfgHost = String((parsed && parsed.sys && parsed.sys.hostname) || '');
  const h = String((q && q.host) || '').toLowerCase();
  const first = x => x.split('.')[0];
  const hostMismatch = !!(h && cfgHost && !/^[\d.]+$|:/.test(h) && first(h) !== first(cfgHost.toLowerCase()));
  return { row, cfgHost, hostMismatch };
}
function epBuildCablingSheet(parsed, epModel) {
  const host = String((parsed && parsed.sys && parsed.sys.hostname) || '').toLowerCase();
  const dev = host && epModel && epModel.devices ? epModel.devices.find(d => d.name.toLowerCase() === host) : null;
  const macCnt = dev ? epMacCountByPort(dev) : Object.create(null);
  const ipByMac = {};
  if (epModel && epModel.devices) epModel.devices.forEach(d => d.arps.forEach(a => { if (!ipByMac[a.mac]) ipByMac[a.mac] = a.ip; }));
  const lldp = (parsed && parsed.lldp) || [];
  const rows = ((parsed && parsed.interfaces) || [])
    .filter(i => i.type !== 'svi' && i.type !== 'loopback' && !/^(vlan|lo|mgmt)\d/.test(epNormIface(i.name)))
    .map(i => {
      const k = epNormIface(i.name);
      let vlan = '';
      if (i.mode === 'access') vlan = String(i.vlans || '');
      else if (i.mode === 'trunk') vlan = String(i.vlans || 'all') + (i.nativeVlan ? ` (native ${i.nativeVlan})` : '');
      else if (i.mode === 'hybrid' && i.hybrid) vlan = 'PVID ' + (i.hybrid.pvid || '-');
      else if (i.ip) vlan = i.ip;
      const nb = lldp.filter(n => epNormIface(n.localPort) === k).map(n => n.neighbor + (n.remotePort ? ' ' + n.remotePort : ''));
      const st = dev ? epPortInfo(dev, i.name) : null;
      const macs = dev ? dev.macs.filter(m => epNormIface(m.port) === k) : [];
      const uplink = (macCnt[k] || 0) >= EP_UPLINK_MAC_MIN || epIsAggregate(i.name) || i.mode === 'trunk';
      // 計數器（XN4）：同一台的 show interfaces 輸出中該埠的錯誤摘要；沒有 status 時以計數器的連線狀態補上
      const cnt = dev ? (dev.counters || []).find(c => epNormIface(c.port) === k) : null;
      return {
        port: i.name, desc: i.desc || '', mode: i.mode || (i.ip ? 'routed' : ''), vlan,
        shutdown: !!i.shutdown, link: st ? st.status : (cnt ? cnt.status : ''), phy: epPhySummary(cnt),
        neighbor: nb.join('; '),
        macCount: macCnt[k] || 0, uplink,
        endpoints: uplink ? [] : macs.map(m => ({ mac: m.mac, ip: ipByMac[m.mac] || '', vlan: m.vlan })),
      };
    });
  return { rows, device: dev ? dev.name : '' };
}

// 配線表列印版（2026-10-02，第九輪發想 YK）：給現場人員的 A4 橫式表格，獨立 HTML（固定淺色、表頭每頁重複、
// 列不跨頁截斷），多兩欄空白「現場確認 ☐」與「備註」供手寫。rows 為已整理好的文字欄位
// {port,desc,mode,vlan,admin,link,neighbor,ep}，L 為各欄標題與頁首文字（由呼叫端翻譯）
function epBuildCablingPrintHtml(rows, L) {
  const e = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const cols = ['port', 'desc', 'mode', 'vlan', 'admin', 'link', 'neighbor', 'ep'];
  const head = cols.map(c => `<th>${e(L[c])}</th>`).join('') + `<th class="chk">${e(L.check)}</th><th class="note">${e(L.note)}</th>`;
  const body = rows.map(r => '<tr>' + cols.map(c => `<td class="${c}">${e(r[c])}</td>`).join('') + '<td class="chk">☐</td><td class="note"></td></tr>').join('\n');
  return `<!doctype html><html lang="${e(L.lang || 'zh-Hant')}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${e(L.title)}</title>
<style>
@page{size:A4 landscape;margin:10mm}
body{font-family:system-ui,-apple-system,"Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:9pt;color:#111;background:#fff;margin:12px}
h1{font-size:14pt;margin:0 0 2px}.meta{color:#444;margin-bottom:8px}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #888;padding:3px 5px;vertical-align:top;text-align:left}
th{background:#eee}thead{display:table-header-group}tr{page-break-inside:avoid;break-inside:avoid}
td.port{font-family:ui-monospace,Consolas,Menlo,monospace;font-weight:600;white-space:nowrap}td.ep,td.neighbor{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:8pt}
th.chk,td.chk{width:5%;text-align:center}th.note,td.note{width:16%}
.bar{margin-bottom:8px}@media print{.bar{display:none}body{margin:0}}
</style></head><body>
<div class="bar"><button onclick="window.print()">🖨 ${e(L.print)}</button></div>
<h1>${e(L.title)}</h1><div class="meta">${e(L.meta)}</div>
<table><thead><tr>${head}</tr></thead><tbody>
${body}
</tbody></table></body></html>`;
}

// ── 配線表 CSV（產生器格式，2026-10-14，第二十五輪 LE）────────────────────────
// 輸出與 switch_config_generator 的 parsePortMapCsv() 相同欄位，可直接匯入產生器的介面表。
// 只列實體埠與聚合介面（SVI、loopback、null、堆疊埠、通道略過）；VLAN 清單轉成空白分隔、「A to B」轉為 A-B，
// 值為 all 等非數字清單時留空（產生器只接受 1-4094 的清單）
const EP_PORTMAP_HEADERS = ['port', 'description', 'mode', 'vlan', 'trunk', 'native', 'untagged', 'tagged', 'pvid', 'shutdown'];
// stack 不略過：Comware／Cisco 的 stack 型別只依埠名（10G 以上）推測，多數是一般上下行埠
const EP_PORTMAP_SKIP_TYPES = new Set(['svi', 'loopback', 'null', 'tunnel', 'vlan']);
// VLAN 名稱 → 編號（Juniper 介面的 vlans 為 VLAN 名稱）
function epVlanNameMap(parsed) {
  const m = new Map();
  ((parsed && parsed.vlans) || []).forEach(v => { if (v && v.name && /^\d+$/.test(String(v.id))) m.set(String(v.name).toLowerCase(), String(v.id)); });
  return m;
}
function epPortMapVlans(v, names) {
  let t = String(v == null ? '' : v).trim().replace(/^(?:add|only)\s+/i, '').replace(/\s+to\s+/gi, '-').replace(/[,;]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (names && names.size) t = t.split(' ').map(x => /^\d+(?:-\d+)?$/.test(x) ? x : (names.get(x.toLowerCase()) || x)).join(' ');
  return /^\d+(?:-\d+)?(?: \d+(?:-\d+)?)*$/.test(t) ? t : '';
}
function epPortMapRows(parsed) {
  const rows = [];
  const names = epVlanNameMap(parsed);
  const vls = v => epPortMapVlans(v, names);
  ((parsed && parsed.interfaces) || []).forEach(i => {
    if (!i || !i.name || EP_PORTMAP_SKIP_TYPES.has(i.type)) return;
    const hy = i.hybrid && (i.hybrid.untagged || i.hybrid.tagged) ? i.hybrid : null;
    const mode = hy ? 'hybrid' : (i.mode === 'trunk' || i.mode === 'access' ? i.mode : '');
    const vl = i.vlans != null && i.vlans !== '' ? i.vlans : (i.vlan || '');
    rows.push([i.name, i.desc || '', mode,
      mode === 'access' ? vls(vl) : '',
      mode === 'trunk' ? vls(vl) : '',
      mode === 'trunk' ? vls(i.nativeVlan) : '',
      hy ? vls((hy.untagged || []).join(' ')) : '',
      hy ? vls((hy.tagged || []).join(' ')) : '',
      hy ? vls(hy.pvid) : '',
      i.shutdown ? 'yes' : '']);
  });
  return { headers: EP_PORTMAP_HEADERS.slice(), rows };
}


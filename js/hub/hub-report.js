// network-analyzer.html 拆出的模組（XN101）：綜合健檢報告。
// 與其他 hub-*.js 共用全域（不包 IIFE，HTML 內嵌事件與跨檔呼叫依賴全域函式），載入順序見 network-analyzer.html。
// ── 綜合健檢報告（2026-09-30 新增，第八輪 XA）────────────────────────────────
// 資料來源 `_netAnalyzer_summaries`：交換器／防火牆分析完成時寫入 {tool,name,vendor,ts,score,grade,n,crit,warn,top}
// （防火牆另有 accepted），log 分析寫入 {tool,name,ts,events,n,crit,warn,open,top}；每個工具＋名稱只留最新一筆。
// 項目名稱（top[].label）是各工具分析當下的介面語言。純本機彙整，不連網
function _readToolSummaries() {
  // top 只留物件項目：工作區還原可能寫入形狀不對的內容，避免後續 .map 拋錯中斷整個入口頁初始化
  // kev／cves（XN63，韌體落在已遭利用漏洞範圍）：只接受非負整數與 CVE 編號格式
  return _readObjArray('_netAnalyzer_summaries').filter(x => x.tool)
    .map(x => Object.assign({}, x, { top: Array.isArray(x.top) ? x.top.filter(t => t && typeof t === 'object') : [],
      kev: Number.isInteger(x.kev) && x.kev > 0 ? x.kev : 0,
      cves: Array.isArray(x.cves) ? x.cves.filter(c => typeof c === 'string' && /^CVE-\d{4}-\d+$/.test(c)).slice(0, 5) : [],
      // 支援期限（XN188）：只接受 expired／soon、日期格式與整數天數
      eol: _hsEolOf(x.eol),
      // 建議汰換型號（XN276）：只在有支援期限時保留，最多 3 個型號名稱字串
      repl: _hsEolOf(x.eol) ? _hsReplOf(x.repl) : [],
      // 汰換型號細節（XN290）：資料埠數、需求埠數與終止支援日期，逐欄驗證
      replInfo: _hsEolOf(x.eol) ? _hsReplInfoOf(x.replInfo) : [],
      replNeed: Number.isInteger(x.replNeed) && x.replNeed > 0 ? x.replNeed : 0,
      // 行動網路（XN244）：防火牆的診斷數量只接受非負整數；log 的設備名稱只接受主機名稱字元、最多 5 個
      wwan: _hsWwanOf(x.wwan),
      // 情資命中（XN263）：放行情資位址的規則數，只接受正整數
      intel: x.intel && Number.isInteger(x.intel.rules) && x.intel.rules > 0 ? { rules: x.intel.rules } : null,
      wwanHosts: Array.isArray(x.wwanHosts) ? x.wwanHosts.filter(h => typeof h === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(h)).slice(0, 5) : [] }));
}
function _hsWwanOf(w) {
  if (!w || typeof w !== 'object') return null;
  const o = {};
  for (const k of ['high', 'medium', 'low']) { if (!Number.isInteger(w[k]) || w[k] < 0) return null; o[k] = w[k]; }
  return o.high + o.medium + o.low ? o : null;
}
const _hsIntelHitText = x => (x && x.intel ? tr('hs.intel_hits_row').replace('{n}', x.intel.rules) : '');
const _hsWwanText = w => (w ? tr('hs.wwan_row').replace('{h}', w.high).replace('{m}', w.medium).replace('{l}', w.low) : '');
// 防火牆設定有 WWAN 診斷、且同名設備在 log 有頻繁換 SIM（名稱不分大小寫）
function _hsWwanCorr(list) {
  const hosts = new Set(list.filter(x => x.tool === 'log_analyzer').flatMap(x => x.wwanHosts || []).map(h => h.toLowerCase()));
  return list.filter(x => x.tool === 'firewall_analyzer' && x.wwan && x.name && hosts.has(String(x.name).toLowerCase()));
}
function _hsEolOf(e) {
  if (!e || typeof e !== 'object' || (e.status !== 'expired' && e.status !== 'soon')) return null;
  if (typeof e.end !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(e.end) || !Number.isInteger(e.days)) return null;
  return { status: e.status, end: e.end, days: e.days };
}
function _hsReplOf(r) {
  return Array.isArray(r) ? r.filter(m => typeof m === 'string' && /^[A-Za-z0-9 ._\-\/()+]{1,60}$/.test(m)).slice(0, 3) : [];
}
function _hsReplInfoOf(r) {
  return Array.isArray(r) ? r.filter(o => o && typeof o === 'object' && _hsReplOf([o.m]).length && Number.isInteger(o.ports) && o.ports >= 0
    && (o.eol === '' || o.eol == null || (typeof o.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(o.eol))))
    .slice(0, 3).map(o => ({ m: o.m, ports: o.ports, eol: o.eol || '' })) : [];
}
// x：健檢摘要（有 replInfo 時每個型號後加「資料埠數／需求」與終止支援日期，XN290；舊資料只列型號）
function _hsEolText(e, repl, x) {
  const info = x && x.replInfo && x.replInfo.length ? x.replInfo : null;
  const one = o => o.m + tkParen(tr('hs.repl_ports').replace('{n}', o.ports).replace('{need}', x.replNeed || '?') + (o.eol ? tkSep() + tr('hs.repl_eol').replace('{date}', o.eol) : ''));
  const names = info ? info.map(one) : (repl || []);
  return e ? tr(e.status === 'expired' ? 'hs.eol_expired' : 'hs.eol_soon').replace('{date}', e.end).replace('{d}', e.days)
    + (names.length ? tr('hs.eol_repl').replace('{list}', names.join(tr('hs.sep'))) : '') : '';
}
// 不穩定接線（XN231）：交換器分析接線卡片有 log 埠事件對到接線時寫入 `_netAnalyzer_unstableLinks`
// {ts, links:[{a,ap,b,bp,kinds,count}], other, nohost}；工作區還原可能寫入任何內容，逐欄驗證、不合格的線略過
const HS_UNSTABLE_KEY = '_netAnalyzer_unstableLinks', HS_EV_KINDS = ['linkFlap', 'errDisable', 'poeFault', 'macFlap', 'nacAuthFail'];
function _readUnstableLinks() {
  let o = null;
  try { o = JSON.parse(localStorage.getItem(HS_UNSTABLE_KEY) || 'null'); } catch (e) { o = null; }
  if (!o || typeof o !== 'object' || !Array.isArray(o.links)) return null;
  const str = v => typeof v === 'string' && v.length > 0 && v.length <= 64;
  const int = v => (Number.isInteger(v) && v >= 0 ? v : 0);
  const links = o.links.slice(0, 20).filter(l => l && typeof l === 'object' && str(l.a) && str(l.ap) && typeof l.b === 'string' && l.b.length <= 64 && typeof l.bp === 'string' && l.bp.length <= 64)
    .map(l => ({ a: l.a, ap: l.ap, b: l.b, bp: l.bp, count: int(l.count),
      kinds: (Array.isArray(l.kinds) ? l.kinds : []).filter(k => typeof k === 'string' && /^\w{1,32}$/.test(k)).slice(0, 5) }));
  if (!links.length) return null;
  return { ts: Number.isFinite(o.ts) ? o.ts : 0, links, other: int(o.other), nohost: int(o.nohost) };
}
const _hsKind = k => (HS_EV_KINDS.includes(k) ? tr('hs.ev_kind_' + k) : k);
const _hsLinkText = l => `${l.a} ${l.ap} ↔ ${l.b || '?'} ${l.bp}`;
const _hsLinkEv = l => l.kinds.map(_hsKind).join(tr('hs.sep')) + (l.count ? ' ×' + l.count : '');
function _hsUnstableLines(u) {
  if (!u) return [];
  const L = ['', `## ${tr('hs.unstable_title')}`, '', `| ${tr('hs.unstable_col_link')} | ${tr('hs.unstable_col_ev')} |`, '|---|---|'];
  u.links.forEach(l => L.push(`| ${_hsCell(_hsLinkText(l))} | ${_hsCell(_hsLinkEv(l))} |`));
  L.push('', tr('hs.unstable_note').replace('{other}', u.other).replace('{nohost}', u.nohost).replace('{time}', u.ts ? tkDateTime(u.ts, true) : '—'));
  return L;
}
// 拓樸設計摘要（XN249）：設計頁分析後寫入 `_netAnalyzer_designSummary`，只有設備名稱、埠、VLAN 編號與數量；
// 工作區還原可能寫入任何內容，逐欄驗證、不合格的項目略過
const HS_DESIGN_KEY = '_netAnalyzer_designSummary', HS_SPOF_KINDS = ['device', 'member', 'link'];
const HS_OPTIC_RE = /^\d+(?:\.\d+)?G (?:QSFP-DD|Q?SFP(?:\+|28|56|112)?|OSFP|\?)$/;
function _readDesignSummary() {
  let o = null;
  try { o = JSON.parse(localStorage.getItem(HS_DESIGN_KEY) || 'null'); } catch (e) { o = null; }
  if (!o || typeof o !== 'object') return null;
  const str = (v, n) => typeof v === 'string' && v.length > 0 && v.length <= (n || 64);
  const int = v => (Number.isInteger(v) && v >= 0 ? v : 0), arr = v => (Array.isArray(v) ? v.slice(0, 10) : []);
  const devices = int(o.devices);
  if (!devices) return null;
  const breaks = arr(o.breaks).filter(b => b && Number.isInteger(b.vlan) && b.vlan >= 1 && b.vlan <= 4094 && str(b.node) && str(b.port)).map(b => ({ vlan: b.vlan, node: b.node, port: b.port }));
  const spof = arr(o.spof).filter(f => f && HS_SPOF_KINDS.includes(f.kind) && str(f.name, 200)).map(f => ({ kind: f.kind, name: f.name, n: int(f.n) }));
  const stpAdvice = arr(o.stpAdvice).slice(0, 5).filter(a => a && str(a.root, 140) && str(a.suggest, 140)).map(a => ({ root: a.root, suggest: a.suggest }));
  // XN307：超額比超過上限的設備、線材與光模組規格（規格格式與產生器施工總表相同）
  const ratioMax = Number.isInteger(o.ratioMax) && o.ratioMax >= 2 && o.ratioMax <= 100 ? o.ratioMax : 20;
  const hiRatio = arr(o.hiRatio).filter(x => x && str(x.name) && Number.isFinite(x.ratio) && x.ratio > 0).map(x => ({ name: x.name, ratio: Math.round(x.ratio * 10) / 10 }));
  const b = o.bom && typeof o.bom === 'object' ? o.bom : {};
  const bom = { links: int(b.links), optics: int(b.optics), specs: arr(b.specs).filter(x => x && typeof x.spec === 'string' && HS_OPTIC_RE.test(x.spec) && Number.isInteger(x.n) && x.n > 0).map(x => ({ spec: x.spec, n: x.n })) };
  // XN311：存取層剩餘使用者埠（台數、總數、最少的 3 台）；格式不對整段忽略
  const c = o.cap && typeof o.cap === 'object' ? o.cap : null;
  const cap = c && int(c.devs) && Array.isArray(c.low) && c.low.length <= 3 && c.low.every(x => x && str(x.name) && Number.isInteger(x.free) && x.free >= 0)
    ? { devs: int(c.devs), free: int(c.free), low: c.low.map(x => ({ name: x.name, free: x.free })) } : null;
  return { ts: Number.isFinite(o.ts) ? o.ts : 0, devices, links: int(o.links), nBreaks: Math.max(int(o.nBreaks), breaks.length), nSpof: Math.max(int(o.nSpof), spof.length),
    breaks, spof, stpAdvice, stpMix: int(o.stpMix), ratioMax, hiRatio, bom, cap };
}
// 機櫃健檢摘要（RK8 N6）：機櫃設計器寫入 `_netAnalyzer_rackSummary`，只有機櫃／設備名稱與數量；逐欄驗證
const HS_RACK_KEY = '_netAnalyzer_rackSummary';
function _readRackSummary() {
  let o = null;
  try { o = JSON.parse(localStorage.getItem(HS_RACK_KEY) || 'null'); } catch (e) { o = null; }
  if (!o || typeof o !== 'object') return null;
  const int = v => (Number.isInteger(v) && v >= 0 ? v : 0), str = v => typeof v === 'string' && v.length > 0 && v.length <= 64;
  const names = v => (Array.isArray(v) ? v.slice(0, 10).filter(str) : []), pct = v => Number.isInteger(v) && v >= 0 && v <= 1000;
  const racks = int(o.racks); if (!racks) return null;
  const cables = int(o.cables), prog = v => Math.min(int(v), cables);
  const upsHigh = (Array.isArray(o.upsHigh) ? o.upsHigh.slice(0, 10) : []).filter(u => u && str(u.name) && Number.isInteger(u.pct) && u.pct > 0 && u.pct <= 1000).map(u => ({ name: u.name, pct: u.pct }));
  return { ts: Number.isFinite(o.ts) ? o.ts : 0, racks, items: int(o.items), cables, cabDone: prog(o.cabDone), cabTested: prog(o.cabTested), single: int(o.single), high: int(o.high), warn: int(o.warn),
    nnBad: names(o.nnBad), kgBad: names(o.kgBad), upsHigh, spof: names(o.spof), feeds: (Array.isArray(o.feeds) ? o.feeds : []).filter(f => f === 'A' || f === 'B').slice(0, 2),
    nSpof: Math.max(int(o.nSpof), names(o.spof).length),
    // 剩餘容量（R11 N2）：freeU 非負整數；tight 名稱 ≤64、百分比 0–1000 整數，不合格略過；upsMax 同
    freeU: Number.isInteger(o.freeU) && o.freeU >= 0 && o.freeU <= 1e5 ? o.freeU : null,
    tight: o.tight && str(o.tight.name) && pct(o.tight.pct) ? { name: o.tight.name, pct: o.tight.pct } : null, upsMax: pct(o.upsMax) ? o.upsMax : null };
}
// FC SAN 健檢摘要（R10 N1）：FC SAN zoning 工具寫入 `_netAnalyzer_sanSummary`，只有數量、生效 cfg 名稱與單邊 fabric 主機名稱；逐欄驗證
const HS_SAN_KEY = '_netAnalyzer_sanSummary';
function _readSanSummary() {
  let o = null;
  try { o = JSON.parse(localStorage.getItem(HS_SAN_KEY) || 'null'); } catch (e) { o = null; }
  if (!o || typeof o !== 'object') return null;
  const int = v => (Number.isInteger(v) && v >= 0 && v <= 1e6 ? v : 0), str = v => typeof v === 'string' && v.length > 0 && v.length <= 64;
  const parsed = o.parsed === true, hosts = int(o.hosts);
  if (!parsed && !hosts) return null;
  const single = (Array.isArray(o.single) ? o.single.slice(0, 10) : []).filter(str);
  return { ts: Number.isFinite(o.ts) ? o.ts : 0, parsed, cfg: str(o.cfg) ? o.cfg : '', zones: int(o.zones), aliases: int(o.aliases), high: int(o.high), warn: int(o.warn), info: int(o.info),
    hosts, single, nSingle: Math.max(int(o.nSingle), single.length) };
}
const _hsSanOver = n => [n.parsed ? tr('hs.san').replace('{cfg}', n.cfg || '—').replace('{z}', n.zones).replace('{a}', n.aliases).replace('{h}', n.high).replace('{w}', n.warn) : '',
  n.hosts ? tr('hs.san_design').replace('{n}', n.hosts).replace('{s}', n.nSingle) : ''].filter(Boolean).join(tr('hs.sep'));
function _hsSanLines(n) {
  if (!n) return [];
  const L = ['', `## ${tr('hs.san_title')}`, '', '- ' + _hsSanOver(n)];
  if (n.single.length) L.push('- ' + tr('hs.san_single').replace('{list}', n.single.join(tr('hs.sep'))));
  L.push('', tr('hs.san_note').replace('{time}', n.ts ? tkDateTime(n.ts, true) : '—'));
  return L.map(_hsMdLine);
}
const _hsRackOver = k => tr('hs.rack').replace('{r}', k.racks).replace('{d}', k.items).replace('{c}', k.cables).replace('{s}', k.nSpof).replace('{h}', k.high).replace('{w}', k.warn);
function _hsRackLines(k) {
  if (!k) return [];
  const L = ['', `## ${tr('hs.rack_title')}`, '', '- ' + _hsRackOver(k)];
  if (k.nnBad.length) L.push('- ' + tr('hs.rack_nn').replace('{list}', k.nnBad.join(tr('hs.sep'))));
  if (k.kgBad.length) L.push('- ' + tr('hs.rack_kg').replace('{list}', k.kgBad.join(tr('hs.sep'))));
  if (k.upsHigh.length) L.push('- ' + tr('hs.rack_ups').replace('{list}', k.upsHigh.map(u => `${u.name} ${u.pct}%`).join(tr('hs.sep'))));
  if (k.single) L.push('- ' + tr('hs.rack_single').replace('{n}', k.single));
  // 全部機櫃 N+N 都是 0% 時只列可用 U（R12 B4）
  if (k.freeU != null && k.tight) L.push('- ' + (k.tight.pct > 0 ? tr('hs.rack_cap').replace('{rack}', k.tight.name).replace('{p}', k.tight.pct) : tr('hs.rack_cap_u')).replace('{u}', k.freeU)
    + (k.upsMax != null ? tr('hs.sep') + tr('hs.rack_cap_ups').replace('{p}', k.upsMax) : ''));
  // 施工進度（RK9 N5）：有接線且尚未全部測完才列
  if (k.cables && k.cabTested < k.cables) L.push('- ' + tr('hs.rack_prog').replace('{d}', k.cabDone).replace('{t}', k.cabTested).replaceAll('{n}', k.cables));
  const sp = k.feeds.map(f => tr('hs.rack_feed').replace('{f}', f)).concat(k.spof.map(n => n.replace(/^(.+) @(.+)$/, (m, a, b) => a + tkParen(b))));
  if (sp.length) L.push('- ' + tr('hs.rack_spof').replace('{list}', sp.join(tr('hs.sep'))));
  L.push('', tr('hs.rack_note').replace('{time}', k.ts ? tkDateTime(k.ts, true) : '—'));
  return L.map(_hsMdLine);
}
const _hsDesignOver = g => tr('hs.design').replace('{d}', g.devices).replace('{l}', g.links).replace('{b}', g.nBreaks).replace('{s}', g.nSpof);
function _hsDesignLines(g) {
  if (!g) return [];
  const L = ['', `## ${tr('hs.design_title')}`, '', '- ' + _hsDesignOver(g)];
  if (g.breaks.length) L.push('- ' + tr('hs.design_break').replace('{list}', g.breaks.map(b => `VLAN ${b.vlan} @ ${b.node} ${b.port}`).join(tr('hs.sep'))));
  if (g.spof.length) L.push('- ' + tr('hs.design_spof').replace('{list}', g.spof.map(f => `${f.name} (${f.n})`).join(tr('hs.sep'))));
  if (g.stpAdvice.length) L.push('- ' + tr('hs.design_stp').replace('{list}', g.stpAdvice.map(a => `${a.root} → ${a.suggest}`).join(tr('hs.sep'))));
  if (g.stpMix) L.push('- ' + tr('hs.design_mix'));
  if (g.hiRatio.length) L.push('- ' + tr('hs.design_ratio').replace('{max}', g.ratioMax).replace('{list}', g.hiRatio.map(x => `${x.name} ${x.ratio}:1`).join(tr('hs.sep'))));
  if (g.cap) L.push('- ' + tr('hs.design_cap').replace('{devs}', g.cap.devs).replace('{free}', g.cap.free).replace('{list}', g.cap.low.map(x => `${x.name} ${x.free}`).join(tr('hs.sep')) || '-'));
  if (g.bom.optics) L.push('- ' + tr('hs.design_optics').replace('{n}', g.bom.optics).replace('{list}', g.bom.specs.map(x => `${x.spec} ×${x.n}`).join(tr('hs.sep')) || '-'));
  L.push('', tr('hs.design_note').replace('{time}', g.ts ? tkDateTime(g.ts, true) : '—'));
  return L.map(_hsMdLine);
}
// 名稱來自設計檔，寫進 Markdown 前去掉換行
const _hsMdLine = x => String(x).replace(/\r?\n/g, ' ');
const HS_GRADE_ORDER = ['F', 'D', 'C', 'B', 'A'];
function _hsCell(v) { return String(v == null ? '' : v).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' '); }
function _hsName(x) { return x.name || tr('hs.unnamed'); }
// 趨勢（第二十五輪 LH）：與 history[0]（上一次分析）比較分數與問題數；沒有上一次時回傳空字串
function _hsTrend(x) {
  const prev = x && Array.isArray(x.history) ? x.history[0] : null;
  if (!prev) return '';
  const sign = d => (d > 0 ? '+' : '') + d;
  const parts = [];
  if (typeof prev.score === 'number' && typeof x.score === 'number')
    parts.push(tr('hs.trend_score').replace('{old}', prev.score).replace('{new}', x.score).replace('{delta}', sign(x.score - prev.score)));
  if (typeof prev.n === 'number' && typeof x.n === 'number')
    parts.push(tr('hs.trend_issues').replace('{old}', prev.n).replace('{new}', x.n).replace('{delta}', sign(x.n - prev.n)));
  return parts.join(tr('hs.sep'));
}
// 趨勢小圖（第二十六輪 SH）：歷次（舊→新）加本次的分數，log 用問題數，以方塊字表示高低；少於兩次時回傳空字串
const HS_SPARK = '▁▂▃▄▅▆▇█';
function _hsSeries(x) {
  const key = x.tool === 'log_analyzer' ? 'n' : 'score';
  const vals = (Array.isArray(x.history) ? x.history.slice().reverse() : []).map(h => h && h[key]).concat([x[key]]);
  return vals.filter(v => typeof v === 'number');
}
function _hsSpark(x) {
  const v = _hsSeries(x);
  if (v.length < 2) return '';
  const lo = Math.min(...v), hi = Math.max(...v);
  return v.map(n => HS_SPARK[hi === lo ? 3 : Math.round((n - lo) / (hi - lo) * 7)]).join('');
}
// 彩蛋（第二十六輪 SI）：設備摘要兩台以上且全部 A 級、或某台分數比上次進步 30 分以上時提示；同一份摘要只提示一次
function _hsEggs(list) {
  try {
    const devs = list.filter(x => x.tool !== 'log_analyzer');
    const seen = k => { if (sessionStorage.getItem(k)) return true; sessionStorage.setItem(k, '1'); return false; };
    if (devs.length >= 2 && devs.every(x => x.grade === 'A') && !seen('_hsEggAllA_' + devs.map(x => x.ts).join(','))) { showEggToast(tr('egg.all_a')); return; }
    const up = devs.find(x => Array.isArray(x.history) && x.history[0] && typeof x.history[0].score === 'number' && typeof x.score === 'number' && x.score - x.history[0].score >= 30);
    if (up && !seen('_hsEggComeback_' + up.ts)) showEggToast(tr('egg.comeback').replace('{name}', _hsName(up)).replace('{old}', up.history[0].score).replace('{new}', up.score));
  } catch (e) { /* sessionStorage 不可用時略過 */ }
}
// 情資清單更新時間（XN258）：情資整理頁在 `_netAnalyzer_intelLastCounts` 記下整理日期（at）與各來源日期（src）；
// 取最新的一個，超過 HS_INTEL_STALE_DAYS 天回傳 {at, days}，否則（含沒用過情資整理頁）回傳 null
const HS_INTEL_KEY = '_netAnalyzer_intelLastCounts', HS_INTEL_STALE_DAYS = 7;
function _readIntelFreshness(now) {
  let o = null;
  try { o = JSON.parse(localStorage.getItem(HS_INTEL_KEY) || 'null'); } catch (e) { o = null; }
  if (!o || typeof o !== 'object') return null;
  const ok = v => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v) && Number.isFinite(Date.parse(v.slice(0, 10) + 'T00:00:00Z'));
  const dates = [];
  if (ok(o.at)) dates.push(o.at.slice(0, 10));
  if (o.src && typeof o.src === 'object') Object.keys(o.src).slice(0, 200).forEach(k => { const v = o.src[k]; if (v && ok(v.at)) dates.push(v.at.slice(0, 10)); });
  if (!dates.length) return null;
  const at = dates.sort().pop();
  const days = Math.floor(((now || Date.now()) - Date.parse(at + 'T00:00:00Z')) / 86400000);
  return days > HS_INTEL_STALE_DAYS ? { at, days } : null;
}
const _hsIntelText = i => tr('hs.intel_stale').replace('{d}', i.days).replace('{date}', i.at);
function buildHubHealthReport(list, now, unstable, design, intel, rack, san) {
  const devs = list.filter(x => x.tool !== 'log_analyzer');
  const logs = list.filter(x => x.tool === 'log_analyzer');
  const L = [`# ${tr('hs.report_title')}`, '', `- ${tr('hs.generated')}: ${(now || new Date()).toISOString()}`, ''];
  L.push(`## ${tr('hs.overview')}`, '');
  const uOver = unstable ? '- ' + tr('hs.unstable').replace('{n}', unstable.links.length).replace('{list}', unstable.links.slice(0, 5).map(l => `${_hsLinkText(l)} (${_hsLinkEv(l)})`).join(tr('hs.sep'))) : '';
  const dOver = design ? '- ' + _hsDesignOver(design) : '';
  const iOver = intel ? '- ' + _hsIntelText(intel) : '';
  const kOver = rack ? '- ' + _hsRackOver(rack) : '';
  const nOver = san ? '- ' + _hsSanOver(san) : '';
  if (!list.length) { L.push(...[uOver, dOver, kOver, nOver, iOver].filter(Boolean)); if (!unstable && !design && !intel && !rack && !san) L.push(tr('hs.empty')); return L.concat(_hsUnstableLines(unstable), _hsDesignLines(design), _hsRackLines(rack), _hsSanLines(san), ['']).join('\n'); }
  L.push('- ' + tr('hs.count').replace('{sw}', devs.filter(x => x.tool === 'switch_analyzer').length).replace('{fw}', devs.filter(x => x.tool === 'firewall_analyzer').length).replace('{log}', logs.length));
  if (devs.length) {
    const dist = HS_GRADE_ORDER.slice().reverse().map(g => `${g} ${devs.filter(x => x.grade === g).length}`).join(tr('hs.sep'));
    L.push('- ' + tr('hs.grades').replace('{dist}', dist));
    const worst = devs.filter(x => x.grade === 'F' || x.grade === 'D').sort((a, b) => a.score - b.score);
    L.push('- ' + (worst.length ? tr('hs.worst').replace('{list}', worst.map(x => `${_hsName(x)} (${x.grade}, ${x.score})`).join(tr('hs.sep'))) : tr('hs.no_worst')));
    // 韌體落在已遭利用漏洞範圍（XN63）；沒有時不寫「沒有」——版本可能不完整，不能下結論
    const kevDevs = devs.filter(x => x.kev > 0);
    if (kevDevs.length) L.push('- ' + tr('hs.kev').replace('{list}', kevDevs.map(x => `${_hsName(x)} (${x.cves.join(', ') || x.kev})`).join(tr('hs.sep'))));
    // 支援期限（XN188，使用者自備清單）；沒有時不寫，未提供清單不代表支援期間內
    const eolDevs = devs.filter(x => x.eol);
    if (eolDevs.length) L.push('- ' + tr('hs.eol').replace('{list}', eolDevs.map(x => `${_hsName(x)} — ${_hsEolText(x.eol, x.repl, x)}`).join(tr('hs.sep'))));
    const wwDevs = devs.filter(x => x.wwan);
    if (wwDevs.length) L.push('- ' + tr('hs.wwan').replace('{list}', wwDevs.map(x => `${_hsName(x)} (${_hsWwanText(x.wwan)})`).join(tr('hs.sep'))));
    const intelDevs = devs.filter(x => x.intel);
    if (intelDevs.length) L.push('- ' + tr('hs.intel_hits').replace('{list}', intelDevs.map(x => `${_hsName(x)} (${_hsIntelHitText(x)})`).join(tr('hs.sep'))));
    const corr = _hsWwanCorr(list);
    if (corr.length) L.push('- ' + tr('hs.wwan_corr').replace('{list}', corr.map(_hsName).join(tr('hs.sep'))));
  }
  const logHigh = logs.filter(x => x.crit > 0);
  if (logs.length) L.push('- ' + (logHigh.length ? tr('hs.log_high').replace('{list}', logHigh.map(x => `${_hsName(x)} (${x.crit})`).join(tr('hs.sep'))) : tr('hs.log_no_high')));
  // 跨設備共同問題：同一個項目名稱出現在兩台以上設備的前三項中
  // 項目名稱來自 localStorage（可由匯入的工作區寫入），以 Object.create(null) 避免 constructor／__proto__ 等名稱出錯
  const freq = Object.create(null);
  list.forEach(x => (x.top || []).forEach(t => { const k = String(t.label); (freq[k] = freq[k] || []).push(_hsName(x)); }));
  const common = Object.keys(freq).filter(k => freq[k].length > 1).sort((a, b) => freq[b].length - freq[a].length);
  if (uOver) L.push(uOver);
  if (dOver) L.push(dOver);
  if (kOver) L.push(kOver);
  if (nOver) L.push(nOver);
  if (iOver) L.push(iOver);
  if (common.length) L.push('- ' + tr('hs.common').replace('{list}', common.slice(0, 5).map(k => `${k} (${freq[k].length})`).join(tr('hs.sep'))));
  L.push('', `## ${tr('hs.detail')}`, '',
    `| ${tr('hs.col_tool')} | ${tr('hs.col_name')} | ${tr('hs.col_time')} | ${tr('hs.col_grade')} | ${tr('hs.col_trend')} | ${tr('hs.col_history')} | ${tr('hs.col_risk')} | ${tr('hs.col_top')} | ${tr('hs.col_note')} |`,
    '|---|---|---|---|---|---|---|---|---|');
  list.slice().sort((a, b) => (a.tool === 'log_analyzer') - (b.tool === 'log_analyzer') || HS_GRADE_ORDER.indexOf(a.grade) - HS_GRADE_ORDER.indexOf(b.grade) || (a.score || 0) - (b.score || 0)).forEach(x => {
    const isLog = x.tool === 'log_analyzer';
    const grade = isLog ? '—' : `${x.grade} (${x.score})`;
    const top = (x.top || []).map(t => `${t.label} (${t.count})`).join(tr('hs.sep')) || '—';
    const note = isLog ? tr('hs.note_log').replace('{events}', x.events || 0).replace('{n}', x.n || 0).replace('{open}', x.open || 0)
        + ((x.wwanHosts || []).length ? tr('hs.sep') + tr('hs.wwan_hosts_row').replace('{list}', x.wwanHosts.join(', ')) : '')
      : [x.kev ? tr('hs.kev_row').replace('{n}', x.kev) + (x.cves.length ? ' ' + x.cves.join(', ') : '') : '',
         _hsEolText(x.eol, x.repl, x), _hsWwanText(x.wwan), _hsIntelHitText(x), x.accepted ? tr('hs.note_accepted').replace('{n}', x.accepted) : ''].filter(Boolean).join(tr('hs.sep'));
    L.push(`| ${_hsCell(tr('activity.tool_' + x.tool))} | ${_hsCell(_hsName(x) + (x.vendor ? ' (' + x.vendor + ')' : ''))} | ${_hsCell(x.ts ? tkDateTime(x.ts, true) : '')} | ${grade} | ${_hsCell(_hsTrend(x) || '—')} | ${_hsCell(_hsSeries(x).length > 1 ? _hsSeries(x).join(' → ') : '—')} | ${x.crit || 0} / ${x.warn || 0} | ${_hsCell(top)} | ${_hsCell(note)} |`);
  });
  L.push(..._hsUnstableLines(unstable));
  L.push(..._hsDesignLines(design));
  L.push(..._hsRackLines(rack));
  L.push(..._hsSanLines(san));
  L.push('', `> ${tr('hs.source_note')}`, '');
  return L.join('\n');
}
// 入口頁卡片徽章文字（UX58）：摘要筆數與不穩定接線條數，兩者皆無時回空字串
function _hsBadgeText() {
  const n = _readToolSummaries().length, u = _readUnstableLinks(), g = _readDesignSummary(), k = _readRackSummary(), sn = _readSanSummary();
  return [n ? tr('hs.badge_sum').replace('{n}', n) : '', u ? tr('hs.badge_unstable').replace('{n}', u.links.length) : '', g ? tr('hs.badge_design').replace('{d}', g.devices) : '', k ? tr('hs.badge_rack').replace('{r}', k.racks) : '', sn ? tr('hs.badge_san') : ''].filter(Boolean).join(' · ');
}
function renderHealthSummary() {
  const t = document.getElementById('health-summary-title');
  if (t) t.textContent = tr('hs.title');
  const dl = document.getElementById('health-summary-dl-btn'), cl = document.getElementById('health-summary-clear-btn');
  if (dl) dl.textContent = tr('hs.download');
  if (cl) cl.textContent = tr('hub.activity_clear');
  const box = document.getElementById('health-summary-list');
  if (!box) return;
  const list = _readToolSummaries(), u = _readUnstableLinks(), g = _readDesignSummary(), k = _readRackSummary(), sn = _readSanSummary();
  if (dl) dl.style.display = list.length || u || g || k || sn ? '' : 'none';
  if (cl) cl.style.display = list.length || u || g || k || sn ? '' : 'none';
  box.innerHTML = '';
  // 不穩定接線（XN231）放第一列，名稱來自設定檔與 log，用 textContent
  if (u) {
    const row = document.createElement('div');
    row.className = 'recent-anon-item'; row.setAttribute('data-hs-unstable', String(u.links.length));
    row.textContent = '⚡ ' + tr('hs.unstable').replace('{n}', u.links.length).replace('{list}', u.links.slice(0, 3).map(l => `${_hsLinkText(l)} (${_hsLinkEv(l)})`).join(tr('hs.sep')) + (u.links.length > 3 ? '…' : ''));
    box.appendChild(row);
  }
  // 拓樸設計摘要（XN249），名稱來自設計檔，用 textContent
  if (g) {
    const row = document.createElement('div');
    row.className = 'recent-anon-item'; row.setAttribute('data-hs-design', String(g.devices));
    row.textContent = '🧩 ' + _hsDesignOver(g) + (g.stpMix ? ' | ' + tr('hs.design_mix_short') : '');
    box.appendChild(row);
  }
  // 機櫃健檢摘要（RK8 N6），名稱來自設計檔，用 textContent
  if (k) {
    const row = document.createElement('div');
    row.className = 'recent-anon-item'; row.setAttribute('data-hs-rack', String(k.racks));
    row.textContent = '🗄️ ' + _hsRackOver(k);
    box.appendChild(row);
  }
  // FC SAN 健檢摘要（R10 N1），cfg 與主機名稱來自設定檔，用 textContent
  if (sn) {
    const row = document.createElement('div');
    row.className = 'recent-anon-item'; row.setAttribute('data-hs-san', String(sn.zones));
    row.textContent = '💽 ' + _hsSanOver(sn);
    box.appendChild(row);
  }
  // 情資清單過期（XN258）：只是提醒，不影響下載／清除按鈕
  const it = _readIntelFreshness();
  if (it) {
    const row = document.createElement('div');
    row.className = 'recent-anon-item'; row.setAttribute('data-hs-intel', String(it.days));
    row.textContent = '🛰 ' + _hsIntelText(it);
    box.appendChild(row);
  }
  if (!list.length && !u && !g && !k && !sn) {
    if (it) return;
    const e = document.createElement('div'); e.className = 'recent-anon-empty'; e.textContent = tr('hs.empty'); box.appendChild(e); return;
  }
  // 名稱與項目來自設定檔／log 內容，一律用 textContent 建構（比照 renderActivityTimeline 的 XSS 防護慣例）
  if (!list.length) return;
  list.slice(0, 8).forEach(x => {
    const row = document.createElement('div');
    row.className = 'recent-anon-item';
    const meta = ACTIVITY_TOOL_META[x.tool] || { icon: '🔧' };
    const head = x.tool === 'log_analyzer'
      ? tr('hs.row_log').replace('{n}', x.n || 0).replace('{crit}', x.crit || 0).replace('{open}', x.open || 0)
      : tr('hs.row_dev').replace('{grade}', x.grade).replace('{score}', x.score).replace('{crit}', x.crit || 0);
    const trend = _hsTrend(x), spark = _hsSpark(x);
    const kev = x.kev ? ' | ⚠ ' + tr('hs.kev_row').replace('{n}', x.kev) : '';
    const eol = (x.eol ? ' | 📅 ' + _hsEolText(x.eol, x.repl, x) : '') + (x.wwan ? ' | 📶 ' + _hsWwanText(x.wwan) : '') + (x.intel ? ' | 🛰 ' + _hsIntelHitText(x) : '');
    row.textContent = `${meta.icon} ${_hsName(x)} — ${head}${kev}${eol}${trend ? ' | ' + tr('hs.trend_label') + ' ' + trend + (spark ? ' ' + spark : '') : ''}${x.top && x.top.length ? ' | ' + x.top.map(t => t.label).join(tr('hs.sep')) : ''}`;
    box.appendChild(row);
  });
  _hsEggs(list);
}
function downloadHubHealthReport() {
  const blob = new Blob([buildHubHealthReport(_readToolSummaries(), null, _readUnstableLinks(), _readDesignSummary(), _readIntelFreshness(), _readRackSummary(), _readSanSummary())], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'network_health_report_' + Date.now() + '.md';
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}
function clearHealthSummary() {
  if (!confirm(tr('hs.clear_confirm'))) return;
  try { localStorage.removeItem('_netAnalyzer_summaries'); localStorage.removeItem(HS_UNSTABLE_KEY); localStorage.removeItem(HS_DESIGN_KEY); localStorage.removeItem(HS_RACK_KEY); localStorage.removeItem(HS_SAN_KEY); } catch (e) {}
  renderHealthSummary();
  if (typeof renderCards === 'function') renderCards();   // 卡片徽章（UX58）
}


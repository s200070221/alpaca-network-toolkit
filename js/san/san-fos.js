// ── FC SAN 工具：Brocade FOS zoning 解析（SN1）────────────────────────────
// 支援 cfgshow／zoneshow／alishow 的輸出，以及 FOS 指令稿（alicreate／zonecreate／cfgcreate…，產生器輸出可讀回）。
// 名稱來自使用者貼上的內容，所有以名稱當鍵的物件都用 Object.create(null)，並略過 __proto__／constructor／prototype。
(function () {
  'use strict';
  const MAX_TEXT = 2 * 1024 * 1024, MAX_OBJ = 20000;
  const BAD_KEY = new Set(['__proto__', 'constructor', 'prototype']);
  const WWN_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){7}$/;
  const DP_RE = /^\d{1,3},\d{1,4}$/;
  const NAME_RE = /^[A-Za-z][A-Za-z0-9_$^-]{0,63}$/;
  const dict = () => Object.create(null);
  const okKey = k => typeof k === 'string' && k.length > 0 && k.length <= 64 && !BAD_KEY.has(k);

  // 成員正規化：WWN 統一小寫並補冒號（16 位十六進位也接受）
  function normMember(t) {
    let s = String(t || '').trim().replace(/^"|"$/g, '');
    if (/^[0-9a-f]{16}$/i.test(s)) s = s.match(/../g).join(':');
    if (/^[0-9a-f:]+$/i.test(s) && s.includes(':')) return s.toLowerCase();
    return s;
  }
  // 成員種類：wwn／dp（domain,port）／badwwn（像 WWN 但格式不對）／alias（名稱）
  function memberKind(m) {
    if (WWN_RE.test(m)) return 'wwn';
    if (DP_RE.test(m)) return 'dp';
    if (/^[0-9a-f:]+$/i.test(m) && m.includes(':')) return 'badwwn';
    return 'alias';
  }
  const splitMembers = s => String(s || '').split(/[;\s]+/).map(normMember).filter(Boolean);

  function emptyResult() {
    return { defined: { cfgs: dict(), zones: dict(), aliases: dict() }, effective: null, hasDefinedHeader: false, source: '', skipped: 0, lines: 0 };
  }
  // 取得或建立物件（數量上限，名稱不合格回 null）
  function slot(map, name, make, r) {
    if (!okKey(name)) { r.skipped++; return null; }
    if (!(name in map)) { if (Object.keys(map).length >= MAX_OBJ) { r.skipped++; return null; } map[name] = make(); }
    return map[name];
  }
  const newZone = () => ({ members: [], peer: false, principal: [] });

  // ── cfgshow／zoneshow／alishow ──
  function parseShow(text, r) {
    r.source = 'show';
    let sec = 'defined', cur = null, peerPart = null;
    const add = (list, toks) => toks.forEach(m => { if (!list.includes(m)) list.push(m); });
    String(text).split(/\r?\n/).forEach(raw => {
      const line = raw.replace(/\t/g, ' ');
      if (/^\s*Defined configuration\s*:/i.test(line)) { sec = 'defined'; r.hasDefinedHeader = true; cur = null; return; }
      if (/^\s*Effective configuration\s*:/i.test(line)) { sec = 'effective'; r.effective = r.effective || { cfg: '', zones: dict() }; cur = null; return; }
      if (/^\s*no effective configuration/i.test(line)) { cur = null; return; }
      const m = line.match(/^\s*(cfg|zone|alias)\s*:\s*(\S+)\s*(.*)$/i);
      if (m) {
        const kind = m[1].toLowerCase(), name = m[2], rest = m[3];
        peerPart = null;
        if (sec === 'effective') {
          if (kind === 'cfg') { if (okKey(name)) r.effective.cfg = name; cur = null; return; }
          if (kind === 'zone') { const z = slot(r.effective.zones, name, () => [], r); cur = z ? { list: z } : null; if (cur) add(cur.list, splitMembers(rest)); return; }
          cur = null; return;
        }
        const D = r.defined;
        if (kind === 'cfg') { const c = slot(D.cfgs, name, () => [], r); cur = c ? { list: c } : null; }
        else if (kind === 'zone') { const z = slot(D.zones, name, newZone, r); cur = z ? { list: z.members, zone: z } : null; }
        else { const a = slot(D.aliases, name, () => [], r); cur = a ? { list: a } : null; }
        if (cur) add(cur.list, splitMembers(rest));
        return;
      }
      if (!cur) { if (line.trim()) r.skipped++; return; }
      // peer zone 的屬性列
      const pm = line.match(/^\s*Property Member\s*:\s*(\S+)/i);
      if (pm) { if (cur.zone) { cur.zone.peer = true; const p = normMember(pm[1]); cur.zone.members = cur.zone.members.filter(x => x !== p); } return; }
      if (/^\s*Created by\s*:/i.test(line)) return;
      if (/^\s*Principal Member\(s\)\s*:/i.test(line)) { peerPart = 'principal'; return; }
      if (/^\s*Peer Member\(s\)\s*:/i.test(line)) { peerPart = 'peer'; return; }
      if (!line.trim()) return;
      if (/^\s/.test(raw)) {
        const toks = splitMembers(line);
        if (peerPart === 'principal' && cur.zone) { add(cur.zone.principal, toks); add(cur.list, toks); }
        else add(cur.list, toks);
        return;
      }
      r.skipped++;
    });
  }

  // ── FOS 指令稿 ──
  // 參數：以逗號分隔、可加雙引號，例如 zonecreate "z1", "a1; a2"
  function args(s) {
    const out = []; const re = /"([^"]*)"|([^,\s][^,]*)/g; let m;
    while ((m = re.exec(s))) out.push((m[1] != null ? m[1] : m[2]).trim());
    return out;
  }
  function parseScript(text, r) {
    r.source = 'script';
    const D = r.defined;
    const addTo = (list, toks) => toks.forEach(m => { if (!list.includes(m)) list.push(m); });
    const rmFrom = (list, toks) => toks.forEach(m => { const i = list.indexOf(m); if (i >= 0) list.splice(i, 1); });
    String(text).split(/\r?\n/).forEach(raw => {
      const line = raw.trim();
      if (!line || /^#/.test(line)) return;
      const m = line.match(/^(alicreate|aliadd|aliremove|alidelete|zonecreate|zoneadd|zoneremove|zonedelete|cfgcreate|cfgadd|cfgremove|cfgdelete|cfgenable|cfgsave|cfgdisable)\b\s*(.*)$/i);
      if (!m) { r.skipped++; return; }
      const cmd = m[1].toLowerCase(); let rest = m[2];
      if (cmd === 'cfgsave') return;
      if (cmd === 'cfgdisable') { r.effective = null; return; }
      // zonecreate --peerzone 名稱 -principal "…" -members "…"
      if (cmd === 'zonecreate' && /--peerzone/i.test(rest)) {
        const name = (rest.match(/--peerzone\s+"?([^"\s]+)"?/i) || [])[1];
        const z = slot(D.zones, name, newZone, r); if (!z) return;
        z.peer = true;
        const pr = (rest.match(/-principal\s+"([^"]*)"/i) || [])[1], mem = (rest.match(/-members\s+"([^"]*)"/i) || [])[1];
        addTo(z.principal, splitMembers(pr)); addTo(z.members, splitMembers(pr)); addTo(z.members, splitMembers(mem));
        return;
      }
      const a = args(rest), name = a[0], mem = splitMembers(a.slice(1).join(';'));
      if (cmd === 'cfgenable') { if (okKey(name)) r.enabled = name; return; }
      const map = cmd.startsWith('ali') ? D.aliases : cmd.startsWith('zone') ? D.zones : D.cfgs;
      if (/delete$/.test(cmd)) { if (okKey(name) && name in map) delete map[name]; return; }
      const o = slot(map, name, cmd.startsWith('zone') ? newZone : () => [], r); if (!o) return;
      const list = cmd.startsWith('zone') ? o.members : o;
      if (/remove$/.test(cmd)) rmFrom(list, mem); else addTo(list, mem);
    });
    // 指令稿啟用的 cfg：生效中的設定就是展開後的 defined（不另外比對）
    if (r.enabled && r.enabled in D.cfgs) r.effective = { cfg: r.enabled, zones: expandCfg(r, r.enabled) };
  }

  // 成員展開成 WWN／domain,port（alias 換成它的成員）
  function resolve(r, m) {
    const k = memberKind(m);
    if (k !== 'alias') return [m];
    const a = r.defined.aliases[m];
    return a ? a.slice() : [];
  }
  function expandCfg(r, cfg) {
    const out = dict();
    (r.defined.cfgs[cfg] || []).forEach(zn => {
      const z = r.defined.zones[zn]; if (!z || !okKey(zn)) return;
      const set = []; z.members.forEach(m => resolve(r, m).forEach(x => { if (!set.includes(x)) set.push(x); }));
      out[zn] = set;
    });
    return out;
  }

  // 自動判斷輸入格式：有 alicreate／zonecreate／cfgcreate 指令列的視為指令稿
  function parse(text) {
    const r = emptyResult();
    if (typeof text !== 'string' || !text.trim()) return r;
    const t = text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) : text;
    r.lines = t.split(/\r?\n/).length;
    if (/^\s*(alicreate|zonecreate|cfgcreate)\b/im.test(t)) parseScript(t, r); else parseShow(t, r);
    return r;
  }
  function counts(r) {
    const D = r.defined;
    return { cfgs: Object.keys(D.cfgs).length, zones: Object.keys(D.zones).length, aliases: Object.keys(D.aliases).length, effZones: r.effective ? Object.keys(r.effective.zones).length : 0, peer: Object.keys(D.zones).filter(k => D.zones[k].peer).length };
  }

  // 已定義的設定轉成 FOS 指令稿（增量指令讀回時與新指令合併解析用）；有生效 cfg 時最後附 cfgenable
  function toScript(r) {
    const q = s => '"' + s + '"', D = r.defined, L = [];
    Object.keys(D.aliases).forEach(a => { if (D.aliases[a].length) L.push(`alicreate ${q(a)}, ${q(D.aliases[a].join('; '))}`); });
    Object.keys(D.zones).forEach(zn => {
      const z = D.zones[zn];
      if (z.peer) L.push(`zonecreate --peerzone ${zn} -principal ${q(z.principal.join('; '))} -members ${q(z.members.join('; '))}`);
      else if (z.members.length) L.push(`zonecreate ${q(zn)}, ${q(z.members.join('; '))}`);
    });
    Object.keys(D.cfgs).forEach(c => { if (D.cfgs[c].length) L.push(`cfgcreate ${q(c)}, ${q(D.cfgs[c].join('; '))}`); });
    if (r.effective && r.effective.cfg && r.effective.cfg in D.cfgs) L.push(`cfgenable ${q(r.effective.cfg)}`);
    return L.join('\n') + '\n';
  }
  // 兩份解析結果的差異：alias／zone／cfg 的新增、刪除與成員變更，以及生效 cfg 名稱
  function diff(a, b) {
    const one = (A, B, get) => {
      const out = { added: [], removed: [], changed: [] };
      Object.keys(B).forEach(n => { if (!(n in A)) out.added.push({ name: n, members: get(B[n]) }); });
      Object.keys(A).forEach(n => {
        if (!(n in B)) { out.removed.push({ name: n, members: get(A[n]) }); return; }
        const x = get(A[n]), y = get(B[n]), add = y.filter(m => !x.includes(m)), del = x.filter(m => !y.includes(m));
        if (add.length || del.length) out.changed.push({ name: n, add, del });
      });
      return out;
    };
    const zm = z => (z.principal || []).concat(z.members);
    return {
      aliases: one(a.defined.aliases, b.defined.aliases, x => x),
      zones: one(a.defined.zones, b.defined.zones, zm),
      cfgs: one(a.defined.cfgs, b.defined.cfgs, x => x),
      eff: { from: a.effective && a.effective.cfg || '', to: b.effective && b.effective.cfg || '' },
    };
  }
  const api = { parse, normMember, memberKind, resolve, expandCfg, counts, toScript, diff, WWN_RE, DP_RE, NAME_RE, MAX_TEXT, okKey };
  if (typeof window !== 'undefined') window.SanFos = api;
})();

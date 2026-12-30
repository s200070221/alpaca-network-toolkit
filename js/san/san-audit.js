// ── FC SAN 工具：zoning 稽核（SN1）────────────────────────────────────────
// 輸入 SanFos.parse() 的結果，回傳 [{code, level:'high'|'warn'|'info', name, detail}]；介面文字為 sn.a_<code>。
(function () {
  'use strict';
  const F = () => window.SanFos;
  const CODES = ['undef_member', 'bad_wwn', 'eff_mismatch', 'no_effective', 'empty_zone', 'empty_cfg', 'single_member', 'mixed_member', 'dup_zone', 'unused_zone', 'bad_name', 'multi_member', 'unused_alias', 'wwn_multi_alias', 'eff_cfg_missing'];
  const LEVEL = { undef_member: 'high', bad_wwn: 'high', eff_mismatch: 'warn', no_effective: 'warn', eff_cfg_missing: 'warn', empty_zone: 'warn', empty_cfg: 'warn', single_member: 'warn', mixed_member: 'warn', dup_zone: 'warn', unused_zone: 'warn', bad_name: 'warn', multi_member: 'info', unused_alias: 'info', wwn_multi_alias: 'info' };
  const keys = o => Object.keys(o || {});
  const PROP_RE = /^00:02:00:00:00:/;

  function audit(r) {
    const out = [], fos = F(), D = r.defined;
    const push = (code, name, detail, obj) => out.push({ code, level: LEVEL[code], name: String(name), detail: detail == null ? '' : String(detail), obj: obj || '' });
    const inCfg = new Set(), usedAlias = new Set();
    keys(D.cfgs).forEach(c => {
      if (!D.cfgs[c].length) push('empty_cfg', c, '', 'cfg');
      D.cfgs[c].forEach(z => { inCfg.add(z); if (!(z in D.zones)) push('undef_member', c, z, 'cfg'); });
    });
    const sets = new Map();
    keys(D.zones).forEach(zn => {
      const z = D.zones[zn], kinds = new Set();
      if (!z.members.length) push('empty_zone', zn, '', 'zone');
      z.members.forEach(m => {
        const k = fos.memberKind(m); kinds.add(k === 'alias' ? 'wwn' : k);
        if (k === 'alias') { usedAlias.add(m); if (!(m in D.aliases)) push('undef_member', zn, m, 'zone'); }
        if (k === 'badwwn') push('bad_wwn', zn, m, 'zone');
      });
      if (kinds.has('wwn') && kinds.has('dp')) push('mixed_member', zn, '', 'zone');
      if (!z.peer && z.members.length === 1) push('single_member', zn, '', 'zone');
      if (!z.peer && z.members.length > 2) push('multi_member', zn, z.members.length, 'zone');
      if (!inCfg.has(zn)) push('unused_zone', zn, '', 'zone');
      // 成員展開後相同的 zone
      // 有未定義或格式錯誤的成員時不比對（展開結果不完整）
      const res = []; let partial = false;
      z.members.forEach(m => { const k = fos.memberKind(m); if (k === 'badwwn' || (k === 'alias' && !(m in D.aliases))) partial = true; fos.resolve(r, m).forEach(x => { if (!res.includes(x)) res.push(x); }); });
      if (res.length && !partial) { const k = res.slice().sort().join('|'); if (sets.has(k)) push('dup_zone', zn, sets.get(k), 'zone'); else sets.set(k, zn); }
    });
    const wwnAlias = new Map();
    keys(D.aliases).forEach(a => {
      if (!usedAlias.has(a)) push('unused_alias', a, '', 'alias');
      D.aliases[a].forEach(m => {
        const k = fos.memberKind(m);
        if (k === 'badwwn') push('bad_wwn', a, m, 'alias');
        if (k === 'wwn') { if (!wwnAlias.has(m)) wwnAlias.set(m, []); wwnAlias.get(m).push(a); }
      });
    });
    wwnAlias.forEach((list, w) => { if (list.length > 1) push('wwn_multi_alias', w, list.join(', '), 'wwn'); });
    [['cfg', D.cfgs], ['zone', D.zones], ['alias', D.aliases]].forEach(([t, map]) => keys(map).forEach(n => { if (!fos.NAME_RE.test(n)) push('bad_name', n, t, t); }));
    // 生效中的設定
    const cfgN = keys(D.cfgs).length;
    if (!r.effective || !r.effective.cfg) { if (r.hasDefinedHeader && cfgN) push('no_effective', '', '', 'cfg'); }
    else if (r.effective.cfg in D.cfgs) {
      const exp = fos.expandCfg(r, r.effective.cfg), eff = r.effective.zones, diff = [];
      const names = new Set(keys(exp).concat(keys(eff)));
      names.forEach(zn => {
        // peer zone 的 Property Member（00:02:00:00:00:…）只出現在生效設定，比對時略過
        const norm = l => (l || []).filter(x => !PROP_RE.test(x)).sort().join('|');
        const a = norm(exp[zn]), b = norm(eff[zn]);
        if (!(zn in eff) || !(zn in exp) || a !== b) diff.push(zn);
      });
      if (diff.length) push('eff_mismatch', r.effective.cfg, diff.slice(0, 20).join(', '), 'cfg');
    } else if (cfgN || r.hasDefinedHeader) push('eff_cfg_missing', r.effective.cfg, '', 'eff');
    const order = { high: 0, warn: 1, info: 2 };
    return out.sort((x, y) => order[x.level] - order[y.level] || CODES.indexOf(x.code) - CODES.indexOf(y.code));
  }
  function summary(list) {
    const s = { high: 0, warn: 0, info: 0 };
    list.forEach(x => { s[x.level]++; });
    return s;
  }
  // 入口頁健檢摘要（R10 N1）：只有數量、生效 cfg 名稱與單邊 fabric 的主機名稱，不含 WWN 與原文；兩者皆無時回 null
  function hubSummary(r, list, S) {
    const c = r ? F().counts(r) : null, s = summary(list || []);
    const red = S && window.SanGen ? window.SanGen.redundancy(S).hosts : [];
    const single = red.filter(h => h.a !== h.b).map(h => String(h.name || '').slice(0, 64)).filter(Boolean);
    const parsed = !!c && c.cfgs + c.zones + c.aliases > 0;
    if (!parsed && !red.length) return null;
    return { parsed, cfg: parsed && r.effective && r.effective.cfg ? String(r.effective.cfg).slice(0, 64) : '', zones: parsed ? c.zones : 0, aliases: parsed ? c.aliases : 0,
      high: parsed ? s.high : 0, warn: parsed ? s.warn : 0, info: parsed ? s.info : 0, hosts: red.length, nSingle: single.length, single: single.slice(0, 10) };
  }
  const api = { audit, summary, hubSummary, CODES, LEVEL };
  if (typeof window !== 'undefined') window.SanAudit = api;
})();

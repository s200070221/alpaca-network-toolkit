// switch-generator-wizard.js — 產生器精靈（XN251）：五步（機種、用途、主機與管理位址、VLAN 與上行、帳號與管理服務）
// 輸入先由純函式 genWizardPlan() 驗證，再交給 applyRolePreset(role, opt)（switch-generator-app.js）套用到完整表單；
// 套用後仍可逐項修改。只操作頁面既有欄位，不連網、不存 localStorage。
(function () {
  'use strict';
  const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/, USER_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,31}$/;
  const VLAN_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/, NTP_HOST_RE = /^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$/;
  const MAX_VLANS = 64, ROLES = ['access', 'agg', 'core'];
  // 錯誤代碼（gw.e_<代碼>，test_i18n_dynamic 由此列舉）
  const ERR_CODES = ['role', 'host', 'mgmt_vlan', 'mgmt_ip', 'gw', 'gw_net', 'vlans', 'vlan_syntax', 'vlan_dup', 'vlan_mgmt', 'vlan_name', 'up', 'user', 'ntp'];
  const ip4 = s => { const m = String(s).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/); if (!m) return null; const a = m.slice(1).map(Number); return a.every(x => x <= 255) ? a.reduce((n, x) => n * 256 + x, 0) : null; };
  const maskOf = len => (len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0);
  // VLAN 清單「10 Data, 20 Voice」：逗號或換行分隔，每項編號加選填名稱（名稱空白時為 VLAN<編號>）
  function parseVlans(text) {
    const out = [];
    for (const tok of String(text || '').split(/[,\n，、]+/).map(x => x.trim()).filter(Boolean)) {
      const m = tok.match(/^(\d{1,4})(?:\s+(.+))?$/);
      if (!m || +m[1] < 1 || +m[1] > 4094) return { ok: false, code: 'vlan_syntax', tok };
      const id = +m[1], name = m[2] ? m[2].trim() : 'VLAN' + id;
      if (out.some(v => v.id === id)) return { ok: false, code: 'vlan_dup', tok };
      if (!VLAN_NAME_RE.test(name)) return { ok: false, code: 'vlan_name', tok };
      out.push({ id, name });
    }
    if (!out.length || out.length > MAX_VLANS) return { ok: false, code: 'vlans' };
    return { ok: true, list: out.sort((a, b) => a.id - b.id) };
  }
  // o：{role, hostname, mgmtVlan, mgmtIp(CIDR), gw, vlans, upCount, user, telnetOff, ntp}
  // 回傳 {ok:true, opt} 或 {ok:false, field（表單欄位 id 後綴）, code, tok?}
  function genWizardPlan(o) {
    o = o || {};
    const bad = (field, code, tok) => ({ ok: false, field, code, tok });
    if (!ROLES.includes(o.role)) return bad('role', 'role');
    const hostname = String(o.hostname || '').trim();
    if (!HOST_RE.test(hostname)) return bad('host', 'host');
    const mv = String(o.mgmtVlan == null ? '' : o.mgmtVlan).trim();
    if (!/^\d{1,4}$/.test(mv) || +mv < 1 || +mv > 4094) return bad('mgmt-vlan', 'mgmt_vlan');
    const cm = String(o.mgmtIp || '').trim().match(/^([\d.]+)\/(\d{1,2})$/), len = cm ? +cm[2] : 0, ipn = cm ? ip4(cm[1]) : null;
    if (ipn == null || len < 8 || len > 30) return bad('mgmt-ip', 'mgmt_ip');
    const mask = maskOf(len), net = (ipn & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0;
    if (ipn === net || ipn === bc) return bad('mgmt-ip', 'mgmt_ip');
    const gws = String(o.gw || '').trim();
    if (gws) {
      const g = ip4(gws);
      if (g == null) return bad('gw', 'gw');
      if (((g & mask) >>> 0) !== net || g === ipn || g === net || g === bc) return bad('gw', 'gw_net');
    }
    const vl = parseVlans(o.vlans);
    if (!vl.ok) return bad('vlans', vl.code, vl.tok);
    if (vl.list.some(v => v.id === +mv)) return bad('vlans', 'vlan_mgmt', mv);
    const up = +o.upCount;
    if (up !== 1 && up !== 2) return bad('up', 'up');
    const user = String(o.user || '').trim();
    if (user && !USER_RE.test(user)) return bad('user', 'user');
    const ntp = String(o.ntp || '').split(/[,\s]+/).filter(Boolean);
    if (ntp.length > 4 || ntp.some(h => ip4(h) == null && !NTP_HOST_RE.test(h))) return bad('ntp', 'ntp');
    return { ok: true, opt: { role: o.role, hostname, vlans: vl.list, mgmt: { vlan: +mv, ip: cm[1] + '/' + len }, gw: gws, upCount: up, user, telnetOff: !!o.telnetOff, ntp: ntp.join(', ') } };
  }
  // 開啟精靈時帶入目前表單（XN253）：f＝{hostname, vlans:[{id,name,ip}], routes:[{dst,gw}], ntp, user}
  // 管理 VLAN＝名稱含 mgmt／manage 且有合法主機位址的 VLAN，沒有時取第一個有位址的；其餘 VLAN 當使用者 VLAN。
  // 只回傳驗證得過的欄位，表單沒有主機名稱也沒有 VLAN 時回傳 null（沿用精靈目前的值）
  function genWizardPrefill(f) {
    f = f || {};
    const out = {}, host = String(f.hostname || '').trim();
    if (HOST_RE.test(host)) out.hostname = host;
    const cidrOk = s => { const m = String(s || '').trim().match(/^([\d.]+)\/(\d{1,2})$/); if (!m) return false; const n = ip4(m[1]), len = +m[2]; if (n == null || len < 8 || len > 30) return false; const mask = maskOf(len), net = (n & mask) >>> 0; return n !== net && n !== ((net | (~mask >>> 0)) >>> 0); };
    const vl = (f.vlans || []).map(v => ({ id: +String(v.id || '').trim(), name: String(v.name || '').trim(), ip: String(v.ip || '').trim() }))
      .filter((v, i, a) => Number.isInteger(v.id) && v.id >= 1 && v.id <= 4094 && a.findIndex(x => x.id === v.id) === i);
    const withIp = vl.filter(v => cidrOk(v.ip)), mg = withIp.find(v => /mgmt|manage/i.test(v.name)) || withIp[0];
    if (mg) { out.mgmtVlan = String(mg.id); out.mgmtIp = mg.ip; }
    const users = vl.filter(v => !mg || v.id !== mg.id).slice(0, MAX_VLANS);
    if (users.length) out.vlans = users.map(v => (VLAN_NAME_RE.test(v.name) ? v.id + ' ' + v.name : String(v.id))).join(', ');
    const rt = (f.routes || []).find(r => /^(0\.0\.0\.0\/0|0\.0\.0\.0 0\.0\.0\.0|default)$/.test(String(r.dst || '').trim()) && ip4(String(r.gw || '').trim()) != null);
    if (rt) out.gw = String(rt.gw).trim();
    const ntp = String(f.ntp || '').split(/[,\s]+/).filter(Boolean);
    if (ntp.length && ntp.length <= 4 && ntp.every(h => ip4(h) != null || NTP_HOST_RE.test(h))) out.ntp = ntp.join(', ');
    const user = String(f.user || '').trim();
    if (USER_RE.test(user)) out.user = user;
    return out.hostname || out.vlans || out.mgmtVlan ? out : null;
  }
  if (typeof window !== 'undefined') { window.genWizardPlan = genWizardPlan; window.genWizardPrefill = genWizardPrefill; window.GEN_WIZ_ERR_CODES = ERR_CODES; }
  if (typeof document === 'undefined') return;

  const STEPS = 5, $ = id => document.getElementById(id), T = k => (typeof tr === 'function' ? tr(k) : k);
  let step = 0;
  const read = () => ({
    role: (document.querySelector('input[name="gw-role"]:checked') || {}).value, hostname: $('gw-host').value, mgmtVlan: $('gw-mgmt-vlan').value,
    mgmtIp: $('gw-mgmt-ip').value, gw: $('gw-gw').value, vlans: $('gw-vlans').value, upCount: +$('gw-up').value,
    user: $('gw-user').disabled ? '' : $('gw-user').value, telnetOff: $('gw-telnet').checked, ntp: $('gw-ntp').disabled ? '' : $('gw-ntp').value,
  });
  // 此廠牌在產生器不會輸出的項目（XN252）：精靈事先停用欄位並說明，不等套用後才說略過
  const vendorNow = () => (typeof currentVendor === 'function' ? currentVendor() : '');
  const unsup = k => typeof _unsupported === 'function' && _unsupported(k);
  const cardOff = el => { const c = el && (el.closest('.card') || el); return !c || getComputedStyle(c).display === 'none'; };
  const caps = () => ({
    svi: typeof SVI_UNSUPPORTED_HINT_KEY !== 'undefined' && !!SVI_UNSUPPORTED_HINT_KEY[vendorNow()],
    route: unsup('routes') || cardOff($('route-body')),
    user: cardOff($('users-card')),
    ntp: (typeof GEN_MGMT_SVC_VENDORS !== 'undefined' && !GEN_MGMT_SVC_VENDORS.has(vendorNow())) || cardOff($('ntp-servers')),
  });
  function renderNotes() {
    const c = caps();
    $('gw-n3').textContent = [c.svi ? T('gw.n_svi') : '', c.route ? T('gw.n_route') : ''].filter(Boolean).join(' ');
    ['gw-user', 'gw-pw'].forEach(id => { $(id).disabled = c.user; });
    $('gw-ntp').disabled = c.ntp;
    $('gw-n5').textContent = [c.user ? T('gw.n_user') : '', c.ntp ? T('gw.n_ntp') : ''].filter(Boolean).join(' ');
  }
  // 介面表中非管理埠數（applyRolePreset 至少要 3 個）
  const dataPorts = () => [...document.querySelectorAll('#iface-body tr .i-name')].map(e => e.value.trim()).filter(n => n && !/mgmt|management|^me\d|^fxp|^em\d|^meth|^eth0$/i.test(n)).length;
  // 每一步要檢查的欄位：只回報屬於目前步驟以前的錯誤
  const STEP_FIELDS = { 2: ['role'], 3: ['host', 'mgmt-vlan', 'mgmt-ip', 'gw'], 4: ['vlans', 'up'], 5: ['user', 'ntp'] };
  function stepErr(k) {
    if (k === 1) return dataPorts() >= 3 ? null : { msg: T('qs.needModel'), focus: 'device-model' };
    const r = genWizardPlan(read());
    if (r.ok) return null;
    const fields = [].concat(...Object.keys(STEP_FIELDS).filter(n => +n <= k).map(n => STEP_FIELDS[n]));
    return fields.includes(r.field) ? { msg: T('gw.e_' + r.code) + (r.tok ? ' (' + r.tok + ')' : ''), focus: r.field === 'role' ? null : 'gw-' + r.field } : null;
  }
  function render() {
    const box = $('gen-wiz');
    box.hidden = !step;
    if (!step) return;
    box.querySelectorAll('[data-gw-step]').forEach(el => { el.hidden = +el.getAttribute('data-gw-step') !== step; });
    $('gw-dots').textContent = step + ' / ' + STEPS;
    renderNotes();
    $('gw-prev').disabled = step === 1;
    $('gw-next').hidden = step === STEPS;
    $('gw-apply').hidden = step !== STEPS;
    const cur = $('gw-cur');
    if (cur) { const v = $('vendor'), m = $('device-model'); cur.textContent = (v.options[v.selectedIndex] || {}).text + ' · ' + ((m.value && (m.options[m.selectedIndex] || {}).text) || T('opt.modelNone')); }
    const sum = $('gw-sum');
    sum.textContent = '';
    if (step === STEPS) {
      const r = genWizardPlan(read());
      sum.style.color = r.ok ? '' : 'var(--red,#ef4444)';
      sum.textContent = r.ok ? T('gw.sum').replace('{host}', r.opt.hostname).replace('{n}', r.opt.vlans.length + 1).replace('{up}', r.opt.upCount)
        : T('gw.e_' + r.code) + (r.tok ? ' (' + r.tok + ')' : '');
      $('gw-apply').disabled = !r.ok;
    }
  }
  function say(text, bad) { const m = $('gw-msg'); m.textContent = text || ''; m.style.color = bad ? 'var(--red,#ef4444)' : ''; }
  // 從目前表單取值（XN253），讓精靈可以重跑修改
  function formSnapshot() {
    const rows = (sel, f) => [...document.querySelectorAll(sel)].map(f);
    const v = (r, c) => ((r.querySelector(c) || {}).value || '');
    return {
      hostname: ($('hostname') || {}).value || '',
      vlans: rows('#vlan-body tr', r => ({ id: v(r, '.v-id'), name: v(r, '.v-name'), ip: v(r, '.v-ip') })),
      routes: rows('#route-body tr', r => ({ dst: v(r, '.rt-dst'), gw: v(r, '.rt-gw') })),
      ntp: ($('ntp-servers') || {}).value || '',
      user: rows('#users-body tr', r => v(r, '.user-name'))[0] || '',
    };
  }
  const FILL = { hostname: 'gw-host', mgmtVlan: 'gw-mgmt-vlan', mgmtIp: 'gw-mgmt-ip', gw: 'gw-gw', vlans: 'gw-vlans', ntp: 'gw-ntp', user: 'gw-user' };
  function open() {
    const pre = genWizardPrefill(formSnapshot());
    if (pre) Object.keys(FILL).forEach(k => { if (pre[k] != null) $(FILL[k]).value = pre[k]; });
    $('gw-pw').value = '';
    step = 1; say('');
    render();
    $('gen-wiz').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    $('gw-next').focus({ preventScroll: true });   // 焦點放進面板，Enter／Esc 才有作用
  }
  function next() {
    const e = stepErr(step);
    if (e) { say(e.msg, true); if (e.focus && $(e.focus)) $(e.focus).focus(); return; }
    say(''); step++; render();
  }
  // 套用：用途範本（帶精靈的值）→ 帳號、telnet、NTP；卡片不支援的項目略過並列出
  function apply() {
    const r = genWizardPlan(read());
    if (!r.ok) { render(); return; }
    const o = r.opt, skipped = [], c = caps(), pw = $('gw-pw').disabled ? '' : $('gw-pw').value;
    if (typeof applyRolePreset !== 'function' || !applyRolePreset(o.role, o)) { say(T('qs.needModel'), true); return; }
    // 不支援的項目已在步驟 3／5 說明，套用後再列一次
    if (c.svi) skipped.push(T('gw.k_mgmt'));
    if (c.route && o.gw) skipped.push(T('gw.k_gw'));
    // 帳號：同名的列已存在時只更新密碼，不重複新增
    let needPw = false;
    if (o.user) {
      const row = [...document.querySelectorAll('#users-body tr')].find(tr => ((tr.querySelector('.user-name') || {}).value || '').trim() === o.user);
      if (row) { const p = row.querySelector('.user-password'); if (pw && p) p.value = pw; needPw = !(p && p.value); }
      else { addUsersRow(o.user, '', pw); needPw = !pw; }
    }
    const tl = $('mgmt-telnet-disable');
    if (tl) tl.checked = o.telnetOff;
    if (o.ntp) $('ntp-servers').value = o.ntp;
    $('gw-pw').value = '';
    if (typeof generate === 'function') generate();
    if (typeof refreshCardFold === 'function') refreshCardFold();   // 精簡模式：剛填資料的卡片展開
    step = 0; render();
    const msg = $('role-msg');
    if (msg) msg.textContent = T('gw.done') + (needPw ? ' ' + T('gw.user_pw') : '') + (skipped.length ? ' ' + T('gw.skipped') + skipped.join(/^(zhTW|ja)$/.test(typeof _lang === 'string' ? _lang : '') ? '、' : ', ') : '') + (msg.textContent ? ' ' + msg.textContent : '');
    const out = $('h-output');
    if (out && out.scrollIntoView) out.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }
  function init() {
    if (!$('gen-wiz')) return;
    $('gw-open').addEventListener('click', open);
    $('gw-close').addEventListener('click', () => { step = 0; render(); });
    $('gw-prev').addEventListener('click', () => { if (step > 1) { step--; say(''); render(); } });
    $('gw-next').addEventListener('click', next);
    $('gw-apply').addEventListener('click', apply);
    $('gen-wiz').addEventListener('input', () => { if (step === STEPS) render(); });
    // Enter 下一步（最後一步套用）、Esc 關閉（XN252）
    $('gen-wiz').addEventListener('keydown', e => {
      if (e.key === 'Escape') { e.preventDefault(); step = 0; render(); $('gw-open').focus(); return; }
      if (e.key !== 'Enter' || e.isComposing || !/^(INPUT|SELECT)$/.test(e.target.tagName) || e.target.type === 'checkbox' || e.target.type === 'radio') return;
      e.preventDefault();
      if (step < STEPS) next(); else if (!$('gw-apply').disabled) apply();
    });
    $('gen-wiz').addEventListener('change', () => { if (step === STEPS) render(); });
    // 換用途時，沒改過的預設主機名稱跟著換（SW-ACC-01／SW-AGG-01／SW-CORE-01）
    document.querySelectorAll('input[name="gw-role"]').forEach(el => el.addEventListener('change', () => {
      const h = $('gw-host');
      if (/^SW-(ACC|AGG|CORE)-01$/.test(h.value.trim())) h.value = { access: 'SW-ACC-01', agg: 'SW-AGG-01', core: 'SW-CORE-01' }[el.value];
    }));
    ['vendor', 'device-model'].forEach(id => { const el = $(id); if (el) el.addEventListener('change', () => { if (step === 1) render(); }); });
  }
  // 語言切換時由 setLang() 呼叫 refresh() 重繪摘要與說明
  window.genWizard = { open, apply, state: () => step, refresh: () => { if (step) render(); } };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();

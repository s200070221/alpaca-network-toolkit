// toolkit-common.js — 6 個工具與拓樸設計頁共用的語言與介面函式（RV16 第 3 階段）
// 原本各工具各有一份相同的 tr()／autoLabelControls()／loadLangPref() 等，改為只留這一份。
// 例外：本檔不包 IIFE，直接以頂層 function 宣告（測試以 new Function() 串接模組時可直接以名稱呼叫）；
// 只宣告下列名稱，各工具不可再宣告同名的 const／let／function（test_global_names 檢查）。
// 載入順序：各頁緊接在 toolkit-version.js 之後。

// 彩蛋語言缺 key 時先退回的語言：外語風格退回 en，中文風格退回 zhTW（之後再退 en→zhTW→key）
var TK_LANG_FALLBACK = { ja: 'en', tlh: 'en', pirate: 'en', emoji: 'en', bureau: 'zhTW', alpaca: 'zhTW', yanse: 'zhTW', wuxia: 'zhTW' };

function tkLeet(s) { return s.replace(/a/gi, '4').replace(/e/gi, '3').replace(/i/gi, '1').replace(/o/gi, '0').replace(/s/gi, '5').replace(/t/gi, '7').replace(/l/gi, '|'); }
function tkUwu(s) { return s.replace(/r/g, 'w').replace(/R/g, 'W').replace(/l/g, 'w').replace(/L/g, 'W').replace(/th/g, 'd').replace(/Th/g, 'D').replace(/n([aeiou])/g, 'ny$1').replace(/N([AEIOU])/g, 'Ny$1'); }

// L：該工具的語言物件（{zhTW:{…}, en:{…}, …}）；lang：目前語言代碼；key：字串 key
function tkTr(L, lang, key) {
  var zh = L.zhTW || {}, en = L.en || {};
  // leet／uwu 沒有儲存區塊，套用英文（缺則中文）即時轉換
  if (lang === 'leet') return tkLeet(en[key] || zh[key] || key);
  if (lang === 'uwu') return tkUwu(en[key] || zh[key] || key);
  // 彩蛋語言的區塊在另一個檔案，第一次用到時才載入（RV17-A）；載入完成前先照下列規則退回顯示
  if (!L[lang] && lang !== 'zhTW' && lang !== 'en' && lang !== 'ja') tkLoadEggs(L);
  // cat／bean 先查自己的區塊，缺才用演算法
  if (lang === 'cat') { var c = L.cat && L.cat[key]; if (c) return c; var cb = zh[key] || en[key] || key; return cb + (/[一-鿿\u3000-\u303f\uff00-\uffef]/.test(cb) ? '喵~' : ' nyaa~'); }   // 含中文就加「喵~」（不只看最後一字：結尾是 {list}／…／數字的中文字串也算）
  if (lang === 'bean') { var b = L.bean && L.bean[key]; if (b) return b; var bb = en[key] || zh[key] || key; var vg = ['🥕', '🫛', '🌽']; return bb.split('').map(function (ch) { return ch === ' ' ? ' ' : vg[ch.charCodeAt(0) % 3]; }).join(''); }
  var v = L[lang] && L[lang][key];
  if (v) return v;
  var fb = TK_LANG_FALLBACK[lang];
  if (fb && L[fb] && L[fb][key]) return L[fb][key];
  return (lang === 'en' ? zh[key] : en[key]) || zh[key] || en[key] || key;
}
// 日期時間格式依介面語言（UX44／UX45）：ja→ja-JP；en 與退回英文的彩蛋語言（tlh／pirate／emoji／bean／leet／uwu）→en-US；其餘中文系→zh-TW。
// 不帶參數時讀 <html lang>（各頁 setLang 時設定；有的寫 zh-TW／en／ja，hub 與產生器寫原始代碼如 pirate，兩種都能對應）
function tkLocale(lang) {
  if (lang === undefined) lang = (typeof document !== 'undefined' && document.documentElement.lang) || 'zhTW';
  if (/^ja/.test(lang)) return 'ja-JP';
  if (/^zh/.test(lang)) return 'zh-TW';
  return /^en/.test(lang) || TK_LANG_FALLBACK[lang] === 'en' || lang === 'bean' || lang === 'leet' || lang === 'uwu' ? 'en-US' : 'zh-TW';
}

// ── 彩蛋語言延後載入（RV17-A）──────────────────────────────────────────
// 各工具 i18n 核心檔只含 zhTW／en／ja，結尾以 tkRegisterEggs() 登記彩蛋檔路徑與重繪函式；
// tkTr() 遇到尚未載入的彩蛋語言時呼叫 tkLoadEggs()，插入一次 <script src>，載入後重繪。
// 單檔版（build-standalone.ps1）已把彩蛋檔內嵌，L[lang] 一開始就存在，不會發出請求。Node 測試沒有 document，不做事。
var TK_EGG_REG = [];
function tkRegisterEggs(L, src, redraw) { TK_EGG_REG.push({ L: L, src: src, redraw: redraw, state: 0 }); }
function tkLoadEggs(L) {
  for (var i = 0; i < TK_EGG_REG.length; i++) {
    var r = TK_EGG_REG[i];
    if (r.L !== L) continue;
    if (r.state || typeof document === 'undefined' || !document.createElement) return;
    r.state = 1;
    var s = document.createElement('script');
    s.src = r.src;
    s.onload = function () { r.state = 2; try { if (r.redraw) r.redraw(); } catch (e) { /* 重繪失敗不影響已顯示的退回文字 */ } };
    s.onerror = function () { r.state = 0; };
    (document.head || document.documentElement).appendChild(s);
    return;
  }
}

// 沒有標籤的輸入欄位，以前一個 label／span 當無障礙名稱
function autoLabelControls() {
  var n = 0;
  document.querySelectorAll('input:not([type=hidden]):not([type=file]),select,textarea').forEach(function (el) {
    if (el.getAttribute('aria-label') || el.getAttribute('aria-labelledby') || el.title || el.placeholder || el.closest('label')) return;
    if (el.id && document.querySelector('label[for="' + el.id + '"]')) return;
    var lb = el.previousElementSibling;
    if (!lb || !/^(LABEL|SPAN)$/.test(lb.tagName) || lb.querySelector('input,select,textarea')) return;
    if (lb.tagName === 'LABEL' && !lb.htmlFor && el.id) { lb.htmlFor = el.id; return; }
    if (!lb.id) lb.id = 'auto-lbl-' + (++n);
    el.setAttribute('aria-labelledby', lb.id);
  });
}

// 語言偏好（cw_lang，只記 zhTW／en／ja；彩蛋語言不記）
function loadLangPref() {
  try { const v = localStorage.getItem('cw_lang'); if (v === 'zhTW' || v === 'en' || v === 'ja') return v; } catch (e) {}
  const n = ((typeof navigator !== 'undefined' && navigator.language) || '').toLowerCase();
  return n.indexOf('ja') === 0 ? 'ja' : (n.indexOf('zh') === 0 || !n ? 'zhTW' : 'en');
}
function saveLangPref(code) {
  if (code === 'zhTW' || code === 'en' || code === 'ja') { try { localStorage.setItem('cw_lang', code); } catch (e) {} }
}
// <html lang> 屬性
function htmlLangFor(code) {
  if (code === 'ja') return 'ja';
  return ['zhTW', 'bureau', 'cat', 'bean', 'alpaca', 'yanse', 'wuxia'].indexOf(code) >= 0 ? 'zh-TW' : 'en';
}

// 頂端「🧭 切換工具」選單（RV19）：6 頁原本各寫一份 HTML 與「點外面收起」處理，改由這裡依 TK_TOOLS 產生。
// 每次開啟才組內容：目前工具（✓、不可點）在最上，其餘依清單順序，最後是術語辭典；文字用頁面的 tr()，
// 保留 data-i18n 讓各頁既有的語言重繪照常運作。新增或改名工具只改 TK_TOOLS。
var TK_TOOLS = [
  ['network-analyzer.html', 'nav.tool_network'], ['switch-config-parser.html', 'nav.tool_switch'],
  ['switch-config-generator.html', 'nav.tool_gen'], ['topology-designer.html', 'nav.tool_td'], ['rack-designer.html', 'nav.tool_rk'], ['fc-san-tool.html', 'nav.tool_san'], ['firewall-analyzer-fixed.html', 'nav.tool_fw'], ['firewall-config-generator.html', 'nav.tool_fwgen'],
  ['config-anonymizer.html', 'nav.tool_ca'], ['log-analyzer.html', 'nav.tool_log']
];
function tkFillToolsNav(p) {
  var file = (location.pathname.split('/').pop() || 'index.html');
  if (file === 'index.html') file = 'network-analyzer.html';
  var t = function (k) { try { return typeof tr === 'function' ? tr(k) : k; } catch (e) { return k; } };
  var cur = TK_TOOLS.filter(function (x) { return x[0] === file; });
  var rest = TK_TOOLS.filter(function (x) { return x[0] !== file; });
  p.textContent = '';
  cur.forEach(function (x) {
    var s = document.createElement('span'); s.appendChild(document.createTextNode('✓ '));
    var n = document.createElement('span'); n.setAttribute('data-i18n', x[1]); n.textContent = t(x[1]); s.appendChild(n); p.appendChild(s);
  });
  rest.concat([['network-analyzer.html#glossary', 'nav.glossary']]).forEach(function (x) {
    var a = document.createElement('a'); a.href = x[0]; a.setAttribute('data-i18n', x[1]); a.textContent = t(x[1]);
    if (x[1] === 'nav.glossary') {
      a.className = 'tk-nav-gl';
      // 入口頁本身：同頁開辭典，不重新載入
      if (file === 'network-analyzer.html' && typeof openGlossary === 'function') { a.href = '#glossary'; a.onclick = function () { p.style.display = 'none'; openGlossary(); }; }
    }
    p.appendChild(a);
  });
  // 背景切換（UX97，js/shared/tk-bg.js）
  if (typeof window !== 'undefined' && typeof window.tkBgMenu === 'function') window.tkBgMenu(p);
}
function toggleToolsNav(e) {
  if (e) e.stopPropagation();
  const p = document.getElementById('tools-nav-panel');
  if (!p) return;
  const open = p.style.display === 'none' || !p.style.display;
  if (open) tkFillToolsNav(p);
  p.style.display = open ? 'block' : 'none';
}
// 點選單外面時收起：用捕獲階段，頁面上呼叫 stopPropagation() 的元素（如入口頁卡片的廠牌清單）也收得到
if (typeof document !== 'undefined' && document.addEventListener) document.addEventListener('click', function (e) {
  var p = document.getElementById('tools-nav-panel'), t = e.target;
  if (p && p.style.display === 'block' && !p.contains(t) && !(t && t.closest && t.closest('#tools-nav-btn'))) p.style.display = 'none';
}, true);

// ── 以下為防火牆／交換器分析／產生器／log／去識別化／入口頁共用的小型介面函式（RV17-C）──
// 分頁標題跟著介面語言（UX97）；已有羊駝彩蛋的 🦙 前綴時保留
function tkDocTitle(t){if(!t)return;document.title=(/^🦙 /.test(document.title)?'🦙 ':'')+t;}
function toggleTheme(){setTheme(document.body.dataset.theme==='light'?'dark':'light');}
// 第一次使用導覽已看過的工具（_netAnalyzer_tourSeen）
function _tourSeen(){try{return JSON.parse(localStorage.getItem('_netAnalyzer_tourSeen')||'{}')||{};}catch(e){return {};}}
// Markdown 表格儲存格：跳脫反斜線與 |、換行改空白
function _mdCell(v){return String(v==null?'':v).replace(/\\/g,'\\\\').replace(/\|/g,'\\|').replace(/\r?\n/g,' ');}
function dlTxt(t,fn){const b=new Blob([t],{type:'text/plain;charset=utf-8;'});const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=fn;a.click();URL.revokeObjectURL(url);}
function buildHealthSparklineSVG(entries){
  const w=280,h=60,pad=6;
  const list=(entries||[]).slice().reverse();
  if(!list.length) return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}"></svg>`;
  const yOf=score=>pad+(100-score)/100*(h-2*pad);
  const titleOf=e=>`${e.score} (${new Date(e.ts).toLocaleDateString(tkLocale())})`;
  if(list.length===1){
    const y=yOf(list[0].score);
    return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}"><circle cx="${w/2}" cy="${y.toFixed(1)}" r="3" fill="var(--accent)"><title>${titleOf(list[0])}</title></circle></svg>`;
  }
  const stepX=(w-2*pad)/(list.length-1);
  const pts=list.map((e,i)=>({x:pad+i*stepX,y:yOf(e.score),e}));
  const path=pts.map((p,i)=>`${i===0?'M':'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const dots=pts.map(p=>`<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="2.5" fill="var(--accent)"><title>${titleOf(p.e)}</title></circle>`).join('');
  return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}"><path d="${path}" fill="none" stroke="var(--accent)" stroke-width="1.5"/>${dots}</svg>`;
}

// 名詞小辭典（第七輪 NC）：表頭（th）文字含常見網路名詞時，自動加上滑鼠提示（[data-tip]）與 ⓘ 標記。
// 以 MutationObserver 監看畫面變動後統一處理；已有 data-tip 的表頭不覆蓋；切換語言時依 data-gl-term 以新語言更新。
// 翻譯用該頁的 tr('gl.<id>')；after：每次處理完後再執行（產生器用來補表格輸入欄的 aria-label）
function tkGlossary(after){
  var TERMS=[["native", "Native VLAN"], ["vlan", "VLAN"], ["trunk", "Trunk"], ["svi", "SVI"], ["lacp", "LACP"], ["vrrp", "VRRP"], ["hsrp", "HSRP"], ["stp", "STP"], ["bpdu", "BPDU"], ["portfast", "PortFast"], ["dot1x", "802.1X"], ["acl", "ACL"], ["qos", "QoS"], ["ospf", "OSPF"], ["bgp", "BGP"], ["snmp", "SNMP"], ["nat", "NAT"], ["vdom", "VDOM"], ["vpn", "VPN"], ["dhcp", "DHCP"], ["lldp", "LLDP"], ["mtu", "MTU"], ["poe", "PoE"], ["vrf", "VRF"]];
  var RE=TERMS.map(function(t){return [t[0],t[1],new RegExp('(^|[^A-Za-z0-9])'+t[1].replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'($|[^A-Za-z0-9])','i')];});
  function tipOf(k,term){var s=tr('gl.'+k);return (!s||s==='gl.'+k)?'':term+': '+s;}
  function mark(th){
    if(!th.querySelector('sup.gl-mark')){var sup=document.createElement('sup');sup.className='gl-mark';sup.textContent='ⓘ';sup.style.cssText='font-size:8px;opacity:.45;margin-left:2px;cursor:help';th.appendChild(sup);}
  }
  function applyGlossary(){
    var ths=document.querySelectorAll('th');
    for(var i=0;i<ths.length;i++){
      var th=ths[i], k=th.getAttribute('data-gl-term');
      if(k){var t=tipOf(k,th.getAttribute('data-gl-label'));if(t&&th.getAttribute('data-tip')!==t)th.setAttribute('data-tip',t);if(t)mark(th);continue;}
      if(th.hasAttribute('data-gl-skip'))continue;
      if(th.hasAttribute('data-tip')||th.querySelector('[data-tip]')){th.setAttribute('data-gl-skip','1');continue;}
      var text=th.textContent||'', hit=null;
      for(var j=0;j<RE.length;j++){if(RE[j][2].test(text)){hit=RE[j];break;}}
      if(!hit){th.setAttribute('data-gl-skip','1');continue;}
      var tip=tipOf(hit[0],hit[1]);
      if(!tip)continue;
      th.setAttribute('data-gl-term',hit[0]);th.setAttribute('data-gl-label',hit[1]);th.setAttribute('data-tip',tip);mark(th);
    }
  }
  window.applyGlossary=applyGlossary;
  var timer=null;
  function schedule(){clearTimeout(timer);timer=setTimeout(function(){applyGlossary();if(after)after();},150);}
  if(document.body)new MutationObserver(schedule).observe(document.body,{childList:true,subtree:true,characterData:true});
  schedule();
}

// 頂端選單（UX19）：展開時依按鈕位置定位面板（fixed，避免手機寬度橫向捲動的工具列裁切），
// 同時只開一個；點選項目、點選單外或按 Esc 即收起
function tkTbMenu(){
  function place(d) {
    // 字級放大（XN313，html zoom）時視窗座標要換回 CSS px 再寫回 left／top
    var z = typeof window.tkZoom === 'function' ? window.tkZoom() : 1;
    var b = d.querySelector('summary').getBoundingClientRect(), p = d.querySelector('.tb-menu-panel');
    var r = { top: b.top / z, bottom: b.bottom / z, left: b.left / z }, iw = window.innerWidth / z, ih = window.innerHeight / z;
    // 下方放不下時改往上展開（按鈕不在頁面頂端時，如設計頁畫布下的匯出選單）
    var below = r.bottom + 4 + p.offsetHeight <= ih - 8;
    p.style.top = Math.round(below ? r.bottom + 4 : Math.max(8, r.top - 4 - p.offsetHeight)) + 'px';
    p.style.left = Math.round(Math.max(8, Math.min(r.left, iw - p.offsetWidth - 8))) + 'px';
  }
  function closeAll(except) { document.querySelectorAll('details.tb-menu[open]').forEach(function (d) { if (d !== except) d.open = false; }); }
  document.addEventListener('toggle', function (e) {
    var d = e.target;
    if (!d.classList || !d.classList.contains('tb-menu') || !d.open) return;
    closeAll(d); place(d);
  }, true);
  document.addEventListener('click', function (e) {
    var m = e.target.closest && e.target.closest('details.tb-menu');
    if (!m) { closeAll(null); return; }
    if (e.target.closest('.tb-menu-panel button,.tb-menu-panel label')) m.open = false;
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeAll(null); });
  window.addEventListener('resize', function () { closeAll(null); });
}

// ── 連按三次 Esc 彩蛋（UX47）：保留吐槽，但有分析結果時先問要不要清除，不再直接清掉 ──
// opt：{ msg()：吐槽文字, hasData()：目前有沒有結果, clear()：清除函式, toast(text)：工具自己的提示, labels()：{q, yes, no} }
// Esc 也是收選單、關視窗的按鍵，容易連按；確認列開著時再按 Esc 只收起確認列（等於「保留」）
function tkEscEgg(opt) {
  if (typeof document === 'undefined' || !document.addEventListener) return;
  var n = 0, timer = null, hideTimer = null;
  function close() { var el = document.getElementById('tk-esc-confirm'); if (el) el.remove(); clearTimeout(hideTimer); }
  function ask() {
    close();
    var L = opt.labels(), el = document.createElement('div');
    el.id = 'tk-esc-confirm'; el.setAttribute('role', 'alertdialog'); el.setAttribute('aria-live', 'assertive');
    var m = document.createElement('div'); m.className = 'tk-esc-msg'; m.textContent = opt.msg(); el.appendChild(m);
    var q = document.createElement('div'); q.className = 'tk-esc-q'; q.textContent = L.q; el.appendChild(q);
    var row = document.createElement('div'); row.className = 'tk-esc-row';
    var yes = document.createElement('button'); yes.type = 'button'; yes.className = 'tk-esc-yes'; yes.textContent = L.yes;
    var no = document.createElement('button'); no.type = 'button'; no.className = 'tk-esc-no'; no.textContent = L.no;
    yes.addEventListener('click', function () { close(); opt.clear(); });
    no.addEventListener('click', close);
    row.appendChild(yes); row.appendChild(no); el.appendChild(row);
    document.body.appendChild(el);
    no.focus();
    hideTimer = setTimeout(close, 10000);
  }
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    if (document.getElementById('tk-esc-confirm')) { close(); n = 0; return; }
    clearTimeout(timer);
    n++;
    timer = setTimeout(function () { n = 0; }, 1500);
    if (n < 3) return;
    n = 0;
    if (opt.hasData()) ask(); else opt.toast(opt.msg());
  });
}

// ── 鍵盤可操作（UX47）：側欄 .nav-item、摘要 .sum-card、匯出 .export-card 原本是只能滑鼠點的 div ──
// 補上 tabindex／role=button；焦點在上面時按 Enter／空白鍵觸發 click。分析後才產生的元素以 MutationObserver 補
function tkKbdClickables() {
  if (typeof document === 'undefined' || !document.addEventListener || typeof MutationObserver === 'undefined') return;
  var SEL = '.nav-item[onclick],.sum-card[onclick],.export-card[onclick]';
  function mark() {
    document.querySelectorAll(SEL).forEach(function (el) {
      if (!el.hasAttribute('tabindex')) { el.setAttribute('tabindex', '0'); el.setAttribute('role', 'button'); }
    });
  }
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    var t = e.target;
    if (t && t.matches && t.matches(SEL)) { e.preventDefault(); t.click(); }
  });
  var pending = false;
  new MutationObserver(function () { if (pending) return; pending = true; setTimeout(function () { pending = false; mark(); }, 50); })
    .observe(document.body, { childList: true, subtree: true });
  mark();
}
if (typeof document !== 'undefined' && document.addEventListener) {
  if (document.body) tkKbdClickables(); else document.addEventListener('DOMContentLoaded', tkKbdClickables);
}

// ── 側欄 0 筆項目淡化（UX96）：.nav-item 內 .cnt 文字為 0 時加 nav-zero（樣式在 toolkit-common.css）──
// 沒有 .cnt 的項目（總覽、矩陣等）不受影響；計數由各頁多處更新，所以監看每個 .cnt 的文字變化
function tkNavZeroMark(root) {
  var r = root || document;
  r.querySelectorAll('.nav-item').forEach(function (n) {
    var c = n.querySelector('.cnt');
    n.classList.toggle('nav-zero', !!c && c.textContent.trim() === '0');
  });
}
function tkNavZero() {
  if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return;
  var cnts = document.querySelectorAll('.nav-item .cnt');
  if (!cnts.length) return;
  var mo = new MutationObserver(function () { tkNavZeroMark(); });
  cnts.forEach(function (c) { mo.observe(c, { childList: true, characterData: true, subtree: true }); });
  tkNavZeroMark();
}
if (typeof document !== 'undefined' && document.addEventListener) {
  if (document.body) tkNavZero(); else document.addEventListener('DOMContentLoaded', tkNavZero);
}

// ── 共用快捷鍵（XN217）：各頁呼叫 tkShortcuts({run, search, nav, extra, escClear}) ──
// Ctrl／⌘＋Enter 執行主要動作（任何位置；貼上框自己處理過〔defaultPrevented〕就不重複）；
// 「/」聚焦搜尋框、「?」開關說明、Alt＋1～9 切到第 n 個看得見的側欄項目，這三種在輸入框內不攔截。
// 文字不進各工具 LANG：依 <html lang> 取 zhTW／en／ja，彩蛋語言依 TK_LANG_FALLBACK
var TK_KEYS_TEXT = {
  zhTW: { title: '鍵盤快捷鍵', run: '執行主要動作（分析／產生）', search: '跳到搜尋框', nav: '切到左側選單第 1～9 項', help: '顯示／關閉這個說明', undo: '復原', redo: '重做', esc: '連按三次：清除結果（會先確認）', close: '關閉' },
  en: { title: 'Keyboard shortcuts', run: 'Run the main action (analyze / generate)', search: 'Jump to the search box', nav: 'Go to sidebar item 1–9', help: 'Show / hide this help', undo: 'Undo', redo: 'Redo', esc: 'Press three times: clear results (asks first)', close: 'Close' },
  ja: { title: 'キーボードショートカット', run: 'メイン操作を実行（解析／生成）', search: '検索ボックスへ移動', nav: 'サイドメニューの 1～9 番目へ移動', help: 'このヘルプを表示／閉じる', undo: '元に戻す', redo: 'やり直す', esc: '3 回押す：結果をクリア（確認あり）', close: '閉じる' }
};
function _tkKeysText() {
  var l = (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || '';
  var code = /^ja/i.test(l) ? 'ja' : /^zh/i.test(l) ? 'zhTW' : (TK_LANG_FALLBACK[l] || 'en');
  return TK_KEYS_TEXT[code] || TK_KEYS_TEXT.en;
}
// 純函式：依按鍵與頁面狀態回傳 'run'／'search'／'help'／'nav:N'／null
// ctx：{run, search, nav（目前是否可用）, editable（焦點在輸入框內）}
function tkShortcutAction(e, ctx) {
  if (!e || e.isComposing) return null;
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key === 'Enter') return ctx.run && !e.defaultPrevented ? 'run' : null;
  if (ctx.editable || e.ctrlKey || e.metaKey) return null;
  if (e.altKey) return !e.shiftKey && /^Digit[1-9]$/.test(e.code || '') && ctx.nav ? 'nav:' + e.code.slice(5) : null;
  if (e.key === '?') return 'help';
  if (e.key === '/') return ctx.search ? 'search' : null;
  return null;
}
function tkShortcuts(opt) {
  if (typeof document === 'undefined' || !document.addEventListener) return;
  opt = opt || {};
  var visible = function (el) { return !!(el && el.getClientRects && el.getClientRects().length); };
  var searchEl = function () {
    var l = opt.search || [];
    for (var i = 0; i < l.length; i++) { var el = document.querySelector(l[i]); if (visible(el) && !el.disabled) return el; }
    return null;
  };
  var navItems = function () { return opt.nav ? Array.prototype.filter.call(document.querySelectorAll(opt.nav), visible) : []; };
  var editable = function (t) { return !!(t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))); };
  function help() {
    var old = document.getElementById('tk-keys');
    if (old) { old.remove(); return; }
    var L = _tkKeysText(), rows = [], back = document.activeElement;
    if (opt.run) rows.push(['Ctrl / ⌘ + Enter', L.run]);
    if (searchEl()) rows.push(['/', L.search]);
    if (navItems().length) rows.push(['Alt + 1–9', L.nav]);
    (opt.extra || []).forEach(function (x) { rows.push([x[0], L[x[1]] || x[1]]); });
    if (opt.escClear) rows.push(['Esc ×3', L.esc]);
    rows.push(['?', L.help]);
    var wrap = document.createElement('div'); wrap.id = 'tk-keys';
    var box = document.createElement('div'); box.className = 'tk-keys-box';
    box.setAttribute('role', 'dialog'); box.setAttribute('aria-modal', 'true'); box.setAttribute('aria-label', L.title);
    var h = document.createElement('h3'); h.textContent = '⌨ ' + L.title; box.appendChild(h);
    var tbl = document.createElement('table');
    rows.forEach(function (r) {
      var tr = document.createElement('tr'), k = document.createElement('td'), d = document.createElement('td');
      var kb = document.createElement('kbd'); kb.textContent = r[0]; k.appendChild(kb); d.textContent = r[1];
      tr.appendChild(k); tr.appendChild(d); tbl.appendChild(tr);
    });
    box.appendChild(tbl);
    var btn = document.createElement('button'); btn.type = 'button'; btn.className = 'tk-keys-close'; btn.textContent = L.close; box.appendChild(btn);
    wrap.appendChild(box);
    var close = function () { wrap.remove(); if (back && back.focus) try { back.focus(); } catch (e) {} };
    btn.addEventListener('click', close);
    wrap.addEventListener('click', function (e) { if (e.target === wrap) close(); });
    // Esc 只關說明框，不往上傳到 document（不計入連按三次 Esc 清除結果）
    wrap.addEventListener('keydown', function (e) { if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); close(); } });
    document.body.appendChild(wrap);
    btn.focus();
  }
  document.addEventListener('keydown', function (e) {
    var a = tkShortcutAction(e, { run: !!opt.run, search: !!searchEl(), nav: navItems().length > 0, editable: editable(e.target) });
    if (!a) return;
    e.preventDefault();
    if (a === 'run') opt.run();
    else if (a === 'search') { var el = searchEl(); el.focus(); if (el.select) el.select(); }
    else if (a === 'help') help();
    else { var it = navItems()[+a.slice(4) - 1]; if (it) it.click(); }
  });
}

// ── 一次性交接 key（RV20）：6 頁原本各有一份相同的清單與掃描迴圈，新增交接 key 只改這裡 ──
// 開頁時 tkHandoffScan() 掃描全部 key：JSON 壞掉或過期的一律刪除（不論是不是本工具負責），回傳仍有效的 {key: data}；
// 各工具只取自己負責的再 removeItem。封鎖儲存區時 localStorage 存取會拋錯，回傳空物件
var TK_HANDOFF_TTL = { _netAnalyzer_pending: 10000, _netAnalyzer_rack: 30000, _netAnalyzer_san: 30000, _netAnalyzer_anonThenOpen: 30000, _netAnalyzer_anonResult: 30000, _netAnalyzer_swParsedModel: 30000, _netAnalyzer_fwParsedModel: 30000, _netAnalyzer_fwBlockDraft: 30000, _netAnalyzer_swParsedBatch: 30000, _netAnalyzer_design: 30000, _netAnalyzer_fwQuery: 30000, _netAnalyzer_swPortQuery: 30000, _netAnalyzer_swPortEvents: 30000, _netAnalyzer_fwWwanEvents: 30000, _netAnalyzer_intelFw: 30000, _netAnalyzer_fwRuleDraft: 30000, _netAnalyzer_route: 30000 };
function tkHandoffScan() {
  var out = Object.create(null);
  try {
    Object.keys(TK_HANDOFF_TTL).forEach(function (k) {
      var raw = localStorage.getItem(k);
      if (!raw) return;
      try {
        var d = JSON.parse(raw);
        if (!d || Date.now() - d.ts > TK_HANDOFF_TTL[k]) { localStorage.removeItem(k); return; }
        out[k] = d;
      } catch (e) { localStorage.removeItem(k); }
    });
  } catch (e) { /* 封鎖儲存區 */ }
  return out;
}

// ── 彩蛋提示與 Matrix 雨（RV20）：原本 6 頁各一份 showEggToast、4 頁各一份 startMatrixRain ──
// 彩蛋改由右下角羊駝呈現（XN49，alpaca-buddy.js）；羊駝夥伴沒載入時才用 .egg-toast 淡入淡出
function showEggToast(msg, duration) {
  if (window.AlpacaBuddy) return window.AlpacaBuddy.say(msg, duration);
  var t = document.createElement('div');
  t.className = 'egg-toast'; t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(function () { t.classList.add('show'); }, 20);
  setTimeout(function () { t.classList.remove('show'); setTimeout(function () { t.remove(); }, 400); }, duration || 3500);
}
// words：各工具自己的字詞清單（只差這個）
function tkMatrixRain(words) {
  // 減少動態（XN314）時不產生覆蓋層
  if (document.querySelector('.matrix-overlay') || (typeof window.tkReducedMotion === 'function' && window.tkReducedMotion())) return;
  var overlay = document.createElement('div');
  overlay.className = 'matrix-overlay';
  document.body.appendChild(overlay);
  var cols = Math.floor(window.innerWidth / 96) + 2;
  for (var i = 0; i < cols; i++) {
    var col = document.createElement('div');
    col.className = 'matrix-col';
    col.style.left = (i * 96) + 'px';
    col.style.animation = 'matrixDrop ' + (5 + Math.random() * 6) + 's linear forwards';
    col.style.animationDelay = (Math.random() * 2.5) + 's';
    var lines = 12 + Math.floor(Math.random() * 10);
    for (var j = 0; j < lines; j++) {
      var span = document.createElement('span');
      span.textContent = words[Math.floor(Math.random() * words.length)];
      var br = 0.25 + Math.random() * 0.75;
      span.style.color = j === lines - 1 ? '#ffffff' : 'rgba(0,200,240,' + br + ')';
      span.style.textShadow = j === lines - 1 ? '0 0 8px #00c8f0' : 'none';
      col.appendChild(span);
    }
    overlay.appendChild(col);
  }
  var close = function () { overlay.remove(); };
  overlay.addEventListener('click', close);
  setTimeout(close, 9000);
}

// ── 語言切換列（RV20）：防火牆、交換器分析、去識別化原本各寫一份相同的 HTML（3 個正式語言＋11 個解鎖後才顯示的
// 彩蛋語言按鈕＋10 個彩蛋圖示）。頁面放空的 <div class="lang-switcher"></div> 後緊接行內 tkFillLangSwitcher()，
// 後面載入的程式看到的 DOM 與原本寫死時相同。入口頁、產生器、log 的切換列寫法不同，不用這個
var TK_LANG_BTNS = [['zhTW', '繁中'], ['en', 'EN'], ['ja', '日本語'],
  ['tlh', "Qo'noS", 'lang-klingon'], ['pirate', '☠ Arr'], ['leet', '1337'], ['emoji', '🌈'], ['uwu', 'UwU'], ['bureau', '公文'],
  ['cat', 'nyaa'], ['bean', '🥕🫛🌽'], ['alpaca', '🦙咩'], ['yanse', '😮‍💨 算了'], ['wuxia', '武林']];
var TK_LANG_EGGS = [['pirate', '⚓'], ['leet', '💾'], ['emoji', '🌈'], ['uwu', '🐾'], ['bureau', '📋'], ['cat', '🐱'], ['bean', '🫛'], ['alpaca', '🦙'], ['yanse', '😮‍💨'], ['wuxia', '⚔️']];
function tkLangSwitcherHtml() {
  return TK_LANG_BTNS.map(function (b, i) {
    if (i < 3) return '<button class="lang-btn' + (i === 0 ? ' active' : '') + '" data-lang="' + b[0] + '" onclick="setLang(\'' + b[0] + '\')">' + b[1] + '</button>';
    return '<button class="lang-btn" id="' + (b[2] || 'lang-' + b[0]) + '" data-lang="' + b[0] + '" onclick="setLang(\'' + b[0] + '\')" style="display:none">' + b[1] + '</button>';
  }).join('') + TK_LANG_EGGS.map(function (e) { return '<span class="lang-egg" id="egg-' + e[0] + '">' + e[1] + '</span>'; }).join('');
}
function tkFillLangSwitcher() {
  var all = document.querySelectorAll('.lang-switcher'), el = all[all.length - 1];
  if (el && !el.children.length) el.innerHTML = tkLangSwitcherHtml();
}

// ── 檔案解壓與讀取（RV21，入口頁拖放與 log 工具上傳共用）───────────────────────────
// .gz：以瀏覽器內建 DecompressionStream 解壓；多個 gzip 成員串接時 Chromium 會拒絕，失敗時依成員檔頭（1f 8b 08）切開逐段解壓
// tkDecodeBytes：gzip 標記先解壓，否則依 BOM 判斷 UTF-16，其餘 UTF-8
// .zip：由檔尾 End of Central Directory 找中央目錄，只支援不壓縮與 deflate；加密、zip64、其他壓縮方式丟出 Error('zip…')，
// 資料夾與 macOS 的 __MACOSX／._ 附屬檔略過。回傳 [{name, bytes}]
async function tkGunzipText(buf) {
  const one = b => new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
  try { return await one(buf); } catch (e) {
    const parts = [];
    let start = 0;
    for (let i = 1; i + 2 < buf.length; i++) {
      if (buf[i] !== 0x1f || buf[i + 1] !== 0x8b || buf[i + 2] !== 0x08) continue;
      try { parts.push(await one(buf.subarray(start, i))); start = i; } catch (e2) { /* 不是成員邊界 */ }
    }
    if (!parts.length) throw e;
    parts.push(await one(buf.subarray(start)));
    return parts.join('');
  }
}
async function tkDecodeBytes(buf) {
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) return tkGunzipText(buf);
  // 依 BOM 判斷 UTF-16（與 FileReader.readAsText 相同行為），其餘 UTF-8
  const enc = buf[0] === 0xff && buf[1] === 0xfe ? 'utf-16le' : (buf[0] === 0xfe && buf[1] === 0xff ? 'utf-16be' : 'utf-8');
  return new TextDecoder(enc).decode(buf);
}
function tkIsZip(buf) { return buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04; }
async function tkReadZipEntries(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) { if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; } }
  if (eocd < 0) throw new Error('zipFormat');
  const count = dv.getUint16(eocd + 10, true), cdOff = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || cdOff === 0xffffffff) throw new Error('zip64');
  const out = [];
  let p = cdOff;
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || dv.getUint32(p, true) !== 0x02014b50) throw new Error('zipFormat');
    const flags = dv.getUint16(p + 8, true), method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true);
    const nlen = dv.getUint16(p + 28, true), elen = dv.getUint16(p + 30, true), clen = dv.getUint16(p + 32, true), loff = dv.getUint32(p + 42, true);
    const name = new TextDecoder('utf-8').decode(buf.subarray(p + 46, p + 46 + nlen));
    p += 46 + nlen + elen + clen;
    if (name.endsWith('/') || /(^|\/)__MACOSX\//.test(name) || /(^|\/)\._/.test(name)) continue;
    if (flags & 1) throw new Error('zipEncrypted');
    if (csize === 0xffffffff || loff === 0xffffffff) throw new Error('zip64');
    const start = loff + 30 + dv.getUint16(loff + 26, true) + dv.getUint16(loff + 28, true);
    const data = buf.subarray(start, start + csize);
    let bytes;
    if (method === 0) bytes = data;
    else if (method === 8) bytes = new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer());
    else throw new Error('zipMethod');
    out.push({ name, bytes });
  }
  return out;
}

// CSV 儲存格（RV21，log／交換器／產生器／防火牆共用）：null→''、=+-@ 與 Tab／CR 開頭加單引號防公式注入，雙引號跳脫並加引號
function tkCsvCell(v) {
  var s = String(v == null ? '' : v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
// 以鍵比對新舊清單（RV21，交換器／防火牆／log 的差異比對共用）：added 依新清單、removed 與 changed 依舊清單順序；
// eq 為欄位相等判斷，預設 String(a ?? '') === String(b ?? '')
function tkDiffByKey(oldArr, newArr, keyFn, fields, eq) {
  var same = eq || function (a, b) { return String(a == null ? '' : a) === String(b == null ? '' : b); };
  var oldMap = new Map((oldArr || []).map(function (o) { return [keyFn(o), o]; }));
  var newMap = new Map((newArr || []).map(function (n) { return [keyFn(n), n]; }));
  var added = [], removed = [], changed = [];
  newMap.forEach(function (n, k) { if (!oldMap.has(k)) added.push(n); });
  oldMap.forEach(function (o, k) {
    if (!newMap.has(k)) { removed.push(o); return; }
    var n = newMap.get(k);
    var diffFields = (fields || []).filter(function (f) { return !same(o[f], n[f]); });
    if (diffFields.length) changed.push({ key: k, old: o, new: n, diffFields: diffFields });
  });
  return { added: added, removed: removed, changed: changed };
}

// 頂端 🌙 主題、🧭 切換工具按鈕的提示（UX51）：6 頁共用，依語言設定 title 與 aria-label；
// 由 toolkit-version.js renderToolkitVersion()（各頁 setLang 與初次繪製都會呼叫）帶入目前語言
var TK_CHROME_TITLES = {
  zhTW: { theme: '切換明/暗模式', tools: '切換工具' },
  en: { theme: 'Toggle light/dark theme', tools: 'Switch tool' },
  ja: { theme: 'ライト／ダークテーマ切替', tools: 'ツールを切り替え' }
};
function tkChromeTitles(lang) {
  if (typeof document === 'undefined' || !document.getElementById) return;
  var L = TK_CHROME_TITLES[lang] || TK_CHROME_TITLES[TK_LANG_FALLBACK[lang]] || TK_CHROME_TITLES.zhTW;
  [['theme-btn', L.theme], ['tools-nav-btn', L.tools]].forEach(function (x) {
    var el = document.getElementById(x[0]);
    if (el && el.setAttribute) { el.title = x[1]; el.setAttribute('aria-label', x[1]); }
  });
}

// 延後載入的模組（RV22）：同一路徑只載入一次，回傳 Promise；失敗時下次可再試。
// 單檔版由 public build-standalone.ps1 依 tkLoadScript('…') 的路徑把該檔內嵌在 </body> 前，呼叫端先檢查全域名稱是否已定義
var TK_LAZY = Object.create(null);
function tkLoadScript(src) {
  if (TK_LAZY[src]) return TK_LAZY[src];
  TK_LAZY[src] = new Promise(function (resolve, reject) {
    var s = document.createElement('script');
    s.src = src;
    s.onload = function () { resolve(); };
    s.onerror = function () { delete TK_LAZY[src]; reject(new Error('load failed: ' + src)); };
    document.head.appendChild(s);
  });
  return TK_LAZY[src];
}

// 型號名稱依介面語言顯示（UX55）：型號資料的名稱常附中文說明（「含選購 … 上行模組」等）。
// <html lang> 為 zh 開頭時原樣；其他語言反覆移除含中日文字的括號說明，再移除殘留的中文詞。資料本身不改，比對仍用原名稱
function tkModelLabel(label) {
  var s = String(label == null ? '' : label);
  var lang = (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || '';
  if (/^zh/i.test(lang) || !/[一-鿿]/.test(s)) return s;
  var prev;
  do { prev = s; s = s.replace(/\s*[（(][^()（）]*[一-鿿][^()（）]*[)）]/g, ''); } while (s !== prev);
  return s.replace(/\s*[一-鿿]+/g, '').replace(/\s{2,}/g, ' ').trim() || String(label);
}

// ── 型號選單（UX79）─────────────────────────────────────────
// 防火牆型號埠數摘要：資料埠依速度與介質分組（管理埠、HA 埠不算），例「8×1G + 2×10G SFP」
// 一筆埠資料代表的埠數：交換器型號資料有 {prefix,from,to} 連號寫法
function tkPortCount(p) { return p && p.from != null && p.to != null ? Math.max(0, (+p.to) - (+p.from) + 1) : 1; }
function tkPortSummary(ports) {
  var order = [], cnt = Object.create(null);
  (ports || []).forEach(function (p) {
    if (!p || p.mgmt || p.ha) return;
    var k = (p.speed || '?') + (p.media === 'sfp' ? ' SFP' : '');
    if (!(k in cnt)) { cnt[k] = 0; order.push(k); }
    cnt[k] += tkPortCount(p);
  });
  return order.map(function (k) { return cnt[k] + '×' + k; }).join(' + ');
}
function tkFwModelLabel(m) {
  var s = tkPortSummary(m && m.ports);
  return String((m && (m.label || m.id)) || '') + (s ? tkParen(s) : '');
}
// 長選單篩選：在 select 前加輸入框，只留標籤或值含輸入文字的選項（不分大小寫、忽略空白與 -_）；
// 選項少於 minOptions、select 隱藏時輸入框一起隱藏；選單重繪時清掉篩選文字；Enter 選第一個相符的選項
var TK_FILTER_TEXT = { zhTW: '篩選型號…', en: 'Filter models…', ja: '型番で絞り込み…' };
function tkSelectFilter(sel, minOptions) {
  if (!sel || sel._tkFilter || typeof MutationObserver === 'undefined') return null;
  var inp = document.createElement('input');
  inp.type = 'search'; inp.className = 'tk-sel-filter'; inp.autocomplete = 'off';
  sel._tkFilter = inp;
  var norm = function (v) { return String(v || '').toLowerCase().replace(/[\s\-_]/g, ''); };
  var ph = function () {
    var l = (document.documentElement && document.documentElement.lang) || '';
    var t = /^ja/i.test(l) ? TK_FILTER_TEXT.ja : /^zh/i.test(l) ? TK_FILTER_TEXT.zhTW : TK_FILTER_TEXT.en;
    inp.placeholder = t; inp.setAttribute('aria-label', t); inp.title = t;
  };
  var apply = function () {
    var q = norm(inp.value);
    Array.prototype.forEach.call(sel.options, function (o) {
      o.hidden = !!q && !!o.value && norm(o.text).indexOf(q) < 0 && norm(o.value).indexOf(q) < 0 && !o.selected;
    });
    inp.hidden = sel.hidden || sel.style.display === 'none' || sel.options.length < (minOptions || 15);
    inp.disabled = sel.disabled;
  };
  inp.addEventListener('input', apply);
  inp.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    var q = norm(inp.value);
    var hit = Array.prototype.find.call(sel.options, function (o) { return o.value && (norm(o.text).indexOf(q) >= 0 || norm(o.value).indexOf(q) >= 0); });
    if (hit && sel.value !== hit.value) { sel.value = hit.value; sel.dispatchEvent(new Event('change', { bubbles: true })); }
  });
  // 選項重繪（換廠牌、選定型號後重新產生選單）時清掉篩選文字，避免新清單全被藏起來
  new MutationObserver(function (ms) { if (ms.some(function (m) { return m.type === 'childList'; })) inp.value = ''; apply(); })
    .observe(sel, { childList: true, attributes: true, attributeFilter: ['style', 'hidden', 'disabled'] });
  new MutationObserver(ph).observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  sel.parentNode.insertBefore(inp, sel);
  // 選單包在 <label> 裡時，插在前面的篩選框會變成標籤的第一個欄位而搶走標籤（R14 B1），改以 for 明確指向選單
  var lb = inp.closest && inp.closest('label');
  if (lb && !lb.htmlFor) { if (!sel.id) sel.id = 'tk-sel-' + Math.random().toString(36).slice(2, 8); lb.htmlFor = sel.id; }
  ph(); apply();
  return inp;
}

// 型號並排比較（XN272）：tkModelStats 算資料／管理／HA 埠數與速率摘要，tkModelCompareRows 產生比較列（純函式）；
// tkModelCompare(sel, resolve, willReset) 在型號選單後加「⇄ 比較」，選第二個型號並排顯示差異，可改用該型號（觸發 change）；
// willReset() 回傳 true 時在改用按鈕旁提醒會清掉目前的介面設定（UX81）
var TK_CMP_TEXT = {
  zhTW: { btn: '⇄ 比較', title: '和其他型號比較', pick: '比較對象', none: '—', data: '資料埠', speeds: '速率組成', fiber: '光纖埠', mgmt: '管理埠', ha: 'HA 埠', poe: 'PoE', yes: '有', no: '無', unk: '未知', use: '改用這個型號', close: '收起', overwrite: '改用後會依新型號重建介面表，目前的介面設定會被清除', misfit: '目前介面不在此型號' },
  en: { btn: '⇄ Compare', title: 'Compare with another model', pick: 'Compare with', none: '—', data: 'Data ports', speeds: 'Port mix', fiber: 'Fiber ports', mgmt: 'Mgmt ports', ha: 'HA ports', poe: 'PoE', yes: 'Yes', no: 'No', unk: 'Unknown', use: 'Use this model', close: 'Close', overwrite: 'Switching rebuilds the interface table from the new model; current interface settings will be cleared', misfit: 'Current ports not on this model' },
  ja: { btn: '⇄ 比較', title: '他の型番と比較', pick: '比較対象', none: '—', data: 'データポート', speeds: 'ポート構成', fiber: '光ファイバーポート', mgmt: '管理ポート', ha: 'HA ポート', poe: 'PoE', yes: 'あり', no: 'なし', unk: '不明', use: 'この型番を使う', close: '閉じる', overwrite: '切り替えると新しい型番でインターフェース表を作り直し、現在のインターフェース設定は消去されます', misfit: 'この型番にない使用中ポート' }
};
function tkCmpText() {
  var l = (document.documentElement && document.documentElement.lang) || '';
  return /^ja/i.test(l) ? TK_CMP_TEXT.ja : /^zh/i.test(l) ? TK_CMP_TEXT.zhTW : TK_CMP_TEXT.en;
}
// ── 從型號名稱辨識光纖埠（UX94／XN305）：解析「N×速率G 媒介」「N×媒介 速率G」與 HPE／Aruba 的「4SFP+」黏寫。
// tkSfpForms 回傳 [{bps, form}]（form 為 SFP+、QSFP28…，依速率排序）；同一速率另有非 SFP 片段（10GBASE-T、沒寫媒介的 N×1G）時不列，看不出來就不臆測
var TK_SFP_FORM_BPS = { 'SFP': 1e9, 'SFP+': 1e10, 'SFP28': 2.5e10, 'SFP56': 5e10, 'QSFP+': 4e10, 'QSFP28': 1e11, 'QSFP56': 2e11, 'QSFP112': 4e11, 'QSFP-DD': 4e11, 'OSFP': 4e11 };
var TK_SFP_FORM_SRC = '(QSFP-DD|Q?SFP(?:\\+|28|56|112)?|OSFP)';
function tkSfpForms(label) {
  var s = String(label == null ? '' : label), sfp = Object.create(null), other = Object.create(null), m;
  var norm = function (x) { return String(x).toUpperCase(); };
  var add = function (bps, form) { if (bps && !sfp[bps]) sfp[bps] = form; };
  var reA = new RegExp('(\\d+)\\s*[×x]\\s*(\\d+(?:\\.\\d+)?)G(?:\\s*' + TK_SFP_FORM_SRC + '(?![\\w+]))?', 'gi');
  while ((m = reA.exec(s))) { if (m[3]) add(+m[2] * 1e9, norm(m[3])); else other[+m[2] * 1e9] = 1; }
  var reB = new RegExp('(\\d+)\\s*[×x]\\s*' + TK_SFP_FORM_SRC + '(?![\\w+])(?:\\s*(?:\\d+G\\/)*(\\d+)G\\b)?', 'gi');
  while ((m = reB.exec(s))) add(m[3] ? +m[3] * 1e9 : TK_SFP_FORM_BPS[norm(m[2])], norm(m[2]));
  var reC = new RegExp('(?:^|[\\s\\-(])\\d+' + TK_SFP_FORM_SRC + '(?![\\w+])', 'gi');
  while ((m = reC.exec(s))) add(TK_SFP_FORM_BPS[norm(m[1])], norm(m[1]));
  return Object.keys(sfp).map(Number).filter(function (b) { return !other[b]; }).sort(function (x, y) { return x - y; }).map(function (b) { return { bps: b, form: sfp[b] }; });
}
function tkSfpSpeeds(label) { return tkSfpForms(label).map(function (x) { return x.bps; }); }
// 速率字串（1G、2.5G、100M）→ bps；看不懂回 null
function tkSpeedBps(s) { var m = String(s == null ? '' : s).match(/^(\d+(?:\.\d+)?)\s*([MGT])/i); return m ? +m[1] * { m: 1e6, g: 1e9, t: 1e12 }[m[2].toLowerCase()] : null; }
// 型號的光纖資料埠（XN308）：埠資料帶 media 時（防火牆型號）以 media==='sfp' 計，否則以型號名稱看得出的光纖速率計；都看不出回 null
function tkFiberSummary(m) {
  var ports = ((m && m.ports) || []).filter(function (p) { return p && !p.mgmt && !p.ha; });
  var hasMedia = ports.some(function (p) { return p.media; }), speeds = hasMedia ? null : tkSfpSpeeds(m && m.label);
  if (!hasMedia && !speeds.length) return null;
  var fiber = ports.filter(function (p) { return hasMedia ? p.media === 'sfp' : speeds.indexOf(tkSpeedBps(p.speed)) >= 0; });
  if (!fiber.length) return '0';
  var order = [], cnt = Object.create(null);
  fiber.forEach(function (p) { var k = p.speed || '?'; if (!(k in cnt)) { cnt[k] = 0; order.push(k); } cnt[k] += tkPortCount(p); });
  return order.map(function (k) { return cnt[k] + '×' + k; }).join(' + ');
}
function tkModelStats(m) {
  var st = { data: 0, mgmt: 0, ha: 0, summary: tkPortSummary(m && m.ports), poe: m && typeof m.poe === 'boolean' ? m.poe : null, fiber: tkFiberSummary(m) };
  ((m && m.ports) || []).forEach(function (p) { var n = tkPortCount(p); if (p.mgmt) st.mgmt += n; else if (p.ha) st.ha += n; else st.data += n; });
  return st;
}
function tkModelCompareRows(a, b, T) {
  T = T || TK_CMP_TEXT.en;
  var A = tkModelStats(a), B = tkModelStats(b);
  var yn = function (v) { return v === true ? T.yes : v === false ? T.no : T.unk; };
  var fb = function (v) { return v == null ? T.unk : v; };
  var rows = [[T.data, A.data, B.data], [T.speeds, A.summary || '-', B.summary || '-'], [T.fiber, fb(A.fiber), fb(B.fiber)], [T.mgmt, A.mgmt, B.mgmt], [T.ha, A.ha, B.ha]];
  if (A.poe !== null || B.poe !== null) rows.push([T.poe, yn(A.poe), yn(B.poe)]);
  return rows.map(function (r) { return { label: r[0], a: String(r[1]), b: String(r[2]), diff: String(r[1]) !== String(r[2]) }; });
}
// 目前使用的埠有幾個不在某型號（XN274）：used 為埠名陣列，has(name) 判斷型號有沒有這個埠；回傳 {n, sample（前 3 個）}
function tkMisfitPorts(used, has) {
  var seen = Object.create(null), bad = [];
  (used || []).forEach(function (p) { p = String(p || '').trim(); if (!p || seen[p]) return; seen[p] = 1; if (!has(p)) bad.push(p); });
  return { n: bad.length, sample: bad.slice(0, 3) };
}
// 清單與括號依介面語言（UX82）：中文、日文用「、」「（）」，其餘用 ", " 與 " ()"；
// 依各工具 setLang 設定的 <html lang> 判斷，沒有 document（Node 測試）時沿用中文標點
function tkCjkUi() {
  const l = typeof document !== 'undefined' && document.documentElement ? document.documentElement.lang : '';
  return typeof l !== 'string' || !l || /^(zh|ja)/i.test(l);   // 測試用假 DOM 的 lang 不是字串，視同中文
}
function tkSep() { return tkCjkUi() ? '、' : ', '; }
function tkJoin(arr) { return (arr || []).join(tkSep()); }
function tkParen(s) { return tkCjkUi() ? '（' + s + '）' : ' (' + s + ')'; }
// 標籤與內容之間的冒號（UX92）：中日文全形「：」，其他「: 」
function tkColon() { return tkCjkUi() ? '：' : ': '; }
function tkMisfitText(r) { return r.n ? r.n + tkParen(tkJoin(r.sample) + (r.n > r.sample.length ? '…' : '')) : '0'; }
// extra(aValue, bValue, T)（XN274）：頁面另外提供的比較列 [{label,a,b,diff}]，接在型號規格之後
function tkModelCompare(sel, resolve, willReset, extra) {
  if (!sel || sel._tkCompare || typeof MutationObserver === 'undefined') return null;
  var host = sel.closest('label') || sel;
  var btn = document.createElement('button');
  btn.type = 'button'; btn.className = 'tk-cmp-btn';
  var box = document.createElement('div');
  box.className = 'tk-cmp'; box.hidden = true;
  sel._tkCompare = box;
  var other = '';
  var e = function (v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var opts = function () { return Array.prototype.filter.call(sel.options, function (o) { return o.value; }); };
  var render = function () {
    var T = tkCmpText();
    btn.textContent = T.btn; btn.title = T.title;
    btn.hidden = sel.hidden || sel.style.display === 'none' || sel.disabled || !sel.value || opts().length < 2;
    if (btn.hidden) box.hidden = true;
    btn.setAttribute('aria-expanded', box.hidden ? 'false' : 'true');
    if (box.hidden) return;
    var list = opts().filter(function (o) { return o.value !== sel.value; });
    if (!list.some(function (o) { return o.value === other; })) other = '';
    var a = resolve(sel.value), b = other ? resolve(other) : null;
    var html = '<div class="tk-cmp-head"><label>' + e(T.pick) + ' <select data-tk-cmp-pick><option value="">' + e(T.none) + '</option>' +
      list.map(function (o) { return '<option value="' + e(o.value) + '"' + (o.value === other ? ' selected' : '') + '>' + e(o.text) + '</option>'; }).join('') +
      '</select></label><button type="button" class="tk-cmp-close" data-tk-cmp-close>' + e(T.close) + '</button></div>';
    if (a && b) {
      html += '<table class="tk-cmp-tbl"><thead><tr><th></th><th>' + e(sel.options[sel.selectedIndex].text) + '</th><th>' + e((list.find(function (o) { return o.value === other; }) || {}).text) + '</th></tr></thead><tbody>' +
        tkModelCompareRows(a, b, T).concat(typeof extra === 'function' ? (extra(sel.value, other, T) || []) : []).map(function (r) { return '<tr' + (r.diff ? ' class="tk-cmp-diff"' : '') + '><th>' + e(r.label) + '</th><td>' + e(r.a) + '</td><td>' + e(r.b) + '</td></tr>'; }).join('') +
        '</tbody></table><button type="button" class="tk-cmp-use" data-tk-cmp-use>' + e(T.use) + '</button>' +
        (typeof willReset === 'function' && willReset() ? '<span class="tk-cmp-warn" data-tk-cmp-warn>⚠ ' + e(T.overwrite) + '</span>' : '');
    }
    box.innerHTML = html;
  };
  btn.addEventListener('click', function () { box.hidden = !box.hidden; render(); if (!box.hidden) { var s = box.querySelector('select'); if (s) s.focus(); } });
  box.addEventListener('change', function (ev) { if (ev.target.hasAttribute('data-tk-cmp-pick')) { other = ev.target.value; render(); var s = box.querySelector('select'); if (s) s.focus(); } });
  box.addEventListener('click', function (ev) {
    if (ev.target.closest('[data-tk-cmp-close]')) { box.hidden = true; render(); btn.focus(); }
    else if (ev.target.closest('[data-tk-cmp-use]') && other) {
      var v = other; other = sel.value;   // 改用後原型號變成比較對象，可再切回
      sel.value = v; sel.dispatchEvent(new Event('change', { bubbles: true }));
      render();
    }
  });
  sel.addEventListener('change', render);
  new MutationObserver(render).observe(sel, { childList: true, attributes: true, attributeFilter: ['style', 'hidden', 'disabled'] });
  new MutationObserver(render).observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  host.parentNode.insertBefore(btn, host.nextSibling);
  btn.parentNode.appendChild(box);   // 放在同一列最後，不把列內其他欄位擠開
  box._tkRender = render;   // 頁面狀態改變（如勾選保留介面表）時可重算提醒
  render();
  return box;
}

// ── 列印頁首（XN320）：列印時在頁面最前面加一行「工具（分頁標題）· 來源 · 列印時間」，紙本看得出內容出處 ──
// 各頁以 tkPrintHead(fn) 登記取得來源名稱（檔名或主機名稱）的函式；沒登記時只印標題與時間。
// 文字不進各工具 LANG，依 <html lang> 取 zhTW／en／ja；螢幕上隱藏（toolkit-common.css）
var TK_PRINT_TEXT = { zhTW: { src: '來源', at: '列印時間' }, en: { src: 'Source', at: 'Printed' }, ja: { src: 'ソース', at: '印刷日時' } };
var _tkPrintSrc = null;
// 日期時間一律 24 小時制（UX102，網管看 log 習慣）；hourCycle h23 避免午夜顯示成 24:00。
// sec 為真時含秒；short 為真時只有月日時分（時間分布圖刻度）；lang 給匯出報表指定語言用（預設目前介面語言）
function tkDateTime(d, sec, short, lang) {
  const o = { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
  if (!short) o.year = 'numeric';
  if (sec) o.second = '2-digit';
  return new Date(d).toLocaleString(tkLocale(lang), o);
}
function tkPrintHeadText(src, now) {
  var l = (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || '';
  var T = TK_PRINT_TEXT[/^ja/i.test(l) ? 'ja' : /^zh/i.test(l) ? 'zhTW' : 'en'];
  var title = (typeof document !== 'undefined' && document.title) || '';
  var parts = [title.replace(/^\s*🦙\s*/, '')];
  if (src) parts.push(T.src + tkColon() + src);
  parts.push(T.at + tkColon() + tkDateTime(now || new Date()));
  return parts.filter(Boolean).join(' · ');
}
function tkPrintHeadUpdate() {
  if (typeof document === 'undefined' || !document.body) return null;
  var el = document.getElementById('tk-print-head');
  if (!el) { el = document.createElement('div'); el.id = 'tk-print-head'; el.setAttribute('aria-hidden', 'true'); document.body.insertBefore(el, document.body.firstChild); }
  var src = '';
  try { src = _tkPrintSrc ? String(_tkPrintSrc() || '').slice(0, 200) : ''; } catch (e) { src = ''; }
  el.textContent = tkPrintHeadText(src);
  return el;
}
function tkPrintHead(getSrc) {
  if (typeof getSrc === 'function') _tkPrintSrc = getSrc;
  if (typeof window === 'undefined' || window._tkPrintHeadOn) return;
  window._tkPrintHeadOn = true;
  window.addEventListener('beforeprint', tkPrintHeadUpdate);
  if (window.matchMedia) { var mq = window.matchMedia('print'); var h = function (e) { if (e.matches) tkPrintHeadUpdate(); }; if (mq.addEventListener) mq.addEventListener('change', h); else if (mq.addListener) mq.addListener(h); }
}
if (typeof window !== 'undefined' && typeof document !== 'undefined') tkPrintHead();

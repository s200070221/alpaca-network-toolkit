// switch-analyzer-ui.js — 語言初始化、交接、送到其他工具、導覽與提示列、搜尋與彩蛋（RV18-3 由 app.js 依原順序切出）
(function(){
  // Sidebar collapse persistence
  try{
    if(localStorage.getItem('cw_sb')==='1'){
      sbMini=true;
      document.getElementById('sidebar').classList.add('sb-mini');
      const btn=document.getElementById('sb-toggle');
      if(btn){btn.textContent='›';btn.title=tr('sb.expand');}
    }
  }catch(e){}

  // Drag-drop on upload card
  const dz=document.getElementById('drop-zone');
  if(dz){
    dz.addEventListener('dragover',e=>{e.preventDefault();dz.classList.add('drag-over');});
    dz.addEventListener('dragleave',()=>dz.classList.remove('drag-over'));
    dz.addEventListener('drop',e=>{
      e.preventDefault();dz.classList.remove('drag-over');
      const f=e.dataTransfer.files[0];if(f)readFile(f);
    });
  }

  // Easter egg: logo click counter
  const logoBtn=document.getElementById('logo-btn');
  if(logoBtn){
    let clicks=0,timer=null,rainActive=false,alphaClicks=0,alphaTimer=null;
    logoBtn.addEventListener('click',()=>{
      if(rainActive){
        alphaClicks++;clearTimeout(alphaTimer);
        alphaTimer=setTimeout(()=>alphaClicks=0,1500);
        if(alphaClicks>=3){startRain(true);alphaClicks=0;}
        return;
      }
      clicks++;clearTimeout(timer);
      timer=setTimeout(()=>clicks=0,1500);
      if(clicks>=5){clicks=0;rainActive=true;startRain(false);setTimeout(()=>rainActive=false,5000);}
    });
  }
})();

// 彩蛋：搜尋框輸入 ollama / alpaca
(function(){
  const inp = document.getElementById('search-inp');
  if(!inp) return;
  inp.addEventListener('input', function() {
    const q = this.value.toLowerCase();
    if(q === 'ollama' || q === 'alpaca') showEggToast(tr('egg.ollama'));
  });
})();

setLang(loadLangPref());
autoLabelControls();
_initParseCoverageMatrix();

// 2026-09 資安審查修復：JSON 解析失敗／已過期的 key 一律清除（不論是否為本工具負責消費），讓
// 任一工具頁面被開啟都能順手清掉整個交接命名空間裡的殘留，縮小放棄交接流程後明碼機敏內容殘留的
// 曝險窗口；本工具除了 hub 直接轉送的 `_netAnalyzer_pending` 外，也負責消費 config_anonymizer
// 匿名化完成後轉送的獨立 key `_netAnalyzer_anonResult`（原本兩者共用 `_netAnalyzer_pending`，
// 有搶寫/誤讀風險，已拆開）。
(function(){
  // 去識別化結構自檢用的隱藏頁面（?structcheck=1）不碰交接 key，避免搶走使用者另一個分頁要接收的內容
  if (/[?&]structcheck=1(?:&|$)/.test(location.search)) return;
  // 交接 key 清單與過期清理在共用 toolkit-common.js（RV20）
  var parsed = tkHandoffScan();
  // 本工具不消費 `_netAnalyzer_swParsedModel`（那是本工具自己送給 switch_config_generator 的
  // 結構化交接 key），若使用者剛好把這個分頁重新整理，僅需清掉過期值，不需讀取
  // log → 交換器介面對照（YH）：查詢先暫存在記憶體，載入設定後顯示該埠資料
  var pq = parsed['_netAnalyzer_swPortQuery'];
  if (pq) { localStorage.removeItem('_netAnalyzer_swPortQuery'); window._swSetPendingPortQuery(pq); }
  // log → 接線拓樸（XN227）：批次埠事件只存記憶體，標在資產清冊的接線拓樸卡片
  var pe = parsed['_netAnalyzer_swPortEvents'];
  if (pe) { localStorage.removeItem('_netAnalyzer_swPortEvents'); if (window.SwCabling) window.SwCabling.setPortEvents(pe.items); }
  var d = parsed['_netAnalyzer_pending'] || parsed['_netAnalyzer_anonResult'];
  if (!d) return;
  localStorage.removeItem(parsed['_netAnalyzer_pending'] ? '_netAnalyzer_pending' : '_netAnalyzer_anonResult');
  var pa = document.getElementById('paste-area');
  if (pa) pa.value = d.text;
  var chip = document.getElementById('file-chip');
  var fname = document.getElementById('fname');
  if (chip) chip.style.display = '';
  if (fname) fname.textContent = d.name;
  // 等全部 script 載入完再分析：本段在 app.js 中段執行，後面才宣告的 let／const（exText、vulnAuditVer 等）
  // 此時還在暫時性死區，直接呼叫會拋錯，hub 與去識別化交接來的設定檔就不會被分析（UX42）
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', doAnalyze, { once: true });
  else setTimeout(doAnalyze, 0);
})();

// 去識別化結構保持度自檢（2026-10-02，第九輪發想 YD）：config_anonymizer 以隱藏 iframe
// （?structcheck=1）開啟本頁，postMessage 送來原始檔與去識別化結果，這裡各解析一次、只回傳數量
// （不回傳內容）。用 postMessage 而非直接呼叫 iframe 內函式，離線 file:// 開啟時也能運作。
if (/[?&]structcheck=1(?:&|$)/.test(location.search) && window.parent !== window) {
  window.addEventListener('message', function(e){
    if (e.source !== window.parent || !e.data || e.data.type !== '_naStructCheck') return;
    var len = function(v){ return Array.isArray(v) ? v.length : (v && typeof v === 'object' ? Object.keys(v).length : 0); };
    var results = (e.data.texts || []).map(function(t){
      try {
        var p = parseAny(String(t || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n'));
        var counts = {};
        ['vlans','interfaces','routes','users','acls','lacp','vrrp','dhcp'].forEach(function(k){ counts[k] = len(p[k]); });
        // 第十輪 ZO：另回傳分析結論（健康度分數與等級、命中的稽核項目及數量），比對去識別化是否改變結論
        var h = computeSwitchHealth(p, { skipVuln: true }), audit = {};
        analyzeSwitchAudit(p).filter(function(f){ return f.value > 0; }).forEach(function(f){ audit[f.id] = { v: f.value, label: f.check }; });
        return { vendor: p.vendor || '', counts: counts, health: { score: h.score, grade: h.grade }, audit: audit };
      } catch (err) { return { error: String(err && err.message || err) }; }
    });
    window.parent.postMessage({ type: '_naStructResult', id: e.data.id, tool: 'switch', results: results }, '*');
  });
  // 產生器跨廠牌轉換的讀回驗證（XN43）：送來產生結果，回傳 VLAN 編號與介面名稱／模式（比對用）及健康度與稽核結論，
  // 不回傳設定原文；介面名稱屬設定內容，http(s) 下只送給同源父頁，file:// 的 origin 不透明（Chrome 回報 'file://' 或 'null'）只能用 '*'
  window.addEventListener('message', function(e){
    if (e.source !== window.parent || !e.data || e.data.type !== '_naSwReadback') return;
    var res;
    try {
      var p = parseAny(String(e.data.text || '').replace(/^﻿/, '').replace(/\r\n/g, '\n'));
      // 稽核（XN45 轉換前後比對）：evaluated 為該廠牌評估過的項目 id（不評估的不出現），audit 只放數值大於 0 的項目
      var h = computeSwitchHealth(p, { skipVuln: true }), audit = {}, all = analyzeSwitchAudit(p);
      all.filter(function(f){ return f.value > 0; }).forEach(function(f){ audit[f.id] = { v: f.value, label: f.check, risk: f.risk }; });
      res = { vendor: p.vendor || '', evaluated: all.map(function(f){ return f.id; }),
        vlans: (p.vlans || []).map(function(v){ return { id: String(v.id) }; }),
        interfaces: (p.interfaces || []).map(function(i){ return { name: String(i.name || ''), mode: i.mode || '' }; }),
        health: { score: h.score, grade: h.grade }, audit: audit };
    } catch (err) { res = { error: String(err && err.message || err) }; }
    res.type = '_naSwReadbackResult'; res.id = e.data.id;
    window.parent.postMessage(res, (location.protocol === 'file:' || location.origin === 'null') ? '*' : location.origin);
  });
  // 產生器貼上匯入（UX45）：送來設定原文，回傳完整解析結果（與 _netAnalyzer_swParsedModel 交接相同的 parsed），
  // 產生器以 applyParsedConfigToForm() 回填；內容是設定本身，http(s) 下只送給同源父頁，file:// 只能用 '*'
  window.addEventListener('message', function(e){
    if (e.source !== window.parent || !e.data || e.data.type !== '_naSwParse') return;
    var res;
    try { res = { parsed: JSON.parse(JSON.stringify(parseAny(String(e.data.text || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')))) }; }
    catch (err) { res = { error: String(err && err.message || err) }; }
    res.type = '_naSwParseResult'; res.id = e.data.id;
    window.parent.postMessage(res, (location.protocol === 'file:' || location.origin === 'null') ? '*' : location.origin);
  });
  window.parent.postMessage({ type: '_naStructReady' }, '*');
}

// Phase 4 第 16 項：傳送已解析好的 parsed 物件給 switch_config_generator，讓對方直接呼叫
// applyParsedConfigToForm() 回填表單，不需要重新解析原始文字（那條路只能靠對方內建的
// BasicParser，僅涵蓋 4 廠牌 VLAN/Interface access/trunk）。寫入/彈窗攔截偵測比照既有
// config_anonymizer 的 `_sendToAnalysisTool()`／network_analyzer 的 `_dispatchWithPending()`
// 同款寫法
// convert：跨廠牌轉換（XN39），產生器匯入後直接展開「跨廠牌轉換」卡片
function _sendToGenerator(focusFindingId, convert){
  if(!parsed)return;
  let wrote=false;
  try{
    localStorage.setItem('_netAnalyzer_swParsedModel', JSON.stringify({
      name: (document.getElementById('fname')||{}).textContent||'', vendor: parsed.vendor, parsed: parsed, ts: Date.now(),
      focusFindingId: focusFindingId||null, convert: !!convert,
    }));
    wrote=true;
  }catch(e){ alert(tr('err.send_fail')); }
  const w=window.open('switch-config-generator.html','_blank');
  if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_swParsedModel'); alert(tr('err.send_popup_blocked')); }
}

// VLAN 送到防火牆設定產生器（XN319）：形狀同拓樸設計頁 fwGenHandoff()（每個 VLAN 一個掛在 port1 的子介面＋一個網段物件），
// 有 SVI 的 VLAN 沿用 SVI 位址（閘道搬到防火牆），沒有的用 10.<高位>.<低位>.1/24 範例值；VLAN 1 沒有 SVI 時略過
function swFwGenHandoff(p){
  if(!p)return null;
  const toCidr=s=>{const t=String(s||'').trim().split(/\s+/);if(t.length===1)return /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(t[0])?t[0]:'';
    if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(t[0])||!/^\d{1,3}(\.\d{1,3}){3}$/.test(t[1]))return '';
    const bits=t[1].split('.').reduce((n,o)=>n+((+o).toString(2).match(/1/g)||[]).length,0);return t[0]+'/'+bits;};
  const svi=Object.create(null);
  (p.interfaces||[]).forEach(i=>{if(!i||i.type!=='svi')return;const m=/(\d{1,4})$/.exec(String(i.name||''));const ip=toCidr(i.ip);if(m&&ip&&!svi[+m[1]])svi[+m[1]]=ip;});
  const vl=new Map();
  (p.vlans||[]).forEach(v=>{const id=+(v&&v.id);if(id>=1&&id<=4094&&!vl.has(id))vl.set(id,String(v.name||''));});
  Object.keys(svi).forEach(k=>{if(+k>=1&&+k<=4094&&!vl.has(+k))vl.set(+k,'');});
  const used=Object.create(null),uniq=n=>{let x=n,k=2;while(used[x.toLowerCase()])x=n+'_'+k++;used[x.toLowerCase()]=1;return x;};
  const interfaces=[],addresses=[];
  [...vl.keys()].sort((a,b)=>a-b).forEach(id=>{
    if(id===1&&!svi[id])return;
    const nm=vl.get(id).replace(/[^A-Za-z0-9_.\-]/g,'_').replace(/^[^A-Za-z0-9]+/,'').slice(0,40);
    const ip=svi[id]||`10.${id>>8}.${id&255}.1/24`,c=ip.split('/'),bits=+c[1];
    const n=c[0].split('.').reduce((a,o)=>a*256+(+o),0),mask=bits?(0xFFFFFFFF<<(32-bits))>>>0:0,net=((n&mask)>>>0);
    const netIp=[24,16,8,0].map(s=>(net>>>s)&255).join('.');
    interfaces.push({name:'vlan'+id,type:'vlan',interface:'port1',vlanId:String(id),ip,mask:'',role:'LAN',alias:vl.get(id)});
    addresses.push({name:uniq('NET_'+(nm||'VLAN'+id)),category:'address',type:'ipmask',subnet:netIp+'/'+bits});
  });
  if(!interfaces.length)return null;
  const host=String((p.sys&&p.sys.hostname)||'SW').replace(/[^A-Za-z0-9_.\-]/g,'_').slice(0,28)+'-FW';
  return {from:'switch',target:'fortigate',model:'',parsed:{deviceInfo:{hostname:host,model:''},interfaces,addresses,services:[],policies:[],routes:[],nat:[],users:[]},svi:Object.keys(svi).length};
}
function _sendToFwGen(){
  const h=swFwGenHandoff(parsed);
  if(!h){alert(tr('err.fwgen_no_vlan'));return;}
  try{localStorage.setItem('_netAnalyzer_fwParsedModel',JSON.stringify(Object.assign({ts:Date.now()},h)));}catch(e){alert(tr('err.send_fail'));return;}
  const w=window.open('firewall-config-generator.html','_blank');
  if(!w){localStorage.removeItem('_netAnalyzer_fwParsedModel');alert(tr('err.send_popup_blocked'));}
}

// 無法解析設定檔回報（2026-09-29 新增）：解析後若無法辨識廠牌或結果過少，在結果頁上方顯示
// 提示列；按下回報會帶 report 中繼資料轉送 config_anonymizer（強制全開遮蔽、填寫原因、
// 殘留警告全數審閱後才能開啟 GitHub 回報頁），沿用既有 `_netAnalyzer_pending` 交接 key
// 依官方 CLI 手冊實作、手冊沒有完整 running-config 範例的廠牌（UX37）
const SW_UNVERIFIED_VENDORS=['tplink','dlink'];
function renderReportBar(){
  const bar=document.getElementById('report-bar');
  if(!bar)return;
  const trig=parsed?switchReportTrigger(parsed):'';
  // 依官方手冊實作、尚無真實設定檔驗證的廠牌（UX37）：結果看起來正常也提示，回報時觸發原因為 manual
  const unverified=!trig&&parsed&&SW_UNVERIFIED_VENDORS.includes(parsed.vendor);
  if(!trig&&!unverified){bar.style.display='none';bar.innerHTML='';return;}
  bar.innerHTML=`⚠ ${esc(tr('report.bar_'+(trig||'unverified')))} <button class="btn btn-ghost btn-sm" style="margin-left:8px" onclick="_sendReportToAnonymizer()">📮 ${esc(tr('report.bar_btn'))}</button>`;
  bar.style.display='';
}
function _sendReportToAnonymizer(){
  const cfg=(document.getElementById('paste-area')||{}).value||'';
  if(!cfg.trim()||!parsed)return;
  let wrote=false;
  try{
    localStorage.setItem('_netAnalyzer_pending', JSON.stringify({
      name:(document.getElementById('fname')||{}).textContent||'', text:cfg, ts:Date.now(), vendor:parsed.vendor,
      report:{tool:'switch_analyzer', trigger:switchReportTrigger(parsed)||'manual', vendor:parsed.vendor, stats:switchReportStats(parsed)}
    }));
    wrote=true;
  }catch(e){ alert(tr('err.send_fail')); }
  const w=window.open('config-anonymizer.html','_blank');
  if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.send_popup_blocked')); }
}

// 首次使用導覽（第二十九輪 NU6）：上傳區的三步驟提示，持續性 key `_netAnalyzer_tourSeen`（{工具:1}，已加入入口頁 WS_KEYS）；
// 按「知道了」或第一次分析出結果後不再顯示。行內卡片不覆蓋畫面
function tourInit(){const el=document.getElementById('tour');if(el&&!_tourSeen()['switch'])el.hidden=false;}
function tourDone(){const el=document.getElementById('tour');if(el)el.hidden=true;try{const s=_tourSeen();if(s['switch'])return;s['switch']=1;localStorage.setItem('_netAnalyzer_tourSeen',JSON.stringify(s));}catch(e){}}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',tourInit);else tourInit();
// 如何取得設定檔（第二十九輪 NU5）：各廠牌在設備上匯出完整設定的指令
// 用函式宣告：頁面初始化的 setLang() 在本段之前執行，const 會尚未初始化
function swExportCmds(){return [
  ['H3C / HPE Comware','display current-configuration'],['Cisco IOS / IOS-XE','show running-config'],['Cisco NX-OS','show running-config'],
  ['Cisco Business (CBS/SG)','show running-config'],['Arista EOS','show running-config'],['Aruba CX','show running-config'],
  ['Aruba ProCurve','show running-config'],['FortiSwitch','show full-configuration'],['Juniper EX/QFX','show configuration'],
  ['Dell OS10','show running-configuration'],['Ruckus/Brocade ICX','show running-config'],['Extreme EXOS','show configuration'],
  ['Extreme VOSS','show running-config'],['Alcatel OmniSwitch','show configuration snapshot'],['MikroTik RouterOS','/export'],
  ['Ruijie RGOS','show running-config'],['Netgear / EdgeSwitch','show running-config'],['Planet','show running-config'],
  ['NVIDIA Cumulus','nv config show'],['SONiC','cat /etc/sonic/config_db.json'],['TP-Link JetStream','show running-config'],['D-Link DGS','show running-config'],['Zyxel GS/XGS','show running-config'],['NVIDIA Onyx','show running-config'],
];}
function renderHowto(){
  const box=document.getElementById('howto-list');if(!box)return;
  box.innerHTML=swExportCmds().map((r,i)=>`<div class="howto-row"><span class="hv">${esc(r[0])}</span><code title="${esc(r[1])}">${esc(r[1])}</code><button type="button" onclick="copyHowto(${i},this)">${esc(tr('howto.copy'))}</button></div>`).join('');
}
function copyHowto(i,btn){
  const cmd=swExportCmds()[i][1];
  const done=()=>{btn.textContent=tr('howto.copied');setTimeout(()=>{btn.textContent=tr('howto.copy');},1500);};
  if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(cmd).then(done,()=>{});
  else{const t=document.createElement('textarea');t.value=cmd;document.body.appendChild(t);t.select();try{document.execCommand('copy');done();}catch(e){}t.remove();}
}
// 分析結果提示列（第二十九輪 NU7／NU9）：有結果時列出健康度與三個主要下一步；介面與 VLAN 都沒有時（多半是貼錯工具）
// 提示交給入口頁判斷該用哪個工具（一次性交接 key `_netAnalyzer_route`）
function renderNextBar(){
  const b=document.getElementById('next-bar');if(!b)return;
  if(!parsed){b.style.display='none';b.innerHTML='';if(window.AlpacaBuddy)window.AlpacaBuddy.setDuty(null);return;}
  b.style.display='flex';
  if(!(parsed.interfaces||[]).length&&!(parsed.vlans||[]).length){
    // 解析不出內容時說出原因並連到「如何取得設定檔」（XN53，file-howto.js）
    const fh=window.FileHowto,k=fh?fh.classify({text:rawCfgText||''}):'text';
    b.innerHTML=`<span>⚠ ${esc(tr('next.empty'))}${fh?' '+esc(fh.explain(k,_lang)):''}</span><button class="btn btn-ghost btn-sm" onclick="_routeToHub()">${esc(tr('next.route'))}</button>`
      +(fh?`<button class="btn btn-ghost btn-sm" data-empty-howto onclick="navGo('upload');FileHowto.open('#howto')">${esc(fh.title(_lang))}</button>`:'');return;
  }
  tourDone();
  let h=null;try{h=computeSwitchHealth(parsed,_swHealthOpts(parsed));}catch(e){h=null;}
  const critList=h?h.issues.filter(i=>i.sev==='crit'):[];
  const crit=critList.length;
  // 羊駝值勤模式（XN49）：有嚴重項目時戴安全帽，泡泡只說先看哪一項
  if(window.AlpacaBuddy)window.AlpacaBuddy.setDuty(crit?{n:crit,top:swPriorityItems(h)[0].label,go:()=>navGo('audit')}:null);
  const head=h?`<span style="font-weight:600">${esc(tr('next.health').replace('{grade}',h.grade).replace('{score}',h.score))}${crit?` · <span style="color:var(--red)">${esc(tr('next.crit').replace('{n}',crit))}</span>`:''}</span>`:'';
  // 韌體落在已遭利用漏洞範圍（XN58）：按鈕直接到稽核頁的韌體比對卡片
  const kev=h&&h.issues.find(i=>i.id==='firmware-kev');
  const kevBtn=kev?`<button class="btn btn-ghost btn-sm" data-next-kev style="color:var(--red)" onclick="_swGoVuln()">${esc(tr('next.kev').replace('{n}',kev.count))}</button>`:'';
  b.innerHTML=head+kevBtn+`<button class="btn btn-ghost btn-sm" onclick="navGo('audit')">${esc(tr('next.audit'))}</button><button class="btn btn-ghost btn-sm" onclick="exportHTMLReport()">${esc(tr('next.report'))}</button><button class="btn btn-ghost btn-sm" onclick="_sendToAnonymizer()">${esc(tr('next.share'))}</button>`;
}
function _routeToHub(){
  const cfg=(document.getElementById('paste-area')||{}).value||'';
  if(!cfg.trim())return;
  let wrote=false;
  try{localStorage.setItem('_netAnalyzer_route',JSON.stringify({name:(document.getElementById('fname')||{}).textContent||'',text:cfg,from:'switch',ts:Date.now()}));wrote=true;}catch(e){alert(tr('err.send_fail'));}
  const w=window.open('network-analyzer.html','_blank');
  if(wrote&&!w){localStorage.removeItem('_netAnalyzer_route');alert(tr('err.send_popup_blocked'));}
}
// Phase 4 第 18 項：傳送目前貼上的原始設定文字給 config_anonymizer 去識別化，補齊「本工具只能
// 被動接收 config_anonymizer 轉送、無法主動送出」的單向缺口；沿用既有 `_netAnalyzer_pending`
// key（config_anonymizer 本來就已消費此 key），不需要新增接收端程式碼
function _sendToAnonymizer(){
  const cfg=(document.getElementById('paste-area')||{}).value||'';
  if(!cfg.trim())return;
  let wrote=false;
  try{
    localStorage.setItem('_netAnalyzer_pending', JSON.stringify({
      name: (document.getElementById('fname')||{}).textContent||'', text: cfg, ts: Date.now(), vendor: parsed?parsed.vendor:null
    }));
    wrote=true;
  }catch(e){ alert(tr('err.send_fail')); }
  const w=window.open('config-anonymizer.html','_blank');
  if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.send_popup_blocked')); }
}

// 名詞解釋 tooltip
(function(){
  var _t = document.createElement('div');
  _t.className = 'global-tip';
  document.body.appendChild(_t);
  document.addEventListener('mouseover', function(e) {
    var el = e.target.closest('[data-tip]');
    if (!el) return;
    _t.textContent = el.dataset.tip;
    _t.style.display = 'block';
    var r = el.getBoundingClientRect(), tw = _t.offsetWidth, th = _t.offsetHeight;
    var x = r.left + r.width / 2 - tw / 2;
    x = Math.max(8, Math.min(x, window.innerWidth - tw - 8));
    var y = r.top - th - 8;
    _t.style.left = x + 'px';
    _t.style.top = (y < 8 ? r.bottom + 8 : y) + 'px';
  });
  document.addEventListener('mouseout', function(e) {
    if (e.target.closest('[data-tip]')) _t.style.display = 'none';
  });
  document.addEventListener('scroll', function() { _t.style.display = 'none'; }, true);
})();

// 彩蛋：羊駝 3 連擊解鎖克林貢
(function(){
  var _kN=0,_kT;
  document.addEventListener('click',function(e){
    var ac=document.getElementById('mini-alpaca');
    if(!ac||(!ac.contains(e.target)&&ac!==e.target))return;
    clearTimeout(_kT);_kN++;
    _kT=setTimeout(function(){_kN=0;},2000);
    if(_kN>=3){
      _kN=0;
      document.getElementById('lang-klingon').style.display='';
      setLang('tlh');
      var t=document.createElement('div');t.className='qapla-toast';
      t.textContent="🖖 Qapla'! tlhIngan Hol DaghojneS!";
      document.body.appendChild(t);
      t.addEventListener('animationend',function(ev){if(ev.animationName==='qapla-out')t.remove();});
    }
  });
})();

// 彩蛋：lang-egg 代表物三連擊
(function(){
  var _EGG={
    'egg-pirate':{lang:'pirate',btn:'lang-pirate',toast:"☠️ Ahoy! Ye be speakin' pirate now, matey! Arr!"},
    'egg-leet':  {lang:'leet',  btn:'lang-leet',  toast:'1337 5P34K 4C71V473D. H4X0R M0D3 0N.'},
    'egg-emoji': {lang:'emoji', btn:'lang-emoji',  toast:'🌈✨🎉 3moji mod3 4ctiv4t3d! 🦄💫🌟'},
    'egg-uwu':   {lang:'uwu',   btn:'lang-uwu',   toast:'🐾 Hewwo fwend~ UwU wanguage activeated! OwO'},
    'egg-bureau':{lang:'bureau',btn:'lang-bureau',toast:'📋 啟動跨部門作業流程。本系統正式進入公文模式。請依規定格式呈現。'},
    'egg-cat':   {lang:'cat',   btn:'lang-cat',   toast:'🐱 Nyaa~！喵語模式啟動了喵！meow meow owo'},
    'egg-bean':  {lang:'bean',  btn:'lang-bean',  toast:'🥕🫛🌽 豆語模式啟動！蔬菜智慧已降臨！🌽🫛🥕'},
    'egg-alpaca':{lang:'alpaca',btn:'lang-alpaca',toast:'🦙 咩咩咩！羊咩碼啟動-aca！上傳咩設咩定-aca！🦙'},'egg-yanse':{lang:'yanse',btn:'lang-yanse',toast:'💀 overtime detected...厭世工程師模式啟動，反正早晚都要加班'},
    'egg-wuxia': {lang:'wuxia', btn:'lang-wuxia', toast:'⚔️ 武林秘笈已然出鞘！江湖兒女，且看今朝！'},
  };
  var _eN={},_eT={};
  document.querySelectorAll('.lang-egg').forEach(function(el){
    _eN[el.id]=0;
    el.addEventListener('click',function(){
      clearTimeout(_eT[el.id]);
      _eN[el.id]++;
      _eT[el.id]=setTimeout(function(){_eN[el.id]=0;},1500);
      if(_eN[el.id]>=3){
        _eN[el.id]=0;
        var c=_EGG[el.id];
        document.getElementById(c.btn).style.display='';
        setLang(c.lang);
        showEggToast(c.toast);
      }
    });
  });
})();

// Console 彩蛋
console.log('%c Switch Analyzer  ·  羊駝驅動的交換器解析工具 🦙','color:#00c8f0;font-family:monospace;font-size:13px;font-weight:bold');
console.log('%c 彩蛋提示 → Logo ×5 | Konami Code ↑↑↓↓←→←→BA | vendor badge ×7 | 點羊駝','color:#64748b;font-family:monospace;font-size:10px');

// ── 搜尋彩蛋 ───────────────────────────────────────────────
function _showSwitchToast(msg, duration=3500) {
  if (window.AlpacaBuddy) return window.AlpacaBuddy.say(msg, duration);
  let t=document.getElementById('sw-egg-toast');
  if(!t){t=document.createElement('div');t.id='sw-egg-toast';
    Object.assign(t.style,{position:'fixed',bottom:'28px',left:'50%',transform:'translateX(-50%)',
      background:'var(--surface)',border:'1px solid var(--accent)',borderRadius:'10px',
      padding:'10px 20px',fontSize:'13px',color:'var(--text)',boxShadow:'0 4px 18px rgba(0,0,0,.35)',
      zIndex:'9999',opacity:'0',transition:'opacity .3s',maxWidth:'400px',textAlign:'center'});
    document.body.appendChild(t);}
  t.textContent=msg;t.style.opacity='1';
  clearTimeout(t._tid);t._tid=setTimeout(()=>{t.style.opacity='0';},duration);
}

// 通用 debounce 工具：搜尋輸入框每次按鍵都觸發整頁重繪，資料量大時會卡頓，
// 改為停止輸入 150ms 後才真正重繪
function debounce(fn, delay) {
  let t;
  return function (...args) {
    clearTimeout(t);
    t = setTimeout(() => fn.apply(this, args), delay);
  };
}
const debouncedRenderView = debounce((v) => renderView(v), 150);

function onSearchInputImpl() {
  const inp = document.getElementById('search-inp');
  const lc = (inp ? inp.value : '').trim().toLowerCase();
  const _cmds = {
    'rm -rf /': tr('egg.cmd_rm'), 'sudo': tr('egg.cmd_sudo'),
    'ping': tr('egg.cmd_ping'),   'exit': tr('egg.cmd_exit'),
    'help': tr('egg.cmd_help'),   'reboot': tr('egg.cmd_reboot'),
  };
  if (_cmds[lc]) { _showSwitchToast(_cmds[lc]); if(inp) inp.value=''; return; }
  if(lc==='overtime'){setLang('yanse');const lb=document.getElementById('lang-yanse');if(lb)lb.style.display='';_showSwitchToast(tr('egg.cmd_overtime'));if(inp)inp.value='';return;}
  renderView(currentView);
}
const onSearchInput = debounce(onSearchInputImpl, 150);

// ── 廠牌擬人化：triple-click vendor badge ──────────────────
function _setupVendorPersona() {
  const vbEl = document.getElementById('tb-vendor');
  if (!vbEl) return;
  let n = 0, t = null;
  vbEl.addEventListener('click', () => {
    n++; clearTimeout(t);
    t = setTimeout(() => { n = 0; }, 2500);
    if (n === 3) {
      n = 0;
      // Cisco Business（CBS／SG）沿用 cisco 廠牌代碼，彩蛋依 sys.brand 換成專屬文案
      const vendor = parsed ? (parsed.sys && ['ciscobiz', 'awplus', 'h3c'].includes(parsed.sys.brand) ? parsed.sys.brand : parsed.vendor) : '';
      const msg = vendor ? tr('egg.vendor_' + vendor) : '';
      if (msg) _showSwitchToast(msg, 4500);
    }
  });
}

// 以 FileReader 讀檔（與主上傳 readFile() 相同）：瀏覽器依 BOM 自動辨識 UTF-8／UTF-16，
// File.text() 一律當 UTF-8 解碼，UTF-16 匯出檔會變亂碼

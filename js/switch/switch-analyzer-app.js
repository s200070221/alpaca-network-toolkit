let parsed=null, currentView='upload', sbMini=false;
// 最近一次解析的原始設定文字（稽核證據行用，2026-09-29 AA）
let rawCfgText='';
let sortCol=null, sortDir=1; // 1=asc -1=desc
let lldpView='table'; // 'table' | 'topo' | 'multi'
let portView='table'; // 'table' | 'heatmap'
let diffMode='text'; // 'text' | 'structured'
// 終端定位／空 port 盤點（WA/WB）頁面狀態：切換分頁後回來仍保留貼上內容與查詢結果
let epText='', epModel=null, epQuery='', epResult=null, epCat='all';
let _multiDevices=[]; // [{hostname, lldp:[]}] for cross-device topology

// ════════════════════════════════════
//  SIDEBAR
// ════════════════════════════════════
function toggleSB(){
  sbMini=!sbMini;
  document.getElementById('sidebar').classList.toggle('sb-mini',sbMini);
  const btn=document.getElementById('sb-toggle');
  btn.textContent=sbMini?'›':'‹';
  btn.title=sbMini?tr('sb.expand'):tr('sb.fold');
  try{localStorage.setItem('cw_sb',sbMini?'1':'0');}catch(e){}
}
(()=>{try{if(localStorage.getItem('cw_sb')==='1'){sbMini=true;document.getElementById('sidebar').classList.add('sb-mini');document.getElementById('sb-toggle').textContent='›';}}catch(e){}})();

// ════════════════════════════════════
//  EASTER EGG — logo click counter
// ════════════════════════════════════
let eggClicks=0,eggTimer=null,rainActive=false,alpacaPhase=false,alpacaClicks=0,alpacaTimer=null;
document.getElementById('logo-btn').addEventListener('click',()=>{
  if(rainActive&&!alpacaPhase){
    alpacaClicks++;
    clearTimeout(alpacaTimer);
    alpacaTimer=setTimeout(()=>alpacaClicks=0,1500);
    if(alpacaClicks>=3){startRain(true);alpacaClicks=0;}
    return;
  }
  eggClicks++;
  clearTimeout(eggTimer);
  eggTimer=setTimeout(()=>eggClicks=0,1500);
  if(eggClicks>=5){eggClicks=0;startRain(false);}
});
function startRain(alpaca){
  rainActive=true;alpacaPhase=alpaca;
  const items=alpaca?['🦙','🦙','🦙','🐑','🌿']:['🍎','🍎','🍎','🍏','🍎'];
  const duration=alpaca?3000:5000;
  const count=alpaca?40:60;
  for(let i=0;i<count;i++){
    setTimeout(()=>{
      const el=document.createElement('div');
      el.className='rain-item';
      if(!alpaca){el.style.filter='hue-rotate(210deg) saturate(3) brightness(.85)';el.style.display='inline-block';}
      el.textContent=items[Math.floor(Math.random()*items.length)];
      el.style.left=Math.random()*100+'vw';
      el.style.animationDuration=(1.5+Math.random()*2)+'s';
      el.style.animationDelay=(Math.random()*1.5)+'s';
      document.body.appendChild(el);
      setTimeout(()=>el.remove(),4000);
    },Math.random()*duration*0.8);
  }
  setTimeout(()=>{rainActive=false;alpacaPhase=false;},duration);
}

// ── 彩蛋 2：Konami Code → Matrix Switch Rain ────────────
(function setupKonami(){
  const SEQ=[38,38,40,40,37,39,37,39,66,65]; // ↑↑↓↓←→←→BA
  let idx=0;
  document.addEventListener('keydown',e=>{
    idx=(e.keyCode===SEQ[idx])?idx+1:0;
    if(idx===SEQ.length){idx=0;startMatrixRain();}
  });
})();


// 彩蛋：愚人節（本機日期 4/1）標題前加 🦙 並跳提示；window._aprilFools 供會重設標題的工具沿用（2026-10-14，6 個工具各一份）
(function(){
  const d=new Date();
  if(d.getMonth()!==3||d.getDate()!==1)return;
  window._aprilFools=true;
  document.title='🦙 '+document.title.replace(/^🦙 /,'');
  setTimeout(()=>showEggToast(tr('egg.april_fools')),1500);
})();
// 彩蛋：鍵盤依序輸入 1145141919810（輸入框內也算）→ toast，文案 egg.smelly 依語言顯示（2026-10-14，6 個工具各一份）
(function(){
  const SEQ='1145141919810';
  // 連續輸入時依序換句（冰紅茶、屋頂），之後循環
  const SMELLY_LINES=['egg.smelly','egg.smelly_tea','egg.smelly_roof'];let smellyN=0;
  let buf='';
  document.addEventListener('keydown',e=>{
    if(!e.key||e.key.length!==1)return;
    buf=(buf+e.key).slice(-SEQ.length);
    if(buf===SEQ){buf='';showEggToast(tr(SMELLY_LINES[smellyN++%SMELLY_LINES.length]));}
  });
})();

// ── 彩蛋：Rage quit（連按 Esc 三次）────────────────────────
// 有結果時先確認再清除（UX47，共用 tkEscEgg）
tkEscEgg({ msg: function(){ return tr('egg.rage_quit'); }, hasData: function(){ return !!parsed; }, clear: function(){ resetAll(); }, toast: function(m){ _showSwitchToast(m); }, labels: function(){ return { q: tr('egg.clear_q'), yes: tr('egg.clear_yes'), no: tr('egg.clear_no') }; } });

function startMatrixRain(){
  if(document.querySelector('.matrix-overlay'))return;
  const overlay=document.createElement('div');
  overlay.className='matrix-overlay';
  document.body.appendChild(overlay);
  const words=['VLAN','TRUNK','ACCESS','STP','LACP','OSPF','BGP','VRRP','VLT','IRF','VSF','MAC','ARP','ACL','QoS','PVID','TAGGED','DHCP','SNMP','REDACTED_SECRET','10.x.x.x','██████████','░░░░░░░░░░'];
  const cols=Math.floor(window.innerWidth/96)+2;
  for(let i=0;i<cols;i++){
    const col=document.createElement('div');
    col.className='matrix-col';
    col.style.left=(i*96)+'px';
    const dur=5+Math.random()*6;
    col.style.animation=`matrixDrop ${dur}s linear forwards`;
    col.style.animationDelay=(Math.random()*2.5)+'s';
    const lines=12+Math.floor(Math.random()*10);
    for(let j=0;j<lines;j++){
      const span=document.createElement('span');
      span.textContent=words[Math.floor(Math.random()*words.length)];
      const br=0.25+Math.random()*0.75;
      span.style.color=j===lines-1?'#ffffff':`rgba(0,200,240,${br})`;
      span.style.textShadow=j===lines-1?'0 0 8px #00c8f0':'none';
      col.appendChild(span);
    }
    overlay.appendChild(col);
  }
  const close=()=>overlay.remove();
  overlay.addEventListener('click',close);
  setTimeout(close,9000);
}

// ── 彩蛋 3：vendor badge 連點 7 下 → 羊駝核可 ──────────
(function setupVendorBadge(){
  let n=0,t=null;
  const el=document.getElementById('tb-vendor');
  if(!el)return;
  el.style.cursor='default';
  el.addEventListener('click',()=>{
    n++;clearTimeout(t);
    t=setTimeout(()=>{n=0;},2500);
    if(n>=7){
      n=0;
      el.classList.add('rainbow-flash');
      const orig=el.innerHTML;
      el.textContent=tr('egg.approved');
      setTimeout(()=>{el.classList.remove('rainbow-flash');el.innerHTML=orig;},2000);
    }
  });
})();

// ════════════════════════════════════
//  FILE / PASTE INPUT
// ════════════════════════════════════

// 2026-08-09 稽核修復：原本未跳脫雙引號，但多處用在 title="${esc(...)}" 這類雙引號屬性內
// （VLAN name／介面名稱等解析正則未限制字元集合），惡意設定檔可構造含 " 的名稱提前結束
// 屬性、注入事件處理器（如 onmouseover=），構成儲存型 XSS；比照 switch_config_generator
// 既有的 escAttr() 補上雙引號跳脫
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const pill=(c,t)=>`<span class="pill p-${c}">${esc(t)}</span>`;
let tableData=[],tableKeys=[];
const hn=()=>parsed?.sys?.hostname||'comware';

function onFileChange(inp){if(inp.files[0])readFile(inp.files[0]);}
function readFile(f){
  document.getElementById('fname').textContent=f.name;
  document.getElementById('file-chip').style.display='flex';
  // 選檔或拖入後直接分析，與入口頁交接一致（UX43）；貼上文字仍按「分析」或 Ctrl+Enter
  const r=new FileReader();r.onload=e=>{document.getElementById('paste-area').value=e.target.result;doAnalyze();};
  r.readAsText(f,'UTF-8');
}
function clearFile(){
  document.getElementById('file-inp').value='';
  document.getElementById('file-chip').style.display='none';
  document.getElementById('paste-area').value='';
}
function showEggToast(msg, duration=3500) {
  // 彩蛋改由右下角羊駝呈現（XN49，alpaca-buddy.js）：主動彩蛋出泡泡、被動彩蛋收進口袋
  if (window.AlpacaBuddy) return window.AlpacaBuddy.say(msg, duration);
  const t = document.createElement('div');
  t.className = 'egg-toast';
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.classList.add('show'), 20);
  setTimeout(() => { t.classList.remove('show'); setTimeout(() => t.remove(), 400); }, duration);
}

function checkSwitchEggs(p) {
  // 彩蛋2：特殊 hostname
  const h = (p.sys?.hostname || '').toLowerCase();
  const SPECIAL_HN = {
    skynet:tr('egg.skynet'), hal9000:'🔴 I\'m sorry Dave', hal9:'🔴 I\'m sorry Dave',
    jarvis:tr('egg.jarvis'), gandalf:'🧙 You shall not pass', skywalker:tr('egg.skywalker'),
    ollama:tr('egg.ollama'), alpaca:tr('egg.ollama'),
    matrix:tr('egg.matrix'), neo:tr('egg.matrix'), morpheus:tr('egg.matrix'),
    enterprise:tr('egg.enterprise'), ncc1701:tr('egg.enterprise'),
    mordor:tr('egg.mordor'), sauron:tr('egg.mordor'),
    deathstar:tr('egg.deathstar'), vader:tr('egg.deathstar'),
    terminator:tr('egg.terminator'), t800:tr('egg.terminator'), t1000:tr('egg.terminator'),
    shodan:tr('egg.shodan'),
    marvin:tr('egg.marvin'), zaphod:tr('egg.marvin'),
    wintermute:tr('egg.wintermute'),
    ultron:tr('egg.ultron'), viki:tr('egg.ultron'),
    tardis:tr('egg.tardis'), timelord:tr('egg.tardis'),
    yjsnpi:tr('egg.smelly_student'), yajuu:tr('egg.smelly_student'),
    '114514':tr('egg.smelly'),
  };
  for(const [k,v] of Object.entries(SPECIAL_HN)) {
    if(h.includes(k)) { setTimeout(() => showEggToast(v), 1200); break; }
  }
  // 彩蛋3：深夜工程師模式
  const hr = new Date().getHours();
  if(hr >= 0 && hr < 5) setTimeout(() => showEggToast(tr('egg.late_night')), 2000);
  // 彩蛋6：VLAN 收藏家
  if(p.vlans?.length >= 100) setTimeout(() => showEggToast(tr('egg.vlan_collector').replace('{n}',p.vlans.length)), 1500);
  // 彩蛋：介面數剛好是 114514／1919／810（2026-10-14，EC）
  if([114514, 1919, 810].includes((p.interfaces || []).length)) setTimeout(() => showEggToast(tr('egg.smelly')), 2200);
  // 彩蛋：VLAN 1919 與 810 同時存在（第二十七輪）
  else if(hasSmellyVlans(p.vlans)) setTimeout(() => showEggToast(tr('egg.smelly_vlan')), 2200);
}
function hasSmellyVlans(vlans) {
  const ids = new Set((vlans || []).map(v => String(v && v.id)));
  return ids.has('1919') && ids.has('810');
}

function toggleLldpInput(){
  const ta=document.getElementById('lldp-area');
  const icon=document.getElementById('lldp-toggle-icon');
  const shown=ta.style.display!=='none';
  ta.style.display=shown?'none':'block';
  if(icon) icon.textContent=shown?'＋':'－';
}

// 手動指定廠牌下拉選單：detectVendor() 誤判時的 fallback（2026-07-30 新增）。
// 清單與 parseAny() 的 if-else 派送鏈完全對應，新增廠牌時務必同步更新兩處
// 沿用 Cisco 解析的子品牌（Cisco Business、Allied Telesis AlliedWare Plus）顯示自己的名稱
// H3C／HPE 沿用 comware 解析（第十一輪 KA），依 sys.brand 分開顯示；判斷不出時顯示「H3C / HPE Comware」
const SW_BRAND_LABEL={ciscobiz:'Cisco Business (CBS/SG)',fs:'FS.com FSOS',awplus:'Allied Telesis AlliedWare Plus',h3c:'H3C Comware',hpe:'HPE Comware'};
const FORCE_VENDOR_LIST=[
  ['comware','H3C / HPE Comware'],['h3c','H3C Comware'],['hpe','HPE Comware'],['cisco','Cisco IOS/IOS-XE'],['aruba','Aruba CX'],
  ['fortiswitch','FortiSwitch'],['juniper','Juniper Networks'],['dell-os10','Dell EMC Networking OS'],
  ['nxos','Cisco NX-OS'],['arista','Arista EOS'],['brocade','Brocade FastIron/ICX (Ruckus)'],
  ['alcatel','Alcatel OmniSwitch'],['extreme','Extreme Networks ExtremeXOS'],
  ['procurve','Aruba ProCurve'],['routeros','MikroTik RouterOS'],['ruijie','Ruijie RGOS'],
  ['netgear','Netgear M4300'],['edgeswitch','Ubiquiti EdgeSwitch'],
  ['sonic','SONiC (config_db.json)'],['planet','Planet Technology'],['cumulus','NVIDIA Cumulus Linux (NVUE)'],['voss','Extreme VOSS / Fabric Engine'],['efos','Broadcom EFOS'],['netgearsmart','Netgear Smart Managed Pro'],['tplink','TP-Link JetStream'],['dlink','D-Link DGS'],['zyxelsw','Zyxel GS/XGS'],['onyx','NVIDIA Onyx'],
];
(function(){
  // 防護：本區塊是頂層立即執行敘述，會被不同測試腳本的最小 DOM mock 一併載入執行，
  // 兩種 mock 缺的東西不一樣，需各自防護：
  // (1) switch_config_generator/test_config/gen_test.mjs 的 vrrpSandboxFn（切到
  //     "renderVRRP" 標記為止，涵蓋範圍含本區塊）mock 完全沒有 document.createElement；
  // (2) switch_analyzer/test_config/test_export.mjs 的 mock 有 document.createElement
  //     （匯出功能需要它產生下載用的 <a> 元素），但 getElementById() 回傳的物件沒有
  //     appendChild，若不加防護會讓與本功能完全無關的測試直接拋錯中斷
  const sel=document.getElementById('force-vendor-select');
  if(!sel||typeof document.createElement!=='function'||typeof sel.appendChild!=='function')return;
  FORCE_VENDOR_LIST.forEach(([v,label])=>{
    const opt=document.createElement('option');
    opt.value=v;opt.textContent=label;
    sel.appendChild(opt);
  });
})();

// 內建範例（PD，2026-09-29 新增）：第一次使用可一鍵試用；只用 RFC 5737 文件用 IP，並刻意含幾項稽核會標出的問題
const SW_SAMPLE_CONFIG = "! Sample config - RFC 5737 documentation IPs only, not a real device\nhostname SAMPLE-SW01\n!\nenable secret 5 $1$SMPL$SampleHashOnly000000\nusername admin privilege 15 secret 0 Sample-Pass1\n!\nvlan 10\n name USERS\nvlan 20\n name SERVERS\nvlan 99\n name MGMT\n!\ninterface GigabitEthernet1/0/1\n description PC-01\n switchport mode access\n switchport access vlan 10\n spanning-tree portfast\n!\ninterface GigabitEthernet1/0/2\n description SERVER-01\n switchport mode access\n switchport access vlan 20\n!\ninterface GigabitEthernet1/0/3\n shutdown\n!\ninterface GigabitEthernet1/0/24\n description UPLINK-CORE\n switchport mode trunk\n switchport trunk allowed vlan 10,20,99\n!\ninterface Vlan99\n ip address 192.0.2.10 255.255.255.0\n!\nip route 0.0.0.0 0.0.0.0 192.0.2.1\nsnmp-server community public RO\nlogging host 198.51.100.20\n!\nline vty 0 4\n transport input telnet\n!\nend\n";
function loadSampleConfig(){
  const fv = document.getElementById('force-vendor-select'); if (fv) fv.value = '';
  document.getElementById('paste-area').value = SW_SAMPLE_CONFIG; doAnalyze();
}

function doAnalyze(){
  const cfg=document.getElementById('paste-area').value.trim();
  if(!cfg){alert(tr('msg.no_config'));return;}
  const forceVendor=document.getElementById('force-vendor-select')?.value||'';
  // 設定檔說明頁若沿用上一份載入內容（未自行貼上其他文字），換檔時一併重置，避免顯示舊設定的逐行說明
  if(exText===null||exText===rawCfgText){exText=null;exResult=null;}
  rawCfgText=cfg;
  // 可疑注入字串彩蛋（XN20，payload-sniff.js）：只提示，不影響分析
  if(typeof PayloadSniff!=='undefined')PayloadSniff.notify(cfg,_lang,m=>showEggToast(m,7000));
  parsed=parseAny(cfg,forceVendor);
  if(typeof swVerRestore==='function')swVerRestore();
  const lldpText=(document.getElementById('lldp-area')?.value||'').trim();
  parsed.lldp=lldpText?LLDPParser.parse(lldpText,parsed.vendor):[];
  showResultViews();
  updateCounts();
  buildSumCards();
  navGo('overview');
  checkSwitchEggs(parsed);
  clearTimeout(window._workTimer30); clearTimeout(window._workTimer60);
  window._workTimer30 = setTimeout(()=>_showSwitchToast(tr('egg.work_30min'),5000), 1800000);
  window._workTimer60 = setTimeout(()=>_showSwitchToast(tr('egg.work_60min'),5000), 3600000);
  setLang(_lang);
  recordSwitchActivity(parsed);
  recordSwitchSummary(parsed);
  renderSwqBar();
  renderNextBar();
}
// log → 交換器介面對照（2026-10-02，第九輪發想 YH）：log 分析的介面反覆上下線／err-disable／PoE
// 異常問題帶來設備與介面（交接 key `_netAnalyzer_swPortQuery`，開頁時取出並清除後呼叫
// _swSetPendingPortQuery），先暫存在記憶體並顯示提示列；載入設定後提示列改顯示該埠的描述、
// 模式／VLAN、管理狀態、LLDP 對端與終端數。不寫回 localStorage
let _swPortQuery=null;
window._swSetPendingPortQuery=function(q){
  if(!q||!q.iface)return;
  _swPortQuery={host:String(q.host||''),iface:String(q.iface),kind:String(q.kind||''),count:Number(q.count)||0,
    iface2:String(q.iface2||''),mac:String(q.mac||''),vlan:String(q.vlan||'')};
  renderSwqBar();
};
function _swClearPortQuery(){_swPortQuery=null;renderSwqBar();}
function renderSwqBar(){
  const b=document.getElementById('swq-bar');if(!b)return;
  if(!_swPortQuery){b.style.display='none';b.innerHTML='';return;}
  const q=_swPortQuery;
  const kindLbl=tr('swq.kind_'+q.kind)!=='swq.kind_'+q.kind?tr('swq.kind_'+q.kind):q.kind;
  // MAC 飄移（ZQ）帶來兩個埠，標題列出兩者
  const who=(q.host?q.host+' ':'')+q.iface+(q.iface2?' ⇄ '+q.iface2:'')+(q.mac?` (${q.mac}${q.vlan?' vlan '+q.vlan:''})`:'');
  const close=` <button class="btn btn-ghost btn-sm" onclick="_swClearPortQuery()">${esc(tr('swq.close'))}</button>`;
  b.style.display='block';
  if(!parsed){b.innerHTML=esc(tr('swq.pending').replace('{port}',who).replace('{kind}',kindLbl))+close;return;}
  let html=`<div style="font-weight:600;margin-bottom:4px">${esc(tr('swq.title').replace('{port}',who).replace('{kind}',kindLbl).replace('{n}',q.count))}</div>`;
  const rs=[q.iface,q.iface2].filter(Boolean).map(iface=>epPortLookup(parsed,epModel,{...q,iface}));
  if(rs[0].hostMismatch)html+=`<div style="color:var(--yellow);margin-bottom:4px">⚠ ${esc(tr('swq.host_mismatch').replace('{host}',q.host).replace('{cfg}',rs[0].cfgHost))}</div>`;
  html+='<div style="display:flex;flex-wrap:wrap;gap:4px 24px">';
  [q.iface,q.iface2].filter(Boolean).forEach((iface,i)=>{
    const r=rs[i];
    if(!r.row){html+=`<div>${esc(tr('swq.not_found').replace('{iface}',iface))}</div>`;return;}
    const x=r.row,cell=v=>esc(v===''||v==null?'—':String(v));
    const eps=x.port&&x.endpoints?_cablingEndpointsText(x):'';
    html+=`<table class="swq-table" style="border-collapse:collapse"><tbody>`+
      [[tr('cab.col_port'),x.port],[tr('cab.col_desc'),x.desc],[tr('cab.col_mode'),[x.mode,x.vlan].filter(Boolean).join(' ')],
       [tr('cab.col_admin'),x.shutdown?tr('cab.admin_down'):tr('cab.admin_up')],[tr('cab.col_neighbor'),x.neighbor],[tr('cab.col_endpoints'),eps],
       [tr('cab.col_phy'),x.phy]]
      .map(([k,v])=>`<tr><th style="text-align:left;padding:1px 12px 1px 0;font-weight:500;color:var(--text-dim)">${esc(k)}</th><td class="mono" style="padding:1px 0">${cell(v)}</td></tr>`).join('')+
      `</tbody></table>`;
  });
  html+='</div>';
  // MAC 目前所在位置：有載入終端定位資料（MAC 表）才查得到
  if(q.mac){
    const loc=epModel?epLookup(epModel,q.mac,null).locations:[];
    if(!epModel)html+=`<div style="margin-top:4px;color:var(--text-dim)">${esc(tr('swq.mac_need_ep').replace('{mac}',q.mac))}</div>`;
    else if(!loc.length)html+=`<div style="margin-top:4px">${esc(tr('swq.mac_not_seen').replace('{mac}',q.mac))}</div>`;
    else html+=`<div style="margin-top:4px">${esc(tr('swq.mac_seen').replace('{mac}',q.mac))} `+loc.map(l=>`<span class="mono">${esc(`${l.device} ${l.port} vlan ${l.vlan||'-'}${l.uplink?' ('+tr('swq.uplink')+')':''}`)}</span>`).join('、')+'</div>';
  }
  b.innerHTML=html+`<div style="margin-top:6px"><button class="btn btn-ghost btn-sm" onclick="navGo('cabling')">${esc(tr('swq.goto_cabling'))}</button>${close}</div>`;
}
// 跨工具活動時間軸（2026-09-24 新增）：寫入 `_netAnalyzer_activityHistory` rolling-history
// （持續累積歷史，無 TTL，比照 log_analyzer／switch_config_generator 既有寫入端），
// 供 network_analyzer hub 合併顯示；name 用裝置 hostname（比照 generator 用 sysname）
function recordSwitchActivity(p){
  try{
    if(typeof localStorage==='undefined')return;
    let _hist=[];
    try{_hist=JSON.parse(localStorage.getItem('_netAnalyzer_activityHistory')||'[]');}catch(e){_hist=[];}
    if(!Array.isArray(_hist))_hist=[];
    _hist.unshift({tool:'switch_analyzer',name:(p&&p.sys&&p.sys.hostname)||'',vendor:(p&&p.vendor)||null,ts:Date.now()});
    localStorage.setItem('_netAnalyzer_activityHistory',JSON.stringify(_hist.slice(0,5)));
  }catch(e){/* localStorage 滿了或被封鎖時靜默略過，不影響分析主流程 */}
}
// 綜合健檢報告（2026-09-30 新增，第八輪 XA）：寫入 `_netAnalyzer_summaries` rolling-history
// （持續累積、無 TTL，比照 `_netAnalyzer_activityHistory`），同一工具＋同一名稱只留最新一筆、最多 20 筆，
// 供 network_analyzer hub 彙整成綜合健檢報告。只存等級、分數、風險數與前三項問題名稱，不存設定原文
function _pushToolSummary(entry){
  try{
    let a=[];
    try{a=JSON.parse(localStorage.getItem('_netAnalyzer_summaries')||'[]');}catch(e){a=[];}
    if(!Array.isArray(a))a=[];
    // 分數趨勢（第二十五輪 LH）：覆蓋前把同一設備上一筆的分數放進 history，最多 5 筆
    const prev=a.find(x=>x&&x.tool===entry.tool&&x.name===entry.name);
    entry.history=prev?[{ts:prev.ts,score:prev.score,grade:prev.grade,n:prev.n,crit:prev.crit}].concat(Array.isArray(prev.history)?prev.history:[]).slice(0,5):[];
    a=a.filter(x=>!(x&&x.tool===entry.tool&&x.name===entry.name));
    a.unshift(entry);
    localStorage.setItem('_netAnalyzer_summaries',JSON.stringify(a.slice(0,20)));
  }catch(e){/* localStorage 滿了或被封鎖時靜默略過 */}
}
function recordSwitchSummary(p){
  try{
    const h=computeSwitchHealth(p,_swHealthOpts(p));
    const RANK={crit:0,warn:1,info:2};
    const act=h.issues.filter(i=>!i.accepted);
    const entry={tool:'switch_analyzer',name:(p.sys&&p.sys.hostname)||'',vendor:p.vendor||null,ts:Date.now(),
      score:h.score,grade:h.grade,n:act.length,crit:act.filter(i=>i.sev==='crit').length,warn:act.filter(i=>i.sev==='warn').length,
      top:act.slice().sort((x,y)=>(RANK[x.sev]??3)-(RANK[y.sev]??3)||y.count-x.count).slice(0,3).map(i=>({label:i.label,count:i.count,sev:i.sev}))};
    // 韌體落在已遭利用漏洞範圍（XN63）：入口頁綜合健檢標示，只存數量與 CVE 編號
    const kev=act.find(i=>i.id==='firmware-kev');
    if(kev){entry.kev=kev.count;entry.cves=(kev.cves||[]).slice(0,5);}
    // 支援期限（XN188）：依使用者自備清單 sw_eol_list，只存已終止／即將終止的狀態與日期
    const eol=invEolSummary(invBuildRow('','',p,null),eolLoadText(),new Date());
    if(eol)entry.eol=eol;
    _pushToolSummary(entry);
  }catch(e){}
}
function showResultViews(){
  document.getElementById('view-upload').classList.remove('show');
  document.getElementById('view-result').style.display='flex';
  document.getElementById('view-result').style.flexDirection='column';
  document.getElementById('tb-actions').style.display='flex';
  document.getElementById('tb-meta').textContent=parsed.sys.hostname;
  // Update dynamic title based on vendor
  const titleEl=document.getElementById('tb-title');
  if(titleEl){
    const _a=tr('title.analyzer');
    const dellTitle=parsed.sys?.osGen?`Dell EMC ${parsed.sys.osGen} ${_a}`:`Dell EMC Networking OS ${_a}`;
    // Ruckus 收購 Brocade 後延續同一套 FastIron CLI 語法，detectVendor()/parseBrocade() 仍
    // 統一回傳 'brocade'（避免動到既有派送邏輯），品牌顯示改依 parseBrocadeSysInfo() 抓到的
    // brand 欄位（cfg 內含 Ruckus/CommScope 字樣時判定）動態切換標籤
    const brocadeTitle=parsed.sys?.brand==='ruckus'?`Ruckus ICX ${_a}`:`Brocade FastIron/ICX ${_a}`;
    const titleMap={'comware':'H3C / HPE Comware '+_a,'arista':'Arista EOS '+_a,'ruijie':'Ruijie RGOS '+_a,'netgear':'Netgear M4300 '+_a,'edgeswitch':'Ubiquiti EdgeSwitch '+_a,'cisco':'Cisco IOS/IOS-XE '+_a,'nxos':'Cisco NX-OS '+_a,'aruba':'Aruba CX '+_a,'procurve':'Aruba ProCurve '+_a,'fortiswitch':'FortiSwitch '+_a,'juniper':'Juniper EX/QFX '+_a,'extreme':'Extreme Networks ExtremeXOS '+_a,'alcatel':'Alcatel OmniSwitch '+_a,'brocade':brocadeTitle,'dell-os10':dellTitle,'planet':'Planet Technology '+_a,'cumulus':'NVIDIA Cumulus Linux '+_a,'voss':'Extreme VOSS / Fabric Engine '+_a,'efos':'Broadcom EFOS '+_a,'netgearsmart':'Netgear Smart Managed Pro '+_a,'tplink':'TP-Link JetStream '+_a,'dlink':'D-Link DGS '+_a,'zyxelsw':'Zyxel GS/XGS '+_a,'onyx':'NVIDIA Onyx '+_a,'unknown':tr('sl.unknown_vendor')+' '+_a};
    const brandLbl=SW_BRAND_LABEL[parsed.sys?.brand];
    titleEl.textContent=brandLbl?brandLbl+' '+_a:(titleMap[parsed.vendor]||tr('sl.unknown_vendor')+' '+_a);
  }
  const vbEl=document.getElementById('tb-vendor');
  if(vbEl){
    const dellLabel=parsed.sys?.osGen?`Dell EMC ${parsed.sys.osGen}`:'Dell EMC Networking OS';
    const brocadeLabel=parsed.sys?.brand==='ruckus'?'Ruckus ICX':'Brocade FastIron/ICX';
    const vLabel={'comware':'H3C / HPE Comware','arista':'Arista EOS','ruijie':'Ruijie RGOS','netgear':'Netgear M4300','edgeswitch':'Ubiquiti EdgeSwitch','cisco':'Cisco IOS/IOS-XE','nxos':'Cisco NX-OS','aruba':'Aruba CX','procurve':'Aruba ProCurve','fortiswitch':'FortiSwitch','juniper':'Juniper Networks','extreme':'Extreme Networks','alcatel':'Alcatel OmniSwitch','brocade':brocadeLabel,'dell-os10':dellLabel,'planet':'Planet Technology','cumulus':'NVIDIA Cumulus Linux','voss':'Extreme VOSS / Fabric Engine','efos':'Broadcom EFOS','netgearsmart':'Netgear Smart Managed Pro','tplink':'TP-Link JetStream','dlink':'D-Link DGS','zyxelsw':'Zyxel GS/XGS','onyx':'NVIDIA Onyx','unknown':tr('sl.unknown_vendor')}[parsed.vendor]||parsed.vendor;
    const vLabelShown=SW_BRAND_LABEL[parsed.sys?.brand]||vLabel;
    const vClass={'comware':'vb-comware','arista':'vb-cisco','ruijie':'vb-cisco','netgear':'vb-cisco','edgeswitch':'vb-cisco','cisco':'vb-cisco','nxos':'vb-cisco','aruba':'vb-aruba','procurve':'vb-aruba','fortiswitch':'vb-forti','juniper':'vb-juniper','extreme':'vb-extreme','alcatel':'vb-alcatel','brocade':'vb-brocade','dell-os10':'vb-dell','planet':'vb-cisco','cumulus':'vb-cisco','voss':'vb-cisco','efos':'vb-cisco','netgearsmart':'vb-cisco','tplink':'vb-cisco','dlink':'vb-cisco','zyxelsw':'vb-cisco','onyx':'vb-cisco','unknown':'vb-unknown'}[parsed.vendor]||'vb-unknown';
    vbEl.innerHTML=`<span class="vendor-badge ${vClass}">${vLabelShown}</span>`;
    _setupVendorPersona();
  }
  // Update stack nav label based on vendor
  const irfLbl=document.getElementById('nav-irf-lbl');
  if(irfLbl){
    irfLbl.textContent=parsed.vendor==='arista'&&parsed.stack?'Arista MLAG':parsed.vendor==='cumulus'&&parsed.stack?'Cumulus MLAG':parsed.vendor==='voss'&&parsed.stack?'VOSS vIST':parsed.vendor==='nxos'&&parsed.stack?'Cisco NX-OS VPC':parsed.vendor==='ruijie'&&parsed.stack?'Ruijie VSU':parsed.vendor==='cisco'?tr('nav.irf.cisco'):parsed.vendor==='nxos'?tr('nav.irf.cisco'):parsed.vendor==='comware'?tr('nav.irf.comware'):parsed.vendor==='aruba'?tr('nav.irf.aruba'):parsed.vendor==='procurve'?tr('nav.irf.default'):parsed.vendor==='fortiswitch'?tr('nav.irf.forti'):parsed.vendor==='juniper'&&parsed.stack?.type==='VC'?'Virtual Chassis':parsed.vendor==='juniper'&&parsed.stack?.type==='MC-LAG'?'Juniper MC-LAG':parsed.vendor==='alcatel'&&parsed.stack?'Alcatel Stack':parsed.vendor==='extreme'&&parsed.stack?'ExtremeStack':parsed.vendor==='brocade'&&parsed.stack?tr('nav.irf.brocade'):parsed.vendor==='dell-os10'&&parsed.stack?.type==='VLT'?tr('nav.irf.dell_vlt'):parsed.vendor==='dell-os10'&&parsed.stack?tr('nav.irf.dell_stack'):tr('nav.irf.default');
  }
  // Show nav items
  ['lbl-result','nav-overview','nav-irf','nav-vlans','nav-vlan-matrix','nav-ports','nav-lacp','nav-routes','nav-routing','nav-vrrp','nav-vxlan','nav-vrfs','nav-dhcp','nav-users','nav-lldp','nav-cabling','nav-stp','nav-acl','nav-security','nav-qos','nav-snmp','nav-audit'].forEach(id=>{
    const el=document.getElementById(id);if(el)el.style.display='';
  });
  // LLDP badge
  const ncLldp=document.getElementById('nc-lldp');
  if(ncLldp){const cnt=(parsed?.lldp||[]).length;ncLldp.textContent=cnt;ncLldp.style.display=cnt?'':'none';}
  // STP badge
  const ncStp=document.getElementById('nc-stp');
  if(ncStp){const cnt=(parsed?.stp?.ports||[]).length;ncStp.textContent=cnt;ncStp.style.display=cnt?'':'none';}
  // ACL badge
  const ncAcl=document.getElementById('nc-acl');
  if(ncAcl){const cnt=(parsed?.acls||[]).length;ncAcl.textContent=cnt;ncAcl.style.display=cnt?'':'none';}
  // Security badge
  const ncSec=document.getElementById('nc-security');
  if(ncSec){const cnt=(parsed?.security||[]).length;ncSec.textContent=cnt;ncSec.style.display=cnt?'':'none';}
  // QoS badge
  const ncQos=document.getElementById('nc-qos');
  if(ncQos){const cnt=(parsed?.qos||[]).length;ncQos.textContent=cnt;ncQos.style.display=cnt?'':'none';}
  // SNMP/Syslog badge
  const ncSnmp=document.getElementById('nc-snmp');
  if(ncSnmp){const cnt=(parsed?.snmp?.communities?.length||0)+(parsed?.snmp?.v3Users?.length||0)+(parsed?.snmp?.hosts?.length||0)+(parsed?.syslog?.servers?.length||0);ncSnmp.textContent=cnt;ncSnmp.style.display=cnt?'':'none';}
  // Audit badge
  const ncAudit=document.getElementById('nc-audit');
  if(ncAudit){const cnt=analyzeSwitchAudit(parsed).length;ncAudit.textContent=cnt;ncAudit.style.display=cnt?'':'none';}

  document.getElementById('nav-upload').classList.remove('active');
}
function updateCounts(){
  if(!parsed)return;
  const ph=parsed.interfaces.filter(i=>i.type==='physical'||i.type==='stack');
  const stackObj=parsed.stack||(parsed.irf?{members:parsed.irf.members}:null);
  setC('nc-irf',stackObj?stackObj.members.length:0);
  const ospfCount=(parsed.ospf||[]).length;
  const bgpCount=(parsed.bgp||[]).length;
  const ripCount=(parsed.rip||[]).length;
  const vrrpCount=(parsed.vrrp||[]).length;
  setC('nc-dhcp',(parsed.dhcp||[]).length);
  setC('nc-routing',ospfCount+bgpCount+ripCount);
  setC('nc-vrrp',vrrpCount);
  setC('nc-vxlan',parsed.vxlan?.vnis?.length||0);
  setC('nc-vlans',parsed.vlans.length);
  setC('nc-ports',ph.length);
  setC('nc-lacp',(parsed.lacp||[]).length);
  setC('nc-routes',parsed.routes.length);
  setC('nc-vrfs',parsed.vrfs.length);
  setC('nc-users',parsed.users.length);
  const stpPorts=(parsed?.stp?.ports||[]).length;
  const ncStp2=document.getElementById('nc-stp');
  if(ncStp2){ncStp2.textContent=stpPorts;ncStp2.style.display=stpPorts?'':'none';}
  const auditCount=analyzeSwitchAudit(parsed).length;
  const ncAudit=document.getElementById('nc-audit');
  if(ncAudit){ncAudit.textContent=auditCount;ncAudit.style.display=auditCount?'':'none';}
}

// 沿用同一張卡片渲染 Arista MLAG／Cisco NX-OS VPC／Juniper MC-LAG（2026-08-19 加入第三種
// type）——概念上都是「雙機互聯冗餘」而非物理堆疊，差別只在欄位名稱與內容，依
// parsed.stack.type 三選一切換要顯示的卡片組
// 單機視角 peer-link 示意 SVG——雙機互聯拓樸（MLAG/VPC/MC-LAG）的對端裝置本身無法從單一
// 設定檔得知完整資訊，這裡只畫「本機」實心節點 + 「對端」節點（有可信的對端 IP/位址欄位時
// 才畫實線＋顯示該值，否則畫虛線＋顯示「未偵測到」），避免虛構對端裝置的身份或狀態
function buildPeerLinkSVG(hostname,peerLabel,peerKnown,linkLabel,tc){
  const W=460,H=200;
  const lx=110,rx=350,cy=100,nodeR=42;
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" style="width:100%;max-width:480px;max-height:210px">`;
  svg+=`<line x1="${lx+nodeR}" y1="${cy}" x2="${rx-nodeR}" y2="${cy}" stroke="${tc}" stroke-width="2.5" stroke-opacity="${peerKnown?0.7:0.35}" ${peerKnown?'':'stroke-dasharray="6,4"'}/>`;
  if(linkLabel)svg+=`<text x="${(lx+rx)/2}" y="${cy-10}" text-anchor="middle" font-size="9" fill="${tc}" font-family="monospace">${esc(linkLabel)}</text>`;
  svg+=`<circle cx="${lx}" cy="${cy}" r="${nodeR}" fill="var(--surface2)" stroke="${tc}" stroke-width="2.5"/>`;
  svg+=`<text x="${lx}" y="${cy-4}" text-anchor="middle" dominant-baseline="middle" font-size="10" font-weight="700" fill="${tc}" font-family="monospace">${esc((hostname||'Local').substring(0,12))}</text>`;
  svg+=`<text x="${lx}" y="${cy+11}" text-anchor="middle" dominant-baseline="middle" font-size="8" fill="var(--text-dim)">Local</text>`;
  const peerCol=peerKnown?tc:'var(--text-muted)';
  svg+=`<circle cx="${rx}" cy="${cy}" r="${nodeR}" fill="var(--surface2)" stroke="${peerCol}" stroke-width="2" ${peerKnown?'':'stroke-dasharray="4,3"'}/>`;
  svg+=`<text x="${rx}" y="${cy-4}" text-anchor="middle" dominant-baseline="middle" font-size="10" font-weight="700" fill="${peerCol}" font-family="monospace">${esc(String(peerLabel).substring(0,14))}</text>`;
  svg+=`<text x="${rx}" y="${cy+11}" text-anchor="middle" dominant-baseline="middle" font-size="8" fill="var(--text-dim)">Peer</text>`;
  svg+='</svg>';
  return svg;
}
function renderAristaMlag(){
  const mlag=parsed.stack;
  if(!mlag)return'<div class="nodata">'+tr('msg.no_data')+'</div>';
  const title=mlag.type==='VPC'?'Cisco NX-OS VPC':mlag.type==='MC-LAG'?'Juniper MC-LAG':mlag.type==='vIST'?'VOSS vIST':parsed.vendor==='cumulus'?'Cumulus MLAG':'Arista MLAG';
  const cards=mlag.type==='VPC'?[
    {t:'VPC Domain',v:mlag.domain,c:'var(--accent)',big:true},
    {t:'Peer Link',v:mlag.peerLink,c:'var(--teal)'},
    {t:'Peer Keepalive',v:mlag.peerKeepalive,c:'var(--green)'},
    {t:'Peer Gateway',v:mlag.peerGateway?'Enabled':'Disabled',c:'var(--purple)'},
  ]:mlag.type==='MC-LAG'?[
    {t:'MC-AE ID',v:mlag.domain,c:'var(--accent)',big:true},
    {t:'ICCP Peer',v:mlag.peerLink||'—',c:'var(--teal)'},
    {t:'Mode',v:mlag.mode||'—',c:'var(--purple)'},
  ]:[
    {t:'Domain ID',v:mlag.domain,c:'var(--accent)',big:true},
    {t:'Peer Link',v:mlag.peerLink,c:'var(--teal)'},
    {t:'Peer Address',v:mlag.peerAddr,c:'var(--green)'},
    {t:'Local Interface',v:mlag.localIntf,c:'var(--purple)'},
  ];
  // 三種類型各自唯一能可信代表「對端」身份的真實欄位（皆為官方語法直接查得的位址/介面，
  // 非憑空捏造）：VPC 用 peer-keepalive 目的 IP；MC-LAG 的 peerLink 本身其實是 ICCP peer IP；
  // MLAG 用官方 peer-address。members[] 陣列本身在 arista/nxos 兩家是寫死的假 primary/
  // secondary 佔位資料（parseAristaMlag()/parseNxosVpc() 皆固定回傳同一組字面值），
  // 刻意不使用，避免示意圖看似真的解析到對端裝置資訊
  let peerLabel=tr('stack.not_detected'),peerKnown=false,linkLabel='';
  if(mlag.type==='VPC'){
    peerKnown=!!(mlag.peerKeepalive&&mlag.peerKeepalive!=='-');
    peerLabel=peerKnown?mlag.peerKeepalive:tr('stack.not_detected');
    linkLabel=mlag.peerLink&&mlag.peerLink!=='-'?mlag.peerLink:'';
  }else if(mlag.type==='MC-LAG'){
    peerKnown=!!mlag.peerLink;
    peerLabel=peerKnown?mlag.peerLink:tr('stack.not_detected');
    linkLabel='ICCP';
  }else{
    peerKnown=!!(mlag.peerAddr&&mlag.peerAddr!=='-');
    peerLabel=peerKnown?mlag.peerAddr:tr('stack.not_detected');
    linkLabel=mlag.peerLink&&mlag.peerLink!=='-'?mlag.peerLink:'';
  }
  const svg=buildPeerLinkSVG(parsed.sys.hostname,peerLabel,peerKnown,linkLabel,'var(--accent)');
  return`<div style="padding:16px;display:flex;flex-direction:column;gap:12px">
    <div class="hint" style="padding:8px 14px;color:var(--text-dim);font-size:11px;background:var(--surface2);border-radius:6px">⚠️ ${tr('topo.single_device_note')}</div>
    <div class="card"><div class="card-head">${title}</div>
      <div style="padding:14px 18px">${svg}</div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;padding:0 18px 14px">
        ${cards.map(c=>`<div class="ov-card"><div class="ov-card-title">${c.t}</div><div style="font-size:${c.big?'22':'18'}px;font-weight:${c.big?'700':'600'};color:${c.c}">${esc(String(c.v))}</div></div>`).join('')}
      </div>
    </div>
  </div>`;
}
// Ruijie VSU（Virtual Switch Unit）堆疊——member+priority+role 為真實解析資料（switch N
// priority P 逐一宣告），但 VSL 鏈路埠（vsl-port 子模式）只能反推「哪個成員有哪些埠」，
// 無法得知具體是哪兩個成員的哪個埠互連（比對官方文件仍查無逐一鏈路的宣告語法），故拓撲圖
// 的節點排列（誰連誰）屬示意佈局非真實鏈路解析，同樣掛上單機視角示意提示
// buildVSUSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）
function renderRuijieVSU(){
  const vsu=parsed.stack;
  if(!vsu)return'<div class="nodata">'+tr('msg.no_data')+'</div>';
  const vslMap={};
  (vsu.vsl||[]).forEach(v=>{vslMap[v.memberId]=v.interfaces;});
  return`<div style="padding:16px;display:flex;flex-direction:column;gap:12px">
    <div class="hint" style="padding:8px 14px;color:var(--text-dim);font-size:11px;background:var(--surface2);border-radius:6px">⚠️ ${tr('topo.single_device_note')}</div>
    <div class="card"><div class="card-head">Ruijie VSU</div>
      <div style="padding:14px 18px">${buildVSUSVG(parsed)}</div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;padding:14px 18px">
        <div class="ov-card"><div class="ov-card-title">Domain</div><div style="font-size:22px;font-weight:700;color:var(--accent)">${esc(vsu.domain)}</div></div>
        <div class="ov-card"><div class="ov-card-title">${tr('stack.member_count')}</div><div style="font-size:22px;font-weight:700;color:var(--teal)">${vsu.members.length}</div></div>
      </div>
    </div>
    <div class="card"><div class="card-head">${tr('irf.member_list_card')}</div>
      <table class="data-tbl" style="margin:4px 18px 14px;width:calc(100% - 36px)">
        <tr><th>ID</th><th>${tr('col.priority')}</th><th>${tr('col.role')}</th><th>VSL</th></tr>
        ${vsu.members.map(m=>{
          const roleClass=m.role==='Active'?'p-master':'p-standby';
          const vslPorts=(vslMap[m.id]||[]).join(', ')||'—';
          return`<tr>
            <td>${pill('p-stack','VSU'+m.id)}</td>
            <td class="mono">${m.priority}</td>
            <td>${pill(roleClass,m.role||'—')}</td>
            <td class="mono">${esc(vslPorts)}</td>
          </tr>`;
        }).join('')}
      </table>
    </div>
  </div>`;
}
let _lacpView='table';
// buildOneLACPSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）
// buildLACPTopo() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）
function renderLACP(){
  const l=parsed.lacp||[];
  if(!l.length)return'<div class="nodata">'+tr('msg.no_lacp')+'</div>';
  const btnS=(a)=>`padding:4px 12px;border-radius:4px;border:1px solid ${a?'var(--accent)':'var(--border)'};cursor:pointer;font-size:12px;background:${a?'var(--accent)':'var(--surface2)'};color:${a?'#fff':'var(--text-dim)'}`;
  const toggle=`<div style="display:flex;gap:6px;padding:12px 18px 0">
    <button onclick="_lacpView='table';navGo('lacp')" style="${btnS(_lacpView==='table')}">${tr('lldp.view_table')}</button>
    <button onclick="_lacpView='topo';navGo('lacp')" style="${btnS(_lacpView==='topo')}">${tr('lldp.view_topo')}</button>
  </div>`;
  if(_lacpView==='topo')return`<div style="flex:1;overflow-y:auto">${toggle}${buildLACPTopo(l)}</div>`;
  function _mb(m){
    const n=typeof m==='string'?m:m.name;
    const lm=typeof m==='object'?m.lacpMode:null;
    const b=lm==='Active'?`<span class="pill p-up" style="font-size:9px;padding:1px 4px;vertical-align:middle;margin-left:2px">${tr('lacp.active')}</span>`:lm==='Passive'?`<span class="pill p-warn" style="font-size:9px;padding:1px 4px;vertical-align:middle;margin-left:2px">${tr('lacp.passive')}</span>`:'';
    return`<span style="white-space:nowrap;margin-right:8px">${esc(n)}${b}</span>`;
  }
  // 修正既有 bug：ProCurve/ArubaOS-Switch 的 parseTrunk() 回傳 members 是逗號/連字號
  // 分隔字串（如 "B5,C4"），非其餘廠牌慣用的陣列形狀（比照 CLAUDE.md 已記載的
  // switch_config_generator 匯入邏輯相容做法），renderLACP() 原本假設 x.members 恆為
  // 陣列，對字串呼叫 .map() 直接拋錯，導致 ProCurve 設備切到 LACP 頁籤整頁崩潰。
  // 同一問題也出現在 exportLACPCSV()／exportHTMLReport()，三處共用 _lacpMembersArr()
  const rows=l.map(x=>{
    const memArr=_lacpMembersArr(x);
    return{
    name:x.name, mode:x.mode||'—', mtu:x.mtu||'—',
    memberCount:memArr.length, members:memArr.map(m=>typeof m==='string'?m:m.name).join(', '),
    name_html:`<span class="mono" style="color:var(--accent3);font-weight:700">${esc(x.name)}</span>`,
    mode_html:`<span class="pill p-info">${esc(x.mode||'—')}</span>`,
    mtu_html:`<span class="mono">${esc(String(x.mtu||'—'))}</span>`,
    memberCount_html:`<span style="color:var(--yellow)">${memArr.length}</span>`,
    members_html:`<div class="mono" style="max-width:420px;white-space:normal">${memArr.map(_mb).join('')}</div>`,
  };});
  const hdrs=[
    {key:'name',  label:tr('lacp.col_name')},
    {key:'mode',  label:tr('lacp.col_mode')},
    {key:'mtu',   label:'MTU'},
    {key:'memberCount',label:tr('lacp.col_members')},
    {key:'members',   label:tr('col.member_port')},
  ];
  tableData=rows; tableKeys=hdrs.map(h=>h.key);
  const {html,count,total}=renderTable(hdrs,rows,null);
  return toggle+mkTbar('search-inp',null,'exportLACPCSV')+
    `<div class="tbl-wrap">${html}</div>
     <div class="tbl-foot"><span>${count} / ${total} ${tr('unit.count')}</span></div>`;
}
// 配線表（XD）：epBuildCablingSheet() 在 switch-analyzer-endpoint.js；終端 MAC／IP 需先在「終端定位」頁
// 貼上同一台（主機名稱相同）的 show 輸出，沒對上時只列設定與 LLDP 欄位
function _cablingLinkText(r){return [r.link,r.phy].filter(Boolean).join(' · ');}
function _cablingEndpointsText(r){
  if(r.uplink)return r.macCount?tr('cab.uplink_n').replace('{n}',r.macCount):tr('ep.uplink');
  return r.endpoints.map(e=>epFmtMac(e.mac)+(e.ip?' '+e.ip:'')).join('; ');
}
function renderCabling(){
  const sheet=epBuildCablingSheet(parsed,epModel);
  const rows=sheet.rows.map(r=>({...r,
    admin:r.shutdown?tr('cab.admin_down'):tr('cab.admin_up'),
    ep:_cablingEndpointsText(r),
    port_html:`<span class="mono" style="font-weight:700">${esc(r.port)}</span>`,
    admin_html:r.shutdown?pill('down',tr('cab.admin_down')):'<span style="color:var(--text-muted)">'+esc(tr('cab.admin_up'))+'</span>',
    // 介面錯誤摘要（XN4，需在終端定位頁貼上同一台的 show interfaces）附在連線狀態下方
    link:_cablingLinkText(r),
    link_html:esc(r.link||'—')+(r.phy?'<br>'+pill('warn',r.phy):''),
    ep_html:r.uplink?pill('warn',_cablingEndpointsText(r)):`<span class="mono">${r.endpoints.map(e=>esc(epFmtMac(e.mac))+(e.ip?' <span style="color:var(--text-dim)">'+esc(e.ip)+'</span>':'')).join('<br>')}</span>`,
  }));
  const hdrs=[
    {key:'port',label:tr('cab.col_port')},{key:'desc',label:tr('cab.col_desc')},{key:'mode',label:tr('cab.col_mode')},
    {key:'vlan',label:'VLAN'},{key:'admin',label:tr('cab.col_admin')},{key:'link',label:tr('cab.col_link')},
    {key:'neighbor',label:tr('cab.col_neighbor')},{key:'ep',label:tr('cab.col_endpoints')},
  ];
  tableData=rows; tableKeys=hdrs.map(h=>h.key);
  const {html,count,total}=renderTable(hdrs,rows,null);
  const note=(sheet.device?tr('cab.ep_matched').replace('{dev}',sheet.device):tr('cab.ep_none')).replace('{page}',tr('nav.endpoint'));
  return `<div style="padding:12px 18px 0"><div style="font-size:14px;font-weight:600;margin-bottom:4px">${esc(tr('cab.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim)">${esc(tr('cab.hint'))} ${esc(note)}</div>
    <button class="btn btn-ghost btn-sm" id="btn-cabling-print" style="margin-top:6px" onclick="printCabling()">${esc(tr('cab.print_btn'))}</button></div>`+
    mkTbar('search-inp',null,'exportCablingCSV')+
    `<div class="tbl-wrap">${html}</div>
     <div class="tbl-foot"><span>${count} / ${total} ${tr('unit.count')}</span></div>`;
}
function exportCablingCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const sheet=epBuildCablingSheet(parsed,epModel);
  dlCSV(sheet.rows.map(r=>[r.port,r.desc,r.mode,r.vlan,r.shutdown?tr('cab.admin_down'):tr('cab.admin_up'),_cablingLinkText(r),r.neighbor,_cablingEndpointsText(r)]),
    [tr('cab.col_port'),tr('cab.col_desc'),tr('cab.col_mode'),'VLAN',tr('cab.col_admin'),tr('cab.col_link'),tr('cab.col_neighbor'),tr('cab.col_endpoints')],
    (parsed.sys.hostname||'switch')+'_cabling.csv');
}
// 配線表列印版（YK）：以 Blob 網址開新分頁顯示 A4 橫式表格，頁面上有列印按鈕（離線也可用）
function printCabling(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const sheet=epBuildCablingSheet(parsed,epModel);
  const rows=sheet.rows.map(r=>({port:r.port,desc:r.desc,mode:r.mode,vlan:r.vlan,admin:r.shutdown?tr('cab.admin_down'):tr('cab.admin_up'),link:_cablingLinkText(r),neighbor:r.neighbor,ep:_cablingEndpointsText(r)}));
  const host=parsed.sys.hostname||'switch';
  const html=epBuildCablingPrintHtml(rows,{lang:_lang==='ja'?'ja':_lang==='en'?'en':'zh-Hant',
    title:tr('cab.title')+' — '+host,print:tr('cab.print_do'),
    meta:tr('cab.print_meta').replace('{host}',host).replace('{time}',new Date().toLocaleString(tkLocale())).replace('{n}',rows.length),
    port:tr('cab.col_port'),desc:tr('cab.col_desc'),mode:tr('cab.col_mode'),vlan:'VLAN',admin:tr('cab.col_admin'),link:tr('cab.col_link'),
    neighbor:tr('cab.col_neighbor'),ep:tr('cab.col_endpoints'),check:tr('cab.print_check'),note:tr('cab.print_note')});
  const url=URL.createObjectURL(new Blob([html],{type:'text/html;charset=utf-8'}));
  const w=window.open(url,'_blank');
  if(!w){URL.revokeObjectURL(url);alert(tr('err.send_popup_blocked'));return;}
  setTimeout(()=>URL.revokeObjectURL(url),60000);
}
function setC(id,v){const el=document.getElementById(id);if(el)el.textContent=v;}
function buildSumCards(){
  if(!parsed)return;
  const ph=parsed.interfaces.filter(i=>i.type==='physical'||i.type==='stack');
  const dn=ph.filter(i=>i.shutdown).length;
  const hyb=ph.filter(i=>i.mode==='hybrid').length;
  const ipSubVlans=parsed.vlans.filter(v=>v.ipSubnets.length>0).length;
  document.getElementById('sum-wrap').innerHTML=[
    [parsed.vendor==='arista'&&parsed.stack?'Arista MLAG':parsed.vendor==='cumulus'&&parsed.stack?'Cumulus MLAG':parsed.vendor==='voss'&&parsed.stack?'VOSS vIST':parsed.vendor==='nxos'&&parsed.stack?'Cisco NX-OS VPC':parsed.vendor==='ruijie'&&parsed.stack?'Ruijie VSU':parsed.vendor==='cisco'?tr('sl.stack_cisco'):parsed.vendor==='aruba'?tr('sl.stack_aruba'):parsed.vendor==='fortiswitch'?tr('sl.stack_forti'):parsed.vendor==='brocade'?tr('sl.stack_brocade'):parsed.vendor==='dell-os10'&&parsed.stack?.type==='VLT'?tr('sl.vlt_node'):parsed.vendor==='dell-os10'?tr('sl.dell_stack'):tr('sl.irf'),parsed.stack?.members?.length || parsed.irf?.members?.length || 0,'var(--accent)','irf'],
    ['VLAN',parsed.vlans.length,'var(--teal)','vlans'],
    [tr('sl.phy_ports'),ph.length,'var(--text)','ports'],
    [tr('sl.enabled'),ph.length-dn,'var(--green)','ports'],
    [tr('sl.disabled'),dn,'var(--red)','ports'],
    [tr('sl.hybrid_ports'),hyb,'var(--purple)','ports'],
    [tr('sl.static_routes'),parsed.routes.length,'var(--yellow)','routes'],
    ['VRF/VPN',parsed.vrfs.length,'var(--teal)','vrfs'],
    ['VLAN-by-IP',ipSubVlans,'var(--orange)','vlans'],
    [tr('sl.users'),parsed.users.length,'var(--text)','users'],
    ...((parsed.ospf||[]).length?[[ tr('sl.ospf'),(parsed.ospf||[]).length,'var(--green)','routing']]:[]),
    ...((parsed.bgp||[]).length?[['BGP AS',(parsed.bgp||[]).length,'var(--accent3)','routing']]:[]),
    ...((parsed.rip||[]).length?[['RIP/RIPv2',(parsed.rip||[]).length,'var(--yellow)','routing']]:[]),
    ...((parsed.vrrp||[]).length?[['VRRP/HSRP',(parsed.vrrp||[]).length,'var(--orange)','vrrp']]:[]),
    ...(parsed.vxlan?.vnis?.length?[['VXLAN VNI',parsed.vxlan.vnis.length,'var(--purple)','vxlan']]:[]),
    ...((parsed.lacp||[]).length?[['LACP/LAG',(parsed.lacp||[]).length,'var(--accent)','lacp']]:[]),
    ...((parsed.dhcp||[]).length?[['DHCP Pool',(parsed.dhcp||[]).length,'var(--teal)','dhcp']]:[]),
  // UX32：數值為 0 的卡片排到後面並淡化（例如單機的堆疊成員、沒用到的 Hybrid／VRF），先看到有內容的項目
  ].map((c,i)=>[c,i]).sort((a,b)=>((a[0][1]===0)-(b[0][1]===0))||a[1]-b[1]).map(([[l,v,c,nav]])=>{const cl=(nav?' clickable':'')+(v===0?' sum-zero':'');const oc=nav?` onclick="navGo('${nav}')"`:'';return`<div class="sum-card${cl}"${oc}><div class="sl">${l}</div><div class="sv" style="color:${c}">${v}</div></div>`;}).join('');
}
function navGo(view){
  currentView=view;
  document.querySelectorAll('.nav-item').forEach(n=>n.classList.remove('active'));
  const el=document.getElementById('nav-'+view);if(el)el.classList.add('active');
  sortCol=null;sortDir=1;
  renderView(view);
}
// 全域搜尋/跳轉（2026-09-14 新增）：不重新發明各分頁既有的子字串比對邏輯，只依序比對
// VLAN id/name→介面名稱/IP→OSPF PID→ACL 名稱→主機名稱決定目標分頁後呼叫既有 navGo()，
// renderView() 完成後該分頁自己的 #search-inp 已存在於 DOM，再把查詢字串塞進去並觸發既有
// onSearchInput()（沿用該分頁本來就有的子字串過濾/高亮，本函式不重複實作）
function doGlobalSearch(){
  if(!parsed)return;
  const raw=(document.getElementById('global-search-inp')?.value||'').trim();
  if(!raw)return;
  const q=raw.toLowerCase();
  let target=null;
  if((parsed.vlans||[]).some(v=>String(v.id).includes(raw)||(v.name||'').toLowerCase().includes(q)))target='vlans';
  else if((parsed.interfaces||[]).some(i=>(i.name||'').toLowerCase().includes(q)||(i.ip||'').includes(raw)))target='ports';
  else if((parsed.ospf||[]).some(o=>String(o.pid||'').includes(raw)))target='routing';
  else if((parsed.acls||[]).some(a=>(a.name||'').toLowerCase().includes(q)))target='acl';
  else if((parsed.sys?.hostname||'').toLowerCase().includes(q))target='overview';
  if(!target)return;
  navGo(target);
  const inp=document.getElementById('search-inp');
  if(inp){inp.value=raw;onSearchInput();}
}
function resetAll(){
  if(exText===null||exText===rawCfgText){exText=null;exResult=null;}
  parsed=null;currentView='upload';
  renderSwqBar();
  renderNextBar();
  document.getElementById('view-upload').classList.add('show');
  document.getElementById('view-result').style.display='none';
  document.getElementById('tb-actions').style.display='none';
  document.getElementById('tb-meta').textContent='';
  const rtEl=document.getElementById('tb-title');if(rtEl)rtEl.textContent=tr('title');
  document.getElementById('paste-area').value='';
  document.getElementById('file-inp').value='';
  document.getElementById('file-chip').style.display='none';
  document.getElementById('nc-irf').textContent='0';
  const vbE=document.getElementById('tb-vendor');if(vbE)vbE.innerHTML='';
  ['lbl-result','nav-overview','nav-irf','nav-vlans','nav-vlan-matrix','nav-ports','nav-lacp','nav-routes','nav-routing','nav-vrrp','nav-vxlan','nav-vrfs','nav-users','nav-lldp','nav-cabling','nav-stp','nav-acl','nav-security','nav-qos','nav-snmp','nav-audit'].forEach(id=>{
    const el=document.getElementById(id);if(el)el.style.display='none';
  });
  document.getElementById('nav-upload').classList.add('active');
}

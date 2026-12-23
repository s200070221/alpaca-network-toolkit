// switch-generator-app.js — 語言、主題、跨工具導覽、彩蛋、範例與角色預設、卡片收合、草稿與交接初始化（RV18-3 由原 app.js 依原順序切出）
// ── i18n ───────────────────────────────────────────────────────────
let _lang='zhTW';
// 翻譯：共用 toolkit-common.js 的 tkTr()（彩蛋語言退回規則、leet／uwu／cat／bean 轉換）
function tr(k) { return tkTr(LANG, _lang, k); }

function applyI18n(root){
  (root||document).querySelectorAll('[data-i18n]').forEach(el=>{el.textContent=tr(el.dataset.i18n);});
  (root||document).querySelectorAll('[data-i18n-ph]').forEach(el=>{el.placeholder=tr(el.dataset.i18nPh);});
  // 只有符號或選項文字的控制項：螢幕閱讀器用的標籤（UX72）
  (root||document).querySelectorAll('[data-i18n-title]').forEach(el=>{el.title=tr(el.dataset.i18nTitle);});
  (root||document).querySelectorAll('[data-i18n-aria]').forEach(el=>{el.setAttribute('aria-label',tr(el.dataset.i18nAria));});
  (root||document).querySelectorAll('.rm-btn[aria-label]').forEach(el=>{el.setAttribute('aria-label',tr('btn.rmRow'));});
}

// 語言偏好跨工具共用（2026-09-29，PB）：共用 localStorage key 'cw_lang'（比照主題 'cw_theme'），
// 只記住三種正式語言；彩蛋語言需各工具各自解鎖，不跨工具帶入。未存過時依瀏覽器語言決定
// 無障礙（UE，2026-09-29 新增）：沒有可存取名稱的輸入欄位，自動關聯到緊鄰的標籤——前一個兄弟元素是
// 沒有 for 的 <label> 時補 for；是 <span> 時以 aria-labelledby 指向它（語言切換後名稱跟著更新）。
// 已有 label／aria／title／placeholder（瀏覽器本身會當名稱）者不動。函式在 toolkit-common.js
function setLang(lang){
  _lang=lang;
  saveLangPref(lang);
  window.renderToolkitVersion&&renderToolkitVersion(lang);
  document.documentElement.lang=lang==='zhTW'?'zh-TW':lang;
  document.querySelectorAll('.lang-btn[data-lang]').forEach(b=>b.classList.toggle('active',b.dataset.lang===lang));
  // 保存當前的設備模型選擇，以防語言切換過程中遺失
  const deviceModelSel=document.getElementById('device-model');
  const savedModelValue=deviceModelSel?deviceModelSel.value:'';
  applyI18n(document);
  document.getElementById('h-title').textContent=tr('title');
  document.title=(window._aprilFools?'🦙 ':'')+tr('title');
  // 更新文件輸入按鈕文本
  document.querySelectorAll('.file-input-btn[data-i18n]').forEach(btn=>{
    btn.textContent=tr(btn.dataset.i18n);
  });
  // 更新文件名文本（如果沒有選檔案）
  const configFileNameEl=document.getElementById('import-config-file-name');
  if(configFileNameEl && configFileNameEl.dataset.i18n && !document.getElementById('import-config-file').files.length){
    configFileNameEl.textContent=tr(configFileNameEl.dataset.i18n);
  }
  // 重新應用設備型號翻譯並恢復選擇
  updateDeviceModelOptions();
  if(deviceModelSel && savedModelValue){
    deviceModelSel.value=savedModelValue;
  }
  updateAppliedModelNotice();
  updateModeOptions(); // 重新翻譯 #classmap-scope-hint 等依語言即時組字串的提示文字
  // 檢查面板的訊息在驗證當下組成，切換語言時重新驗證一次重繪
  const vp=document.querySelector('.validation-panel');
  if(vp)showValidationResults(validateForm(),vp.dataset.fromImport==='1');
  if(window.ifrRender)ifrRender();  // 介面改名提示列（XN216，convert-ui.js）
  if(typeof renderBulkView==='function')renderBulkView();  // 批量結果清單隨語言重繪
  if(window.genWizard)genWizard.refresh();  // 精靈摘要與不支援說明（XN252）
  renderFromFwgen();
}
// 防火牆設定產生器送來的 VLAN（UX89）：說明來源並提醒上行埠是預設值，切換語言時重繪
function renderFromFwgen(){
  const d=window._swFromFwgen;
  if(!d)return;
  showImportMsg(tr('msg.fromFwgen').replace('{n}',d.n).replace('{p}',d.p).replace('{a}',d.a).replace('{ports}',tkJoin(d.ports)),false);
}

// ── theme ──────────────────────────────────────────────────────────

function setTheme(t){document.body.dataset.theme=t;const b=document.getElementById('theme-btn');if(b)b.textContent=t==='light'?'🌙':'☀️';localStorage.setItem('cw_theme',t);}
(function(){const s=localStorage.getItem('cw_theme');const p=s||(window.matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');if(p==='light')setTheme('light');})();
window.addEventListener('beforeprint',function(){
  const o=document.getElementById('output');
  if(!o)return;
  const pre=document.createElement('pre');
  pre.id='output-print';
  pre.textContent=o.value;
  pre.style.cssText="white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;border:1px solid #ccc;padding:12px;background:#fff;color:#000";
  o.insertAdjacentElement('afterend',pre);
});
window.addEventListener('afterprint',function(){
  const pre=document.getElementById('output-print');
  if(pre)pre.remove();
});

// ── 彩蛋 toast ─────────────────────────────────────────────────────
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

// showEggToast() 在共用 toolkit-common.js（RV20）

// ── 彩蛋：羊駝飄落動畫 ─────────────────────────────────────────────
function startRain(alpaca){
  const items=['🦙','🦙','🦙','🐑','🌿'];
  const duration=3000,count=40;
  for(let i=0;i<count;i++){
    setTimeout(()=>{
      const el=document.createElement('div');
      el.className='rain-item';
      el.textContent=items[Math.floor(Math.random()*items.length)];
      el.style.left=Math.random()*100+'vw';
      el.style.animationDuration=(1.5+Math.random()*2)+'s';
      el.style.animationDelay=(Math.random()*1.5)+'s';
      document.body.appendChild(el);
      setTimeout(()=>el.remove(),4000);
    },Math.random()*duration*0.8);
  }
}

function eggMouseOver(){
  const messages=tr('egg.mini_msgs').split('|');
  const hint=document.querySelector('.mini-alpaca-hint');
  if(hint){
    hint.textContent=messages[Math.floor(Math.random()*messages.length)];
  }
}

// ── 名詞解釋 tooltip ───────────────────────────────────────────────
(function(){
  const _t=document.createElement('div');
  _t.className='global-tip';
  document.body.appendChild(_t);
  document.addEventListener('mouseover',function(e){
    const el=e.target.closest('[data-tip]');
    if(!el)return;
    _t.textContent=el.dataset.tip;
    _t.style.display='block';
    const r=el.getBoundingClientRect(),tw=_t.offsetWidth,th=_t.offsetHeight;
    let x=r.left+r.width/2-tw/2;
    x=Math.max(8,Math.min(x,window.innerWidth-tw-8));
    const y=r.top-th-8;
    _t.style.left=x+'px';
    _t.style.top=(y<8?r.bottom+8:y)+'px';
  });
  document.addEventListener('mouseout',function(e){
    if(e.target.closest('[data-tip]'))_t.style.display='none';
  });
  document.addEventListener('scroll',function(){_t.style.display='none';},true);
})();

// ── 彩蛋：羊駝 3 連擊解鎖克林貢 ─────────────────────────────────────
(function(){
  let _kN=0,_kT;
  document.addEventListener('click',function(e){
    const ac=document.getElementById('mini-alpaca');
    if(!ac||(!ac.contains(e.target)&&ac!==e.target))return;
    clearTimeout(_kT);_kN++;
    _kT=setTimeout(function(){_kN=0;},2000);
    if(_kN>=3){
      _kN=0;
      document.getElementById('lang-klingon').style.display='block';
      setLang('tlh');
      const t=document.createElement('div');t.className='qapla-toast';
      t.textContent="🖖 Qapla'! tlhIngan Hol DaghojneS!";
      document.body.appendChild(t);
      t.addEventListener('animationend',function(ev){if(ev.animationName==='qapla-out')t.remove();});
    }
  });
})();

// ── 彩蛋：Konami Code → Matrix Rain ─────────────────────────────────
(function setupKonami(){
  const SEQ=[38,38,40,40,37,39,37,39,66,65]; // ↑↑↓↓←→←→BA
  let idx=0;
  document.addEventListener('keydown',e=>{
    idx=(e.keyCode===SEQ[idx])?idx+1:0;
    if(idx===SEQ.length){idx=0;startMatrixRain();}
  });
})();

function startMatrixRain(){ tkMatrixRain(['VLAN','TRUNK','ACCESS','STP','LACP','OSPF','BGP','VRRP','VLT','IRF','VSF','MAC','ARP','ACL','QoS','PVID','TAGGED','DHCP','SNMP','REDACTED_SECRET','10.x.x.x','██████████','░░░░░░░░░░']); }   // 共用 toolkit-common.js（RV20），這裡只留字詞

// ── 彩蛋：lang-egg 代表物三連擊 ──────────────────────────────────────
const _EGG={
  'egg-pirate':{lang:'pirate',btn:'lang-pirate',toast:"☠️ Ahoy! Ye be speakin' pirate now, matey! Arr!"},
  'egg-emoji': {lang:'emoji', btn:'lang-emoji', toast:'🌈✨🎉 3moji mod3 4ctiv4t3d! 🦄💫🌟'},
  'egg-bureau':{lang:'bureau',btn:'lang-bureau',toast:'📋 啟動跨部門作業流程。本系統正式進入公文模式。請依規定格式呈現。'},
  'egg-cat':   {lang:'cat',   btn:'lang-cat',   toast:'🐱 Nyaa~！喵語模式啟動了喵！meow meow owo'},
  'egg-bean':  {lang:'bean',  btn:'lang-bean',  toast:'🥕🫛🌽 豆語模式啟動！蔬菜智慧已降臨！🌽🫛🥕'},
  'egg-alpaca':{lang:'alpaca',btn:'lang-alpaca',toast:'🦙 咩咩咩！羊咩碼啟動-aca！上傳咩設咩定-aca！🦙'},
  'egg-yanse': {lang:'yanse', btn:'lang-yanse', toast:'💀 overtime detected...厭世工程師模式啟動，反正早晚都要加班'},
  'egg-leet':  {lang:'leet',  btn:'lang-leet',  toast:'1337 5P34K 4C71V473D. H4X0R M0D3 0N.'},
  'egg-uwu':   {lang:'uwu',   btn:'lang-uwu',   toast:'🐾 Hewwo fwend~ UwU wanguage activeated! OwO'},
  'egg-wuxia': {lang:'wuxia', btn:'lang-wuxia', toast:'⚔️ 武林秘笈已然出鞘！江湖兒女，且看今朝！'},
};
const _eN={},_eT={};
function initEggListeners(){
  const eggs=document.querySelectorAll('.lang-egg');
  eggs.forEach(function(el){
    if(!_eN[el.id]) _eN[el.id]=0;
    el.addEventListener('click',function(){
      clearTimeout(_eT[el.id]);
      _eN[el.id]++;
      _eT[el.id]=setTimeout(function(){_eN[el.id]=0;},1500);
      if(_eN[el.id]>=3){
        _eN[el.id]=0;
        const c=_EGG[el.id];
        if(c){
          const btn=document.getElementById(c.btn);
          if(btn) btn.style.display='block';
          setLang(c.lang);
          showEggToast(c.toast);
        }
      }
    });
  });
}
window.addEventListener('load',function(){
  initEggListeners();
});

// 範例資料：原本在頁面載入時無條件自動填入，會混進使用者實際輸出（不需要的 OSPF/BGP/RIP
// 等區塊被誤當成必填），改為「載入範例資料」按鈕觸發，讓表單預設維持空白
function loadExampleData(){
  addVlanRow('10','Management');
  addVlanRow('20','Server');
  addVlanRow('30','Stub','10.30.0.1/24');
  addIfaceRow('GigabitEthernet1/0/1','trunk');
  rowsOf('#iface-body tr')[rowsOf('#iface-body tr').length-1].querySelector('.i-trunk-vlans').value='10 20';
  addIfaceRow('GigabitEthernet1/0/2','hybrid');
  rowsOf('#iface-body tr')[rowsOf('#iface-body tr').length-1].querySelector('.i-hy-untagged').value='10';
  rowsOf('#iface-body tr')[rowsOf('#iface-body tr').length-1].querySelector('.i-hy-tagged').value='20';
  rowsOf('#iface-body tr')[rowsOf('#iface-body tr').length-1].querySelector('.i-hy-pvid').value='10';
  addAreaRow('0.0.0.0','192.168.10.0','0.0.0.255','normal');
  addAreaRow('1.1.1.1','10.30.0.0','0.0.0.255','stub');
  document.getElementById('ospf-pid').value='1';
  document.getElementById('ospf-rid').value='1.1.1.1';
  document.getElementById('bgp-asn').value='65000';
  document.getElementById('bgp-rid').value='1.1.1.1';
  document.getElementById('bgp-networks').value='192.168.10.0/24';
  addBgpPeerRow('192.168.10.2','65001','Upstream-ISP');
  document.getElementById('rip-pid').value='1';
  document.getElementById('rip-version').value='2';
  document.getElementById('rip-networks').value='10.0.0.0';
  document.getElementById('rip-redist').value='static';
  addRouteRow('0.0.0.0/0','192.168.10.254');
  addLacpRow('1','active','GigabitEthernet1/0/3 GigabitEthernet1/0/4');
  addVrrpRow('10','192.168.10.1/24','10','192.168.10.254','150',true);
  generate();
}
window.loadExampleData=loadExampleData;

// 快速開始（第二十九輪 NU10）：用途範本＋只展開有資料的卡片
// 用途範本依目前介面表格（先選常用機種）取代 VLAN、介面模式與 LACP／VRRP／OSPF／路由表格；
// 廠牌不支援的功能（VENDOR_INCAPABLE 或卡片隱藏）不填。位址皆為私有網段範例
function _cardUsable(id,key){
  const el=document.getElementById(id);
  const card=el&&(el.closest('.card')||el);
  if(!card||getComputedStyle(card).display==='none')return false;
  return !key||!(VENDOR_INCAPABLE[currentVendor()]||[]).includes(key);
}
const OSPF_WILDCARD_VENDORS=['comware','cisco','arista','ruijie','netgear','planet'];
function _unsupported(key){return (VENDOR_UNSUPPORTED[currentVendor()]||[]).includes(key);}
// role／opt 由精靈（XN251，switch-generator-wizard.js）傳入；沒有參數時與原本相同，讀用途選單並套用範例值。
// opt：{hostname, vlans:[{id,name}], mgmt:{vlan,ip}, gw, upCount}，由 genWizardPlan() 驗證過；回傳 true＝已套用
function applyRolePreset(roleArg,opt){
  const role=roleArg||document.getElementById('role-preset').value;
  const msg=document.getElementById('role-msg');
  if(!role)return false;
  const ports=rowsOf('#iface-body tr').filter(r=>{const n=(r.querySelector('.i-name')?.value||'').trim();return n&&!/mgmt|management|^me\d|^fxp|^em\d|^meth|^eth0$/i.test(n);});
  if(ports.length<3){msg.textContent=tr('qs.needModel');return false;}
  const nUp=opt&&opt.upCount===1?1:2,up=ports.slice(-nUp),down=ports.slice(0,-nUp);
  const setIf=(r,mode,vlans,desc)=>{
    r.querySelector('.i-mode').value=mode;
    if(mode==='access')r.querySelector('.i-access-vlan').value=vlans;else r.querySelector('.i-trunk-vlans').value=vlans;
    r.querySelector('.i-desc').value=desc;
  };
  const upNames=up.map(r=>r.querySelector('.i-name').value.trim());
  let ospfManual=false;
  // 換用途時先清掉其他範本填過的表格，避免殘留
  ['vlan-body','vrrp-body','area-body','route-body','lacp-body'].forEach(id=>{const b=document.getElementById(id);if(b)b.innerHTML='';});
  document.getElementById('ospf-pid').value='';document.getElementById('ospf-rid').value='';
  const hn=document.getElementById('hostname');
  if(opt&&opt.hostname)hn.value=opt.hostname;
  else if(!hn.value.trim()||/^SW-(CORE|AGG|ACC)-01$/.test(hn.value.trim()))hn.value={access:'SW-ACC-01',agg:'SW-AGG-01',core:'SW-CORE-01'}[role];
  let aggNoVrrp=false;
  if(opt){
    // 精靈：使用者 VLAN＋管理 VLAN（帶管理位址）；接入埠放第一個使用者 VLAN，其餘 trunk 帶全部 VLAN；有閘道時加預設路由。
    // 匯聚的閘道位址與 VRRP 依網段而定，精靈不猜，留給使用者在 VRRP 卡片填
    const ids=opt.vlans.map(v=>v.id).concat([opt.mgmt.vlan]).sort((a,b)=>a-b).join(' ');
    opt.vlans.forEach(v=>addVlanRow(String(v.id),v.name));
    addVlanRow(String(opt.mgmt.vlan),'Mgmt',opt.mgmt.ip);
    if(role==='access'){down.forEach(r=>setIf(r,'access',String(opt.vlans[0].id),'User'));up.forEach(r=>setIf(r,'trunk',ids,'Uplink'));}
    else if(role==='agg'){down.forEach(r=>setIf(r,'trunk',ids,'Downlink'));up.forEach(r=>setIf(r,'trunk',ids,'Uplink'));aggNoVrrp=true;}
    else{
      ports.forEach(r=>setIf(r,'trunk',ids,'Core'));
      // 核心：OSPF 宣告管理網段（只在「網段＋萬用遮罩」的廠牌自動填）
      if(OSPF_WILDCARD_VENDORS.includes(currentVendor())&&_cardUsable('ospf-card','ospf')&&!_unsupported('ospf')){
        const [ip,len]=opt.mgmt.ip.split('/'),n=ip.split('.').reduce((a,x)=>a*256+(+x),0),mask=len==='0'?0:(0xffffffff<<(32-len))>>>0;
        const q=v=>[24,16,8,0].map(k=>(v>>>k)&255).join('.');
        document.getElementById('ospf-pid').value='1';document.getElementById('ospf-rid').value=ip;
        addAreaRow('0.0.0.0',q((n&mask)>>>0),q((~mask)>>>0),'normal');
      }else ospfManual=true;
    }
    if(opt.gw&&_cardUsable('route-body')&&!_unsupported('routes'))addRouteRow('0.0.0.0/0',opt.gw);
  }else if(role==='access'){
    addVlanRow('10','Data');addVlanRow('20','Voice');addVlanRow('99','Mgmt','192.168.99.11/24');
    down.forEach(r=>setIf(r,'access','10','User'));up.forEach(r=>setIf(r,'trunk','10 20 99','Uplink'));
    if(_cardUsable('route-body')&&!_unsupported('routes'))addRouteRow('0.0.0.0/0','192.168.99.1');
  }else if(role==='agg'){
    const vrrp=_cardUsable('vrrp-card','vrrp')&&!_unsupported('vrrp');
    addVlanRow('10','Data',vrrp?'':'192.168.10.1/24');addVlanRow('20','Voice',vrrp?'':'192.168.20.1/24');addVlanRow('99','Mgmt','192.168.99.2/24');
    down.forEach(r=>setIf(r,'trunk','10 20 99','Downlink'));up.forEach(r=>setIf(r,'trunk','10 20 99','Uplink'));
    if(vrrp){addVrrpRow('10','192.168.10.2/24','10','192.168.10.1','110',true);addVrrpRow('20','192.168.20.2/24','20','192.168.20.1','110',true);}
  }else{
    addVlanRow('99','Mgmt','192.168.99.1/24');addVlanRow('100','Core-Link','10.255.0.1/30');
    ports.forEach(r=>setIf(r,'trunk','99 100','Core'));
    // Area 表格的 Network 欄位各廠牌語意不同（介面名稱、VLAN 名稱、CIDR），只在「網段＋萬用遮罩」的廠牌自動填入
    if(OSPF_WILDCARD_VENDORS.includes(currentVendor())&&_cardUsable('ospf-card','ospf')&&!_unsupported('ospf')){
      document.getElementById('ospf-pid').value='1';document.getElementById('ospf-rid').value='10.255.255.1';
      addAreaRow('0.0.0.0','10.255.0.0','0.0.0.3','normal');addAreaRow('0.0.0.0','192.168.99.0','0.0.0.255','normal');
    }else ospfManual=true;
  }
  // LACP 成員以空白分隔，埠名本身含空白的廠牌（如 Ruijie、Planet）不填
  if(upNames.length>1&&_cardUsable('lacp-body')&&!_unsupported('lacp'))addLacpRow('1','active',lacpMembersText(upNames));
  updateIfaceTableDisplay();
  applyI18n(document.getElementById('lacp-body')||document);
  generate();
  // 精靈的位址是使用者填的，不顯示「位址為範例」的範本提示
  msg.textContent=[opt?'':tr('qs.applied'),ospfManual?tr('qs.ospfManual'):'',aggNoVrrp?tr('gw.agg_vrrp'):''].filter(Boolean).join(' ');
  return true;
}
window.applyRolePreset=applyRolePreset;

const FOLD_KEEP=['sec.import','sec.sys','sec.vlan','sec.iface','sec.auditPreview','sec.output'];
function _cardHasData(card){
  // 清單容器（模板清單等）的空白提示列（class 以 -empty 結尾）不算資料
  if([...card.querySelectorAll('tbody[id$="-body"],[id$="-list"]')].some(b=>[...b.children].some(c=>!/-empty\b/.test(c.className))))return true;
  return [...card.querySelectorAll('input,textarea')].some(el=>{
    if(el.type==='file'||el.type==='button')return false;
    if(el.type==='checkbox'||el.type==='radio')return el.checked!==el.defaultChecked;
    return el.value.trim()!==''&&el.value!==el.defaultValue;
  });
}
function _toggleCard(card){
  const folded=card.classList.toggle('folded');
  card.dataset.userOpen=folded?'':'1';
  card.dataset.userClosed=folded?'1':'';
  card.firstElementChild.setAttribute('aria-expanded',String(!folded));
}
// 驗證失敗時把含錯誤欄位的卡片展開，避免錯誤藏在收合的卡片裡
function _unfoldInvalid(){
  document.querySelectorAll('.card.folded .invalid').forEach(el=>{
    const card=el.closest('.card');
    card.classList.remove('folded');card.dataset.userOpen='1';card.dataset.userClosed='';
    if(card.firstElementChild)card.firstElementChild.setAttribute('aria-expanded','true');
  });
}
// 精簡模式：沒有資料、使用者也沒手動展開的功能卡片收合；點標題（或 Enter／空白鍵）展開
function refreshCardFold(){
  const on=document.getElementById('compact-cards')?.checked;
  document.querySelectorAll('.wrap>.card').forEach(card=>{
    const h=card.firstElementChild;
    if(!h||h.tagName!=='H2'||FOLD_KEEP.includes(h.dataset.i18n))return;
    if(!card.dataset.foldInit){
      card.dataset.foldInit='1';card.classList.add('foldable');
      h.setAttribute('role','button');h.tabIndex=0;
      h.addEventListener('click',e=>{if(!e.target.closest('button,a,input,select,label'))_toggleCard(card);});
      h.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();_toggleCard(card);}});
    }
    const fold=!!on&&(!!card.dataset.userClosed||(!card.dataset.userOpen&&!_cardHasData(card)));
    card.classList.toggle('folded',fold);
    h.setAttribute('aria-expanded',String(!fold));
  });
}
window.refreshCardFold=refreshCardFold;

// ── init ───────────────────────────────────────────────────────────
// 初始化流程：確保所有依賴都已加載

// 第一步：設置語言，但延遲 device-model 更新
_lang=loadLangPref();
document.documentElement.lang=_lang==='zhTW'?'zh-TW':_lang;
document.querySelectorAll('.lang-btn[data-lang]').forEach(b=>b.classList.toggle('active',b.dataset.lang===_lang));
applyI18n(document);
document.getElementById('h-title').textContent=tr('title');
autoLabelControls();
document.title=(window._aprilFools?'🦙 ':'')+tr('title');

// 第二步：確保 vendor 下拉有正確的初始值
const vendorSel=document.getElementById('vendor');
const deviceModelSel=document.getElementById('device-model');
if(!vendorSel.value) vendorSel.value='comware';

// 第三步：填充 device-model 下拉（applyI18n 後立即調用）
updateDeviceModelOptions();
if(typeof tkSelectFilter==='function')tkSelectFilter(deviceModelSel);   // 型號多時可輸入篩選（UX79）
if(typeof tkModelCompare==='function')tkModelCompare(deviceModelSel,v=>findDeviceModel(currentVendor(),v),()=>rowsOf('#iface-body tr').length>0&&!(document.getElementById('device-model-keep')||{}).checked,
  (av,bv,T)=>{ // 目前介面表有幾個埠不在兩個型號（XN274）
    const used=rowsOf('#iface-body tr').map(r=>(r.querySelector('.i-name')?.value||'').trim()).filter(Boolean);
    if(!used.length)return [];
    const mis=v=>{const set=getModelPortSet(currentVendor(),v);return set?tkMisfitPorts(used,n=>isKnownModelPort(n,set)):{n:0,sample:[]};};
    const a=mis(av),b=mis(bv);
    return [{label:T.misfit,a:tkMisfitText(a),b:tkMisfitText(b),diff:a.n!==b.n}];
  });   // 型號並排比較（XN272）；改用會重建介面表時提醒（UX81）
{const kb=document.getElementById('device-model-keep');if(kb)kb.addEventListener('change',()=>{const b=deviceModelSel._tkCompare;if(b&&b._tkRender)b._tkRender();});}

// 第四步：其餘初始化
updateModeOptions();
updateIfaceTableDisplay();
updateAppliedModelNotice();
renderTemplateList();
['acl','qos','security'].forEach(renderSectionTemplateSelect);
generate(false,true);

// 稽核發現→產生器修復預填跨工具聯動（2026-09-15 新增）：switch_analyzer 的「修復」按鈕經
// `_sendToGenerator(findingId)` 帶入 focusFindingId，本工具收到後捲動並短暫高亮對應卡片——
// 卡片層級聚焦而非逐欄位精確定位（多數發現的受影響對象是「一組介面/使用者」而非單一表單欄位，
// 精確逐項定位需要額外的列比對邏輯，工作量遠超本輪範圍）；VLAN1/未用VLAN殘留 trunk/缺描述
// 三項因調整點都在 Interface 表格（access/native VLAN、trunk allowed vlan、描述欄位皆在同一
// 表格），聚焦同一個 `#iface-table`，其餘 7 項各自對應到已存在 id 的卡片。找不到對應 id
// 時安靜略過（如 REMOVED 或未來重新命名 DOM id 的情境），不拋錯
const REMEDIATION_FOCUS_MAP={
  'weak-pwd':'users-card','stp-no-bpduguard':'stp-card','stp-portfast-trunk':'stp-card',
  'stp-uplink-no-rootguard':'stp-card','vlan1-inuse':'iface-table','security-off':'security-card',
  'acl-any-any':'acl-card','unused-vlan-trunk':'iface-table','lacp-member-mismatch':'lacp-body',
  'if-no-desc':'iface-table',
  // 2026-09-16 新增：SNMP 社群／Telnet 停用欄位皆在同一張卡片
  'snmp-default-name':'snmp-syslog-card','telnet-mgmt':'snmp-syslog-card',
};
function _focusRemediationField(findingId){
  const targetId=REMEDIATION_FOCUS_MAP[findingId];
  if(!targetId)return;
  const el=document.getElementById(targetId);
  if(!el)return;
  const card=el.closest('.card')||el;
  if(card.classList.contains('folded')){card.classList.remove('folded');card.dataset.userOpen='1';}
  card.scrollIntoView({behavior:'smooth',block:'center'});
  card.classList.add('remediation-focus');
  setTimeout(()=>card.classList.remove('remediation-focus'),2500);
}

// network_analyzer 拖放交接：比照 firewall_analyzer/switch_analyzer 既有 `_netAnalyzer_pending`
// 讀取慣例（10 秒新鮮度檢查＋讀取後即刻 removeItem，避免重複帶入）。此工具原本完全沒有接收端
// 程式碼，使用者從 network_analyzer 拖放檔案後手動選擇本工具，內容會被靜默丟棄、只看到空白表單
// （2026-07-26 全工具再稽核發現並修復）。本工具沒有像其餘三工具那樣的「view」切換機制，
// 匯入卡片本來就常駐頁面上，故只需帶入 #import-text 並呼叫既有的 parseAndImport()
// 2026-09 資安審查修復：JSON 解析失敗／已過期的 key 一律清除（不論是否為本工具負責消費），讓
// 任一工具頁面被開啟都能順手清掉整個交接命名空間裡的殘留，縮小放棄交接流程後明碼機敏內容殘留的
// 曝險窗口。
// 2026-09（Phase 4 第 16／18 項）：本工具現在會消費 `_netAnalyzer_anonResult`（config_anonizer
// `TOOL_HREFS` 新增本工具為第三個轉送目標）與新的結構化交接 key `_netAnalyzer_swParsedModel`
// （switch_analyzer 的 `_sendToGenerator()` 直接送出已解析好的 parsed 物件，保真度優於純文字
// 交接——純文字這條路只能靠本工具內建的 `BasicParser` 重新解析，僅涵蓋 4 廠牌 VLAN/Interface
// access/trunk，見 `parseAndImport()`）。`_netAnalyzer_anonThenOpen` 本工具仍非其消費目標，
// 僅在過期時順手清掉。
(function(){
  // 交接 key 清單與過期清理在共用 toolkit-common.js（RV20）
  var parsed = tkHandoffScan();

  // 結構化交接優先權最高：直接呼叫 applyParsedConfigToForm()，略過 parseAndImport() 對原始
  // 文字的重新解析
  // 拓樸設計頁「全部送到產生器」（XN218）：全部 script 載入後才逐台產生（genBatchFromDesign 用到後面檔案的函式）
  var batch = parsed['_netAnalyzer_swParsedBatch'];
  if (batch && Array.isArray(batch.items) && batch.items.length) {
    localStorage.removeItem('_netAnalyzer_swParsedBatch');
    window._cwHandoffImported = true;
    document.addEventListener('DOMContentLoaded', function () { genBatchFromDesign(batch.items.slice(0, 50), batch.workOrder, batch.design); snapshotImportedModel(); });
    return;
  }
  var swModel = parsed['_netAnalyzer_swParsedModel'];
  if (swModel && swModel.parsed) {
    localStorage.removeItem('_netAnalyzer_swParsedModel');
    var p = swModel.parsed;
    var fnameEl2 = document.getElementById('import-config-file-name');
    if (fnameEl2 && swModel.name) fnameEl2.textContent = swModel.name;
    window._cwHandoffImported = true;
    applyHandoffModel(swModel);
    snapshotImportedModel();
    if(swModel.from==='fwgen'){
      const ifs=Array.isArray(p.interfaces)?p.interfaces:[];
      // trunk 為上行埠、access 為範例埠（XN298）
      const tr2=ifs.filter(x=>x.mode==='trunk');
      window._swFromFwgen={n:Array.isArray(p.vlans)?p.vlans.length:0,p:tr2.length,a:ifs.filter(x=>x.mode==='access').length,ports:tr2.map(x=>String(x.name||'')).slice(0,4)};
      renderFromFwgen();
    }
    // LLDP／CDP 鄰居（XN46，交換器分析頁貼上的鄰居表）：只存記憶體，轉換卡片第一次顯示時才對到介面名稱
    window._swcNb = Array.isArray(p.lldp) && p.lldp.length ? { lldp: p.lldp } : null;
    if (swModel.focusFindingId) _focusRemediationField(swModel.focusFindingId);
    // 跨廠牌轉換（XN39）：展開轉換卡片。本段在載入時執行，swcRender() 在後面的 -convert-ui.js，
    // 等全部 script 載入完（DOMContentLoaded）再呼叫；setTimeout 可能在兩個 script 之間就執行（RV18-3）
    if (swModel.convert) document.addEventListener('DOMContentLoaded', function () { var d = document.getElementById('swconv-details'); if (d) { d.open = true; swcRender(); d.scrollIntoView({ block: 'start' }); } });
    return;
  }

  var ownData = parsed['_netAnalyzer_pending'] || parsed['_netAnalyzer_anonResult'];
  if (!ownData) return;
  localStorage.removeItem(parsed['_netAnalyzer_pending'] ? '_netAnalyzer_pending' : '_netAnalyzer_anonResult');
  var ta = document.getElementById('import-text');
  if (ta) ta.value = ownData.text;
  var fnameEl = document.getElementById('import-config-file-name');
  if (fnameEl && ownData.name) fnameEl.textContent = ownData.name;
  window._cwHandoffImported = true;
  parseAndImport();
})();

// 表單草稿自動暫存（2026-09-24 新增）：任何輸入／變更／按鈕點擊後延遲 1 秒以 collectModel()
// 快照存到 localStorage 'cw_draft'（空白表單不存，見 draftModelHasContent()）。下次開頁若有
// 草稿，在免責提示下方顯示非阻擋式提示列讓使用者選擇還原或捨棄；提示列尚未回應前暫停自動暫存，
// 避免使用者一開始動表單就把還沒還原的舊草稿覆蓋掉。本次開頁若是其他工具交接匯入
// （window._cwHandoffImported），不顯示提示以免與剛匯入的內容混淆，草稿仍保留到下次
const DRAFT_KEY='cw_draft';
let _draftTimer=null,_draftPending=false,_draftExportedSnapshot=null;
function saveDraftNow(){
  if(_draftPending)return;
  try{
    const model=collectModel();
    // 已下載／複製過的同一份表單內容不再存回草稿（見 clearDraftAfterExport()）；表單一有變動就恢復暫存
    if(_draftExportedSnapshot!==null&&JSON.stringify(model)===_draftExportedSnapshot)return;
    _draftExportedSnapshot=null;
    if(!draftModelHasContent(model)){localStorage.removeItem(DRAFT_KEY);return;}
    // 密碼與金鑰類欄位不存進草稿（XN104，stripDraftSecrets() 在 validate.js）
    const st=stripDraftSecrets(model);
    localStorage.setItem(DRAFT_KEY,JSON.stringify({ts:Date.now(),model:st.model,secretsOmitted:st.n}));
  }catch(e){/* localStorage 不可用或表單狀態異常時略過，不影響操作 */}
}
function saveDraftSoon(){clearTimeout(_draftTimer);_draftTimer=setTimeout(saveDraftNow,1000);}
// 下載或複製產生結果後清除草稿（2026-09-24 新增）：工作已完成，下次開頁不必再提示還原。
// 下載／複製本身是按鈕點擊，會觸發上面的自動暫存，故記下當下表單快照，內容未變動前不再存回
function clearDraftAfterExport(){
  try{
    _draftExportedSnapshot=JSON.stringify(collectModel());
    localStorage.removeItem(DRAFT_KEY);
  }catch(e){/* 略過 */}
}
function _closeDraftBanner(){const b=document.getElementById('draft-banner');if(b)b.remove();_draftPending=false;}
function restoreDraft(){
  try{const d=JSON.parse(localStorage.getItem(DRAFT_KEY)||'null');if(d&&d.model)applyModelToForm(d.model);}catch(e){}
  _closeDraftBanner();
}
function discardDraft(){try{localStorage.removeItem(DRAFT_KEY);}catch(e){}_closeDraftBanner();}
(function(){
  let d=null;
  try{d=JSON.parse(localStorage.getItem(DRAFT_KEY)||'null');}catch(e){d=null;}
  // 舊版草稿可能含機密欄位（XN104 之前）：讀到時先清空並寫回，之後只留去除後的內容
  if(d&&d.model){
    try{
      const st=stripDraftSecrets(d.model);
      if(st.n){d.model=st.model;d.secretsOmitted=(d.secretsOmitted||0)+st.n;localStorage.setItem(DRAFT_KEY,JSON.stringify(d));}
    }catch(e){/* 略過 */}
  }
  if(d&&d.model&&draftModelHasContent(d.model)&&!window._cwHandoffImported){
    _draftPending=true;
    const notice=document.querySelector('.notice');
    const bar=document.createElement('div');
    bar.id='draft-banner';bar.className='notice';
    bar.style.cssText='display:flex;align-items:center;gap:10px;flex-wrap:wrap';
    const txt=document.createElement('span');
    txt.textContent=tr('draft.found').replace('{time}',new Date(d.ts).toLocaleString(tkLocale())).replace('{name}',d.model.sysname||'-')
      +(d.secretsOmitted>0?' '+tr('draft.secrets_omitted').replace('{n}',d.secretsOmitted):'');
    const bR=document.createElement('button');bR.className='add-btn';bR.textContent=tr('draft.restore');bR.onclick=restoreDraft;
    const bD=document.createElement('button');bD.className='add-btn';bD.textContent=tr('draft.discard');bD.onclick=discardDraft;
    bar.append(txt,bR,bD);
    if(notice&&notice.parentNode)notice.parentNode.insertBefore(bar,notice.nextSibling);else document.body.prepend(bar);
  }
  document.addEventListener('input',saveDraftSoon);
  document.addEventListener('change',saveDraftSoon);
  document.addEventListener('click',e=>{if(e.target.closest&&e.target.closest('button'))saveDraftSoon();});
})();

// 名詞小辭典在共用 toolkit-common.js 的 tkGlossary()；產生器另補表格列輸入欄的 aria-label
(function(){
  // UX34：表格列內的輸入欄沒有可讀名稱（螢幕報讀只念「編輯文字」），依同一欄的表頭文字補 aria-label；
  // 自己補的標 data-auto-aria，切換語言後表頭重繪時一併更新，不覆蓋原本就有的 aria-label
  function labelRowInputs(){
    var tbls=document.querySelectorAll('table');
    for(var i=0;i<tbls.length;i++){
      var t=tbls[i],head=t.tHead&&t.tHead.rows.length?t.tHead.rows[t.tHead.rows.length-1]:null;
      if(!head)continue;
      var names=[];for(var c=0;c<head.cells.length;c++)names.push((head.cells[c].textContent||'').replace(/ⓘ/g,'').trim());
      for(var b=0;b<t.tBodies.length;b++){
        var rows=t.tBodies[b].rows;
        for(var r=0;r<rows.length;r++){
          var cells=rows[r].cells;
          for(var k=0;k<cells.length;k++){
            var n=names[k];if(!n)continue;
            var els=cells[k].querySelectorAll('input:not([type=hidden]),select,textarea');
            for(var e=0;e<els.length;e++){
              var el=els[e];
              if(el.hasAttribute('aria-label')&&!el.hasAttribute('data-auto-aria'))continue;
              if(el.getAttribute('aria-label')!==n){el.setAttribute('aria-label',n);el.setAttribute('data-auto-aria','1');}
            }
          }
        }
      }
    }
  }
  var timer=null;
  tkGlossary(labelRowInputs);
})();

// 段落導覽（UX41）：表單有幾十張卡片（依廠牌顯示），寬螢幕在左側 #sec-nav 列出目前看得到的卡片並標出所在段落，
// 窄螢幕用底部產生列的 #sec-nav-sel 跳轉。卡片顯示／隱藏或切換語言（h2 文字改變）時重建
(function(){
  var nav=document.getElementById('sec-nav'), sel=document.getElementById('sec-nav-sel'), wrap=document.querySelector('.wrap');
  if(!nav||!sel||!wrap) return;
  var cards=[], raf=0, timer=null, seq=0;
  function titleOf(card){var h=card.querySelector('h2');return h?(h.textContent||'').replace(/ⓘ/g,'').trim():'';}
  function visibleCards(){
    var out=[];
    wrap.querySelectorAll(':scope > .card').forEach(function(c){
      if(c.id==='generate-card'||c.offsetParent===null) return;
      var t=titleOf(c); if(!t) return;
      if(!c.id) c.id='gen-sec-'+(++seq);
      out.push({id:c.id,title:t});
    });
    return out;
  }
  function go(id){var c=document.getElementById(id);if(c)c.scrollIntoView({behavior:'smooth',block:'start'});}
  var lastKey='';
  function build(){
    var list=visibleCards();
    // 跳轉選單 #sec-nav-sel 在被監看的 .wrap 內，重建會再觸發自己；內容（卡片與語言）沒變就只更新位置，避免每 150ms 重建一次的循環
    var key=tr('gen.secnav_title')+'|'+list.map(function(x){return x.id+'='+x.title;}).join('|');
    if(key===lastKey){place();return;}
    lastKey=key;
    nav.textContent='';
    var h=document.createElement('div');h.className='sn-title';h.textContent=tr('gen.secnav_title');nav.appendChild(h);
    list.forEach(function(x){var a=document.createElement('a');a.href='#'+x.id;a.dataset.sec=x.id;a.textContent=x.title;a.title=x.title;nav.appendChild(a);});
    nav.setAttribute('aria-label',tr('gen.secnav_title'));
    nav.hidden=!list.length;
    sel.textContent='';
    var o0=document.createElement('option');o0.value='';o0.textContent=tr('gen.secnav_jump');sel.appendChild(o0);
    list.forEach(function(x){var o=document.createElement('option');o.value=x.id;o.textContent=x.title;sel.appendChild(o);});
    sel.setAttribute('aria-label',tr('gen.secnav_jump'));
    cards=list.map(function(x){return document.getElementById(x.id);});
    place();
  }
  // 位置與目前段落：側欄頂端對齊表單開頭（不蓋住上方提示列），捲動後固定在 80px；
  // 目前段落＝頂端已捲到視窗上方 50px 內的最後一張卡，捲到頁底時為最後一張
  function place(){
    raf=0;
    var top=Math.max(80,Math.round(wrap.getBoundingClientRect().top));
    nav.style.top=top+'px'; nav.style.maxHeight='calc(100vh - '+(top+90)+'px)';
    var cur=null, atEnd=window.innerHeight+window.scrollY>=document.documentElement.scrollHeight-4;
    for(var i=0;i<cards.length;i++){ if(cards[i]&&cards[i].getBoundingClientRect().top<=50) cur=cards[i]; }
    if(atEnd&&cards.length) cur=cards[cards.length-1];
    if(!cur&&cards.length) cur=cards[0];
    nav.querySelectorAll('a').forEach(function(a){a.classList.toggle('active',!!cur&&a.dataset.sec===cur.id);});
  }
  function onScroll(){ if(!raf) raf=requestAnimationFrame(place); }
  window.addEventListener('scroll',onScroll,{passive:true});
  window.addEventListener('resize',onScroll);
  function schedule(){clearTimeout(timer);timer=setTimeout(build,150);}
  nav.addEventListener('click',function(e){var a=e.target.closest('a[data-sec]');if(!a)return;e.preventDefault();go(a.dataset.sec);});
  sel.addEventListener('change',function(){if(sel.value)go(sel.value);sel.value='';});
  new MutationObserver(schedule).observe(wrap,{attributes:true,attributeFilter:['style','class','hidden'],subtree:true,childList:true,characterData:true});
  window.buildSectionNav=build;
  schedule();
})();

// 入口頁「看範例」（第二十九輪 NU4）：網址帶 ?demo=1 時開頁即載入範例並分析
window.addEventListener('load', function () { if (/[?&]demo=1(?:&|$)/.test(location.search)) setTimeout(function () { loadExampleData(); if (typeof generate === 'function') generate(); showDemoBanner(); }, 0); });
// UX30：範例模式第一屏是空白的匯入區，看不出範例已帶入表單；在頂端提示並提供跳到表單／產生結果
// 與頂端「僅供參考」提示合成一條（不再多疊一條提示列）：提示文字移到子元素，語言重繪才不會清掉按鈕
function showDemoBanner(){
  if(document.getElementById('demo-banner'))return;
  let bar=document.querySelector('.notice');
  if(bar&&bar.hasAttribute('data-i18n')){
    const d=document.createElement('span');d.setAttribute('data-i18n',bar.getAttribute('data-i18n'));d.textContent=tr(bar.getAttribute('data-i18n'));d.style.opacity='.8';
    bar.removeAttribute('data-i18n');bar.textContent='';bar.append(d);
  }
  if(!bar){bar=document.createElement('div');bar.className='notice';document.body.prepend(bar);}
  bar.id='demo-banner';
  bar.style.cssText='display:flex;align-items:center;justify-content:center;gap:10px;flex-wrap:wrap';
  const txt=document.createElement('span');txt.id='demo-banner-text';
  const go=(id,key,target)=>{const b=document.createElement('button');b.className='add-btn';b.id=id;b.setAttribute('data-i18n',key);b.textContent=tr(key);
    b.onclick=()=>{const t=target();if(t)t.scrollIntoView({behavior:'smooth',block:'start'});};return b;};
  txt.setAttribute('data-i18n','demo.loaded');txt.textContent=tr('demo.loaded');
  bar.prepend(txt);
  // 兩顆按鈕包成一組，換行時一起換（UX96：英文提示較長時一顆在上一顆在下）
  const btns=document.createElement('span');btns.style.cssText='display:inline-flex;gap:10px;flex-wrap:nowrap';
  btns.append(go('demo-go-form','demo.go_form',()=>document.querySelector('[data-i18n="sec.sys"]')),go('demo-go-output','demo.go_output',()=>document.getElementById('output')));
  bar.append(btns);
}

// 表格右邊還有欄位時加 .tbl-more（右緣淡出，提示可橫向捲動），捲到底就拿掉（UX46）
(function(){
  function upd(t){ t.classList.toggle('tbl-more', t.scrollLeft + t.clientWidth < t.scrollWidth - 2); }
  document.addEventListener('scroll', function(e){ if(e.target && e.target.matches && e.target.matches('table.tbl')) upd(e.target); }, true);
  window.addEventListener('resize', function(){ document.querySelectorAll('table.tbl').forEach(upd); });
  // 新增列、切換廠牌顯示／隱藏欄位都會改變寬度
  document.querySelectorAll('table.tbl').forEach(function(t){
    new MutationObserver(function(){ upd(t); }).observe(t, { childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'hidden'] });
    upd(t);
  });
})();
// 列印頁首的來源名稱（XN320，toolkit-common tkPrintHead）
if(typeof tkPrintHead==='function')tkPrintHead(function(){var h=document.getElementById('hostname');return h?h.value.trim():'';});

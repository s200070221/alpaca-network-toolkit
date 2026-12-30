// switch-generator-import.js — 匯入既有設定：分析頁解析函式載入與雜湊信任、BasicParser、回填表單（RV18-3 由 app.js 依原順序切出）
// ══════════════════════════════════════════════════════════════════
// 匯入既有設定檔：貼上或選檔的設定文字，以隱藏 iframe 請同目錄的交換器分析頁（switch-config-parser.html?structcheck=1）
// 完整解析（_naSwParse，UX45），結果走與交換器分析交接相同的 applyParsedConfigToForm()；
// 找不到分析頁（例如只拿產生器單一檔案）或逾時才用本檔的內建 BasicParser（只認 4 家廠牌）。
// 原本「上傳分析頁檔＋SHA-256 信任清單＋new Function 執行」的機制（XN85）已於 RV20 移除。
// ══════════════════════════════════════════════════════════════════

// 讓使用者直接上傳「自己的交換器設定檔」到 textarea
async function handleConfigFileUpload(e){
  const f=e.target.files[0];
  if(!f){
    document.getElementById('import-config-file-name').textContent=tr('btn.noFileSelected');
    return;
  }
  document.getElementById('import-config-file-name').textContent=f.name;
  document.getElementById('import-text').value=await f.text();
}

// ══════════════════════════════════════════════════════════════════
// BasicParser：內建基礎解析（備援）。找不到同目錄的交換器分析頁、無法完整解析時使用。只涵蓋 VLAN 與 Interface（access/trunk），
// 不含 hybrid/LACP/VRRP/OSPF/BGP/RIP/靜態路由——這些留給完整版 switch_analyzer。
// 語法對照本檔案自己的 renderXXXVLAN/renderXXXInterface（而非抄 switch_analyzer
// 原始碼），天生跟本工具輸出格式一致，且 VLAN/access/trunk 是最穩定多年沒變過的
// 基礎語法，不太需要跟著 switch_analyzer 的進階功能 bug 修正走。
// ══════════════════════════════════════════════════════════════════
function basicDetectVendor(cfg){
  if(/^\s*sysname\s+|port link-type|ip route-static/m.test(cfg))return'comware';
  if(/vlan trunk allowed|vlan trunk native|vlan access\s+\d/m.test(cfg))return'aruba';
  if(/^config system global/m.test(cfg)||/^config switch physical-port/m.test(cfg)||/^config switch interface/m.test(cfg))return'fortiswitch';
  if(/^hostname\s+|switchport mode|^vlan\s+\d+\s*\n\s*name/m.test(cfg))return'cisco';
  return'unknown';
}

function basicParseVLANs(cfg,vendor){
  const vlans=[];
  if(vendor==='fortiswitch'){
    const block=(cfg.match(/^config switch vlan\n([\s\S]*?)^end/m)||[])[1]||'';
    const re=/edit\s+(\d+)\n([\s\S]*?)(?=^\s*next\b)/gm;let m;
    while((m=re.exec(block))!==null){
      const name=(m[2].match(/set name\s+"?([^"\n]+)"?/)||[])[1]||'';
      vlans.push({id:m[1],name});
    }
    return vlans;
  }
  // Comware/Cisco/Aruba：`vlan N` 起始行 + 可選的 `name X`（Aruba 4 空格縮排，其餘 1 空格）
  const re=/^vlan\s+(\d+)\s*\n(?:\s*name\s+(\S+))?/gm;let m;
  while((m=re.exec(cfg))!==null)vlans.push({id:m[1],name:m[2]||''});
  return vlans;
}

function basicParseInterfaces(cfg,vendor){
  const ifaces=[];
  if(vendor==='fortiswitch'){
    const block=(cfg.match(/^config switch interface\n([\s\S]*?)^end/m)||[])[1]||'';
    const re=/edit\s+"?([^"\n]+)"?\n([\s\S]*?)(?=^\s*next\b)/gm;let m;
    while((m=re.exec(block))!==null){
      const name=m[1].trim(),body=m[2];
      const allowed=(body.match(/set allowed-vlans\s+([^\n]+)/)||[])[1]?.trim()||'';
      const untagged=(body.match(/set untagged-vlans\s+([^\n]+)/)||[])[1]?.trim()||'';
      const nativeVlan=(body.match(/set native-vlan\s+(\d+)/)||[])[1]||'';
      let mode='',vlansVal='';
      if(allowed){mode='trunk';vlansVal=allowed;}
      else if(untagged){mode='access';vlansVal=untagged;}
      ifaces.push({name,mode,vlans:vlansVal,nativeVlan,desc:'',shutdown:false,hybrid:null});
    }
    return ifaces;
  }
  const blocks=cfg.split(/^interface\s+/m).slice(1);
  for(const blk of blocks){
    const lines=blk.split('\n');
    const name=lines[0].trim();
    const body=lines.slice(1).join('\n');
    const desc=(body.match(/^\s*description\s+(.+)/m)||[])[1]?.trim()||'';
    const shutdown=/^\s*shutdown\s*$/m.test(body)&&!/no shutdown/.test(body)&&!/undo shutdown/.test(body);
    let mode='',vlansVal='',nativeVlan='';
    if(vendor==='comware'){
      if(/port link-type trunk/.test(body)){
        mode='trunk';
        // Comware 實機常把預設 vlan 1 獨立寫一行、其餘 VLAN 另外寫一行或多行，
        // 需用 global regex 收集所有 "port trunk permit vlan" 行再合併（同一類 bug
        // 已在 switch_analyzer 的 parseInterfaces 修正過，見 now.md 2026-07-03 17:56）
        const permitVlans=[];let pm;
        const permitRe=/port trunk permit vlan\s+([^\n]+)/g;
        while((pm=permitRe.exec(body))!==null)permitVlans.push(pm[1].trim());
        vlansVal=permitVlans.join(' ');
        // 2026-07-22 對外查證官方 H3C 文件後修正：`port trunk native-vlan` 不存在，
        // 真實關鍵字是 `port trunk pvid vlan`
        nativeVlan=(body.match(/port trunk pvid vlan\s+(\d+)/)||[])[1]||'';
      }else if(/port link-type access/.test(body)){
        mode='access';
        vlansVal=(body.match(/port access vlan\s+(\d+)/)||[])[1]||'';
      }
    }else if(vendor==='cisco'){
      if(/switchport mode\s+trunk/.test(body)){
        mode='trunk';
        vlansVal=(body.match(/switchport trunk allowed vlan\s+([^\n]+)/)||[])[1]?.trim()||'';
        nativeVlan=(body.match(/switchport trunk native vlan\s+(\d+)/)||[])[1]||'';
      }else if(/switchport mode\s+access/.test(body)){
        mode='access';
        vlansVal=(body.match(/switchport access vlan\s+(\d+)/)||[])[1]||'';
      }
    }else if(vendor==='aruba'){
      if(/vlan trunk/.test(body)){
        mode='trunk';
        vlansVal=(body.match(/vlan trunk allowed\s+([^\n]+)/)||[])[1]?.trim()||'';
        nativeVlan=(body.match(/vlan trunk native\s+(\d+)/)||[])[1]||'';
      }else if(/vlan access/.test(body)){
        mode='access';
        vlansVal=(body.match(/vlan access\s+(\d+)/)||[])[1]||'';
      }
    }
    ifaces.push({name,mode,vlans:vlansVal,nativeVlan,desc,shutdown,hybrid:null});
  }
  return ifaces;
}

const BasicParser={
  detectVendor:basicDetectVendor,
  parseComware(text){return{sys:{hostname:(text.match(/^sysname\s+(\S+)/m)||[])[1]||''},vlans:basicParseVLANs(text,'comware'),interfaces:basicParseInterfaces(text,'comware'),ospf:[],bgp:[],rip:[],routes:[]};},
  parseCisco(text){return{sys:{hostname:(text.match(/^hostname\s+(\S+)/m)||[])[1]||''},vlans:basicParseVLANs(text,'cisco'),interfaces:basicParseInterfaces(text,'cisco'),ospf:[],bgp:[],rip:[],routes:[]};},
  parseAruba(text){return{sys:{hostname:(text.match(/^hostname\s+(\S+)/m)||[])[1]||''},vlans:basicParseVLANs(text,'aruba'),interfaces:basicParseInterfaces(text,'aruba'),ospf:[],bgp:[],rip:[],routes:[]};},
  parseFortiSwitch(text){return{sys:{hostname:''},vlans:basicParseVLANs(text,'fortiswitch'),interfaces:basicParseInterfaces(text,'fortiswitch'),ospf:[],bgp:[],rip:[],routes:[]};},
};

function showImportMsg(text,isError){
  const el=document.getElementById('import-msg');
  el.textContent=text;
  el.style.color=isError?'var(--red)':'var(--green)';
}

// 以隱藏 iframe 開交換器分析頁（?structcheck=1，該頁不碰交接 key）送出請求並收結果；不直接呼叫 iframe 內函式，離線 file:// 也能運作。
// 讀回驗證（_naSwReadback，-convert-ui.js）與貼上匯入的完整解析（_naSwParse，UX45）共用；放在本檔是因為開頁交接在 -app.js 載入時就會呼叫 parseAndImport()。一次送多份（同一個 iframe），
// 回傳與 payloads 同順序的結果陣列；失敗或逾時的項目為 {error}
function swAnalyzerFrame(reqType,resType,payloads,ms){
  return new Promise(resolve=>{
    const ifr=document.createElement('iframe');
    ifr.style.display='none';
    const base='rb'+Date.now()+'_'+Math.random().toString(36).slice(2)+'_';
    const out=payloads.map(()=>null);
    let timer=null;
    const done=()=>{ window.removeEventListener('message',onMsg); clearTimeout(timer); ifr.remove(); resolve(out.map(r=>r||{error:tr('swpm.rt_unavailable')})); };
    function onMsg(e){
      if(e.source!==ifr.contentWindow||!e.data)return;
      // 內容是設定檔：http(s) 下只送給同源頁面；file:// 的 origin 不透明（Chrome 回報 'file://' 或 'null'），只能用 '*'
      if(e.data.type==='_naStructReady'){ const to=(location.protocol==='file:'||location.origin==='null')?'*':location.origin; payloads.forEach((pl,i)=>ifr.contentWindow.postMessage(Object.assign({type:reqType,id:base+i},pl),to)); return; }
      if(e.data.type!==resType||typeof e.data.id!=='string'||!e.data.id.startsWith(base))return;
      const i=+e.data.id.slice(base.length);
      if(i>=0&&i<out.length&&!out[i])out[i]=e.data;
      if(out.every(Boolean))done();
    }
    window.addEventListener('message',onMsg);
    timer=setTimeout(done,ms||20000);
    ifr.src='switch-config-parser.html?structcheck=1';
    document.body.appendChild(ifr);
  });
}
async function parseAndImport(){
  window._swcNb=null;  // 另行匯入的設定檔沒有 LLDP／CDP 鄰居資料（XN46）
  // 統一在此正規化 CRLF，避免匯入的 CRLF 設定檔在後續逐行正則悄悄比對失敗
  const text=document.getElementById('import-text').value.replace(/\r\n/g,'\n').trim();
  if(!text){showImportMsg(tr('msg.importEmpty'),true);return;}
  // 可疑注入字串彩蛋（XN20，payload-sniff.js）：只提示，不影響分析
  if(typeof PayloadSniff!=='undefined')PayloadSniff.notify(text,_lang,m=>showEggToast(m,7000));

  // UX45：以隱藏 iframe 請同目錄的交換器分析頁完整解析（全部廠牌，與交換器分析交接同一份 parsed）；
  // 單檔版單獨開啟、找不到分析頁或逾時才用內建 BasicParser（只認 4 家，Arista／Brocade 等會被誤判成 Cisco）
  let framed=null;
  const btn=document.getElementById('import-btn');
  if(btn)btn.disabled=true;
  showImportMsg(tr('msg.importParsing'),false);
  try{ const r=(await swAnalyzerFrame('_naSwParse','_naSwParseResult',[{text}],15000))[0]; if(r&&r.parsed&&r.parsed.vendor)framed=r.parsed; }
  finally{ if(btn)btn.disabled=false; }
  const api=BasicParser;

  const vendor=framed?framed.vendor:api.detectVendor(text);
  if(!vendor||!['comware','cisco','aruba','fortiswitch','juniper','nxos','arista','dell-os10','brocade','alcatel','extreme','procurve','routeros','ruijie','netgear','edgeswitch','sonic','planet'].includes(vendor)){
    showImportMsg(tr('msg.importNoVendor'),true);
    appendImportAnalyzerButton();
    return;
  }
  // switch_analyzer 的 detectVendor()/parseNXOS() 用 'nxos'，但本工具廠牌下拉與
  // assembleXxxConfig() 派送用的是 'cisco_nxos'，兩邊命名不同，需要單獨映射；
  // 其餘（含 arista）兩邊命名一致，不需映射
  const genVendor=vendor==='nxos'?'cisco_nxos':vendor;

  let parsed;
  if(framed){ parsed=framed; if(vendor==='nxos')normalizeNXOSInterfaceVlans(parsed); }
  else if(vendor==='comware')parsed=api.parseComware(text);
  else if(vendor==='cisco')parsed=api.parseCisco(text);
  else if(vendor==='aruba')parsed=api.parseAruba(text);
  else if(vendor==='juniper')parsed=api.parseJuniper(text);
  else if(vendor==='fortiswitch')parsed=api.parseFortiSwitch(text);
  else if(vendor==='arista')parsed=api.parseArista(text);
  else if(vendor==='ruijie')parsed=api.parseRuijie(text);
  else if(vendor==='netgear')parsed=api.parseNetgear(text);
  else if(vendor==='edgeswitch')parsed=api.parseEdgeSwitch(text);
  else if(vendor==='dell-os10')parsed=api.parseDellOS10(text);
  else if(vendor==='brocade')parsed=api.parseBrocade(text);
  else if(vendor==='alcatel')parsed=api.parseAlcatel(text);
  else if(vendor==='extreme')parsed=api.parseExtremeXOS(text);
  else if(vendor==='procurve')parsed=api.parseProCurve(text);
  else if(vendor==='routeros')parsed=api.parseRouterOS(text);
  else if(vendor==='sonic')parsed=api.parseSONiC(text);
  else if(vendor==='planet')parsed=api.parsePlanet(text);
  else{
    parsed=api.parseNXOS(text);
    normalizeNXOSInterfaceVlans(parsed);
  }

  // 解析結果幾乎是空的（介面與已宣告 VLAN 皆 0）：不改動使用者已填的表單（UX45，原本會清空並改廠牌），提示後改用交換器分析開啟
  if(importLooksSparse(parsed)){
    showImportMsg(tr(framed?'msg.importSparse':'msg.importNoVendor'),true);
    appendImportAnalyzerButton();
    return;
  }
  // 保留匯入原文供「與匯入原始設定比對」使用（2026-09-24 新增）
  _importedOriginalText=text;
  const idBtn=document.getElementById('import-diff-btn');
  if(idBtn)idBtn.style.display='';
  applyParsedConfigToForm(parsed,framed?buildAnalyzerFnsAdapter(parsed):null,text,vendor,genVendor);
  snapshotImportedModel();
}

// 匯入認不出廠牌／結果過少時（2026-09-29，RD）：不直接開回報——本工具未上傳完整解析器時只有
// 內建 BasicParser（4 廠牌），認不出多半不代表真的無法解析；改提供「在交換器分析工具開啟」，
// 由 switch_analyzer 以完整解析器再判斷，真的無法解析時該工具會顯示既有的回報提示列
function importLooksSparse(parsed){
  if(!parsed)return true;
  const vlans=(parsed.vlans||[]).filter(v=>!v.implied).length;
  return !(parsed.interfaces||[]).length&&!vlans;
}
function appendImportAnalyzerButton(){
  const el=document.getElementById('import-msg');
  if(!el)return;
  const b=document.createElement('button');
  b.type='button'; b.className='act-btn'; b.style.marginLeft='8px';
  b.textContent=tr('btn.importOpenAnalyzer');
  b.onclick=_sendImportTextToAnalyzer;
  el.appendChild(b);
}
function _sendImportTextToAnalyzer(){
  const t=document.getElementById('import-text').value;
  if(!t.trim())return;
  let wrote=false;
  try{
    localStorage.setItem('_netAnalyzer_pending', JSON.stringify({ name:'import.cfg', text:t, ts:Date.now(), vendor:null }));
    wrote=true;
  }catch(e){ alert(tr('err.sendFail')); }
  const w=window.open('switch-config-parser.html','_blank');
  if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.sendPopupBlocked')); }
}

// parseNXOS() 的 interface 物件形狀跟其餘廠牌不同（vlan 為單數欄位、無 hybrid；nativeVlan
// 2026-09-02 已補上解析，欄位命名與其餘廠牌一致不需正規化），把 vlan 正規化成其餘廠牌慣用的
// vlans 欄位，讓下方共用的 interface 回填邏輯可以直接沿用不需另開分支；switch_analyzer 直接
// 傳來的 parsed 物件（見 buildAnalyzerFnsAdapter() 接收端）同樣需要這個正規化，故獨立抽出共用
function normalizeNXOSInterfaceVlans(parsed){
  (parsed.interfaces||[]).forEach(i=>{ i.vlans=i.vlan||''; });
}

// applyParsedConfigToForm()：原本是 parseAndImport() 內緊接著的程式碼，把已解析好的 parsed
// 物件回填進表單。2026-09 抽成獨立函式參數化（parsed/fns/text/vendor/genVendor 皆變成參數，
// 邏輯本身零變動），讓 switch_analyzer 直接傳來的已解析 parsed 物件（保真度優於本工具內建
// BasicParser，見 buildAnalyzerFnsAdapter()）能重用同一套回填邏輯，不需要另外維護一份重複程式碼
function applyParsedConfigToForm(parsed,fns,text,vendor,genVendor){
  // 清空既有列（含 vrrp-body：匯入功能雖不映射 VRRP 資料，但仍須清掉畫面殘留的舊資料，
  // 避免使用者誤以為初始化 demo 列是這次匯入結果的一部分）
  ['vlan-body','iface-body','area-body','ospf6-area-body','bgp-peer-body','route-body','lacp-body','vrrp-body','dhcp-pool-body','dhcp-relay-body','acl-rule-body','acl-apply-body','qos-body','security-body','stp-instance-body','stp-port-body','vxlan-vni-body','qos-dscp-body','extreme-qos-profile-body','extreme-qos-dscp-body','extreme-qos-port-body','routeros-acl-body','routeros-simple-queue-body','routeros-queue-tree-body','vsu-member-body','users-body','sonic-l3-body','sonic-qos-sched-body','sonic-qos-apply-body','sonic-stp-vlanintf-body','classmap-body','qos-apply-body','planet-mac-acl-rule-body','planet-mac-acl-apply-body','comware-irf-member-body','cisco-stack-member-body','brocade-stack-member-body','alcatel-stack-member-body','aruba-vsf-member-body','procurve-vsf-member-body'].forEach(id=>{
    document.getElementById(id).innerHTML='';
  });

  // 解析結果標為 H3C 時選 H3C 選項（第十一輪 KE）
  document.getElementById('vendor').value=genVendor==='comware'&&parsed.sys&&parsed.sys.brand==='h3c'?'h3c':genVendor;
  updateModeOptions();
  document.getElementById('hostname').value=importText(parsed.sys?.hostname||'');

  // SNMP 社群/Trap Host/Syslog Server 回填（2026-09-21 修復既有缺口）：parseAny() 對每個廠牌
  // （除 SONiC）皆會 res.snmp=parseSNMP()／res.syslog=parseSyslog()，但此函式先前從未讀取過，
  // 匯入一份本來就有設定這 3 項的既有設定檔、重新產生時會靜默遺失；表單只有單一文字欄位，
  // 比照既有單值欄位慣例取第一筆，查無資料時安全 fallback 空字串
  document.getElementById('snmp-community').value=parsed.snmp?.communities?.[0]?.name||'';
  document.getElementById('snmp-trap-host').value=parsed.snmp?.hosts?.[0]?.host||'';
  { const el=document.getElementById('snmp-location'); if(el)el.value=String(parsed.snmp?.location||'').slice(0,64); }
  document.getElementById('syslog-server').value=parsed.syslog?.servers?.[0]?.host||'';
  // NTP（第十三輪 ND）：解析器的 mgmtSvc.ntp；集中認證的金鑰無法從設定檔取得（多為加密），不回填
  document.getElementById('ntp-servers').value=(parsed.mgmtSvc&&Array.isArray(parsed.mgmtSvc.ntp)?parsed.mgmtSvc.ntp:[]).join(', ');

  // VLAN 表格的 IP 欄位只收 IPv4 CIDR；IPv6 SVI 位址不填入（填入會被判為格式錯誤）
  // 「位址/點分遮罩」（ProCurve 等解析器的寫法）轉成表單用的 CIDR，否則驗證會擋下產生（2026-10-16）
  (parsed.vlans||[]).forEach(v=>addVlanRow(v.id,importText(v.name||''),/:/.test(v.ip||'')?'':(/\/\d+\.\d+\.\d+\.\d+$/.test(v.ip||'')?dhcpNetworkToCidr(v.ip.replace('/',' ')):v.ip)));

  // VLAN IP 回填（2026-09-08 新增，withSviInterfaces()／switch-generator-core.js 的反向邏輯）：
  // switch_analyzer 的 parser 早就把這批介面解析成 type:'svi'，但下面 Interface 表格的回填
  // 迴圈只認 trunk/access/hybrid，會把這筆資料靜默丟棄。用萬用正則從介面名稱反抽 VLAN ID
  // （13 家命名慣例的數字都能這樣抽出，如 Vlan10/Vlan-interface10/irb.10/ve10/"vlan 10"），
  // 找到對應 VLAN 列就填入其 IP，找不到（真實設定檔上 SVI 早於 VLAN 宣告等罕見情境）則補一列。
  if(SVI_NAME_FORMATTERS[genVendor]){
    (parsed.interfaces||[]).forEach(i=>{
      if(i.type!=='svi'||!i.ip||/:/.test(i.ip))return; // VLAN IP 欄位只收 IPv4
      const vid=(i.name.match(/\d+/)||[])[0];
      if(!vid)return;
      const existingRow=rowsOf('#vlan-body tr').find(row=>val(row,'v-id')===vid);
      if(existingRow)existingRow.querySelector('.v-ip').value=i.ip;
      else addVlanRow(vid,'',i.ip);
    });
  }

  (parsed.interfaces||[]).forEach(i=>{
    if(!['trunk','access','hybrid'].includes(i.mode))return; // SVI/loopback/routed 不在本工具 Interface 表單範圍內
    // 設定檔有寫 speed（如 Comware interface range … speed 10000，RV3）優先，否則依介面名稱推測
    addIfaceRow(i.name,i.mode,/^(1|10|25|40|100)G$/.test(i.speed||"")?i.speed:inferSpeedFromName(i.name,vendor));
    const rows=rowsOf('#iface-body tr'); const row=rows[rows.length-1];
    row.querySelector('.i-desc').value=importText(i.desc||'');
    if(i.mode==='trunk'){
      row.querySelector('.i-trunk-vlans').value=i.vlans||'';
      row.querySelector('.i-native-vlan').value=i.nativeVlan||'';
    }else if(i.mode==='access'){
      row.querySelector('.i-access-vlan').value=i.vlans||'';
    }else if(i.mode==='hybrid'&&i.hybrid){
      row.querySelector('.i-hy-untagged').value=(i.hybrid.untagged||[]).join(' ');
      row.querySelector('.i-hy-tagged').value=(i.hybrid.tagged||[]).join(' ');
      row.querySelector('.i-hy-pvid').value=i.hybrid.pvid||'';
    }
    row.querySelector('.i-shutdown').checked=!!i.shutdown;
    // jumbo frame（RK7 N3：機櫃 iSCSI 接線由拓樸設計頁帶 mtu）
    const mtu=parseInt(i.mtu,10);
    if(mtu>1500&&mtu<=16000){row.querySelector('.i-jumbo-en').checked=true;row.querySelector('.i-jumbo-mtu').value=String(mtu);}
  });

  // SONiC L3 介面 IP 回填（2026-08-08 新增，已知缺口修復）：parseSONiC() 早就把
  // VLAN_INTERFACE／INTERFACE／PORTCHANNEL_INTERFACE 的 IP 資料併入 parsed.interfaces
  // （type:'svi' 或 mode:'routed'），但上面那個迴圈只認 trunk/access/hybrid，這些條目
  // 被直接跳過、sonic-l3-body 永遠空白；SONiC 沒有通用 Interface 表單可承接（無 routed
  // 模式），改寫進專屬 sonicL3Interfaces 卡片
  if(vendor==='sonic'){
    (parsed.interfaces||[]).forEach(i=>{
      if(!i.ip)return;
      if(i.type==='svi'||i.mode==='routed'){
        addSonicL3Row(i.name,i.ip);
        // 次要IP（2026-08-23 陣列化）：parser 端 2026-08-17 已從「僅取第一筆」擴充為完整
        // 陣列 secondaryIps，這裡逐筆加同名列——sonicL3Interfaces 本來就是靠複合鍵
        // name+cidr 支援同名多列，不需要新增 UI 欄位
        (i.secondaryIps||[]).forEach(s=>addSonicL3Row(i.name,s));
      }
    });
  }

  // VRRP：parseVRRP() 只回傳介面名稱字串，不是 VLAN ID，需要比對同一次匯入已解析出的
  // parsed.interfaces 找到同名 SVI 取得 vlans/ip；找不到就退回用介面名稱抓數字當 VLAN ID
  // （比照下方 LACP 匯入的容錯寫法）
  // Brocade：通用 fns.parseVRRP() dispatcher 沒有 brocade 分支（VRRP-E 語法特殊，parseAny()
  // 刻意排除走通用 dispatcher），改用 parseBrocade() 聚合結果自帶的 parsed.vrrp（parseBrocadeVRRP
  // 產生，已含合併在 interface ve N 區塊內的資料），否則永遠回空陣列
  // Alcatel／Extreme XOS：通用 dispatcher 同樣沒有這兩個廠牌的分支，改用各自聚合結果自帶的
  // parsed.vrrp（parseAlcatelVRRP／parseExtremeXOSVRRP 產生）
  // Planet：parsePlanetVRRP() 是獨立函式（全域 "router vrrp N" 實例架構，非巢狀在
  // interface 區塊內，與共用 parseVRRP() dispatcher 完全不同結構），dispatcher 無
  // planet 分支，改用 parsePlanet() 聚合結果自帶的 parsed.vrrp
  const vrrpBypass=vendor==='brocade'||vendor==='alcatel'||vendor==='extreme'||vendor==='procurve'||vendor==='routeros'||vendor==='planet';
  const vrrpList=fns?(vrrpBypass?(parsed.vrrp||[]):fns.parseVRRP(text,vendor)):[]; // BasicParser 不含 VRRP
  (vrrpList||[]).forEach(v=>{
    const svi=(parsed.interfaces||[]).find(i=>i.name===v.interface);
    const vlanId=svi?.vlans||(v.interface.match(/\d+/)||[])[0]||'';
    // VRRP 的 SVI IP 欄位為 CIDR（validateForm() 依 CIDR 檢查），保留前綴長度
    const sviIp=svi?.ip||'';
    addVrrpRow(vlanId,sviIp,v.vrid,v.vip,v.priority,!!v.preempt,v.authMode,v.authKey,v.trackIf,v.trackReduced,v.vip6);
  });

  const o=(parsed.ospf||[])[0];
  document.getElementById('ospf-pid').value=o?.pid||'';
  // ProCurve 的 parseOSPF() 極簡版本欄位是 rid（非其餘廠牌慣用的 routerId），需個別 fallback
  document.getElementById('ospf-rid').value=o?.routerId||o?.rid||'';
  document.getElementById('ospf-redist').value=(o?.redistributes||[]).join(' ');
  // parsed.routingAuth 僅整份設定檔布林訊號，parser 從未擷取過金鑰字串，此欄位匯入時一律
  // 清空（避免沿用表單先前殘留值，非本工具能還原的資訊）
  document.getElementById('ospf-auth-key').value='';
  (o?.areas||[]).forEach(a=>{
    const nets=(a.networks&&a.networks.length)?a.networks:[{network:'',wildcard:''}];
    nets.forEach(n=>addAreaRow(a.area,n.network,n.wildcard,a.type||'normal',a.noSummary));
  });
  // ospf6：直接寫進正式表單欄位（fillOspf6Form()，與 applyModelToForm() 共用）
  fillOspf6Form((parsed.ospf6||[])[0]);

  const b=(parsed.bgp||[])[0];
  document.getElementById('bgp-asn').value=b?.asn||'';
  document.getElementById('bgp-rid').value=b?.routerId||'';
  document.getElementById('bgp-networks').value=(b?.networks||[]).join(' ');
  document.getElementById('bgp-networks6').value=(b?.networks6||[]).join(' ');
  // peerGroups/timers 僅在使用者上傳過 switch-config-parser.html（走沙箱抽取的真實
  // parseBGP()）那條匯入路徑才有資料，內建 BasicParser 對 BGP 永遠回傳空陣列，此為既有限制
  document.getElementById('bgp-peer-group').value=(b?.peerGroups||[]).map(g=>g.name).join(' ');
  document.getElementById('bgp-timer-keepalive').value=b?.timers?.keepalive||'';
  document.getElementById('bgp-timer-hold').value=b?.timers?.holdtime||'';
  // authKey 一律清空：parsed.routingAuth 從未擷取過金鑰字串（比照 ospf-auth-key 既有決策）
  (b?.peers||[]).forEach(p=>addBgpPeerRow(p.ip,p.as,p.desc||'',''));

  const r=(parsed.rip||[])[0];
  if(vendor==='brocade'){
    // Brocade 官方語法無 pid/network 概念，router rip 區塊本身存在即代表啟用；
    // 共用表單的 Process ID 欄位借用作為「是否啟用」觸發旗標（沿用既有 collectModel()
    // 邏輯，非其真實語意），Networks 欄位比照 renderBrocadeRIPGlobal()／
    // brocadeRipEnabledPorts() 慣例改填要啟用 RIP 的介面清單；distance/timer/
    // learn-default/default-metric/redistribute 因共用表單無對應欄位，匯入後無法回填。
    // 2026-07-24 新增的 silent-interface/summary/default-cost 三欄位同理，Brocade 語意不同
    // （FastIron 無對應概念），不映射
    document.getElementById('rip-pid').value=r?'1':'';
    document.getElementById('rip-version').value='';
    document.getElementById('rip-networks').value=(r?.interfaces||[]).map(i=>i.name).join(' ');
    document.getElementById('rip-redist').value='';
    document.getElementById('rip-silent').value='';
    document.getElementById('rip-summary').checked=false;
    document.getElementById('rip-default-cost').value='';
  }else{
    document.getElementById('rip-pid').value=r?.pid||'';
    document.getElementById('rip-version').value=r?.version||'';
    document.getElementById('rip-networks').value=(r?.networks||[]).join(' ');
    document.getElementById('rip-redist').value=(r?.redistribute||[]).join(' ');
    document.getElementById('rip-silent').value=(r?.passive||[]).join(' ');
    document.getElementById('rip-summary').checked=!!r?.autoSummary;
    document.getElementById('rip-default-cost').value=r?.defaultMetric||'';
  }

  (parsed.routes||[]).forEach(rt=>addRouteRow(rt.dst,rt.gw,rt.metric,rt.vrf||''));

  // VXLAN（2026-08-20 新增）：僅 Comware/Aruba CX/NX-OS 三家 switch_analyzer 的 parseVXLAN()
  // 會回傳非 null 資料，其餘廠牌固定 vxlan:null。三家 evpn[]↔vnis[] 的配對方式不同（見
  // switch-analyzer-core.js 的 parseVXLAN()）：comware 用 evpn.name（VSI 名稱，與
  // vnis[].name 同義）配對；aruba 的 evpn[] 只是偵測旗標（rd/rtImport/rtExport 恆空字串），
  // rd 早已直接存在 vnis[].rd，不需要、也無法用 evpn[] 回填；nxos 的 evpn.name 固定是合成
  // 字串 'L2VNI-'+vni，且 L2 VNI 的 vnis[].name 是空字串（只有 L3 VNI 才有值），必須用
  // vni 比對、不能用 name。vxlan-vni-body 已在上方清空清單內，vxlan-vtep 先前完全沒被
  // 匯入邏輯寫入過，一併補上避免舊匯入殘留值誤植為新結果
  if(parsed.vxlan&&(vendor==='comware'||vendor==='aruba'||vendor==='nxos')){
    document.getElementById('vxlan-vtep').value=parsed.vxlan.vtep||'';
    const vxEvpnList=parsed.vxlan.evpn||[];
    const matchVxEvpn=v=>{
      if(vendor==='comware')return vxEvpnList.find(e=>e.name===v.name);
      if(vendor==='nxos')return vxEvpnList.find(e=>e.name==='L2VNI-'+v.vni);
      return null;
    };
    (parsed.vxlan.vnis||[]).forEach(v=>{
      const e=matchVxEvpn(v);
      addVxlanVniRow(v.vni,v.vlan,v.name,(v.peers||[]).join(' '),
        v.rd||e?.rd||'',e?.rtImport||'',e?.rtExport||'',v.gw||'');
    });
  }

  // Juniper：通用的 fns.parseLACP() dispatcher 沒有 juniper 分支（只有 comware/cisco系/
  // aruba/fortiswitch），改用 parseJuniper() 聚合結果自帶的 parsed.lacp（parseJuniperLACP
  // 產生，members 是純字串陣列，跟其他廠牌 members 為 {name} 物件陣列的形狀不同，故下面
  // map 時兩種形狀都相容處理）
  // Brocade：通用 fns.parseLACP() dispatcher 同樣沒有 brocade 分支，比照 juniper 改用
  // parseBrocade() 聚合結果自帶的 parsed.lacp（parseBrocadeLACP 產生）
  // Alcatel／Extreme XOS：通用 dispatcher 同樣沒有這兩個廠牌的分支，比照 juniper/brocade 改用
  // 各自聚合結果自帶的 parsed.lacp（parseAlcatelLACP／parseExtremeXOSLACP 產生）
  const lacpBypass=vendor==='juniper'||vendor==='brocade'||vendor==='alcatel'||vendor==='extreme'||vendor==='procurve'||vendor==='routeros';
  const lacpList=fns?(lacpBypass?(parsed.lacp||[]):fns.parseLACP(text,vendor)):[]; // BasicParser 不含 LACP
  (lacpList||[]).forEach(l=>{
    // Netgear/EdgeSwitch 官方 KB 範例本身示範用「unit/slot/port 原始位址」（如 "0/2"）定址
    // LAG（與純數字 "lag N" 別名平行、互斥），這種名稱含兩個數字，先前一律用非 global 的
    // /\d+/ 只抓第一個數字，把 slot/port 資訊整個丟掉（"0/2"→"0"）；含 "/" 時改為完整保留
    // 名稱，其餘廠牌（Port-channel N／Bridge-Aggregation N 等）名稱不含 "/"，不受影響
    // （2026-09-02 全功能審查發現，需搭配 switch-generator-netgear.js/-edgeswitch.js 的
    // render 端修復一起看：兩者已改為依 gid 是否含 "/" 決定要不要輸出 "lag " 前綴）
    const gid=l.name.includes('/')?l.name:(l.name.match(/\d+/)||[])[0]||'';
    const modeLower=(l.mode||'').toLowerCase();
    const mode=modeLower==='active'||modeLower==='lacp-active'?'active':modeLower==='passive'||modeLower==='lacp-passive'?'passive':'static';
    // ProCurve 的 parseTrunk() members 是原始逗號/連字號字串（如 "25-26"），非其餘廠牌慣用的
    // 陣列形狀，直接 .map() 會拋錯（TypeError: members.map is not a function）並中止整個匯入
    // 流程；統一先正規化成陣列再處理，陣列輸入行為完全不變
    const memberList=Array.isArray(l.members)?l.members:String(l.members||'').split(/[,\s]+/).filter(Boolean);
    addLacpRow(gid,mode,lacpMembersText(memberList),/^\d+$/.test(String(l.mlagId||''))?String(l.mlagId):'');
  });

  // DHCP：BasicParser 未涵蓋此欄位，只有完整版（fns）才映射；Brocade 通用 dispatcher
  // 同樣沒有 brocade 分支，改用 parsed.dhcp（parseBrocadeDHCP 產生）。Extreme XOS 通用
  // dispatcher 也沒有分支，改用 parsed.dhcp（parseExtremeXOSDHCP 產生）；但 Alcatel 通用
  // dispatcher **有**專屬分支（dhcp-server 風格），直接走通用呼叫即可，不需比照 Brocade/Extreme
  const dhcpBypass=vendor==='brocade'||vendor==='extreme'||vendor==='procurve'||vendor==='routeros';
  const dhcpList=fns?(dhcpBypass?(parsed.dhcp||[]):fns.parseDHCP(text,vendor)):[];
  (dhcpList||[]).forEach(d=>{
    if(d.type==='server')addDhcpPoolRow(d.name,dhcpNetworkToCidr(d.network),d.gateway,Array.isArray(d.dns)?d.dns.join(' '):(d.dns||''),d.range,d.excluded,d.lease,d.interface,d.bootFile||'',d.nextServer||'',d.ntpServer||'');
    else if(d.type==='relay')addDhcpRelayRow(d.interface==='all'?'':(d.interface||''),d.relayServer,!!d.option82);
  });

  // ACL：BasicParser 未涵蓋此欄位，只有完整版（fns）才映射。Cisco 的獨立 "remark" 行
  // 會被 parseACL 拆成 action==='remark' 的獨立 rule 物件（非附加在同一筆 permit/deny 上），
  // 若照樣新增一列，UI 的 Action 下拉（僅 permit/deny）會顯示空白、造成一筆看起來壞掉的列；
  // 改為合併進上一筆規則列的 Remark 欄位，貼近使用者原本填寫時的認知
  const aclList=fns?fns.parseACL(text,vendor):[];
  (aclList||[]).forEach(a=>{
    let lastRow=null;
    // Comware parser 回傳的是官方術語 'basic'/'advanced'，但 Type 下拉是全廠牌共用元件、
    // 只有 'extended'/'standard' 兩個 <option>；'basic' 塞進 select.value 會因找不到相符
    // option 而靜默失敗（維持在預設的 extended），造成匯入的 Comware basic ACL 被誤植為
    // advanced。這裡統一轉換成表單認得的字面值，其餘廠牌（本來就是 extended/standard）不受影響
    const formType=a.type==='basic'?'standard':a.type==='advanced'?'extended':(a.type||'extended');
    (a.rules||[]).forEach(r=>{
      if(r.action==='remark'){
        if(lastRow)lastRow.querySelector('.ar-remark').value=r.remark;
        return;
      }
      addAclRuleRow(a.name,formType,r.seq,r.action,r.protocol,r.src,r.dst,r.dstPort,r.remark,a.ipVersion||'v4');
      const rows=rowsOf('#acl-rule-body tr'); lastRow=rows[rows.length-1];
    });
    (a.appliedOn||[]).forEach(ap=>addAclApplyRow(a.name,ap.interface,ap.direction));
  });

  // RouterOS ACL：fns.parseACL(text,'routeros') 回傳的是專屬扁平規則陣列（chain-based
  // firewall filter，非上面共用迴圈假設的 {name,rules,appliedOn} 具名 ACL 形狀，上面的
  // 迴圈對這個陣列會直接因為 a.rules 是 undefined 而靜默跳過，不會出錯但也不會匯入），
  // 故另外用同一個 aclList 變數做專屬映射
  if(vendor==='routeros'){
    (aclList||[]).forEach(r=>addRouterOSAclRow(r.chain,r.action,r.protocol,r.srcAddress,r.dstAddress,r.dstPort,r.inInterface,r.comment));
  }

  // 本機帳號：ProCurve（既有）＋ 2026-08-19 新增 9 家（此處用 switch_analyzer 原生 vendor
  // 字串，NX-OS 是 'nxos' 非產生器下拉選單用的 'cisco_nxos'，其餘廠牌兩邊命名一致）＋
  // 2026-08-26 新增 Extreme（parseExtremeXOSUsers() 回傳 {name,role,...}，欄位與其餘廠牌
  // 相容可共用此陣列）。parsed.users 已是各廠牌 parseXxx() 既有回傳物件的一部分，不需額外
  // 抽取；密碼欄位因雜湊值無法從 hasPwd/pwdType/role 等中繼資料還原，匯入後留空待使用者自行補上
  if(['procurve','cisco','arista','ruijie','nxos','comware','dell-os10','brocade','aruba','juniper','extreme','planet'].includes(vendor)){
    (parsed.users||[]).forEach(u=>addUsersRow(u.name,u.role,''));
  }
  // RouterOS：parseRouterOSUsers() 回傳形狀是 {username,group,privilege}，欄位名與其餘廠牌
  // 的 {name,role} 完全不同，若塞進上面共用陣列會因 u.name/u.role 皆為 undefined 而靜默產生
  // 空白列（比照同檔案 RouterOS ACL 既有「形狀不同另開專屬分支」慣例，見上方 aclList 處理）
  if(vendor==='routeros'){
    (parsed.users||[]).forEach(u=>addUsersRow(u.username,u.group,''));
  }

  // QoS：BasicParser 未涵蓋此欄位，只有完整版（fns）才映射；Comware 沒有 action/rate/burst
  // 欄位（parseQoS 對 Comware 只回傳 policy/cls/behavior），其餘欄位留空即可
  const qosList=fns?fns.parseQoS(text,vendor):[];
  (qosList||[]).forEach(q=>addQosRow(q.policy,q.cls,q.behavior||'',q.action==='-'?'police':(q.action||'police'),q.rate==='-'?'':(q.rate||''),q.burst==='-'?'':(q.burst||'')));

  // class-map/match + service-policy（2026-08-28（續4）新增）：僅 cisco/ruijie/planet
  // 三家已查證，比照上方 qosList 慣例直接呼叫通用純函式（非透過 parseAny() 的 vendor 判斷式，
  // 這裡本來就是逐廠牌獨立呼叫慣例，見同檔案其餘 fns.parseXxx() 呼叫）
  if(fns&&(vendor==='cisco'||vendor==='ruijie'||vendor==='planet')){
    (fns.parseClassMaps(text)||[]).forEach(cm=>{
      (cm.matches||[]).forEach(mt=>addClassMapRow(cm.name,cm.matchType,mt.type,mt.value));
    });
    (fns.parseServicePolicy(text)||[]).forEach(sp=>addQosApplyRow(sp.policy,sp.interface,sp.direction));
  }
  // Arista/Dell OS10（2026-08-28（續5）新增）：各自獨立的 class-map/service-policy 語法，
  // 不能沿用上面的 fns.parseClassMaps()/fns.parseServicePolicy()（那組正則認不得 "type qos"）
  else if(fns&&vendor==='arista'){
    (fns.parseAristaClassMaps(text)||[]).forEach(cm=>{
      (cm.matches||[]).forEach(mt=>addClassMapRow(cm.name,cm.matchType,mt.type,mt.value));
    });
    (fns.parseAristaServicePolicy(text)||[]).forEach(sp=>addQosApplyRow(sp.policy,sp.interface,sp.direction));
  }
  else if(fns&&vendor==='dell-os10'){
    (fns.parseDellOS10ClassMaps(text)||[]).forEach(cm=>{
      (cm.matches||[]).forEach(mt=>addClassMapRow(cm.name,cm.matchType,mt.type,mt.value));
    });
    (fns.parseDellOS10ServicePolicy(text)||[]).forEach(sp=>addQosApplyRow(sp.policy,sp.interface,sp.direction));
  }
  // NX-OS/Comware（2026-08-31 新增，各自獨立 class-map/service-policy 語法）：render/parse 與
  // UI 卡片白名單（supportsClassMap/CLASSMAP_VENDOR_TYPES）皆早已支援，但此匯入回填分流先前
  // 漏了這兩家，使用者上傳已有 class-map/service-policy 的真實 NX-OS/Comware 設定檔，表單卡片
  // 永遠是空的，重新產生時這段資料就會消失（2026-09-02 全功能審查發現）
  else if(fns&&vendor==='nxos'){
    (fns.parseNxosClassMaps(text)||[]).forEach(cm=>{
      (cm.matches||[]).forEach(mt=>addClassMapRow(cm.name,cm.matchType,mt.type,mt.value));
    });
    (fns.parseNxosServicePolicy(text)||[]).forEach(sp=>addQosApplyRow(sp.policy,sp.interface,sp.direction));
  }
  else if(fns&&vendor==='comware'){
    (fns.parseComwareClassMaps(text)||[]).forEach(cm=>{
      (cm.matches||[]).forEach(mt=>addClassMapRow(cm.name,cm.matchType,mt.type,mt.value));
    });
    (fns.parseComwareServicePolicy(text)||[]).forEach(sp=>addQosApplyRow(sp.policy,sp.interface,sp.direction));
  }

  // Planet MAC ACL（具名擴充形式，2026-08-28（續4）新增）：_parseMacACLPlanet() 內嵌在
  // parsePlanet() 自己的回傳物件，parsed.macAcl 早已是 planet 分支既有的 parsed 變數的一部分，
  // 不需要額外呼叫 fns.xxx()
  if(vendor==='planet'){
    (parsed.macAcl||[]).forEach(a=>{
      (a.rules||[]).forEach(r=>addPlanetMacAclRuleRow(a.name,r.action,r.src,r.dst,r.cos,r.vlanId,r.ethertype));
      (a.appliedOn||[]).forEach(ap=>addPlanetMacAclApplyRow(a.name,ap.interface,ap.direction));
    });
  }

  // Port Security/802.1X：BasicParser 未涵蓋此欄位，只有完整版（fns）才映射
  const securityList=fns?fns.parseSecurity(text,vendor):[];
  (securityList||[]).forEach(s=>addSecurityRow(s.port,s.dot1x||'-',!!s.portSec,s.maxMac==='-'?'':s.maxMac,s.violation==='-'?'':s.violation,s.guestVlan==='-'?'':s.guestVlan));

  // STP：BasicParser 未涵蓋此欄位，只有完整版（fns）才映射
  const stpParsed=fns?fns.parseSTP(text,vendor):null;
  document.getElementById('stp-mode').value=stpParsed?.mode||'';
  document.getElementById('stp-rootmode').value=stpParsed?.rootMode||'';
  document.getElementById('stp-hello').value=stpParsed?.timers?.hello||'';
  document.getElementById('stp-forward').value=stpParsed?.timers?.forwardDelay||'';
  document.getElementById('stp-maxage').value=stpParsed?.timers?.maxAge||'';
  (stpParsed?.instances||[]).forEach(i=>addStpInstanceRow(i.id,i.priority));
  (stpParsed?.ports||[]).forEach(p=>addStpPortRow(p.port,!!p.portfast,!!p.bpduguard,!!p.guardRoot,p.cost||'',p.priority||''));
  // SONiC STP_VLAN_INTF（2026-08-08 新增）：_parseSTPSONiC() 額外掛在回傳物件的
  // sonicStpVlanIntf 欄位（其餘廠牌的 parseSTP() 回傳物件無此欄位，安全忽略）
  if(vendor==='sonic')(stpParsed?.sonicStpVlanIntf||[]).forEach(v=>addSonicStpVlanIntfRow(v.vlan,v.port,v.cost,v.priority));

  // Brocade/Ruckus ICX QoS：parseBrocade() 聚合結果自帶 parsed.qos（parseBrocadeQoS 產生，
  // 專屬 dscpMap/ports 形狀，非共用 policy-map QoS，故不透過 fns.parseQoS() 通用 dispatcher）
  if(vendor==='brocade'&&parsed.qos){
    (parsed.qos.dscpMap||[]).forEach(m=>addQosDscpRow(m.dscpValues,m.priority));
    const qosPortMap=new Map((parsed.qos.ports||[]).map(p=>[brocadePortName(p.port),p]));
    rowsOf('#iface-body tr').forEach(row=>{
      const qp=qosPortMap.get(brocadePortName(row.querySelector('.i-name').value));
      if(qp){
        row.querySelector('.i-qos-priority').value=qp.priority||'';
        row.querySelector('.i-trust-dscp').checked=!!qp.trustDscp;
      }
    });
  }

  // Extreme QoS：parseExtremeXOS() 聚合結果自帶 parsed.qos（parseExtremeQoS 產生，QP1-QP8
  // profile 專屬形狀，非共用 policy-map QoS，故不透過 fns.parseQoS() 通用 dispatcher），
  // 三個獨立列表各自映射回專屬 UI
  if(vendor==='extreme'&&parsed.qos){
    (parsed.qos.profiles||[]).forEach(p=>addExtremeQosProfileRow(p.name,p.minbw,p.maxbw));
    (parsed.qos.dscpMap||[]).forEach(m=>addExtremeQosDscpRow(m.codePoint,m.profile));
    (parsed.qos.ports||[]).forEach(p=>addExtremeQosPortRow(p.port,p.profile,p.diffservExam));
  }

  // MikroTik RouterOS QoS：parseRouterOS() 聚合結果自帶 parsed.qos（parseRouterOSQoS
  // 產生，Simple Queue/Queue Tree 專屬形狀，非共用 policy-map QoS，故不透過
  // fns.parseQoS() 通用 dispatcher）
  if(vendor==='routeros'&&parsed.qos){
    (parsed.qos.simpleQueues||[]).forEach(q=>addRouterOSSimpleQueueRow(q.name,q.target,q.maxLimitUp,q.maxLimitDown,q.limitAtUp,q.limitAtDown));
    (parsed.qos.queueTree||[]).forEach(q=>addRouterOSQueueTreeRow(q.name,q.parent,q.maxLimit));
  }

  // SONiC QoS：parseSONiC() 聚合結果自帶 parsed.qos（_parseQoSSONiC() 產生，SCHEDULER+
  // PORT_QOS_MAP/QUEUE 專屬形狀，非共用 policy-map QoS，故不透過 fns.parseQoS() 通用
  // dispatcher，比照 Brocade/Extreme/RouterOS 既有先例）
  if(vendor==='sonic'&&parsed.qos){
    (parsed.qos.schedulers||[]).forEach(s=>addSonicQosSchedRow(s.name,s.type,s.weight,s.meterType,s.cir,s.cbs,s.pir,s.pbs));
    (parsed.qos.apply||[]).forEach(a=>addSonicQosApplyRow(a.target,a.queue,a.scheduler));
  }

  // Stack/VSU/MLAG/VPC 回填（2026-08-31 新增，修復既有基礎缺口）：switch_analyzer 端
  // parseRuijie()/parseArista()/parseNXOS() 早就把各自的堆疊技術（VSU/MLAG/VPC）解析進
  // 統一的 `parsed.stack` 欄位（不同廠牌塞的物件形狀不同，見各自 parser 註解），但先前
  // 匯入流程完全沒有讀取這個欄位、對應表單卡片永遠空白。三家分屬三個不同的表單卡片/
  // model 欄位（`#vsu-domain`→VSU、`#mlag-domain`→MLAG、`#vpc-domain`→VPC），依 vendor
  // 分流填入對應卡片，非共用同一組欄位。
  if(vendor==='ruijie'&&parsed.stack&&parsed.stack.type==='VSU'){
    const vsuDomainEl=document.getElementById('vsu-domain');
    if(vsuDomainEl)vsuDomainEl.value=parsed.stack.domain||'';
    (parsed.stack.members||[]).forEach(m=>{
      const vslEntry=(parsed.stack.vsl||[]).find(v=>v.memberId===m.id);
      addVsuMemberRow(m.id,m.priority,(vslEntry?.interfaces||[]).join(', '));
    });
  }else if(vendor==='arista'&&parsed.stack&&parsed.stack.domain){
    // Arista 的 res.stack 本身就是 parseAristaMlag() 回傳的 MLAG 物件
    // {domain,localIntf,peerAddr,peerLink}，非 members 清單
    const mlagDomainEl=document.getElementById('mlag-domain');
    if(mlagDomainEl){
      mlagDomainEl.value=parsed.stack.domain||'';
      document.getElementById('mlag-local-intf').value=parsed.stack.localIntf||'';
      document.getElementById('mlag-peer-addr').value=parsed.stack.peerAddr||'';
      document.getElementById('mlag-peer-link').value=parsed.stack.peerLink||'';
    }
  }else if(genVendor==='cisco_nxos'&&parsed.stack&&parsed.stack.type==='VPC'){
    const vpcDomainEl=document.getElementById('vpc-domain');
    if(vpcDomainEl){
      vpcDomainEl.value=parsed.stack.domain||'';
      document.getElementById('vpc-peer-keepalive').value=parsed.stack.peerKeepalive==='-'?'':(parsed.stack.peerKeepalive||'');
      document.getElementById('vpc-peer-link').value=parsed.stack.peerLink==='-'?'':(parsed.stack.peerLink||'');
      document.getElementById('vpc-peer-gateway').checked=!!parsed.stack.peerGateway;
    }
  }else if(vendor==='comware'&&parsed.irf&&parsed.irf.domain){
    // Comware 的完整 parseComware() 把 IRF 放在獨立的 `parsed.irf` 欄位（非 `parsed.stack`），
    // 與其餘 5 家不同，見 switch-analyzer-parser-comware.js:855
    const cwIrfDomainEl=document.getElementById('comware-irf-domain');
    if(cwIrfDomainEl){
      cwIrfDomainEl.value=parsed.irf.domain||'';
      (parsed.irf.members||[]).forEach(m=>{
        const link=(parsed.irf.links||[]).find(l=>l.fromMember===m.id);
        addComwareIrfMemberRow(m.id,m.priority,(link?.ports||[]).join(', '));
      });
    }
  }else if(vendor==='cisco'&&parsed.stack&&parsed.stack.type==='StackWise'){
    (parsed.stack.members||[]).forEach(m=>addCiscoStackMemberRow(m.id,m.model,m.priority));
  }else if(vendor==='brocade'&&parsed.stack&&parsed.stack.type==='ICX-Stack'){
    (parsed.stack.members||[]).forEach(m=>addBrocadeStackMemberRow(m.id,m.model,m.priority));
  }else if(vendor==='alcatel'&&parsed.stack&&parsed.stack.type==='Stack'){
    (parsed.stack.members||[]).forEach(m=>addAlcatelStackMemberRow(m.id,m.priority));
  }else if(vendor==='aruba'&&parsed.stack&&parsed.stack.type==='VSF'){
    (parsed.stack.members||[]).forEach(m=>addArubaVsfMemberRow(m.id,m.model,m.priority));
  }else if(vendor==='dell-os10'&&parsed.stack&&parsed.stack.type==='VLT'){
    const dellVltDomainEl=document.getElementById('dell-vlt-domain');
    if(dellVltDomainEl){
      dellVltDomainEl.value=parsed.stack.domain||'';
      document.getElementById('dell-vlt-priority').value=parsed.stack.members?.[0]?.priority||'';
      document.getElementById('dell-vlt-unit-id').value=parsed.stack.members?.[0]?.id||'';
      document.getElementById('dell-vlt-peer-link').value=parsed.stack.peerLink||'';
    }
  }else if(vendor==='procurve'&&parsed.stack&&parsed.stack.type==='VSF'){
    // ArubaOS-Switch（舊款 ProCurve，非 Aruba CX）VSF（2026-09 新增，Phase 4 對外查證）
    const pcVsfDomainEl=document.getElementById('procurve-vsf-domain');
    if(pcVsfDomainEl)pcVsfDomainEl.value=parsed.stack.domain||'';
    (parsed.stack.members||[]).forEach(m=>addProCurveVsfMemberRow(m.id,m.priority));
  }

  generate(true);
  showImportMsg(tr(fns?'msg.importSuccess':'msg.importBasicFallback'),false);
  _pgSyncMsg=''; updateAppliedModelNotice(); markPortGroups();
}

// switch_analyzer 傳來的 parsed 物件本來就已經把 vrrp/lacp/dhcp/acls/qos/security/stp/
// classMaps/servicePolicy 等欄位算好掛在同一個物件上（parseAny() 內部就是逐一呼叫這些同名
// 函式後合併，見 switch-analyzer-core.js），這裡直接讀出來取代 applyParsedConfigToForm()
// 原本用來重新解析原始文字的 fns.parseXxx(text,vendor) 呼叫；傳入的 text/vendor 參數用不到。
// qos 因少數廠牌（brocade/extreme/routeros/sonic）用專屬非陣列形狀（dscpMap/ports、profiles
// 等），這幾家的正確回填改走 applyParsedConfigToForm() 內既有的 parsed.qos 專屬分支（不經過
// 這個 adapter），故用型別檢查代替寫死廠牌清單自我防護
function buildAnalyzerFnsAdapter(parsed){
  return {
    parseVRRP:()=>parsed.vrrp||[],
    parseLACP:()=>parsed.lacp||[],
    parseDHCP:()=>parsed.dhcp||[],
    parseACL:()=>parsed.acls||[],
    parseQoS:()=>Array.isArray(parsed.qos)?parsed.qos:[],
    parseSecurity:()=>parsed.security||[],
    parseSTP:()=>parsed.stp||null,
    parseClassMaps:()=>parsed.classMaps||[],
    parseServicePolicy:()=>parsed.servicePolicy||[],
    parseAristaClassMaps:()=>parsed.classMaps||[],
    parseAristaServicePolicy:()=>parsed.servicePolicy||[],
    parseDellOS10ClassMaps:()=>parsed.classMaps||[],
    parseDellOS10ServicePolicy:()=>parsed.servicePolicy||[],
    parseNxosClassMaps:()=>parsed.classMaps||[],
    parseNxosServicePolicy:()=>parsed.servicePolicy||[],
    parseComwareClassMaps:()=>parsed.classMaps||[],
    parseComwareServicePolicy:()=>parsed.servicePolicy||[],
  };
}


function copyOutput(){
  const t=document.getElementById('output').value;
  if(!t)return;
  const b=document.getElementById('copy-btn');
  const orig=b.textContent;
  navigator.clipboard.writeText(t).then(()=>{
    clearDraftAfterExport();
    b.textContent=tr('btn.copied');
    setTimeout(()=>{b.textContent=orig;},1500);
  }).catch(()=>{
    b.textContent=tr('btn.copyFailed');
    setTimeout(()=>{b.textContent=orig;},2000);
  });
}

// Phase 4 第 16 項反方向：把目前組好的設定文字送去 switch_analyzer 重新分析，沿用既有
// `_netAnalyzer_pending` key（switch_analyzer 既有接收 IIFE 本來就會消費並呼叫
// doAnalyze()，不需要新增任何接收端程式碼）。這個方向沒有保真度問題：switch_analyzer
// 本來就是用自己完整的 parser 重新分析文字，不像本工具的 BasicParser 那樣殘缺
function _sendToAnalyzer(){
  const t=document.getElementById('output').value;
  if(!t)return;
  let wrote=false;
  try{
    localStorage.setItem('_netAnalyzer_pending', JSON.stringify({
      name:(document.getElementById('hostname').value.trim()||'switch')+'.cfg',
      text:t, ts:Date.now(), vendor:currentVendor()
    }));
    wrote=true;
  }catch(e){ alert(tr('err.sendFail')); }
  const w=window.open('switch-config-parser.html','_blank');
  if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.sendPopupBlocked')); }
}

// Phase 4 第 18 項：把目前組好的設定文字送去 config_anonymizer 去識別化，補齊本工具原本
// 只能被動接收 config_anonymizer 轉送（`_netAnalyzer_anonResult`）、無法主動送出的單向缺口
function _sendToAnonymizer(){
  const t=document.getElementById('output').value;
  if(!t)return;
  let wrote=false;
  try{
    localStorage.setItem('_netAnalyzer_pending', JSON.stringify({
      name:(document.getElementById('hostname').value.trim()||'switch')+'.cfg',
      text:t, ts:Date.now(), vendor:currentVendor()
    }));
    wrote=true;
  }catch(e){ alert(tr('err.sendFail')); }
  const w=window.open('config-anonymizer.html','_blank');
  if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.sendPopupBlocked')); }
}


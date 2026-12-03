// ============================================================
// switch_config_generator：驗證／警告純函式（2026-09 從 switch-generator-app.js 拆出）
// ============================================================
// 純函式，零 DOM 依賴（比照 switch_analyzer 側 switch-analyzer-topology.js／
// switch-analyzer-audit.js 同批拆分先例，以及更早的 switch-analyzer-diff.js／
// firewall-analyzer-audit.js 拆分傳統）——switch-generator-app.js 本身頂層有多處立即執行的
// DOM 綁定，純函式若寫進該檔會導致 Node 測試沙箱一讀取整檔就因 document is not defined 拋錯。
// 涵蓋：IPv4/CIDR 格式驗證、常用機種 port 集合查詢、Comware OSPF network/LACP 屬性一致性警告、
// 認證金鑰弱值偵測、產生前安全稽核預覽／健康度評分、設定模板欄位級 diff（2026-09-23 新增，
// 三者皆為 vendor-agnostic 的表單/邏輯層級功能，非新查證廠牌語法，故一併收在本檔）。

function isValidIPv4(s){
  const m=(s||'').match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  return !!m && m.slice(1).every(o=>parseInt(o,10)<=255);
}

function isValidCIDR(s){
  const m=(s||'').match(/^(\S+)\/(\d{1,2})$/);
  return !!m && isValidIPv4(m[1]) && parseInt(m[2],10)>=0 && parseInt(m[2],10)<=32;
}

// IPv6 格式驗證（純位址，非 CIDR）：基本格式檢查，不追求完整 RFC 4291 相容
// （比照上方 isValidIPv4／isValidCIDR 的簡潔風格）——僅允許十六進位字元與冒號、
// 最多一個 "::" 縮寫、展開後 group 數不超過 8 組。
function isValidIPv6(s){
  s=(s||'').trim();
  if(!s||!/^[0-9a-fA-F:]+$/.test(s))return false;
  if(s.indexOf(':')===-1)return false;
  if((s.match(/::/g)||[]).length>1)return false;
  if(/:::/.test(s))return false;
  if(!s.includes('::')){
    const groups=s.split(':');
    return groups.length===8 && groups.every(g=>/^[0-9a-fA-F]{1,4}$/.test(g));
  }
  if(s==='::')return true;
  const sides=s.split('::');
  if(sides.length!==2)return false;
  const left=sides[0]?sides[0].split(':'):[];
  const right=sides[1]?sides[1].split(':'):[];
  if(left.length+right.length>=8)return false;
  return [...left,...right].every(g=>/^[0-9a-fA-F]{1,4}$/.test(g));
}

function isValidIPv6CIDR(s){
  const m=(s||'').match(/^(\S+)\/(\d{1,3})$/);
  return !!m && isValidIPv6(m[1]) && parseInt(m[2],10)>=0 && parseInt(m[2],10)<=128;
}

// NetBox 型號（XN39，switch-generator-models.js 的 NETBOX_SW_MODELS，scripts/build_sw_models.py 產生）：
// 排在人工整理的 DEVICE_MODELS 之後；標籤去掉廠牌字樣與括號說明後與既有型號相同者略過
function _modelKey(label){
  return String(label||'').replace(/\(.*$/,'').toUpperCase().replace(/[^A-Z0-9]/g,'')
    .replace(/^(CISCO|CATALYST|ARISTA|DCS|JUNIPER|ARUBACX|ARUBA|HPE|FLEXNETWORK|FLEXFABRIC|FORTISWITCH|EXTREMESWITCHING|EXTREME|SUMMIT|NETGEAR)+/,'');
}
function netboxModelsFor(vendor){
  const nb=(typeof NETBOX_SW_MODELS!=='undefined'&&NETBOX_SW_MODELS[vendor])||[];
  const cur=new Set((DEVICE_MODELS[vendor]||[]).map(m=>_modelKey(m.label)));
  return nb.filter(m=>!cur.has(_modelKey(m.label)));
}
// 型號查找（既有型號優先，其次 NetBox 型號）
function findDeviceModel(vendor,modelValue){
  if(!modelValue)return null;
  return (DEVICE_MODELS[vendor]||[]).find(m=>m.value===modelValue)||netboxModelsFor(vendor).find(m=>m.value===modelValue)||null;
}
// 型號埠清單展開成 [{name,speed,mgmt}]；{prefix,from,to,suffix?} 展開成 prefix+N+suffix
function expandDeviceModelPorts(model){
  const out=[];
  (model&&model.ports||[]).forEach(p=>{
    if(p.name)out.push({name:p.name,speed:p.speed||'1G',mgmt:!!p.mgmt});
    else for(let n=p.from;n<=p.to;n++)out.push({name:p.prefix+n+(p.suffix||''),speed:p.speed||'1G',mgmt:false});
  });
  return out;
}

// XN167：型號的 PoE 埠名稱。poeRange [起,迄] 是存取埠的埠號；從第一個埠群組起依序取號碼落在範圍內的埠，
// 取到迄號為止，因此後面的上行埠（如 TenGigabitEthernet1/1/1-2）即使號碼落在範圍內也不算。
// 型號不是 PoE 或沒有 poeRange 時回傳 null（不逐埠判斷）
function poePortNames(model){
  if(!model||model.poe!==true||!Array.isArray(model.poeRange))return null;
  const a=model.poeRange[0], b=model.poeRange[1], out=[];
  for(const p of model.ports||[]){
    if(p.name||p.from==null)continue;
    let hit=false;
    for(let n=p.from;n<=p.to;n++) if(n>=a&&n<=b){ out.push(p.prefix+n+(p.suffix||'')); hit=true; if(n===b) return out; }
    if(!hit)break;
  }
  return out;
}

// 一鍵改介面名稱（XN216）用的目標型號：有選型號就用它；否則取該廠牌常用機種中第一個資料埠數 ≥ portCount 的，
// 都不夠時取資料埠最多的；廠牌沒有常用機種資料回 null
function pickRenameModel(vendor,portCount,modelValue){
  const sel=modelValue?findDeviceModel(vendor,modelValue):null;
  if(sel)return sel;
  const list=DEVICE_MODELS[vendor]||[];
  if(!list.length)return null;
  const n=m=>expandDeviceModelPorts(m).filter(p=>!p.mgmt).length;
  return list.find(m=>n(m)>=portCount)||list.reduce((a,b)=>n(b)>n(a)?b:a);
}

function getModelPortSet(vendor,modelValue){
  const model=findDeviceModel(vendor,modelValue);
  if(!model)return null;
  return new Set(expandDeviceModelPorts(model).map(p=>p.name));
}

function isKnownModelPort(name,portSet){
  if(portSet.has(name))return true;
  const m=name.match(/^(.+?)([:./])(\d+)$/);
  return !!(m&&portSet.has(m[1]));
}

function ipv4ToInt(ip){
  const p=(ip||'').split('.').map(Number);
  if(p.length!==4||p.some(n=>!Number.isInteger(n)||n<0||n>255))return null;
  return ((p[0]*256+p[1])*256+p[2])*256+p[3];
}

function comwareOspfNetworkWarnings(model){
  const warnings=[];
  if(!model||model.vendor!=='comware')return warnings;
  // VLAN 表格的 IP 在產生時合成為 Vlan-interface（withSviInterfaces），一併算入；
  // 有 VRRP 時 SVI IP 寫在 VRRP 列（用途範本與 VLSM 的慣例），也算入
  const ifaceIps=[...(model.interfaces||[]),...(model.vlans||[]),...(model.vrrp||[])]
    .map(i=>(i.ip||'').split('/')[0].split(' ')[0])
    .filter(ip=>isValidIPv4(ip));
  (model.ospf||[]).forEach((proc,pIdx)=>{
    (proc.areas||[]).forEach(area=>{
      (area.networks||[]).forEach(net=>{
        if(!net.network||!net.wildcard)return;
        const netInt=ipv4ToInt(net.network), wildInt=ipv4ToInt(net.wildcard);
        if(netInt===null||wildInt===null)return;
        const matched=ifaceIps.some(ip=>{
          const ipInt=ipv4ToInt(ip);
          return ipInt!==null&&(ipInt&~wildInt)===(netInt&~wildInt);
        });
        if(!matched){
          warnings.push(`⚠️ ${tr('val.comware_ospf_network_no_match').replace('{n}',pIdx+1).replace('{network}',net.network).replace('{wildcard}',net.wildcard)}`);
        }
      });
    });
  });
  return warnings;
}

function comwareLacpAttrWarnings(model){
  const warnings=[];
  if(!model||!LACP_AGGREGATE_VENDORS.has(model.vendor))return warnings;
  const ifaceByName={};
  (model.interfaces||[]).forEach(i=>{ifaceByName[i.name]=i;});
  (model.lacp||[]).forEach(l=>{
    const members=(l.members||[]).map(m=>ifaceByName[m]).filter(Boolean);
    if(members.length>1){
      const sig=i=>JSON.stringify([i.mode||'',i.trunkVlans||'',i.nativeVlan||'',i.accessVlan||'',i.hybrid||{}]);
      const first=sig(members[0]);
      if(members.some(m=>sig(m)!==first)){
        warnings.push(`⚠️ ${tr('val.comware_lacp_attr_mismatch').replace('{id}',l.id)}`);
      }
    }
    if(model.vendor==='comware'){
      members.forEach(m=>{
        const sec=(model.security||[]).find(s=>s.port===m.name);
        if(sec&&(sec.dot1x||sec.portSec)){
          warnings.push(`⚠️ ${tr('val.comware_lacp_security_conflict').replace('{port}',m.name).replace('{id}',l.id)}`);
        }
      });
    }
  });
  return warnings;
}

// ── 認證金鑰弱值偵測（2026-09-23 新增，任務3）──────────────────────────
// OSPF/BGP MD5 認證金鑰（model.ospf[].authKey／model.bgp[].peers[].authKey）與 VRRP
// authentication 金鑰（model.vrrp[].authKey）皆是使用者直接輸入的明文字串（非雜湊），
// 長度過短或命中業界常見弱值字面，都有被離線字典/暴力猜測之風險；純字面比對，
// vendor-agnostic，不需新查證任何廠牌語法。
const WEAK_AUTH_KEY_VALUES=new Set(['cisco','password','123456','admin','12345678','password1','changeme','secret','default','qwerty']);
function isWeakAuthKey(key){
  const k=String(key||'').trim();
  if(!k)return false;
  if(k.length<6)return true;
  return WEAK_AUTH_KEY_VALUES.has(k.toLowerCase());
}
function weakAuthKeyWarnings(model){
  const warnings=[];
  if(!model)return warnings;
  (model.ospf||[]).forEach((o,i)=>{
    if(isWeakAuthKey(o.authKey))warnings.push(`⚠️ ${tr('val.weak_auth_key').replace('{item}','OSPF '+(i+1))}`);
  });
  (model.bgp||[]).forEach((b,i)=>{
    (b.peers||[]).forEach((p,pi)=>{
      if(isWeakAuthKey(p.authKey))warnings.push(`⚠️ ${tr('val.weak_auth_key').replace('{item}','BGP '+(i+1)+' Peer '+(p.ip||pi+1))}`);
    });
  });
  (model.vrrp||[]).forEach((v,i)=>{
    if(isWeakAuthKey(v.authKey))warnings.push(`⚠️ ${tr('val.weak_auth_key').replace('{item}','VRRP '+(i+1))}`);
  });
  return warnings;
}

// ── 產生前安全稽核預覽（2026-09-23 新增，任務1）──────────────────────────
// 概念比照 switch_analyzer 既有 analyzeSwitchAudit()/computeSwitchHealth()（見
// switch-analyzer-audit.js／CLAUDE.md「switch_analyzer 設定健康度評分」小節），但刻意不直接
// 呼叫該函式——analyzeSwitchAudit() 讀取的是「設定檔解析後」的 parsed 形狀（users[].pwdWeak／
// snmp.communities[]／mgmtAccess.telnet／interfaces[].type 等欄位），與本工具 collectModel()
// 輸出的「表單填寫中」model 形狀有多處不對稱（model 沒有 pwdWeak/pwdType，snmpCommunity 是單一
// 字串非陣列……），貿然直接餵入會讓多數檢查項目因欄位缺席而恆為 0，造成「已檢查、無問題」的
// 錯誤安全感。改為另建一組聚焦於 model 實際擁有欄位的精簡版檢查清單，並沿用
// computeSwitchHealth() 同一套權重與 A-F 門檻（WEIGHT/GRADE 邏輯直接複製一份，非跨檔案
// import，比照本專案「各工具/模組各自維護一份純函式」慣例）。
function analyzeGeneratorAudit(model){
  const findings=[];
  const f=(id,check,value,risk,detail)=>findings.push({id,check,value,risk,detail});
  const none=tr('genaudit.none');
  const ifaces=model.interfaces||[];
  // 1. 本機帳號弱密碼（password 為使用者直接輸入的字面值，重用上方 isWeakAuthKey()）
  const users=model.users||[];
  const weakPwd=users.filter(u=>isWeakAuthKey(u.password));
  f('weak-pwd', tr('genaudit.check_weak_pwd'), weakPwd.length, 'high',
    weakPwd.length?weakPwd.map(u=>u.name).join(', '):none);
  // 2. VLAN1（預設/原生 VLAN）仍用於使用者流量
  const vlan1Ports=ifaces.filter(i=>(i.mode==='access'||i.mode==='trunk')&&(!i.nativeVlan||i.nativeVlan==='1'));
  f('vlan1-inuse', tr('genaudit.check_vlan1_inuse'), vlan1Ports.length, 'medium',
    vlan1Ports.length?vlan1Ports.map(i=>i.name).join(', '):none);
  // 3. 已填寫的 access/trunk 介面未出現在 Security 表格（model.security 只收錄「有填」的列，
  // 與 switch_analyzer 掃描全部真實介面的語意略有不同——這裡僅能掃描使用者已在 Interface
  // 表格填寫的列）
  const secPorts=new Set((model.security||[]).map(s=>s.port));
  const noAuth=ifaces.filter(i=>(i.mode==='access'||i.mode==='trunk')&&!secPorts.has(i.name));
  f('security-off', tr('genaudit.check_security_off'), noAuth.length, 'medium',
    noAuth.length?noAuth.map(i=>i.name).join(', '):none);
  // 4. STP Edge Port 未啟用 BPDU Guard
  const stpPorts=(model.stp&&Array.isArray(model.stp.ports))?model.stp.ports:[];
  const noBpduGuard=stpPorts.filter(p=>p.portfast&&!p.bpduguard);
  f('stp-no-bpduguard', tr('genaudit.check_stp_no_bpduguard'), noBpduGuard.length, 'medium',
    noBpduGuard.length?noBpduGuard.map(p=>p.port).join(', '):none);
  // 5. ACL 存在允許 any-to-any 的規則
  const isAnyAddr=v=>/^any$/i.test(String(v||'').trim());
  const anyAnyRules=[];
  (model.acl||[]).forEach(acl=>{
    (acl.rules||[]).forEach(r=>{
      if(/^(permit|accept)$/i.test(r.action||'')&&isAnyAddr(r.src)&&isAnyAddr(r.dst))anyAnyRules.push(`${acl.name}${r.seq?'#'+r.seq:''}`);
    });
  });
  f('acl-any-any', tr('genaudit.check_acl_any_any'), anyAnyRules.length, 'high',
    anyAnyRules.length?anyAnyRules.join(', '):none);
  // 6. 完全未使用（無 access 埠成員）卻仍出現在某條 trunk 允許清單的 VLAN
  const unusedTrunkVlans=(model.vlans||[]).map(v=>{
    const vid=String(v.id);
    const accessCount=ifaces.filter(i=>i.mode==='access'&&String(i.accessVlan)===vid).length;
    // 2026-09-24：改用 parseVlanRangeSpec() 展開 10-20 這類範圍寫法（原本只切逗號/空白，範圍內的 VLAN 會漏算）
    const trunkCount=ifaces.filter(i=>i.mode==='trunk'&&parseVlanRangeSpec(i.trunkVlans).ids.includes(vid)).length;
    return{id:v.id,accessCount,trunkCount};
  }).filter(v=>v.accessCount===0&&v.trunkCount>0);
  f('unused-vlan-trunk', tr('genaudit.check_unused_vlan_trunk'), unusedTrunkVlans.length, 'low',
    unusedTrunkVlans.length?unusedTrunkVlans.map(v=>`V${v.id}`).join(', '):none);
  // 7. 管理介面未停用 Telnet（僅供參考——並非所有廠牌預設就是啟用 Telnet，見
  // model.mgmtTelnetDisable 既有註解，此處僅提示「使用者尚未主動停用」）
  f('telnet-mgmt', tr('genaudit.check_telnet_mgmt'), model.mgmtTelnetDisable?0:1, 'high',
    model.mgmtTelnetDisable?none:tr('genaudit.telnet_enabled_detail'));
  // 8. SNMP Community 為業界公認預設弱名稱（public/private）
  const defaultCommunity=/^(public|private)$/i.test((model.snmpCommunity||'').trim());
  f('snmp-default-name', tr('genaudit.check_snmp_default_name'), defaultCommunity?1:0, 'high',
    defaultCommunity?model.snmpCommunity:none);
  // 9. OSPF/BGP 未設定認證金鑰（僅檢查「完全沒填」，欄位本身填了但過於簡單由上方
  // weakAuthKeyWarnings() 另行提示，兩者互補不重複）
  const noRoutingAuth=[];
  (model.ospf||[]).forEach(o=>{if(!o.authKey)noRoutingAuth.push('OSPF');});
  (model.bgp||[]).forEach(b=>{if((b.peers||[]).length&&!(b.peers||[]).some(p=>p.authKey))noRoutingAuth.push('BGP');});
  f('routing-no-auth', tr('genaudit.check_routing_no_auth'), noRoutingAuth.length, 'medium',
    noRoutingAuth.length?noRoutingAuth.join(', '):none);
  // 10. 已填寫的介面缺少描述文字
  const noDescIfaces=ifaces.filter(i=>!(i.desc||'').trim());
  f('if-no-desc', tr('genaudit.check_if_no_desc'), noDescIfaces.length, 'low',
    noDescIfaces.length?noDescIfaces.map(i=>i.name).join(', '):none);
  return findings;
}

// ── 基礎服務提醒（2026-10-07，第十二輪 MK）──────────────────────────
// 對應 switch_analyzer 的 ntp-missing／syslog-missing／aaa-local-only 稽核：表單沒有 NTP 與 AAA 欄位，
// 產生結果不會有這兩項，Syslog 也只有下列廠牌會輸出，故只列為提醒、不計入健康度分數（使用者在表單上無法修正）。
// 原本附 Cisco／Comware 範例指令；第十三輪 ND 起這兩家可直接在表單填 NTP 與集中認證，範例指令移除（cmds 保留為空陣列）。
const GEN_MGMT_SVC_VENDORS=new Set(['cisco','comware','cisco_nxos','arista','aruba']);
// 各廠牌會輸出的集中認證種類（第十四輪 OD）：Arista 只輸出 TACACS+，其餘兩種皆可
const GEN_AAA_TYPES={arista:['tacacs']};
function genAaaSupported(vendor,type){ return GEN_MGMT_SVC_VENDORS.has(vendor)&&(GEN_AAA_TYPES[vendor]||['tacacs','radius']).includes(type); }
const GEN_SYSLOG_VENDORS=new Set(['cisco','arista','brocade','comware','dell-os10','cisco_nxos']);
function analyzeGeneratorReminders(model){
  const vendor=model.vendor||'';
  const out=[];
  if(!GEN_SYSLOG_VENDORS.has(vendor))out.push({id:'syslog',text:tr('genaudit.reminder_syslog_unsupported'),cmds:[]});
  else if(!(model.syslogServer||'').trim())out.push({id:'syslog',text:tr('genaudit.reminder_syslog_empty'),cmds:[]});
  // 第十三輪 ND：Cisco／Comware 表單可填 NTP 與集中認證，填了就不提醒，沒填改為「未填」提醒；其餘廠牌維持「產生結果不含」
  const svcVendor=GEN_MGMT_SVC_VENDORS.has(vendor);
  if(!svcVendor)out.push({id:'ntp',text:tr('genaudit.reminder_ntp'),cmds:[]});
  else if(!(model.ntpServers||[]).length)out.push({id:'ntp',text:tr('genaudit.reminder_ntp_empty'),cmds:[]});
  if(!svcVendor)out.push({id:'aaa',text:tr('genaudit.reminder_aaa'),cmds:[]});
  else if(!model.aaaType)out.push({id:'aaa',text:tr('genaudit.reminder_aaa_empty'),cmds:[]});
  else if(!genAaaSupported(vendor,model.aaaType))out.push({id:'aaa',text:tr('genaudit.reminder_aaa'),cmds:[]});
  return out;
}

function computeGeneratorAuditHealth(model){
  const findings=analyzeGeneratorAudit(model);
  let score=100;
  const issues=[];
  const WEIGHT={high:10,medium:5,low:3};
  const SEV={high:'crit',medium:'warn',low:'info'};
  // 每項扣分上限（2026-09-24，與 switch_analyzer／firewall_analyzer 一致）：單一檢查最多扣「每筆權重×3」
  findings.forEach(f=>{
    if(f.value>0){
      const w=WEIGHT[f.risk]||WEIGHT.low;
      const capped=f.value>3;
      score-=capped?w*3:f.value*w;
      issues.push(capped?{sev:SEV[f.risk]||'info',label:f.check,count:f.value,capped:true}:{sev:SEV[f.risk]||'info',label:f.check,count:f.value});
    }
  });
  score=Math.max(0,Math.min(100,score));
  const grade=score>=90?'A':score>=75?'B':score>=60?'C':score>=40?'D':'F';
  const gradeColor=grade==='A'?'var(--green)':grade==='B'?'var(--teal)':grade==='C'?'var(--yellow)':grade==='D'?'var(--orange)':'var(--red)';
  return {score,grade,gradeColor,issues};
}

// ── 設定模板欄位級 diff（2026-09-23 新增，任務2）──────────────────────────
// 目的僅是「正確可用、清楚呈現」，不追求 firewall_analyzer 那種陣列 key-based 精細比對——
// 把兩個 model 物件展開成 {路徑:葉值} 的扁平表後逐路徑比對，陣列以索引展開（[0]/[1]/...），
// 長度不同的陣列會讓多出的索引路徑只出現在其中一邊，同樣能正確反映出差異。
function flattenForDiff(obj, prefix, out){
  out=out||{};
  const key=prefix||'(root)';
  if(obj===null||obj===undefined){ out[key]=obj; return out; }
  if(Array.isArray(obj)){
    if(!obj.length){ out[key]=obj; return out; }
    obj.forEach((v,i)=>flattenForDiff(v, prefix?`${prefix}[${i}]`:`[${i}]`, out));
    return out;
  }
  if(typeof obj==='object'){
    const keys=Object.keys(obj);
    if(!keys.length){ out[key]=obj; return out; }
    keys.forEach(k=>flattenForDiff(obj[k], prefix?`${prefix}.${k}`:k, out));
    return out;
  }
  out[key]=obj;
  return out;
}
function diffTemplateModels(modelA, modelB){
  const flatA=flattenForDiff(modelA||{});
  const flatB=flattenForDiff(modelB||{});
  const paths=Array.from(new Set([...Object.keys(flatA), ...Object.keys(flatB)])).sort();
  const diffs=[];
  paths.forEach(path=>{
    const a=flatA[path], b=flatB[path];
    if(JSON.stringify(a)!==JSON.stringify(b))diffs.push({path, oldValue:a, newValue:b});
  });
  return diffs;
}

// VLAN 範圍輸入解析（2026-09-24 新增）：把「10-20,30」這類字串展開成 VLAN ID 陣列，供 VLAN
// 表格一次新增多列。接受逗號／空白分隔、a-b 範圍；超出 1-4094、格式錯誤、範圍顛倒的片段放進
// invalid 不中斷其餘片段；結果去重並依數字排序。純函式，不碰 DOM
function parseVlanRangeSpec(spec){
  const ids=new Set(),invalid=[];
  String(spec||'').split(/[,\s]+/).filter(Boolean).forEach(tok=>{
    const m=tok.match(/^(\d+)(?:-(\d+))?$/);
    if(!m){invalid.push(tok);return;}
    const a=Number(m[1]),b=m[2]===undefined?a:Number(m[2]);
    if(a<1||b>4094||a>b){invalid.push(tok);return;}
    for(let i=a;i<=b;i++)ids.add(i);
  });
  return {ids:[...ids].sort((x,y)=>x-y).map(String),invalid};
}

// 未使用埠與 VLAN（XN159，第三十八輪「之後視需要」）：model 為 collectModel() 的結果，純函式。
// 未使用埠＝access 模式、沒有描述、Access VLAN 空白或 1、尚未 shutdown、不是 LACP 成員、名稱不像管理埠；
// trunk／hybrid、有描述或指定 VLAN 的埠一律視為使用中（設定檔看不出實際接線，寧可少關）
const UNUSED_MGMT_RE=/^(m-|mgmt|management|me\d|fxp\d|em\d|eth0$|vme|ma\d|out-?of-?band|oob)/i;
function findUnusedPorts(model){
  const m=model||{}, lag=new Set();
  (m.lacp||[]).forEach(l=>(l.members||[]).forEach(n=>lag.add(String(n).trim())));
  return (m.interfaces||[]).filter(i=>i&&i.name&&i.mode==='access'&&!String(i.desc||'').trim()&&
    ['','1'].includes(String(i.accessVlan||'').trim())&&!i.shutdown&&!lag.has(i.name)&&!UNUSED_MGMT_RE.test(i.name)).map(i=>i.name);
}
// 沒有任何埠、SVI 位址或 VRRP 用到的 VLAN（VLAN 1 不列）；任一 trunk 寫 all 時無法判斷，回傳空陣列
function findUnusedVlans(model){
  const m=model||{}, used=new Set(['1']);
  const add=s=>parseVlanRangeSpec(String(s||'').replace(/\s*-\s*/g,'-')).ids.forEach(v=>used.add(v));
  let all=false;
  (m.interfaces||[]).forEach(i=>{
    if(!i)return;
    if(i.mode==='access')add(i.accessVlan);
    if(i.mode==='trunk'){ if(/\ball\b/i.test(String(i.trunkVlans||'')))all=true; add(i.trunkVlans); add(i.nativeVlan); }
    if(i.mode==='hybrid'&&i.hybrid){ add(i.hybrid.pvid); add((i.hybrid.tagged||[]).join(',')); add((i.hybrid.untagged||[]).join(',')); }
  });
  if(all)return [];
  (m.vrrp||[]).forEach(v=>add(v&&v.vlanId));
  return (m.vlans||[]).filter(v=>v&&v.id&&!String(v.ip||'').trim()&&!used.has(String(v.id).trim())).map(v=>String(v.id).trim());
}

// 介面批次套用選取（2026-09-24 新增）：spec 以逗號／空白分隔多個片段，每段為「名稱結尾」加上
// 編號或編號範圍，例如 1/0/1-24、port1-8、ge-0/0/3。介面名稱需以「前綴＋編號」結尾，且前綴前
// 一個字元不是數字（避免 1/0/1 誤中 11/0/1），才算命中。回傳命中的索引（依表格順序）與無法
// 解析的片段；純函式，不碰 DOM
function matchIfaceNamesBySpec(names, spec){
  const hit=new Set(),invalid=[];
  String(spec||'').split(/[,\s]+/).filter(Boolean).forEach(tok=>{
    const m=tok.match(/^(.*?)(\d+)(?:-(\d+))?$/);
    if(!m){invalid.push(tok);return;}
    const prefix=m[1],a=Number(m[2]),b=m[3]===undefined?a:Number(m[3]);
    if(a>b){invalid.push(tok);return;}
    names.forEach((n,i)=>{
      const name=String(n||'');
      const nm=name.match(/(\d+)$/);
      if(!nm)return;
      const num=Number(nm[1]);
      if(num<a||num>b)return;
      const head=name.slice(0,name.length-nm[1].length);
      if(!head.endsWith(prefix))return;
      const before=head.slice(0,head.length-prefix.length);
      if(prefix&&/\d$/.test(before)&&/^\d/.test(prefix))return;
      hit.add(i);
    });
  });
  return {indexes:[...hit].sort((x,y)=>x-y),invalid};
}

// 表單草稿是否有實質內容（2026-09-24 新增）：有主機名稱，或任一頂層陣列欄位（VLAN／介面／
// 路由／ACL…）非空即算。用於自動暫存時避免把空白表單存成草稿、下次開頁時跳出無意義的還原提示。
// collectModel() 在主機名稱留空時會自動補 'Switch'，故該預設值視同未填
function draftModelHasContent(model){
  if(!model||typeof model!=='object')return false;
  const name=String(model.sysname||'').trim();
  if(name&&name!=='Switch')return true;
  return Object.values(model).some(v=>Array.isArray(v)&&v.length>0);
}

// 草稿不存機密欄位（XN104）：自動暫存寫在瀏覽器 localStorage、沒有到期，使用者不一定知道，
// 故把密碼雜湊、認證金鑰、AAA 金鑰、SNMP community 清空後才存。依欄位名稱遞迴處理
// （users[].password、ospf[]／bgp[].peers[]／vrrp[] 的 authKey、aaaKey、snmpCommunity），
// 新增同名欄位也會自動涵蓋。回傳 {model: 複本, n: 清空的欄位數}，不修改傳入的物件。純函式
const DRAFT_SECRET_FIELDS=['password','authKey','aaaKey','snmpCommunity'];
// 匯入既有設定檔時清理文字欄位（RV5d）：部分廠牌以雙引號包住描述／名稱（FS.com `description "TRUNK"`），
// 交換器分析讀到的值含引號；產生器各廠牌都不能輸出雙引號，所以去掉頭尾成對的引號，其餘換成單引號
// LACP 成員清單與表單文字互轉（RV6）：Ruijie／Planet／Ruckus／Dell OS9 的成員名稱含空白
// （GigabitEthernet 0/4），任一名稱含空白時以逗號分隔，否則沿用空白分隔
function lacpMembersText(list){
  const names=(list||[]).map(m=>String(typeof m==='string'?m:(m&&m.name)||'').trim()).filter(Boolean);
  return names.join(names.some(n=>/\s/.test(n))?', ':' ');
}
function parseLacpMembers(s){
  const t=String(s||'');
  return (t.includes(',')?t.split(','):t.split(/\s+/)).map(x=>x.trim()).filter(Boolean);
}
// 路由 render 會輸出 vrf 的廠牌（RV6）；Arista／Ruijie 共用 renderCiscoRoute()，Dell OS10／Brocade 共用 renderArubaRoute()
const ROUTE_VRF_VENDORS=['cisco','arista','ruijie','aruba','dell-os10','brocade','comware','h3c','juniper','sonic'];
function routeVrfSupported(v){ return ROUTE_VRF_VENDORS.includes(v); }
// IPv6 BGP 鄰居（RV7）：只收 render 會在 IPv6 address-family 下啟用鄰居、且語法有官方範例的廠牌
const BGP_V6_PEER_VENDORS=['cisco','arista','ruijie','cisco_nxos','juniper','comware','h3c'];
function importText(s){
  const t=String(s==null?'':s);
  const m=/^"([\s\S]*)"$/.exec(t);
  return (m?m[1]:t).replace(/"/g,"'");
}
function stripDraftSecrets(model){
  let n=0;
  const walk=v=>{
    if(Array.isArray(v))return v.map(walk);
    if(!v||typeof v!=='object')return v;
    const out={};
    Object.keys(v).forEach(k=>{
      if(DRAFT_SECRET_FIELDS.includes(k)&&typeof v[k]==='string'){
        if(v[k]!=='')n++;
        out[k]='';
      }else out[k]=walk(v[k]);
    });
    return out;
  };
  const m=walk(model);
  return {model:m,n};
}

// 匯入原始設定 vs 產生結果比對前的正規化（2026-09-24 新增）：去掉每行首尾空白、空白行與整行註解
// （! 或 # 開頭；Comware 的區塊結尾 # 本身不帶設定內容，一併略過不影響比對），避免縮排、空行與
// 產生器自己加的免責註解讓真正的設定差異被格式差異淹沒。純函式，回傳行陣列
function normalizeConfigLinesForDiff(text){
  return String(text||'').replace(/\r\n/g,'\n').split('\n').map(l=>l.trim()).filter(l=>l&&!/^[!#]/.test(l));
}

// 介面描述命名範本（2026-09-24 新增）：替換 {name}（介面名稱）、{n}（名稱最後的編號）、
// {hostname}（主機名稱）、{vlan}（該介面 Access VLAN）；不認得的佔位符原樣保留，方便使用者
// 發現打錯字。無佔位符時原字串直接回傳。純函式
function renderIfaceDescTemplate(tpl,ctx){
  const c=ctx||{};
  const num=(String(c.name||'').match(/(\d+)$/)||[])[1]||'';
  const map={name:c.name||'',n:num,hostname:c.hostname||'',vlan:c.vlan||''};
  return String(tpl||'').replace(/\{(\w+)\}/g,(m,k)=>Object.prototype.hasOwnProperty.call(map,k)?map[k]:m);
}

// 配線表 CSV 匯入（2026-10-14，第二十四輪 JG）：每列一個埠，第一列為表頭（不分大小寫，接受別名）。
// 只回傳有填的欄位（空白欄位維持表單原值）；模式不在 access／trunk／hybrid、VLAN 不在 1-4094 的列記入 errors 不套用。
// VLAN 清單接受空白、分號或逗號分隔（逗號需整格加引號），輸出統一為空白分隔，與表單欄位格式一致
const PORTMAP_HEADER_ALIASES={
  name:['port','interface','iface','name','埠','介面'],desc:['desc','description','描述'],mode:['mode','模式'],
  accessVlan:['vlan','access_vlan','accessvlan','access'],trunkVlans:['trunk','allowed','trunk_vlans','trunkvlans','allowed_vlans'],
  nativeVlan:['native','native_vlan','nativevlan'],untagged:['untagged'],tagged:['tagged'],pvid:['pvid'],shutdown:['shutdown','status','狀態'],
};
function _portMapCsvLine(line){
  const out=[];let cur='',q=false;
  for(let i=0;i<line.length;i++){
    const ch=line[i];
    if(q){if(ch==='"'){if(line[i+1]==='"'){cur+='"';i++;}else q=false;}else cur+=ch;}
    else if(ch==='"')q=true;else if(ch===','){out.push(cur);cur='';}else cur+=ch;
  }
  out.push(cur);
  return out.map(v=>v.trim());
}
function _portMapVlanList(v){
  const toks=String(v).split(/[\s,;]+/).filter(Boolean);
  const ok=toks.every(t=>{const m=t.match(/^(\d+)(?:-(\d+))?$/);return !!m&&+m[1]>=1&&+m[1]<=4094&&(!m[2]||(+m[2]>=+m[1]&&+m[2]<=4094));});
  if(!ok)return null;
  // 範圍展開成逐一 VLAN：各廠牌產生器的表單欄位只認逐一編號（Comware 範圍要寫 A to B、ProCurve 等以單一編號比對），
  // 保留 A-B 會在部分廠牌輸出錯誤語法或整段遺失
  const out=[];
  toks.forEach(t=>{const [a,b]=t.split('-').map(Number);for(let n=a;n<=(b||a);n++)out.push(String(n));});
  return [...new Set(out)].join(' ');
}
function parsePortMapCsv(text){
  const lines=String(text||'').replace(/^﻿/,'').split(/\r?\n/);
  const rows=[],errors=[];
  const hi=lines.findIndex(l=>l.trim());
  if(hi<0)return {rows,errors:[{line:0,key:'portmap.err_empty'}]};
  const head=_portMapCsvLine(lines[hi]).map(h=>h.toLowerCase().replace(/\s+/g,'_'));
  const col={};
  Object.keys(PORTMAP_HEADER_ALIASES).forEach(k=>{const i=head.findIndex(h=>PORTMAP_HEADER_ALIASES[k].includes(h));if(i>=0)col[k]=i;});
  if(col.name===undefined)return {rows,errors:[{line:hi+1,key:'portmap.err_no_port'}]};
  for(let li=hi+1;li<lines.length;li++){
    if(!lines[li].trim())continue;
    const c=_portMapCsvLine(lines[li]);
    // 匯出時為防公式注入加在開頭的單引號，匯入時去掉
    const get=k=>col[k]===undefined?'':String(c[col[k]]||'').replace(/^'(?=[=+\-@])/,'');
    const name=get('name');
    if(!name){errors.push({line:li+1,key:'portmap.err_no_port'});continue;}
    const row={name};
    let bad='';
    const mode=get('mode').toLowerCase();
    if(mode){if(['access','trunk','hybrid'].includes(mode))row.mode=mode;else bad='portmap.err_mode';}
    if(get('desc'))row.desc=get('desc');
    ['accessVlan','nativeVlan','pvid'].forEach(k=>{const v=get(k);if(!v)return;if(/^\d+$/.test(v)&&+v>=1&&+v<=4094)row[k]=v;else bad=bad||'portmap.err_vlan';});
    ['trunkVlans','untagged','tagged'].forEach(k=>{const v=get(k);if(!v)return;const l=_portMapVlanList(v);if(l!==null)row[k]=l;else bad=bad||'portmap.err_vlan';});
    const sh=get('shutdown').toLowerCase();
    if(sh)row.shutdown=/^(yes|y|true|1|down|shutdown|disable|disabled|關閉|停用)$/.test(sh);
    if(bad){errors.push({line:li+1,key:bad,port:name});continue;}
    rows.push(row);
  }
  return {rows,errors};
}

// 配線表 CSV 匯出（第二十五輪 LE）：欄位與 parsePortMapCsv() 相同，由 collectModel().interfaces 組成，匯出後可再匯入
const PORTMAP_CSV_HEADERS=['port','description','mode','vlan','trunk','native','untagged','tagged','pvid','shutdown'];
// VLAN 欄只輸出數字清單（10-20 30）；all、VLAN 名稱等匯入時無法驗證的值留空，匯入後維持表單原值
function _portMapCsvVlans(v){
  const t=String(v==null?'':v).trim().replace(/\s+to\s+/gi,'-').replace(/[,;]+/g,' ').replace(/\s+/g,' ').trim();
  return /^\d+(?:-\d+)?(?: \d+(?:-\d+)?)*$/.test(t)?t:'';
}
function buildPortMapCsv(interfaces){
  const cell=v=>{const t=String(v==null?'':v);const safe=/^[=+\-@]/.test(t)?"'"+t:t;return /[",\r\n]/.test(safe)?'"'+safe.replace(/"/g,'""')+'"':safe;};
  const V=_portMapCsvVlans;
  const rows=(interfaces||[]).filter(i=>i&&i.name).map(i=>{
    const hy=i.mode==='hybrid'&&i.hybrid?i.hybrid:null;
    return [i.name,i.desc||'',i.mode||'',i.mode==='access'?V(i.accessVlan):'',i.mode==='trunk'?V(i.trunkVlans):'',i.mode==='trunk'?V(i.nativeVlan):'',
      hy?V((hy.untagged||[]).join(' ')):'',hy?V((hy.tagged||[]).join(' ')):'',hy?V(hy.pvid):'',i.shutdown?'yes':''];
  });
  return [PORTMAP_CSV_HEADERS,...rows].map(r=>r.map(cell).join(',')).join('\r\n')+'\r\n';
}


// 黃金基準線檢查（第二十五輪 LF）：規則語法與交換器分析器 invParseRules()／invCheckRules() 相同（另行維護一份）
//   + 內容  必須存在；- 內容  不得存在；可用 * ? 萬用字元，re: 開頭為正規表示式；行尾「 ## 名稱」為規則名稱
function genGoldParseRules(text){
  const rules=[],errors=[];
  String(text||'').replace(/\r\n/g,'\n').split('\n').forEach((raw,idx)=>{
    const line=raw.trim();
    if(!line||line.startsWith('#'))return;
    const m=line.match(/^([+\-])\s*(.*)$/);
    if(!m||!m[2].trim()){errors.push({line:idx+1,text:line});return;}
    let body=m[2],label='';
    const li=body.indexOf(' ## ');
    if(li>=0){label=body.slice(li+4).trim();body=body.slice(0,li);}
    body=body.trim();
    let re;
    try{
      if(/^re:/i.test(body))re=new RegExp(body.slice(3).trim(),'i');
      else re=new RegExp('^'+body.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$','i');
    }catch(e){errors.push({line:idx+1,text:line});return;}
    rules.push({mode:m[1]==='+'?'must':'mustNot',pattern:body,label:label||(m[1]+' '+body),re});
  });
  return {rules,errors};
}
function genGoldCheckRules(cfg,rules){
  const lines=String(cfg||'').replace(/\r\n/g,'\n').split('\n').map(l=>l.trim()).filter(Boolean);
  return rules.map(r=>{const hit=lines.find(l=>r.re.test(l))||'';return {ok:r.mode==='must'?!!hit:!hit,hit};});
}

// ── VLSM 子網規劃（2026-10-21，第三十三輪 XN12）──────────────────────────────
// 需求每行「VLAN,名稱,主機數」（名稱可空，例：10,Users,200）；# 開頭與空白行略過。
// 回傳 {reqs:[{vlan,name,hosts,line}], errors:[{line,reason}]}，reason：format／vlan／hosts／dup
function parseVlsmReqs(text){
  const reqs=[], errors=[], seen=new Set();
  String(text||'').replace(/\r\n/g,'\n').split('\n').forEach((raw,i)=>{
    const t=raw.trim();
    if(!t||t.startsWith('#'))return;
    const p=t.split(',').map(s=>s.trim());
    if(p.length<2){errors.push({line:i+1,reason:'format'});return;}
    const vlan=p[0], hosts=p.length>=3?p[2]:p[1], name=p.length>=3?p[1]:'';
    if(!/^\d+$/.test(vlan)||+vlan<1||+vlan>4094){errors.push({line:i+1,reason:'vlan'});return;}
    if(!/^\d+$/.test(hosts)||+hosts<1){errors.push({line:i+1,reason:'hosts'});return;}
    if(seen.has(+vlan)){errors.push({line:i+1,reason:'dup'});return;}
    seen.add(+vlan);
    reqs.push({vlan:+vlan,name,hosts:+hosts,line:i+1});
  });
  return {reqs,errors};
}
function _vlsmIp(n){return [n>>>24,(n>>>16)&255,(n>>>8)&255,n&255].join('.');}
// parent：母網段 CIDR（主機位元須為 0）；opts：
//   vrrp     true 時每個網段保留 VIP、本機、對端共 3 個位址，否則只保留 1 個閘道
//   gwPos    'first'（網段開頭，預設）或 'last'（網段結尾）放閘道
//   dhcp     true 時算出 DHCP 範圍：扣掉閘道與 reserve 個保留位址（放在閘道同一側）後的其餘可用位址
//   reserve  DHCP 保留給設備靜態位址的數量（只在 dhcp 時納入網段大小計算）
// 依網段大小由大到小配置（每段自然對齊），回傳列依原輸入順序：
// {rows:[{vlan,name,hosts,prefix,network,mask,svi,vip,peer,gateway,dhcpStart,dhcpEnd,broadcast,usable,spare}|{vlan,name,hosts,error:'space'}],
//  error:'parent'|'parent_host'|'', used, total}
function planVlsm(parent,reqs,opts){
  const o=opts||{};
  const m=String(parent||'').trim().match(/^(\S+)\/(\d{1,2})$/);
  const base=m?ipv4ToInt(m[1]):null, plen=m?+m[2]:-1;
  if(base===null||plen<0||plen>30)return {rows:[],error:'parent',used:0,total:0};
  const total=2**(32-plen);
  if(base%total!==0)return {rows:[],error:'parent_host',used:0,total};
  const gw=o.vrrp?3:1, reserve=o.dhcp?Math.max(0,parseInt(o.reserve,10)||0):0;
  const sized=(reqs||[]).map((r,i)=>{
    const need=r.hosts+gw+reserve;
    let size=4;
    while(size-2<need)size*=2;
    return {r,i,size};
  });
  const order=[...sized].sort((a,b)=>b.size-a.size||a.i-b.i);
  const rows=new Array(sized.length);
  let cur=base, used=0;
  order.forEach(({r,i,size})=>{
    if(cur+size>base+total){rows[i]={vlan:r.vlan,name:r.name,hosts:r.hosts,error:'space'};return;}
    const net=cur, bc=net+size-1, first=net+1, last=bc-1, prefix=32-Math.log2(size);
    cur+=size; used+=size;
    const atEnd=o.gwPos==='last', step=atEnd?-1:1, g0=atEnd?last:first;
    const vipN=o.vrrp?g0:null, sviN=o.vrrp?g0+step:g0, peerN=o.vrrp?g0+2*step:null;
    let dhcpStart='', dhcpEnd='';
    if(o.dhcp){
      const s=atEnd?first:first+gw+reserve, e=atEnd?last-gw-reserve:last;
      if(s<=e){dhcpStart=_vlsmIp(s);dhcpEnd=_vlsmIp(e);}
    }
    const maskN=(0xFFFFFFFF<<(32-prefix))>>>0;
    rows[i]={vlan:r.vlan,name:r.name,hosts:r.hosts,prefix,network:_vlsmIp(net)+'/'+prefix,mask:_vlsmIp(maskN),
      svi:_vlsmIp(sviN)+'/'+prefix,vip:vipN===null?'':_vlsmIp(vipN),peer:peerN===null?'':_vlsmIp(peerN),
      gateway:_vlsmIp(vipN===null?sviN:vipN),dhcpStart,dhcpEnd,broadcast:_vlsmIp(bc),usable:size-2,spare:size-2-r.hosts-gw-reserve};
  });
  return {rows,error:'',used,total};
}

// ── 自動化工具輸出（2026-10-22，第三十三輪 XN13）────────────────────────────
// Ansible：只列出有官方維護 collection、且 *_config 模組支援 src 參數的廠牌（模組與連線方式依各 collection 原始碼查證；
//   community.network 的 icx_config／exos_config 已標示不再維護、6.0.0 移除，不採用）。Juniper 用 netconf＋src_format text。
// Netmiko：device_type 依 netmiko ssh_dispatcher.py 查證；Juniper（大括號格式無法逐行送出）與 SONiC（JSON）不提供。
// 兩者都不寫入帳號密碼：Ansible 由 inventory 提供，Netmiko 由環境變數或執行時輸入；Netmiko 預設只印出指令，加 --apply 才推送
const GEN_ANSIBLE = {
  cisco: { module: 'cisco.ios.ios_config', os: 'cisco.ios.ios', conn: 'ansible.netcommon.network_cli', collection: 'cisco.ios' },
  cisco_nxos: { module: 'cisco.nxos.nxos_config', os: 'cisco.nxos.nxos', conn: 'ansible.netcommon.network_cli', collection: 'cisco.nxos' },
  arista: { module: 'arista.eos.eos_config', os: 'arista.eos.eos', conn: 'ansible.netcommon.network_cli', collection: 'arista.eos' },
  'dell-os10': { module: 'dellemc.os10.os10_config', os: 'dellemc.os10.os10', conn: 'ansible.netcommon.network_cli', collection: 'dellemc.os10' },
  aruba: { module: 'arubanetworks.aoscx.aoscx_config', os: 'arubanetworks.aoscx.aoscx', conn: 'ansible.netcommon.network_cli', collection: 'arubanetworks.aoscx' },
  juniper: { module: 'junipernetworks.junos.junos_config', os: 'junipernetworks.junos.junos', conn: 'ansible.netcommon.netconf', collection: 'junipernetworks.junos', srcFormat: 'text' },
};
const GEN_NETMIKO = { cisco: 'cisco_xe', cisco_nxos: 'cisco_nxos', arista: 'arista_eos', 'dell-os10': 'dell_os10', aruba: 'aruba_aoscx', comware: 'hp_comware',
  brocade: 'ruckus_fastiron', alcatel: 'alcatel_aos', extreme: 'extreme_exos', procurve: 'aruba_osswitch', routeros: 'mikrotik_routeros', ruijie: 'ruijie_os', edgeswitch: 'ubiquiti_edgeswitch' };
// 送出的指令行：去掉空行與註解行（! 或 # 開頭，含免責提示與 Comware 的 # 區段分隔）
function genAutomationLines(configText) {
  return String(configText || '').replace(/\r\n/g, '\n').split('\n').filter(l => l.trim() && !/^\s*[!#]/.test(l));
}
const _genYamlStr = s => JSON.stringify(String(s));
// notes：已翻譯的說明行（各行加 # 前綴）；回傳 {playbook, inventory} 或 null（不支援的廠牌）
function buildAnsiblePlaybook(vendor, hostname, cfgFile, notes) {
  const a = GEN_ANSIBLE[vendor];
  if (!a) return null;
  const host = String(hostname || 'switch');
  const head = (notes || []).map(l => '# ' + l);
  const playbook = [...head,
    `# ansible-galaxy collection install ${a.collection}`,
    `# ansible-playbook -i inventory.example.ini ${'push_' + host + '.yml'} --check --diff`,
    '---',
    `- name: ${_genYamlStr('Push generated configuration to ' + host)}`,
    `  hosts: ${_genYamlStr(host)}`,
    '  gather_facts: false',
    `  connection: ${a.conn}`,
    '  vars:',
    `    ansible_network_os: ${a.os}`,
    '  tasks:',
    `    - name: ${_genYamlStr('Apply ' + cfgFile)}`,
    `      ${a.module}:`,
    `        src: ${_genYamlStr(cfgFile)}`,
    ...(a.srcFormat ? [`        src_format: ${a.srcFormat}`] : []),
    ''].join('\n');
  const inventory = [...head, '[switches]', `${host} ansible_host=192.0.2.10 ansible_user=admin`, ''].join('\n');
  return { playbook, inventory };
}
// 回傳 Python 腳本文字或 null；指令行以 JSON 字串陣列內嵌（JSON 字串字面值也是合法的 Python 字串）
function buildNetmikoScript(vendor, hostname, configText, notes) {
  const dt = GEN_NETMIKO[vendor];
  if (!dt) return null;
  const lines = genAutomationLines(configText);
  return ['#!/usr/bin/env python3', '# -*- coding: utf-8 -*-', ...(notes || []).map(l => '# ' + l),
    `# python ${'push_' + String(hostname || 'switch') + '.py'} <host>            # print commands only`,
    `# python ${'push_' + String(hostname || 'switch') + '.py'} <host> --apply    # push (NET_USER / NET_PASSWORD or prompt)`,
    'import argparse, getpass, os, sys', '',
    `DEVICE_TYPE = ${JSON.stringify(dt)}`,
    'LINES = [', ...lines.map(l => '    ' + JSON.stringify(l) + ','), ']', '',
    'def main():',
    '    ap = argparse.ArgumentParser()',
    "    ap.add_argument('host')",
    "    ap.add_argument('-u', '--username', default=os.environ.get('NET_USER'))",
    "    ap.add_argument('--apply', action='store_true')",
    "    ap.add_argument('--no-save', action='store_true')",
    '    args = ap.parse_args()',
    '    if not args.apply:',
    "        print('\\n'.join(LINES))",
    "        print('# %d lines; add --apply to push' % len(LINES), file=sys.stderr)",
    '        return',
    '    from netmiko import ConnectHandler',
    "    user = args.username or input('Username: ')",
    "    pw = os.environ.get('NET_PASSWORD') or getpass.getpass('Password: ')",
    '    with ConnectHandler(device_type=DEVICE_TYPE, host=args.host, username=user, password=pw) as conn:',
    '        print(conn.send_config_set(LINES, read_timeout=120))',
    '        if not args.no_save:',
    '            try:',
    '                print(conn.save_config())',
    '            except NotImplementedError:',
    "                print('# save_config() is not supported for this device type; save the configuration manually', file=sys.stderr)",
    '', "if __name__ == '__main__':", '    main()', ''].join('\n');
}

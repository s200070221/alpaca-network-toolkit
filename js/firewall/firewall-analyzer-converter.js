// ═══ converter.js ═══
/**
 * Firewall Configuration Converter v4.0
 * Supports 6 vendors × 30 conversion paths:
 * FortiGate ↔ Sophos ↔ Check Point ↔ Palo Alto ↔ Juniper SRX ↔ pfSense
 */
const Converter = (() => {

  // ── Shared utilities ──────────────────────────────────────────────────────
  const esc = s => String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  // 供 CLI 純文字設定檔輸出使用（與供 XML 用的 esc() 不同）：換行/CR 一律清除（避免注入整行
  // 新指令，L.push()+join('\n') 的行導向組裝方式下任何內嵌換行都等同插入新指令行），引號字元
  // 換成不會提早結束字串的字元（多數廠牌 CLI 語法本身不支援跳脫，沿用既有 toJuniper()/
  // toEdgeRouter() description 欄位已驗證過的做法：雙引號換單引號）。
  // delim 選填參數指定輸出所在的引號字元（預設雙引號，OpenWrt 等單引號語法傳 "'"），
  // 未加引號直接輸出的欄位（如部分廠牌的 hostname）沿用預設值即可，換行仍會被清除
  const qstr = (s, delim='"') => {
    const str = String(s==null?'':s).replace(/[\r\n]/g,'');
    return delim === "'" ? str.replace(/'/g,'"') : str.replace(/"/g,"'");
  };
  const sl  = str => (!str||str==='-'||/^(any|all)$/i.test(str.trim()))?[]:str.split(/,\s*/).map(s=>s.trim()).filter(Boolean);
  const now = () => new Date().toISOString().slice(0,19).replace('T',' ');
  // h（hostname）來自來源設定檔解析結果，是唯一不可信的參數；這裡輸出成單行註解文字
  // （## / # / <!-- --> / : 等各廠牌註解語法包裹），若含內嵌換行會直接斷開註解、讓下一段
  // 文字變成可執行的新指令行，故換行/CR 一律清除（f/t 為程式內固定字面值或 parser 自訂的
  // 廠牌代碼，非來源設定檔原始文字，不需要同樣處理）
  const hdr = (f,t,h) => `Converted from ${f} to ${t} | Source: ${String(h==null?'':h).replace(/[\r\n]/g,'')} | ${now()}`;

  function bits(mask) {
    if (!mask||mask==='-') return 32;
    if (/^\d+$/.test(String(mask))) return parseInt(mask);
    return String(mask).split('.').reduce((n,o)=>{
      let b=parseInt(o)>>>0, c=0;
      while(b){b&=(b-1);c++;} return n+c;
    }, 0);
  }
  function maskOf(b) {
    const bi=parseInt(b);
    const n=bi<=0?0:(0xFFFFFFFF<<(32-bi))>>>0;
    return [(n>>>24)&0xFF,(n>>>16)&0xFF,(n>>>8)&0xFF,n&0xFF].join('.');
  }
  function cidr(ip,mask) {
    if (!ip||ip==='-'||ip==='DHCP') return '0.0.0.0/0';
    const b=mask?(mask.includes('.')?bits(mask):mask):32;
    return ip+'/'+b;
  }
  // 介面位址模式（XN287）：沒有固定位址、mode 為 dhcp／pppoe（或 ip 寫成 DHCP）時回傳 'dhcp'／'pppoe'，否則 ''
  function ifDyn(i){
    if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') return '';
    const m=String(i.mode||'').toLowerCase();
    if(m==='dhcp'||m==='pppoe') return m;
    return i.ip==='DHCP'?'dhcp':'';
  }
  // 各目標能直接輸出的動態位址模式；其餘輸出 REVIEW 註記並列在轉換提醒（cvt.dyn_manual）
  const DYN_OK={fortigate:['dhcp','pppoe'],ciscoasa:['dhcp','pppoe'],ciscoftd:['dhcp','pppoe'],mikrotik:['dhcp','pppoe'],
    paloalto:['dhcp'],juniper:['dhcp'],sonicwall:['dhcp'],sophos:['dhcp'],zyxel:['dhcp'],edgerouter:['dhcp'],pfsense:['dhcp'],openwrt:['dhcp'],checkpoint:[]};
  const dynOk=(t,m)=>(DYN_OK[t]||[]).indexOf(m)>=0;
  const reviewDyn=i=>`REVIEW: ${String(i.name||'').replace(/[\r\n<>{}*\/]/g,' ')} uses ${ifDyn(i).toUpperCase()} - configure on the device`;
  // 2026-07-24 新增：位址物件的 a.subnet 來源格式不一定是 CIDR，也可能是「IP 空白 遮罩」
  // 空格分隔格式；部分轉換函式（如原本的 toPaloAlto）曾直接對非 CIDR 字串尾端加 "/32"，
  // 產生「192.168.1.0 255.255.255.0/32」這種畸形值。統一用此 helper 正確判斷格式後轉真正 CIDR，
  // 保證回傳值必定是合法的 "ip/bits" 形式
  function addrCidr(a){
    const sub=a.subnet&&a.subnet!=='-'?a.subnet:'';
    // IPv6 單一位址沒有前綴時補 /128（XN57）；FortiGate address6 未寫 ip6 時為 ::/0
    if(sub){
      if(sub.includes('/')) return sub;
      if(sub.includes(':')) return sub+'/128';
      if(sub.includes(' ')){ const p=sub.trim().split(/\s+/); return cidr(p[0],p[1]); }
      return sub+'/32';
    }
    if(a.ip&&a.ip!=='-'&&a.ip!=='DHCP') return a.ip+(String(a.ip).includes(':')?'/128':'/32');
    return a.category==='address6'?'::/0':'0.0.0.0/0';
  }
  // VPN phase2 子網等欄位可能是「IP/前綴」「IP/點分遮罩」或「IP 空白 點分遮罩」，統一轉成合法
  // 「IP/前綴」；原本各轉換函式直接把空白換成斜線（產生 IP/255.255.255.0）或把點分遮罩當前綴
  // 換算（產生 255.255.255.254），目標廠牌會拒絕或解讀成錯誤網段
  // 靜態路由目的網段：來源可能是「位址 遮罩」「位址/遮罩」或 default，原本只把空白換成斜線，
  // 輸出 0.0.0.0/0.0.0.0 這種目標廠牌不接受的寫法
  // XN164：轉換時自動建立的位址物件名稱只用英數與底線（Zyxel、pfSense 不接受 . : -，首字為字母），IPv4 不超過 31 字：
  // h_主機、n_網段_長度、r_起_迄（前三段相同時縮成 r_a_b_c_起_迄）、h6_IPv6（: 換成 _，只輸出到支援 IPv6 的目標）
  function autoName(kind,a,b){
    const u=x=>String(x).replace(/[.:]/g,'_');
    if(kind==='r'){ const pa=String(a).split('.'), pb=String(b).split('.');
      return pa.slice(0,3).join('.')===pb.slice(0,3).join('.')?`r_${u(a)}_${pb[3]}`:`r_${u(a)}_${u(b)}`; }
    return `${kind}_${u(a)}${b!==undefined&&b!==''?'_'+b:''}`;
  }
  function routeCidr(dst){ return String(dst||'').trim()==='default' ? '0.0.0.0/0' : subCidr(dst); }
  // FortiGate 等「位址 遮罩」寫法：原本把斜線換成遮罩卻留下前綴數字（192.168.1.0 255.255.255.024）
  function addrMask(sub){ const c=subCidr(sub); const [ip,b]=c.split('/'); return ip.includes(':')?c:ip+' '+maskOf(b); }
  function subCidr(sub){
    const t=String(sub||'').trim();
    if(t.includes('/')){ const [ip,p]=t.split('/'); return ip+'/'+(p.includes('.')?bits(p):p); }
    const p=t.split(/\s+/);
    return p.length>=2?cidr(p[0],p[1]):t+'/32';
  }
  // 單一服務名稱 → {proto,port}：先查設定檔自己的服務物件（各廠牌分類名稱不同，custom／service
  // 皆收），再查常見服務名稱；原本各轉換目標查不到就退成不帶埠（tcp 或不限協定），HTTPS 規則
  // 會變成 permit tcp any any 甚至全放行。仍查不到時回傳 unresolved，由呼叫端停用該規則並註記
  const WELL_KNOWN_SVC={http:['tcp','80'],https:['tcp','443'],ssh:['tcp','22'],telnet:['tcp','23'],smtp:['tcp','25'],smtps:['tcp','465'],
    ftp:['tcp','21'],dns:['udp','53'],ntp:['udp','123'],snmp:['udp','161'],rdp:['tcp','3389'],pop3:['tcp','110'],pop3s:['tcp','995'],
    imap:['tcp','143'],imaps:['tcp','993'],ldap:['tcp','389'],ping:['icmp',null],icmp:['icmp',null],all_icmp:['icmp',null]};
  function resolveSvc(svc, parsed){
    const raw=String(svc||'any').trim(), first=raw.toLowerCase();
    if(!first||first==='any'||first==='all'||first==='-'||first==='ip') return {proto:'ip',port:null};
    const m=first.match(/^(tcp|udp|icmp)(?:[\/:](\d+(?:-\d+)?))?$/);
    if(m) return {proto:m[1],port:m[2]||null};
    if(/^\d+$/.test(first)) return {proto:'tcp',port:first};
    const obj=((parsed&&parsed.services)||[]).find(o=>(o.category==='custom'||o.category==='service')&&o.name===raw);
    if(obj){
      const pr=(obj.proto||'').toLowerCase();
      const proto=pr.includes('icmp')?'icmp':(pr.includes('udp')&&!pr.includes('tcp'))?'udp':'tcp';
      const port=proto==='udp'?obj.udpPorts:obj.tcpPorts;
      if(proto==='icmp') return {proto,port:null};
      if(port&&/^\d+(-\d+)?$/.test(port)) return {proto,port};
    }
    const wk=WELL_KNOWN_SVC[first];
    if(wk) return {proto:wk[0],port:wk[1]};
    // 各廠牌預先定義的服務（Juniper junos-*、Palo Alto service-http 等）沿用核心查詢的 _BUILTIN_SVC（RV3）
    const bi=typeof _BUILTIN_SVC!=='undefined'&&Object.prototype.hasOwnProperty.call(_BUILTIN_SVC,first)?String(_BUILTIN_SVC[first]).match(/^(tcp|udp)\/(\d+(?:-\d+)?)$/):null;
    if(bi) return {proto:bi[1],port:bi[2]};
    return {proto:'ip',port:null,unresolved:raw};
  }
  // 規則的來源／目的／服務有多個值時，對只接受單一值的目標廠牌逐一展開成多條規則（原本只取
  // 第一個值，HTTP,HTTPS 轉完只剩 HTTP）；名稱第二條起加 _2、_3 後綴
  function splitPolicies(policies){
    const out=[];
    (policies||[]).forEach(p=>{
      const S=sl(p.srcAddr), D=sl(p.dstAddr), V=sl(p.service);
      if(S.length<=1&&D.length<=1&&V.length<=1){ out.push(p); return; }
      let n=0;
      (V.length?V:[p.service]).forEach(v=>(S.length?S:[p.srcAddr]).forEach(a=>(D.length?D:[p.dstAddr]).forEach(b=>{
        n++; out.push({...p, srcAddr:a, dstAddr:b, service:v, name:n===1?p.name:`${p.name}_${n}`});
      })));
    });
    return out;
  }
  // 規則名稱去重：Cisco ASA 等來源同一個 ACL 名稱底下有多筆 ACE，轉成 Sophos／Palo Alto／Juniper
  // 這類「規則名稱必須唯一」的目標時，同名規則讀回會互相覆蓋或被裝置拒絕。第一次出現沿用原名，
  // 之後依序加 _2、_3 後綴；回傳與 policies 同長度的名稱陣列
  function uniqPolicyNames(policies){
    const seen={};
    return (policies||[]).map(p=>{ const n=String(p.name==null?'':p.name); seen[n]=(seen[n]||0)+1; return seen[n]===1?n:`${n}_${seen[n]}`; });
  }
  // 各廠牌路由的網段+遮罩來源形狀不一（CIDR「IP/prefix」、CIDR-with-dotted-mask「IP/255.x」、
  // 空白分隔「網段 遮罩」、獨立欄位 r.mask），統一還原成 {net,mask}（dotted mask）
  function netMaskOf(dst, maskField) {
    if (maskField && maskField !== '-') return { net: dst, mask: maskField.includes('.') ? maskField : maskOf(maskField) };
    const s = (dst || '0.0.0.0/0').trim();
    if (s.includes('/')) { const [net, pfx] = s.split('/'); return { net, mask: pfx.includes('.') ? pfx : maskOf(pfx) }; }
    const parts = s.split(/\s+/);
    return parts.length >= 2 ? { net: parts[0], mask: parts[1] } : { net: s, mask: '255.255.255.255' };
  }

  // Parse "aes256-sha256" / "aes-256-cbc" → [enc, hash]
  function splitProp(prop) {
    if (!prop||prop==='-') return ['aes256','sha256'];
    const p=prop.toLowerCase().replace(/[\s\-]/g,'');
    const h=(p.match(/(sha512|sha384|sha256|sha1|md5)/)||[])[1]||'sha256';
    const e=(p.match(/(aes256gcm|aes128gcm|aes256|aes192|aes128|3des|des)/)||[])[1]||'aes256';
    return [e,h];
  }

  // Normalize encryption/hash for each vendor
  const ENC = {
    fortigate: {aes256gcm:'aes256gcm',aes128gcm:'aes128gcm',aes256:'aes256',aes192:'aes192',aes128:'aes128','3des':'3des',des:'des'},
    sophos:    {aes256gcm:'AES256GCM', aes128gcm:'AES128GCM', aes256:'AES256',aes192:'AES192',aes128:'AES128','3des':'3DES',des:'DES'},
    checkpoint:{aes256gcm:'AES-256-GCM',aes128gcm:'AES-128-GCM',aes256:'AES-256',aes192:'AES-192',aes128:'AES-128','3des':'3DES',des:'DES'},
    paloalto:  {aes256gcm:'aes-256-gcm',aes128gcm:'aes-128-gcm',aes256:'aes-256-cbc',aes192:'aes-192-cbc',aes128:'aes-128-cbc','3des':'3des',des:'des'},
    juniper:   {aes256gcm:'aes-256-gcm',aes128gcm:'aes-128-gcm',aes256:'aes-256-cbc',aes192:'aes-192-cbc',aes128:'aes-128-cbc','3des':'3des-cbc',des:'des-cbc'},
    pfsense:   {aes256gcm:'aes256gcm',  aes128gcm:'aes128gcm',  aes256:'aes256',  aes192:'aes192', aes128:'aes128', '3des':'3des', des:'des'},
    ciscoasa:  {aes256gcm:'aes-gcm-256',aes128gcm:'aes-gcm',aes256:'aes-256',aes192:'aes-192',aes128:'aes',   '3des':'3des',des:'des'},
    sonicwall: {aes256gcm:'AES-256',    aes128gcm:'AES-128',aes256:'AES-256',aes192:'AES-192',aes128:'AES-128','3des':'3DES',des:'DES'},
    mikrotik:  {aes256gcm:'aes-256-gcm',aes128gcm:'aes-128-gcm',aes256:'aes-256-cbc',aes192:'aes-192-cbc',aes128:'aes-128-cbc','3des':'3des',des:'des-cbc'},
  };
  const HASH = {
    fortigate: {sha512:'sha512',sha384:'sha384',sha256:'sha256',sha1:'sha1',md5:'md5'},
    sophos:    {sha512:'SHA512',sha384:'SHA384',sha256:'SHA256',sha1:'SHA1',md5:'MD5'},
    checkpoint:{sha512:'SHA-512',sha384:'SHA-384',sha256:'SHA-256',sha1:'SHA-1',md5:'MD5'},
    paloalto:  {sha512:'sha512',sha384:'sha384',sha256:'sha256',sha1:'sha1',md5:'md5'},
    juniper:   {sha512:'sha-512',sha384:'sha-384',sha256:'sha-256',sha1:'sha-1',md5:'md5'},
    pfsense:   {sha512:'sha512',sha384:'sha384',sha256:'sha256',sha1:'sha1',md5:'md5'},
    ciscoasa:  {sha512:'sha-512',sha384:'sha-384',sha256:'sha-256',sha1:'sha',md5:'md5'},
    sonicwall: {sha512:'SHA512',sha384:'SHA384',sha256:'SHA256',sha1:'SHA1',md5:'MD5'},
    mikrotik:  {sha512:'sha512',sha384:'sha384',sha256:'sha256',sha1:'sha1',md5:'md5'},
  };
  const DH = {
    fortigate: {1:'1',2:'2',5:'5',14:'14',19:'19',20:'20',21:'21'},
    sophos:    {1:'Group1',2:'Group2',5:'Group5',14:'Group14',19:'Group19',20:'Group20',21:'Group21'},
    checkpoint:{1:'group1',2:'group2',5:'group5',14:'group14',19:'group19',20:'group20',21:'group21'},
    paloalto:  {1:'group1',2:'group2',5:'group5',14:'group14',19:'group19',20:'group20',21:'group21'},
    juniper:   {1:'group1',2:'group2',5:'group5',14:'group14',19:'group19',20:'group20',21:'group21'},
    pfsense:   {1:'1',2:'2',5:'5',14:'14',19:'19',20:'20',21:'21'},
    ciscoasa:  {1:'1',2:'2',5:'5',14:'14',19:'19',20:'20',21:'21'},
    sonicwall: {1:'Group1',2:'Group2',5:'Group5',14:'Group14',19:'Group19',20:'Group20',21:'Group21'},
    mikrotik:  {1:'modp768',2:'modp1024',5:'modp1536',14:'modp2048',19:'ecp256',20:'ecp384',21:'ecp521'},
  };

  function normEnc(enc, target) {
    const e=(enc||'aes256').toLowerCase().replace(/[\s\-_]/g,'');
    const map=ENC[target]||ENC.fortigate;
    for(const k of Object.keys(map)){if(e===k||e.includes(k))return map[k];}
    return map.aes256||'aes256';
  }
  function normHash(hash, target) {
    const h=(hash||'sha256').toLowerCase().replace(/[\s\-_]/g,'');
    const map=HASH[target]||HASH.fortigate;
    for(const k of Object.keys(map)){if(h===k||h.includes(k))return map[k];}
    return map.sha256||'sha256';
  }
  function normDH(dh, target) {
    let d=String(dh||'14').replace(/[^0-9]/g,'');
    // 2026-07-24 修復：來源值完全無法解析出數字時（如非標準命名）d 會變成空字串，導致輸出
    // "group "（後面空白），退回所有目標廠牌 DH 對照表皆有收錄的 group 2（業界最通用值）
    if(!d) d='2';
    return (DH[target]||DH.fortigate)[d]||d;
  }

  // Role → zone/interface mapping
  const ZONE = {
    juniper:   {WAN:'untrust',LAN:'trust',DMZ:'dmz',MGMT:'management',HA:'ha',VPN:'vpn',VLAN:'trust',Unknown:'trust'},
    pfsense:   {WAN:'wan',LAN:'lan',DMZ:'opt1',MGMT:'opt2',HA:'opt3',VPN:'opt4',VLAN:'opt5',Unknown:'opt9'},
    paloalto:  {WAN:'untrust',LAN:'trust',DMZ:'dmz',MGMT:'management',HA:'ha',VPN:'vpn',VLAN:'trust',Unknown:'trust'},
    checkpoint:{WAN:'External',LAN:'Internal',DMZ:'DMZ',MGMT:'Management',HA:'HA',VPN:'VPN',VLAN:'Internal',Unknown:'Internal'},
    sophos:    {WAN:'WAN',LAN:'LAN',DMZ:'DMZ',MGMT:'MGMT',HA:'HA',VPN:'VPN',VLAN:'LAN',Unknown:'LAN'},
    fortigate: {WAN:'wan',LAN:'lan',DMZ:'dmz',MGMT:'management',HA:'ha',VPN:'vpn',VLAN:'vlan',Unknown:'unknown'},
    ciscoasa:  {WAN:'outside',LAN:'inside',DMZ:'dmz',MGMT:'management',HA:'ha',VPN:'vpn',VLAN:'inside',Unknown:'inside'},
    sonicwall: {WAN:'WAN',LAN:'LAN',DMZ:'DMZ',MGMT:'MGMT',HA:'HA',VPN:'VPN',VLAN:'LAN',Unknown:'LAN'},
  };
  function mapZone(roleOrZone, target) {
    const r=(roleOrZone||'').toUpperCase();
    // Direct role lookup
    const byRole=(ZONE[target]||{})[r];
    if(byRole) return byRole;
    // Heuristic from zone name
    const z=(roleOrZone||'').toLowerCase();
    if(/wan|untrust|outside|ext|internet/.test(z)) return (ZONE[target]||{}).WAN||z;
    if(/lan|trust|inside|internal/.test(z))         return (ZONE[target]||{}).LAN||z;
    if(/dmz|server|srv/.test(z))                    return (ZONE[target]||{}).DMZ||z;
    if(/mgmt|manage|oob/.test(z))                   return (ZONE[target]||{}).MGMT||z;
    if(/vpn|ipsec/.test(z))                         return (ZONE[target]||{}).VPN||z;
    return roleOrZone||'any';
  }
  function mapAction(action, target) {
    const ok=(action||'').toLowerCase()==='accept'||(action||'').toLowerCase()==='allow';
    return {fortigate:ok?'accept':'deny',sophos:ok?'Accept':'Drop',checkpoint:ok?'accept':'drop',
            paloalto:ok?'allow':'deny',juniper:ok?'permit':'deny',pfsense:ok?'pass':'block',
            ciscoasa:ok?'permit':'deny',sonicwall:ok?'allow':'deny',mikrotik:ok?'accept':'drop',
            zyxel:ok?'allow':'deny',edgerouter:ok?'accept':'drop',openwrt:ok?'ACCEPT':'REJECT'}[target]||(ok?'accept':'deny');
  }

  const I = n => '    '.repeat(n);

  // ── XML block builder (for Sophos, Palo Alto, pfSense) ───────────────────
  function xml(tag, content, indent=0, attrs='') {
    const p=I(indent);
    if (typeof content === 'string' && !content.includes('\n'))
      return `${p}<${tag}${attrs}>${content}</${tag}>`;
    return `${p}<${tag}${attrs}>\n${content}\n${p}</${tag}>`;
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → FortiGate
  // ══════════════════════════════════════════════════════════════════════════
  // FortiGate 輸出段落順序（XN146）：基本設定 → 介面 → WWAN → 物件 → 使用者 → VPN（建立通道介面）→ 路由（可參照通道介面）→ NAT → 規則 → 管理者
  const FG_SEC_ORDER=['base','intf','wwan','obj','users','vpn','route','nat','policy','admin'];
  // 規則中的字面位址與服務（RV1）：Check Point 與 Sophos 的規則只接受物件名稱，來源廠牌（ASA、MikroTik、netfilter 等）
  // 常直接寫 IP、網段或 tcp/443。refObjects() 把這類值換成自動建立的物件：位址 h-IP／n-網段_遮罩位元／r-起-迄，
  // 服務 tcp_埠／udp_埠（埠範圍 a-b）；已有同名物件的維持原名；any／ip 不寫；判斷不出來的維持原值
  function refObjects(parsed){
    const p=parsed||{}, names=new Set([...(p.addresses||[]).map(a=>a.name),...(p.services||[]).map(x=>x.name)]);
    const addrs=new Map(), svcs=new Map();
    const v4='\\d{1,3}(?:\\.\\d{1,3}){3}';
    const addr=t=>{
      let v=String(t||'').trim(); if(!v) return null;
      if(names.has(v)) return v;
      if(v[0]==='@'&&names.has(v.slice(1))) return v.slice(1);
      v=v.replace(/^(?:host|object|object-group)\s+/i,'');
      if(names.has(v)) return v;
      let m;
      if((m=v.match(new RegExp(`^(${v4})$`)))){ const n=autoName('h',m[1]); addrs.set(n,{kind:'host',ip:m[1]}); return n; }
      if((m=v.match(new RegExp(`^(${v4})(?:/(\\d{1,2})|[/\\s]+(${v4}))$`)))){
        const b=m[2]!==undefined?+m[2]:bits(m[3]);
        if(b===32){ const n=autoName('h',m[1]); addrs.set(n,{kind:'host',ip:m[1]}); return n; }
        const n=autoName('n',m[1],b); addrs.set(n,{kind:'net',ip:m[1],bits:b}); return n; }
      if((m=v.match(new RegExp(`^(${v4})-(${v4})$`)))){ const n=autoName('r',m[1],m[2]); addrs.set(n,{kind:'range',a:m[1],b:m[2]}); return n; }
      return v;
    };
    const svc=t=>{
      const v=String(t||'').trim(); if(!v||/^(any|all|ALL|-|ip)$/i.test(v)) return null;
      if(names.has(v)) return v;
      const r=resolveSvc(v,p);
      if((r.proto==='tcp'||r.proto==='udp')&&r.port){ const n=`${r.proto}_${r.port}`; svcs.set(n,{proto:r.proto,port:r.port}); return n; }
      return r.proto==='ip'&&!r.unresolved?null:v;
    };
    return { addr, svc, addrs, svcs };
  }
  // 群組依成員排序（XN146）：成員是同一清單內的群組時，成員群組先輸出；循環參照者保持原順序並列在 _cycles
  function topoGroups(list){
    const byName=new Map(list.map(g=>[g.name,g])), out=[], state=new Map(), cycles=[];
    const visit=g=>{
      const st=state.get(g.name);
      if(st===2) return; if(st===1){ cycles.push(g.name); return; }
      state.set(g.name,1);
      sl(g.members).forEach(m=>{ const c=byName.get(m); if(c&&c!==g) visit(c); });
      state.set(g.name,2); out.push(g);
    };
    list.forEach(visit);
    out._cycles=[...new Set(cycles)];
    return out;
  }
  // FortiGate 型號 → 設定檔頭寫法：FG-60F／FGT60F → FGT60F、FG-100F → FG100F（三位數以上用 FG）、FWF-60F → FWF60F
  function fgHdrModel(m){
    const x=String(m||'').toUpperCase().replace(/[^A-Z0-9]/g,'').match(/^(FGT|FGR|FWF|FG)(\d{2,4})([A-Z0-9]*)$/);
    if(!x) return 'FGT100F';
    return (x[1]==='FWF'||x[1]==='FGR'?x[1]:(+x[2]<100?'FGT':'FG'))+x[2]+x[3];
  }
  function toFortigate(parsed) {
    // 輸出依匯入時的參照順序分段（XN146）：被參照的物件先建立，管理者帳號最後
    // （避免匯入中途改到自己的登入）；splitFortigateImport() 依同一順序拆成匯入順序包
    const SEC=Object.create(null); let L;
    const sec=n=>{ L=SEC[n]||(SEC[n]=[]); };
    sec('base');
    const d=parsed.deviceInfo;
    // 檔頭型號用來源（或產生器選的）FortiGate 型號，實機還原設定時會比對型號；認不出型號時維持 FGT100F。
    // build0001 是轉換用的佔位版號（實際 FortiOS 沒有這個 build），防火牆分析讀到時視為版本未知
    L.push(`#config-version=${fgHdrModel(d.model)}-7.4.0-FW-build0001:opmode=0:vdom=0`);
    L.push(`## ${hdr(parsed.vendor||'?','FortiGate 7.4',d.hostname)}`);
    L.push('');
    L.push('config system global');
    L.push(`    set hostname "${qstr(d.hostname)}"`);
    L.push('end');
    L.push('');

    // accprofile
    L.push('config system accprofile');
    L.push('    edit "prof_admin"');
    L.push('        set sysgrp read-write');
    L.push('        set netgrp read-write');
    L.push('        set fwgrp read-write');
    L.push('        set vpngrp read-write');
    L.push('        set loggrp read-write');
    L.push('    next');
    L.push('    edit "prof_readonly"');
    L.push('        set sysgrp read');
    L.push('        set netgrp read');
    L.push('        set fwgrp read');
    L.push('    next');
    L.push('end');
    L.push('');

    sec('admin');
    // admins
    const admins=parsed.users.filter(u=>u.type==='admin');
    if(admins.length) {
      L.push('config system admin');
      admins.forEach(u=>{
        L.push(`    edit "${qstr(u.name)}"`);
        const prof=u.accessLevel==='read-only'?'prof_readonly':'prof_admin';
        L.push(`        set accprofile "${qstr(prof)}"`);
        L.push('        set vdom "root"');
        if(u.email&&u.email!=='-') L.push(`        set email-to "${qstr(u.email)}"`);
        if(u.twoFactor&&u.twoFactor!=='disable') L.push(`        set two-factor fortitoken`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    sec('users');
    // local users
    const lusers=parsed.users.filter(u=>u.type==='local');
    if(lusers.length) {
      L.push('config user local');
      lusers.forEach(u=>{
        L.push(`    edit "${qstr(u.name)}"`);
        L.push(`        set type password`);
        if(u.email&&u.email!=='-') L.push(`        set email-to "${qstr(u.email)}"`);
        if(u.twoFactor&&u.twoFactor!=='disable') L.push(`        set two-factor fortitoken`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    // LDAP
    parsed.users.filter(u=>u.type==='ldap-server').forEach((u,i)=>{
      if(i===0) L.push('config user ldap');
      L.push(`    edit "${qstr(u.name)}"`);
      L.push(`        set server "${qstr(u.server||'-')}"`);
      L.push(`        set port ${u.port||389}`);
      if(u.dn&&u.dn!=='-') L.push(`        set dn "${qstr(u.dn)}"`);
      if(u.bindDn&&u.bindDn!=='-') { L.push(`        set bind-type regular`); L.push(`        set username "${qstr(u.bindDn)}"`); }
      L.push('    next');
      if(i===parsed.users.filter(u=>u.type==='ldap-server').length-1) { L.push('end'); L.push(''); }
    });

    // RADIUS
    parsed.users.filter(u=>u.type==='radius-server').forEach((u,i)=>{
      if(i===0) L.push('config user radius');
      L.push(`    edit "${qstr(u.name)}"`);
      L.push(`        set server "${qstr(u.server||'-')}"`);
      L.push(`        set auth-port ${u.port||1812}`);
      L.push('    next');
      if(i===parsed.users.filter(u=>u.type==='radius-server').length-1) { L.push('end'); L.push(''); }
    });

    // user groups
    const grps=parsed.users.filter(u=>u.type==='group');
    if(grps.length) {
      L.push('config user group');
      grps.forEach(g=>{
        L.push(`    edit "${qstr(g.name)}"`);
        L.push(`        set group-type ${g.groupType==='access'?'firewall':g.groupType||'firewall'}`);
        if(g.members&&g.members!=='-') {
          const mems=sl(g.members).map(m=>`"${qstr(m)}"`).join(' ');
          L.push(`        set member ${mems}`);
        }
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    sec('intf');
    // interfaces
    if(parsed.interfaces.length) {
      L.push('config system interface');
      parsed.interfaces.forEach(i=>{
        L.push(`    edit "${qstr(i.name)}"`);
        L.push(`        set vdom "root"`);
        if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') L.push(`        set ip ${i.ip} ${i.mask&&i.mask!=='-'?i.mask:'255.255.255.0'}`);
        // DHCP／PPPoE（XN287）：FortiOS set mode dhcp|pppoe；PPPoE 帳密以 CHANGE_ME 佔位
        else if(ifDyn(i)) { L.push(`        set mode ${ifDyn(i)}`); if(ifDyn(i)==='pppoe') { L.push('        set username "CHANGE_ME"'); L.push('        set password CHANGE_ME'); } }
        // 次要IP（2026-08-18 補上輸出端，官方 FortiOS CLI Reference 巢狀 config secondaryip／
        // edit N／set ip A B，與 firewall-analyzer-parser-fortigate.js 既有解析語法對稱）
        if(i.secondaryIps&&i.secondaryIps.length){
          L.push('        config secondaryip');
          i.secondaryIps.forEach((s,idx)=>{
            L.push(`            edit ${idx+1}`);
            L.push(`                set ip ${s.ip} ${s.mask&&s.mask!=='-'?s.mask:'255.255.255.0'}`);
            L.push('            next');
          });
          L.push('        end');
        }
        if(i.type==='vlan') { L.push(`        set type vlan`); if(i.vlanId&&i.vlanId!=='-') L.push(`        set vlanid ${i.vlanId}`); if(i.interface&&i.interface!=='-') L.push(`        set interface "${qstr(i.interface)}"`); }
        else L.push(`        set type ${i.type||'physical'}`);
        if(i.alias&&i.alias!=='-') L.push(`        set alias "${qstr(i.alias)}"`);
        if(i.desc&&i.desc!=='-'&&i.desc!==i.alias) L.push(`        set description "${qstr(i.desc)}"`);
        if(i.mtu&&i.mtu!=='1500') L.push(`        set mtu ${i.mtu}`);
        const role=i.role||'Unknown';
        if(role==='WAN') L.push(`        set role wan`);
        else if(role==='LAN') L.push(`        set role lan`);
        else if(role==='DMZ') L.push(`        set role dmz`);
        if(i.status==='down'||i.status==='Disable') L.push('        set status down');
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    sec('obj');
    // address objects：IPv6 物件（address6 或位址含冒號）另寫 config firewall address6（XN57）
    const fam=_famMap(parsed);
    const isV6Obj=a=>a.category==='address6'||(a.category==='address'&&fam(a.name)==='v6');
    // 同時含 IPv4／IPv6 成員的群組：IPv6 部分另建「名稱-v6」的 addrgrp6，IPv6 規則改引用該名稱
    const v6Name=n=>fam(n)==='mixed'?n+'-v6':n;
    const addrs=parsed.addresses.filter(a=>a.category==='address'&&!isV6Obj(a));
    if(addrs.length) {
      L.push('config firewall address');
      addrs.forEach(a=>{
        L.push(`    edit "${qstr(a.name)}"`);
        if(a.type==='fqdn') { L.push('        set type fqdn'); L.push(`        set fqdn "${qstr(a.fqdn)}"`); }
        else if(a.type==='iprange') { L.push('        set type iprange'); L.push(`        set start-ip ${a.startIp}`); L.push(`        set end-ip ${a.endIp}`); }
        else {
          const sub=a.subnet||(a.ip&&a.mask?`${a.ip} ${a.mask}`:a.ip?`${a.ip} 255.255.255.255`:'0.0.0.0 0.0.0.0');
          const subFmt=addrMask(sub);
          L.push(`        set type ipmask`); L.push(`        set subnet ${subFmt}`);
        }
        if(a.comment&&a.comment!=='-') L.push(`        set comment "${qstr(a.comment)}"`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    const addrs6=parsed.addresses.filter(isV6Obj);
    if(addrs6.length) {
      L.push('config firewall address6');
      addrs6.forEach(a=>{
        L.push(`    edit "${qstr(a.name)}"`);
        if(a.type==='fqdn') { L.push('        set type fqdn'); L.push(`        set fqdn "${qstr(a.fqdn)}"`); }
        else if(a.type==='iprange') { L.push('        set type iprange'); L.push(`        set start-ip ${a.startIp}`); L.push(`        set end-ip ${a.endIp}`); }
        else L.push(`        set ip6 ${addrCidr(a)}`);
        if(a.comment&&a.comment!=='-') L.push(`        set comment "${qstr(a.comment)}"`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    // address groups：IPv4 群組只放 IPv4 成員，IPv6 成員放 addrgrp6
    const grpOut=(title,list,keep,rename)=>{
      if(!list.length) return;
      L.push(title);
      topoGroups(list).forEach(g=>{
        L.push(`    edit "${qstr(rename(g.name))}"`);
        const mems=sl(g.members).filter(keep).map(m=>`"${qstr(rename(m))}"`).join(' ');
        if(mems) L.push(`        set member ${mems}`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    };
    const grpAll=parsed.addresses.filter(a=>a.category==='address-group'||a.category==='address-group6');
    grpOut('config firewall addrgrp',grpAll.filter(g=>g.category==='address-group'&&fam(g.name)!=='v6'),m=>fam(m)!=='v6',String);
    grpOut('config firewall addrgrp6',grpAll.filter(g=>g.category==='address-group6'||fam(g.name)==='v6'||fam(g.name)==='mixed'),m=>fam(m)!=='v4',v6Name);

    // services
    const csvcs=parsed.services.filter(s=>s.category==='custom');
    if(csvcs.length) {
      L.push('config firewall service custom');
      csvcs.forEach(s=>{
        L.push(`    edit "${qstr(s.name)}"`);
        const p=(s.proto||'TCP').toUpperCase();
        if(p.includes('ICMP')) { L.push('        set protocol ICMP'); if(s.icmpType&&s.icmpType!=='-') L.push(`        set icmptype ${s.icmpType}`); }
        else { L.push('        set protocol TCP/UDP'); if(s.tcpPorts&&s.tcpPorts!=='-') L.push(`        set tcp-portrange ${s.tcpPorts}`); if(s.udpPorts&&s.udpPorts!=='-') L.push(`        set udp-portrange ${s.udpPorts}`); }
        if(s.comment&&s.comment!=='-') L.push(`        set comment "${qstr(s.comment)}"`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    const sgrps=parsed.services.filter(s=>s.category==='group');
    if(sgrps.length) {
      L.push('config firewall service group');
      topoGroups(sgrps).forEach(g=>{
        L.push(`    edit "${qstr(g.name)}"`);
        const mems=sl(g.members).map(m=>`"${qstr(m)}"`).join(' ');
        if(mems) L.push(`        set member ${mems}`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    // schedules
    const rscheds=parsed.schedules.filter(s=>s.type==='recurring');
    if(rscheds.length) {
      L.push('config firewall schedule recurring');
      rscheds.forEach(s=>{ L.push(`    edit "${qstr(s.name)}"`); if(s.day&&s.day!=='-') L.push(`        set day ${s.day}`); if(s.start) L.push(`        set start ${s.start}`); if(s.end) L.push(`        set end ${s.end}`); L.push('    next'); });
      L.push('end'); L.push('');
    }

    sec('route');
    // static routes
    const sroutes=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    if(sroutes.length) {
      L.push('config router static');
      sroutes.forEach((r,i)=>{
        L.push(`    edit ${i+1}`);
        const dst=addrMask(routeCidr(r.dst));
        L.push(`        set dst ${dst}`);
        if(r.gateway&&r.gateway!=='-'&&r.gateway!=='blackhole') L.push(`        set gateway ${r.gateway}`);
        if(r.device&&r.device!=='-') L.push(`        set device "${qstr(r.device)}"`);
        if(r.blackhole==='enable') L.push('        set blackhole enable');
        if(r.distance&&r.distance!=='-') L.push(`        set distance ${r.distance}`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    // static6 routes（IPv6，2026-08-20 新增；官方 CLI Reference 確認 dst 直接用 CIDR 表示，
    // 不像 IPv4 需轉換成點分遮罩，其餘欄位與 IPv4 static route 相同）
    const sroutes6=parsed.routes.filter(r=>r.type==='static6');
    if(sroutes6.length) {
      L.push('config router static6');
      sroutes6.forEach((r,i)=>{
        L.push(`    edit ${i+1}`);
        L.push(`        set dst ${r.dst}`);
        if(r.gateway&&r.gateway!=='-'&&r.gateway!=='blackhole') L.push(`        set gateway ${r.gateway}`);
        if(r.device&&r.device!=='-') L.push(`        set device "${qstr(r.device)}"`);
        if(r.blackhole==='enable') L.push('        set blackhole enable');
        if(r.distance&&r.distance!=='-') L.push(`        set distance ${r.distance}`);
        L.push('    next');
      });
      L.push('end'); L.push('');
    }

    // OSPF
    const ospf=parsed.routes.find(r=>r.type==='ospf');
    if(ospf) { L.push('config router ospf'); if(ospf.routerId) L.push(`    set router-id ${ospf.routerId}`); L.push('end'); L.push(''); }

    // BGP
    const bgp=parsed.routes.find(r=>r.type==='bgp');
    if(bgp) { L.push('config router bgp'); L.push(`    set as ${bgp.as||65000}`); if(bgp.routerId) L.push(`    set router-id ${bgp.routerId}`); L.push('end'); L.push(''); }

    sec('nat');
    // NAT (IP pools)
    const ippools=parsed.nat.filter(n=>n.type==='ippool');
    if(ippools.length) {
      L.push('config firewall ippool');
      ippools.forEach(n=>{ L.push(`    edit "${qstr(n.name)}"`); L.push(`        set type ${n.poolType||'overload'}`); if(n.startIp&&n.startIp!=='-') { L.push(`        set startip ${n.startIp}`); L.push(`        set endip ${n.endIp&&n.endIp!=='-'?n.endIp:n.startIp}`); } L.push('    next'); });
      L.push('end'); L.push('');
    }

    // VIPs
    const vips=parsed.nat.filter(n=>n.type==='vip');
    if(vips.length) {
      L.push('config firewall vip');
      vips.forEach(n=>{ L.push(`    edit "${qstr(n.name)}"`); if(n.extIp&&n.extIp!=='-') L.push(`        set extip ${n.extIp}`); if(n.extIntf&&n.extIntf!=='-') L.push(`        set extintf "${qstr(n.extIntf)}"`); if(n.mapIp&&n.mapIp!=='-') L.push(`        set mappedip ${n.mapIp}`); if(n.portFwd==='enable') { L.push('        set portforward enable'); if(n.extPort) L.push(`        set extport ${n.extPort}`); if(n.mapPort) L.push(`        set mappedport ${n.mapPort}`); if(n.proto) L.push(`        set protocol ${n.proto}`); } L.push('    next'); });
      L.push('end'); L.push('');
    }

    // VIP Group（vipgrp／vipgrp6，2026-08-21 新增；官方 Fortinet schema 確認欄位名稱
    // interface/member/comments，vipgrp6 無 interface 欄位）
    const vipgrps=parsed.nat.filter(n=>n.type==='vipgrp');
    if(vipgrps.length) {
      L.push('config firewall vipgrp');
      vipgrps.forEach(n=>{ L.push(`    edit "${qstr(n.name)}"`); if(n.extIntf&&n.extIntf!=='-') L.push(`        set interface "${qstr(n.extIntf)}"`); const ms=sl(n.members); if(ms.length) L.push(`        set member ${ms.map(m=>`"${qstr(m)}"`).join(' ')}`); if(n.comment&&n.comment!=='-') L.push(`        set comments "${qstr(n.comment)}"`); L.push('    next'); });
      L.push('end'); L.push('');
    }

    // IPv6 NAT66（ippool6/vip6/vipgrp6，官方 CLI Reference 確認欄位名稱與 IPv4 版本幾乎相同）
    const ippools6=parsed.nat.filter(n=>n.type==='ippool6');
    if(ippools6.length) {
      L.push('config firewall ippool6');
      ippools6.forEach(n=>{ L.push(`    edit "${qstr(n.name)}"`); if(n.startIp&&n.startIp!=='-') { L.push(`        set startip ${n.startIp}`); L.push(`        set endip ${n.endIp&&n.endIp!=='-'?n.endIp:n.startIp}`); } L.push('    next'); });
      L.push('end'); L.push('');
    }
    const vips6=parsed.nat.filter(n=>n.type==='vip6');
    if(vips6.length) {
      L.push('config firewall vip6');
      vips6.forEach(n=>{ L.push(`    edit "${qstr(n.name)}"`); if(n.extIp&&n.extIp!=='-') L.push(`        set extip ${n.extIp}`); if(n.extIntf&&n.extIntf!=='-') L.push(`        set extintf "${qstr(n.extIntf)}"`); if(n.mapIp&&n.mapIp!=='-') L.push(`        set mappedip ${n.mapIp}`); if(n.portFwd==='enable') { L.push('        set portforward enable'); if(n.extPort) L.push(`        set extport ${n.extPort}`); if(n.mapPort) L.push(`        set mappedport ${n.mapPort}`); if(n.proto) L.push(`        set protocol ${n.proto}`); } L.push('    next'); });
      L.push('end'); L.push('');
    }
    const vipgrps6=parsed.nat.filter(n=>n.type==='vipgrp6');
    if(vipgrps6.length) {
      L.push('config firewall vipgrp6');
      vipgrps6.forEach(n=>{ L.push(`    edit "${qstr(n.name)}"`); const ms=sl(n.members); if(ms.length) L.push(`        set member ${ms.map(m=>`"${qstr(m)}"`).join(' ')}`); if(n.comment&&n.comment!=='-') L.push(`        set comments "${qstr(n.comment)}"`); L.push('    next'); });
      L.push('end'); L.push('');
    }

    sec('vpn');
    // IPSec VPN
    const ivpns=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    if(ivpns.length) {
      L.push('config vpn ipsec phase1-interface');
      ivpns.forEach(v=>{
        const [e,h]=splitProp(v.proposal);
        L.push(`    edit "${qstr(v.name)}"`);
        L.push(`        set interface "${qstr(v.iface||'port1')}"`);
        L.push(`        set ike-version ${v.ikeVer||'1'}`);
        if(v.remote&&v.remote!=='-') L.push(`        set remote-gw ${v.remote}`);
        L.push(`        set authmethod ${v.authMethod==='psk'?'psk':'signature'}`);
        L.push(`        set proposal ${normEnc(e,'fortigate')}-${normHash(h,'fortigate')}`);
        L.push(`        set dhgrp ${normDH(v.dhgrp,'fortigate')}`);
        if(v.lifetime&&v.lifetime!=='-') L.push(`        set keylife ${v.lifetime}`);
        if(v.natTraversal==='enable') L.push('        set nattraversal enable');
        if(v.dpd&&v.dpd!=='-') L.push(`        set dpd ${v.dpd}`);
        L.push('    next');
      });
      L.push('end'); L.push('');
      L.push('config vpn ipsec phase2-interface');
      ivpns.forEach(v=>{
        (v.phase2||[]).forEach((p2,pi)=>{
          const [pe,ph]=splitProp(p2.proposal||v.proposal);
          L.push(`    edit "${qstr(p2.name||v.name+'-P2-'+pi)}"`);
          L.push(`        set phase1name "${qstr(v.name)}"`);
          L.push(`        set proposal ${normEnc(pe,'fortigate')}-${normHash(ph,'fortigate')}`);
          L.push(`        set pfs ${p2.pfs==='enable'?'enable':'disable'}`);
          if(p2.dhgrp&&p2.dhgrp!=='-') L.push(`        set dhgrp ${normDH(p2.dhgrp,'fortigate')}`);
          if(p2.lifetime&&p2.lifetime!=='-') L.push(`        set keylifeseconds ${p2.lifetime}`);
          if(p2.localSub&&p2.localSub!=='-') { const [ip,b]=subCidr(p2.localSub).split('/'); const s=`${ip} ${maskOf(b)}`; L.push(`        set src-subnet ${s}`); }
          if(p2.remoteSub&&p2.remoteSub!=='-') { const [ip,b]=subCidr(p2.remoteSub).split('/'); const s=`${ip} ${maskOf(b)}`; L.push(`        set dst-subnet ${s}`); }
          L.push('    next');
        });
      });
      L.push('end'); L.push('');
    }

    // SSL-VPN
    const sslvpn=parsed.vpn.find(v=>v.type==='ssl-vpn');
    if(sslvpn) {
      L.push('config vpn ssl settings');
      if(sslvpn.iface&&sslvpn.iface!=='-') L.push(`    set source-interface "${qstr(sslvpn.iface)}"`);
      L.push(`    set port ${sslvpn.port||443}`);
      if(sslvpn.ipPool&&sslvpn.ipPool!=='-') L.push(`    set tunnel-ip-pools "${qstr(sslvpn.ipPool)}"`);
      if(sslvpn.dns1&&sslvpn.dns1!=='-') L.push(`    set dns-server1 ${sslvpn.dns1}`);
      L.push('end'); L.push('');
    }

    sec('policy');
    // Firewall policies
    if(parsed.policies.length) {
      L.push('config firewall policy');
      parsed.policies.forEach((p,idx)=>{
        L.push(`    edit ${idx+1}`);
        if(p.name) L.push(`        set name "${qstr(p.name)}"`);
        const si=p.srcIntf&&p.srcIntf!=='-'?p.srcIntf:'any';
        const di=p.dstIntf&&p.dstIntf!=='-'?p.dstIntf:'any';
        L.push(`        set srcintf "${qstr(si)}"`);
        L.push(`        set dstintf "${qstr(di)}"`);
        const v6p=p._family==='v6';
        const nm=v6p?v6Name:String;
        const sa=sl(p.srcAddr).map(a=>`"${qstr(nm(a))}"`).join(' ')||'"all"';
        const da=sl(p.dstAddr).map(a=>`"${qstr(nm(a))}"`).join(' ')||'"all"';
        // IPv6 規則（FortiOS 6.4 起合併的規則表）寫 srcaddr6／dstaddr6
        L.push(`        set srcaddr${v6p?'6':''} ${sa}`);
        L.push(`        set dstaddr${v6p?'6':''} ${da}`);
        const sv=sl(p.service).map(s=>`"${qstr(s)}"`).join(' ')||'"ALL"';
        L.push(`        set service ${sv}`);
        L.push(`        set schedule "${qstr(p.schedule||'always')}"`);
        L.push(`        set action ${mapAction(p.action,'fortigate')}`);
        if(p.nat==='enable') L.push('        set nat enable');
        if(p.logtraffic&&p.logtraffic!=='disable') L.push(`        set logtraffic ${p.logtraffic}`);
        if(p.status==='disable') L.push('        set status disable');
        if(p.comments&&p.comments!=='-') L.push(`        set comments "${qstr(p.comments)}"`);
        if(p.utm) { if(p.utm.av&&p.utm.av!=='-') L.push(`        set av-profile "${qstr(p.utm.av)}"`); if(p.utm.webfilter&&p.utm.webfilter!=='-') L.push(`        set webfilter-profile "${qstr(p.utm.webfilter)}"`); if(p.utm.ips&&p.utm.ips!=='-') L.push(`        set ips-sensor "${qstr(p.utm.ips)}"`); }
        L.push('    next');
      });
      L.push('end');
    }

    sec('wwan');
    // WWAN（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：wireless-controller wwan-profile／
    // system lte-modem／system modem／system 5g-modem 四種區塊，來源為 parseWwan()/
    // parseLteModem()/parseSystemModem()/parse5GModem() 已解析出的真實資料。密碼類欄位
    // 一律輸出 PLACEHOLDER（比照既有 IPSec secret 慣例），僅 'enc' 狀態需以 ENC 前綴
    // 保留可辨識性（parser 判定加密與否靠字面 "ENC" 前綴，非真的解密）
    if(parsed.wwan){
      const profiles=parsed.wwan.profiles||[];
      if(profiles.length){
        L.push(''); L.push('config wireless-controller wwan-profile');
        profiles.forEach(p=>{
          L.push(`    edit "${qstr(p.name)}"`);
          if(p.apn&&p.apn!=='-')L.push(`        set apn "${qstr(p.apn)}"`);
          if(p.authType&&p.authType!=='-')L.push(`        set auth-type ${p.authType}`);
          if(p.username&&p.username!=='-')L.push(`        set username "${qstr(p.username)}"`);
          if(p.passwd&&p.passwd!=='-')L.push(`        set passwd ${p.passwd==='enc'?'ENC PLACEHOLDER':'PLACEHOLDER'}`);
          if(p.modemId&&p.modemId!=='-')L.push(`        set modem-id ${p.modemId}`);
          if(p.simPin==='set')L.push('        set sim-pin PLACEHOLDER');
          if(p.provider&&p.provider!=='-')L.push(`        set network-provider ${p.provider}`);
          if(p.dataplan&&p.dataplan!=='-')L.push(`        set dataplan ${p.dataplan}`);
          L.push('    next');
        });
        L.push('end');
      }
      if(parsed.wwan.lteModem){
        const m=parsed.wwan.lteModem;
        L.push(''); L.push('config system lte-modem');
        if(m.status)L.push(`    set status ${m.status}`);
        if(m.autoSwitch)L.push(`    set auto-switch ${m.autoSwitch}`);
        if(m.modemPort&&m.modemPort!=='-')L.push(`    set modem-port ${m.modemPort}`);
        if(m.apn&&m.apn!=='-')L.push(`    set apn ${m.apn}`);
        if(m.authType&&m.authType!=='-')L.push(`    set authtype ${m.authType}`);
        L.push('end');
      }
      if(parsed.wwan.systemModem){
        const m=parsed.wwan.systemModem;
        L.push(''); L.push('config system modem');
        if(m.status)L.push(`    set status ${m.status}`);
        if(m.altMode)L.push(`    set altmode ${m.altMode}`);
        if(m.pinInit&&m.pinInit!=='-')L.push(`    set pin-init ${m.pinInit}`);
        L.push('end');
      }
      if(parsed.wwan.modem5G&&(parsed.wwan.modem5G.modem1||parsed.wwan.modem5G.modem2)){
        L.push(''); L.push('config system 5g-modem');
        const pushModem=(key,m)=>{
          if(!m)return;
          L.push(`    config ${key}`);
          if(m.apn&&m.apn!=='-')L.push(`        set apn ${m.apn}`);
          if(m.apnProvider&&m.apnProvider!=='-')L.push(`        set apn-provider ${m.apnProvider}`);
          if(m.authType&&m.authType!=='-')L.push(`        set auth-type ${m.authType}`);
          if(m.username&&m.username!=='-')L.push(`        set username ${m.username}`);
          if(m.passwd&&m.passwd!=='-')L.push(`        set passwd ${m.passwd==='enc'?'ENCPLACEHOLDER':'PLACEHOLDER'}`);
          if(m.sim1Pin==='set')L.push('        set sim1-pin PLACEHOLDER');
          if(m.sim2Pin==='set')L.push('        set sim2-pin PLACEHOLDER');
          if(m.preferSim&&m.preferSim!=='sim1')L.push(`        set preferred-sim ${m.preferSim}`);
          if(m.interface&&m.interface!=='wwan')L.push(`        set interface ${m.interface}`);
          L.push('    end');
        };
        pushModem('modem1',parsed.wwan.modem5G.modem1);
        pushModem('modem2',parsed.wwan.modem5G.modem2);
        L.push('end');
      }
    }
    const out=[];
    FG_SEC_ORDER.forEach(n=>{ const a=(SEC[n]||[]).slice(); while(a.length&&a[0]==='')a.shift(); while(a.length&&a[a.length-1]==='')a.pop(); if(a.length){ out.push(...a); out.push(''); } });
    return out.join('\n').replace(/\n$/,'');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → Sophos XG/XGS XML
  // ══════════════════════════════════════════════════════════════════════════
  function toSophos(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push('<?xml version="1.0" encoding="UTF-8"?>');
    L.push(`<!-- ${hdr(parsed.vendor||'?','Sophos XGS',d.hostname)} -->`);
    L.push('<Configuration>');
    L.push('  <DeviceInfo>');
    L.push(`    <DeviceName>${esc(d.hostname)}</DeviceName>`);
    L.push(`    <Version>${esc(d.firmware)}</Version>`);
    L.push(`    <Model>${esc(d.model||'XGS')}</Model>`);
    L.push('  </DeviceInfo>');

    // Interfaces
    if(parsed.interfaces.length) {
      L.push('  <Interfaces>');
      parsed.interfaces.forEach(i=>{
        const tag=i.type==='vlan'?'VLANInterface':'Interface';
        L.push(`    <${tag}>`);
        L.push(`      <Name>${esc(i.name)}</Name>`);
        if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') { L.push(`      <IPAddress>${esc(i.ip)}</IPAddress>`); L.push(`      <Netmask>${esc(i.mask&&i.mask!=='-'?i.mask:'255.255.255.0')}</Netmask>`); }
        else if(ifDyn(i)==='dhcp') L.push('      <IPv4Assignment>DHCP</IPv4Assignment>');
        else if(ifDyn(i)) L.push(`      <!-- ${esc(reviewDyn(i))} -->`);
        L.push(`      <Zone>${esc(mapZone(i.role,'sophos'))}</Zone>`);
        L.push(`      <Status>${i.status==='down'||i.status==='Disable'?'Disable':'Enable'}</Status>`);
        if(i.mtu&&i.mtu!=='1500') L.push(`      <MTU>${esc(i.mtu)}</MTU>`);
        if(i.vlanId&&i.vlanId!=='-') L.push(`      <VLANTag>${esc(i.vlanId)}</VLANTag>`);
        if(i.alias&&i.alias!=='-') L.push(`      <Alias>${esc(i.alias)}</Alias>`);
        if(i.desc&&i.desc!=='-') L.push(`      <Description>${esc(i.desc)}</Description>`);
        L.push(`    </${tag}>`);
      });
      L.push('  </Interfaces>');
    }

    // Address objects
    const hasObjs=parsed.addresses.length||parsed.services.length;
    if(hasObjs) {
      L.push('  <HostsAndServices>');
      parsed.addresses.filter(a=>a.category==='address').forEach(a=>{
        if(a.type==='fqdn') { L.push(`    <FQDN><Name>${esc(a.name)}</Name><FQDN>${esc(a.fqdn)}</FQDN><Description>${esc(a.comment)}</Description></FQDN>`); }
        else if(a.type==='iprange') { L.push(`    <IPRange><Name>${esc(a.name)}</Name><StartIPAddress>${esc(a.startIp)}</StartIPAddress><EndIPAddress>${esc(a.endIp)}</EndIPAddress><Description>${esc(a.comment)}</Description></IPRange>`); }
        else {
          const sub=a.subnet||(a.ip?a.ip+'/32':'0.0.0.0/0');
          const [ip,b]=subCidr(sub).split('/');
          const nm=ip.includes(':')?b:maskOf(b);
          L.push(`    <Host><Name>${esc(a.name)}</Name><IPAddress>${esc(ip)}</IPAddress><Subnet>${esc(nm)}</Subnet><Description>${esc(a.comment)}</Description></Host>`);
        }
      });
      topoGroups(parsed.addresses.filter(a=>a.category==='address-group')).forEach(g=>{
        L.push(`    <HostGroup><Name>${esc(g.name)}</Name>`);
        sl(g.members).forEach(m=>L.push(`      <Host>${esc(m)}</Host>`));
        L.push(`      <Description>${esc(g.comment)}</Description></HostGroup>`);
      });
      parsed.services.filter(s=>s.category==='custom').forEach(s=>{
        const p=(s.proto||'TCP').toUpperCase();
        const port=p.includes('UDP')?(s.udpPorts!=='-'?s.udpPorts:s.tcpPorts):(s.tcpPorts!=='-'?s.tcpPorts:s.udpPorts);
        L.push(`    <Service><Name>${esc(s.name)}</Name><Type>${p.includes('ICMP')?'ICMP':p.includes('UDP')?'UDP':'TCP'}</Type><DestinationPort>${esc(port||'-')}</DestinationPort><Description>${esc(s.comment)}</Description></Service>`);
      });
      topoGroups(parsed.services.filter(s=>s.category==='group')).forEach(g=>{
        L.push(`    <ServiceGroup><Name>${esc(g.name)}</Name>`);
        sl(g.members).forEach(m=>L.push(`      <ServiceList>${esc(m)}</ServiceList>`));
        L.push('    </ServiceGroup>');
      });
      L.push('  </HostsAndServices>');
    }

    // Schedules
    if(parsed.schedules.length) {
      L.push('  <Schedules>');
      parsed.schedules.forEach(s=>{ L.push(`    <Schedule><Name>${esc(s.name)}</Name><Type>Recurring</Type><StartTime>${esc(s.start||'00:00')}</StartTime><EndTime>${esc(s.end||'23:59')}</EndTime><Days>${esc(s.day||'-')}</Days></Schedule>`); });
      L.push('  </Schedules>');
    }

    // Routes
    const sroutes=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    const ospf=parsed.routes.find(r=>r.type==='ospf');
    if(sroutes.length||ospf) {
      L.push('  <Routing>');
      sroutes.forEach(r=>{ const dst=routeCidr(r.dst); L.push(`    <Unicast><DestinationIP>${esc(dst.split('/')[0]||dst.split(' ')[0])}</DestinationIP><Mask>${esc(dst.includes('/')?maskOf(dst.split('/')[1]):dst.split(' ')[1]||'0.0.0.0')}</Mask><Gateway>${esc(r.gateway)}</Gateway><Interface>${esc(r.device||'Port1')}</Interface><Distance>${esc(r.distance||'1')}</Distance><Description>${esc(r.comment)}</Description></Unicast>`); });
      if(ospf) L.push(`    <OSPF><RouterID>${esc(ospf.routerId||'-')}</RouterID><AdminDistance>${esc(ospf.distance||'110')}</AdminDistance></OSPF>`);
      L.push('  </Routing>');
    }

    // VPN
    const ivpns=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    const sslvpn=parsed.vpn.find(v=>v.type==='ssl-vpn');
    if(ivpns.length||sslvpn) {
      L.push('  <VPNConfiguration>');
      ivpns.forEach(v=>{
        const [e,h]=splitProp(v.proposal);
        L.push('    <IPSec>');
        L.push(`      <Name>${esc(v.name)}</Name>`);
        L.push(`      <RemoteGateway>${esc(v.remote||'-')}</RemoteGateway>`);
        L.push(`      <Interface>${esc(v.iface||'Port1')}</Interface>`);
        L.push(`      <IKEVersion>${esc(v.ikeVer||'1')}</IKEVersion>`);
        L.push(`      <AuthenticationMode>${v.authMethod==='psk'?'PSK':'Certificate'}</AuthenticationMode>`);
        L.push(`      <Encryption>${normEnc(e,'sophos')}</Encryption>`);
        L.push(`      <Authentication>${normHash(h,'sophos')}</Authentication>`);
        L.push(`      <DHGroup>${normDH(v.dhgrp,'sophos')}</DHGroup>`);
        L.push(`      <KeyLife>${esc(v.lifetime||'86400')}</KeyLife>`);
        L.push(`      <NATTraversal>${esc(v.natTraversal||'enable')}</NATTraversal>`);
        L.push(`      <Status>Active</Status>`);
        (v.phase2||[]).forEach(p2=>{
          const [pe,ph]=splitProp(p2.proposal||v.proposal);
          L.push('      <Phase2>');
          L.push(`        <Name>${esc(p2.name||v.name+'-P2')}</Name>`);
          L.push(`        <Encryption>${normEnc(pe,'sophos')}</Encryption>`);
          L.push(`        <Authentication>${normHash(ph,'sophos')}</Authentication>`);
          L.push(`        <DHGroup>${normDH(p2.dhgrp||v.dhgrp,'sophos')}</DHGroup>`);
          if(p2.localSub&&p2.localSub!=='-') L.push(`        <LocalNetwork>${esc(subCidr(p2.localSub))}</LocalNetwork>`);
          if(p2.remoteSub&&p2.remoteSub!=='-') L.push(`        <RemoteNetwork>${esc(subCidr(p2.remoteSub))}</RemoteNetwork>`);
          L.push(`        <KeyLife>${esc(p2.lifetime||'3600')}</KeyLife>`);
          L.push(`        <PFS>${esc(p2.pfs==='enable'?'enable':'disable')}</PFS>`);
          L.push('      </Phase2>');
        });
        L.push('    </IPSec>');
      });
      if(sslvpn) {
        L.push('    <SSLVPNPolicy>');
        L.push(`      <Name>${esc(sslvpn.name)}</Name>`);
        L.push(`      <Port>${esc(sslvpn.port||'443')}</Port>`);
        L.push(`      <Interface>${esc(sslvpn.iface||'Port1')}</Interface>`);
        if(sslvpn.ipPool&&sslvpn.ipPool!=='-') L.push(`      <TunnelPool>${esc(sslvpn.ipPool)}</TunnelPool>`);
        if(sslvpn.dns1&&sslvpn.dns1!=='-') L.push(`      <PrimaryDNS>${esc(sslvpn.dns1)}</PrimaryDNS>`);
        L.push(`      <Status>Active</Status>`);
        L.push('    </SSLVPNPolicy>');
      }
      L.push('  </VPNConfiguration>');
    }

    // NAT
    const nats=parsed.nat;
    if(nats.length) {
      L.push('  <NATConfiguration>');
      // XN163：轉埠寫出 PortForwarding／Protocol；有埠號但協定不明時停用並註記 REVIEW（避免讀回成整個位址轉送）
      nats.filter(n=>n.type==='vip').forEach(n=>{ const pf=n.portFwd==='enable'&&/^\d/.test(String(n.extPort||'')); const pr=String(n.proto||'').toLowerCase(); const okPr=pr==='tcp'||pr==='udp'; const bad=pf&&!okPr;
        L.push(`    <DNAT><Name>${esc(n.name)}</Name>${bad?`<Description>${esc(`REVIEW: port ${n.extPort} without a known protocol - rule disabled`)}</Description>`:''}<ExternalIP>${esc(n.extIp||'-')}</ExternalIP><InboundInterface>${esc(n.extIntf||'Port1')}</InboundInterface><TranslatedDestination>${esc(n.mapIp||'-')}</TranslatedDestination><PortForwarding>${pf?'Enable':'Disable'}</PortForwarding>${pf&&okPr?`<Protocol>${pr.toUpperCase()}</Protocol>`:''}<ExternalPort>${esc(pf?n.extPort:'-')}</ExternalPort><TranslatedPort>${esc(pf?(n.mapPort||n.extPort):'-')}</TranslatedPort><Status>${bad?'Disable':'Enable'}</Status></DNAT>`); });
      nats.filter(n=>n.type==='ippool').forEach(n=>{ L.push(`    <SNAT><Name>${esc(n.name)}</Name><TranslatedSource>${esc(n.startIp||'-')}</TranslatedSource><OutboundInterface>${esc(n.srcIntf||'Port1')}</OutboundInterface></SNAT>`); });
      L.push('  </NATConfiguration>');
    }

    // Users
    const ulist=parsed.users.filter(u=>u.type==='admin'||u.type==='local');
    const glist=parsed.users.filter(u=>u.type==='group');
    const ldaps=parsed.users.filter(u=>u.type==='ldap-server');
    const radii=parsed.users.filter(u=>u.type==='radius-server');
    if(ulist.length||glist.length||ldaps.length||radii.length) {
      L.push('  <Users>');
      ulist.forEach(u=>{ L.push(`    <${u.type==='admin'?'Administrator':'User'}><Name>${esc(u.name)}</Name><Email>${esc(u.email||'-')}</Email><Status>Active</Status><Profile>${u.accessLevel==='super-admin'?'Administrator':u.accessLevel==='read-only'?'Read-Only':'User'}</Profile></${u.type==='admin'?'Administrator':'User'}>`); });
      glist.forEach(g=>{ L.push(`    <Group><Name>${esc(g.name)}</Name>`); sl(g.members).forEach(m=>L.push(`      <Member>${esc(m)}</Member>`)); L.push(`    </Group>`); });
      ldaps.forEach(u=>{ L.push(`    <LDAPServer><Name>${esc(u.name)}</Name><Server>${esc(u.server)}</Server><Port>${esc(u.port||'389')}</Port><BaseDN>${esc(u.dn||'-')}</BaseDN>${u.bindDn&&u.bindDn!=='-'?`<BindDN>${esc(u.bindDn)}</BindDN>`:''}</LDAPServer>`); });
      radii.forEach(u=>{ L.push(`    <RADIUSServer><Name>${esc(u.name)}</Name><Server>${esc(u.server)}</Server><Port>${esc(u.port||'1812')}</Port></RADIUSServer>`); });
      L.push('  </Users>');
    }

    // Firewall rules
    if(parsed.policies.length) {
      L.push('  <FirewallRules>');
      const polNames=uniqPolicyNames(parsed.policies);
      parsed.policies.forEach((p,i)=>{
        L.push('    <FirewallRule>');
        L.push(`      <Id>${i+1}</Id>`);
        L.push(`      <Name>${esc(polNames[i])}</Name>`);
        L.push(`      <SourceZone>${esc(mapZone(p.srcIntf,'sophos'))}</SourceZone>`);
        L.push(`      <DestinationZone>${esc(mapZone(p.dstIntf,'sophos'))}</DestinationZone>`);
        sl(p.srcAddr).forEach(a=>L.push(`      <SourceNetworks>${esc(a)}</SourceNetworks>`));
        if(!sl(p.srcAddr).length) L.push('      <SourceNetworks>Any</SourceNetworks>');
        sl(p.dstAddr).forEach(a=>L.push(`      <DestinationNetworks>${esc(a)}</DestinationNetworks>`));
        if(!sl(p.dstAddr).length) L.push('      <DestinationNetworks>Any</DestinationNetworks>');
        sl(p.service).forEach(s=>L.push(`      <Services>${esc(s)}</Services>`));
        if(!sl(p.service).length) L.push('      <Services>Any</Services>');
        L.push(`      <Action>${mapAction(p.action,'sophos')}</Action>`);
        if(p.schedule&&p.schedule!=='always'&&p.schedule!=='-') L.push(`      <Schedule>${esc(p.schedule)}</Schedule>`);
        if(p.logtraffic&&p.logtraffic!=='disable') L.push('      <LogTraffic>Enable</LogTraffic>');
        if(p.nat==='enable') L.push('      <OutboundNAT>Enable</OutboundNAT>');
        L.push(`      <Status>${p.status==='disable'?'Disable':'Enable'}</Status>`);
        if(p.utm) { if(p.utm.av&&p.utm.av!=='-') L.push(`      <AntiVirus>${esc(p.utm.av)}</AntiVirus>`); if(p.utm.webfilter&&p.utm.webfilter!=='-') L.push(`      <WebFilter>${esc(p.utm.webfilter)}</WebFilter>`); if(p.utm.ips&&p.utm.ips!=='-') L.push(`      <IPS>${esc(p.utm.ips)}</IPS>`); }
        if(p.comments&&p.comments!=='-') L.push(`      <Description>${esc(p.comments)}</Description>`);
        L.push('    </FirewallRule>');
      });
      L.push('  </FirewallRules>');
    }
    L.push('</Configuration>');
    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → Check Point Gaia Clish
  // ══════════════════════════════════════════════════════════════════════════
  function toCheckpoint(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push(`# ${hdr(parsed.vendor||'?','Check Point R81.20 Gaia',d.hostname)}`);
    L.push('# ===== Gaia clish（在閘道執行）=====');
    L.push(`set hostname "${qstr(d.hostname)}"`);
    L.push('');
    // Interfaces
    // 2026-07-24 修復：原本整個介面輸出包在 "if(i.ip...)" 底下，沒有 IP 的介面（如僅作為
    // L2/管理用途的埠）會整個消失、無任何提示。改為介面本身一律輸出，只有 ipv4-address
    // 這行才依 IP 是否存在決定要不要輸出
    parsed.interfaces.forEach(i=>{
      if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') {
        const pfx=bits(i.mask);
        L.push(`set interface ${i.name} ipv4-address ${i.ip} mask-length ${pfx}`);
      } else if(ifDyn(i)) L.push(`# ${reviewDyn(i)}`);   // XN287：Gaia clish 的 DHCP／PPPoE 用戶端語法查無官方逐字佐證
      // 次要IP（2026-08-31 新增）：官方 Gaia Administration Guide「Aliases」章節確認語法
      // 為 `add interface NAME alias IP/PREFIXLEN`，與 parser 端 parseSecondaryIpsCheckpoint()
      // 既有解析語法對稱
      (i.secondaryIps||[]).forEach(s=>{
        const spfx=bits(s.mask);
        L.push(`add interface ${i.name} alias ${s.ip}/${spfx}`);
      });
      if(i.desc&&i.desc!=='-') L.push(`set interface ${i.name} comments "${qstr(i.desc)}"`);
      L.push(`set interface ${i.name} state ${i.status==='down'?'off':'on'}`);
    });
    L.push('');
    // Routes
    parsed.routes.filter(r=>r.type==='static'||r.type==='default').forEach(r=>{
      const dst=routeCidr(r.dst);
      if(r.blackhole==='enable') L.push(`set static-route ${dst} blackhole on`);
      else if(r.gateway&&r.gateway!=='-') L.push(`set static-route ${dst} nexthop gateway address ${r.gateway} on`);
    });
    const ospf=parsed.routes.find(r=>r.type==='ospf');
    if(ospf) { L.push(''); L.push('set ospf enabled on'); if(ospf.routerId) L.push(`set ospf router-id ${ospf.routerId}`); }
    const bgp=parsed.routes.find(r=>r.type==='bgp');
    if(bgp) { L.push(''); if(bgp.as) L.push(`set bgp local-as ${bgp.as}`); if(bgp.routerId) L.push(`set bgp router-id ${bgp.routerId}`); }
    L.push('');
    // 2026-08-09 查證：規則庫（access-policy）／NAT／VPN site-to-site community 在真實 Check
    // Point Gaia clish 官方 `set` 指令清單（sc1.checkpoint.com Gaia Admin Guide）查無對應指令，
    // 這幾類物件在真實裝置只能透過 SmartConsole 或 Management API 管理，clish 僅管
    // OS 層級設定（hostname/interface/routing/DNS 等，已於上方輸出）。原本此處會輸出
    // `set access-policy rule`／`set nat rule`／`set vpn site-to-site community` 三類自創
    // 指令族群，`CheckpointParser.parsePolicies()` 又剛好解析同一套自創語法形成封閉迴圈，
    // 貼到真實裝置會被拒絕，故本輪移除，比照既有 ClusterXL／Mobile Access split-tunnel 因
    // 查無公開可信 schema 而排除的做法。VPN 僅保留 Mobile Access（SSL VPN）全域開關，因其
    // `set mobile-access` 為 Gaia clish 已存在的合法指令，不在本次移除範圍。
    const sslvpn=parsed.vpn.find(v=>v.type==='ssl-vpn');
    if(sslvpn) { L.push(''); L.push('set mobile-access on'); L.push(`set mobile-access port ${sslvpn.port||443}`); if(sslvpn.iface) L.push(`set mobile-access interface ${sslvpn.iface}`); }
    L.push('');
    // Users
    parsed.users.filter(u=>u.type==='admin'||u.type==='local').forEach(u=>{ L.push(`set user "${qstr(u.name)}" password-hash PLACEHOLDER`); if(u.email&&u.email!=='-') L.push(`set user "${qstr(u.name)}" email "${qstr(u.email)}"`); });
    parsed.users.filter(u=>u.type==='ldap-server').forEach(u=>{ L.push(`set ldap-account-unit "${qstr(u.name)}" server ${u.server}`); L.push(`set ldap-account-unit "${qstr(u.name)}" port ${u.port||389}`); if(u.dn&&u.dn!=='-') L.push(`set ldap-account-unit "${qstr(u.name)}" base-dn "${qstr(u.dn)}"`); });
    L.push('');
    // 物件與規則（XN148）：Gaia clish 不管理物件與規則，改輸出 Management API 指令（SmartConsole 指令列格式；
    // 在管理伺服器執行時前面加 mgmt_cli）。指令與參數依 Check Point Management API Reference v2.2 官方範例：
    // add host／network／address-range／dns-domain／group（members.N）／service-tcp／service-udp（port，範圍 a-b）／
    // service-icmp（icmp-type）／service-group／access-rule（layer、position、source.N、destination.N、service.N、
    // action Accept|Drop|Reject、track.type、enabled、comments）／publish。排程、NAT、VPN 社群不輸出
    L.push('# ===== Management API（SmartConsole 指令列；在管理伺服器執行時每行前面加 mgmt_cli）=====');
    const cpq=v=>`"${qstr(v)}"`;
    // FQDN 物件在 Check Point 以 dns-domain 表示，物件名稱即網域（前面加點），群組與規則的引用一併改名
    const cpName=Object.create(null);
    parsed.addresses.filter(a=>a.category==='address'&&a.type==='fqdn'&&a.fqdn&&a.fqdn!=='-').forEach(a=>{ cpName[a.name]='.'+String(a.fqdn).replace(/^\./,''); });
    const ro=refObjects(parsed);
    const nm=n=>cpName[n]||n;
    const list=(key,vals)=>vals.map((v,i)=>`${key}.${i+1} ${cpq(nm(v))}`).join(' ');
    // 規則先組好（字面位址／服務改成自動建立的物件），物件區段才能一併輸出這些物件（RV1）
    const cpNames=uniqPolicyNames(parsed.policies);
    const ruleLines=parsed.policies.map((p,i)=>{
      const act=/^(accept|allow|permit|pass)$/i.test(p.action||'')?'Accept':/reject/i.test(p.action||'')?'Reject':'Drop';
      const parts=[`add access-rule layer "Network" position "bottom" name ${cpq(cpNames[i])}`];
      const sa=sl(p.srcAddr).map(ro.addr).filter(Boolean), da=sl(p.dstAddr).map(ro.addr).filter(Boolean), sv=[...new Set(sl(p.service).map(ro.svc).filter(Boolean))];
      if(sa.length) parts.push(list('source',sa));
      if(da.length) parts.push(list('destination',da));
      if(sv.length) parts.push(sv.map((v,k)=>`service.${k+1} ${cpq(v)}`).join(' '));
      parts.push(`action ${cpq(act)}`);
      if(p.logtraffic&&p.logtraffic!=='disable') parts.push('track.type "Log"');
      if(p.status==='disable') parts.push('enabled false');
      if(p.comments&&p.comments!=='-') parts.push(`comments ${cpq(p.comments)}`);
      return parts.join(' ');
    });
    const grpLines=topoGroups(parsed.addresses.filter(a=>a.category==='address-group')).map(g=>{
      const ms=sl(g.members).map(ro.addr).filter(Boolean); return `add group name ${cpq(g.name)}${ms.length?' '+list('members',ms):''}`; });
    const sgLines=topoGroups(parsed.services.filter(s=>s.category==='group')).map(g=>{
      const ms=sl(g.members).map(ro.svc).filter(Boolean); return `add service-group name ${cpq(g.name)}${ms.length?' '+ms.map((v,k)=>`members.${k+1} ${cpq(v)}`).join(' '):''}`; });
    parsed.addresses.filter(a=>a.category==='address').forEach(a=>{
      if(a.type==='fqdn'){ if(cpName[a.name]) L.push(`add dns-domain name ${cpq(cpName[a.name])} is-sub-domain false`); return; }
      if(a.type==='iprange'){ L.push(`add address-range name ${cpq(a.name)} ip-address-first ${cpq(a.startIp)} ip-address-last ${cpq(a.endIp)}`); return; }
      const sub=(a.subnet&&a.subnet!=='-')?a.subnet:(a.ip?a.ip+'/32':'0.0.0.0/0');
      const ip=sub.split(/[\/\s]/)[0], sfx=subCidr(sub).split('/')[1];
      if(String(sfx)==='32') L.push(`add host name ${cpq(a.name)} ip-address ${cpq(ip)}`);
      else L.push(`add network name ${cpq(a.name)} subnet ${cpq(ip)} subnet-mask ${cpq(maskOf(sfx))}`);
    });
    ro.addrs.forEach((o,n)=>{
      if(o.kind==='host') L.push(`add host name ${cpq(n)} ip-address ${cpq(o.ip)}`);
      else if(o.kind==='net') L.push(`add network name ${cpq(n)} subnet ${cpq(o.ip)} subnet-mask ${cpq(maskOf(o.bits))}`);
      else L.push(`add address-range name ${cpq(n)} ip-address-first ${cpq(o.a)} ip-address-last ${cpq(o.b)}`);
    });
    L.push(...grpLines);
    parsed.services.filter(s=>s.category==='custom').forEach(s=>{
      const p=(s.proto||'TCP').toLowerCase();
      const port=v=>String(v||'').split(/[\s,]+/)[0].split(':')[0];
      if(p.includes('icmp')) L.push(`add service-icmp name ${cpq(s.name)} icmp-type ${/^\d+$/.test(String(s.icmpType))?s.icmpType:8}`);
      else {
        // 同時有 TCP 與 UDP 埠的服務拆成兩個物件（UDP 名稱加 -udp）
        const hasT=s.tcpPorts&&s.tcpPorts!=='-', hasU=s.udpPorts&&s.udpPorts!=='-';
        if(hasT) L.push(`add service-tcp name ${cpq(s.name)} port ${cpq(port(s.tcpPorts))}`);
        if(hasU) L.push(`add service-udp name ${cpq(s.name+(hasT?'-udp':''))} port ${cpq(port(s.udpPorts))}`);
      }
    });
    ro.svcs.forEach((o,n)=>L.push(`add service-${o.proto} name ${cpq(n)} port ${cpq(o.port)}`));
    L.push(...sgLines, ...ruleLines);
    L.push('publish');
    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → Palo Alto PAN-OS XML
  // ══════════════════════════════════════════════════════════════════════════
  function toPaloAlto(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push('<?xml version="1.0"?>');
    L.push(`<!-- ${hdr(parsed.vendor||'?','Palo Alto PAN-OS 11',d.hostname)} -->`);
    L.push('<config version="11.0.0">');
    L.push('  <devices><entry name="localhost.localdomain">');
    L.push('    <deviceconfig><system>');
    L.push(`      <hostname>${esc(d.hostname)}</hostname>`);
    L.push('    </system>');
    // HA（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：<high-availability> 與 <system>
    // 同層皆在 <deviceconfig> 底下，比照 parseHa() 已查證的官方 KB kA10g000000ClGNCA0 語法
    if(parsed.ha&&parsed.ha.enabled){
      const ha=parsed.ha;
      L.push('    <high-availability>');
      L.push('      <enabled>yes</enabled>');
      L.push('      <group>');
      if(ha.groupId&&ha.groupId!=='-')L.push(`        <group-id>${esc(ha.groupId)}</group-id>`);
      if(ha.peerIp&&ha.peerIp!=='-')L.push(`        <peer-ip>${esc(ha.peerIp)}</peer-ip>`);
      if(ha.mode&&ha.mode!=='-')L.push(`        <mode>${esc(ha.mode)}</mode>`);
      L.push('      </group>');
      L.push('    </high-availability>');
    }
    L.push('    </deviceconfig>');
    L.push('    <network>');
    // Interfaces
    // 2026-07-24 修復：原本把 VLAN 子介面跟實體介面同層對待，直接產生 <entry name="port5.100">
    // 掛在 <ethernet> 底下，不符合 PAN-OS 真實子介面規範（必須巢狀在父介面 <layer3><units>
    // 底下＋帶 <tag>）。改為兩層迴圈：先跑實體介面，各自查詢屬於它的 VLAN 子介面巢狀輸出到
    // <units>；找不到對應父介面的孤兒子介面（來源資料不完整時）退回原本的扁平輸出，避免資料消失
    // 次要IP（2026-08-18 補上輸出端，官方 PAN-OS 真實匯出格式在 <ip> 標籤內用多筆
    // <entry name="CIDR"/> 清單表示，非 <member> 清單，與 parser 端既有 xlist() 讀取語法對稱）
    const ipEntries=ifc=>{
      const list=[];
      if(ifc.ip&&ifc.ip!=='-'&&ifc.ip!=='DHCP') list.push(cidr(ifc.ip,ifc.mask));
      (ifc.secondaryIps||[]).forEach(s=>list.push(cidr(s.ip,s.mask)));
      return list.map(c=>`<entry name="${esc(c)}"/>`).join('');
    };
    const hasAnyIp=ifc=>(ifc.ip&&ifc.ip!=='-'&&ifc.ip!=='DHCP')||(ifc.secondaryIps&&ifc.secondaryIps.length);
    // DHCP 用戶端（XN287）：PAN-OS <layer3><dhcp-client>；PPPoE 只留 REVIEW 註記
    const paDhcp=ifc=>!hasAnyIp(ifc)&&ifDyn(ifc)==='dhcp';
    const PA_DHCP='<dhcp-client><enable>yes</enable><create-default-route>yes</create-default-route></dhcp-client>';
    if(parsed.interfaces.length) {
      L.push('      <interface><ethernet>');
      // 2026-08-20 修正：原本只認 type==='physical'/未設定，但 MikroTik parser 的介面
      // type 依 /interface 區段種類分得更細（ethernet/bridge/tunnel/pppoe...），非
      // 'physical' 字面值，導致這些介面被靜默排除、完全不輸出（跨廠牌 round-trip 測試
      // 揪出）。這裡真正的意圖只是「排除 VLAN 子介面」（子介面另外用 kids 巢狀輸出），
      // 其餘任何 type 都應視為頂層介面
      const physicals=parsed.interfaces.filter(i=>i.type!=='vlan');
      const vlans=parsed.interfaces.filter(i=>i.type==='vlan');
      physicals.forEach(i=>{
        L.push(`        <entry name="${esc(i.name)}">`);
        const kids=vlans.filter(v=>v.interface===i.name);
        if(!hasAnyIp(i)&&ifDyn(i)==='pppoe') L.push(`          <!-- ${esc(reviewDyn(i))} -->`);
        if(hasAnyIp(i)||paDhcp(i)||kids.length){
          L.push('          <layer3>');
          if(hasAnyIp(i)) L.push(`            <ip>${ipEntries(i)}</ip>`);
          else if(paDhcp(i)) L.push(`            ${PA_DHCP}`);
          if(kids.length){
            L.push('            <units>');
            kids.forEach(v=>{
              const vip=hasAnyIp(v)?`<ip>${ipEntries(v)}</ip>`:paDhcp(v)?PA_DHCP:'';
              L.push(`              <entry name="${esc(v.name)}"><tag>${esc(v.vlanId)}</tag>${vip}</entry>`);
            });
            L.push('            </units>');
          }
          L.push('          </layer3>');
        }
        if(i.desc&&i.desc!=='-') L.push(`          <comment>${esc(i.desc)}</comment>`);
        L.push('        </entry>');
      });
      vlans.filter(v=>!physicals.some(i=>i.name===v.interface)).forEach(v=>{
        L.push(`        <entry name="${esc(v.name)}">`);
        if(hasAnyIp(v)) L.push(`          <layer3><ip>${ipEntries(v)}</ip></layer3>`);
        else if(paDhcp(v)) L.push(`          <layer3>${PA_DHCP}</layer3>`);
        if(v.desc&&v.desc!=='-') L.push(`          <comment>${esc(v.desc)}</comment>`);
        L.push('        </entry>');
      });
      L.push('      </ethernet></interface>');
    }
    // Routes
    const sroutes=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    const ospf=parsed.routes.find(r=>r.type==='ospf');
    const bgp2=parsed.routes.find(r=>r.type==='bgp');
    L.push('      <virtual-router><entry name="default">');
    if(sroutes.length) {
      L.push('        <routing-table><ip><static-route>');
      sroutes.forEach(r=>{ const dst=routeCidr(r.dst); L.push(`          <entry name="${esc(r.comment&&r.comment!=='-'?r.comment:'route-'+r.id)}"><destination>${esc(dst)}</destination>${r.gateway&&r.gateway!=='-'&&r.gateway!=='blackhole'?`<nexthop><ip-address>${esc(r.gateway)}</ip-address></nexthop>`:''}<admin-dist>${esc(r.distance||'10')}</admin-dist></entry>`); });
      L.push('        </static-route></ip></routing-table>');
    }
    if(ospf) L.push(`        <ospf><enable>yes</enable>${ospf.routerId?`<router-id>${esc(ospf.routerId)}</router-id>`:''}</ospf>`);
    if(bgp2) L.push(`        <bgp><enable>yes</enable><local-as>${esc(bgp2.as||'65000')}</local-as>${bgp2.routerId?`<router-id>${esc(bgp2.routerId)}</router-id>`:''}</bgp>`);
    L.push('      </entry></virtual-router>');
    // IKE gateways
    const ivpns=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    if(ivpns.length) {
      L.push('      <ike><gateway>');
      ivpns.forEach(v=>{ const [e,h]=splitProp(v.proposal); L.push(`        <entry name="${esc('IKE-'+v.name)}"><peer-address><ip>${esc(v.remote||'0.0.0.0')}</ip></peer-address><interface>${esc(v.iface||'ethernet1/1')}</interface><authentication><pre-shared-key><key>CHANGE_ME</key></pre-shared-key></authentication><version>${v.ikeVer==='2'?'ikev2':'ikev1'}</version><nat-traversal><enable>${v.natTraversal==='enable'?'yes':'no'}</enable></nat-traversal></entry>`); });
      L.push('      </gateway></ike>');
      L.push('      <ipsec><tunnel>');
      ivpns.forEach(v=>{ L.push(`        <entry name="${esc(v.name)}"><auto-key><ike-gateway><entry name="${esc('IKE-'+v.name)}"/></ike-gateway>${v.phase2&&v.phase2.length?v.phase2.map(p2=>`<proxy-id><entry name="${esc(p2.name||'proxy1')}">${p2.localSub&&p2.localSub!=='-'?`<local>${esc(subCidr(p2.localSub))}</local>`:''}${p2.remoteSub&&p2.remoteSub!=='-'?`<remote>${esc(subCidr(p2.remoteSub))}</remote>`:''}</entry></proxy-id>`).join(''):''}</auto-key></entry>`); });
      L.push('      </tunnel></ipsec>');
    }
    L.push('    </network>');
    L.push('    <vsys><entry name="vsys1">');
    // Zones
    const zones=new Set(['untrust','trust','dmz']);
    parsed.interfaces.forEach(i=>{ const z=mapZone(i.role,'paloalto'); if(z) zones.add(z); });
    L.push('      <zone>');
    zones.forEach(z=>{ const zIfs=parsed.interfaces.filter(i=>mapZone(i.role,'paloalto')===z).map(i=>i.name); L.push(`        <entry name="${esc(z)}"><network><layer3>${zIfs.map(ii=>`<member>${esc(ii)}</member>`).join('')}</layer3></network></entry>`); });
    L.push('      </zone>');
    // Address objects
    if(parsed.addresses.length) {
      L.push('      <address>');
      parsed.addresses.filter(a=>a.category==='address'||a.category==='address6').forEach(a=>{
        L.push(`        <entry name="${esc(a.name)}">`);
        if(a.type==='fqdn') L.push(`          <fqdn>${esc(a.fqdn)}</fqdn>`);
        else if(a.type==='iprange') L.push(`          <ip-range>${esc(a.startIp+'-'+a.endIp)}</ip-range>`);
        else { L.push(`          <ip-netmask>${esc(addrCidr(a))}</ip-netmask>`); }
        if(a.comment&&a.comment!=='-') L.push(`          <description>${esc(a.comment)}</description>`);
        L.push('        </entry>');
      });
      L.push('      </address>');
      if(parsed.addresses.filter(a=>a.category==='address-group'||a.category==='address-group6').length) {
        L.push('      <address-group>');
        topoGroups(parsed.addresses.filter(a=>a.category==='address-group'||a.category==='address-group6')).forEach(g=>{ L.push(`        <entry name="${esc(g.name)}"><static>${sl(g.members).map(m=>`<member>${esc(m)}</member>`).join('')}</static></entry>`); });
        L.push('      </address-group>');
      }
    }
    // Services
    const csvcs=parsed.services.filter(s=>s.category==='custom');
    if(csvcs.length) {
      L.push('      <service>');
      csvcs.forEach(s=>{ const p=(s.proto||'TCP').toLowerCase(); const port=p.includes('udp')?(s.udpPorts!=='-'?s.udpPorts:s.tcpPorts):(s.tcpPorts!=='-'?s.tcpPorts:s.udpPorts); L.push(`        <entry name="${esc(s.name)}"><protocol><${p.includes('udp')?'udp':'tcp'}><port>${esc(port||'0')}</port></${p.includes('udp')?'udp':'tcp'}></protocol></entry>`); });
      L.push('      </service>');
    }
    const sgrps2=parsed.services.filter(s=>s.category==='group');
    if(sgrps2.length) { L.push('      <service-group>'); topoGroups(sgrps2).forEach(g=>L.push(`        <entry name="${esc(g.name)}"><members>${sl(g.members).map(m=>`<member>${esc(m)}</member>`).join('')}</members></entry>`)); L.push('      </service-group>'); }
    // Schedules
    if(parsed.schedules.length) { L.push('      <schedule>'); parsed.schedules.forEach(s=>{ L.push(`        <entry name="${esc(s.name)}"><recurring><weekly><monday><member>${esc(s.start||'08:00')}-${esc(s.end||'18:00')}</member></monday></weekly></recurring></entry>`); }); L.push('      </schedule>'); }
    // NAT
    const nats2=parsed.nat;
    if(nats2.length) { L.push('      <nat><rules>'); nats2.filter(n=>n.type==='ippool').forEach(n=>{ L.push(`        <entry name="${esc(n.name)}"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><source-translation><dynamic-ip-and-port><translated-address><member>${esc(n.startIp||'-')}</member></translated-address></dynamic-ip-and-port></source-translation></entry>`); }); nats2.filter(n=>n.type==='vip').forEach(n=>{
      // 目的位址必須是對外位址（原本寫 any，等於所有進來的流量都轉到內部主機，2026-10-16）；對外埠需要服務物件，
      // 轉換器沒有產生對應物件，有埠時輸出為停用並註明，請人工補上 service
      const ext=n.extIp&&n.extIp!=='-'&&!/^0\.0\.0\.0/.test(n.extIp)?n.extIp:'';
      const port=n.extPort&&n.extPort!=='-'?n.extPort:'';
      const review=!ext||port;
      L.push(`        <entry name="${esc(n.name)}"><from><member>untrust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>${esc(ext||'any')}</member></destination><service>any</service><destination-translation><translated-address>${esc(n.mapIp||'-')}</translated-address>${n.mapPort&&n.mapPort!=='-'?`<translated-port>${esc(n.mapPort)}</translated-port>`:''}</destination-translation>${review?`<disabled>yes</disabled><description>${esc(`REVIEW: ${!ext?'external address unknown':`external port ${port} needs a service object`} - rule disabled`)}</description>`:''}</entry>`); }); L.push('      </rules></nat>'); }
    // Users
    const ulist2=parsed.users.filter(u=>u.type==='admin'||u.type==='local');
    if(ulist2.length) { L.push('      <local-user-database><user>'); ulist2.forEach(u=>L.push(`        <entry name="${esc(u.name)}"><phash>PLACEHOLDER</phash></entry>`)); L.push('      </user></local-user-database>'); }
    // GlobalProtect (SSL-VPN)
    const sslvpn2=parsed.vpn.find(v=>v.type==='ssl-vpn');
    if(sslvpn2) { L.push('      <global-protect><gateway><entry name="GP-Gateway">'); L.push(`        <interface>${esc(sslvpn2.iface||'ethernet1/1')}</interface>`); if(sslvpn2.ipPool&&sslvpn2.ipPool!=='-') L.push(`        <tunnel-settings><ip-pool><entry name="${esc(sslvpn2.ipPool)}"/></ip-pool></tunnel-settings>`); L.push('      </entry></gateway></global-protect>'); }
    // Security rules
    if(parsed.policies.length) {
      L.push('      <security><rules>');
      const polNames=uniqPolicyNames(parsed.policies);
      parsed.policies.forEach((p,pi)=>{ L.push(`        <entry name="${esc(polNames[pi])}"${p.status==='disable'?' disabled="yes"':''}>`); const srcZ=typeof p.srcIntf==='string'?p.srcIntf.split(','):['trust']; const dstZ=typeof p.dstIntf==='string'?p.dstIntf.split(','):['untrust']; L.push(`          <from>${srcZ.map(z=>`<member>${esc(mapZone(z.trim(),'paloalto'))}</member>`).join('')||'<member>any</member>'}</from>`); L.push(`          <to>${dstZ.map(z=>`<member>${esc(mapZone(z.trim(),'paloalto'))}</member>`).join('')||'<member>any</member>'}</to>`); const sa2=sl(p.srcAddr); const da2=sl(p.dstAddr); const sv2=sl(p.service); L.push(`          <source>${sa2.length?sa2.map(a=>`<member>${esc(a)}</member>`).join(''):'<member>any</member>'}</source>`); L.push(`          <destination>${da2.length?da2.map(a=>`<member>${esc(a)}</member>`).join(''):'<member>any</member>'}</destination>`); L.push(`          <service>${sv2.length?sv2.map(s=>`<member>${esc(s)}</member>`).join(''):'<member>any</member>'}</service>`); L.push(`          <application><member>any</member></application>`); L.push(`          <action>${mapAction(p.action,'paloalto')}</action>`); if(p.logtraffic&&p.logtraffic!=='disable') L.push('          <log-end>yes</log-end>'); if(p.schedule&&p.schedule!=='always'&&p.schedule!=='-') L.push(`          <schedule>${esc(p.schedule)}</schedule>`); if(p.utm) { if(p.utm.av&&p.utm.av!=='-') L.push(`          <profile-setting><virus>${esc(p.utm.av)}</virus></profile-setting>`); } if(p.comments&&p.comments!=='-') L.push(`          <description>${esc(p.comments)}</description>`); L.push('        </entry>'); });
      L.push('      </rules></security>');
    }
    L.push('    </entry></vsys>');
    L.push('  </entry></devices>');
    L.push('</config>');
    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → Juniper SRX Junos
  // ══════════════════════════════════════════════════════════════════════════
  function toJuniper(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push(`## ${hdr(parsed.vendor||'?','Juniper SRX Junos',d.hostname)}`);
    L.push('');
    // system
    L.push('system {');
    L.push(`${I(1)}host-name ${qstr(d.hostname)};`);
    L.push(`${I(1)}time-zone Asia/Taipei;`);
    parsed.users.filter(u=>u.type==='admin'||u.type==='local').forEach(u=>{
      const cls=u.accessLevel==='super-admin'?'super-user':u.accessLevel==='read-only'?'read-only':'operator';
      L.push(`${I(1)}login { user ${u.name} { class ${cls}; authentication { encrypted-password "CHANGE_ME"; } } }`);
    });
    parsed.users.filter(u=>u.type==='radius-server').forEach(u=>{
      L.push(`${I(1)}radius-server ${u.server||u.name} { port ${u.port||'1812'}; secret "CHANGE_ME"; }`);
    });
    L.push('}'); L.push('');

    // HA（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：chassis cluster，比照 parseHa()
    // 已查證的官方文件語法。mode 固定為 chassis-cluster（parser 端偵測到 cluster{} 區塊即
    // 視為啟用，非讀取自欄位值，故此處不輸出 mode 對應指令，parser 本就不依賴它）
    if(parsed.ha&&parsed.ha.enabled){
      const ha=parsed.ha;
      L.push('chassis {');
      L.push(`${I(1)}cluster {`);
      const rethM=ha.syncInterface&&ha.syncInterface!=='-'?ha.syncInterface.match(/reth-count\s+(\d+)/):null;
      if(rethM) L.push(`${I(2)}reth-count ${rethM[1]};`);
      if(ha.groupId&&ha.groupId!=='-'){
        L.push(`${I(2)}redundancy-group ${ha.groupId} {`);
        if(ha.priority&&ha.priority!=='-') L.push(`${I(3)}node 0 priority ${ha.priority};`);
        L.push(`${I(2)}}`);
      }
      L.push(`${I(1)}}`);
      L.push('}'); L.push('');
    }

    // interfaces
    if(parsed.interfaces.length) {
      L.push('interfaces {');
      const grp={};
      parsed.interfaces.forEach(i=>{ const b=i.name.includes('.')?i.name.split('.')[0]:i.name; const u2=i.name.includes('.')?i.name.split('.')[1]:'0'; (grp[b]=grp[b]||[]).push({...i,_u:u2}); });
      Object.entries(grp).forEach(([base,units])=>{
        const f=units[0];
        L.push(`${I(1)}${base} {`);
        if(f.desc&&f.desc!=='-') L.push(`${I(2)}description "${qstr(f.desc)}";`);
        if(f.mtu&&f.mtu!=='1500') L.push(`${I(2)}mtu ${f.mtu};`);
        if(f.status==='down') L.push(`${I(2)}disable;`);
        units.forEach(u2=>{
          L.push(`${I(2)}unit ${u2._u} {`);
          if(u2.vlanId&&u2.vlanId!=='-') L.push(`${I(3)}vlan-id ${u2.vlanId};`);
          // 次要IP（2026-08-18 補上輸出端，官方 Junos "Protocol Family and Interface Address
          // Properties" 確認同一 family inet {} 區塊內重複宣告 address 陳述式即為附加式次要IP，
          // 無 secondary 關鍵字，與 parser 端既有 _addrListToSecondaryIps() 語法對稱）
          if(u2.secondaryIps&&u2.secondaryIps.length){
            L.push(`${I(3)}family inet {`);
            if(u2.ip&&u2.ip!=='-'&&u2.ip!=='DHCP') L.push(`${I(4)}address ${cidr(u2.ip,u2.mask)};`);
            u2.secondaryIps.forEach(s=>L.push(`${I(4)}address ${cidr(s.ip,s.mask)};`));
            L.push(`${I(3)}}`);
          } else if(u2.ip&&u2.ip!=='-'&&u2.ip!=='DHCP') L.push(`${I(3)}family inet { address ${cidr(u2.ip,u2.mask)}; }`);
          // DHCP（XN287）：Junos family inet { dhcp; }；PPPoE 需 pp0 介面，只留 REVIEW 註記
          else if(ifDyn(u2)==='dhcp') L.push(`${I(3)}family inet { dhcp; }`);
          else if(ifDyn(u2)) L.push(`${I(3)}/* ${reviewDyn(u2)} */`);
          L.push(`${I(2)}}`);
        });
        L.push(`${I(1)}}`);
      });
      L.push('}'); L.push('');
    }

    // routing-options
    const sr2=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    const ospf2=parsed.routes.find(r=>r.type==='ospf');
    const bgp3=parsed.routes.find(r=>r.type==='bgp');
    if(sr2.length||ospf2||bgp3) {
      L.push('routing-options {');
      if(bgp3) { L.push(`${I(1)}autonomous-system ${bgp3.as||'65000'};`); if(bgp3.routerId) L.push(`${I(1)}router-id ${bgp3.routerId};`); }
      if(sr2.length) {
        L.push(`${I(1)}static {`);
        sr2.forEach(r=>{ const dst=routeCidr(r.dst); L.push(r.blackhole==='enable'?`${I(2)}route ${dst} discard;`:`${I(2)}route ${dst} next-hop ${r.gateway};`); });
        L.push(`${I(1)}}`);
      }
      L.push('}'); L.push('');
    }

    // applications
    const cSvcs2=parsed.services.filter(s=>s.category==='custom');
    if(cSvcs2.length) {
      L.push('applications {');
      cSvcs2.forEach(s=>{
        L.push(`${I(1)}application ${s.name} {`);
        const p=(s.proto||'TCP').toLowerCase();
        if(p.includes('icmp')){ L.push(`${I(2)}protocol icmp;`); if(s.icmpType&&s.icmpType!=='-') L.push(`${I(2)}icmp-type ${s.icmpType};`); }
        else { L.push(`${I(2)}protocol ${p.includes('udp')?'udp':'tcp'};`); const port2=p.includes('udp')?(s.udpPorts!=='-'?s.udpPorts:s.tcpPorts):(s.tcpPorts!=='-'?s.tcpPorts:s.udpPorts); if(port2&&port2!=='-') L.push(`${I(2)}destination-port ${port2};`); }
        L.push(`${I(1)}}`);
      });
      const sgN=new Set(parsed.services.filter(s=>s.category==='group').map(g=>g.name));
      topoGroups(parsed.services.filter(s=>s.category==='group')).forEach(g=>{ L.push(`${I(1)}application-set ${g.name} {`); sl(g.members).forEach(m=>L.push(`${I(2)}${sgN.has(m)?'application-set':'application'} ${m};`)); L.push(`${I(1)}}`); });
      L.push('}'); L.push('');
    }

    // security
    L.push('security {');
    // zones + address-book
    const jZones=new Set(['trust','untrust','dmz']);
    parsed.interfaces.forEach(i=>jZones.add(mapZone(i.role,'juniper')));
    L.push(`${I(1)}zones {`);
    jZones.forEach(z=>{
      const zIfs=parsed.interfaces.filter(i=>mapZone(i.role,'juniper')===z&&((i.ip&&i.ip!=='-'&&i.ip!=='DHCP')||ifDyn(i)==='dhcp')).map(i=>i.name.includes('.')?i.name:i.name+'.0');
      L.push(`${I(2)}security-zone ${z} {`);
      L.push(`${I(3)}host-inbound-traffic { system-services { ping; ssh; } }`);
      if(zIfs.length){L.push(`${I(3)}interfaces {`); zIfs.forEach(ii=>L.push(`${I(4)}${ii};`)); L.push(`${I(3)}}`);}
      // address book：_vdom/vsys 是來源廠牌（FortiGate VDOM／PaloAlto vsys）的內部管理域
      // 概念，跟 Juniper zone（trust/untrust/dmz）完全是兩回事，mapZone(a._vdom,'juniper')
      // 對 'root'/'vsys1' 這類單一VDOM/vsys預設值無法命中任何真正的 zone 名稱，導致這裡
      // 的過濾條件對每個 zone 恆為空集合——FortiGate/PaloAlto 是本工具最主流的兩個來源
      // （皆預設單一VDOM/vsys），只要用了具名位址物件，轉出的 Junos 設定的 address-book
      // 就會完全缺漏、policy 卻仍引用其名稱，commit 必定失敗。改為比照 Check Point 來源
      // （原本 _vdom 恆為空字串）既有行為，全部位址物件複製進每個 zone 的 address-book，
      // 不再嘗試用 _vdom/vsys 猜測 zone 歸屬（2026-09 全功能審查發現）
      const zA=parsed.addresses.filter(a=>a.category==='address'||a.category==='address6');
      const zG=z==='trust'?parsed.addresses.filter(a=>a.category==='address-group'||a.category==='address-group6'):[];
      if(zA.length||zG.length){
        L.push(`${I(3)}address-book {`);
        zA.forEach(a=>{ if(a.type==='iprange') L.push(`${I(4)}address ${a.name} range-address ${a.startIp} to ${a.endIp};`); else if(a.type==='fqdn') L.push(`${I(4)}address ${a.name} dns-name ${a.fqdn};`); else { const s2=(a.subnet&&a.subnet!=='-')?addrCidr(a):(a.ip&&!String(a.ip).includes(':')?cidr(a.ip,a.mask):addrCidr(a)); L.push(`${I(4)}address ${a.name} ${s2};`); } });
        // 成員是另一個 address-set 時寫 address-set（Junos 巢狀 address-set），群組依成員排序（XN147）
        const zGN=new Set(zG.map(g=>g.name));
        topoGroups(zG).forEach(g=>{L.push(`${I(4)}address-set ${g.name} {`); sl(g.members).forEach(m=>L.push(`${I(5)}${zGN.has(m)?'address-set':'address'} ${m};`)); L.push(`${I(4)}}`);});
        L.push(`${I(3)}}`);
      }
      L.push(`${I(2)}}`);
    });
    L.push(`${I(1)}}`);L.push('');

    // policies
    if(parsed.policies.length){
      const pg={};
      const polNameOf=new Map(uniqPolicyNames(parsed.policies).map((n,i)=>[parsed.policies[i],n]));
      parsed.policies.forEach(p=>{ const s=mapZone(p.srcIntf,'juniper')||'trust', dt=mapZone(p.dstIntf,'juniper')||'untrust'; const k=`from-zone ${s} to-zone ${dt}`; (pg[k]=pg[k]||[]).push(p); });
      L.push(`${I(1)}policies {`);
      Object.entries(pg).forEach(([zk,pols])=>{
        L.push(`${I(2)}${zk} {`);
        pols.forEach(p=>{
          // 停用規則用 Junos 的「inactive:」前綴（deactivate 後的顯示格式）
          L.push(`${I(3)}${p.status==='disable'?'inactive: ':''}policy ${polNameOf.get(p).replace(/[\s"]/g,'-')} {`);
          L.push(`${I(4)}match {`);
          (sl(p.srcAddr).length?sl(p.srcAddr):['any']).forEach(a=>L.push(`${I(5)}source-address ${a};`));
          (sl(p.dstAddr).length?sl(p.dstAddr):['any']).forEach(a=>L.push(`${I(5)}destination-address ${a};`));
          (sl(p.service).length?sl(p.service):['any']).forEach(s=>L.push(`${I(5)}application ${s};`));
          L.push(`${I(4)}}`);
          L.push(`${I(4)}then {`);
          if(p.action==='accept'){L.push(`${I(5)}permit;`);}else{L.push(`${I(5)}deny;`);}
          if(p.logtraffic&&p.logtraffic!=='disable') L.push(`${I(5)}log { session-close; }`);
          L.push(`${I(4)}}`);
          L.push(`${I(3)}}`);
        });
        L.push(`${I(2)}}`);
      });
      L.push(`${I(1)}}`);L.push('');
    }

    // nat
    const dn=parsed.nat.filter(n=>n.type==='vip');
    const sn=parsed.nat.filter(n=>n.type==='ippool');
    if(dn.length||sn.length){
      L.push(`${I(1)}nat {`);
      // XN163：pool 放在 destination 下（不可在 rule-set 內）；轉埠寫 destination-port／pool port；
      // 沒有外部位址、埠號不是單一數字時輸出 inactive: 並註記 REVIEW（Junos 目的 NAT 規則必須有目的位址）
      if(dn.length){
        const h32=a=>{const v=String(a||'').trim();return !v||v==='-'?'':(v.includes('/')?v:(v.includes(':')?v+'/128':v+'/32'));};
        L.push(`${I(2)}destination {`);
        const rules=[];
        dn.forEach((n,i2)=>{
          const ext=h32(n.extIp), map=h32(n.mapIp);
          const pf=n.portFwd==='enable'&&n.extPort&&n.extPort!=='-';
          const ep=String(n.extPort||''), mp=String(n.mapPort&&n.mapPort!=='-'?n.mapPort:ep);
          const pr=String(n.proto||'').toLowerCase();
          const why=!ext?'no external address':!map?'no mapped address':pf&&!(/^\d+$/.test(ep)&&/^\d+$/.test(mp))?`port ${ep} is not a single port`:pf&&pr!=='tcp'&&pr!=='udp'?`port ${ep} without a known protocol`:'';
          L.push(`${I(3)}pool dp${i2+1} { address ${map||'0.0.0.0/32'}${pf&&!why?` port ${mp}`:''}; }`);
          rules.push({n,i2,ext,pf:pf&&!why,ep,pr,why});
        });
        L.push(`${I(3)}rule-set dnat-rs {`,`${I(4)}from zone untrust;`);
        rules.forEach(({n,i2,ext,pf,ep,pr,why})=>{
          if(why) L.push(`${I(4)}/* REVIEW: ${why} - rule set inactive - ${String(n.name||'').replace(/[;{}"'#]|\*\/|\/\*/g,'')} */`);
          L.push(`${I(4)}${why?'inactive: ':''}rule r${i2+1} { match { destination-address ${ext||'0.0.0.0/0'};${pf?` destination-port ${ep}; protocol ${pr};`:''} } then { destination-nat { pool { dp${i2+1}; } } } }`);
        });
        L.push(`${I(3)}}`,`${I(2)}}`);
      }
      if(sn.length){L.push(`${I(2)}source { rule-set snat-rs { from zone trust; to zone untrust;`); sn.forEach((n,i2)=>{L.push(`${I(3)}rule r${i2+1} { match { source-address 0.0.0.0/0; } then { source-nat { ${n.startIp&&n.startIp!=='-'?`pool { sp${i2+1}; }`:'interface;'} } } }`); if(n.startIp&&n.startIp!=='-') L.push(`${I(3)}pool sp${i2+1} { address ${n.startIp}${n.endIp&&n.endIp!=='-'?' to '+n.endIp:''}; }`); }); L.push(`${I(2)}} }`); }
      L.push(`${I(1)}}`);L.push('');
    }

    // ike/ipsec
    const iv2=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    if(iv2.length){
      L.push(`${I(1)}ike {`);
      iv2.forEach((v,vi)=>{
        const [e2,h2]=splitProp(v.proposal);
        L.push(`${I(2)}proposal ikp-${vi} { authentication-method ${v.authMethod==='psk'?'pre-shared-keys':'rsa-signatures'}; dh-group ${normDH(v.dhgrp,'juniper')}; authentication-algorithm ${normHash(h2,'juniper')}; encryption-algorithm ${normEnc(e2,'juniper')}; lifetime-seconds ${v.lifetime||'28800'}; }`);
        L.push(`${I(2)}policy ikpol-${vi} { mode main; proposals ikp-${vi}; ${v.authMethod==='psk'?'pre-shared-key ascii-text "CHANGE_ME_PSK";':''} }`);
        L.push(`${I(2)}gateway ikg-${vi} { address ${v.remote||'0.0.0.0'}; external-interface ${v.iface||'ge-0/0/0.0'}; ike-policy ikpol-${vi}; version ${v.ikeVer==='2'?'v2-only':'v1-only'}; }`);
      });
      L.push(`${I(1)}}`);
      L.push(`${I(1)}ipsec {`);
      iv2.forEach((v,vi)=>{
        const p2s=v.phase2&&v.phase2.length?v.phase2:[{name:v.name+'-P2',proposal:v.proposal,dhgrp:v.dhgrp,lifetime:'3600',localSub:'-',remoteSub:'-',pfs:'enable'}];
        p2s.forEach((p2,pi)=>{
          const [pe2,ph2]=splitProp(p2.proposal||v.proposal);
          L.push(`${I(2)}proposal isp-${vi}-${pi} { protocol esp; authentication-algorithm ${normHash(ph2,'juniper')}; encryption-algorithm ${normEnc(pe2,'juniper')}; lifetime-seconds ${p2.lifetime||'3600'}; }`);
          L.push(`${I(2)}policy isppol-${vi}-${pi} { perfect-forward-secrecy { keys ${normDH(p2.dhgrp||v.dhgrp,'juniper')}; } proposals isp-${vi}-${pi}; }`);
          L.push(`${I(2)}vpn ${v.name} { bind-interface st0.${vi}; ike { gateway ikg-${vi}; ipsec-policy isppol-${vi}-${pi}; }`);
          if(p2.localSub&&p2.localSub!=='-'){const ls=subCidr(p2.localSub); const rs=p2.remoteSub&&p2.remoteSub!=='-'?subCidr(p2.remoteSub):''; L.push(`${I(3)}traffic-selector ts0 { local-ip ${ls}; remote-ip ${rs||'0.0.0.0/0'}; }`);}
          L.push(`${I(2)}}`);
        });
      });
      L.push(`${I(1)}}`);
    }
    L.push('}'); // close security
    L.push('');
    // protocols
    if(ospf2||bgp3){
      L.push('protocols {');
      if(ospf2) L.push(`${I(1)}ospf { ${ospf2.routerId?'router-id '+ospf2.routerId+';':''} area 0.0.0.0 { interface ge-0/0/1.0; } }`);
      if(bgp3) L.push(`${I(1)}bgp { local-as ${bgp3.as||'65000'}; ${bgp3.routerId?'router-id '+bgp3.routerId+';':''} }`);
      L.push('}');
    }
    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → pfSense config.xml
  // ══════════════════════════════════════════════════════════════════════════
  function toPfsense(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push('<?xml version="1.0"?>');
    L.push(`<!-- ${hdr(parsed.vendor||'?','pfSense config.xml',d.hostname)} -->`);
    L.push('<pfsense>');
    L.push('  <system>');
    L.push(`    <hostname>${esc(d.hostname)}</hostname>`);
    L.push('    <domain>local</domain><platform>pfSense</platform><version>2.7.2</version>');
    L.push('    <timeservers>pool.ntp.org</timeservers><timezone>Asia/Taipei</timezone>');
    // users
    parsed.users.filter(u=>u.type==='admin'||u.type==='local').forEach(u=>{
      L.push('    <user>');
      L.push(`      <name>${esc(u.name)}</name>`);
      L.push(`      <descr>${esc(u.comment&&u.comment!=='-'?u.comment:u.email&&u.email!=='-'?u.email:'')}</descr>`);
      L.push('      <bcrypt-hash>CHANGE_ME</bcrypt-hash>');
      if(u.email&&u.email!=='-') L.push(`      <email>${esc(u.email)}</email>`);
      if(u.accessLevel==='super-admin') L.push('      <scope>system</scope>\n      <priv>page-all</priv>');
      if(u.twoFactor&&u.twoFactor!=='disable') L.push('      <otp_seed>CHANGE_ME</otp_seed>');
      L.push('    </user>');
    });
    parsed.users.filter(u=>u.type==='group').forEach(g=>{
      L.push(`    <group><name>${esc(g.name)}</name><scope>local</scope>`);
      sl(g.members).forEach(m=>L.push(`      <member>${esc(m)}</member>`));
      L.push('    </group>');
    });
    parsed.users.filter(u=>u.type==='ldap-server').forEach(u=>{
      L.push(`    <authserver><type>ldap</type><name>${esc(u.name)}</name><host>${esc(u.server)}</host><port>${esc(u.port||'389')}</port><base_dn>${esc(u.dn||'-')}</base_dn>${u.bindDn&&u.bindDn!=='-'?`<binddn>${esc(u.bindDn)}</binddn>`:''}</authserver>`);
    });
    parsed.users.filter(u=>u.type==='radius-server').forEach(u=>{
      L.push(`    <authserver><type>radius</type><name>${esc(u.name)}</name><host>${esc(u.server)}</host><radius_auth_port>${esc(u.port||'1812')}</radius_auth_port></authserver>`);
    });
    L.push('  </system>');

    // interfaces
    // 2026-07-24 修復：原本 pfIfKeys 陣列只有 8 筆、.slice(0,8) 直接砍掉多餘介面，超過 8 個
    // 的介面（含其上的 VLAN 子介面）會靜默消失、無任何提示。pfSense 的 <interfaces> schema
    // 本身沒有數量上限（optN 可無限延伸），拿掉截斷；同時修正 key 產生公式的既有 off-by-one
    // （原本 fallback "opt${idx}" 在 idx=8 時會產生 "opt8"，直接跳過 "opt7"）
    const pfIfKey=idx=>idx===0?'wan':idx===1?'lan':`opt${idx-1}`;
    L.push('  <interfaces>');
    // 次要IP（2026-08-18 補上輸出端，累積各介面的內部代稱 key，供迴圈結束後組裝 <virtualip>
    // 區塊時引用；官方 docs.netgate.com "Virtual IP Addresses" 確認 IP Alias 是獨立於
    // <interfaces> 之外的頂層區塊，非巢狀在介面本身內，與 parser 端既有 parseSecondaryIps() 對稱）
    const pfSecondaryVips=[];
    parsed.interfaces.forEach((ifc,idx)=>{
      const key=pfIfKey(idx);
      L.push(`    <${key}>`);
      L.push(`      <if>${esc(ifc.name)}</if>`);
      L.push(`      <descr>${esc(ifc.alias&&ifc.alias!=='-'?ifc.alias:ifc.role||key.toUpperCase())}</descr>`);
      if(ifc.ip&&ifc.ip!=='-'&&ifc.ip!=='DHCP'){ L.push(`      <ipaddr>${esc(ifc.ip)}</ipaddr><subnet>${bits(ifc.mask)}</subnet>`); }
      else if(ifDyn(ifc)==='dhcp') L.push('      <ipaddr>dhcp</ipaddr>');
      else if(ifDyn(ifc)) L.push(`      <!-- ${esc(reviewDyn(ifc))} -->`);
      if(ifc.status!=='down'&&ifc.status!=='Disable') L.push('      <enable></enable>');
      if(ifc.mtu&&ifc.mtu!=='1500') L.push(`      <mtu>${esc(ifc.mtu)}</mtu>`);
      L.push(`    </${key}>`);
      (ifc.secondaryIps||[]).forEach(s=>pfSecondaryVips.push({key,ip:s.ip,bits:bits(s.mask)}));
    });
    L.push('  </interfaces>');
    if(pfSecondaryVips.length){
      L.push('  <virtualip>');
      pfSecondaryVips.forEach(v=>{
        L.push('    <vip>');
        L.push('      <mode>ipalias</mode>');
        L.push(`      <interface>${esc(v.key)}</interface>`);
        L.push(`      <subnet>${esc(v.ip)}</subnet>`);
        L.push(`      <subnet_bits>${v.bits}</subnet_bits>`);
        L.push('    </vip>');
      });
      L.push('  </virtualip>');
    }

    // gateways：原本只為預設路由建 GW_WAN，其餘路由一律引用 GW_WAN，下一跳全部變成預設閘道；
    // 改為每個下一跳各建一個 gateway_item（預設路由的為 GW_WAN），路由引用對應名稱
    const sroutesAll=parsed.routes.filter(r=>(r.type==='static'||r.type==='default'||r.type==='static6')&&r.gateway&&r.gateway!=='-'&&r.gateway!=='blackhole');
    const isDefDst=r=>routeCidr(r.dst)==='0.0.0.0/0';
    const defRoute=sroutesAll.find(isDefDst);
    const gwName={};
    if(defRoute) gwName[defRoute.gateway]='GW_WAN';
    sroutesAll.forEach(r=>{ if(!gwName[r.gateway]) gwName[r.gateway]='GW_'+r.gateway.replace(/[^A-Za-z0-9]/g,'_'); });
    const gwKeys=Object.keys(gwName);
    if(gwKeys.length){
      L.push('  <gateways>');
      gwKeys.forEach(g=>L.push(`    <gateway_item><name>${esc(gwName[g])}</name><gateway>${esc(g)}</gateway><interface>${gwName[g]==='GW_WAN'?'wan':'lan'}</interface>${gwName[g]==='GW_WAN'?'<defaultgw>yes</defaultgw>':''}</gateway_item>`));
      L.push('  </gateways>');
    }

    // static routes（預設路由由 gateway_item 的 defaultgw 表示，不另列）
    const sroutes2=sroutesAll.filter(r=>!isDefDst(r));
    if(sroutes2.length){ L.push('  <staticroutes>'); sroutes2.forEach(r=>{ const dst2=r.dst.includes(':')?r.dst:routeCidr(r.dst); L.push(`    <route><network>${esc(dst2)}</network><gateway>${esc(gwName[r.gateway])}</gateway><descr>${esc(r.comment)}</descr>${r.status==='disable'?'<disabled></disabled>':''}</route>`); }); L.push('  </staticroutes>'); }

    // aliases
    const allAddrs2=parsed.addresses.filter(a=>a.category==='address');
    const allGrps2=parsed.addresses.filter(a=>a.category==='address-group');
    const allSvcs2=parsed.services.filter(s=>s.category==='custom');
    if(allAddrs2.length||allGrps2.length||allSvcs2.length){
      L.push('  <aliases>');
      allAddrs2.forEach(a=>{
        L.push(`    <alias><name>${esc(a.name)}</name>`);
        if(a.type==='fqdn') L.push(`      <type>url</type><address>${esc(a.fqdn)}</address>`);
        else if(a.type==='iprange') L.push(`      <type>host</type><address>${esc(a.startIp+'-'+a.endIp)}</address>`);
        else { const s3=addrCidr(a); L.push(`      <type>${s3.endsWith('/32')?'host':'network'}</type><address>${esc(s3)}</address>`); }
        L.push(`      <descr>${esc(a.comment&&a.comment!=='-'?a.comment:'')}</descr></alias>`);
      });
      allGrps2.forEach(g=>L.push(`    <alias><name>${esc(g.name)}</name><type>host</type><address>${esc(sl(g.members).join(' '))}</address><descr>${esc(g.comment&&g.comment!=='-'?g.comment:'')}</descr></alias>`));
      allSvcs2.forEach(s=>{ const ports2=(s.tcpPorts&&s.tcpPorts!=='-'?s.tcpPorts:s.udpPorts&&s.udpPorts!=='-'?s.udpPorts:'').replace(/,\s*/g,' '); L.push(`    <alias><name>${esc(s.name)}</name><type>port</type><address>${esc(ports2)}</address><descr>${esc(s.comment&&s.comment!=='-'?s.comment:'')}</descr></alias>`); });
      L.push('  </aliases>');
    }

    // firewall rules
    if(parsed.policies.length){
      L.push('  <filter>');
      // 服務原本直接把名稱當協定（HTTPS → <protocol>https</protocol>），改為解析成協定＋目的埠；
      // 多個來源／目的／服務逐一展開成多條規則
      splitPolicies(parsed.policies).forEach(p=>{
        const sv=resolveSvc(sl(p.service)[0]||'any', parsed);
        L.push('    <rule>');
        L.push(`      <type>${mapAction(p.action,'pfsense')}</type>`);
        L.push(`      <interface>${esc(mapZone(p.srcIntf,'pfsense'))}</interface>`);
        L.push(`      <protocol>${esc(sv.proto==='ip'?'any':sv.proto)}</protocol>`);
        const isAny=v=>!v||/^(any|all|-)$/i.test(String(v).trim());
        L.push('      <source>');
        if(!isAny(p.srcAddr)) L.push(`        <address>${esc(sl(p.srcAddr)[0]||p.srcAddr)}</address>`);
        else L.push('        <any/>');
        L.push('      </source>');
        L.push('      <destination>');
        if(!isAny(p.dstAddr)) L.push(`        <address>${esc(sl(p.dstAddr)[0]||p.dstAddr)}</address>`);
        else L.push('        <any/>');
        if(sv.port) L.push(`        <port>${esc(sv.port)}</port>`);
        L.push('      </destination>');
        L.push(`      <descr>${esc((sv.unresolved?`UNRESOLVED service ${sv.unresolved} - `:'')+p.name)}</descr>`);
        if(p.logtraffic&&p.logtraffic!=='disable') L.push('      <log></log>');
        if(p.status==='disable'||sv.unresolved) L.push('      <disabled></disabled>');
        if(p.schedule&&p.schedule!=='always'&&p.schedule!=='-') L.push(`      <sched>${esc(p.schedule)}</sched>`);
        L.push('    </rule>');
      });
      L.push('  </filter>');
    }

    // nat
    const dnat2=parsed.nat.filter(n=>n.type==='vip');
    const snat2=parsed.nat.filter(n=>n.type==='ippool');
    if(dnat2.length||snat2.length){
      L.push('  <nat>');
      // XN163：格式依 pfSense 原始碼——來源 NAT 在 <outbound>（mode hybrid＝自動規則＋手動規則），轉埠為 <nat><rule>
      if(snat2.length){
        L.push('    <outbound>','      <mode>hybrid</mode>');
        snat2.forEach(n=>{ const t=n.startIp&&n.startIp!=='-'?n.startIp:''; L.push(`      <rule><interface>wan</interface><source><network>lan</network></source><destination><any></any></destination><target>${esc(t)}</target><descr>${esc(n.name)}</descr></rule>`); });
        L.push('    </outbound>');
      }
      dnat2.forEach(n=>{
        const ext=String(n.extIp||'').trim().replace(/\/32$/,''), map=String(n.mapIp||'').trim();
        const pf=n.portFwd==='enable'&&n.extPort&&n.extPort!=='-';
        const ep=String(n.extPort||'').replace(':','-'), mp=String(n.mapPort&&n.mapPort!=='-'?n.mapPort:ep).split('-')[0];
        const pr=String(n.proto||'').toLowerCase();
        // pfSense 轉埠必須指定 TCP／UDP 類協定與埠；沒有埠（整個位址轉送＝1:1 NAT）或協定不明時停用並註記 REVIEW
        const why=!map||map==='-'?'no mapped address':!pf?'no port (1:1 NAT not converted)':!/^\d+(-\d+)?$/.test(ep)?`port ${ep} is not a port or range`:!['tcp','udp','tcp/udp'].includes(pr)?`port ${ep} without a known protocol`:'';
        const dst=ext&&ext!=='-'&&/^[\d.]+$/.test(ext)?`<address>${esc(ext)}</address>`:'<network>wanip</network>';
        L.push(`    <rule><source><any></any></source><destination>${dst}${pf?`<port>${esc(ep)}</port>`:''}</destination><protocol>${esc(why?(['tcp','udp','tcp/udp'].includes(pr)?pr:'tcp'):pr)}</protocol><target>${esc(map)}</target>${pf?`<local-port>${esc(mp)}</local-port>`:''}<interface>wan</interface><descr>${esc((why?`REVIEW: ${why} - rule disabled; `:'')+(n.name||''))}</descr>${why?'<disabled></disabled>':''}</rule>`);
      });
      L.push('  </nat>');
    }

    // ipsec vpn
    const iv3=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    if(iv3.length){
      L.push('  <ipsec>');
      iv3.forEach((v,vi)=>{
        const [e3,h3]=splitProp(v.proposal);
        L.push(`    <phase1><ikeid>${vi+1}</ikeid><interface>wan</interface><remote-gateway>${esc(v.remote||'-')}</remote-gateway><authentication_method>${v.authMethod==='psk'?'pre_shared_key':'cert'}</authentication_method><encryption-algorithm>${normEnc(e3,'pfsense')}</encryption-algorithm><hash-algorithm>${normHash(h3,'pfsense')}</hash-algorithm><dhgroup>${normDH(v.dhgrp,'pfsense')}</dhgroup><lifetime>${v.lifetime||'28800'}</lifetime><iketype>${v.ikeVer==='2'?'ikev2':'ikev1'}</iketype><mode>${v.mode||'main'}</mode></phase1>`);
        (v.phase2||[]).forEach(p2=>{
          const [p2e,p2h]=splitProp(p2.proposal||v.proposal);
          const ls2=p2.localSub&&p2.localSub!=='-'?subCidr(p2.localSub).split('/'):['0.0.0.0','24'];
          const rs2=p2.remoteSub&&p2.remoteSub!=='-'?subCidr(p2.remoteSub).split('/'):['0.0.0.0','24'];
          L.push(`    <phase2><ikeid>${vi+1}</ikeid><encryption-algorithm>${normEnc(p2e,'pfsense')}</encryption-algorithm><hash-algorithm>${normHash(p2h,'pfsense')}</hash-algorithm><pfsgroup>${normDH(p2.dhgrp||v.dhgrp,'pfsense')}</pfsgroup><lifetime>${p2.lifetime||'3600'}</lifetime><localid><network>${ls2[0]}</network><subnet>${ls2[1]||'24'}</subnet></localid><remoteid><network>${rs2[0]}</network><subnet>${rs2[1]||'24'}</subnet></remoteid></phase2>`);
        });
      });
      L.push('  </ipsec>');
    }

    // openvpn
    const ssl3=parsed.vpn.filter(v=>v.type==='ssl-vpn');
    if(ssl3.length){ L.push('  <openvpn>'); ssl3.forEach((v,vi)=>L.push(`    <openvpn-server><vpnid>${vi+1}</vpnid><mode>server_tls</mode><interface>wan</interface><local_port>${v.port||'1194'}</local_port><tunnel_network>${esc(v.ipPool&&v.ipPool!=='-'?v.ipPool:'10.200.0.0/24')}</tunnel_network><description>${esc(v.name)}</description><crypto>${esc(v.algorithm||'AES-256-CBC')}</crypto>${v.dns1&&v.dns1!=='-'?`<dns_server1>${esc(v.dns1)}</dns_server1>`:''}</openvpn-server>`)); L.push('  </openvpn>'); }

    // schedules
    if(parsed.schedules.length){ L.push('  <schedules>'); parsed.schedules.forEach(s=>L.push(`    <schedule><name>${esc(s.name)}</name><timerange><from>${esc(s.start||'08:00')}</from><to>${esc(s.end||'18:00')}</to>${s.day&&s.day!=='-'?`<day>${esc(s.day)}</day>`:''}</timerange></schedule>`)); L.push('  </schedules>'); }

    L.push('</pfsense>');
    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → Cisco ASA
  // ══════════════════════════════════════════════════════════════════════════
  function toCiscoASA(parsed) {
    const L=[], d=parsed.deviceInfo;
    // Local helpers — turn a policy's service/address strings into ASA ACL syntax
    // 具名服務：先查設定檔自己的服務物件（各廠牌分類名稱不同，custom／service 皆收），再查常見
    // 服務名稱；原本查不到就退成不帶埠的 tcp，HTTPS 規則會變成 permit tcp any any（放寬）。
    // 仍查不到時標記 unresolved，由呼叫端輸出成停用規則並加 remark，不做靜默放寬
    const svcOf = svc => resolveSvc(svc, parsed);
    const addrOf = addr => {
      const first=addr||'any';
      if(!first||/^(any|all|-)$/i.test(first)) return 'any';
      const ipMask=first.match(/^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$/);
      if(ipMask) return `${ipMask[1]} ${ipMask[2]}`;
      if(first.includes('/')) { const [ip,pfx]=first.split('/'); return pfx==='32'?`host ${ip}`:`${ip} ${maskOf(pfx)}`; }
      if(/^\d+\.\d+\.\d+\.\d+$/.test(first)) return `host ${first}`;
      return `object ${first}`;
    };
    // ASA ACL 沒有天然的「any」介面，找不到明確來源介面時退回 inside 而非 mapZone() 的通用 fallback 'any'
    const intfOf = role => { const z=mapZone(role,'ciscoasa'); return z==='any'?'inside':z; };
    // 2026-07-24 修復：來源若有兩個以上同角色介面（如 wan1+wan2-pppoe 皆對應 outside），
    // 原本會產生兩個介面同時 "nameif outside"，真實 ASA 上 nameif 必須唯一、會被拒絕。
    // 先算好一份計數表，重複時自動加編號區分（outside/outside2/outside3...）
    const nameifCounts={};
    const nameifOf=i=>{
      const base=i.nameif||intfOf(i.role);
      nameifCounts[base]=(nameifCounts[base]||0)+1;
      return nameifCounts[base]===1?base:`${base}${nameifCounts[base]}`;
    };

    L.push(`: ${hdr(parsed.vendor||'?','Cisco ASA 9.x',d.hostname)}`);
    L.push(`hostname ${qstr(d.hostname)}`);
    L.push('');

    // Interfaces — 若原始資料本身就是 ASA（有 nameif/secLevel 欄位）直接沿用以利 round-trip，
    // 其餘廠牌來源用 role 概略對應
    // PPPoE（XN287）：vpdn group 先宣告，帳密以 CHANGE_ME 佔位（ASA「PPPoE client」設定指南）
    const asaPppoe=parsed.interfaces.filter(i=>ifDyn(i)==='pppoe');
    if(asaPppoe.length){
      L.push('vpdn group PPPOE request dialout pppoe','vpdn group PPPOE localname CHANGE_ME','vpdn group PPPOE ppp authentication pap','vpdn username CHANGE_ME password CHANGE_ME','');
    }
    parsed.interfaces.forEach(i=>{
      L.push(`interface ${i.name}`);
      L.push(` nameif ${nameifOf(i)}`);
      const sec = (typeof i.secLevel==='number'&&i.secLevel>=0) ? i.secLevel : (/wan|untrust|outside|external/i.test(i.role||'')?0:/dmz/i.test(i.role||'')?50:100);
      L.push(` security-level ${sec}`);
      // 2026-07-24 新增：VLAN 子介面需要 "vlan N" 子指令才能真正生效，原本完全沒有輸出
      if(i.type==='vlan'&&i.vlanId&&i.vlanId!=='-') L.push(` vlan ${i.vlanId}`);
      if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') {
        const mask=i.mask&&i.mask!=='-'?(i.mask.includes('.')?i.mask:maskOf(i.mask)):'255.255.255.0';
        L.push(` ip address ${i.ip} ${mask}`);
      }
      else if(ifDyn(i)==='dhcp') L.push(' ip address dhcp setroute');
      else if(ifDyn(i)==='pppoe') { L.push(' pppoe client vpdn group PPPOE'); L.push(' ip address pppoe setroute'); }
      if(i.desc&&i.desc!=='-') L.push(` description ${qstr(i.desc)}`);
      if(i.status==='down') L.push(' shutdown');
    });
    L.push('');

    // Routes — r.device 對 ASA 來源本身就是真實 nameif（如 outside/inside），對其餘廠牌則是
    // role 提示需經 intfOf() 概略對應；type 需同時涵蓋 static/default（2026-07-21 查核發現原本
    // 漏了 default，會把來源廠牌的預設路由靜默丟棄，比照其餘 8 個轉換函式一致的過濾條件補上）
    parsed.routes.filter(r=>r.type==='static'||r.type==='default').forEach(r=>{
      const {net,mask}=netMaskOf(r.dst, r.mask);
      L.push(`route ${intfOf(r.device)} ${net} ${mask} ${r.gateway||'0.0.0.0'}${r.distance&&r.distance!=='-'?' '+r.distance:''}`);
    });
    L.push('');

    // Address / service objects
    parsed.addresses.filter(a=>a.category==='address').forEach(a=>{
      L.push(`object network ${a.name}`);
      if(a.type==='fqdn') L.push(` fqdn ${a.fqdn}`);
      else if(a.type==='iprange') L.push(` range ${a.startIp} ${a.endIp}`);
      else {
        const sub=a.subnet||(a.ip?a.ip+'/32':'0.0.0.0/0');
        const ip=sub.split(/[\/\s]/)[0]; const sfx=subCidr(sub).split('/')[1];
        if(String(sfx)==='32') L.push(` host ${ip}`);
        else L.push(` subnet ${ip} ${maskOf(sfx)}`);
      }
    });
    // 成員是另一個群組時寫 group-object，群組依成員排序（子群組先定義，XN147）
    const asaAG=parsed.addresses.filter(a=>a.category==='address-group'), asaAGN=new Set(asaAG.map(g=>g.name));
    topoGroups(asaAG).forEach(g=>{
      L.push(`object-group network ${g.name}`);
      sl(g.members).forEach(m=>L.push(asaAGN.has(m)?` group-object ${m}`:` network-object object ${m}`));
    });
    parsed.services.filter(s=>s.category==='custom').forEach(s=>{
      const p=(s.proto||'tcp').toLowerCase();
      L.push(`object service ${s.name}`);
      if(p.includes('icmp')) L.push(' service icmp');
      else { const port=p.includes('udp')?(s.udpPorts!=='-'?s.udpPorts:s.tcpPorts):(s.tcpPorts!=='-'?s.tcpPorts:s.udpPorts); L.push(` service ${p.includes('udp')?'udp':'tcp'} destination eq ${port||'0'}`); }
    });
    const asaSG=parsed.services.filter(s=>s.category==='group'), asaSGN=new Set(asaSG.map(g=>g.name));
    topoGroups(asaSG).forEach(g=>{
      L.push(`object-group service ${g.name}`);
      sl(g.members).forEach(m=>L.push(asaSGN.has(m)?` group-object ${m}`:` service-object object ${m}`));
    });
    L.push('');

    // VPN — site-to-site IPsec only (AnyConnect/SSL-VPN 無明確可還原欄位，略過)
    const ivpns=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    ivpns.forEach((v,vi)=>{
      const [e,h]=splitProp(v.proposal);
      const polNum=10+vi;
      L.push(`crypto isakmp policy ${polNum}`);
      L.push(` authentication ${v.authMethod==='psk'?'pre-share':'rsa-sig'}`);
      L.push(` encryption ${normEnc(e,'ciscoasa')}`);
      L.push(` hash ${normHash(h,'ciscoasa')}`);
      L.push(` group ${normDH(v.dhgrp,'ciscoasa')}`);
      L.push(` lifetime ${v.lifetime||'86400'}`);
      const p2=(v.phase2||[])[0];
      const [pe,ph]=splitProp(p2?(p2.proposal||v.proposal):v.proposal);
      const xform=`TS-${v.name}`;
      L.push(`crypto ipsec transform-set ${xform} esp-${normEnc(pe,'ciscoasa')} esp-${normHash(ph,'ciscoasa')}-hmac`);
      const aclName=`${v.name}-acl`;
      if(p2&&p2.localSub&&p2.localSub!=='-'&&p2.remoteSub&&p2.remoteSub!=='-') {
        const [lnet,lpfx]=subCidr(p2.localSub).split('/');
        const [rnet,rpfx]=subCidr(p2.remoteSub).split('/');
        L.push(`access-list ${aclName} extended permit ip ${lnet} ${maskOf(lpfx)} ${rnet} ${maskOf(rpfx)}`);
      }
      const mapName='OUTSIDE-MAP';
      L.push(`crypto map ${mapName} ${polNum} match address ${aclName}`);
      L.push(`crypto map ${mapName} ${polNum} set peer ${v.remote||'0.0.0.0'}`);
      L.push(`crypto map ${mapName} ${polNum} set transform-set ${xform}`);
      if(p2&&p2.lifetime&&p2.lifetime!=='-') L.push(`crypto map ${mapName} ${polNum} set security-association lifetime seconds ${p2.lifetime}`);
      if(v.ikeVer==='2') L.push(`crypto map ${mapName} ${polNum} set ikev2 ipsec-proposal ${xform}`);
      L.push(`tunnel-group ${v.remote||'0.0.0.0'} type ipsec-l2l`);
      L.push(`tunnel-group ${v.remote||'0.0.0.0'} ipsec-attributes`);
      L.push(' pre-shared-key PLACEHOLDER');
    });
    if(ivpns.length) L.push(`crypto map OUTSIDE-MAP interface ${mapZone('WAN','ciscoasa')}`);
    L.push('');

    // NAT
    // XN163：目的 NAT（vip／帶 mapIp 的 static）改用 object NAT（Command Reference：object network 下
    // nat (real_ifc,mapped_ifc) static {mapped_inline_host_ip|interface} [service {tcp|udp} real_port mapped_port]）；
    // twice NAT 不接受字面位址。外部位址不是單一主機、沒有外部位址、埠號不是單一數字或協定不明時整段註解並標 REVIEW
    const asaIp=v=>/^\d{1,3}(\.\d{1,3}){3}$/.test(String(v||'').trim().replace(/\/32$/,''));
    let dnIdx=0;
    parsed.nat.forEach(n=>{
      const inIf=n.srcIf||intfOf(n.srcIntf||'LAN'), outIf=n.dstIf||intfOf(n.extIntf||'WAN');
      if(n.type==='vip'||(n.type==='static'&&n.mapIp&&!n.origSrc)){
        dnIdx++;
        const map=String(n.mapIp||'').trim().replace(/\/32$/,''), ext=String(n.extIp||'').trim().replace(/\/32$/,'');
        const pf=n.portFwd==='enable'&&n.extPort&&n.extPort!=='-';
        const ep=String(n.extPort||''), mp=String(n.mapPort&&n.mapPort!=='-'?n.mapPort:ep), pr=String(n.proto||'').toLowerCase();
        const why=!asaIp(map)?'mapped address is not a single host':!ext||ext==='-'?'no external address':!asaIp(ext)?'external address is not a single host':pf&&!(/^\d+$/.test(ep)&&/^\d+$/.test(mp))?`port ${ep} is not a single port`:pf&&pr!=='tcp'&&pr!=='udp'?`port ${ep} without a known protocol`:'';
        const oname=(`dnat-${dnIdx}-`+String(n.name||'').replace(/[^A-Za-z0-9_.\-]/g,'_')).slice(0,64);
        const body=[`object network ${oname}`,` host ${map||'0.0.0.0'}`,` nat (${inIf},${outIf}) static ${ext&&ext!=='-'?ext:'interface'}${pf&&!why?` service ${pr} ${mp} ${ep}`:''}`];
        if(why){ L.push(`! REVIEW: ${why} - NAT not applied, please review: ${String(n.name||'').replace(/[\r\n]/g,' ')}`); body.forEach(b=>L.push('! '+b.trim())); }
        else body.forEach(b=>L.push(b));
        return;
      }
      if(n.type==='static') L.push(`nat (${inIf},${outIf}) source static ${n.origSrc||'any'} ${n.transSrc||'interface'}`);
      else L.push(`nat (${inIf},${outIf}) source dynamic ${n.origSrc||'any'} ${n.transSrc||'interface'}`);
    });
    L.push('');

    // ACL policies + access-group binding
    const boundIntf=new Set();
    parsed.policies.forEach(p=>{
      const intf=intfOf(p.srcIntf);
      const aclName=`${intf}_access_in`;
      // 多個服務／來源／目的各展開一行 ACE；原本只取第一個，HTTP,HTTPS 規則轉完只剩 HTTP
      const svcs=sl(p.service), srcs=sl(p.srcAddr), dsts=sl(p.dstAddr);
      (svcs.length?svcs:['any']).forEach(sv=>{
        const {proto,port,unresolved}=svcOf(sv);
        if(unresolved) L.push(`access-list ${aclName} remark UNRESOLVED service ${String(unresolved).replace(/[\r\n]/g,'')} - rule below set inactive, please review`);
        (srcs.length?srcs:['any']).forEach(sa=>(dsts.length?dsts:['any']).forEach(da=>{
          let line=`access-list ${aclName} extended ${mapAction(p.action,'ciscoasa')} ${proto} ${addrOf(sa)} ${addrOf(da)}`;
          if(port) line+=port.includes('-')?` range ${port.replace('-',' ')}`:` eq ${port}`;
          if(p.status==='disable'||unresolved) line+=' inactive';
          L.push(line);
        }));
      });
      boundIntf.add(intf);
    });
    boundIntf.forEach(intf=>L.push(`access-group ${intf}_access_in in interface ${intf}`));
    L.push('');

    // Users
    parsed.users.filter(u=>u.type==='admin'||u.type==='local').forEach(u=>{
      L.push(`username ${u.name} password PLACEHOLDER ${u.accessLevel==='read-only'?'privilege 5':'privilege 15'}`);
    });

    // HA（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊，FTD 委派同一套邏輯一併受益）：
    // 比照 parseHa() 已查證的官方 Failover 語法。syncInterface 存的是 "LOGICAL (PHYSICAL)"
    // 組合字串（parser 端 `failover lan interface <logical> <physical>` 兩個 token 各自
    // 存的位置），輸出時需拆解還原成兩個獨立 token；mask 因 parseHa() 本身未擷取保留、
    // 不影響 groupId/mode/priority/peerIp/vip 的 round-trip，固定輸出常見 /24
    if(parsed.ha&&parsed.ha.enabled){
      const ha=parsed.ha;
      L.push('');
      L.push('failover');
      if(ha.mode==='primary')L.push('failover lan unit primary');
      else if(ha.mode==='secondary')L.push('failover lan unit secondary');
      const syncM=ha.syncInterface&&ha.syncInterface!=='-'?ha.syncInterface.match(/^(\S+)\s+\(([^)]+)\)$/):null;
      const logicalName=syncM?syncM[1]:'state';
      const physIface=syncM?syncM[2]:'GigabitEthernet0/3';
      L.push(`failover lan interface ${logicalName} ${physIface}`);
      if(ha.vip&&ha.vip!=='-'&&ha.peerIp&&ha.peerIp!=='-')L.push(`failover interface ip ${logicalName} ${ha.vip} 255.255.255.0 standby ${ha.peerIp}`);
      if(ha.groupId&&ha.groupId!=='-')L.push(`failover group ${ha.groupId}`);
    }

    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → Cisco FTD（沿用 ASA Lina CLI 語法，比照 CiscoFTDParser 委派同一套解析邏輯）
  // ══════════════════════════════════════════════════════════════════════════
  function toCiscoFTD(parsed) {
    const out=toCiscoASA(parsed);
    return out.replace(/^: .*$/m, `: ${hdr(parsed.vendor||'?','Cisco Firepower/FTD',parsed.deviceInfo.hostname)}\n: NGFW Version 7.4`);
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → SonicWall SonicOS
  // ══════════════════════════════════════════════════════════════════════════
  function toSonicWall(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push('<?xml version="1.0" encoding="UTF-8"?>');
    L.push(`<!-- ${hdr(parsed.vendor||'?','SonicOS <6.2',d.hostname)} -->`);
    L.push('<SonicWALLConfig>');
    L.push('  <DeviceInfo>');
    // 2026-08-09 修復：原本用 <Name> 標籤，但 SonicWallParser.parseDeviceInfo() 只認
    // DeviceName/HostName/Hostname 三種標籤，<Name> 打不中導致轉換後讀不回 hostname
    // （round-trip 測試 CV42b 發現，用 Node 實測確認修復前必定回傳 "-"）
    L.push(`    <DeviceName>${esc(d.hostname)}</DeviceName>`);
    L.push(`    <FirmwareVersion>${esc(d.firmware)}</FirmwareVersion>`);
    L.push(`    <Model>${esc(d.model||'TZ')}</Model>`);
    L.push('  </DeviceInfo>');

    if(parsed.interfaces.length) {
      // 2026-08-09 修正：改用 SonicWallParser 註明「主要（已驗證）」的標籤
      // <InterfaceSettings><InterfaceEntry>，原本用的 <Interfaces><Interface> 是該 parser
      // 自己標註「未證實對應版本」的欄位命名容錯別名
      L.push('  <InterfaceSettings>');
      parsed.interfaces.forEach(i=>{
        L.push('    <InterfaceEntry>');
        L.push(`      <Name>${esc(i.name)}</Name>`);
        if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') { L.push(`      <IPAddress>${esc(i.ip)}</IPAddress>`); L.push(`      <Netmask>${esc(i.mask&&i.mask!=='-'?i.mask:'255.255.255.0')}</Netmask>`); }
        else if(ifDyn(i)==='dhcp') L.push('      <IPAssignment>DHCP</IPAssignment>');
        else if(ifDyn(i)) L.push(`      <!-- ${esc(reviewDyn(i))} -->`);
        L.push(`      <Zone>${esc(mapZone(i.role,'sonicwall'))}</Zone>`);
        if(i.desc&&i.desc!=='-') L.push(`      <Comment>${esc(i.desc)}</Comment>`);
        L.push('    </InterfaceEntry>');
      });
      L.push('  </InterfaceSettings>');
    }

    const sroutes=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    if(sroutes.length) {
      L.push('  <Routes>');
      sroutes.forEach(r=>{ const {net,mask}=netMaskOf(r.dst,r.mask); L.push(`    <Route><Destination>${esc(net)}</Destination><Netmask>${esc(mask)}</Netmask><Gateway>${esc(r.gateway||'-')}</Gateway><Metric>${esc(r.distance!=='-'&&r.distance?r.distance:(r.metric||'1'))}</Metric></Route>`); });
      L.push('  </Routes>');
    }

    const ivpns=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    if(ivpns.length) {
      L.push('  <VPNPolicies>');
      ivpns.forEach(v=>{
        const [e,h]=splitProp(v.proposal);
        L.push('    <VpnPolicy>');
        L.push(`      <Name>${esc(v.name)}</Name>`);
        L.push(`      <GatewayAddress>${esc(v.remote||'-')}</GatewayAddress>`);
        L.push(`      <IKEVersion>${esc(v.ikeVer||'1')}</IKEVersion>`);
        L.push(`      <Encryption>${normEnc(e,'sonicwall')}</Encryption>`);
        L.push(`      <Authentication>${normHash(h,'sonicwall')}</Authentication>`);
        L.push(`      <DHGroup>${normDH(v.dhgrp,'sonicwall')}</DHGroup>`);
        L.push(`      <Lifetime>${esc(v.lifetime||'28800')}</Lifetime>`);
        L.push('    </VpnPolicy>');
      });
      L.push('  </VPNPolicies>');
    }

    if(parsed.nat.length) {
      // 2026-08-09 查證：NAT 標籤與 Interface/AccessRule 不同，SonicWallParser 對 NAT 容器/
      // 元素命名（NatEntry/NATEntry/NATRule/OneToOneNATEntry）並未標註任何一個是「主要
      // （已驗證）」標籤，全部都是「未證實對應版本」的欄位命名容錯，故無可換用的已驗證
      // 標籤，維持現狀，待未來取得真實 SonicOS <6.2 XML 範例才能確認
      L.push('  <NATPolicies>');
      parsed.nat.forEach(n=>{
        L.push('    <NatEntry>');
        L.push(`      <Name>${esc(n.name)}</Name>`);
        L.push(`      <OriginalSource>${esc(n.origSrc||n.startIp||'-')}</OriginalSource>`);
        L.push(`      <TranslatedSource>${esc(n.transSrc||n.mapIp||'-')}</TranslatedSource>`);
        L.push('    </NatEntry>');
      });
      L.push('  </NATPolicies>');
    }

    // 2026-09-10 新增：規則的 <Source>/<Destination>/<Service> 引用的具名物件先前從未被輸出
    // 成對應的 <AddressObject>/<ServiceObject>，目標裝置匯入時會判定引用不存在的物件。
    // SonicWallParser.parseAddressObjects()/parseServiceObjects() 用 qsa() 全文件掃描，不要求
    // 特定父容器，故物件可放在規則區塊之前任意位置；比照 toJuniper()/toCheckpoint() 既有攤平
    // 模式——規則欄位本身完全不動，只額外輸出物件定義本體
    const addrObjs = (parsed.addresses||[]).filter(a=>a.category==='address');
    const addrGrps = (parsed.addresses||[]).filter(a=>a.category==='address-group');
    if(addrObjs.length) {
      L.push('  <AddressObjects>');
      addrObjs.forEach(a=>{
        L.push('    <AddressObject>');
        L.push(`      <Name>${esc(a.name)}</Name>`);
        if(a.type==='iprange') {
          L.push('      <Type>Range</Type>');
          L.push(`      <StartIP>${esc(a.startIp)}</StartIP>`);
          L.push(`      <EndIP>${esc(a.endIp)}</EndIP>`);
        } else if(a.type==='fqdn') {
          L.push('      <Type>FQDN</Type>');
          L.push(`      <FQDN>${esc(a.fqdn)}</FQDN>`);
        } else {
          const sub = addrCidr(a);
          const [ip,pfx] = sub.split('/');
          L.push('      <Type>Network</Type>');
          L.push(`      <IPAddress>${esc(ip)}</IPAddress>`);
          L.push(`      <SubnetMask>${esc(maskOf(pfx))}</SubnetMask>`);
        }
        L.push('    </AddressObject>');
      });
      L.push('  </AddressObjects>');
    }
    if(addrGrps.length) {
      L.push('  <AddressGroups>');
      topoGroups(addrGrps).forEach(g=>{
        L.push('    <AddressGroup>');
        L.push(`      <Name>${esc(g.name)}</Name>`);
        sl(g.members).forEach(m=>L.push(`      <Member>${esc(m)}</Member>`));
        L.push('    </AddressGroup>');
      });
      L.push('  </AddressGroups>');
    }
    const svcObjs = (parsed.services||[]).filter(s=>s.category==='service');
    const svcGrps = (parsed.services||[]).filter(s=>s.category==='group');
    if(svcObjs.length) {
      L.push('  <ServiceObjects>');
      svcObjs.forEach(s=>{
        const proto=(s.proto||'TCP').toUpperCase();
        L.push('    <ServiceObject>');
        L.push(`      <Name>${esc(s.name)}</Name>`);
        L.push(`      <Protocol>${esc(proto)}</Protocol>`);
        if(proto.includes('TCP')&&s.tcpPorts&&s.tcpPorts!=='-') L.push(`      <Port>${esc(s.tcpPorts)}</Port>`);
        if(proto.includes('UDP')&&s.udpPorts&&s.udpPorts!=='-') L.push(`      <UdpPort>${esc(s.udpPorts)}</UdpPort>`);
        if(proto==='ICMP'&&s.icmpType&&s.icmpType!=='-') L.push(`      <Port>${esc(s.icmpType)}</Port>`);
        L.push('    </ServiceObject>');
      });
      L.push('  </ServiceObjects>');
    }
    if(svcGrps.length) {
      L.push('  <ServiceGroups>');
      topoGroups(svcGrps).forEach(g=>{
        L.push('    <ServiceGroup>');
        L.push(`      <Name>${esc(g.name)}</Name>`);
        sl(g.members).forEach(m=>L.push(`      <Member>${esc(m)}</Member>`));
        L.push('    </ServiceGroup>');
      });
      L.push('  </ServiceGroups>');
    }

    if(parsed.policies.length) {
      // 2026-08-09 修正：改用 SonicWallParser 註明「主要（已驗證）」的標籤 <Rule>，原本用
      // 的 <AccessRule> 是該 parser 自己標註「未證實對應版本」的欄位命名容錯別名
      L.push('  <AccessRules>');
      splitPolicies(parsed.policies).forEach(p=>{
        L.push('    <Rule>');
        L.push(`      <Name>${esc(p.name)}</Name>`);
        L.push(`      <SourceZone>${esc(mapZone(p.srcIntf,'sonicwall'))}</SourceZone>`);
        L.push(`      <DestinationZone>${esc(mapZone(p.dstIntf,'sonicwall'))}</DestinationZone>`);
        L.push(`      <Source>${esc(sl(p.srcAddr)[0]||'any')}</Source>`);
        L.push(`      <Destination>${esc(sl(p.dstAddr)[0]||'any')}</Destination>`);
        L.push(`      <Service>${esc(sl(p.service)[0]||'any')}</Service>`);
        L.push(`      <Action>${mapAction(p.action,'sonicwall')}</Action>`);
        L.push(`      <Enabled>${p.status==='disable'?'false':'true'}</Enabled>`);
        L.push('    </Rule>');
      });
      L.push('  </AccessRules>');
    }

    L.push('</SonicWALLConfig>');
    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  → MikroTik RouterOS
  // ══════════════════════════════════════════════════════════════════════════
  // ══════════════════════════════════════════════════════════════════════════
  //  → Zyxel USG/ATP (ZLD)
  // ══════════════════════════════════════════════════════════════════════════
  function toZyxel(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push(`! ${hdr(parsed.vendor||'?','ZLD (USG FLEX/ATP)',d.hostname)}`);
    L.push(`hostname ${qstr(d.hostname)||'Zyxel'}`);
    L.push('');

    parsed.interfaces.forEach(i=>{
      const dy=ifDyn(i);
      if((!i.ip||i.ip==='-'||i.ip==='DHCP')&&!dy)return;
      if(dy==='pppoe'){ L.push(`! ${reviewDyn(i)}`); return; }
      L.push(`interface ${i.name}`);
      if(i.desc&&i.desc!=='-')L.push(` description ${qstr(i.desc)}`);
      // DHCP（XN287）：ZLD CLI Reference「[no] ip address dhcp」
      if(dy==='dhcp') L.push(' ip address dhcp');
      else L.push(` ip address ${i.ip} ${i.mask&&i.mask!=='-'?i.mask:'255.255.255.0'}`);
      L.push('exit');
    });
    if(parsed.interfaces.some(i=>(i.ip&&i.ip!=='-'&&i.ip!=='DHCP')||ifDyn(i)))L.push('');

    const sroutes=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    sroutes.forEach(r=>{
      const {net,mask}=netMaskOf(r.dst,r.mask);
      L.push(`ip route ${net} ${mask} ${r.gateway&&r.gateway!=='-'?r.gateway:(r.device||'0.0.0.0')}${r.distance&&r.distance!=='-'&&r.distance!=='0'?' '+r.distance:''}`);
    });
    if(sroutes.length)L.push('');

    // address-object/service-object 皆需在 secure-policy 之前先宣告（ZLD 語法要求物件
    // 先建立才能被規則引用），逐規則依 srcAddr/dstAddr/service 動態合成物件名稱
    // 物件語法依 ZyWALL ZLD CLI Reference Guide（ATP／USG FLEX，download.zyxel.com）（XN152）：
    //   Table 263 address-object 名稱 {IP | 起-迄 | 網段/長度 | fqdn 網域}（fqdn 為關鍵字，與 geography 同型；手冊未附 FQDN 範例）
    //   Table 264 object-group address 名稱 → 子模式「address-object 成員」「object-group 子群組」→ exit
    //   service-object 名稱 {tcp|udp} {eq 埠 | range 起 迄}；Table 268 object-group service 名稱 → 「service-object 成員」「object-group 子群組」→ exit
    //   Table 114 secure-policy 子指令 from／to／sourceip／destinationip／service／action／description／[no] activate
    // 規則的位址或服務有多個時另建群組（ADDR_GRP_N／SVC_GRP_N），原本依笛卡兒積拆成多條規則
    const addrNames={}, svcNames={};
    let addrSeq=1, svcSeq=1, aGrpSeq=1, sGrpSeq=1;
    const addrObjLines=[], svcObjLines=[], addrGrpLines=[], svcGrpLines=[];
    const nz=(v,fb)=>(v&&v!=='-'&&!/^(any|all)$/i.test(v))?v:fb;
    // 2026-09-22：查找加入 VDOM 隔離（多 VDOM 來源同名物件不互相取錯），輸出名稱帶 vdom 後綴
    const zVk=(vdom,name)=>(vdom?vdom+'/':'')+name;
    const vName=(name,vdom)=>vdom?`${name}_${vdom}`:name;
    // 依範圍找物件（RV3）：先找規則所在 vdom，其次共用範圍（無 _vdom、global、shared、predefined、default），最後第一個同名者；
    // 比照核心 _objByName()。Juniper 規則的 _vdom 是區域配對、位址簿是 global，嚴格比對會查不到而把規則停用
    const zShared=v=>!v||/^(?:global|shared|predefined|default)$/i.test(v);
    const zFind=(list,pred,n,vdom)=>{ let sh=null,first=null; for(const o of list||[]){ if(o.name!==n||!pred(o))continue; if(vdom&&o._vdom===vdom)return o; if(!first)first=o; if(!sh&&zShared(o._vdom))sh=o; } return sh||first; };
    const zScope=o=>zShared(o._vdom)?null:o._vdom;
    // 單一位址名稱或字面值 → 宣告後的物件名稱（null＝無法表示）；kind 記錄是物件還是群組（群組成員行寫法不同）
    const addrKind={};
    function addrDecl(n,vdom,seen){
      const key=zVk(vdom,n);
      if(addrNames[key]!==undefined) return addrNames[key];
      const grp=zFind(parsed.addresses,a=>a.category==='address-group',n,vdom);
      if(grp){
        if(seen.has(n)) return null;   // 循環參照
        seen.add(n);
        const mem=sl(grp.members).map(m=>addrDecl(m,vdom,seen)).filter(Boolean);
        seen.delete(n);
        if(!mem.length){ addrNames[key]=null; return null; }
        const name=vName(grp.name,zScope(grp));
        addrGrpLines.push(`object-group address ${name}`,...mem.map(m=>addrKind[m]==='grp'?` object-group ${m}`:` address-object ${m}`),'exit');
        addrNames[key]=name; addrKind[name]='grp'; return name;
      }
      const obj=zFind(parsed.addresses,a=>a.category==='address'&&(a.type==='ipmask'||a.type==='iprange'||a.type==='fqdn'),n,vdom);
      let name, value;
      if(obj){
        name=vName(obj.name,zScope(obj));
        if(obj.type==='iprange') value=`${obj.startIp}-${obj.endIp}`;
        else if(obj.type==='fqdn') value=`fqdn ${obj.fqdn}`;
        else { const c=addrCidr(obj); value=c.endsWith('/32')?c.slice(0,-3):c; }
      } else if(/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2}|-\d{1,3}(?:\.\d{1,3}){3})?$/.test(n)){
        name=`ADDR_${addrSeq++}`; value=n.endsWith('/32')?n.slice(0,-3):n;
      } else { addrNames[key]=null; return null; }   // 查不到的具名物件（ISDB、地理位置等）不猜測
      addrObjLines.push(`address-object ${name} ${value}`);
      addrNames[key]=name; addrKind[name]='obj'; return name;
    }
    function addrObjFor(val,vdom){
      const names=sl(val);
      if(!names.length) return null;
      const decl=names.map(n=>addrDecl(n,vdom,new Set())).filter(Boolean);
      if(!decl.length) return null;
      if(decl.length===1) return decl[0];
      const key=zVk(vdom,'#grp:'+decl.join(','));
      if(addrNames[key]) return addrNames[key];
      const name=`ADDR_GRP_${aGrpSeq++}`;
      addrGrpLines.push(`object-group address ${name}`,...decl.map(m=>addrKind[m]==='grp'?` object-group ${m}`:` address-object ${m}`),'exit');
      addrNames[key]=name; addrKind[name]='grp'; return name;
    }
    const svcKind={};
    // 單一服務名稱 → 宣告後的物件名稱（null＝無法表示）
    function svcDecl(n,vdom,seen){
      const key=zVk(vdom,n);
      if(svcNames[key]!==undefined) return svcNames[key];
      const lit=n.match(/^(tcp|udp)\/(\d+)(?:-(\d+))?$/i);
      if(lit){
        const name=`SVC_${svcSeq++}`;
        svcObjLines.push(`service-object ${name} ${lit[1].toLowerCase()} ${lit[3]?`range ${lit[2]} ${lit[3]}`:`eq ${lit[2]}`}`);
        svcNames[key]=name; svcKind[name]='obj'; return name;
      }
      const grp=zFind(parsed.services,x=>x.category==='group',n,vdom);
      if(grp){
        if(seen.has(n)) return null;
        seen.add(n);
        const mem=sl(grp.members).map(m=>svcDecl(m,vdom,seen)).filter(Boolean);
        seen.delete(n);
        if(!mem.length){ svcNames[key]=null; return null; }
        const name=vName(grp.name,zScope(grp));
        svcGrpLines.push(`object-group service ${name}`,...mem.map(m=>svcKind[m]==='grp'?` object-group ${m}`:` service-object ${m}`),'exit');
        svcNames[key]=name; svcKind[name]='grp'; return name;
      }
      // 具名服務只取單一 tcp／udp 埠或埠範圍（官方語法）；ICMP 等其他協定不處理
      const obj=zFind(parsed.services,x=>x.category!=='group',n,vdom);
      let proto, port;
      if(obj){
        const pr=(obj.proto||'TCP').toLowerCase();
        if(!pr.includes('tcp')&&!pr.includes('udp')){ svcNames[key]=null; return null; }
        proto=pr.includes('udp')&&!pr.includes('tcp')?'udp':'tcp';
        const pf=proto==='udp'?obj.udpPorts:obj.tcpPorts;
        port=String((pf&&pf!=='-'?pf:(proto==='udp'?obj.tcpPorts:obj.udpPorts))||'').split(/[,\s]+/)[0].trim();
      } else {
        // 設定檔沒有對應物件的常見服務名稱（HTTP、HTTPS…）改用常見服務埠
        const sv=resolveSvc(n, parsed);
        if((sv.proto==='tcp'||sv.proto==='udp')&&sv.port){ proto=sv.proto; port=sv.port; }
        else if(sv.proto==='ip'&&!sv.unresolved){ svcNames[key]=''; return ''; }   // 任何協定＝不限服務
      }
      const pm=String(port||'').match(/^(\d+)(?:-(\d+))?$/);
      if(!pm){ svcNames[key]=null; return null; }
      const name=obj?vName(obj.name,zScope(obj)):`SVC_${svcSeq++}`;
      svcObjLines.push(`service-object ${name} ${proto} ${pm[2]?`range ${pm[1]} ${pm[2]}`:`eq ${pm[1]}`}`);
      svcNames[key]=name; svcKind[name]='obj'; return name;
    }
    // 回傳 {name, unresolved}：有任何服務無法表示時停用規則（避免變成不限服務）
    function svcObjFor(val,vdom){
      const names=sl(val);
      if(!names.length) return { name:null, unresolved:false };
      const decl=names.map(n=>svcDecl(n,vdom,new Set()));
      if(decl.includes('')) return { name:null, unresolved:false };
      const ok=decl.filter(Boolean);
      const unresolved=ok.length<decl.length;
      if(!ok.length) return { name:null, unresolved };
      if(ok.length===1) return { name:ok[0], unresolved };
      const key=zVk(vdom,'#grp:'+ok.join(','));
      if(!svcNames[key]){
        const name=`SVC_GRP_${sGrpSeq++}`;
        svcGrpLines.push(`object-group service ${name}`,...ok.map(m=>svcKind[m]==='grp'?` object-group ${m}`:` service-object ${m}`),'exit');
        svcNames[key]=name; svcKind[name]='grp';
      }
      return { name:svcNames[key], unresolved };
    }
    const ruleBlocks=[];
    // 多值的位址／服務以群組表示，一條來源規則對應一條 secure-policy（不再依笛卡兒積拆成多條）
    (parsed.policies||[]).forEach((p,idx)=>{
      const srcObj=addrObjFor(p.srcAddr,p._vdom);
      const dstObj=addrObjFor(p.dstAddr,p._vdom);
      const sv=svcObjFor(p.service,p._vdom), svcObj=sv.name;
      // 位址有值卻無法表示時也停用，避免變成不限來源／目的
      const addrUnresolved=(sl(p.srcAddr).length&&!srcObj)||(sl(p.dstAddr).length&&!dstObj);
      const svcUnresolved=sv.unresolved||addrUnresolved;
      const lines=[];
      // 無法轉換而停用的規則加註記（UX37）：轉換報告的「需人工確認」清單依 UNRESOLVED／REVIEW 擷取，格式比照其他目標廠牌
      if(svcUnresolved){
        const bad=[...sl(p.srcAddr),...sl(p.dstAddr)].filter(n=>!addrDecl(n,p._vdom,new Set()))
          .concat(sl(p.service).filter(n=>svcDecl(n,p._vdom,new Set())===null));
        lines.push(`! UNRESOLVED ${[...new Set(bad)].join(', ').replace(/[\r\n]/g,' ')} - rule below set inactive, please review`);
      }
      lines.push(`secure-policy insert ${idx+1}`);
      lines.push(` from ${nz(p.srcIntf,'any')}`);
      lines.push(` to ${nz(p.dstIntf,'any')}`);
      if(srcObj)lines.push(` sourceip ${srcObj}`);
      if(dstObj)lines.push(` destinationip ${dstObj}`);
      if(svcObj)lines.push(` service ${svcObj}`);
      lines.push(` action ${mapAction(p.action,'zyxel')}`);
      // 規則名稱放 description（Table 114：最多 60 個可列印 ASCII 字元）；子指令沒有 name
      if(p.name)lines.push(` description ${String(p.name).replace(/[^\x20-\x7e]/g,'_').slice(0,60)}`);
      if(p.status==='disable'||svcUnresolved)lines.push(' no activate');
      lines.push('exit');
      ruleBlocks.push(lines.join('\n'));
    });
    // 沒被規則參照的位址物件與群組也宣告（UX90），與其他目標廠牌一致；any／all／none 略過，不支援的類型 addrDecl 回傳 null
    (parsed.addresses||[]).forEach(a=>{
      if(!a||(a.category!=='address'&&a.category!=='address-group')||/^(any|all|none)$/i.test(String(a.name||'')))return;
      addrDecl(a.name,a._vdom,new Set());
    });
    // 物件先宣告、群組在後（群組成員須已存在；巢狀群組在遞迴時已先輸出子群組）
    if(addrObjLines.length){L.push(...addrObjLines);L.push('');}
    if(addrGrpLines.length){L.push(...addrGrpLines);L.push('');}
    if(svcObjLines.length){L.push(...svcObjLines);L.push('');}
    if(svcGrpLines.length){L.push(...svcGrpLines);L.push('');}
    if(ruleBlocks.length){L.push(...ruleBlocks);L.push('');}

    return L.join('\n');
  }

  function toEdgeRouter(parsed) {
    // EdgeOS config.boot 是巢狀大括號樹狀格式（非扁平 CLI），與其餘轉換函式輸出風格不同，
    // 需注意縮排與 } 收尾正確性。來源 parsed.policies 是扁平清單、無「具名規則集綁定介面」
    // 概念，轉換時無法得知原始規則該歸屬哪個介面方向，故統一併入單一規則集 CONVERTED_IN
    // （不綁定任何介面，需使用者手動 attach），已於 getConversionCaveats() 提醒此限制
    const L=[], d=parsed.deviceInfo;
    L.push(`/* ${hdr(parsed.vendor||'?','EdgeOS',d.hostname)} */`);
    L.push('system {');
    L.push(`    host-name ${qstr(d.hostname)||'ubnt'}`);
    L.push('}');

    const ifaceLines=[];
    parsed.interfaces.forEach(i=>{
      const hasIp=i.ip&&i.ip!=='-'&&i.ip!=='DHCP';
      const hasSecondary=i.secondaryIps&&i.secondaryIps.length;
      const dy=hasIp?'':ifDyn(i);
      if(!hasIp&&!hasSecondary&&!dy)return;
      ifaceLines.push(`    ethernet ${i.name} {`);
      if(hasIp)ifaceLines.push(`        address ${i.ip}/${bits(i.mask||'255.255.255.0')}`);
      // DHCP（XN287）：EdgeOS address dhcp；PPPoE 需 pppoe 子節點與帳密，只留 REVIEW 註記
      else if(dy==='dhcp')ifaceLines.push('        address dhcp');
      else if(dy)ifaceLines.push(`        /* ${reviewDyn(i)} */`);
      // 次要IP（2026-08-18 補上輸出端，官方 VyOS/EdgeOS 文件確認同一介面可重複宣告多筆
      // address statement 即為附加式次要IP，無 secondary 關鍵字，與 parser 端既有
      // vals(node,'address').slice(1) 語法對稱）
      (i.secondaryIps||[]).forEach(s=>ifaceLines.push(`        address ${s.ip}/${bits(s.mask||'255.255.255.0')}`));
      if(i.desc&&i.desc!=='-')ifaceLines.push(`        description ${qstr(i.desc)}`);
      ifaceLines.push('    }');
    });
    if(ifaceLines.length){L.push('interfaces {');L.push(...ifaceLines);L.push('}');}

    // 多個來源／目的／服務原本整串寫進 address／protocol（address A, B 不合法），逐一展開
    const rules=splitPolicies(parsed.policies);
    if(rules.length){
      // 2026-09-10 新增：具名位址物件攤平。EdgeOS 的 source/destination 子區塊要引用「具名
      // 物件」須用 `group { address-group NAME; }` 取代裸 `address NAME;`，與 parseAddrOrPort()
      // 既有解析邏輯對稱。EdgeRouterParser.parseAddressObjects() 本身只有 address-group/
      // network-group（無單一 address 物件概念），故任何具名位址物件（不論來源廠牌是單一
      // address 還是 group）一律合成一個 address-group（單一物件即 1 個成員）；iprange/fqdn
      // 類型因無官方 group 成員語法佐證不處理，維持原樣當字面值輸出（不劣化）。
      // 服務物件刻意不比照位址做 port-group 攤平：parseAddrOrPort() 對 destination 節點的
      // group{} 只認單一子鍵（address-group／network-group／port-group 互斥, 且 port 值固定
      // 讀取 node 自己的 `port` 葉節點、不會從 group{port-group} 反查回來），與位址 group 無法
      // 在同一個 destination{} 內共存，勉強塞入會讓 round-trip 讀出錯誤的位址值；改為直接把
      // 具名服務物件解析成字面 protocol/port（與 MikroTik／OpenWrt 服務端處理方式一致）。
      const neededAddrGroups=new Map();
      const literalAddrRe=/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$|^[0-9a-f:]+:[0-9a-f:]*(\/\d{1,3})?$/i;
      // 2026-09-22 修復：加入 VDOM 隔離，理由與寫法比照 toZyxel() 的 addrObjFor()——原本
      // .find() 只比對 name，多 VDOM 來源若不同 VDOM 同名位址物件會取到錯誤 VDOM 的成員值；
      // 輸出的 address-group 名稱一併帶 vdom 後綴避免不同 VDOM 同名群組互相覆蓋（單一 VDOM
      // 來源時後綴為空字串，行為與修復前相同）
      const erVk=(vdom,name)=>(vdom?vdom+'/':'')+name;
      function addrGroupRef(val,vdom){
        if(!val||/^(any|all|-)$/i.test(val)||literalAddrRe.test(val))return null;
        const obj=(parsed.addresses||[]).find(a=>a.name===val&&(a._vdom||null)===(vdom||null)&&(a.category==='address'||a.category==='address-group')&&a.type!=='fqdn');
        if(!obj)return null;
        const key=erVk(vdom,obj.name);
        if(!neededAddrGroups.has(key)){
          const members=obj.category==='address-group'?sl(obj.members):(obj.type==='iprange'?null:[addrCidr(obj)]);
          if(!members)return null;
          const outName=vdom?`${obj.name}_${vdom}`:obj.name;
          neededAddrGroups.set(key,{name:outName,members});
        }
        return neededAddrGroups.get(key).name;
      }
      function svcLiteral(val){
        if(!val||val.includes('/'))return null; // 已是 "proto/port" 字面格式，交給既有邏輯處理
        const obj=(parsed.services||[]).find(s=>s.category==='service'&&s.name===val);
        if(!obj)return null;
        const ports=obj.tcpPorts!=='-'&&obj.tcpPorts?obj.tcpPorts:(obj.udpPorts!=='-'?obj.udpPorts:'');
        const protoRaw=(obj.proto||'').toLowerCase();
        const proto=protoRaw.includes('icmp')?'icmp':(protoRaw.includes('udp')&&!protoRaw.includes('tcp'))?'udp':(protoRaw.includes('tcp')?'tcp':'');
        return{proto,port:ports&&ports!=='-'?ports:''};
      }
      // 服務群組攤平（2026-09-16 新增）：與 toMikrotik() 的 svcGroupExpand() 同一套演算法
      // （依協定分桶——同協定成員合併一筆、逗號合併埠清單；跨協定成員展開成對應協定數量的
      // 多條規則），但輸出端不同：EdgeOS 的 destination `port` 葉節點本來就原生支援逗號分隔
      // 多埠字面值（既有單一具名服務物件、埠號為 "80,443" 這類字串時就是直接整串塞進
      // `port ${svcPort}`，見下方 buildOneRule()），故不需要另外產生 `firewall group
      // port-group NAME {...}` 定義區塊再引用——每個協定桶直接輸出成一筆規則的字面 port 值即可，
      // 比位址群組的 group{address-group} 寫法更單純。巢狀群組僅展開一層不遞迴，比照既有
      // 位址群組限制（見 getConversionCaveats()）
      function svcGroupExpand(val){
        const obj=(parsed.services||[]).find(s=>s.category==='group'&&s.name===val);
        if(!obj)return null;
        const buckets=new Map(); // proto -> Set(port)
        sl(obj.members).forEach(mn=>{
          const single=svcLiteral(mn);
          if(!single)return;
          if(!buckets.has(single.proto))buckets.set(single.proto,new Set());
          if(single.port)buckets.get(single.proto).add(single.port);
        });
        if(!buckets.size)return null;
        return Array.from(buckets,([proto,ports])=>({proto,port:[...ports].join(',')}));
      }
      function buildOneRule(num,p,svcProto,svcPort){
        const lines=[`        rule ${num} {`];
        lines.push(`            action ${p.action==='accept'?'accept':'drop'}`);
        if(p.comments)lines.push(`            description "${qstr(p.comments)}"`);
        if(svcProto&&!/^(any|all)$/i.test(svcProto))lines.push(`            protocol ${svcProto}`);
        const srcGroup=p.srcAddr?addrGroupRef(p.srcAddr,p._vdom):null;
        if(srcGroup){
          lines.push('            source {');
          lines.push('                group {');
          lines.push(`                    address-group ${srcGroup}`);
          lines.push('                }');
          lines.push('            }');
        } else if(p.srcAddr&&!/^(any|all|-)$/i.test(p.srcAddr)){
          lines.push('            source {');
          lines.push(`                address ${p.srcAddr}`);
          lines.push('            }');
        }
        const dstGroup=p.dstAddr?addrGroupRef(p.dstAddr,p._vdom):null;
        if(dstGroup||(p.dstAddr&&!/^(any|all|-)$/i.test(p.dstAddr))||svcPort){
          lines.push('            destination {');
          if(dstGroup) { lines.push('                group {'); lines.push(`                    address-group ${dstGroup}`); lines.push('                }'); }
          else if(p.dstAddr&&!/^(any|all|-)$/i.test(p.dstAddr)) lines.push(`                address ${p.dstAddr}`);
          if(svcPort)lines.push(`                port ${svcPort}`);
          lines.push('            }');
        }
        if(p.logtraffic==='all')lines.push('            log enable');
        if(p.status==='disable')lines.push('            disable');
        lines.push('        }');
        return lines.join('\n');
      }
      const ruleBlocks=[];
      rules.forEach((p,idx)=>{
        const num=(idx+1)*10;
        const named=svcLiteral(p.service);
        const grouped=named?null:svcGroupExpand(p.service);
        if(grouped&&grouped.length){
          // 規則序號留有 10 的間距（見上方 num 算式），同一原始規則展開的子規則用 num+子索引，
          // 最多 9 個協定桶不會撞到下一筆原始規則的 num（下一筆是 num+10）
          grouped.forEach((g,gi)=>ruleBlocks.push(buildOneRule(num+gi,p,g.proto,g.port)));
          return;
        }
        // 常見服務名稱（HTTP、HTTPS…）原本整個當協定名稱輸出，改解析成協定＋埠；查不到時停用
        const sv=named?null:resolveSvc(p.service, parsed);
        const svcProto=named?named.proto:(sv.proto==='ip'?'all':sv.proto), svcPort=named?named.port:(sv.port||'');
        ruleBlocks.push(buildOneRule(num,sv&&sv.unresolved?{...p,status:'disable',comments:`UNRESOLVED service ${sv.unresolved}`}:p,svcProto,svcPort));
      });
      L.push('firewall {');
      if(neededAddrGroups.size){
        L.push('    group {');
        neededAddrGroups.forEach(({name,members})=>{
          L.push(`        address-group ${name} {`);
          members.forEach(mem=>L.push(`            address ${mem}`));
          L.push('        }');
        });
        L.push('    }');
      }
      L.push('    name CONVERTED_IN {');
      L.push('        default-action drop');
      L.push(...ruleBlocks);
      L.push('    }');
      L.push('}');
    }

    const natRules=parsed.nat||[];
    if(natRules.length){
      L.push('service {');
      L.push('    nat {');
      natRules.forEach((n,idx)=>{
        const num=5000+idx*10;
        L.push(`        rule ${num} {`);
        if(n.comment)L.push(`            description "${qstr(n.comment)}"`);
        if(n.type==='vip'){
          L.push('            type destination');
          if(n.extIntf&&n.extIntf!=='-')L.push(`            inbound-interface ${n.extIntf}`);
          L.push('            destination {');
          if(n.extIp&&n.extIp!=='-')L.push(`                address ${n.extIp}`);
          if(n.extPort&&n.extPort!=='-')L.push(`                port ${n.extPort}`);
          L.push('            }');
          L.push('            inside-address {');
          if(n.mapIp&&n.mapIp!=='-')L.push(`                address ${n.mapIp}`);
          if(n.mapPort&&n.mapPort!=='-')L.push(`                port ${n.mapPort}`);
          L.push('            }');
        }else if(n.mapIp==='masquerade'||n.poolType==='masquerade'){
          L.push('            type masquerade');
          if(n.extIntf&&n.extIntf!=='-')L.push(`            outbound-interface ${n.extIntf}`);
        }else{
          L.push('            type source');
          if(n.extIntf&&n.extIntf!=='-')L.push(`            outbound-interface ${n.extIntf}`);
          if(n.extIp&&n.extIp!=='-'){
            L.push('            source {');
            L.push(`                address ${n.extIp}`);
            L.push('            }');
          }
          if(n.mapIp&&n.mapIp!=='-'&&n.mapIp!=='masquerade'){
            L.push('            outside-address {');
            L.push(`                address ${n.mapIp}`);
            L.push('            }');
          }
        }
        if(n.proto&&n.proto!=='-')L.push(`            protocol ${n.proto}`);
        L.push('        }');
      });
      L.push('    }');
      L.push('}');
    }

    const routes=(parsed.routes||[]).filter(r=>r.type==='static'||r.type==='default');
    if(routes.length){
      L.push('protocols {');
      L.push('    static {');
      // 同一目的網段多個下一跳要寫在同一個 route 區塊內（分開寫讀回只剩最後一個）；
      // 只有出口介面沒有下一跳位址的路由用 interface-route／next-hop-interface
      const grp={};
      routes.forEach(r=>{
        const viaIf=!(r.gateway&&r.gateway!=='-')&&r.device&&r.device!=='-';
        const k=(viaIf?'interface-route ':'route ')+routeCidr(r.dst);
        (grp[k]=grp[k]||[]).push(r);
      });
      Object.entries(grp).forEach(([k,rs])=>{
        L.push(`        ${k} {`);
        rs.forEach(r=>{
          const viaIf=k.startsWith('interface-route');
          L.push(viaIf?`            next-hop-interface ${r.device} {`:`            next-hop ${r.gateway} {`);
          if(r.distance&&r.distance!=='-'&&r.distance!=='0')L.push(`                distance ${r.distance}`);
          L.push('            }');
        });
        L.push('        }');
      });
      L.push('    }');
      L.push('}');
    }

    return L.join('\n');
  }

  function toOpenWrt(parsed) {
    // UCI stanza 格式（package/config/option/list），與其餘多數轉換函式的扁平 CLI／巢狀
    // 大括號風格皆不同。來源 parsed.policies 的 srcIntf/dstIntf 未必是 UCI 慣用的 zone
    // 名稱，此處直接沿用其值當 zone 名稱並自動合成對應 config zone 區塊（list network 用
    // 同名），讓輸出至少能自我一致（zone 有定義），已於 getConversionCaveats() 提醒人工
    // 核對這組自動合成的 zone／network 對應是否符合實際拓樸
    const L=[], d=parsed.deviceInfo;
    const maskFromBits=(bits)=>{if(!Number.isFinite(bits))return '255.255.255.0';const m=bits===0?0:(0xFFFFFFFF<<(32-bits))>>>0;return [(m>>>24)&255,(m>>>16)&255,(m>>>8)&255,m&255].join('.');};
    L.push(`# ${hdr(parsed.vendor||'?','OpenWrt (UCI)',d.hostname)}`);
    L.push('');
    L.push(`package network`);
    L.push('');
    parsed.interfaces.forEach(i=>{
      const dy=ifDyn(i);
      // DHCP（XN287）：UCI option proto 'dhcp'；PPPoE 只留 REVIEW 註記
      if(dy==='dhcp'){ L.push(`config interface '${i.name}'`, `\toption ifname '${i.name}'`, `\toption proto 'dhcp'`, ''); return; }
      if(dy){ L.push(`# ${reviewDyn(i)}`, ''); return; }
      if(!i.ip||i.ip==='-'||i.ip==='DHCP')return;
      L.push(`config interface '${i.name}'`);
      L.push(`\toption ifname '${i.name}'`);
      L.push(`\toption proto 'static'`);
      L.push(`\toption ipaddr '${i.ip}'`);
      if(i.mask&&i.mask!=='-')L.push(`\toption netmask '${i.mask}'`);
      // 次要IP（2026-08-18 補上輸出端，官方 OpenWrt UCI 慣例確認額外位址用重複的
      // list ipaddr 'A.B.C.D/N' 行（CIDR 格式，與主要位址 option ipaddr/option netmask
      // 分開兩欄不同），與 parser 端既有 s.lists.ipaddr 語法對稱）
      (i.secondaryIps||[]).forEach(s=>L.push(`\tlist ipaddr '${cidr(s.ip,s.mask)}'`));
      L.push('');
    });
    const routes=(parsed.routes||[]).filter(r=>r.type==='static'||r.type==='default');
    routes.forEach(r=>{
      const [net,bitsStr]=routeCidr(r.dst).split('/');
      L.push(`config route`);
      L.push(`\toption target '${net}'`);
      if(bitsStr)L.push(`\toption netmask '${maskFromBits(parseInt(bitsStr,10))}'`);
      if(r.gateway&&r.gateway!=='-')L.push(`\toption gateway '${r.gateway}'`);
      if(r.device&&r.device!=='-')L.push(`\toption interface '${r.device}'`);
      L.push('');
    });
    L.push(`package firewall`);
    L.push('');
    const zones=new Set();
    (parsed.policies||[]).forEach(p=>{
      if(p.srcIntf&&p.srcIntf!=='any')zones.add(p.srcIntf);
      if(p.dstIntf&&p.dstIntf!=='any')zones.add(p.dstIntf);
    });
    zones.forEach(z=>{
      L.push(`config zone`);
      L.push(`\toption name '${z}'`);
      L.push(`\tlist network '${z}'`);
      L.push(`\toption input 'ACCEPT'`);
      L.push(`\toption output 'ACCEPT'`);
      L.push(`\toption forward 'REJECT'`);
      L.push('');
    });
    // 2026-09-10 新增：具名位址/服務物件攤平。OpenWrtParser 本身查無任何具名物件語法佐證
    // （`config ipset` 與規則完整引用語法未查證，見本檔案開頭既有註解），UCI 的 src_ip/
    // dest_ip/proto/dest_port 選項本來就只接受字面值，故唯一可行修法是把具名物件解析成
    // 字面 IP/CIDR/range 與 protocol/port 直接內嵌，而非嘗試發明 UCI 未查證過的具名物件語法。
    // **address-group 已於 2026-09-14 補上（原「查無佐證維持現狀不處理」已查證解除）**：
    // 直接讀取 oldwiki.archive.openwrt.org/doc/uci/firewall 官方 `config ipset` 完整選項表
    // （`match`/`storage`/`name` 等）＋多筆真實社群設定範例（`list entry 'IP'`/`list entry
    // 'CIDR'` 靜態成員語法），確認 `config ipset` 搭配 `option match 'src_net'|'dest_net'`
    // ＋逐筆 `list entry` 是有效寫法，規則端改用 `option ipset 'NAME'` 引用（取代
    // `option src_ip`/`option dest_ip`）。**FQDN 群組成員仍不支援**——ipset 是核心層級的
    // IP/網段/連接埠/MAC 集合結構，語意上本來就不可能儲存主機名稱，這是架構限制而非查證
    // 不足，與既有「查無佐證」的 service-group（服務物件語法本身仍未查到）分開判斷。
    // 一個位址群組若同時被當 src 與 dst 使用，因 ipset 的比對方向（match 選項）在宣告時
    // 就固定、無法同時代表兩者，MVP 範圍僅依「群組第一次出現時的方向」宣告一份 ipset，
    // 之後不論再被哪個方向引用皆沿用同一份（真實設定檔裡同一個群組絕大多數只會固定用在
    // 單一方向，此限制為已知邊界案例，非本輪查證範圍）。
    const owLiteralAddrRe=/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$|^[0-9a-f:]+:[0-9a-f:]*(\/\d{1,3})?$/i;
    function owAddrObjLiteral(obj){
      return obj.type==='iprange'?`${obj.startIp}-${obj.endIp}`:addrCidr(obj);
    }
    function owAddrLiteral(val){
      if(!val||/^(any|all|-)$/i.test(val)||owLiteralAddrRe.test(val))return{literal:val};
      const obj=(parsed.addresses||[]).find(a=>a.category==='address'&&a.name===val&&a.type!=='fqdn');
      if(obj)return{literal:owAddrObjLiteral(obj)};
      const grp=(parsed.addresses||[]).find(a=>a.category==='address-group'&&a.name===val);
      if(grp)return{ipset:val};
      return{literal:val};
    }
    function owSvcLiteral(val){
      if(!val||val.includes('/'))return null;
      const obj=(parsed.services||[]).find(s=>s.category==='service'&&s.name===val);
      if(!obj)return null;
      const port=obj.tcpPorts!=='-'&&obj.tcpPorts?obj.tcpPorts:(obj.udpPorts!=='-'?obj.udpPorts:'');
      const protoRaw=(obj.proto||'').toLowerCase();
      const proto=protoRaw.includes('icmp')?'icmp':(protoRaw.includes('udp')&&!protoRaw.includes('tcp'))?'udp':(protoRaw.includes('tcp')?'tcp':'');
      return{proto,port:port&&port!=='-'?port:''};
    }
    // 第一輪：掃過全部 policy 決定每個 address-group 第一次出現的方向，並依此輸出 config ipset
    // （必須排在 config rule 之前，UCI 檔案內具名區塊沒有先後宣告限制，但比照人類手寫慣例
    // 讓後面的 rule 引用時容易對照）
    const owIpsetDir={};
    (parsed.policies||[]).forEach(p=>{
      const sr=owAddrLiteral(p.srcAddr), dr=owAddrLiteral(p.dstAddr);
      if(sr.ipset&&!(sr.ipset in owIpsetDir))owIpsetDir[sr.ipset]='src';
      if(dr.ipset&&!(dr.ipset in owIpsetDir))owIpsetDir[dr.ipset]='dest';
    });
    Object.keys(owIpsetDir).forEach(name=>{
      const grp=(parsed.addresses||[]).find(a=>a.category==='address-group'&&a.name===name);
      if(!grp)return;
      L.push(`config ipset`);
      L.push(`\toption name '${name}'`);
      L.push(`\toption match '${owIpsetDir[name]}_net'`);
      sl(grp.members).forEach(m=>{
        const memObj=(parsed.addresses||[]).find(a=>a.category==='address'&&a.name===m&&a.type!=='fqdn');
        L.push(`\tlist entry '${memObj?owAddrObjLiteral(memObj):m}'`);
      });
      L.push('');
    });
    // 多值逐一展開；常見服務名稱解析成協定＋埠，查不到時停用（原本 option proto 'HTTP, HTTPS'）
    splitPolicies(parsed.policies).forEach(p0=>{
      const named0=owSvcLiteral(p0.service);
      const sv=named0?null:resolveSvc(p0.service, parsed);
      const p=sv&&sv.unresolved?{...p0,status:'disable',name:`UNRESOLVED service ${sv.unresolved} - ${p0.name}`}:p0;
      L.push(`config rule`);
      if(p.name)L.push(`\toption name '${p.name}'`);
      if(p.srcIntf&&p.srcIntf!=='any')L.push(`\toption src '${p.srcIntf}'`);
      if(p.dstIntf&&p.dstIntf!=='any')L.push(`\toption dest '${p.dstIntf}'`);
      const named=owSvcLiteral(p.service);
      const svcProto=named?named.proto:(sv.proto==='ip'?'any':sv.proto), svcPort=named?named.port:(sv.port||'');
      if(svcProto&&!/^(any|all)$/i.test(svcProto))L.push(`\toption proto '${svcProto}'`);
      if(svcPort)L.push(`\toption dest_port '${svcPort}'`);
      const srcRes=owAddrLiteral(p.srcAddr), dstRes=owAddrLiteral(p.dstAddr);
      if(srcRes.ipset)L.push(`\toption ipset '${srcRes.ipset}'`);
      else if(srcRes.literal&&!/^(any|all|-)$/i.test(srcRes.literal))L.push(`\toption src_ip '${srcRes.literal}'`);
      if(dstRes.ipset&&dstRes.ipset!==srcRes.ipset)L.push(`\toption ipset '${dstRes.ipset}'`);
      else if(!dstRes.ipset&&dstRes.literal&&!/^(any|all|-)$/i.test(dstRes.literal))L.push(`\toption dest_ip '${dstRes.literal}'`);
      L.push(`\toption target '${p.action==='accept'?'ACCEPT':'REJECT'}'`);
      if(p.status==='disable')L.push(`\toption enabled '0'`);
      L.push('');
    });
    (parsed.nat||[]).forEach(n=>{
      L.push(`config redirect`);
      if(n.comment)L.push(`\toption name '${qstr(n.comment,"'")}'`);
      if(n.type==='vip'){
        if(n.extIntf&&n.extIntf!=='-')L.push(`\toption src '${n.extIntf}'`);
        if(n.extPort&&n.extPort!=='-')L.push(`\toption src_dport '${n.extPort}'`);
        if(n.mapIp&&n.mapIp!=='-')L.push(`\toption dest_ip '${n.mapIp}'`);
        if(n.mapPort&&n.mapPort!=='-')L.push(`\toption dest_port '${n.mapPort}'`);
      }else{
        L.push(`\toption target 'SNAT'`);
        if(n.extIntf&&n.extIntf!=='-')L.push(`\toption src '${n.extIntf}'`);
        if(n.extIp&&n.extIp!=='-')L.push(`\toption src_ip '${n.extIp}'`);
        if(n.mapIp&&n.mapIp!=='-'&&n.mapIp!=='masquerade')L.push(`\toption src_dip '${n.mapIp}'`);
      }
      if(n.proto&&n.proto!=='-')L.push(`\toption proto '${n.proto}'`);
      L.push('');
    });
    return L.join('\n').replace(/\n+$/,'\n');
  }

  function toMikrotik(parsed) {
    const L=[], d=parsed.deviceInfo;
    L.push(`# ${hdr(parsed.vendor||'?','RouterOS 7',d.hostname)}`);
    L.push(`/system identity set name=${qstr(d.hostname)}`);
    L.push('');

    // 2026-07-24 修復：原本直接把 "port5.100" 這種點號子介面名稱塞進 interface= 參數，
    // RouterOS 完全沒有這種命名慣例（會被當成一個不存在的介面字面字串，語意錯誤）。
    // 改為先產生原生的 /interface vlan 區塊，/ip address 的 VLAN 介面改引用這個新名稱
    const vlanIfs=parsed.interfaces.filter(i=>i.type==='vlan'&&i.vlanId&&i.vlanId!=='-'&&i.interface);
    if(vlanIfs.length){
      L.push('/interface vlan');
      vlanIfs.forEach(v=>L.push(`add name=vlan${v.vlanId} vlan-id=${v.vlanId} interface=${v.interface}`));
      L.push('');
    }
    if(parsed.interfaces.length) {
      L.push('/ip address');
      parsed.interfaces.forEach(i=>{
        const ifName=(i.type==='vlan'&&i.vlanId&&i.vlanId!=='-'&&i.interface)?`vlan${i.vlanId}`:i.name;
        if(i.ip&&i.ip!=='-'&&i.ip!=='DHCP') {
          const pfx=i.mask&&i.mask!=='-'?(i.mask.includes('.')?bits(i.mask):i.mask):'24';
          L.push(`add address=${i.ip}/${pfx} interface=${ifName}${i.desc&&i.desc!=='-'?' comment="'+qstr(i.desc)+'"':''}`);
        }
        // 次要IP（2026-08-18 補上輸出端，官方文件確認同一介面重複 /ip address add 即為附加式
        // 次要IP，無 secondary 關鍵字，與 parser 端既有「第一筆進 ip/mask、後續進
        // secondaryIps」邏輯對稱）
        (i.secondaryIps||[]).forEach(s=>{
          const spfx=s.mask&&s.mask!=='-'?(s.mask.includes('.')?bits(s.mask):s.mask):'24';
          L.push(`add address=${s.ip}/${spfx} interface=${ifName}`);
        });
      });
      L.push('');
      // DHCP／PPPoE 用戶端（XN287）：/ip dhcp-client、/interface pppoe-client（帳密以 CHANGE_ME 佔位）
      const mtIf=i=>(i.type==='vlan'&&i.vlanId&&i.vlanId!=='-'&&i.interface)?`vlan${i.vlanId}`:i.name;
      const mtD=parsed.interfaces.filter(i=>ifDyn(i)==='dhcp'), mtP=parsed.interfaces.filter(i=>ifDyn(i)==='pppoe');
      if(mtD.length){ L.push('/ip dhcp-client'); mtD.forEach(i=>L.push(`add interface=${mtIf(i)} disabled=no`)); L.push(''); }
      if(mtP.length){ L.push('/interface pppoe-client'); mtP.forEach(i=>L.push(`add name=pppoe-${mtIf(i)} interface=${mtIf(i)} user=CHANGE_ME password=CHANGE_ME add-default-route=yes disabled=no`)); L.push(''); }
    }

    // 2026-08-09 修復：round-trip 測試（CV46b）發現既有 bug——上方 /ip address 對 VRRP
    // 虛擬介面（如 vrrp1）只輸出位址綁定，卻從未輸出 /interface vrrp add name=vrrp1 ...
    // 本體，貼到真實裝置會因該介面不存在而被拒絕；比照 MikrotikParser.parseMikrotikHa()
    // 已查證的真實語法（/interface vrrp 底下 add 一行含 name/interface/vrid/priority）補回
    const vrrpIf=parsed.interfaces.find(i=>i.type==='vrrp');
    if(vrrpIf&&parsed.ha&&parsed.ha.enabled&&parsed.ha.mode==='VRRP'){
      L.push('/interface vrrp');
      L.push(`add name=${vrrpIf.name} interface=${parsed.ha.syncInterface&&parsed.ha.syncInterface!=='-'?parsed.ha.syncInterface:'ether1'} vrid=${parsed.ha.groupId&&parsed.ha.groupId!=='-'?parsed.ha.groupId:'1'} priority=${parsed.ha.priority&&parsed.ha.priority!=='-'?parsed.ha.priority:'100'}`);
      L.push('');
    }

    const sroutes=parsed.routes.filter(r=>r.type==='static'||r.type==='default');
    if(sroutes.length) {
      L.push('/ip route');
      sroutes.forEach(r=>{ const {net,mask}=netMaskOf(r.dst,r.mask); L.push(`add dst-address=${net}/${bits(mask)} gateway=${r.gateway||'0.0.0.0'}${r.distance&&r.distance!=='-'?' distance='+r.distance:''}`); });
      L.push('');
    }

    const ivpns=parsed.vpn.filter(v=>v.type==='ipsec-p1');
    if(ivpns.length) {
      L.push('/ip ipsec proposal');
      ivpns.forEach(v=>{
        const [e,h]=splitProp(v.proposal);
        L.push(`add name=${v.name}-proposal enc-algorithms=${normEnc(e,'mikrotik')} auth-algorithms=${normHash(h,'mikrotik')} lifetime=${v.lifetime||'30m'}`);
      });
      L.push('');
      L.push('/ip ipsec peer');
      ivpns.forEach(v=>L.push(`add name=${v.name}-peer address=${v.remote||'0.0.0.0/32'} exchange-mode=${v.ikeVer==='2'?'ike2':'main'}`));
      L.push('');
      L.push('/ip ipsec identity');
      ivpns.forEach(v=>L.push(`add peer=${v.name}-peer auth-method=${v.authMethod==='psk'?'pre-shared-key':'rsa-signature'} secret=PLACEHOLDER`));
      L.push('');
    }

    if(parsed.nat.length) {
      L.push('/ip firewall nat');
      const nz=(v,fb)=>(v&&v!=='-')?v:fb;
      parsed.nat.forEach(n=>{
        // 目的 NAT（RV4）：沒有外部位址時不寫 dst-address（原本寫成 0.0.0.0，只會比對到 0.0.0.0）；
        // 有轉埠時帶 protocol／dst-port／to-ports（原本埠號全部遺失，等於整個位址都轉給內部主機）
        // 進入介面（extIntf）一併帶出；埠號 '-' 視為沒有值（RV9：原本輸出 dst-port=-／to-ports=-）。
        // 沒有目的位址也沒有進入介面時，規則會比對到所有新連線（含 LAN 上網流量），輸出為停用並註記 REVIEW
        if(n.type==='vip'||n.type==='static'){
          const ext=nz(n.extIp,''), inIf=nz(n.extIntf,''), pr=String(n.proto||'').toLowerCase();
          const hasExt=/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(ext)&&ext!=='0.0.0.0';
          const pf=n.portFwd==='enable'&&/^(tcp|udp)$/.test(pr), ep=pf?nz(n.extPort,''):'', mp=pf?nz(n.mapPort,''):'';
          const open=!hasExt&&!inIf;
          // 有轉埠但協定不明（來源沒寫，如 Check Point 以服務名稱表示）：RouterOS 的 dst-port 必須搭配 protocol，不能只轉位址（XN163）
          const noProto=n.portFwd==='enable'&&!!nz(n.extPort,'')&&!pf;
          const why=open?'no destination address or in-interface':noProto?`port ${nz(n.extPort,'')} without a known protocol`:'';
          const cmt=why?`REVIEW: ${why} - rule disabled; ${n.name||''}`:(n.name||'');
          L.push(`add chain=dstnat${hasExt?` dst-address=${ext}`:''}${inIf?` in-interface=${inIf}`:''}${ep||mp?` protocol=${pr}`:''}${ep?` dst-port=${ep}`:''} action=dst-nat to-addresses=${nz(n.mapIp,'0.0.0.0')}${mp?` to-ports=${mp}`:''}${why?' disabled=yes':''} comment="${qstr(cmt)}"`);
        }
        else L.push(`add chain=srcnat out-interface=${nz(n.srcIntf,nz(n.extIntf,'ether1'))} action=masquerade comment="${qstr(n.name)}"`);
      });
      L.push('');
    }

    // WLAN（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：/interface wireless
    // security-profiles + /interface wireless，來源為 parseMikrotikWireless() 已解析出的
    // 真實資料。CAPsMAN（parsed.wlan.capsmanEnabled/capsmanConfigs）不在本輪範圍
    if(parsed.wlan){
      const secProfileList=parsed.wlan.secProfileList||[];
      if(secProfileList.length){
        L.push('/interface wireless security-profiles');
        secProfileList.forEach(s=>{
          let line=`add name=${s.name}`;
          if(s.authTypes&&s.authTypes!=='none')line+=` authentication-types=${s.authTypes}`;
          if(s.mode&&s.mode!=='none')line+=` mode=${s.mode}`;
          if(s.hasKey)line+=' wpa2-pre-shared-key=PLACEHOLDER';
          L.push(line);
        });
        L.push('');
      }
      const wlanIfs=parsed.wlan.interfaces||[];
      if(wlanIfs.length){
        L.push('/interface wireless');
        wlanIfs.forEach(w=>{
          let line=`add name=${w.name}`;
          if(w.ssid&&w.ssid!=='-')line+=` ssid=${w.ssid}`;
          if(w.band&&w.band!=='-')line+=` band=${w.band}`;
          if(w.mode&&w.mode!=='-')line+=` mode=${w.mode}`;
          if(w.frequency&&w.frequency!=='auto')line+=` frequency=${w.frequency}`;
          if(w.channelWidth&&w.channelWidth!=='-')line+=` channel-width=${w.channelWidth}`;
          if(w.country&&w.country!=='-')line+=` country=${w.country}`;
          if(w.secProfile&&w.secProfile!=='default')line+=` security-profile=${w.secProfile}`;
          if(w.disabled==='yes')line+=' disabled=yes';
          if(w.comment&&w.comment!=='-')line+=` comment="${qstr(w.comment)}"`;
          L.push(line);
        });
        L.push('');
      }
    }

    // WWAN（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：/interface lte apn（APN 設定檔）
    // + /interface lte（介面本體，其 apn= 參數引用的是 APN 設定檔名稱，非介面自己的 APN
    // 字面值），來源為 parseMikrotikLte() 已解析出的真實資料
    if(parsed.wwan){
      const apnProfiles=parsed.wwan.apnProfiles||[];
      if(apnProfiles.length){
        L.push('/interface lte apn');
        apnProfiles.forEach(a=>{
          let line=`add name=${a.name} apn=${a.apn}`;
          if(a.authType&&a.authType!=='none')line+=` authentication=${a.authType}`;
          if(a.username&&a.username!=='-')line+=` user=${a.username}`;
          if(a.passwd==='set')line+=' password=PLACEHOLDER';
          if(a.ipType&&a.ipType!=='ipv4')line+=` ip-type=${a.ipType}`;
          if(a.distance&&a.distance!=='2')line+=` default-route-distance=${a.distance}`;
          L.push(line);
        });
        L.push('');
      }
      const lteInterfaces=parsed.wwan.lteInterfaces||[];
      if(lteInterfaces.length){
        L.push('/interface lte');
        lteInterfaces.forEach(l=>{
          let line=`add name=${l.name}`;
          if(l.apnProfile&&l.apnProfile!=='-')line+=` apn=${l.apnProfile}`;
          if(l.allowRoaming==='yes')line+=' allow-roaming=yes';
          if(l.disabled==='yes')line+=' disabled=yes';
          if(l.comment&&l.comment!=='-')line+=` comment="${qstr(l.comment)}"`;
          L.push(line);
        });
        L.push('');
      }
    }

    // Log Servers（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：/system logging action，
    // 來源為 parseLogServers() 已解析出的真實資料，name 為 parser 反查用的識別鍵須無條件輸出
    if(parsed.logservers&&parsed.logservers.syslog&&parsed.logservers.syslog.length){
      L.push('/system logging action');
      parsed.logservers.syslog.forEach((s,i)=>{
        // 來源沒有名稱（ASA／F5 等的 logging host）時給序號名稱，避免輸出 name=undefined（RV1）
        let line=`add name=${s.name&&s.name!=='-'?qstr(s.name).replace(/\s+/g,'_'):'remote'+(i+1)} target=remote remote=${s.server}`;
        if(s.port&&s.port!=='514')line+=` remote-port=${s.port}`;
        if(s.facility&&s.facility!=='local7')line+=` syslog-facility=${s.facility}`;
        if(s.format==='BSD')line+=' bsd-syslog=yes';
        if(s.level&&s.level!=='info')line+=` syslog-severity=${s.level}`;
        L.push(line);
      });
      L.push('');
    }

    // SNMP（2026-08-20 新增，LOSS_FIELDS 同廠牌自轉補齊）：/snmp（enable/agent）+
    // /snmp community，來源為 parseSnmp() 已解析出的真實資料。v3 使用者（parsed.snmp.v3users）
    // 不在本輪範圍——parser 端判定 v3 的依據是 security=private 或 authentication-password
    // 存在，與一般 community 共用同一個 /snmp community 區塊語法，本輪僅輸出一般 community
    if(parsed.snmp&&parsed.snmp.enabled){
      const agent=parsed.snmp.agent||{};
      // splitSections() 要求區段標頭（/snmp）獨立一行，隨後的 set/add 才會被收進該區段，
      // 不能寫成 "/snmp set enabled=yes ..." 單行（那樣整行會被誤判成一個不存在的區段名）
      let line='set enabled=yes';
      if(agent.contact&&agent.contact!=='-')line+=` contact="${agent.contact}"`;
      if(agent.location&&agent.location!=='-')line+=` location="${agent.location}"`;
      if(agent.name&&agent.name!=='-')line+=` name=${agent.name}`;
      if(agent.version){
        if(agent.version.includes('v1'))line+=' trap-version=1';
        else if(agent.version.includes('v3'))line+=' trap-version=3';
      }
      const trapIps=(parsed.snmp.trapServers||[]).map(t=>t.ip).filter(Boolean).join(',');
      if(trapIps)line+=` trap-target=${trapIps}`;
      L.push('/snmp');
      L.push(line);
      L.push('');
      const communities=(parsed.snmp.communities||[]);
      if(communities.length){
        L.push('/snmp community');
        communities.forEach(c=>{
          let cline=`add name=${c.name}`;
          if(c.permission==='rw')cline+=' security=write';
          if(c.allowedHosts&&c.allowedHosts.length)cline+=` addresses=${c.allowedHosts.join(',')}`;
          L.push(cline);
        });
        L.push('');
      }
    }

    if(parsed.policies.length) {
      // 2026-09-10 新增：具名位址/服務物件攤平。RouterOS `src-address=`/`dst-address=` 僅接受
      // 字面 IP/CIDR，真正引用「具名物件」需改用 `src-address-list=`/`dst-address-list=` 指向
      // 一個 `/ip firewall address-list`（MikrotikParser 對稱讀回 `@<list名稱>`，見該檔案
      // parseLine() 的 src/dst-address-list 分支，屬既有機制非本輪新增）。service 因 RouterOS
      // 本身無具名服務物件概念（parsed.services 對 MikroTik 來源本來就是從規則反推合成的展示
      // 用資料，非裝置真正語法），命中具名物件時直接解析成字面 protocol/port，不嘗試發明不存在
      // 的語法；查無法解析（找不到具名物件、且格式本身也不像已知字面值）時維持既有行為原樣輸出。
      // 2026-09-10（續）擴大：address-group／FQDN 攤平。RouterOS 的「具名位址清單」本來就是
      // /ip firewall address-list 用同一個 list= 名稱重複 add 多筆 address= 組成（單一成員時
      // MikrotikParser 判成 category:'address'，多筆成員時判成 category:'address-group'，見該
      // parser 的 parseAddressObjects()——兩者是同一種底層機制、只是成員數量不同，故 address-group
      // 攤平不需新查證，直接沿用相同的 list 輸出手法，逐一輸出全部成員）；FQDN 同理——parser 的
      // 型別判斷式本身（addr.match(/[a-zA-Z]/)?'fqdn':...）就證明 address-list 的 address= 值
      // 接受網域名稱字面值，非本輪臆測
      const neededLists=new Map(); // name -> array of literal values
      const isLiteralAddr=v=>/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v)||/^[0-9a-f:]+:[0-9a-f:]*(\/\d{1,3})?$/i.test(v);
      function mtExpand(name,seen){
        if(seen.has(name)) return [];
        seen.add(name);
        const o=(parsed.addresses||[]).find(x=>x.name===name&&(x.category==='address'||x.category==='address-group'));
        if(!o) return isLiteralAddr(name)?[name]:[];
        if(o.category==='address-group') return [...new Set(sl(o.members).flatMap(m=>mtExpand(m,seen)))];
        if(o.type==='iprange') return [`${o.startIp}-${o.endIp}`];
        if(o.type==='fqdn') return [o.fqdn];
        return [addrCidr(o)];
      }
      function addrRef(val){
        const tok=sl(val)[0];
        if(!tok||/^(any|all|-)$/i.test(tok))return null;
        if(isLiteralAddr(tok))return{list:false,value:tok};
        const obj=(parsed.addresses||[]).find(a=>a.name===tok&&(a.category==='address'||a.category==='address-group'));
        // 查不到的名稱不是合法位址（VIP 名稱已由 _vipRefs() 換成位址），規則停用並註記（UNRESOLVED）
        if(!obj)return{list:false,value:tok,unresolved:true};
        if(!neededLists.has(obj.name)){
          let members;
          // 群組成員多為物件名稱（RouterOS address= 只接受位址），遞迴展開成實際位址；循環引用略過（XN147）
          if(obj.category==='address-group') members=mtExpand(obj.name,new Set());
          else if(obj.type==='iprange') members=[`${obj.startIp}-${obj.endIp}`];
          else if(obj.type==='fqdn') members=[obj.fqdn];
          else members=[addrCidr(obj)];
          if(!members.length)return{list:false,value:tok};
          neededLists.set(obj.name,members);
        }
        return{list:true,value:obj.name};
      }
      function svcLiteral(val){
        const tok=sl(val)[0]||'';
        const obj=(parsed.services||[]).find(s=>s.category==='service'&&s.name===tok);
        if(!obj)return null;
        const proto=(obj.proto||'TCP').toLowerCase();
        const p2=proto.includes('icmp')?'icmp':(proto.includes('udp')&&!proto.includes('tcp'))?'udp':'tcp';
        const portField=p2==='udp'?obj.udpPorts:obj.tcpPorts;
        const port=(portField&&portField!=='-')?portField:(p2==='udp'?obj.tcpPorts:obj.udpPorts);
        return{proto:p2,port:(port&&port!=='-')?String(port).split(/[,-]/)[0].trim():''};
      }
      // 服務群組攤平（2026-09-15 新增，MikroTik 已由既有 parseServiceObjects() 驗證過真實
      // 語法：dst-port= 同協定逗號分隔多埠清單、單一規則僅一個 protocol= 欄位）。查
      // parsed.services 找 category==='group' 且名稱相符的物件，逐一展開成員（重用
      // svcLiteral() 解析單一成員），依 protocol 分桶——同協定成員合併一筆規則、逗號合併
      // 埠清單；跨協定成員（如群組同時含 tcp/udp 服務）在輸出端展開成對應協定數量的多條
      // 規則，其餘比對條件（src/dst/action/comment）完全相同。巢狀群組（群組成員又是另一個
      // 群組）僅展開一層，不遞迴——比照既有位址群組「僅一層」限制，見 getConversionCaveats()
      function svcGroupExpand(val){
        const tok=sl(val)[0]||'';
        const obj=(parsed.services||[]).find(s=>s.category==='group'&&s.name===tok);
        if(!obj)return null;
        const buckets=new Map(); // proto -> Set(port)
        sl(obj.members).forEach(mn=>{
          const single=svcLiteral(mn);
          if(!single)return;
          if(!buckets.has(single.proto))buckets.set(single.proto,new Set());
          if(single.port)buckets.get(single.proto).add(single.port);
        });
        if(!buckets.size)return null;
        return Array.from(buckets,([proto,ports])=>({proto,port:[...ports].join(',')}));
      }
      const ruleLines=[];
      splitPolicies(parsed.policies).forEach(p=>{
        const baseLine=`add chain=forward action=${mapAction(p.action,'mikrotik')}`;
        const src=addrRef(p.srcAddr), dst=addrRef(p.dstAddr);
        let addrPart='';
        if(src) addrPart+= src.list?` src-address-list=${src.value}`:` src-address=${src.value}`;
        if(dst) addrPart+= dst.list?` dst-address-list=${dst.value}`:` dst-address=${dst.value}`;
        const badAddr=[src,dst].filter(a=>a&&a.unresolved).map(a=>a.value).join(', ');
        const commentPart=badAddr?` comment="UNRESOLVED ${badAddr.replace(/"/g,'')} - ${p.name}" disabled=yes`
          :` comment="${p.name}"`+(p.status==='disable'?' disabled=yes':'');
        const named=svcLiteral(p.service);
        const grouped=named?null:svcGroupExpand(p.service);
        if(grouped&&grouped.length){
          grouped.forEach(g=>{
            let line=baseLine+addrPart;
            if(g.proto) line+=` protocol=${g.proto}`;
            if(g.proto&&g.proto!=='icmp'&&g.port) line+=` dst-port=${g.port}`;
            line+=commentPart;
            ruleLines.push(line);
          });
          return;
        }
        let line=baseLine+addrPart;
        let proto='', port='', unresolved=badAddr;
        if(named){ proto=named.proto; port=named.port; }
        else {
          // 原本只看名稱是否含 tcp／udp 字樣，HTTP、HTTPS 這類名稱解析不出協定，規則變成不限服務
          const sv=resolveSvc(sl(p.service)[0]||'any', parsed);
          if(sv.unresolved) unresolved=[unresolved,'service '+sv.unresolved].filter(Boolean).join(', ');
          else if(sv.proto!=='ip'){ proto=sv.proto; port=sv.port?String(sv.port):''; }
        }
        if(proto) line+=` protocol=${proto}`;
        if(proto&&proto!=='icmp'&&port) line+=` dst-port=${port}`;
        line+=unresolved?` comment="UNRESOLVED ${String(unresolved).replace(/"/g,'')} - ${p.name}" disabled=yes`:commentPart;
        ruleLines.push(line);
      });
      if(neededLists.size){
        L.push('/ip firewall address-list');
        neededLists.forEach((members,name)=>members.forEach(v=>L.push(`add list=${name} address=${v}`)));
        L.push('');
      }
      L.push('/ip firewall filter');
      L.push(...ruleLines);
      L.push('');
    }

    return L.join('\n');
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  DISPATCHER — 10 廠牌互轉
  // ══════════════════════════════════════════════════════════════════════════
  // 轉換器無法表達的規則條件（2026-10-16）：連線狀態（established／related）、位址或服務取反、限定使用者／群組。
  // 各目標的 to*() 都不輸出這些條件，原本規則會靜默放寬（例如「允許既有連線」變成全部放行、只給管理員群組的規則變成給所有人），
  // 改為停用並在備註註明需人工改寫，不產生比原規則更寬的規則
  const _NOLIMIT = v => { const t = String(v == null ? '' : v).trim().toLowerCase(); return !t || t === '-' || t === 'any' || t === 'all' || t === 'none'; };
  function _unconvertible(p) {
    const why = [];
    if (Array.isArray(p.connState) && p.connState.length) why.push('connection-state ' + p.connState.join('/'));
    if (p.srcNegate === true || p.dstNegate === true || p.svcNegate === true) why.push('negate');
    if (!_NOLIMIT(p.users) || !_NOLIMIT(p.groups)) why.push('users/groups');
    return why;
  }
  // IPv6（XN57）：FortiGate／Palo Alto／Juniper（V6_TARGETS）輸出 IPv6 位址物件與規則，其餘目標不輸出 IPv6。
  // 依 FortiOS（address6 ip6、規則 srcaddr6／dstaddr6）、PAN-OS（ip-netmask 接受 IPv6）、Junos（address-book 可放 IPv6）文件
  const V6_TARGETS = { fortigate: 1, paloalto: 1, juniper: 1 };
  const _addrToks = v => String(v == null ? '' : v).split(/\s*,\s*/).map(s => s.trim()).filter(s => s && s !== '-');
  const _isV6Only = p => p._family === 'v6' || String(p.id).startsWith('v6/');
  const _hasColon = a => /:/.test(String(a.subnet || '')) || /:/.test(String(a.ip || '')) || /:/.test(String(a.startIp || ''));
  // 位址物件家族：v4｜v6｜mixed（群組同時含兩族）；any／all 與查不到的名稱回傳 any／v4
  function _famMap(parsed) {
    const by = Object.create(null), memo = Object.create(null);
    ((parsed && parsed.addresses) || []).forEach(a => { if (a && a.name && !(a.name in by)) by[a.name] = a; });
    const fam = (name, depth) => {
      if (_NOLIMIT(name)) return 'any';
      if (name in memo) return memo[name];
      // ASA 群組成員寫成「object 名稱」「object-group 名稱」「host 位址」或直接寫位址
      const key = String(name).replace(/^(object-group|object|host)\s+/, '').trim();
      const a = by[name] || by[key];
      let f = 'v4';
      if (!a) f = /:/.test(key) ? 'v6' : 'v4';
      else if (a.category === 'address6') f = 'v6';
      else if (/group/i.test(a.category || '') && (depth || 0) < 8) {
        const fs = _addrToks(a.members).map(m => fam(m, (depth || 0) + 1));
        const has6 = fs.some(x => x === 'v6' || x === 'mixed') || /6$/.test(a.category), has4 = fs.some(x => x === 'v4' || x === 'mixed');
        f = has6 && has4 ? 'mixed' : has6 ? 'v6' : 'v4';
      } else if (_hasColon(a)) f = 'v6';
      memo[name] = f; return f;
    };
    return fam;
  }
  // 把規則拆成 IPv4 與 IPv6 部分；沒有明確 IPv6 物件的規則原樣保留（不改既有輸出）。
  // 回傳 {policies, dual:[兩族都有的規則名], only:[只有 IPv6 的規則名], fam}
  function _familySplit(parsed) {
    const fam = _famMap(parsed), dual = [], only = [], policies = [];
    ((parsed && parsed.policies) || []).forEach(p => {
      const name = p.name || String(p.id);
      if (_isV6Only(p)) {
        only.push(name);
        const pick = (six, plain) => _addrToks(six).length ? six : plain;
        policies.push({ ...p, _family: 'v6', srcAddr: pick(p.srcAddr6, p.srcAddr), dstAddr: pick(p.dstAddr6, p.dstAddr) });
        return;
      }
      const side = (plain, six) => {
        const names = _addrToks(plain), fs = names.map(n => fam(n));
        const extra6 = _addrToks(six).filter(n => !names.includes(n));
        const v4 = names.filter((n, i) => fs[i] !== 'v6');
        const v6 = names.filter((n, i) => fs[i] === 'v6' || fs[i] === 'mixed').concat(extra6);
        return { v4: names.length ? v4 : ['all'], v6, exp6: fs.some(f => f === 'v6' || f === 'mixed') || extra6.some(n => !_NOLIMIT(n)), exp4: fs.some(f => f === 'v4') };
      };
      const s = side(p.srcAddr, p.srcAddr6), d = side(p.dstAddr, p.dstAddr6);
      if (!s.exp6 && !d.exp6) { policies.push(p); return; }
      const has4 = s.v4.length > 0 && d.v4.length > 0;
      // IPv6 部分：沒有 IPv6 名稱的一側，若該側也沒有明確的 IPv4 物件（只有 any／all）就補 all
      const six = x => x.v6.length ? x.v6 : (x.exp4 ? [] : ['all']);
      const s6 = six(s), d6 = six(d), has6 = s6.length > 0 && d6.length > 0;
      if (has4) policies.push({ ...p, _family: 'v4', srcAddr: s.v4.join(', '), dstAddr: d.v4.join(', '), srcAddr4: s.v4.join(', '), dstAddr4: d.v4.join(', '), srcAddr6: '-', dstAddr6: '-' });
      if (has6) {
        policies.push({ ...p, _family: 'v6', id: 'v6/' + p.id, name: has4 ? name + '-v6' : p.name, srcAddr: s6.join(', '), dstAddr: d6.join(', '), srcAddr4: '-', dstAddr4: '-', srcAddr6: s6.join(', '), dstAddr6: d6.join(', ') });
        (has4 ? dual : only).push(name);
      }
      if (!has4 && !has6) policies.push(p);
    });
    return { policies, dual, only, fam };
  }
  function _v6Report(parsed) { const r = _familySplit(parsed); return { dual: r.dual, only: r.only }; }
  // 依目標處理 IPv6：V6_TARGETS 用拆分後的規則；其他目標移除 IPv6 規則、IPv6 位址物件，群組只留 IPv4 成員
  function _applyFamilies(parsed, targetVendor) {
    if (!parsed || !Array.isArray(parsed.policies)) return parsed;
    const r = _familySplit(parsed);
    if (V6_TARGETS[targetVendor]) return { ...parsed, policies: r.policies };
    const addresses = (parsed.addresses || []).filter(a => r.fam(a.name) !== 'v6' && a.category !== 'address6' && a.category !== 'address-group6')
      .map(a => r.fam(a.name) === 'mixed' ? { ...a, members: _addrToks(a.members).filter(m => r.fam(m) !== 'v6').join(', ') } : a);
    return { ...parsed, addresses, policies: r.policies.filter(p => !_isV6Only(p)) };
  }
  // 規則名稱清單，最多 10 條
  const _nameList = a => a.slice(0, 10).join(', ') + (a.length > 10 ? ` … (+${a.length - 10})` : '');
  // 目標廠牌的名稱長度與字元限制（XN160）：轉換器原樣輸出名稱，超過或含不允許的字元時匯入會失敗；只提示、不自動改名。
  // 只收官方文件寫明的限制（查不到的廠牌與項目不檢查）：
  //  FortiGate：FortiOS 7.4 CLI Reference config firewall address name 79、config firewall policy name 35
  //  Palo Alto：PAN-OS 11.2 Web Interface Help Objects > Addresses，名稱最多 63 字（字元清單與實際接受的不一致，不檢查字元）
  //  Cisco ASA：Command Reference object network，1～64 字，英數與 _ - , / .
  //  Zyxel：ZLD CLI Reference address-object，1～31 字，英數與 _ -，第一個字不可為數字
  //  pfSense：Netgate 文件 Alias Configuration 只允許英數與 _；pf 載入別名表時上限 31 字（官方 redmine 的 pfctl 錯誤訊息）
  const NAME_LIMITS = {
    fortigate: { addr: { max: 79 }, policy: { max: 35 } },
    paloalto: { addr: { max: 63 } },
    ciscoasa: { addr: { max: 64, re: /^[A-Za-z0-9_\-,/.]+$/, allowed: 'A-Z a-z 0-9 _ - , / .' } },
    zyxel: { addr: { max: 31, re: /^[A-Za-z_-][A-Za-z0-9_-]*$/, allowed: 'A-Z a-z 0-9 _ -' } },
    pfsense: { addr: { max: 31, re: /^[A-Za-z0-9_]+$/, allowed: 'A-Z a-z 0-9 _' }, svc: { max: 31, re: /^[A-Za-z0-9_]+$/, allowed: 'A-Z a-z 0-9 _' } },
  };
  function _nameLimitReport(p, target) {
    const L = NAME_LIMITS[target], long = [], chars = [], seen = new Set();
    if (!L) return { long, chars, allowed: '' };
    const check = (name, rule) => {
      const n = String(name || '');
      if (!rule || !n || n === '-' || seen.has(n)) return;
      seen.add(n);
      const len = [...n].length;
      if (len > rule.max) long.push(`${n} (${len}/${rule.max})`);
      if (rule.re && !rule.re.test(n)) chars.push(n);
    };
    (p.addresses || []).forEach(a => check(a.name, L.addr));
    (p.services || []).forEach(s => check(s.name, L.svc));
    (p.policies || []).forEach(r => check(r.name, L.policy));
    const allowed = (L.addr && L.addr.allowed) || '';
    return { long, chars, allowed };
  }
  function _guardPolicies(parsed) {
    if (!parsed || !Array.isArray(parsed.policies)) return parsed;
    let changed = false;
    const policies = parsed.policies.map(p => {
      const why = _unconvertible(p);
      if (!why.length) return p;
      changed = true;
      const note = `REVIEW: ${why.join(', ')} not converted - rule disabled`;
      return { ...p, status: 'disable', enabled: false, comments: p.comments && p.comments !== '-' ? `${note}; ${p.comments}` : note };
    });
    return changed ? { ...parsed, policies } : parsed;
  }
  // 路由器類來源（XN128：MikroTik／EdgeRouter／VyOS／OpenWrt／Linux netfilter，parser 有 nf 鏈資料）轉成一般規則表：
  //  - 以 core.js _nfExpand() 展開各段 forward 鏈，沿途 jump 規則（_mtGuards）的條件併入；兩邊都有寫且不同（無法用單一規則表達「且」）
  //    輸出為停用並註記 REVIEW
  //  - 介面等於鏈名或 '-' 改成 any；有成員介面（介面清單、介面群組、OpenWrt zone）改用成員名稱
  //  - 只比對既有連線的規則（established／related accept、invalid drop）不輸出：目標設備本身有狀態追蹤
  //  - connection-nat-state 規則（放行經目的 NAT 的連線）無法以位址表達，停用並註記 REVIEW
  //  - 到設備本身（input）與 output 鏈不轉成轉送規則；鏈尾預設放行不轉成全允許（目標未命中即拒絕），都只列警語
  //  - EdgeRouter／VyOS 1.3 的 out 規則集：放在 in 規則之前（已限定出口介面），其中的放行規則停用並註記 REVIEW（in 規則集仍須放行）
  // 回傳 { policies, info } 或 null（不是路由器類來源）
  function _nfFlatten(parsed) {
    const nf = parsed && parsed.nf;
    if (!nf || !Array.isArray(nf.rules) || typeof _nfExpand !== 'function') return null;
    const info = { local: 0, state: 0, guard: 0, natState: 0, defaultAccept: [], stages: false };
    const nolimit = v => !v || v === '-' || /^(any|all)$/i.test(String(v).trim());
    const stateOnly = r => typeof _ruleAppliesToNew === 'function' && !_ruleAppliesToNew(r);
    const ifOf = (r, side) => {
      const m = side === 'src' ? r.srcIntfMembers : r.dstIntfMembers, v = side === 'src' ? r.srcIntf : r.dstIntf;
      if (m) return m;
      return nolimit(v) || v === r._chain ? '' : v;
    };
    const ADDR = ['srcAddr', 'dstAddr'];
    const merge = (r) => {
      const o = Object.assign({}, r);
      let conflict = false;
      let si = ifOf(r, 'src'), di = ifOf(r, 'dst');
      (r._mtGuards || []).forEach(g => {
        const gs = ifOf(g, 'src'), gd = ifOf(g, 'dst');
        if (gs) { if (!si) si = gs; else if (si !== gs) conflict = true; }
        if (gd) { if (!di) di = gd; else if (di !== gd) conflict = true; }
        ADDR.forEach(k => {
          if (nolimit(g[k])) return;
          if (nolimit(o[k])) { o[k] = g[k]; o[k + '4'] = g[k + '4']; o[k + '6'] = g[k + '6']; }
          else if (o[k] !== g[k]) conflict = true;
        });
        if (!nolimit(g.service)) { if (nolimit(o.service)) o.service = g.service; else if (o.service !== g.service) conflict = true; }
      });
      o.srcIntf = si || 'any'; o.dstIntf = di || 'any';
      delete o._mtGuards; delete o.srcIntfMembers; delete o.dstIntfMembers;
      if (conflict) { info.guard++; o.status = 'disable'; o.comments = `REVIEW: jump condition not convertible - rule disabled${o.comments && o.comments !== '-' ? '; ' + o.comments : ''}`; }
      return o;
    };
    const fwd = (nf.forward && nf.forward.length ? nf.forward : ['forward']);
    info.stages = fwd.length > 1;
    const ids = new Map();
    const take = (r) => {
      const o = merge(r);
      const n = (ids.get(String(o.id)) || 0) + 1;
      ids.set(String(o.id), n);
      if (n > 1) o.id = `${o.id}@${n}`;
      if (o.natState) { info.natState++; o.status = 'disable'; o.comments = `REVIEW: connection-nat-state ${o.natState} not convertible - rule disabled`; }
      return o;
    };
    const out = [];
    fwd.forEach((c, i) => {
      const list = _nfExpand(nf.rules, c).filter(r => { if (stateOnly(r)) { info.state++; return false; } return true; });
      // 出口規則集的放行規則無法在單一規則表表達「進入規則集也放行」，輸出為停用並註記 REVIEW，讓使用者看得到
      if (i > 0) out.unshift(...list.map(take).map(o => o.action === 'accept' && o.status !== 'disable'
        ? Object.assign(o, { status: 'disable', comments: `REVIEW: egress rule-set accept (${c}) not convertible - rule disabled` }) : o));
      else out.push(...list.map(take));
    });
    info.defaultAccept = fwd.filter(c => ((nf.defaults && nf.defaults[c]) || 'accept') === 'accept');
    (nf.input && nf.input.length ? nf.input : ['input']).forEach(c => { info.local += _nfExpand(nf.rules, c).filter(r => !stateOnly(r)).length; });
    return { policies: out, info };
  }
  function _nfApply(parsed) {
    const fl = _nfFlatten(parsed);
    return fl ? Object.assign({}, parsed, { policies: fl.policies }) : parsed;
  }
  // ══════════════════════════════════════════════════════════════════════════
  //  FortiGate 匯入順序包（XN146）：把轉換結果依頂層 config 區塊分到固定階段，每階段一個檔案，
  //  照檔名編號依序匯入；被參照的物件（介面、位址、使用者、VPN 通道介面）在參照者之前
  // ══════════════════════════════════════════════════════════════════════════
  const FG_IMPORT_STAGES=[
    { id:'system_base', blocks:['system global','system accprofile','system settings','system dns','system ntp'] },
    { id:'interfaces',  blocks:['system interface','system zone','system virtual-switch','wireless-controller wwan-profile','system lte-modem','system modem','system 5g-modem'] },
    { id:'objects',     blocks:['firewall address','firewall address6','firewall addrgrp','firewall addrgrp6','firewall service custom','firewall service group','firewall schedule recurring','firewall schedule onetime','firewall schedule group'] },
    { id:'users',       blocks:['user local','user ldap','user radius','user group'] },
    { id:'vpn',         blocks:['vpn ipsec phase1-interface','vpn ipsec phase2-interface','vpn ssl settings','vpn ssl web portal'] },
    { id:'routing',     re:/^router\s/ },
    { id:'nat',         blocks:['firewall ippool','firewall vip','firewall vipgrp','firewall ippool6','firewall vip6','firewall vipgrp6'] },
    { id:'policies',    blocks:['firewall policy'] },
    { id:'admins',      blocks:['system admin'] },
  ];
  function _fgStageOf(name){
    const st=FG_IMPORT_STAGES.find(x=>x.re?x.re.test(name):x.blocks.includes(name));
    return st?st.id:'other';
  }
  // text：toFortigate() 的輸出；回傳 { files:[{name,stage,blocks:[{name,count}],text}], header:[註解行] }
  // 檔頭的 # 註解行（#config-version 等備份檔標頭，不是指令）不放進各檔，改列在 header
  function splitFortigateImport(text){
    const lines=String(text||'').replace(/\r\n?/g,'\n').split('\n');
    const header=[], byStage=Object.create(null);
    let cur=null;
    lines.forEach(l=>{
      if(!cur){
        const m=l.match(/^config\s+(.+?)\s*$/);
        if(m){ cur={ name:m[1], lines:[l], count:0 }; return; }
        if(/^#/.test(l)) header.push(l);
        return;
      }
      cur.lines.push(l);
      if(/^    edit\s/.test(l)) cur.count++;
      if(/^end\s*$/.test(l)){
        const st=_fgStageOf(cur.name);
        (byStage[st]||(byStage[st]=[])).push(cur);
        cur=null;
      }
    });
    if(cur){ const st=_fgStageOf(cur.name); (byStage[st]||(byStage[st]=[])).push(cur); }  // 沒有 end 收尾的區塊照樣保留
    const order=[...FG_IMPORT_STAGES.map(x=>x.id),'other'];
    const files=[]; let n=0;
    order.forEach(id=>{
      const bl=byStage[id]; if(!bl) return;
      n++;
      const num=id==='other'?'98':String(n).padStart(2,'0');
      files.push({ name:`${num}_${id}.txt`, stage:id, blocks:bl.map(b=>({ name:b.name, count:b.count })),
        text:bl.map(b=>b.lines.join('\n')).join('\n\n')+'\n' });
    });
    return { files, header };
  }
  // 循環參照的位址／服務群組名稱（無法排出建立順序，需人工確認）
  function fortigateGroupCycles(parsed){
    const p=parsed||{};
    const ag=(p.addresses||[]).filter(a=>a.category==='address-group'||a.category==='address-group6');
    const sg=(p.services||[]).filter(s=>s.category==='group');
    return [...topoGroups(ag)._cycles, ...topoGroups(sg)._cycles];
  }
  // README（00_README_order.txt）；tr 為介面的翻譯函式（key imp.*）
  function buildFortigateImportReadme(pack, tr, opts){
    const o=opts||{}, L=[];
    const t=(k,p)=>{ let s=tr(k); Object.entries(p||{}).forEach(([a,b])=>{ s=s.split('{'+a+'}').join(String(b)); }); return s; };
    L.push(t('imp.readme_title'));
    if(o.source) L.push(t('imp.readme_source',{v:o.source}));
    L.push('');
    L.push(t('imp.readme_order'));
    pack.files.forEach(f=>{
      L.push(`  ${f.name}  ${t('imp.stage_'+f.stage)}`);
      f.blocks.forEach(b=>L.push(`      config ${b.name}${b.count?'  ('+t('imp.items',{n:b.count})+')':''}`));
    });
    L.push('');
    ['imp.readme_backup','imp.readme_how','imp.readme_check','imp.readme_lan','imp.readme_policyid','imp.readme_review'].forEach(k=>{ L.push('- '+t(k)); });
    if(pack.files.some(f=>f.stage==='admins')) L.push('- '+t('imp.readme_admin'));
    if(pack.files.some(f=>f.stage==='other')) L.push('- '+t('imp.readme_other'));
    if(o.cycles&&o.cycles.length) L.push('- '+t('imp.readme_cycles',{v:o.cycles.join(', ')}));
    L.push('');
    L.push(t('imp.readme_cmds'));
    ['diagnose debug config-error-log read','show system virtual-switch','show system interface','show firewall policy'].forEach(c=>L.push('  '+c));
    if(pack.header.length){ L.push(''); L.push(t('imp.readme_header')); pack.header.forEach(h=>L.push('  '+h)); }
    return L.join('\n')+'\n';
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  其他廠牌的匯入包（XN147）
  //  order：逐行執行、遇錯即停的格式（ASA CLI、RouterOS .rsc、Zyxel .zysh），依參照順序拆成編號檔案
  //  guide：整份載入後一次生效的格式（XML、Junos、config.boot、UCI），附 README 與完整轉換檔
  //  Check Point、Sophos、SonicWall 的輸出不是可直接匯入的格式，不提供（null）
  // ══════════════════════════════════════════════════════════════════════════
  const IMPORT_SPECS={
    ciscoasa:{ kind:'order', ext:'txt', split:'indent', comment:/^[:!]/, how:['imp.asa_how','imp.asa_apply','imp.asa_save'], stages:[
      { id:'system_base', re:/^(hostname|domain-name|clock|dns|names?|ntp|logging|snmp-server)\b/ },
      { id:'interfaces',  re:/^interface\b/ },
      { id:'routing',     re:/^(route|router)\b/ },
      { id:'objects',     re:/^(object|object-group)\b/ },
      { id:'acl',         re:/^access-list\b/ },
      { id:'nat',         re:/^nat\b/ },
      { id:'vpn',         re:/^(crypto|tunnel-group|group-policy|webvpn)\b/ },
      { id:'admins',      re:/^(username|aaa|ssh|http|telnet|enable)\b/ },
      { id:'apply',       re:/^access-group\b/ },
      { id:'ha',          re:/^failover\b/ } ] },
    mikrotik:{ kind:'order', ext:'rsc', split:'path', comment:/^#/, how:['imp.mt_how','imp.mt_safe','imp.mt_iface'], stages:[
      { id:'system_base', re:/^\/(system|snmp|ip dns|ip service)\b/ },
      { id:'interfaces',  re:/^\/(interface|ip address|ipv6 address)\b/ },
      { id:'objects',     re:/^\/(ip|ipv6) firewall address-list\b/ },
      { id:'routing',     re:/^\/(ip route|ipv6 route|routing)\b/ },
      { id:'vpn',         re:/^\/ip ipsec\b/ },
      { id:'nat',         re:/^\/(ip|ipv6) firewall nat\b/ },
      { id:'firewall',    re:/^\/(ip|ipv6) firewall\b/ },
      { id:'admins',      re:/^\/user\b/ } ] },
    zyxel:{ kind:'order', ext:'zysh', split:'indent', comment:/^!/, prefix:'configure terminal', how:['imp.zx_how','imp.zx_conf','imp.zx_save'], stages:[
      { id:'system_base', re:/^(hostname|domainname|ntp|clock|logging|snmp-server)\b/ },
      { id:'interfaces',  re:/^interface\b/ },
      { id:'routing',     re:/^(ip route|router)\b/ },
      { id:'objects',     re:/^(address-object|service-object|object-group|schedule-object)\b/ },
      { id:'vpn',         re:/^(isakmp|crypto|ipsec|vpn|isakmp-policy)\b/ },
      { id:'nat',         re:/^(ip virtual-server|nat)\b/ },
      { id:'policies',    re:/^secure-policy\b/ },
      { id:'admins',      re:/^(username|users?)\b/ } ] },
    // Check Point（XN148）：01 在閘道 Gaia clish 執行，其餘為 Management API 指令（SmartConsole 指令列或 mgmt_cli）
    checkpoint:{ kind:'order', ext:'txt', split:'line', comment:/^#/, how:['imp.cp_how','imp.cp_gaia','imp.cp_publish','imp.cp_svc'], stages:[
      { id:'gaia_clish',     re:/^(set|add\s+interface|delete)\s/ },
      { id:'addresses',      re:/^add\s+(host|network|address-range|dns-domain)\s/ },
      { id:'groups',         re:/^add\s+group\s/ },
      { id:'services',       re:/^add\s+service-(tcp|udp|icmp)\s/ },
      { id:'service_groups', re:/^add\s+service-group\s/ },
      { id:'rules',          re:/^add\s+access-rule\s/ },
      { id:'publish',        re:/^publish\b/ } ] },
    // Sophos（XN148）：主輸出不是原生格式，匯入包由 buildSophosApiFiles() 依轉換來源產生 XML API 請求
    sophos:    { kind:'order', api:true, how:['imp.sp_how','imp.sp_enable','imp.sp_status','imp.sp_version'] },
    paloalto:  { kind:'guide', files:[{ name:'paloalto_config.xml' }], how:['imp.pa_how'] },
    juniper:   { kind:'guide', files:[{ name:'juniper_srx.conf' }], how:['imp.jn_how'] },
    edgerouter:{ kind:'guide', files:[{ name:'config.boot' }], how:['imp.er_how'] },
    pfsense:   { kind:'guide', files:[{ name:'pfsense_config.xml' }], how:['imp.pf_how'] },
    openwrt:   { kind:'guide', files:[{ name:'network.uci', pkg:'network' }, { name:'firewall.uci', pkg:'firewall' }], how:['imp.ow_how'] },
    ciscoftd:  { kind:'guide', files:[{ name:'ftd_reference.txt' }], how:['imp.ftd_how'] },
  };
  // Sophos Firewall XML API 請求（XN148）：格式依 Sophos Firewall API 文件（docs.sophos.com）與官方 sophos-firewall-sdk 範本
  // （IPHost／FQDNHost／IPHostGroup／Services／ServiceGroup／FirewallRule）。每檔一個 <Request>，帳密為 PLACEHOLDER；
  // 群組成員展開成實際物件（不依賴巢狀群組），ICMP 與其他協定的服務、群組內的 FQDN、自訂排程不轉出並回報在 skipped
  function buildSophosApiFiles(parsed){
    const p=parsed||{}, addrs=(p.addresses||[]), svcs=(p.services||[]);
    const skipped={ svc:[], fqdnInGroup:[], schedule:[] };
    const ro=refObjects(p);  // 規則與群組中的字面位址／服務改成自動建立的物件（RV1）
    const byA=new Map(addrs.map(a=>[a.name,a])), byS=new Map(svcs.map(x=>[x.name,x]));
    const req=(ents)=>['<Request>','  <Login>','    <Username>PLACEHOLDER</Username>','    <Password>PLACEHOLDER</Password>','  </Login>','  <Set operation="add">',...ents,'  </Set>','</Request>',''].join('\n');
    let tx=0; const tid=()=>` transactionid="${++tx}"`;
    // 位址物件
    const hostEnts=[];
    addrs.filter(a=>a.category==='address').forEach(a=>{
      if(a.type==='fqdn'){ hostEnts.push(`    <FQDNHost${tid()}>\n      <Name>${esc(a.name)}</Name>\n      <FQDN>${esc(a.fqdn)}</FQDN>\n    </FQDNHost>`); return; }
      if(a.type==='iprange'){ hostEnts.push(`    <IPHost${tid()}>\n      <Name>${esc(a.name)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostType>IPRange</HostType>\n      <StartIPAddress>${esc(a.startIp)}</StartIPAddress>\n      <EndIPAddress>${esc(a.endIp)}</EndIPAddress>\n    </IPHost>`); return; }
      const sub=(a.subnet&&a.subnet!=='-')?a.subnet:(a.ip?a.ip+'/32':'');
      if(!sub||String(sub).includes(':')) return;
      const ip=sub.split(/[\/\s]/)[0], sfx=subCidr(sub).split('/')[1];
      hostEnts.push(String(sfx)==='32'
        ?`    <IPHost${tid()}>\n      <Name>${esc(a.name)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostType>IP</HostType>\n      <IPAddress>${esc(ip)}</IPAddress>\n    </IPHost>`
        :`    <IPHost${tid()}>\n      <Name>${esc(a.name)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostType>Network</HostType>\n      <IPAddress>${esc(ip)}</IPAddress>\n      <Subnet>${esc(maskOf(sfx))}</Subnet>\n    </IPHost>`);
    });
    // 群組展開成實際主機（FQDN 成員不放進 IP 主機群組）
    const expandA=(n,seen)=>{ if(seen.has(n)) return []; seen.add(n); const o=byA.get(n); if(!o){ const r=ro.addr(n); return r?[r]:[]; }
      if(o.category==='address-group') return sl(o.members).flatMap(m=>expandA(m,seen)); return [n]; };
    const grpEnts=[];
    addrs.filter(a=>a.category==='address-group').forEach(g=>{
      const mem=[...new Set(expandA(g.name,new Set()))].filter(m=>{ const o=byA.get(m); if(o&&o.type==='fqdn'){ skipped.fqdnInGroup.push(`${g.name}:${m}`); return false; } return true; });
      grpEnts.push(`    <IPHostGroup${tid()}>\n      <Name>${esc(g.name)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostList>\n${mem.map(m=>`        <Host>${esc(m)}</Host>`).join('\n')}\n      </HostList>\n    </IPHostGroup>`);
    });
    // 服務：TCP／UDP（埠範圍寫 a:b；FortiGate 的「目的:來源」只取目的）
    const portsOf=v=>String(v||'').split(/[\s,]+/).filter(x=>x&&x!=='-').map(x=>x.split(':')[0].replace('-',':'));
    const svcOk=new Set(), svcEnts=[];
    svcs.filter(x=>x.category==='custom').forEach(x=>{
      const det=[];
      portsOf(x.tcpPorts).forEach(pt=>det.push(['TCP',pt]));
      portsOf(x.udpPorts).forEach(pt=>det.push(['UDP',pt]));
      if(!det.length){ skipped.svc.push(x.name); return; }
      svcOk.add(x.name);
      svcEnts.push(`    <Services${tid()}>\n      <Name>${esc(x.name)}</Name>\n      <Type>TCPorUDP</Type>\n      <ServiceDetails>\n${det.map(([pr,pt])=>`        <ServiceDetail>\n          <SourcePort>1:65535</SourcePort>\n          <DestinationPort>${esc(pt)}</DestinationPort>\n          <Protocol>${pr}</Protocol>\n        </ServiceDetail>`).join('\n')}\n      </ServiceDetails>\n    </Services>`);
    });
    const expandS=(n,seen)=>{ if(seen.has(n)) return []; seen.add(n); const o=byS.get(n); if(!o){ const r=ro.svc(n); return r?[r]:[]; }
      if(o.category==='group') return sl(o.members).flatMap(m=>expandS(m,seen)); return [n]; };
    const sgEnts=[];
    svcs.filter(x=>x.category==='group').forEach(g=>{
      const mem=[...new Set(expandS(g.name,new Set()))].filter(m=>!byS.has(m)||svcOk.has(m)||ro.svcs.has(m));
      sgEnts.push(`    <ServiceGroup${tid()}>\n      <Name>${esc(g.name)}</Name>\n      <ServiceList>\n${mem.map(m=>`        <Service>${esc(m)}</Service>`).join('\n')}\n      </ServiceList>\n    </ServiceGroup>`);
    });
    // 規則：依原順序 Position Bottom；any 不寫該欄位
    const names=uniqPolicyNames(p.policies||[]), ruleEnts=[];
    (p.policies||[]).forEach((r,i)=>{
      const act=/^(accept|allow|permit|pass)$/i.test(r.action||'')?'Accept':/reject/i.test(r.action||'')?'Reject':'Drop';
      const zone=v=>{ const z=mapZone(v,'sophos'); return (!v||v==='-'||/^any$/i.test(z))?'':z; };
      const sz=zone(r.srcIntf), dz=zone(r.dstIntf);
      const sa=sl(r.srcAddr).map(ro.addr).filter(Boolean), da=sl(r.dstAddr).map(ro.addr).filter(Boolean), sv=[...new Set(sl(r.service).map(x=>byS.has(x)?x:ro.svc(x)).filter(Boolean))];
      if(r.schedule&&!/^(always|any|-)$/i.test(r.schedule)) skipped.schedule.push(names[i]);
      const L2=[`    <FirewallRule${tid()}>`,`      <Name>${esc(names[i])}</Name>`];
      if(r.comments&&r.comments!=='-') L2.push(`      <Description>${esc(r.comments)}</Description>`);
      L2.push('      <IPFamily>IPv4</IPFamily>',`      <Status>${r.status==='disable'?'Disable':'Enable'}</Status>`,'      <Position>Bottom</Position>','      <PolicyType>Network</PolicyType>','      <NetworkPolicy>',`        <Action>${act}</Action>`);
      if(r.logtraffic&&r.logtraffic!=='disable') L2.push('        <LogTraffic>Enable</LogTraffic>');
      if(sz) L2.push('        <SourceZones>',`          <Zone>${esc(sz)}</Zone>`,'        </SourceZones>');
      if(dz) L2.push('        <DestinationZones>',`          <Zone>${esc(dz)}</Zone>`,'        </DestinationZones>');
      L2.push('        <Schedule>All The Time</Schedule>');
      if(sa.length) L2.push('        <SourceNetworks>',...sa.map(x=>`          <Network>${esc(x)}</Network>`),'        </SourceNetworks>');
      if(da.length) L2.push('        <DestinationNetworks>',...da.map(x=>`          <Network>${esc(x)}</Network>`),'        </DestinationNetworks>');
      if(sv.length) L2.push('        <Services>',...sv.map(x=>`          <Service>${esc(x)}</Service>`),'        </Services>');
      L2.push('      </NetworkPolicy>','    </FirewallRule>');
      ruleEnts.push(L2.join('\n'));
    });
    // 自動建立的物件放進主機與服務檔（規則與群組已在上面引用）
    ro.addrs.forEach((o,n)=>{
      if(o.kind==='range') hostEnts.push(`    <IPHost${tid()}>\n      <Name>${esc(n)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostType>IPRange</HostType>\n      <StartIPAddress>${esc(o.a)}</StartIPAddress>\n      <EndIPAddress>${esc(o.b)}</EndIPAddress>\n    </IPHost>`);
      else if(o.kind==='host') hostEnts.push(`    <IPHost${tid()}>\n      <Name>${esc(n)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostType>IP</HostType>\n      <IPAddress>${esc(o.ip)}</IPAddress>\n    </IPHost>`);
      else hostEnts.push(`    <IPHost${tid()}>\n      <Name>${esc(n)}</Name>\n      <IPFamily>IPv4</IPFamily>\n      <HostType>Network</HostType>\n      <IPAddress>${esc(o.ip)}</IPAddress>\n      <Subnet>${esc(maskOf(o.bits))}</Subnet>\n    </IPHost>`);
    });
    ro.svcs.forEach((o,n)=>{ if(svcOk.has(n)) return; svcEnts.push(`    <Services${tid()}>\n      <Name>${esc(n)}</Name>\n      <Type>TCPorUDP</Type>\n      <ServiceDetails>\n        <ServiceDetail>\n          <SourcePort>1:65535</SourcePort>\n          <DestinationPort>${esc(String(o.port).replace('-',':'))}</DestinationPort>\n          <Protocol>${o.proto.toUpperCase()}</Protocol>\n        </ServiceDetail>\n      </ServiceDetails>\n    </Services>`); });
    const files=[];
    [['hosts',hostEnts],['host_groups',grpEnts],['services',svcEnts],['service_groups',sgEnts],['firewall_rules',ruleEnts]].forEach(([id,ents])=>{
      if(ents.length) files.push({ name:`${String(files.length+1).padStart(2,'0')}_${id}.xml`, stage:'sp_'+id, count:ents.length, text:req(ents) });
    });
    return { files, skipped };
  }
  function importPackKind(target){ return target==='fortigate'?'order':(IMPORT_SPECS[target]?IMPORT_SPECS[target].kind:null); }
  // 逐行執行格式的拆檔：indent＝頂層指令＋縮排子行（與 exit）為一段；path＝RouterOS 的 /路徑 行到下一個 /路徑 行為一段
  function splitOrderImport(target, text){
    const sp=IMPORT_SPECS[target];
    const lines=String(text||'').replace(/\r\n?/g,'\n').split('\n');
    const header=[], blocks=[];
    let cur=null;
    lines.forEach(l=>{
      if(sp.split==='line'){
        if(!l.trim()) return;
        if(sp.comment.test(l)){ header.push(l); return; }
        blocks.push({ head:l.trim(), lines:[l] }); return;
      }
      if(sp.split==='path'){
        if(/^\//.test(l)){ cur={ head:l.trim(), lines:[l] }; blocks.push(cur); return; }
        if(!cur){ if(sp.comment.test(l)) header.push(l); return; }
        if(l.trim()) cur.lines.push(l);
        return;
      }
      if(!l.trim()) return;
      if(/^\s/.test(l)||/^exit\s*$/.test(l)){ if(cur) cur.lines.push(l); return; }
      if(sp.comment.test(l)){ if(!blocks.length) header.push(l); return; }
      cur={ head:l.trim(), lines:[l] }; blocks.push(cur);
    });
    const byStage=Object.create(null);
    blocks.forEach(b=>{ const st=(sp.stages.find(x=>x.re.test(b.head))||{id:'other'}).id; (byStage[st]||(byStage[st]=[])).push(b); });
    const order=[...sp.stages.map(x=>x.id),'other'];
    const files=[]; let n=0;
    order.forEach(id=>{
      const bl=byStage[id]; if(!bl) return;
      n++;
      const num=id==='other'?'98':String(n).padStart(2,'0');
      const body=bl.map(b=>b.lines.join('\n')).join(sp.split==='path'?'\n\n':'\n');
      files.push({ name:`${num}_${id}.${sp.ext}`, stage:id, count:bl.length, text:(sp.prefix?sp.prefix+'\n':'')+body+'\n' });
    });
    return { files, header };
  }
  // 整份載入格式：OpenWrt 依 package 行拆成 network／firewall 兩檔，其餘為單一檔案
  function splitGuideImport(target, text){
    const sp=IMPORT_SPECS[target], t=String(text||'').replace(/\r\n?/g,'\n');
    if(sp.files.length===1) return { files:[{ name:sp.files[0].name, stage:'full', text:t.endsWith('\n')?t:t+'\n' }], header:[] };
    const parts=Object.create(null); let pkg=null;
    t.split('\n').forEach(l=>{ const m=l.match(/^package\s+(\S+)/); if(m) pkg=m[1]; if(pkg) (parts[pkg]||(parts[pkg]=[])).push(l); });
    return { files:sp.files.filter(f=>parts[f.pkg]).map(f=>({ name:f.name, stage:f.pkg, text:parts[f.pkg].join('\n').replace(/\n+$/,'')+'\n' })), header:[] };
  }
  // 依目標組出 zip 內容 [{name,text}]；不支援的目標回傳 null。tr：介面翻譯函式；opts：{ source, vendorName, parsed }
  function buildImportPack(target, text, tr, opts){
    const o=opts||{};
    const t=(k,p)=>{ let s=tr(k); Object.entries(p||{}).forEach(([a,b])=>{ s=s.split('{'+a+'}').join(String(b)); }); return s; };
    if(target==='fortigate'){
      const pack=splitFortigateImport(text);
      return [{ name:'00_README_order.txt', text:buildFortigateImportReadme(pack,tr,{ source:o.source, cycles:fortigateGroupCycles(o.parsed) }) }, ...pack.files.map(f=>({ name:f.name, text:f.text }))];
    }
    const sp=IMPORT_SPECS[target]; if(!sp) return null;
    const vn=o.vendorName||target, L=[];
    if(sp.api){
      const api=buildSophosApiFiles(o.convParsed||o.parsed||{});
      L.push(t('imp.readme_title_v',{v:vn}));
      if(o.source) L.push(t('imp.readme_source',{v:o.source}));
      L.push(''); L.push(t('imp.readme_order'));
      api.files.forEach(f=>L.push(`  ${f.name}  ${t('imp.stage_'+f.stage)}  (${t('imp.items',{n:f.count})})`));
      L.push('');
      ['imp.readme_backup',...sp.how,'imp.readme_review'].forEach(k=>L.push('- '+t(k)));
      Object.keys(api.skipped).forEach(k=>{ if(api.skipped[k].length) L.push('- '+t('imp.sp_skip_'+k,{v:api.skipped[k].slice(0,30).join(', ')+(api.skipped[k].length>30?' …':'')})); });
      L.push(''); L.push(t('imp.readme_cmds'));
      L.push('  curl -k --data-urlencode "reqxml@01_hosts.xml" "https://<firewall>:<port>/webconsole/APIController"');
      return [{ name:'00_README_order.txt', text:L.join('\n')+'\n' }, ...api.files.map(f=>({ name:f.name, text:f.text }))];
    }
    if(sp.kind==='order'){
      const pack=splitOrderImport(target,text);
      L.push(t('imp.readme_title_v',{v:vn}));
      if(o.source) L.push(t('imp.readme_source',{v:o.source}));
      L.push(''); L.push(t('imp.readme_order'));
      // 基本、介面、VPN、帳號的階段說明與 FortiGate 不同（FortiGate 的說明含其專屬內容），改用通用說明
      const stKey=id=>['system_base','interfaces','vpn','admins'].includes(id)?'imp.gstage_'+id:'imp.stage_'+id;
      pack.files.forEach(f=>L.push(`  ${f.name}  ${t(stKey(f.stage))}  (${t('imp.cmds',{n:f.count})})`));
      L.push('');
      ['imp.readme_backup',...sp.how,'imp.readme_review'].forEach(k=>L.push('- '+t(k)));
      if(pack.files.some(f=>f.stage==='admins')) L.push('- '+t('imp.readme_admin'));
      if(pack.files.some(f=>f.stage==='other')) L.push('- '+t('imp.readme_other'));
      if(pack.header.length){ L.push(''); L.push(t('imp.readme_header')); pack.header.forEach(h=>L.push('  '+h)); }
      return [{ name:'00_README_order.txt', text:L.join('\n')+'\n' }, ...pack.files.map(f=>({ name:f.name, text:f.text }))];
    }
    const pack=splitGuideImport(target,text);
    L.push(t('imp.guide_title',{v:vn}));
    if(o.source) L.push(t('imp.readme_source',{v:o.source}));
    L.push('');
    pack.files.forEach(f=>L.push('  '+f.name));
    L.push('');
    ['imp.readme_backup','imp.guide_note',...sp.how,'imp.readme_review'].forEach(k=>L.push('- '+t(k)));
    return [{ name:'00_README.txt', text:L.join('\n')+'\n' }, ...pack.files.map(f=>({ name:f.name, text:f.text }))];
  }

  // 位址群組成員正規化（RV1）：Cisco ASA parser 的群組成員保留原始片段（object 名稱、object-group 名稱、host 位址、
  // 「位址 遮罩」），各目標原樣輸出會變成 network-object object object X、FortiGate member "object X" 等無效語法。
  // 轉換前把前綴去掉、字面位址改成自動建立的位址物件（名稱規則同 refObjects()：h-位址／n-網段_位元），回傳副本
  // MikroTik 位址清單引用「@名稱」（MikrotikParser 讀 src/dst-address-list 的寫法）→ 物件名稱（RV4）：
  // 原本原樣輸出成 srcaddr "@CORP_LAN"、src-address=@CORP_LAN 等目標設定裡不存在的名稱，讀回時又被當成不限位址，
  // 造成後面的拒絕規則被放行規則搶先命中。只換有同名位址物件者；產生規則副本，不改原物件
  function _normListRefs(parsed){
    const p=parsed||{}, names=new Set((p.addresses||[]).map(a=>a.name));
    const fix=v=>{
      if(typeof v!=='string'||v.indexOf('@')<0) return v;
      return v.split(/\s*,\s*/).map(t=>t.replace(/^(!?)@(.+)$/,(m,neg,n)=>names.has(n)?neg+n:m)).join(', ');
    };
    let changed=false;
    const policies=(p.policies||[]).map(r=>{
      const s2=fix(r.srcAddr), d2=fix(r.dstAddr);
      if(s2===r.srcAddr&&d2===r.dstAddr) return r;
      changed=true; return Object.assign({},r,{srcAddr:s2,dstAddr:d2});
    });
    return changed?Object.assign({},p,{policies}):p;
  }
  function _normGroupMembers(parsed){
    const p=parsed||{}, addrs=p.addresses||[];
    const groups=addrs.filter(a=>a.category==='address-group'||a.category==='address-group6');
    if(!groups.some(g=>sl(g.members).some(m=>/\s/.test(m)||/^[\d.:a-f]+(\/\d+)?$/i.test(m)&&!addrs.some(a=>a.name===m)))) return p;
    const names=new Set(addrs.map(a=>a.name)), extra=[];
    const v4='\\d{1,3}(?:\\.\\d{1,3}){3}';
    const mk=(name,o)=>{ if(!names.has(name)){ names.add(name); extra.push(Object.assign({ category:'address', name, fqdn:'-', startIp:'-', endIp:'-', wildcard:'-', iface:'-', color:'0', comment:'-', members:'-' },o)); } return name; };
    const norm=m=>{
      let v=String(m).trim().replace(/^(?:object|object-group)\s+/i,'');
      if(names.has(v)) return v;
      v=v.replace(/^host\s+/i,'');
      let x;
      if((x=v.match(new RegExp(`^(${v4})$`)))) return mk(autoName('h',x[1]),{ type:'ipmask', subnet:x[1]+'/32' });
      if((x=v.match(new RegExp(`^(${v4})(?:/(\\d{1,2})|[/\\s]+(${v4}))$`)))){ const b=x[2]!==undefined?+x[2]:bits(x[3]);
        return b===32?mk(autoName('h',x[1]),{ type:'ipmask', subnet:x[1]+'/32' }):mk(autoName('n',x[1],b),{ type:'ipmask', subnet:`${x[1]}/${b}` }); }
      if((x=v.match(/^([0-9a-f:]+:[0-9a-f:]*)(?:\/(\d{1,3}))?$/i))) return mk(autoName('h6',x[1],x[2]&&x[2]!=='128'?x[2]:''),{ category:'address6', type:'ipprefix', subnet:`${x[1]}/${x[2]||128}` });
      return v;
    };
    const out=addrs.map(a=>(a.category==='address-group'||a.category==='address-group6')?Object.assign({},a,{ members:sl(a.members).map(norm).join(', ')||'-' }):a);
    return Object.assign({},p,{ addresses:[...extra,...out] });
  }
  // 規則來源／目的寫 VIP 名稱（FortiGate 寫法）時改成位址：先做目的 NAT 再比對規則的廠牌用內部位址 mapIp，
  // 以原始封包比對規則的 Check Point／SonicWall／Sophos 用外部位址 extIp；同名位址物件存在或沒有可用位址時不動
  const VIP_REF_MAP=new Set(['edgerouter','openwrt','juniper','ciscoasa','ciscoftd','pfsense','mikrotik']);
  const VIP_REF_EXT=new Set(['checkpoint','sonicwall','sophos']);
  const VIP_REF_OBJ=new Set(['juniper','sophos','sonicwall']);
  function _vipRefs(p, target){
    const useExt=VIP_REF_EXT.has(target);
    if(!useExt&&!VIP_REF_MAP.has(target)) return p;
    const vips=(p.nat||[]).filter(n=>n&&n.type==='vip'&&n.name);
    if(!vips.length||!(p.policies||[]).length) return p;
    const objs=new Set((p.addresses||[]).map(a=>a.name));
    const lit=v=>{ const x=String(v||'').trim().replace(/\/32$/,''); return x&&x!=='-'&&x!=='0.0.0.0'&&/^[0-9a-f.:\/-]+$/i.test(x)?x:''; };
    const map=new Map(vips.filter(n=>!objs.has(n.name)).map(n=>[n.name,lit(useExt?n.extIp:n.mapIp)]).filter(e=>e[1]));
    if(!map.size) return p;
    // Juniper／Sophos／SonicWall 規則只能引用物件名稱：另建位址物件（名稱規則同 refObjects()：h_位址、r_起_迄）
    const extra=[];
    if(VIP_REF_OBJ.has(target)) map.forEach((ip,name)=>{
      const r=ip.split('-'), ob=r.length===2?{ name:autoName('r',r[0],r[1]), type:'iprange', startIp:r[0], endIp:r[1], subnet:'-' }
        :{ name:ip.includes('/')?autoName('n',ip.split('/')[0],ip.split('/')[1]):autoName('h',ip), type:'ipmask', subnet:ip.includes('/')?ip:ip+'/32', startIp:'-', endIp:'-' };
      if(!objs.has(ob.name)){ objs.add(ob.name); extra.push(Object.assign({ category:'address', fqdn:'-', wildcard:'-', iface:'-', color:'0', comment:'VIP '+name, members:'-' },ob)); }
      map.set(name,ob.name);
    });
    const fix=v=>{ const t=sl(v); return t.some(x=>map.has(x))?t.map(x=>map.get(x)||x).join(', '):v; };
    return Object.assign({},p,{ addresses:[...(p.addresses||[]),...extra], policies:p.policies.map(r=>{ const s2=fix(r.srcAddr), d2=fix(r.dstAddr); return s2===r.srcAddr&&d2===r.dstAddr?r:Object.assign({},r,{srcAddr:s2,dstAddr:d2}); }) });
  }
  function convert(parsed, targetVendor) {
    parsed = _guardPolicies(_applyFamilies(_normListRefs(_nfApply(_normGroupMembers(_vipRefs(parsed, targetVendor)))), targetVendor));
    switch(targetVendor) {
      case 'fortigate':  return toFortigate(parsed);
      case 'sophos':     return toSophos(parsed);
      case 'checkpoint': return toCheckpoint(parsed);
      case 'paloalto':   return toPaloAlto(parsed);
      case 'juniper':    return toJuniper(parsed);
      case 'pfsense':    return toPfsense(parsed);
      case 'ciscoasa':   return toCiscoASA(parsed);
      case 'ciscoftd':   return toCiscoFTD(parsed);
      case 'sonicwall':  return toSonicWall(parsed);
      case 'mikrotik':   return toMikrotik(parsed);
      case 'zyxel':      return toZyxel(parsed);
      case 'edgerouter': return toEdgeRouter(parsed);
      case 'openwrt':    return toOpenWrt(parsed);
      default: throw new Error(`未知目標廠牌: ${targetVendor}`);
    }
  }

  // ── 轉換遺失提示：10 個 to*() 皆只讀取 policies/routes/addresses/services/vpn/nat/
  // users/schedules，完全不碰以下 8 類欄位，來源設定檔若有值會被靜默丟棄，改為透明告知 ──
  const LOSS_FIELDS=[{key:'dhcp',label:'DHCP'},{key:'dns',label:'DNS'},{key:'snmp',label:'SNMP'},{key:'logservers',label:'Log Server'},{key:'sdwan',label:'SD-WAN'},{key:'ha',label:'HA/Cluster'},{key:'wwan',label:'WWAN'},{key:'wlan',label:'WLAN'}];
  function hasAnyData(v){
    if(!v)return false;
    if(Array.isArray(v))return v.length>0;
    if(typeof v==='object')return Object.values(v).some(x=>Array.isArray(x)?x.length>0:(x&&typeof x==='object'?hasAnyData(x):!!x));
    return !!v;
  }
  // 2026-08-20 新增 targetVendor 參數：MikroTik→MikroTik（wlan/wwan/logservers/snmp）、
  // FortiGate→FortiGate（wwan）、CiscoASA/FTD→CiscoASA/FTD（ha）、PaloAlto→PaloAlto（ha）、
  // Juniper→Juniper（ha）皆已補上真正輸出（見 toMikrotik()/toFortigate()/toCiscoASA()/
  // toPaloAlto()/toJuniper() 對應區塊），這些組合不再算「轉換會遺失」，其餘組合維持原判定不變
  // 2026-08-27 稽核修復：以下五個判定式原本用 parsed.vendor 精確比對，但 doConvert()
  // 選定特定 VDOM 時會把 vendor 改寫成 "FortiGate (VDOM: root)" 這類帶後綴字串（見
  // firewall-analyzer-app.js 的 VDOM filter 區塊），精確比對從此恆為 false，使用者選了
  // VDOM 再做 FortiGate→FortiGate 轉換會誤顯示「WWAN 資料會遺失」的假警告（實際 toFortigate()
  // 早就有寫出 WWAN，非真的遺失）。改用 startsWith() 只認廠牌名稱前綴，不受 VDOM 後綴影響
  function getConversionLoss(parsed,targetVendor){
    const vendor=parsed.vendor||'';
    return LOSS_FIELDS.filter(f=>{
      if(!hasAnyData(parsed[f.key]))return false;
      if(vendor.startsWith('MikroTik')&&targetVendor==='mikrotik'&&['wlan','wwan','logservers','snmp'].includes(f.key))return false;
      if(vendor.startsWith('FortiGate')&&targetVendor==='fortigate'&&f.key==='wwan')return false;
      if((vendor.startsWith('Cisco ASA')||vendor.startsWith('Cisco FTD'))&&(targetVendor==='ciscoasa'||targetVendor==='ciscoftd')&&f.key==='ha')return false;
      if(vendor.startsWith('PaloAlto')&&targetVendor==='paloalto'&&f.key==='ha')return false;
      if(vendor.startsWith('Juniper')&&targetVendor==='juniper'&&f.key==='ha')return false;
      return true;
    }).map(f=>f.label).concat((()=>{if(V6_TARGETS[targetVendor])return [];const r=_v6Report(parsed);return r.dual.length||r.only.length?['IPv6']:[];})())
      // XN163：這幾家的轉換器不輸出目的 NAT（SonicWall 寫成來源欄位，讀回不是轉送），來源有轉埠／目的 NAT 時列為遺失
      .concat(NAT_DST_LOST[targetVendor]&&(parsed.nat||[]).some(n=>n&&n.status!=='disable'&&(n.type==='vip'||(n.type==='static'&&(n.mapIp||n.origSrc))))?['NAT (destination / port forward)']:[]);
  }
  const NAT_DST_LOST={zyxel:1,checkpoint:1,sonicwall:1};

  // 2026-07-24 新增：轉換警語——回答「不同 port 數量/型號能否轉換」的疑慮：能跑，但介面
  // 實體命名/埠位對應本質上無法從來源設定檔自動判斷目標設備的真實硬體規格，10 個 to*()
  // 全部直接沿用來源介面名稱，不做（也不應該做）猜測性的命名轉換。比起假裝能自動判斷正確，
  // 統一在此集中偵測並誠實告知使用者需要人工核對的項目，與 getConversionLoss()（資料真的
  // 被拿掉）區分開來——這裡回報的是「資料還在，但正確性需要人工複核」
  // opts.portModel：已套用目標型號埠對應（XN38）時的型號名稱，第一則改為說明已對應
  // 轉換注意事項的中文原文（i18n LANG_FW.zhTW 的 cvt.* 必須與此相同，test_fw_converter_reporter 檢查）
  const CAVEAT_ZH={
    "cvt.nf_local":"{n} 條到設備本身的規則（input 鏈／local 規則集／zone input）沒有轉成轉送規則，請在目標設備的管理存取設定（如 local-in policy、管理介面允許來源）另行設定",
    "cvt.nf_state":"{n} 條只比對既有連線的規則（established／related 放行、invalid 丟棄）未輸出：目標設備本身會追蹤連線狀態",
    "cvt.nf_default_accept":"來源的 {chains} 鏈沒有規則命中時放行，目標設備沒有命中規則時拒絕，轉換後未明列的流量會被擋下，請確認需要的流量都有明確的放行規則",
    "cvt.nf_stages":"來源依進入介面與出口介面各有一組規則集，轉換後合併成單一規則表：出口規則集的規則放在最前面並限定出口介面，其中的放行規則輸出為停用並註記 REVIEW，請人工確認",
    "cvt.nf_guard":"{n} 條自訂鏈內的規則與跳入條件（jump）不同、無法合成單一規則，已輸出為停用並註記 REVIEW",
    "cvt.nf_natstate":"{n} 條依目的 NAT 狀態放行的規則（connection-nat-state／ctstate DNAT）無法以位址表達，已輸出為停用並註記 REVIEW，請依目標設備的 NAT 規則另行放行",
    "cvt.vdom_dup":"偵測到來源設定檔為多 VDOM／vsys 且不同 VDOM 存在同名位址或服務物件：本轉換器的具名物件查找/輸出未依 VDOM 區分，轉換結果引用到的 IP／Port 可能夾帶另一個 VDOM 的值，請務必人工核對規則實際引用的物件內容是否正確（Zyxel／EdgeRouter 目標已修復此問題，不受此提示影響）",
    "cvt.asa_nameif":"偵測到多個相同角色介面，已自動編號區分 nameif 避免命名衝突，靜態路由的介面對應為概略猜測，請人工核對",
    "cvt.mt_svcgroup":"服務群組已依協定分桶展開成對應數量的規則（同協定成員合併、跨協定成員各自一條規則）；巢狀群組（群組成員本身又是另一個群組）僅展開一層不遞迴，請人工核對是否有巢狀情形，以及個別成員若同時定義 TCP/UDP 雙協定時本轉換器僅採計其中一種",
    "cvt.er_fqdn":"FQDN 位址物件本轉換器不會攤平——EdgeOS 原生 address-group 不支援 FQDN 成員（僅支援字面 IP/CIDR），請人工核對並改用目標裝置實際支援的表示方式（位址群組已可正確攤平，不受此提示影響）",
    "cvt.er_svcgroup":"服務群組已依協定分桶展開成對應數量的規則（同協定成員合併、跨協定成員各自一條規則，規則序號採原規則序號+子索引）；巢狀群組（群組成員本身又是另一個群組）僅展開一層不遞迴，請人工核對是否有巢狀情形",
    "cvt.zy_group":"位址群組／服務群組本轉換器不會攤平（官方 ZLD CLI Reference Guide 雖有對應章節，但本輪查無足夠信心度的逐字語法可供實作），規則若引用這類物件，輸出欄位會是不合法語法或遺漏，請人工核對（單一位址/服務物件含 FQDN 已可正確攤平，不受此提示影響）",
    "cvt.ow_fqdn":"FQDN 位址物件／服務群組本轉換器不會攤平成目標格式對應的定義，規則若引用這類物件，輸出欄位會是不合法語法或遺漏，請人工核對並改用目標裝置實際支援的表示方式（單一位址/服務物件與位址群組皆已可正確攤平，不受此提示影響）",
    "cvt.vlan":"VLAN 子介面語法為近似對應，實機匯入前請人工確認子介面設定是否完整",
    "cvt.dyn_manual":"目標廠牌無法直接輸出這些介面的 DHCP／PPPoE 設定，已在輸出加上 REVIEW 註記，請在設備上手動設定：{list}",
    "cvt.pppoe_cred":"PPPoE 帳號與密碼以 CHANGE_ME 佔位，套用前請改成 ISP 提供的帳密",
    "cvt.sonicwall":"SonicWall 輸出為對照用 XML，不是 SonicOS 可直接匯入的格式；SonicWall 官方文件在本工具開發環境無法讀取，未能查證原生 CLI／API 寫法，請依此內容在裝置上手動建立",
    "cvt.zyxel":"Zyxel ZLD 語法純依官方 CLI Reference Guide 組出，無真實裝置匯出檔比對校正，信心度低於已用真實範例驗證過的廠牌；VPN／NAT／DHCP 等欄位本轉換器不支援輸出，請人工於裝置上另行設定",
    "cvt.edgerouter":"EdgeRouter 規則來源設定檔通常已按介面方向分別建立具名規則集，本轉換器無法得知原始規則應歸屬哪個介面，統一併入單一規則集 CONVERTED_IN 且未綁定任何介面，請人工在裝置上用 firewall in/out/local name 指令綁定至正確介面方向後才會生效",
    "cvt.openwrt":"OpenWrt (UCI) 語法純依官方文件組出，無真實裝置匯出檔比對校正；來源規則的介面欄位未必是 UCI 慣用的 zone 名稱，本轉換器已自動合成對應 config zone 區塊讓輸出自我一致，但實際 zone／network 對應請人工依裝置真實拓樸核對",
    "cvt.checkpoint":"Gaia clish 只管理 OS 層級設定（主機名稱、介面、路由），物件與規則改輸出為 Management API 指令（SmartConsole 指令列，或在管理伺服器加 mgmt_cli 前綴執行），規則放在 Network 規則層最後；排程、NAT 與 VPN 社群不轉出，請在 SmartConsole 設定",
    "cvt.sophos_api":"主輸出 XML 為對照用格式，不是 Sophos Firewall 原生匯入格式；請下載匯入順序包，以 XML API 依序送出（主機、群組、服務、規則）",
    "cvt.mt_noip":"{n} 個無 IP 位址的介面未輸出於 /ip address（RouterOS 此區塊僅列出已指派 IP 的介面）",
    "cvt.port_model":"介面名稱已依目標型號 {model} 對應（未對應的埠保留原名），請依實際接線、速度與模組人工複核",
    "cvt.port_generic":"介面實體名稱／埠位對應皆直接沿用來源設定，未轉換為目標設備慣用命名，請依目標設備實際型號與埠數量人工核對介面清單",
    "cvt.v6_dual":"{n} 條規則同時有 IPv4 與 IPv6 位址，只轉換了 IPv4 部分；IPv6 部分（{list}）需在目標設備另行建立",
    "cvt.name_long":"{n} 個名稱超過目標廠牌的長度上限（{list}，括號內為字數／上限），匯入時會被拒絕或截斷：請先在來源或轉換結果中改短",
    "cvt.name_chars":"{n} 個名稱含目標廠牌不允許的字元（{list}；只允許 {allowed}），匯入時會失敗：請先改名，並同步修改引用該名稱的群組與規則",
    "cvt.v6_only":"{n} 條僅 IPv6 的規則（{list}）未輸出：轉換器尚未支援 IPv6 位址物件與 IPv6 規則語法，請在目標設備另行建立",
    "cvt.v6_split":"{n} 條同時有 IPv4 與 IPv6 位址的規則（{list}）已拆成 IPv4、IPv6 各一條（IPv6 那條名稱加 -v6）；IPv6 語法依廠商文件產生，未以實機驗證"
  };
  function getConversionCaveatItems(parsed, targetVendor, opts){
    const notes=[];
    const add=(key,p)=>notes.push({key,p:p||{}});
    // opts.skipPortNote：防火牆設定產生器依所選型號產生時，埠本來就取自該型號，不加埠對應提醒（UX93）
    if(opts&&opts.portModel) add('cvt.port_model',{model:opts.portModel});
    else if(!(opts&&opts.skipPortNote)) add('cvt.port_generic');
    // 路由器類來源（XN128）：見 _nfFlatten()
    const nfl=_nfFlatten(parsed);
    if(nfl){
      const I=nfl.info;
      if(I.local) add('cvt.nf_local',{n:I.local});
      if(I.state) add('cvt.nf_state',{n:I.state});
      if(I.defaultAccept.length) add('cvt.nf_default_accept',{chains:I.defaultAccept.join(', ')});
      if(I.stages) add('cvt.nf_stages');
      if(I.guard) add('cvt.nf_guard',{n:I.guard});
      if(I.natState) add('cvt.nf_natstate',{n:I.natState});
    }
    const v6=_v6Report(parsed);
    if(V6_TARGETS[targetVendor]){
      // 支援 IPv6 的目標：兩族都有的規則拆成兩條（IPv6 那條名稱加 -v6），語法依廠商文件產生
      if(v6.dual.length) add('cvt.v6_split',{n:v6.dual.length,list:_nameList(v6.dual)});
    }else{
      if(v6.dual.length) add('cvt.v6_dual',{n:v6.dual.length,list:_nameList(v6.dual)});
      if(v6.only.length) add('cvt.v6_only',{n:v6.only.length,list:_nameList(v6.only)});
    }
    // 名稱長度與字元（XN160）：以 convert() 同樣的前處理後會輸出的名稱檢查（含自動建立的 h-／n- 物件；不支援 IPv6 的目標先移除 IPv6 物件）
    const nl=_nameLimitReport(_applyFamilies(_normListRefs(_nfApply(_normGroupMembers(parsed))),targetVendor),targetVendor);
    if(nl.long.length) add('cvt.name_long',{n:nl.long.length,list:_nameList(nl.long)});
    if(nl.chars.length) add('cvt.name_chars',{n:nl.chars.length,allowed:nl.allowed,list:_nameList(nl.chars)});
    const ifs=parsed.interfaces||[];
    // 2026-09-22 新增：跨 VDOM 同名具名物件警語。toZyxel()/toEdgeRouter() 的具名物件查找已
    // 直接修復為 VDOM 感知（見各自函式內 _vdom 比對邏輯）；toMikrotik()/toOpenWrt() 的具名
    // 物件攤平牽涉多個互相依賴的兩段式演算法（先掃描全部 policy 決定群組/清單輸出方向與名稱、
    // 再逐規則引用），toSonicWall() 則是直接整份輸出 parsed.addresses/services 不經過規則
    // 逐一查找——三者要正確做到 VDOM 隔離皆需改動核心資料結構（Map key、輸出物件命名）並牽動
    // 多個互相呼叫的內部函式，範圍與風險不成比例，故改為偵測到跨 VDOM 同名物件時提醒人工核對，
    // 不強行重構
    const _crossVdomDup=list=>{
      const seen=new Map();
      return (list||[]).some(o=>{
        if(!o.name)return false;
        const vdom=o._vdom||'';
        if(seen.has(o.name)&&seen.get(o.name)!==vdom)return true;
        seen.set(o.name,vdom);
        return false;
      });
    };
    if((targetVendor==='mikrotik'||targetVendor==='openwrt'||targetVendor==='sonicwall')&&
       (_crossVdomDup(parsed.addresses)||_crossVdomDup(parsed.services))){
      add('cvt.vdom_dup');
    }
    if(targetVendor==='ciscoasa'||targetVendor==='ciscoftd'){
      const intfOf=role=>{const z=mapZone(role,'ciscoasa');return z==='any'?'inside':z;};
      const counts={};
      ifs.forEach(i=>{const base=i.nameif||intfOf(i.role);counts[base]=(counts[base]||0)+1;});
      if(Object.values(counts).some(n=>n>1)) add('cvt.asa_nameif');
    }
    if(targetVendor==='mikrotik'){
      const noIp=ifs.filter(i=>(!i.ip||i.ip==='-'||i.ip==='DHCP')&&!ifDyn(i)).length;
      if(noIp) add('cvt.mt_noip',{n:noIp});
    }
    // 2026-09-10：MikroTik／Zyxel／EdgeRouter／OpenWrt 四個目標的具名「單一位址物件」與
    // 「單一服務物件」已攤平成目標格式對應的定義（見各自 to*() 函式），SonicWall 已完整攤平
    // （含群組）移出本清單。2026-09-10（續）：MikroTik 的位址群組／FQDN 已對稱既有 address-list
    // 機制一併攤平（RouterOS 原生用同一個 list 名稱掛多筆 address= 表示群組，非新查證）；
    // EdgeRouter 的位址群組其實一開始就已攤平（僅 FQDN 因官方查證確認不支援維持排除）；Zyxel
    // 的 FQDN 已對稱 address-object 語法一併攤平（僅 address-group 因查無官方語法佐證維持排除）。
    // 故四家「仍未攤平」的殘餘情境已不再是同一組條件，逐廠牌精準判斷，避免對已攤平的部分
    // 誤報警語、也避免對真正仍缺的部分漏報
    if(targetVendor==='mikrotik'){
      // 位址群組／FQDN／服務群組（2026-09-15 新增）本輪皆已攤平；服務群組依 protocol 分桶展開成
      // 對應數量的多條規則（RouterOS 單一規則僅一個 protocol= 欄位，無法像具名服務物件那樣一次
      // 涵蓋多協定），僅巢狀群組（群組成員又是另一個群組）與群組成員本身混合 TCP/UDP 單一服務
      // 物件（svcLiteral() 既有限制，見該函式）兩種情境仍需人工核對
      if((parsed.services||[]).some(s=>s.category==='group')) add('cvt.mt_svcgroup');
    }
    if(targetVendor==='edgerouter'){
      // 位址群組（address-group/network-group）已攤平；服務群組已於 2026-09-16 依協定分桶
      // 展開成對應數量的規則（見 toEdgeRouter() 內 svcGroupExpand()，EdgeOS destination 的
      // port 葉節點原生支援逗號分隔多埠字面值，不需要另外產生 port-group 定義區塊）。FQDN
      // 因官方查證確認 EdgeOS 原生 address-group 不支援 FQDN 成員（需第三方腳本注入變通，
      // 非官方語法）仍未攤平
      const hasFqdn=(parsed.addresses||[]).some(a=>a.type==='fqdn');
      if(hasFqdn) add('cvt.er_fqdn');
      if((parsed.services||[]).some(s=>s.category==='group')) add('cvt.er_svcgroup');
    }
    if(targetVendor==='zyxel'){
      // FQDN 本輪已攤平（與 address-object 同一語法）；address-group／service-group 因查無
      // 官方逐字語法佐證仍未攤平
      const hasGroup=(parsed.addresses||[]).some(a=>a.category==='address-group')||(parsed.services||[]).some(s=>s.category==='group');
      if(hasGroup) add('cvt.zy_group');
    }
    if(targetVendor==='openwrt'){
      // 位址群組已於 2026-09-14 補上攤平（config ipset + list entry 靜態成員語法已查證，
      // 見 toOpenWrt() 內註解）；FQDN／服務群組仍未攤平——FQDN 是 ipset 架構本身無法儲存
      // 主機名稱的限制（非信心度問題），服務群組則是查無官方逐字語法佐證維持排除
      const hasFqdnOrSvcGroup=(parsed.addresses||[]).some(a=>a.type==='fqdn')
        ||(parsed.services||[]).some(s=>s.category==='group');
      if(hasFqdnOrSvcGroup) add('cvt.ow_fqdn');
    }
    if(ifs.some(i=>i.type==='vlan')) add('cvt.vlan');
    // DHCP／PPPoE（XN287）：目標無法直接輸出的列名稱；有 PPPoE 帳密佔位時另提醒
    const dynBad=ifs.filter(i=>ifDyn(i)&&!dynOk(targetVendor,ifDyn(i))).map(i=>i.name);
    if(dynBad.length) add('cvt.dyn_manual',{list:dynBad.slice(0,8).join(', ')+(dynBad.length>8?' …':'')});
    if(ifs.some(i=>ifDyn(i)==='pppoe'&&dynOk(targetVendor,'pppoe'))) add('cvt.pppoe_cred');
    if(targetVendor==='sonicwall') add('cvt.sonicwall');
    if(targetVendor==='zyxel') add('cvt.zyxel');
    if(targetVendor==='edgerouter') add('cvt.edgerouter');
    if(targetVendor==='openwrt') add('cvt.openwrt');
    if(targetVendor==='checkpoint') add('cvt.checkpoint');
    if(targetVendor==='sophos') add('cvt.sophos_api');
    return notes;
  }
  // 項目轉成文字：tpl 為 tr(key) 的結果（畫面），未提供時用中文原文（測試與舊呼叫端）
  function caveatText(it, tpl){
    return String(tpl||CAVEAT_ZH[it.key]||it.key).replace(/\{(\w+)\}/g,(m,k)=>it.p[k]!=null?it.p[k]:m);
  }
  // trFn：傳入 tr 時依目前語言輸出
  function getConversionCaveats(parsed, targetVendor, opts, trFn){
    return getConversionCaveatItems(parsed, targetVendor, opts).map(it=>caveatText(it, trFn?trFn(it.key):null));
  }

  // 多 VDOM 來源取出單一 VDOM 當成一台設備（XN38 逐一轉換；XN161 一次轉完共用），回傳副本
  function vdomSlice(parsed, vdom){
    const vd = parsed && parsed._perVdom ? parsed._perVdom.find(v=>v.name===vdom) : null;
    if(!vd) return parsed;
    return {
      ...parsed,
      vendor: `${parsed.vendor} (VDOM: ${vdom})`,
      deviceInfo: { ...parsed.deviceInfo, hostname: `${(parsed.deviceInfo||{}).hostname}-${vdom}` },
      policies: vd.policies, routes: vd.routes, vpn: vd.vpn, addresses: vd.addresses, services: vd.services,
      nat: vd.nat, schedules: vd.schedules, users: vd.users,
      interfaces: (parsed.interfaces||[]).filter(i => i._vdom===vdom || i.vdom===vdom),
      switchGroups: (parsed.switchGroups || []).filter(g => g.vdom===vdom),
      _perVdom: undefined, _isMultiVdom: false, _vdomNames: [],
    };
  }
  // 多 VDOM 一次轉完打包（XN161）：每個 VDOM 一個資料夾（轉換結果＋caveats.txt），加 00_README.txt 總表。
  // 不套用埠對應、型號與轉換驗證（各 VDOM 介面不同，需逐一轉換時處理）。非多 VDOM 來源回傳 null。
  // trFn(key)：i18n 文字（vdall.*、cvt.*）；opts {ext, vendorName, srcName}
  function buildVdomPack(parsed, target, trFn, opts){
    const names = parsed && parsed._isMultiVdom ? (parsed._vdomNames||[]) : [];
    if(names.length < 2) return null;
    const o = opts||{}, t = k => (trFn ? trFn(k) : k), safe = v => String(v).replace(/[^A-Za-z0-9._-]/g,'_');
    const files = [], rows = [];
    names.forEach((v, i) => {
      const dir = `${String(i+1).padStart(2,'0')}_${safe(v)}`;
      const one = vdomSlice(parsed, v);
      try{
        const out = String(convert(one, target));
        const cav = getConversionCaveats(one, target, null, trFn);
        files.push({ name: `${dir}/${safe((one.deviceInfo||{}).hostname||v)}.${o.ext||'txt'}`, text: out });
        files.push({ name: `${dir}/caveats.txt`, text: cav.map(c=>'- '+c).join('\n')+'\n' });
        rows.push(t('vdall.row').replace('{dir}',dir).replace('{vdom}',v).replace('{rules}',(one.policies||[]).length).replace('{lines}',out.split('\n').length).replace('{n}',cav.length));
        // XN168：o.verify(來源切片, 轉換文字) 由畫面端提供（目標 parser 讀回＋FwPortMap.verifyConversion），回傳一行驗證摘要
        if(typeof o.verify==='function'){ let line; try{ line=o.verify(one,out); }catch(e){ line=t('vdall.verify_fail').replace('{err}',e && e.message || String(e)); } if(line) rows.push('    '+line); }
      }catch(e){
        rows.push(t('vdall.row_fail').replace('{dir}',dir).replace('{vdom}',v).replace('{err}',e && e.message || String(e)));
      }
    });
    const readme = [t('vdall.readme_title'), '', t('vdall.readme_src').replace('{src}',o.srcName||parsed.vendor||'').replace('{target}',o.vendorName||target).replace('{n}',names.length),
      '', ...rows, '', t('vdall.readme_note')].join('\n') + '\n';
    return [{ name: '00_README.txt', text: readme }, ...files];
  }
  return { convert, vdomSlice, buildVdomPack, buildSophosApiFiles, importPackKind, buildImportPack, splitOrderImport, splitGuideImport, splitFortigateImport, buildFortigateImportReadme, fortigateGroupCycles, getConversionLoss, getConversionCaveats, getConversionCaveatItems, CAVEAT_ZH, DYN_OK, toFortigate, toSophos, toCheckpoint, toPaloAlto, toJuniper, toPfsense, toCiscoASA, toCiscoFTD, toSonicWall, toMikrotik, toZyxel, toEdgeRouter, toOpenWrt };
})();



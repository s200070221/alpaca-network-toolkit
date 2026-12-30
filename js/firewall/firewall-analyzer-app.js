// ═══ app.js ═══
// ═════════════════════════════════════════════════// ═══ app.js ═══
// ═══════════════════════════════════════════════════════════════
//  APP.JS — Main Controller v3.0
//  Features: 4-vendor parse, 12-path convert, user permissions
// ═══════════════════════════════════════════════════════════════
const App = (() => {
  const ST = { f:null, s:null, c:null, p:null, j:null, x:null, w:null, m:null, a:null, t:null, z:null, r:null, u:null, g:null, v:null, n:null, k:null, h:null, e:null, b:null, o:null, l:null, raw:{f:'',s:'',c:'',p:'',j:'',x:'',w:'',m:'',a:'',t:'',z:'',r:'',u:'',g:'',v:'',n:'',k:'',h:'',e:'',b:'',o:'',l:''} };
  let PARSED=null, CURRENT_SECTION=null, CURRENT_DATA=[], _renderState=null, WIFI_DATA = null, FORTISWITCH_DATA = null;
  // WiFi/WLAN 解析（2026-08-19 對外查證擴大）：sophos(s)/sonicwall(w) 查無可信 CLI/config
  // 語法佐證，維持排除；其餘企業防火牆廠牌架構上無內建 WiFi，不列入（無功能可警示，非
  // 查證不足）。用 ST.raw 的單字母 slot key（非 vendor 字串），比照 FW_SLOT_VENDOR 慣例。
  // 宣告在此共用頂層作用域（非 analyze() 內部），renderSection() 才能存取到
  const WIFI_UNSUPPORTED=['s','w'];
  // NAT/VPN/Users 查無官方 schema 佐證的廠牌白名單（2026-08-26 新增，WatchGuard 一次補齊
  // 三項；比照上方 WIFI_UNSUPPORTED 設計精神，但刻意各自獨立宣告——NAT/VPN/Users 是三個
  // 各自獨立的分頁/功能，未來若某廠牌只有其中一項查無佐證，不該被迫綁在同一份清單）。
  // 與 WIFI_UNSUPPORTED 的差異：WIFI_DATA 是完全獨立於 PARSED 之外的旁路全域變數，
  // nat/vpn/users 則是 PARSED 的核心陣列欄位，merge()/renderSection() 全部假設是陣列
  // （無 optional chaining guard），故 WatchGuardParser 對這三個欄位一律回傳 []（非 null），
  // 這份清單只影響「分頁顯示什麼文字」的判斷，不影響底層資料形狀
  const NAT_UNSUPPORTED=['g','k','l'];
  const VPN_UNSUPPORTED=['g','k','l','e','b','o'];
  const USERS_UNSUPPORTED=['g','k','l'];
  // Query 追蹤結果快取：畫面渲染當下的查詢結果依賴使用者當時輸入的 src/dst/proto/port，
  // 無法在匯出當下重新計算，故需快取「最近一次查詢」的結果供 CSV 匯出按鈕讀取。
  // Audit 分析（shadow/unused-addr/unused-svc/compliance）則不需要快取，因為
  // analyzeRuleShadowing()/analyzeUnusedObjects()/analyzeCompliance() 都是純函式，
  // CSV 匯出按鈕直接在點擊當下用目前的 PARSED 即時計算即可，避免「使用者尚未切到
  // Audit 分頁時得到的空白 CSV」與「切過分頁但真的 0 筆結果」兩種情況無法區分
  // （唯讀稽核發現的既有 UX 疑慮，此設計直接消除該疑慮而非加視覺提示遮蓋）
  let LAST_QUERY_TRACE = null;
  // 批次查詢結果快取（2026-09-29 新增），供匯出按鈕使用；重新解析新檔案時清除
  let LAST_BATCH_RESULTS = null;
  let LAST_TIGHTEN = [];  // 依實際流量收斂建議（第二十六輪 SA），隨批次查詢更新
  let LAST_LOG_HITS = null;  // log 流量標到規則（XN257）：fwPolicyLogHits() 結果，規則表名稱格依此加小標
  let _fwIntel = null;        // 情資清單（XN256）：fwIntelSanitize() 結果，只存記憶體
  // 無法解析設定檔回報（2026-09-29 新增）：上傳檢查時未命中任何廠牌簽章的欄位廠牌（如 'fortigate'）
  // 與本次上傳的第一個欄位廠牌，供 renderReportBar()／_sendReportToAnonymizer() 使用
  let REPORT_UNKNOWN_SLOTS = [], REPORT_FIRST_SLOT_VENDOR = '';
  let CONV_RESULT='', CONV_TARGET='', CONV_SRC_VENDOR='';
  let ACTIVE_VDOM='__all__';  // '__all__' or specific vdom name

  const $=id=>document.getElementById(id);
  const sz=b=>b<1024?b+'B':b<1048576?(b/1024).toFixed(1)+'KB':(b/1048576).toFixed(1)+'MB';
  // 2026-08-09 稽核修復：原本未跳脫雙引號，但被用在 title="${esc(r.app)}"（PaloAlto
  // application 欄位，來自上傳設定檔原始文字，未經字元白名單過濾）、<option value="${esc(v)}">
  // （VDOM 名稱）等雙引號屬性內，惡意設定檔可構造含 " 的欄位值提前結束屬性、注入事件
  // 處理器，構成儲存型 XSS；補上雙引號跳脫
  const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  const ms=t=>new Promise(r=>setTimeout(r,t));
  const pill=(t,c)=>`<span class="pill ${c}">${esc(t)}</span>`;
  const nameMap={f:'fc-name',s:'sc-name',c:'cc-name',p:'pc-name',j:'jc-name',x:'xc-name',w:'wc-name',m:'mc-name',a:'ac-name',t:'tc-name',z:'zc-name',r:'rc-name',u:'uc-name',g:'gc-name',v:'vc-name',n:'nc-name',k:'kc-name',h:'hc-name',e:'ec-name',b:'f5c-name',o:'ioc-name',l:'lc-name'};
  const chipMap={f:'fc-chip',s:'sc-chip',c:'cc-chip',p:'pc-chip',j:'jc-chip',x:'xc-chip',w:'wc-chip',m:'mc-chip',a:'ac-chip',t:'tc-chip',z:'zc-chip',r:'rc-chip',u:'uc-chip',g:'gc-chip',v:'vc-chip',n:'nfc-chip',k:'kc-chip',h:'hc-chip',e:'ec-chip',b:'f5c-chip',o:'ioc-chip',l:'lc-chip'};
  const inpMap ={f:'fi',s:'si',c:'ci',p:'pi',j:'ji',x:'xi',w:'wi',m:'mi',a:'ai',t:'ti',z:'zi',r:'ri',u:'ui',g:'gi',v:'vi',n:'nfi',k:'ki',h:'hi',e:'ei',b:'f5i',o:'ioi',l:'li'};

  // 2026-07-17 新增：上傳廠牌特徵檢查。原本 10 個上傳欄位完全沒有內容檢查，貼錯廠牌會
  // 靜默解析出空/垃圾結果（analyze() 一律用「上傳到哪個欄位」寫死對應 parser，見下方
  // parseWithYield()）。簽章規則移植自 config_anonymizer 的 VENDOR_SIGS/detectVendor()
  // （純正則比對，min 門檻已針對誤判風險調校過，此處僅取 firewall_analyzer 用得到的
  // 9 個廠牌，不含交換器廠牌），僅在偵測結果為明確的「其他」已知廠牌時警告，未命中任何
  // 簽章（unknown）維持現狀不提示，避免對合法但精簡的匯出檔誤報。
  const FW_VENDOR_SIGS = {
    fortigate:  { p:[/^#config-version=/m, /^config system global/m, /FortiGate-/i], min:1 },
    paloalto:   { p:[/^set deviceconfig system/m, /^set vsys vsys/m, /Palo Alto Networks/i, /<config\b[^>]*>[\s\S]{0,300}<devices>/, /<device-group>\s*<entry\b/], min:1 },
    // Junos 設定檔有兩種輸出風格：扁平 "set" 格式（config_anonymizer 原始簽章僅涵蓋此
    // 風格）與階層式大括號格式（"system { host-name X; }"）；JuniperParser 本身兩種皆
    // 支援解析，簽章比對若只認 set 格式會對大括號格式真實匯出檔誤判為 unknown，已補上
    // 對應訊號（2026-07-17 測試 juniper_srx_test.conf 大括號格式時發現此落差）
    juniper:    { p:[/^set system host-name/m, /^set interfaces .* family inet/m, /Juniper Networks|JUNOS/i, /^system\s*\{/m, /^\s*host-name\s+\S+;/m], min:1 },
    // Management API JSON（第十七輪 QG）：rulebase 回應含 objects-dictionary 與 access／nat 規則
    checkpoint: { p:[/^set hostname /m, /^set interface .* ipv4-address/m, /Check Point/i, /"objects-dictionary"\s*:/, /"type"\s*:\s*"(?:access|nat)-(?:rule|section)"/], min:2 },
    // <opnsense> 根標籤訊號：OPNsense（pfSense fork，沿用同一個 PfsenseParser，非獨立
    // vendor id）官方 config.xml.sample 已查證根標籤是 <opnsense> 非 <pfsense>，第二個
    // 訊號 /pfSense|OPNsense/i 本來就會命中 OPNsense 匯出檔內的字樣，此為額外穩健度補強
    pfsense:    { p:[/<pfsense>/i, /<opnsense>/i, /pfSense|OPNsense/i, /<version>[\d.]+<\/version>/], min:1 },
    sonicwall:  { p:[/<SonicWALLconfig/i, /SonicWall|SonicOS/i], min:1 },
    mikrotik:   { p:[/^\/ip\s+(?:firewall|address|route)/m, /^\/system\s+identity/m, /RouterOS/i], min:1 },
    ciscoasa:   { p:[/^ASA Version\s+\S+/m, /^NGFW Version\s+\S+/m, /^nameif\s+\S+/m, /^failover\s*$/m], min:1 },
    // min 由 1 提高為 2：單靠字面 "Sophos" 一個訊號太寬鬆，其他廠牌設定檔內若剛好有一行
    // 註解提到 Sophos 就會誤判；額外補上第 4 個 XML schema 訊號（Sophos XG 匯出檔特有標籤）
    sophos:     { p:[/Sophos/i, /<Configuration[^>]*SophosFirewall/, /^set admin-settings/m, /<(?:IPHostList|FirewallRuleList|WebFilterPolicy|IPsecVPNList)>/], min:2 },
    // secure-policy／address-object／service-object 為 ZLD 專屬關鍵字，其餘 9 家皆不使用，
    // min:2 要求至少命中兩個訊號（secure-policy 規則開頭 + address-object 或 service-object
    // 定義行其中之一），避免單一關鍵字巧合誤判
    zyxel:      { p:[/^secure-policy\s+(?:insert\s+)?\d+/m, /^address-object\s+\S+\s+\S+/m, /^service-object\s+\S+\s+(tcp|udp)/im, /ZyWALL|USG FLEX|Zyxel/i], min:2 },
    // EdgeOS config.boot 是巢狀大括號格式，頂層區塊名稱（system{}/interfaces{}/firewall{}）
    // 與 Junos 大括號格式重疊，故簽章刻意避開這些通用區塊名稱，只採 EdgeOS 特有關鍵字
    // （ethernet ethN 介面命名、default-action、outbound-interface、address-group 皆為
    // Junos 不會出現的寫法），min:2 確保不會與 juniper 訊號混淆
    edgerouter: { p:[/ethernet\s+eth\d+\s*\{/m, /default-action\s+(drop|accept)/m, /outbound-interface\s+\S+/m, /address-group\s+\S+\s*\{/m, /UBNT|EdgeRouter|EdgeOS|EdgeMax/i], min:2 },
    // UCI（package/config/option/list stanza 格式）與其餘 21 家皆不同語法家族，本身格式辨識度
    // 已高，仍用 min:2 避免巧合誤判：config interface／option proto／firewall 專屬區塊
    // （zone/rule/redirect/forwarding）／package 標頭字樣，任兩者命中即可
    openwrt:    { p:[/^config\s+interface(\s|$)/m, /^\s*option\s+proto\s/m, /^config\s+(zone|rule|redirect|forwarding)(\s|$)/m, /^package\s+(network|firewall|dhcp)/m], min:2 },
    // WatchGuard Firebox 匯出的扁平 XML（每種物件一個 -list 容器＋重複子節點，非 Palo Alto
    // 那種深巢狀 <entry name="">），這幾個標籤名稱為 WatchGuard 特有、其餘 22 家皆不使用
    // （官方社群 parser ins1gn1a/WatchGuard-Config-Parser 已查證），min:2 避免巧合誤判
    watchguard: { p:[/<abs-policy-list/i, /<interface-list/i, /<address-group-list/i, /<alias-member-list/i], min:2 },
    // VyOS（2026-10-02）：與 EdgeRouter 同為 Vyatta 語系，1.3 版 config.boot 的區塊結構與 EdgeOS 幾乎相同，
    // 只能靠檔尾 `// vyos-config-version` 註解（EdgeOS 為 /* === vyatta-config-version */）或 1.4 起的
    // `firewall ipv4 {forward|input|output|name}` 新結構區分，故排在 edgerouter 之前、任一訊號即判定
    // Linux netfilter（2026-10-02）：iptables-save 檔頭／內建鏈宣告，或 nft list ruleset 的 table 與 hook 宣告，
    // 格式與其餘廠牌完全不同，任一訊號即判定
    // H3C SecPath（2026-10-05，KB）：Comware V7 防火牆的 security-policy 視圖＋security-zone 宣告，兩者皆命中才判定
    // （Comware 路由器也可能有 security-zone，但交換器沒有 security-policy ip）
    h3c:        { p:[/^\s*security-policy\s+ipv?6?\s*$/m, /^\s*security-zone\s+name\s+\S+/m], min:2 },
    // Netgate TNSR（2026-10-06，ML）：show configuration running cli 必有的 nacm＋dataplane 設定，或 TNSR 特有的
    // 介面 ACL 套用（sequence）、VPF、route table 的 next-hop <N> via；與 TNSRParser.detect() 一致，任一訊號即判定
    tnsr:       { p:[/^nacm\s+(?:enable|disable|group\s)[\s\S]*^dataplane\s|^dataplane\s[\s\S]*^nacm\s+(?:enable|disable|group\s)/m, /^[ \t]+access-list\s+(?:input|output)\s+acl\s+\S+\s+sequence\s+\d+/m, /^vpf\s+(?:filter\s+ruleset|options)\b/m, /^[ \t]+next-hop\s+\d+\s+via\s/m], min:1 },
    // F5 BIG-IP（XN116）：tmsh 頂層區塊，與 BigipParser.detect()、入口頁 isBigipConf() 相同（至少 2 項）
    bigip:      { p:[/^#TMSH-VERSION: /m, /^ltm (?:virtual|pool|node) \S+ \{/m, /^net self \S+ \{/m, /^net vlan \S+ \{/m, /^sys global-settings \{/m, /^auth user \S+ \{/m, /^sys (?:httpd|sshd|snmp) \{/m, /^sys management-ip /m, /Sys::Version/], min:2 },
    // Cisco IOS／IOS-XE 路由器（XN139）：Zone-Based Firewall、inside source NAT、CBAC 或介面 ACL，與 CiscoIOSParser.detect() 相同；
    // 排在 ciscoasa 之後（ASA 的 access-group 寫在全域、NAT 為 nat (…)，不會命中）
    ciscoios:   { p:[/^zone(?:-pair)? security \S+/m, /^ip nat inside source /m, /^ip inspect name /m, /^\s+ip access-group \S+ (?:in|out)\s*$/m], min:1 },
    // 無線控制器（2026-10-05，KD／KH／KI）：AireOS 的 wlan create、H3C WX 的 wlan service-template、
    // Aruba 的 wlan ssid-profile、Catalyst 9800 的 wlan PROFILE ID SSID，判斷式與 wifi-parser.js 的 detectWlcKind() 一致
    wlc:        { p:[/^(?:config\s+)?wlan\s+create\s+\d+\s+\S+/m, /^\s*wlan\s+service-template\s+\S+/m, /^\s*wlan\s+ssid-profile\s+\S+/m, /^wlan\s+\S+\s+\d{1,4}\s+\S+/m], min:1 },
    netfilter:  { p:[/^# Generated by ip6?tables-save/m, /^:(?:INPUT|FORWARD|OUTPUT|PREROUTING|POSTROUTING)\s+(?:ACCEPT|DROP|-)\s+\[\d+:\d+\]/m, /^\s*type\s+(?:filter|nat)\s+hook\s+(?:input|forward|output|prerouting|postrouting)\b/m], min:1 },
    // 雲端安全群組（2026-10-02）：AWS describe-security-groups 的 IpPermissions、Azure NSG 的 securityRules（JSON）
    cloudsg:    { p:[/"IpPermissions(?:Egress)?"\s*:\s*\[/, /"(?:default)?[sS]ecurityRules"\s*:\s*\[/, /"destCidr"\s*:/, /"applianceIp"\s*:/, /"publicPort"\s*:/, /"kind"\s*:\s*"compute#firewall"/, /"NetworkAclId"\s*:/, /"ruleCollections"\s*:\s*\[/, /"kind"\s*:\s*"compute#firewallPolicy"/, /"kind"\s*:\s*"NetworkPolicy"/, /^\s*kind:\s*NetworkPolicy\b/m, /"(?:ingress|egress)[-_]?[sS]ecurity[-_]?[rR]ules"\s*:\s*\[/, /"(?:source|destination)[-_]?[tT]ype"\s*:\s*"(?:CIDR_BLOCK|SERVICE_CIDR_BLOCK|NETWORK_SECURITY_GROUP)"/], min:1 },
    vyos:       { p:[/vyos-config-version/, /^#\s*Version:\s+VyOS\b/m, /^set firewall global-options /m, /^\/\/ Release version:\s*\d/m, /^set firewall ipv[46] (?:forward|input|output|name) /m, /^\s+ipv[46]\s*\{\s*\n\s+(?:forward|input|output|name)\b/m], min:1 },
  };
  // sophos 簽章相對寬鬆，排最後，讓其他更具結構特徵的廠牌訊號優先判定
  const FW_VENDOR_ORDER = ['fortigate','cloudsg','h3c','tnsr','bigip','wlc','netfilter','vyos','edgerouter','openwrt','watchguard','paloalto','juniper','checkpoint','pfsense','sonicwall','mikrotik','ciscoasa','ciscoios','zyxel','sophos'];
  function detectFwVendor(text) {
    // RANCID 備份檔頭（第十七輪 QC）
    const rc = ((String(text).match(/^[!#]RANCID-CONTENT-TYPE:\s*([\w-]+)/m) || [])[1] || '').toLowerCase();
    if (rc === 'paloalto' || rc === 'juniper') return rc;
    // Check Point Management API JSON（第十七輪 QG）：先於其他廠牌判斷，物件說明文字可能含其他廠牌名稱
    if (/^\s*[\[{]/.test(text) && /"objects-dictionary"\s*:/.test(text) && /"type"\s*:\s*"(?:access|nat)-(?:rule|section)"/.test(text)) return 'checkpoint';
    for (const id of FW_VENDOR_ORDER) {
      const { p, min } = FW_VENDOR_SIGS[id];
      let m = 0;
      for (const pat of p) { if (pat.test(text)) m++; }
      if (m >= min) return id;
    }
    return 'unknown';
  }


  // 自動偵測上傳（PC，2026-09-29 新增）：依 detectFwVendor() 結果決定放進哪個廠牌欄位；
  // ciscoasa 簽章同時涵蓋 FTD（NGFW Version banner），有該 banner 時放 FTD 欄位。認不出回傳 ''
  const FW_DETECT_SLOT={fortigate:'f',sophos:'s',checkpoint:'c',paloalto:'p',juniper:'j',pfsense:'x',sonicwall:'w',mikrotik:'m',ciscoasa:'a',zyxel:'z',edgerouter:'r',openwrt:'u',watchguard:'g',vyos:'v',netfilter:'n',cloudsg:'k',h3c:'h',tnsr:'e',bigip:'b',ciscoios:'o',wlc:'l'};
  function fwSlotForText(text){
    const v=detectFwVendor(text||'');
    if(v==='unknown')return '';
    if(v==='ciscoasa'&&/^NGFW Version\s+\S+/m.test(text))return 't';
    return FW_DETECT_SLOT[v]||'';
  }

  function pickFile(v,inp){
    if(!inp.files.length)return;
    // 手動放進廠牌欄位時展開該區，檔案標籤與移除鈕看得到（UX43）
    const _ms=$('manual-slots'); if(_ms) _ms.open=true;
    const f=inp.files[0]; ST[v]=f;
    $(nameMap[v]).textContent=`${f.name} (${sz(f.size)})`;
    $(chipMap[v]).style.display='flex';
    updBtn();
  }
  // ── FortiGate 清理指令卡片（2026-09-29 新增，第六輪 WJ）──────────────────
  // 指令組裝在 firewall-analyzer-audit.js 的 buildFortiGateCleanupScript()（純函式）；只在單一
  // FortiGate 設定時顯示（多廠牌合併分析時物件沒有來源廠牌標記，無法只挑 FortiGate 的項目）。
  // 勾選變更只重算文字框，不重繪整個稽核頁
  const _fwCleanupOpts = { disabled: true, unused: true, shadowed: false };
  function _fwCleanupSummary(r) {
    return tr('cleanup.summary').replace('{pol}', r.counts.disabled + r.counts.shadowed).replace('{dis}', r.counts.disabled)
      .replace('{sh}', r.counts.shadowed).replace('{addr}', r.counts.addresses).replace('{svc}', r.counts.services);
  }
  function _fwCleanupCardHtml() {
    const r = buildFortiGateCleanupScript(PARSED, _fwCleanupOpts);
    const cb = (k, key) => `<label style="display:inline-flex;gap:4px;align-items:center;font-size:12px;margin-right:14px"><input type="checkbox" ${_fwCleanupOpts[k] ? 'checked' : ''} onchange="window._fwCleanupToggle('${k}',this.checked)">${esc(tr(key))}</label>`;
    return `<div id="cleanup-section" style="margin-top:18px;padding:14px 0 0;border-top:1px solid var(--border)">
      <div style="font-size:13px;font-weight:600;margin-bottom:6px">🧹 ${esc(tr('cleanup.title'))}</div>
      <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px;padding:6px 10px;background:var(--bg2);border-radius:4px;border-left:3px solid var(--yellow)">${esc(tr('cleanup.hint'))}</div>
      <div style="margin-bottom:6px">${cb('disabled', 'cleanup.opt_disabled')}${cb('unused', 'cleanup.opt_unused')}${cb('shadowed', 'cleanup.opt_shadowed')}</div>
      <div id="cleanup-summary" style="font-size:12px;margin-bottom:6px">${esc(r.total ? _fwCleanupSummary(r) : tr('cleanup.none'))}</div>
      <textarea id="cleanup-text" readonly aria-label="${esc(tr('cleanup.title'))}" style="width:100%;height:180px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px">${esc(r.text)}</textarea>
      <div style="display:flex;gap:8px;margin-top:6px">
        <button class="btn btn-ghost btn-sm" onclick="window._fwCleanupCopy(this)">${esc(tr('cleanup.copy_btn'))}</button>
        <button class="btn btn-ghost btn-sm" onclick="window._fwCleanupDownload()">${esc(tr('cleanup.download_btn'))}</button>
      </div>
    </div>`;
  }
  function _fwCleanupToggle(k, v) {
    _fwCleanupOpts[k] = !!v;
    const r = buildFortiGateCleanupScript(PARSED, _fwCleanupOpts);
    const ta = document.getElementById('cleanup-text'), sm = document.getElementById('cleanup-summary');
    if (ta) ta.value = r.text;
    if (sm) sm.textContent = r.total ? _fwCleanupSummary(r) : tr('cleanup.none');
  }
  function _fwCleanupCopy(btn) {
    const ta = document.getElementById('cleanup-text');
    if (!ta || !ta.value) return;
    const done = () => { const o = btn.textContent; btn.textContent = tr('cleanup.copied'); setTimeout(() => { btn.textContent = o; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(ta.value).then(done, () => { ta.select(); document.execCommand('copy'); done(); });
    else { ta.select(); document.execCommand('copy'); done(); }
  }
  function _fwCleanupDownload() {
    const ta = document.getElementById('cleanup-text');
    if (!ta || !ta.value) return;
    const host = (PARSED.deviceInfo && PARSED.deviceInfo.hostname && PARSED.deviceInfo.hostname !== '-') ? PARSED.deviceInfo.hostname : 'fortigate';
    const b = new Blob([ta.value], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = host.replace(/[^\w.\-]/g, '_') + '_cleanup.txt'; a.click(); URL.revokeObjectURL(a.href);
  }
  window._fwCleanupToggle = _fwCleanupToggle;
  // ── 規則命中數匯入（FortiGate，2026-09-30 新增，第八輪 XF）──────────────────
  // 解析與比對在 firewall-analyzer-audit.js 的 parseFortiHitCounts()／analyzeFortiHitCounts()（純函式）；
  // 貼上的內容只留在記憶體，不存 localStorage
  const _fwHit = { text: '', days: 90, res: null, hc: null };
  // 2026-10-02（YI）擴及 Cisco ASA／FTD 與 Palo Alto：標題、說明、提示文字與無法辨識訊息依廠牌換 key 後綴
  const _HIT_VENDOR_SUFFIX = { 'FortiGate': '', 'Cisco ASA': '_asa', 'Cisco FTD': '_asa', 'PaloAlto': '_pa', 'Juniper': '_junos' };
  const _HIT_FMT_LABEL = { json: 'REST API JSON', cli: 'CLI iprope', asa: 'show access-list', pacli: 'show rule-hit-count', paxml: 'XML API' };
  const _hitKey = k => tr('hit.' + k + (_HIT_VENDOR_SUFFIX[PARSED && PARSED.vendor] || ''));
  function _fwHitResultHtml() {
    const r = _fwHit.res, hc = _fwHit.hc;
    if (!hc) return '';
    if (!hc.format) return `<div style="font-size:12px;color:var(--red)">${esc(_hitKey('unrecognized'))}</div>`;
    const fmt = d => d ? tkDateTime(d, true) : '—';
    let h = `<div style="font-size:12px;margin:6px 0">${esc(tr('hit.summary').replace('{fmt}', _HIT_FMT_LABEL[hc.format] || hc.format).replace('{n}', hc.items.length)
      .replace('{zero}', r.zero).replace('{stale}', r.stale).replace('{days}', _fwHit.days))}</div>`;
    const notes = [];
    if (hc.format === 'asa') notes.push(tr('hit.asa_no_last'));
    if (r.missing.length) notes.push(tr('hit.missing').replace('{list}', r.missing.slice(0, 20).join(', ') + (r.missing.length > 20 ? '…' : '')));
    if (r.unknown.length) notes.push(tr('hit.unknown').replace('{list}', r.unknown.slice(0, 20).join(', ')));
    if (r.ambiguous.length) notes.push(tr('hit.ambiguous').replace('{list}', r.ambiguous.join(', ')));
    if (notes.length) h += `<div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">${notes.map(esc).join('<br>')}</div>`;
    const list = r.rows.filter(x => x.kind !== 'ok');
    if (!list.length) return h + `<div style="font-size:12px;color:var(--green)">${esc(tr('hit.none'))}</div>`;
    // 命中 0 的允許規則（XN102）：目的是防火牆本機位址時標註「本機管理流量不計數」，並提示可能沒經過這台
    const localOf = x => x.kind === 'zero' && /^(accept|allow)$/i.test(x.action || '') && typeof FwPath !== 'undefined' && FwPath.policyDstLocal(PARSED, x._pol);
    h += `<table class="data-tbl"><thead><tr><th>ID</th><th>${esc(tr('hit.col_name'))}</th>${PARSED._isMultiVdom ? '<th>VDOM</th>' : ''}<th>${esc(tr('hit.col_action'))}</th><th>${esc(tr('hit.col_hits'))}</th><th>${esc(tr('hit.col_last'))}</th><th>${esc(tr('hit.col_result'))}</th></tr></thead><tbody>` +
      list.map(x => `<tr><td>${esc(x.id)}</td><td>${esc(x.name)}${localOf(x) ? ` <span style="font-size:11px;color:var(--orange)">(${esc(tr('mh.hit_local'))})</span>` : ''}</td>${PARSED._isMultiVdom ? `<td>${esc(x.vdom)}</td>` : ''}<td>${esc(x.action)}</td><td>${x.hits}</td><td>${esc(fmt(x.lastUsed))}</td><td>${pill(tr(x.kind === 'zero' ? 'hit.kind_zero' : 'hit.kind_stale').replace('{days}', _fwHit.days), x.kind === 'zero' ? 'p-warn' : 'p-info')}</td></tr>`).join('') +
      '</tbody></table>' +
      (list.some(x => x.kind === 'zero') ? `<div style="font-size:11px;color:var(--text-dim);margin-top:4px">${esc(tr('mh.hit_note'))}</div>` : '') +
      `<div style="margin-top:6px"><button class="btn btn-ghost btn-sm" onclick="window._fwHitCsv()">${esc(tr('hit.csv_btn'))}</button></div>`;
    return h;
  }
  // 規則安全重排建議（第三十三輪 XN8）：analyzeHitReorder()／buildFortiGateReorderScript() 在 audit.js；
  // 放在獨立的 #reorder-result，不放進 #hit-result（smoke 以其 tbody 列數判斷命中數結果）
  function _fwReorderHtml() {
    const ro = _fwHit.res ? analyzeHitReorder(PARSED, _fwHit.res) : null;
    if (!ro || !ro.supported) return '';
    let h = `<div style="margin-top:14px;font-size:13px;font-weight:600">↕ ${esc(tr('reorder.title'))}</div>
      <div style="font-size:11px;color:var(--text-dim);margin:4px 0 6px">${esc(tr('reorder.hint'))}</div>`;
    if (!ro.moves.length) return h + `<div style="font-size:12px;color:var(--text-dim)">${esc(tr('reorder.none'))}</div>`;
    const lbl = p => esc(String(p.id)) + (p.name && String(p.name) !== String(p.id) ? ' <span style="color:var(--text-dim)">' + esc(p.name) + '</span>' : '');
    h += `<table class="data-tbl"><thead><tr><th>#</th><th>${esc(tr('reorder.col_rule'))}</th><th>${esc(tr('hit.col_hits'))}</th><th>${esc(tr('reorder.col_before'))}</th><th>${esc(tr('hit.col_hits'))}</th><th>${esc(tr('reorder.col_crossed'))}</th></tr></thead><tbody>` +
      ro.moves.map((m, i) => `<tr><td>${i + 1}</td><td>${lbl(m.pol)}</td><td>${m.hits}</td><td>${lbl(m.before)}</td><td>${m.beforeHits}</td><td>${m.crossed}</td></tr>`).join('') + '</tbody></table>';
    if (PARSED.vendor === 'FortiGate') h += `<div style="margin-top:6px"><button class="btn btn-ghost btn-sm" onclick="window._fwReorderScript()">${esc(tr('reorder.script_btn'))}</button></div>`;
    return h;
  }
  window._fwReorderScript = function() {
    if (!_fwHit.res || !PARSED) return;
    const text = buildFortiGateReorderScript(PARSED, analyzeHitReorder(PARSED, _fwHit.res).moves);
    if (!text) return;
    const host = (PARSED.deviceInfo && PARSED.deviceInfo.hostname && PARSED.deviceInfo.hostname !== '-') ? PARSED.deviceInfo.hostname : 'firewall';
    Reporter.download(text, host.replace(/[^\w.\-]/g, '_') + '_policy_reorder.txt', 'text/plain');
  };
  function _fwHitCardHtml() {
    return `<div id="hit-section" style="margin-top:18px;padding:14px 0 0;border-top:1px solid var(--border)">
      <div style="font-size:13px;font-weight:600;margin-bottom:6px">📈 ${esc(_hitKey('title'))}</div>
      <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px;padding:6px 10px;background:var(--bg2);border-radius:4px;border-left:3px solid var(--accent)">${esc(_hitKey('hint'))}</div>
      <textarea id="hit-text" spellcheck="false" aria-label="${esc(_hitKey('title'))}" placeholder="${esc(_hitKey('ph'))}" style="width:100%;height:120px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:4px;padding:6px">${esc(_fwHit.text)}</textarea>
      <div style="display:flex;gap:8px;align-items:center;margin-top:6px;font-size:12px">
        <label style="display:flex;gap:4px;align-items:center">${esc(tr('hit.days_label'))}<input id="hit-days" type="number" min="1" max="3650" value="${_fwHit.days}" style="width:70px"></label>
        <button class="btn btn-ghost btn-sm" onclick="window._fwHitRun()">${esc(tr('hit.run_btn'))}</button>
      </div>
      <div id="hit-result">${_fwHitResultHtml()}</div>
      <div id="reorder-result">${_fwReorderHtml()}</div>
    </div>`;
  }
  window._fwHitRun = function() {
    const ta = document.getElementById('hit-text'), d = document.getElementById('hit-days');
    _fwHit.text = ta ? ta.value : '';
    _fwHit.days = Math.max(1, parseInt(d && d.value, 10) || 90);
    _fwHit.hc = parseRuleHitCounts(_fwHit.text, PARSED.vendor);
    _fwHit.res = _fwHit.hc && _fwHit.hc.format ? analyzeRuleHitCounts(PARSED, _fwHit.hc, { days: _fwHit.days }) : null;
    const box = document.getElementById('hit-result');
    if (box) box.innerHTML = _fwHitResultHtml();
    const ro = document.getElementById('reorder-result');
    if (ro) ro.innerHTML = _fwReorderHtml();
  };
  window._fwHitCsv = function() {
    if (!_fwHit.res) return;
    const rows = _fwHit.res.rows.map(x => [x.id, x.name, x.vdom, x.action, x.hits, x.lastUsed ? new Date(x.lastUsed).toISOString() : '',
      x.kind === 'ok' ? '' : tr(x.kind === 'zero' ? 'hit.kind_zero' : 'hit.kind_stale').replace('{days}', _fwHit.days)]);
    const headers = ['ID', tr('hit.col_name'), 'VDOM', tr('hit.col_action'), tr('hit.col_hits'), tr('hit.col_last'), tr('hit.col_result')];
    const host = (PARSED.deviceInfo && PARSED.deviceInfo.hostname && PARSED.deviceInfo.hostname !== '-') ? PARSED.deviceInfo.hostname : 'firewall';
    Reporter.download(Reporter.toCSV(rows, headers), host.replace(/[^\w.\-]/g, '_') + '_policy_hits.csv', 'text/csv');
  };
  // ── 規則年度清查表（2026-10-14，第二十四輪 JE）：buildRecertRows() 在 audit.js，命中數取自上方卡片的 _fwHit.res ──
  function _fwRecertCardHtml() {
    return `<div id="recert-section" style="margin-top:18px;padding:14px 0 0;border-top:1px solid var(--border)">
      <div style="font-size:13px;font-weight:600;margin-bottom:6px">📋 ${esc(tr('recert.title'))}</div>
      <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px;padding:6px 10px;background:var(--bg2);border-radius:4px;border-left:3px solid var(--accent)">${esc(tr('recert.hint'))}</div>
      <button class="btn btn-ghost btn-sm" onclick="window._fwRecertDownload('csv')">${esc(tr('recert.csv_btn'))}</button>
      <button class="btn btn-ghost btn-sm" onclick="window._fwRecertDownload('md')">${esc(tr('recert.md_btn'))}</button>
      <div style="margin-top:10px;font-size:12px">${esc(tr('recert.import_label'))}
        <input type="file" id="recert-import" accept=".csv,.txt" style="font-size:12px" onchange="window._fwRecertImport(this)"></div>
      <div id="recert-msg" style="font-size:12px;margin-top:6px"></div>
    </div>`;
  }
  // 清查表回填（第二十五輪 LA）：刪除／停用的決定併入規則變更模擬清單；FortiGate 另可下載對應指令
  let _recertReview = null;
  window._fwRecertImport = function(input) {
    const f = input.files && input.files[0]; if (!f || !PARSED) return;
    const rd = new FileReader();
    rd.onload = () => {
      input.value = '';
      const box = $('recert-msg'); if (!box) return;
      // 繁中 Excel 另存「CSV（逗號分隔）」為 Big5：不是合法 UTF-8 時改以 Big5 解碼，否則審查結果欄會變亂碼而整批略過
      const bytes = new Uint8Array(rd.result);
      let text;
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (e) { text = new TextDecoder('big5').decode(bytes); }
      const r = parseRecertDecisions(text, PARSED);
      if (r.error) { _recertReview = null; box.innerHTML = `<div style="color:var(--red)">${esc(tr('recert.import_err_' + r.error))}</div>`; return; }
      let added = 0;
      r.changes.forEach(c => { if (!_whatIf.some(w => w.op === c.op && w.idx === c.idx)) { _whatIf.push(c); added++; } });
      _recertReview = r;
      let h = `<div>${esc(tr('recert.import_done').replace('{added}', added).replace('{del}', r.counts.delete).replace('{dis}', r.counts.disable))}</div>`;
      if (r.unknown.length) h += `<div style="color:var(--orange)">${esc(tr('recert.import_unknown').replace('{list}', r.unknown.slice(0, 20).join(', ') + (r.unknown.length > 20 ? '…' : '')))}</div>`;
      if (r.changes.length) {
        h += `<div style="margin-top:6px"><button class="btn btn-ghost btn-sm" onclick="window.showSection('query')">${esc(tr('recert.import_goto'))}</button>`
          + (PARSED.vendor === 'FortiGate' ? ` <button class="btn btn-ghost btn-sm" onclick="window._fwRecertScript()">${esc(tr('recert.import_script'))}</button>` : '') + '</div>';
      }
      box.innerHTML = h;
    };
    rd.readAsArrayBuffer(f);
  };
  window._fwRecertScript = function() {
    const r = _recertReview; if (!r || !PARSED) return;
    const pick = op => new Set(r.changes.filter(c => c.op === op).map(c => c.idx));
    const res = buildFortiGateCleanupScript(PARSED, { disabled: false, unused: false, shadowed: false, review: { delete: pick('delete'), disable: pick('disable') } });
    if (!res.total) return;
    const host = (PARSED.deviceInfo && PARSED.deviceInfo.hostname && PARSED.deviceInfo.hostname !== '-') ? PARSED.deviceInfo.hostname : 'firewall';
    Reporter.download(res.text, host.replace(/[^\w.\-]/g, '_') + '_recert_changes.txt', 'text/plain');
  };
  window._fwRecertDownload = function(fmt) {
    if (!PARSED) return;
    const rows = buildRecertRows(PARSED, { hit: _fwHit.res, expiryKeywords: _loadExpiryKeywords() });
    const host = (PARSED.deviceInfo && PARSED.deviceInfo.hostname && PARSED.deviceInfo.hostname !== '-') ? PARSED.deviceInfo.hostname : 'firewall';
    const base = host.replace(/[^\w.\-]/g, '_') + '_rule_recert';
    if (fmt === 'md') {
      const md = buildRecertMarkdown(rows, { host, vendor: PARSED.vendor, date: new Date().toISOString().slice(0, 10) });
      Reporter.download(md, base + '.md', 'text/markdown');
    } else {
      const c = buildRecertCsv(rows);
      Reporter.download(Reporter.toCSV(c.rows, c.headers), base + '.csv', 'text/csv');
    }
  };
  window._fwCleanupCopy = _fwCleanupCopy;
  window._fwCleanupDownload = _fwCleanupDownload;
  // ── 開通需求檢查（FortiGate，2026-09-29 新增，第六輪 WI）──────────────────
  window._runAllowCheck = function() {
    const el = $('req-result'); if (!el || !PARSED) return;
    const v = id => (($(id) || {}).value || '').trim();
    const req = { src: v('req-src'), dst: v('req-dst'), proto: v('req-proto') || 'tcp', port: v('req-port'), srcIntf: v('req-srcintf'), dstIntf: v('req-dstintf'), vdom: v('req-vdom') };
    const r = fgCheckRequest(PARSED, req);
    const errKey = { invalid_ip: 'allow.err_ip', no_policy: 'allow.err_ip', ipv4_only: 'allow.err_ipv4', need_vdom: 'allow.err_vdom' };
    if (r.error) { el.innerHTML = `<div style="color:var(--red)">${esc(tr(errKey[r.error] || 'allow.err_ip'))}</div>`; return; }
    const g = x => x ? ' ' + tr('allow.guessed') : '';
    const intfLine = tr('allow.intf_used').replace('{src}', (r.srcIntf || '?') + g(r.guessedSrc && r.srcIntf)).replace('{dst}', (r.dstIntf || '?') + g(r.guessedDst && r.dstIntf));
    const p = r.res.matched;
    let status, color;
    if (r.res.action === 'accept') { status = tr('allow.result_allowed').replace('{id}', p.id).replace('{name}', p.name || ''); color = 'var(--green)'; }
    else if (p) { status = tr('allow.result_blocked').replace('{id}', p.id).replace('{name}', p.name || ''); color = 'var(--red)'; }
    else { status = tr('allow.result_implicit'); color = 'var(--orange)'; }
    let h = `<div style="padding:10px 14px;border-radius:8px;border:1px solid ${color};background:var(--bg2);font-size:13px"><b style="color:${color}">${esc(status)}</b><div style="font-size:12px;color:var(--text-dim);margin-top:4px">${esc(intfLine)}</div></div>`;
    const c = r.cmd;
    if (c && c.error) h += `<div style="color:var(--red);margin-top:8px">${esc(tr(errKey[c.error] || 'allow.err_ip'))}</div>`;
    else if (c) {
      if (c.warnings.includes('intf')) h += `<div style="font-size:12px;color:var(--orange);margin-top:8px">${esc(tr('allow.warn_intf'))}</div>`;
      h += `<div style="font-size:12px;margin-top:8px">${esc(tr('allow.new_objs').replace('{addr}', c.newAddrs).replace('{svc}', c.newSvcs))}</div>
        <textarea id="req-cmd" readonly aria-label="${esc(tr('allow.title'))}" style="width:100%;height:220px;box-sizing:border-box;margin-top:6px;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px">${esc(c.text)}</textarea>
        <div style="display:flex;gap:8px;margin-top:6px"><button class="btn btn-ghost btn-sm" onclick="window._copyTextarea('req-cmd',this)">${esc(tr('cleanup.copy_btn'))}</button></div>`;
    }
    el.innerHTML = h;
  };
  window._copyTextarea = function(id, btn) {
    const ta = document.getElementById(id); if (!ta || !ta.value) return;
    const done = () => { const o = btn.textContent; btn.textContent = tr('cleanup.copied'); setTimeout(() => { btn.textContent = o; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(ta.value).then(done, () => { ta.select(); document.execCommand('copy'); done(); });
    else { ta.select(); document.execCommand('copy'); done(); }
  };
  // 稽核證據行（AA）用的原始設定：每個已載入的上傳欄位一份（檔名＋文字）
  function _fwEvidenceSources() {
    return Object.keys(ST.raw).filter(k => ST.raw[k]).map(k => ({ name: (ST[k] && ST[k].name) || k, text: ST.raw[k] }));
  }
  // 稽核工作底稿（AB）：處置狀態／備註依主機名稱存在 localStorage（個人便利用途；不可用時只在本次工作階段有效）
  const FW_AUDIT_MARKS_LS = 'fw_audit_marks', FW_AUDIT_REVIEWER_LS = 'fw_audit_reviewer';
  let _fwMarksMem = {}, _fwReviewerMem = '';
  function _fwAuditMarks() {
    try { const all = JSON.parse(localStorage.getItem(FW_AUDIT_MARKS_LS) || '{}'); return all[_acceptedRiskHost()] || {}; }
    catch (e) { return _fwMarksMem[_acceptedRiskHost()] || {}; }
  }
  window._fwSetAuditMark = function(id, field, value) {
    let all;
    try { all = JSON.parse(localStorage.getItem(FW_AUDIT_MARKS_LS) || '{}'); } catch (e) { all = _fwMarksMem; }
    const h = _acceptedRiskHost();
    all[h] = all[h] || {};
    all[h][id] = Object.assign({}, all[h][id] || {}, { [field]: value, ts: Date.now() });
    _fwMarksMem = all;
    try { localStorage.setItem(FW_AUDIT_MARKS_LS, JSON.stringify(all)); } catch (e) { /* 不可用時由 _fwMarksMem 維持 */ }
  };
  function _fwAuditReviewer() { try { return localStorage.getItem(FW_AUDIT_REVIEWER_LS) || ''; } catch (e) { return _fwReviewerMem; } }
  window._fwSetAuditReviewer = function(v) { _fwReviewerMem = v; try { localStorage.setItem(FW_AUDIT_REVIEWER_LS, v); } catch (e) { /* 同上 */ } };
  window._fwExportWorkpaper = function() {
    if (!PARSED) return;
    const wp = buildFirewallWorkpaper(PARSED, _fwEvidenceSources(), _fwAuditMarks(), _fwAuditReviewer());
    const hn = ((PARSED.deviceInfo && PARSED.deviceInfo.hostname) || 'firewall').replace(/[^\w.\-]/g, '_');
    Reporter.download(Reporter.toCSV(wp.rows, wp.headers), `fw_audit_workpaper_${hn}.csv`, 'text/csv');
  };
  window.pickFile=pickFile;

  function clearFile(e,v){
    e.stopPropagation(); ST[v]=null; ST.raw[v]='';
    $(inpMap[v]).value=''; $(chipMap[v]).style.display='none'; updBtn();
  }
  window.clearFile=clearFile;

  function handleDrop(e,v){
    e.preventDefault();e.stopPropagation();
    const cardMap={f:'fc',s:'sc',c:'cc',p:'pc',j:'jc',x:'xc',w:'wc',m:'mc',a:'ac',t:'tc',z:'zc',r:'rc',u:'uc',g:'gc',v:'vc',n:'nfc',k:'kc',h:'hc',e:'ec',b:'f5c',o:'ioc',l:'lc'};
    $(cardMap[v]).classList.remove('drag-over');
    const f=e.dataTransfer.files[0]; if(!f)return;
    ST[v]=f; $(nameMap[v]).textContent=`${f.name} (${sz(f.size)})`; $(chipMap[v]).style.display='flex'; updBtn();
  }
  window.handleDrop=handleDrop;

  const FW_SLOT_NAMES={f:'FortiGate',s:'Sophos XG/XGS',c:'Check Point',p:'Palo Alto',j:'Juniper SRX',x:'pfSense/OPNsense',w:'SonicWall',m:'MikroTik RouterOS',a:'Cisco ASA',t:'Cisco Firepower/FTD',z:'Zyxel USG/ATP',r:'EdgeRouter (EdgeOS)',u:'OpenWrt (UCI)',g:'WatchGuard Firebox',v:'VyOS',n:'Linux iptables/nftables',k:'AWS / Azure / GCP / Meraki',h:'H3C SecPath',e:'Netgate TNSR',b:'F5 BIG-IP',o:'Cisco IOS router',l:'Wireless LAN Controller'};
  let AUTO_UNKNOWN=[];
  function setSlotFile(v,f){ ST[v]=f; ST.raw[v]=''; $(nameMap[v]).textContent=`${f.name} (${sz(f.size)})`; $(chipMap[v]).style.display='flex'; }
  function renderAutoMsg(placed){
    const el=$('auto-msg'); if(!el)return;
    let h=placed.length?`<div style="color:var(--green)">✓ ${esc(tr('upload.auto_placed'))}${placed.map(x=>esc(`${FW_SLOT_NAMES[x.v]}${tkParen(x.name)}`)).join(tkSep())}</div>`:'';
    const opts=Object.keys(FW_SLOT_NAMES).map(v=>`<option value="${v}">${esc(FW_SLOT_NAMES[v])}</option>`).join('');
    AUTO_UNKNOWN.forEach((f,i)=>{
      h+=`<div style="color:var(--yellow);margin-top:4px">⚠ ${esc(tr('upload.auto_unknown').replace('{name}',f.name))} <select id="auto-sel-${i}" aria-label="${esc(tr('upload.auto_unknown').replace('{name}',f.name))}">${opts}</select> <button class="btn-sm" onclick="_autoAssign(${i})">${esc(tr('upload.auto_assign'))}</button></div>`;
    });
    el.innerHTML=h;
  }
  async function autoDetectFiles(files){
    const placed=[]; AUTO_UNKNOWN=[];
    for(const f of Array.from(files||[])){
      let text=''; try{ text=await readFile(f); }catch(e){}
      const v=fwSlotForText(text);
      if(v){ setSlotFile(v,f); placed.push({v,name:f.name}); } else AUTO_UNKNOWN.push(f);
    }
    updBtn(); renderAutoMsg(placed);
  }
  window.autoDetectFiles=autoDetectFiles;
  window.handleAutoDrop=function(e){
    e.preventDefault();e.stopPropagation();
    $('autoc').classList.remove('drag-over');
    autoDetectFiles(e.dataTransfer.files);
  };
  window._autoAssign=function(i){
    const f=AUTO_UNKNOWN[i], sel=$(`auto-sel-${i}`); if(!f||!sel)return;
    const v=sel.value; setSlotFile(v,f); AUTO_UNKNOWN.splice(i,1); updBtn();
    renderAutoMsg([{v,name:f.name}]);
  };

  function updBtn(){
    // ST.k（雲端安全群組）原本漏列，只上傳雲端 JSON 時分析按鈕一直停用（2026-10-05 修正）
    const ok=ST.f||ST.s||ST.c||ST.p||ST.j||ST.x||ST.w||ST.m||ST.a||ST.t||ST.z||ST.r||ST.u||ST.g||ST.v||ST.n||ST.k||ST.h||ST.e||ST.b||ST.o||ST.l;
    $('btn-go').disabled=!ok;
    $('analyze-hint').textContent=ok?tr('analyze.selected_prefix')+[ST.f?'FortiGate':'',ST.s?'Sophos':'',ST.c?'CheckPoint':'',ST.p?'PaloAlto':'',ST.j?'Juniper':'',ST.x?'pfSense':'',ST.w?'SonicWall':'',ST.m?'MikroTik':'',ST.a?'Cisco ASA':'',ST.t?'Cisco FTD':'',ST.z?'Zyxel':'',ST.r?'EdgeRouter':'',ST.u?'OpenWrt':'',ST.g?'WatchGuard':'',ST.v?'VyOS':'',ST.n?'Linux netfilter':'',ST.k?'AWS/Azure/Meraki':'',ST.h?'H3C SecPath':'',ST.e?'Netgate TNSR':'',ST.b?'F5 BIG-IP':'',ST.o?'Cisco IOS router':'',ST.l?'Wireless LAN Controller':''].filter(Boolean).join(' + '):tr('analyze.hint_none');
  }
  window.updBtn=updBtn;

  // 統一在此正規化 CRLF：此為所有上傳設定檔文字的唯一讀取入口，供 parseWithYield／parseFortigateWifi／
  // parseFortigateSwitchController／以及其他直接讀取 ST.raw.* 的側路徑共用，避免各處逐行正則因 \r 悄悄漏抓或污染擷取值
  function readFile(f){return new Promise((res,rej)=>{const r=new FileReader();r.onload=e=>res(e.target.result.replace(/\r\n/g,'\n'));r.onerror=()=>rej(new Error(tr('err.read_fail')+': '+f.name));r.readAsText(f,'UTF-8');});}

  // ── 新舊設定檔比對：上傳/廠牌選擇（獨立於 ST/PARSED，避免耦合單一設定分析流程）──
  const FW_VENDOR_META=[
    {key:'fortigate',label:'FortiGate',accept:'.conf,.txt,.cfg,.log'},
    {key:'sophos',label:'Sophos XG/XGS',accept:'.xml,.conf,.txt,.cfg'},
    {key:'checkpoint',label:'Check Point',accept:'.txt,.conf,.C,.W,.fws,.cfg,.json'},
    {key:'paloalto',label:'Palo Alto',accept:'.xml,.txt,.conf,.cfg'},
    {key:'juniper',label:'Juniper SRX',accept:'.conf,.txt,.log,.cfg'},
    {key:'pfsense',label:'pfSense/OPNsense',accept:'.xml,.conf'},
    {key:'sonicwall',label:'SonicWall',accept:'.exp,.xml'},
    {key:'mikrotik',label:'MikroTik RouterOS',accept:'.rsc,.txt,.conf,.backup'},
    {key:'ciscoasa',label:'Cisco ASA',accept:'.txt,.conf,.cfg'},
    {key:'ciscoftd',label:'Cisco Firepower/FTD',accept:'.txt,.conf,.cfg'},
    {key:'zyxel',label:'Zyxel USG/ATP (ZLD)',accept:'.txt,.conf,.cfg'},
    {key:'edgerouter',label:'EdgeRouter (EdgeOS)',accept:'.boot,.txt,.conf,.cfg'},
    {key:'openwrt',label:'OpenWrt (UCI)',accept:'.txt,.conf,.cfg'},
    {key:'watchguard',label:'WatchGuard Firebox',accept:'.xml'},
    {key:'vyos',label:'VyOS',accept:'.boot,.conf,.txt,.cfg'},
    {key:'netfilter',label:'Linux iptables/nftables',accept:'.txt,.conf,.rules,.nft,.v4,.v6'},
    {key:'cloudsg',label:'AWS / Azure / GCP / Meraki',accept:'.json'},
    {key:'h3c',label:'H3C SecPath',accept:'.cfg,.txt,.conf'},
    {key:'tnsr',label:'Netgate TNSR',accept:'.cfg,.txt,.conf'},
    {key:'bigip',label:'F5 BIG-IP',accept:'.conf,.txt,.cfg,.scf'},
    {key:'ciscoios',label:'Cisco IOS router',accept:'.cfg,.txt,.conf'},
  ];
  const FW_DIFF_PARSERS={
    fortigate:t=>FortigateParser.parse(t), sophos:t=>SophosParser.parse(t),
    checkpoint:t=>CheckpointParser.parse(t), paloalto:t=>PaloAltoParser.parse(t),
    juniper:t=>JuniperParser.parse(t), pfsense:t=>PfsenseParser.parse(t),
    sonicwall:t=>SonicWallParser.parse(t), mikrotik:t=>MikrotikParser.parse(t),
    ciscoasa:t=>CiscoASAParser.parse(t), ciscoftd:t=>CiscoFTDParser.parse(t),
    zyxel:t=>ZyxelParser.parse(t), edgerouter:t=>EdgeRouterParser.parse(t),
    openwrt:t=>OpenWrtParser.parse(t), watchguard:t=>WatchGuardParser.parse(t), vyos:t=>VyOSParser.parse(t), netfilter:t=>NetfilterParser.parse(t), cloudsg:t=>CloudSGParser.parse(t), h3c:t=>H3CSecPathParser.parse(t), tnsr:t=>TNSRParser.parse(t), bigip:t=>BigipParser.parse(t), ciscoios:t=>CiscoIOSParser.parse(t),
  };
  // 去識別化結構保持度自檢（2026-10-02，第九輪發想 YD）：config_anonymizer 以隱藏 iframe
  // （?structcheck=1）開啟本頁，postMessage 送來原始檔與去識別化結果，各自判斷廠牌並解析、只回傳數量
  // （不回傳內容）。用 postMessage 而非直接呼叫 iframe 內函式，離線 file:// 開啟時也能運作。
  if(/[?&]structcheck=1(?:&|$)/.test(location.search)&&window.parent!==window){
    window.addEventListener('message',e=>{
      if(e.source!==window.parent||!e.data||e.data.type!=='_naStructCheck')return;
      const len=v=>Array.isArray(v)?v.length:0;
      const results=(e.data.texts||[]).map(t=>{
        try{
          const text=String(t||'').replace(/^\uFEFF/,'').replace(/\r\n/g,'\n');
          const vendor=detectFwVendor(text);
          if(!FW_DIFF_PARSERS[vendor])return {vendor,error:'unknown vendor'};
          const p=FW_DIFF_PARSERS[vendor](text), counts={};
          ['interfaces','policies','addresses','services','routes','nat','vpn','users'].forEach(k=>{counts[k]=len(p[k]);});
          // 第十輪 ZO：另回傳分析結論（健康度分數與等級、命中的稽核項目及數量），比對去識別化是否改變結論
          const h=computeFirewallHealth(p), audit={};
          analyzeCompliance(p).filter(f=>f.value>0).forEach(f=>{audit[f.id]={v:f.value,label:f.check};});
          return {vendor,counts,health:{score:h.score,grade:h.grade},audit};
        }catch(err){return {error:String(err&&err.message||err)};}
      });
      window.parent.postMessage({type:'_naStructResult',id:e.data.id,tool:'firewall',results},'*');
    });
    // 防火牆設定產生器讀回驗證（XN260）：_naFwParse 送來產生的設定，依指定廠牌解析後只回傳
    // FwGenModel.compareReadback() 用到的欄位（介面 IP、物件／服務名稱、規則數、路由目的、NAT 名稱與位址、帳號名稱）
    window.addEventListener('message',e=>{
      if(e.source!==window.parent||!e.data||e.data.type!=='_naFwParse')return;
      const pick=(a,ks)=>(Array.isArray(a)?a:[]).map(x=>{const o={};ks.forEach(k=>{if(x&&x[k]!=null&&typeof x[k]!=='object')o[k]=String(x[k]);});return o;});
      let r;
      try{
        const text=String(e.data.text||'').replace(/^﻿/,'').replace(/\r\n/g,'\n');
        const vendor=FW_DIFF_PARSERS[e.data.vendor]?e.data.vendor:detectFwVendor(text);
        if(!FW_DIFF_PARSERS[vendor])throw new Error('unknown vendor');
        const p=FW_DIFF_PARSERS[vendor](text);
        r={vendor,parsed:{interfaces:pick(p.interfaces,['name','ip','mode']),addresses:pick(p.addresses,['name']),services:pick(p.services,['name']),
          policies:pick(p.policies,['name']),routes:pick(p.routes,['type','dst']),users:pick(p.users,['name']),
          nat:pick(p.nat,['name','mapIp','mappedIp','translated','internal','dst','mapped','translatedAddr','toAddresses'])}};
        // 健檢結論（XN266）：分數、等級與命中的高／中風險項目（只有項目名稱與數量），文字依產生器傳來的語言
        if(e.data.health){
          const keep=_lang; if(['zhTW','en','ja'].includes(e.data.lang))_lang=e.data.lang;
          try{
            const h=computeFirewallHealth(p), rank={high:0,medium:1};
            r.health={score:h.score,grade:h.grade,items:analyzeCompliance(p).filter(f=>f.value>0&&f.risk in rank)
              .sort((a,b)=>rank[a.risk]-rank[b.risk]).slice(0,8).map(f=>({id:f.id,risk:f.risk,v:f.value,label:String(f.check),
              // 命中對象（XN281）：只回種類與名稱（產生的設定裡的物件名稱），產生器依名稱標回表單列
              objs:(f.items||[]).slice(0,30).filter(o=>o&&o.name!=null).map(o=>({kind:String(o.kind||''),name:String(o.name)}))}))};
          }finally{_lang=keep;}
        }
      }catch(err){r={error:String(err&&err.message||err)};}
      window.parent.postMessage({type:'_naFwParseResult',id:e.data.id,...r},'*');
    });
    window.parent.postMessage({type:'_naStructReady'},'*');
  }
  let DIFF_OLD_FILE=null, DIFF_NEW_FILE=null, DIFF_RESULT=null, _diffInited=false;
  // 批次查詢跨版本比對（FE）：最近一次比對成功的新舊解析結果與比對結果快取
  let DIFF_OLD_PARSED=null, DIFF_NEW_PARSED=null, LAST_BATCH_DIFF=null, LAST_BATCH_DIFF_ERRORS=[];
  // 合規基準線 drift 結果快照（2026-09-21 新增），供 CSV 匯出用，獨立於上面設定檔比對的
  // DIFF_RESULT——語意不同（這個比的是合規檢查「結果」不是設定檔本身），比照既有慣例模組級變數
  let COMPLIANCE_DIFF_RESULT=null;
  function initDiffVendorSelect(){
    if(_diffInited)return; _diffInited=true;
    $('diff-vendor').innerHTML=FW_VENDOR_META.map(v=>`<option value="${v.key}">${esc(v.label)}</option>`).join('');
    onDiffVendorChange();
  }
  function onDiffVendorChange(){
    const meta=FW_VENDOR_META.find(v=>v.key===$('diff-vendor').value);
    if(!meta)return;
    $('diff-old-file').accept=meta.accept; $('diff-new-file').accept=meta.accept;
  }
  window.onDiffVendorChange=onDiffVendorChange;
  function _diffUpdateGoBtn(){$('diff-btn-go').disabled=!(DIFF_OLD_FILE&&DIFF_NEW_FILE);}
  function pickDiffFile(which,inp){
    if(!inp.files.length)return;
    const f=inp.files[0];
    if(which==='old')DIFF_OLD_FILE=f;else DIFF_NEW_FILE=f;
    $(`diff-${which}-name`).textContent=`${f.name} (${sz(f.size)})`;
    $(`diff-${which}-chip`).style.display='flex';
    _diffUpdateGoBtn();
  }
  window.pickDiffFile=pickDiffFile;
  function clearDiffFile(e,which){
    e.stopPropagation();
    if(which==='old')DIFF_OLD_FILE=null;else DIFF_NEW_FILE=null;
    $(`diff-${which}-file`).value=''; $(`diff-${which}-chip`).style.display='none';
    _diffUpdateGoBtn();
  }
  window.clearDiffFile=clearDiffFile;
  function handleDiffDrop(e,which){
    e.preventDefault();e.stopPropagation();
    $(`diff-${which}-card`).classList.remove('drag-over');
    const f=e.dataTransfer.files[0]; if(!f)return;
    if(which==='old')DIFF_OLD_FILE=f;else DIFF_NEW_FILE=f;
    $(`diff-${which}-name`).textContent=`${f.name} (${sz(f.size)})`;
    $(`diff-${which}-chip`).style.display='flex';
    _diffUpdateGoBtn();
  }
  window.handleDiffDrop=handleDiffDrop;
  async function runDiffCompare(){
    if(!DIFF_OLD_FILE||!DIFF_NEW_FILE)return;
    const vendor=$('diff-vendor').value;
    $('diff-result').innerHTML=`<div class="nodata">${esc(tr('diff.running'))}</div>`;
    try{
      const [oldText,newText]=await Promise.all([readFile(DIFF_OLD_FILE),readFile(DIFF_NEW_FILE)]);
      const oldParsed=FW_DIFF_PARSERS[vendor](oldText);
      const newParsed=FW_DIFF_PARSERS[vendor](newText);
      const haMode=!!document.getElementById('diff-ha-mode')?.checked;
      DIFF_RESULT=diffConfigs(oldParsed,newParsed,{haMode});
      // 這次變更的安全影響（XN59）：新舊各跑一次稽核，只列有變化的項目
      let impact='';
      try{ impact=buildChangeImpactHtml(FwPortMap.compareAudit(_fwAuditOf(oldParsed),_fwAuditOf(newParsed))); }catch(e){ console.error(e); }
      $('diff-result').innerHTML=impact+buildDiffHtml(DIFF_RESULT);
      DIFF_OLD_PARSED=oldParsed; DIFF_NEW_PARSED=newParsed; LAST_BATCH_DIFF=null;
      $('diff-batch').style.display=''; $('diff-batch-result').innerHTML='';
    }catch(e){
      DIFF_RESULT=null; DIFF_OLD_PARSED=null; DIFF_NEW_PARSED=null; LAST_BATCH_DIFF=null;
      $('diff-batch').style.display='none';
      $('diff-result').innerHTML=`<div class="nodata" style="color:var(--red)">${esc(e.message)}</div>`;
    }
  }
  window.runDiffCompare=runDiffCompare;
  window._runBatchDiff=function(){
    const el=$('diff-batch-result'); if(!el||!DIFF_OLD_PARSED||!DIFF_NEW_PARSED)return;
    const { rows, errors } = parseBatchQueryCSV(($('diff-batch-input')||{}).value||'');
    LAST_BATCH_DIFF=compareBatchQuery(rows, DIFF_OLD_PARSED, DIFF_NEW_PARSED); LAST_BATCH_DIFF_ERRORS=errors;
    el.innerHTML=buildBatchDiffResultHtml(LAST_BATCH_DIFF, errors);
  };

  // Progress
  function setStep(n){for(let i=1;i<=8;i++){const el=$(`ps${i}`);if(!el)continue;const ico=el.querySelector('.pico');if(i<n){el.className='pstep done';ico.textContent='✓';}else if(i===n){el.className='pstep cur';ico.textContent='⏳';}else{el.className='pstep';ico.textContent='○';}}}

  // ── Analyze ──────────────────────────────────────────────────
  async function analyze(){
    hideErr();$('prog-overlay').classList.add('show');$('btn-go').disabled=true;
    try{
      setStep(1);
      // 警告訊息集中收集，最後一次顯示（避免大檔案警告與廠牌不符警告互相覆蓋）
      const warnMsgs=[];
      const totalSize = ['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e','b','o','l'].reduce((s,k)=>s+(ST[k]?.size||0),0);
      if(totalSize > 5*1024*1024) {
        warnMsgs.push(tr('msg.large_file').replace('{size}', (totalSize/1024/1024).toFixed(1)));
      }
      if(ST.f)ST.raw.f=await readFile(ST.f);
      if(ST.s)ST.raw.s=await readFile(ST.s);
      if(ST.c)ST.raw.c=await readFile(ST.c);
      if(ST.p)ST.raw.p=await readFile(ST.p);
      if(ST.j)ST.raw.j=await readFile(ST.j);
      if(ST.x)ST.raw.x=await readFile(ST.x);
      if(ST.w)ST.raw.w=await readFile(ST.w);
      if(ST.m)ST.raw.m=await readFile(ST.m);
      if(ST.a)ST.raw.a=await readFile(ST.a);
      if(ST.t)ST.raw.t=await readFile(ST.t);
      if(ST.z)ST.raw.z=await readFile(ST.z);
      if(ST.r)ST.raw.r=await readFile(ST.r);
      if(ST.u)ST.raw.u=await readFile(ST.u);
      if(ST.g)ST.raw.g=await readFile(ST.g);
      if(ST.v)ST.raw.v=await readFile(ST.v);
      if(ST.n)ST.raw.n=await readFile(ST.n);
      if(ST.k)ST.raw.k=await readFile(ST.k);
      if(ST.h)ST.raw.h=await readFile(ST.h);
      if(ST.e)ST.raw.e=await readFile(ST.e);
      if(ST.b)ST.raw.b=await readFile(ST.b);
      if(ST.o)ST.raw.o=await readFile(ST.o);
      if(ST.l)ST.raw.l=await readFile(ST.l);
      // 上傳廠牌特徵檢查：偵測結果為明確的「其他」已知廠牌時警告（只警告不阻擋，
      // 分析流程照常進行），unknown（未命中任何簽章）維持現狀不提示
      const FW_SLOT_VENDOR={f:'fortigate',s:'sophos',c:'checkpoint',p:'paloalto',j:'juniper',x:'pfsense',w:'sonicwall',m:'mikrotik',a:'ciscoasa',t:'ciscoasa',z:'zyxel',r:'edgerouter',u:'openwrt',g:'watchguard',v:'vyos',n:'netfilter',k:'cloudsg',h:'h3c',e:'tnsr',b:'bigip',o:'ciscoios',l:'wlc'};
      const FW_SLOT_LABEL={f:'FortiGate',s:'Sophos XG/XGS',c:'Check Point',p:'Palo Alto',j:'Juniper SRX',x:'pfSense/OPNsense',w:'SonicWall',m:'MikroTik RouterOS',a:'Cisco ASA',t:'Cisco Firepower/FTD',z:'Zyxel USG/ATP',r:'EdgeRouter (EdgeOS)',u:'OpenWrt (UCI)',g:'WatchGuard Firebox',v:'VyOS',n:'Linux iptables/nftables',k:'AWS / Azure / GCP / Meraki',h:'H3C SecPath',e:'Netgate TNSR',b:'F5 BIG-IP',o:'Cisco IOS router',l:'Wireless LAN Controller'};
      const FW_DETECTED_LABEL={fortigate:'FortiGate',paloalto:'Palo Alto',juniper:'Juniper',checkpoint:'Check Point',pfsense:'pfSense/OPNsense',sonicwall:'SonicWall',mikrotik:'MikroTik RouterOS',ciscoasa:'Cisco ASA/FTD',sophos:'Sophos XG',zyxel:'Zyxel USG/ATP',edgerouter:'EdgeRouter (EdgeOS)',openwrt:'OpenWrt (UCI)',watchguard:'WatchGuard Firebox',vyos:'VyOS',netfilter:'Linux iptables/nftables',cloudsg:'AWS / Azure / Meraki',h3c:'H3C SecPath',tnsr:'Netgate TNSR',bigip:'F5 BIG-IP',ciscoios:'Cisco IOS router',wlc:'Wireless LAN Controller'};
      // 可疑注入字串彩蛋（XN20，payload-sniff.js）：只提示，不影響分析
      if (typeof PayloadSniff !== 'undefined') PayloadSniff.notify(Object.values(ST.raw).join('\n'), _lang, m => showEggToast(m, 7000));
      REPORT_UNKNOWN_SLOTS = []; REPORT_FIRST_SLOT_VENDOR = '';
      ['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e','b','o','l'].forEach(v=>{
        if(!ST.raw[v])return;
        const detected=detectFwVendor(ST.raw[v]);
        if(!REPORT_FIRST_SLOT_VENDOR) REPORT_FIRST_SLOT_VENDOR=FW_SLOT_VENDOR[v];
        if(detected==='unknown') REPORT_UNKNOWN_SLOTS.push(FW_SLOT_VENDOR[v]);
        if(detected!=='unknown'&&detected!==FW_SLOT_VENDOR[v]){
          warnMsgs.push(tr('msg.vendor_mismatch').replace('{slot}',FW_SLOT_LABEL[v]).replace('{detected}',FW_DETECTED_LABEL[detected]||detected));
        }
        // Junos `display set` 扁平格式（"show configuration | display set"，裸 "set ..." 行、
        // 無大括號階層）偵測：JuniperParser 的 parseJunosTree()/tokenizeJunos() 僅支援大括號
        // 階層格式（含單行變體），display set 語法完全不支援，靜默誤判/解析不完整卻無任何
        // 提示；比照上方 vendor_mismatch 慣例，非阻塞警告（解析仍會嘗試進行）
        // display set 格式已於 2026-10-02（YJ）由 JuniperParser 轉回括號格式解析，不再警告
      });
      if(warnMsgs.length){
        $('err-bar').classList.add('show');
        $('err-msg').textContent=warnMsgs.join('　|　');
      }
      await ms(60);
      setStep(2);await ms(30);
      const parsedAll=[];
      // 大檔案 (>1.5MB) 使用 chunked 解析並讓 UI 保持響應
      async function parseWithYield(vendor, text) {
        await ms(0); // yield to browser
        // 統一在此正規化 CRLF，避免各廠牌解析器內上百處逐行正則因 \r 悄悄漏抓或污染擷取值
        text = text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
        const parsers = {
          fortigate:  () => FortigateParser.parse(text),
          sophos:     () => SophosParser.parse(text),
          checkpoint: () => CheckpointParser.parse(text),
          paloalto:   () => PaloAltoParser.parse(text),
          juniper:    () => JuniperParser.parse(text),
          pfsense:    () => PfsenseParser.parse(text),
          sonicwall:  () => SonicWallParser.parse(text),
          mikrotik:   () => MikrotikParser.parse(text),
          ciscoasa:   () => CiscoASAParser.parse(text),
          ciscoftd:   () => CiscoFTDParser.parse(text),
          zyxel:      () => ZyxelParser.parse(text),
          edgerouter: () => EdgeRouterParser.parse(text),
          openwrt:    () => OpenWrtParser.parse(text),
          watchguard: () => WatchGuardParser.parse(text),
          vyos:       () => VyOSParser.parse(text),
          netfilter:  () => NetfilterParser.parse(text),
          cloudsg:    () => CloudSGParser.parse(text),
          h3c:        () => H3CSecPathParser.parse(text),
          tnsr:       () => TNSRParser.parse(text),
          bigip:      () => BigipParser.parse(text),
          ciscoios:   () => CiscoIOSParser.parse(text),
          wlc:        () => WlcParser.parse(text),
        };
        const result = parsers[vendor]();
        await ms(0); // yield after parse
        return result;
      }
      setStep(3);if(ST.raw.f){parsedAll.push(await parseWithYield('fortigate',ST.raw.f));}
      setStep(4);if(ST.raw.s){parsedAll.push(await parseWithYield('sophos',ST.raw.s));}
      setStep(5);if(ST.raw.c){parsedAll.push(await parseWithYield('checkpoint',ST.raw.c));}
      setStep(6);if(ST.raw.p){parsedAll.push(await parseWithYield('paloalto',ST.raw.p));}
      if(ST.raw.j){parsedAll.push(await parseWithYield('juniper',ST.raw.j));}
      if(ST.raw.x){parsedAll.push(await parseWithYield('pfsense',ST.raw.x));}
      if(ST.raw.w){parsedAll.push(await parseWithYield('sonicwall',ST.raw.w));}
      if(ST.raw.m){parsedAll.push(await parseWithYield('mikrotik',ST.raw.m));}
      if(ST.raw.a){parsedAll.push(await parseWithYield('ciscoasa',ST.raw.a));}
      if(ST.raw.t){parsedAll.push(await parseWithYield('ciscoftd',ST.raw.t));}
      if(ST.raw.z){parsedAll.push(await parseWithYield('zyxel',ST.raw.z));}
      if(ST.raw.r){parsedAll.push(await parseWithYield('edgerouter',ST.raw.r));}
      if(ST.raw.u){parsedAll.push(await parseWithYield('openwrt',ST.raw.u));}
      if(ST.raw.g){parsedAll.push(await parseWithYield('watchguard',ST.raw.g));}
      if(ST.raw.v){parsedAll.push(await parseWithYield('vyos',ST.raw.v));}
      if(ST.raw.n){parsedAll.push(await parseWithYield('netfilter',ST.raw.n));}
      if(ST.raw.k){parsedAll.push(await parseWithYield('cloudsg',ST.raw.k));}
      if(ST.raw.h){parsedAll.push(await parseWithYield('h3c',ST.raw.h));}
      if(ST.raw.e){parsedAll.push(await parseWithYield('tnsr',ST.raw.e));}
      if(ST.raw.b){parsedAll.push(await parseWithYield('bigip',ST.raw.b));}
      if(ST.raw.o){parsedAll.push(await parseWithYield('ciscoios',ST.raw.o));}
      if(ST.raw.l){parsedAll.push(await parseWithYield('wlc',ST.raw.l));}
      // Audit/Query 快取：重新解析新檔案時必須清除，否則使用者若先前在舊檔案上
      // 開過 Query 分頁，切換到新檔案後直接按「查詢追蹤結果」CSV 匯出按鈕會拿到
      // 舊檔案的過期查詢結果（唯讀稽核發現的既有 bug）
      LAST_QUERY_TRACE = null;
      LAST_BATCH_RESULTS = null; LAST_TIGHTEN = []; LAST_LOG_HITS = null;
      _whatIf = []; LAST_WHATIF = null;
      // WiFi analysis（2026-08-19 擴大：原僅 FortiGate，對外查證後新增 mikrotik/openwrt/
      // pfsense 三家「自身即為 AP」架構的廠牌，合併各自 vaps 並重新計算共用 summary；
      // sophos/sonicwall 查證後查無語法佐證，維持排除，見下方 WIFI_UNSUPPORTED）
      WIFI_DATA = null;
      {
        const wifiParts = [];
        try { if (ST.raw.f && typeof parseFortigateWifi === 'function') wifiParts.push(parseFortigateWifi(ST.raw.f)); } catch(e) { console.warn('WiFi parse error (fortigate):', e); }
        try { if (ST.raw.m && typeof parseMikrotikWifi === 'function') wifiParts.push(parseMikrotikWifi(ST.raw.m)); } catch(e) { console.warn('WiFi parse error (mikrotik):', e); }
        try { if (ST.raw.u && typeof parseOpenWrtWifi === 'function') wifiParts.push(parseOpenWrtWifi(ST.raw.u)); } catch(e) { console.warn('WiFi parse error (openwrt):', e); }
        try { if (ST.raw.x && typeof parsePfsenseWifi === 'function') wifiParts.push(parsePfsenseWifi(ST.raw.x)); } catch(e) { console.warn('WiFi parse error (pfsense):', e); }
        try { if (ST.raw.l && typeof parseWlcWifi === 'function') wifiParts.push(parseWlcWifi(ST.raw.l)); } catch(e) { console.warn('WiFi parse error (wlc):', e); }
        if (wifiParts.length) {
          const allVaps = wifiParts.flatMap(p => p.vaps);
          const allWtpProfiles = wifiParts.flatMap(p => p.wtpProfiles);
          const allWtps = wifiParts.flatMap(p => p.wtps);
          const allWidsProfiles = wifiParts.flatMap(p => p.widsProfiles);
          const country = wifiParts.map(p => p.summary.country).find(c => c && c !== '-') || '-';
          WIFI_DATA = {
            vaps: allVaps, wtpProfiles: allWtpProfiles, wtps: allWtps, widsProfiles: allWidsProfiles,
            summary: buildWifiSummary(allVaps, allWtpProfiles, allWtps, allWidsProfiles, country),
          };
        }
        // 查證後明確排除的廠牌（非查證不足）：即使 nav-wifi 沒有真實資料，只要上傳了
        // 這些廠牌就仍顯示分頁，讓 wifi.no_data 的專屬警示文字可以被使用者看到，而非
        // 直接隱藏分頁導致使用者以為工具沒問題只是沒設定 WiFi
        const hasUnsupportedWifiUpload = WIFI_UNSUPPORTED.some(slot => ST.raw[slot]);
        const nw = $('nav-wifi');
        if (nw) nw.style.display = (WIFI_DATA && WIFI_DATA.summary.ssidCount > 0) || hasUnsupportedWifiUpload ? '' : 'none';
        const nb = $('nc-wifi');
        if (nb && WIFI_DATA && WIFI_DATA.summary.ssidCount > 0) nb.textContent = WIFI_DATA.summary.ssidCount;
        // Show WiFi export buttons in export view
        ['ec-wifi-ssid','ec-wifi-ap'].forEach(id => {
          const el = $(id);
          if (el) el.style.display = (WIFI_DATA && WIFI_DATA.summary.ssidCount > 0) ? '' : 'none';
        });
      }
      // FortiSwitch (FortiLink managed-switch) analysis (FortiGate only)
      FORTISWITCH_DATA = null;
      if (ST.raw.f && typeof parseFortigateSwitchController === 'function') {
        try {
          FORTISWITCH_DATA = parseFortigateSwitchController(ST.raw.f);
          const fsNav = $('nav-fortiswitch');
          if (fsNav) fsNav.style.display = FORTISWITCH_DATA.summary.switchCount > 0 ? '' : 'none';
          const fsCnt = $('nc-fortiswitch');
          if (fsCnt && FORTISWITCH_DATA.summary.switchCount > 0) fsCnt.textContent = FORTISWITCH_DATA.summary.switchCount;
          showEc('ec-fortiswitch-switches', (FORTISWITCH_DATA.switches?.length||0)>0);
          showEc('ec-fortiswitch-ports', (FORTISWITCH_DATA.ports?.length||0)>0);
          showEc('ec-fortiswitch-mac-policies', (FORTISWITCH_DATA.macPolicies?.length||0)>0);
          showEc('ec-fortiswitch-nac-policies', (FORTISWITCH_DATA.nacPolicies?.length||0)>0);
        } catch(e) { console.warn('FortiSwitch parse error:', e); }
      }
      setStep(7);await ms(20);setStep(8);await ms(60);
      PARSED=parsedAll.length===1?parsedAll[0]:parsedAll.reduce((a,b)=>merge(a,b));
      // WiFi 安全評等併入稽核與健康度（XN73）：gradeVap() 的結果掛在解析結果上，analyzeCompliance() 才讀得到
      if (PARSED) PARSED.wifiVaps = WIFI_DATA ? WIFI_DATA.vaps : [];
      if (window._fwVerRestore) window._fwVerRestore();
      window._PARSED = PARSED; // 供 console 診斷：_PARSED._perVdom.map(v=>({name:v.name,routes:v.routes.length,policies:v.policies.length}))
      $('prog-overlay').classList.remove('show');
      onParsed();
      renderReportBar();
      recordFirewallActivity(PARSED);
      recordFirewallSummary(PARSED);
      checkAnalyzeEggs(PARSED);
      clearTimeout(window._workTimer30); clearTimeout(window._workTimer60);
      window._workTimer30 = setTimeout(()=>showEggToast(tr('egg.work_30min'),5000), 1800000);
      window._workTimer60 = setTimeout(()=>showEggToast(tr('egg.work_60min'),5000), 3600000);
    }catch(err){
      $('prog-overlay').classList.remove('show');$('btn-go').disabled=false;
      showErr(err.message);console.error(err);
    }
  }
  window.analyze=analyze;

  // 跨工具活動時間軸（2026-09-24 新增）：寫入 `_netAnalyzer_activityHistory` rolling-history
  // （持續累積歷史，無 TTL，比照 log_analyzer／switch_config_generator 既有寫入端），
  // 供 network_analyzer hub 合併顯示；多台裝置合併分析時 hostname/vendor 沿用 merge() 串接結果
  // 綜合健檢報告（2026-09-30 新增，第八輪 XA）：寫入 `_netAnalyzer_summaries` rolling-history
  // （持續累積、無 TTL，比照 `_netAnalyzer_activityHistory`），同一工具＋同一名稱只留最新一筆、最多 20 筆，
  // 供 network_analyzer hub 彙整成綜合健檢報告。只存等級、分數、風險數與前三項問題名稱，不存設定原文
  function recordFirewallSummary(p){
    try{
      const h=computeFirewallHealth(p,_fwHealthOpts());
      const RANK={crit:0,warn:1,info:2};
      const act=h.issues.filter(i=>!i.accepted);
      const host=p&&p.deviceInfo&&p.deviceInfo.hostname;
      const entry={tool:'firewall_analyzer',name:(host&&host!=='-')?host:'',vendor:(p&&p.vendor)||null,ts:Date.now(),
        score:h.score,grade:h.grade,n:act.length,crit:act.filter(i=>i.sev==='crit').length,warn:act.filter(i=>i.sev==='warn').length,
        accepted:h.issues.length-act.length,
        top:act.slice().sort((x,y)=>(RANK[x.sev]??3)-(RANK[y.sev]??3)||y.count-x.count).slice(0,3).map(i=>({label:i.label,count:i.count,sev:i.sev}))};
      // 韌體落在已遭利用漏洞範圍（XN63）：入口頁綜合健檢標示，只存數量與 CVE 編號
      const kev=act.find(i=>i.key==='firmware_kev');
      if(kev){entry.kev=kev.count;entry.cves=(kev.cves||[]).slice(0,5);}
      // 行動網路診斷（XN244）：只存高／中／低數量，不存名稱與設定內容
      if(p&&p.wwan&&typeof wwanDiagnose==='function'){const dx=wwanDiagnose(p.wwan);
        if(dx.length)entry.wwan={high:dx.filter(x=>x.sev==='high').length,medium:dx.filter(x=>x.sev==='medium').length,low:dx.filter(x=>x.sev==='low').length};}
      // 情資命中（XN263）：有情資清單時只存放行情資位址的規則數與清單筆數
      if(_fwIntel&&typeof analyzeIntelExposure==='function'){const ie=analyzeIntelExposure(p,_fwIntel);entry.intel={rules:new Set(ie.hits.filter(x=>!x.blocked).map(x=>x.policy)).size,n:_fwIntel.n};}
      // 支援期限（XN188）：依使用者自備清單 fw_eol_list，只存已終止／即將終止的狀態與日期
      if(typeof invEolSummary==='function'){let t='';try{t=localStorage.getItem('fw_eol_list')||'';}catch(e){}
        const eol=invEolSummary(fwEolRow(p),t,new Date());if(eol){entry.eol=eol;
          // 建議汰換型號（XN276）：只存型號名稱，最多 3 個
          try{const rp=window._fwReplLabels&&window._fwReplLabels(p);if(rp){entry.repl=rp.list;entry.replInfo=rp.info;entry.replNeed=rp.n;}}catch(_){}}}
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
  function recordFirewallActivity(p){
    try{
      let _hist=[];
      try{_hist=JSON.parse(localStorage.getItem('_netAnalyzer_activityHistory')||'[]');}catch(e){_hist=[];}
      if(!Array.isArray(_hist))_hist=[];
      const host=p&&p.deviceInfo&&p.deviceInfo.hostname;
      _hist.unshift({tool:'firewall_analyzer',name:(host&&host!=='-')?host:'',vendor:(p&&p.vendor)||null,ts:Date.now()});
      localStorage.setItem('_netAnalyzer_activityHistory',JSON.stringify(_hist.slice(0,5)));
    }catch(e){/* localStorage 滿了或被封鎖時靜默略過，不影響分析主流程 */}
  }

  function merge(a,b){
    return{
      vendor:[a.vendor,b.vendor].filter(Boolean).join(' + '),
      deviceInfo:{vendor:'Both',hostname:[a.deviceInfo.hostname,b.deviceInfo.hostname].filter(x=>x&&x!=='-').join(' / ')||'-',firmware:[a.deviceInfo.firmware,b.deviceInfo.firmware].filter(x=>x&&x!=='-').join(' / ')||'-',model:[a.deviceInfo.model,b.deviceInfo.model].filter(x=>x&&x!=='-').join(' / ')||'-',serial:'-',vdom:[]},
      interfaces:[...a.interfaces,...b.interfaces],policies:[...a.policies,...b.policies],routes:[...a.routes,...b.routes],
      vpn:[...a.vpn,...b.vpn],addresses:[...a.addresses,...b.addresses],services:[...a.services,...b.services],
      schedules:[...a.schedules,...b.schedules],nat:[...a.nat,...b.nat],users:[...a.users,...b.users],
      sdwan:{
        members:[...(a.sdwan?.members||[]),...(b.sdwan?.members||[])],
        healthChecks:[...(a.sdwan?.healthChecks||[]),...(b.sdwan?.healthChecks||[])],
        services:[...(a.sdwan?.services||[]),...(b.sdwan?.services||[])],
        neighbors:[...(a.sdwan?.neighbors||[]),...(b.sdwan?.neighbors||[])],
      },
      ha:(a.ha&&a.ha.enabled)?a.ha:((b.ha&&b.ha.enabled)?b.ha:(a.ha||b.ha||null)),
      dhcp:{
        servers:[...(a.dhcp?.servers||[]),...(b.dhcp?.servers||[])],
        relays:[...(a.dhcp?.relays||[]),...(b.dhcp?.relays||[])],
      },
      dns:{
        servers:[...(a.dns?.servers||[]),...(b.dns?.servers||[])],
        secondaries:[...(a.dns?.secondaries||[]),...(b.dns?.secondaries||[])],
        domain:(a.dns?.domain&&a.dns.domain!=='-')?a.dns.domain:(b.dns?.domain||'-'),
        proxy:!!(a.dns?.proxy||b.dns?.proxy),
        proxyRules:[...(a.dns?.proxyRules||[]),...(b.dns?.proxyRules||[])],
        dnsOverTls:!!(a.dns?.dnsOverTls||b.dns?.dnsOverTls),
        cacheSize:(a.dns?.cacheSize&&a.dns.cacheSize!=='-')?a.dns.cacheSize:(b.dns?.cacheSize||'-'),
        static:[...(a.dns?.static||[]),...(b.dns?.static||[])],
      },
      snmp:{
        enabled:!!(a.snmp?.enabled||b.snmp?.enabled),
        agent:a.snmp?.agent||b.snmp?.agent||{},
        communities:[...(a.snmp?.communities||[]),...(b.snmp?.communities||[])],
        v3users:[...(a.snmp?.v3users||[]),...(b.snmp?.v3users||[])],
        trapServers:[...(a.snmp?.trapServers||[]),...(b.snmp?.trapServers||[])],
      },
      logservers:{
        syslog:[...(a.logservers?.syslog||[]),...(b.logservers?.syslog||[])],
        fortianalyzer:[...(a.logservers?.fortianalyzer||[]),...(b.logservers?.fortianalyzer||[])],
        netflow:[...(a.logservers?.netflow||[]),...(b.logservers?.netflow||[])],
        logForward:[...(a.logservers?.logForward||[]),...(b.logservers?.logForward||[])],
      },
      // 改用 wwanMerge()：先前只合併 profiles 等 4 項，MikroTik 的 lteInterfaces／apnProfiles 在這裡遺失（XN236）
      wwan:wwanMerge(a.wwan,b.wwan),
      webfilterProfiles:[...(a.webfilterProfiles||[]),...(b.webfilterProfiles||[])],
      ipsSensors:[...(a.ipsSensors||[]),...(b.ipsSensors||[])],
    };
  }

  function detectExpiredSchedules(schedules) {
  const map = {};
  const now = Date.now();
  const soon = now + 7 * 86400000;
  (schedules || []).forEach(s => {
    if (s.type !== 'onetime' || s.end === '-') { map[s.name] = 'active'; return; }
    const parseDate = str => {
      const m = /(\d{4})\/(\d{2})\/(\d{2})\s+(\d{2}):(\d{2})/.exec(str || '');
      return m ? new Date(+m[1], +m[2]-1, +m[3], +m[4], +m[5]).getTime() : null;
    };
    const endTs = parseDate(s.end);
    if (!endTs) { map[s.name] = 'active'; return; }
    if (endTs < now) map[s.name] = 'expired';
    else if (endTs < soon) map[s.name] = 'soon';
    else map[s.name] = 'active';
  });
  return map;
}

function showEc(id, cond){ const el=$(id); if(el) el.style.display = cond ? '' : 'none'; }

function onParsed(){
    // 命中數比對結果屬於上一份設定檔，換檔後清除，避免規則 ID 對到不同設定
    _fwHit.text=''; _fwHit.res=null; _fwHit.hc=null;
    const d=PARSED, info=d.deviceInfo;
    // 主機名稱沒有（雲端政策等）時不顯示「— -」（UX73）
    $('tb-title').textContent=info.hostname&&info.hostname!=='-'?`${info.vendor} — ${info.hostname}`:info.vendor;
    // 顯示設備名稱時拿掉 data-i18n，切換語言才不會把標題換回工具名稱；清除時再加回（UX73）
    $('tb-title').removeAttribute('data-i18n');
    $('tb-meta').dataset.fw=info.firmware; $('tb-meta').dataset.ts=String(Date.now()); fwRenderTbMeta();
    $('tb-actions').style.display='flex';
    $('nav-data-group').style.display='block';
    $('nav-tools-group').style.display='block';
    const counts={interfaces:d.interfaces.length,policies:d.policies.length,routes:d.routes.length,vpn:d.vpn.length,nat:d.nat.length,addresses:d.addresses.length,services:d.services.length,schedules:d.schedules.length,users:d.users.length};
    Object.entries(counts).forEach(([k,v])=>{const el=$(`nc-${k}`);if(el)el.textContent=v;});
    // SD-WAN nav: show for all vendors that have SD-WAN configured
    const sdwanNav=$('nav-sdwan');
    if(sdwanNav){
      const hasSdwan=d.sdwan&&d.sdwan.enabled&&(d.sdwan.members.length>0||d.sdwan.services.length>0);
      sdwanNav.style.display=hasSdwan?'':'none';
      if(hasSdwan){const el=$('nc-sdwan');if(el)el.textContent=d.sdwan.services.length||d.sdwan.members.length;}
      showEc('ec-sdwan-members', (d.sdwan?.members?.length||0)>0);
      showEc('ec-sdwan-health', (d.sdwan?.healthChecks?.length||0)>0);
      showEc('ec-sdwan-services', (d.sdwan?.services?.length||0)>0);
      showEc('ec-sdwan-zones', (d.sdwan?.zones?.length||0)>0);
      showEc('ec-sdwan-neighbors', (d.sdwan?.neighbors?.length||0)>0);
    }
    // HA/Cluster nav：只有 5 廠牌（FortiGate/PaloAlto/pfSense/CiscoASA/JuniperSRX）有 ha 欄位，
    // 其餘廠牌 ha 為 undefined，直接隱藏
    const haNav=$('nav-ha');
    if(haNav){
      const hasHa=d.ha&&d.ha.enabled;
      haNav.style.display=hasHa?'':'none';
      if(hasHa){const el=$('nc-ha');if(el)el.textContent='1';}
      showEc('ec-ha', !!hasHa);
    }
    // DHCP nav
    const dhcpNav=$('nav-dhcp');
    if(dhcpNav){
      const hasDhcp=d.dhcp&&(d.dhcp.servers.length>0||d.dhcp.relays.length>0);
      dhcpNav.style.display=hasDhcp?'':'none';
      if(hasDhcp){const el=$('nc-dhcp');if(el)el.textContent=(d.dhcp.servers.length||0)+(d.dhcp.relays.length||0);}
      showEc('ec-dhcp-servers', (d.dhcp?.servers?.length||0)>0);
      showEc('ec-dhcp-relays', (d.dhcp?.relays?.length||0)>0);
    }
    // DNS nav
    const dnsNav=$('nav-dns');
    if(dnsNav){
      const hasDns=d.dns&&(d.dns.servers.length>0||d.dns.static.length>0||d.dns.proxyRules.length>0);
      dnsNav.style.display=hasDns?'':'none';
      if(hasDns){const el=$('nc-dns');if(el)el.textContent=(d.dns.servers.length||0)+(d.dns.static.length||0);}
      showEc('ec-dns-servers', ((d.dns?.servers?.length||0)+(d.dns?.secondaries?.length||0))>0);
      showEc('ec-dns-proxy', (d.dns?.proxyRules?.length||0)>0);
      showEc('ec-dns-static', (d.dns?.static?.length||0)>0);
    }
    // SNMP nav
    const snmpNav=$('nav-snmp');
    if(snmpNav){
      const hasSnmp=d.snmp&&(d.snmp.enabled||d.snmp.communities.length>0||d.snmp.v3users.length>0);
      snmpNav.style.display=hasSnmp?'':'none';
      if(hasSnmp){const el=$('nc-snmp');if(el)el.textContent=(d.snmp.communities.length||0)+(d.snmp.v3users.length||0);}
      showEc('ec-snmp-agent', !!hasSnmp);
      showEc('ec-snmp-communities', (d.snmp?.communities?.length||0)>0);
      showEc('ec-snmp-v3users', (d.snmp?.v3users?.length||0)>0);
      showEc('ec-snmp-traps', (d.snmp?.trapServers?.length||0)>0);
    }
    // Log Server nav
    const logNav=$('nav-log');
    if(logNav){
      const hasLog=d.logservers&&(d.logservers.syslog.length>0||d.logservers.fortianalyzer.length>0||d.logservers.netflow.length>0);
      logNav.style.display=hasLog?'':'none';
      if(hasLog){const el=$('nc-log');if(el)el.textContent=(d.logservers.syslog.length||0)+(d.logservers.fortianalyzer.length||0)+(d.logservers.netflow.length||0);}
      showEc('ec-log-syslog', (d.logservers?.syslog?.length||0)>0);
      showEc('ec-log-fortianalyzer', (d.logservers?.fortianalyzer?.length||0)>0);
      showEc('ec-log-netflow', (d.logservers?.netflow?.length||0)>0);
      showEc('ec-log-forward', (d.logservers?.logForward?.length||0)>0);
    }
    // 行動網路 nav
    const wwanNav=$('nav-wwan');
    if(wwanNav){
      const ww=d.wwan;
      // 有任何行動網路相關設定或介面即顯示
      const hasWwan=wwanHasData(ww)||!!_fwWwanEvents||
        (d.interfaces||[]).some(i=>i.type==='wwan'||i.type==='lte'||i.type==='cellular'||/^(wwan|modem\d?)$/i.test(i.name));
      wwanNav.style.display=hasWwan?'':'none';
      // 與 case 'wwan' 的計數公式（1339行附近）保持一致，先前漏了 has5G 分支，僅有 5G Modem
      // 設定（無 profiles/lteInterfaces/lteModem）時側邊欄徽章會顯示 "0"（2026-09 全功能審查發現）
      if(hasWwan){
        const m5g=ww?.modem5G; const has5G=m5g&&(m5g.modem1||m5g.modem2);
        const el=$('nc-wwan');
        if(el)el.textContent=(ww?.profiles?.length)||(ww?.lteInterfaces?.length)||(ww?.cellular?.length)||(ww?.dataplans?.length)||(has5G?(m5g.modem1?1:0)+(m5g.modem2?1:0):(ww?.lteModem?'1':'0'));
      }
      showEc('ec-wwan-profiles', (ww?.profiles?.length||0)>0);
      showEc('ec-wwan-lte-iface', (ww?.lteInterfaces?.length||0)>0);
      showEc('ec-wwan-apn-profiles', (ww?.apnProfiles?.length||0)>0);
      showEc('ec-wwan-5g-modem', ww?.modem5G!=null);
      showEc('ec-wwan-lte-modem', ww?.lteModem!=null);
      showEc('ec-wwan-cellular', (ww?.cellular?.length||0)>0);
      showEc('ec-wwan-dataplans', (ww?.dataplans?.length||0)>0);
      showEc('ec-wwan-diag', wwanDiagnose(ww).length>0);
    }
    // 無線 AP nav
    const wlanNav=$('nav-wlan');
    if(wlanNav){
      const wl=d.wlan;
      const hasWlan=wl&&(wl.interfaces.length>0||wl.capsmanConfigs.length>0);
      wlanNav.style.display=hasWlan?'':'none';
      if(hasWlan){const el=$('nc-wlan');if(el)el.textContent=wl.interfaces.length||wl.capsmanConfigs.length;}
      showEc('ec-wlan-interfaces', (wl?.interfaces?.length||0)>0);
      showEc('ec-wlan-capsman', (wl?.capsmanConfigs?.length||0)>0);
    }
    // 查詢 nav
    const queryNav = $('nav-query'); if(queryNav) queryNav.style.display='';
    // 稽核 nav
    const auditNav = $('nav-audit');
    if (auditNav) {
      auditNav.style.display = '';
      try {
        // 與 case 'audit' 的 tbl-cnt 共用 _fwAuditCounts()（XN51：原本各算各的，合規連數量 0 的檢查也算進徽章）
        const total = _fwAuditCounts(d).total;
        const nc = $('nc-audit');
        if (nc) { nc.textContent = total; nc.style.color = total > 0 ? 'var(--red)' : 'var(--green)'; }
      } catch(e) { console.warn('audit badge error:', e); }
    }
    // Set converter source
    const srcRaw=ST.raw.f||ST.raw.s||ST.raw.c||ST.raw.p||'';
    $('conv-src').value=srcRaw;
    CONV_SRC_VENDOR=ST.raw.f?'fortigate':ST.raw.s?'sophos':ST.raw.c?'checkpoint':ST.raw.p?'paloalto':ST.raw.j?'juniper':ST.raw.x?'pfsense':ST.raw.w?'sonicwall':ST.raw.m?'mikrotik':ST.raw.a?'ciscoasa':ST.raw.t?'ciscoftd':ST.raw.z?'zyxel':ST.raw.r?'edgerouter':ST.raw.u?'openwrt':ST.raw.g?'watchguard':ST.raw.v?'vyos':ST.raw.n?'netfilter':ST.raw.k?'cloudsg':ST.raw.h?'h3c':ST.raw.e?'tnsr':ST.raw.b?'bigip':ST.raw.o?'ciscoios':ST.raw.l?'wlc':'unknown';
    updateConvButtons();
    buildVdomBar(PARSED);
    buildRefIndex(PARSED);
    // 只上傳無線控制器時沒有防火牆規則，直接開 WiFi 分析頁
    // 分析完先看摘要（XN51）；只上傳無線控制器時沒有防火牆規則，直接開 WiFi 分析頁
    showSection(_onlyWlcUpload()&&WIFI_DATA?'wifi':'summary');
    _applyPendingFwQuery();
    if(_fwWwanEvents&&!_fwPendingQuery)showSection('wwan');
    if(_fwIntel&&!_fwPendingQuery&&!_fwWwanEvents)showSection('audit');
    if(window._fwRenderFwwwBar)window._fwRenderFwwwBar();
    if(window._fwRenderIntelBar)window._fwRenderIntelBar();
    renderNextBar();
  }

  function buildVdomBar(parsed) {
    const bar = $('vdom-bar');
    if (!bar) return;
    const names = parsed?._vdomNames || [];
    if (!parsed?._isMultiVdom || names.length <= 1) { bar.style.display='none'; return; }
    bar.style.display='flex';
    // 2026-09 資安審查修復：VDOM/vsys 名稱來自上傳設定檔原始文字，未跳脫就塞進 innerHTML 與內嵌
    // onclick（HTML 跳脫也擋不住單引號斷開 JS 字串），構成儲存型 XSS；比照同檔 1628 行既有的
    // VDOM 下拉選單正確先例，屬性與文字皆包 esc()，並移除內嵌 onclick 改用事件代理（見下方）
    bar.innerHTML = ['__all__',...names].map(n=>
      `<button class="vdom-btn ${n==='__all__'?'active':''}" data-vdom="${esc(n)}">${n==='__all__'?(parsed?.vendor==='PaloAlto'?tr('conv.all_vsys_btn'):tr('conv.all_vdom_btn')):esc(n)}</button>`
    ).join('') + `<span class="vdom-label">${names.length}${tr('unit.count')} ${parsed?.vendor==="PaloAlto"?"vsys":"VDOM"}</span>`;
    // Also update conv VDOM selector
    buildConvVdomSelector(parsed);
  }
  window.buildVdomBar = buildVdomBar;

  window.setVdom = function(vdom) {
    ACTIVE_VDOM = vdom;
    document.querySelectorAll('.vdom-btn').forEach(b=>b.classList.toggle('active', b.dataset.vdom===vdom));
    if (CURRENT_SECTION) showSection(CURRENT_SECTION);
  };
  // 2026-09 資安審查修復：#vdom-bar 是頁面既有靜態元素，內容由 buildVdomBar() 反覆重繪，掛一次
  // 事件代理即可涵蓋所有未來重繪，取代原本每個按鈕各自內嵌 onclick="setVdom('${n}')" 的寫法
  $('vdom-bar')?.addEventListener('click', e => {
    const btn = e.target.closest('.vdom-btn');
    if (btn) setVdom(btn.dataset.vdom);
  });

  function filterByVdom(data) {
    if (ACTIVE_VDOM === '__all__' || !data.length) return data;
    return data.filter(r => !r._vdom || r._vdom === ACTIVE_VDOM);
  }

  // ── Views ─────────────────────────────────────────────────────
  function showView(v){
    document.querySelectorAll('.nav-item').forEach(el=>el.classList.remove('active'));
    ['view-upload','view-data','view-convert','view-export','view-perms','view-diff'].forEach(id=>{
      const el=$(id); if(el){el.style.display='none';el.classList.remove('show');}
    });
    // Fix: 非資料頁面隱藏 VDOM 選單列
    const bar=$('vdom-bar'); if(bar) bar.style.display='none';
    if(v==='upload'){const vu=$('view-upload');vu.style.display='flex';vu.scrollTop=0;document.querySelector('.nav-item').classList.add('active');}
    else if(v==='convert'){$('view-convert').style.display='flex';$('view-convert').classList.add('show');_fwEnsureConverter().catch(()=>{});}
    else if(v==='export'){$('view-export').style.display='flex';}
    else if(v==='perms'){$('view-perms').style.display='flex';renderPermissions();}
    else if(v==='diff'){$('view-diff').style.display='flex';initDiffVendorSelect();}
  }
  window.showView=showView;

  // 型號上限：設定檔讀不到型號（或型號不在資料中）時讓使用者選（UX37）。選了寫入 PARSED.deviceInfo.model 並標 modelPicked，
  // HTML 報告與轉換精靈一併沿用；重新分析即重置
  function _fwLimitModels(kind) {
    const L = window.FwModelLimits || {};
    if (kind === 'pa') return Object.keys(((window.PA_MAX_VALUES || {}).models) || {});
    if (kind === 'jn') return (L.JUNOS_LIMITS || []).flatMap(g => g.models);
    return Object.keys(L.CISCO_FW_LIMITS || {}).filter(k => kind === 'ftd' ? L.CISCO_FW_LIMITS[k].ftd : L.CISCO_FW_LIMITS[k].asa);
  }
  function _fwLimitPickHtml(kind) {
    const cur = (PARSED.deviceInfo || {}).model;
    return `<div id="fw-limit-pick" style="margin-bottom:24px;font-size:12px"><div style="font-size:13px;font-weight:600;color:var(--teal);margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid var(--border)">${esc(tr('ml.title'))}</div>`
      + `<label>${esc(tr('vl.pick').replace('{model}', cur && cur !== '-' ? cur : '-'))} <select data-fw-limit-pick="${esc(kind)}"><option value="">${esc(tr('vl.pick_none'))}</option>`
      + _fwLimitModels(kind).slice().sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).map(m => `<option value="${esc(m)}">${esc(m)}</option>`).join('') + '</select></label></div>';
  }
  // 使用者選的型號：註明並保留選單可改選（RV9：原本選完選單消失、無法更正）
  function _fwLimitPickedNote(kind) {
    if (!(PARSED.deviceInfo || {}).modelPicked) return '';
    const cur = PARSED.deviceInfo.model;
    return `<div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">${esc(tr('vl.picked').replace('{model}', cur))} <select data-fw-limit-pick="${esc(kind)}" aria-label="${esc(tr('ml.title'))}">`
      + _fwLimitModels(kind).slice().sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).map(m => `<option value="${esc(m)}"${m === cur ? ' selected' : ''}>${esc(m)}</option>`).join('') + '</select></div>';
  }
  // 實體接線示意圖下載（XN190）：預設遮蔽位址
  document.addEventListener('click', e => {
    const b = e.target && e.target.closest ? e.target.closest('[data-fw-panel-dl]') : null;
    if (!b || !PARSED || !window.FwPanel) return;
    const m = document.getElementById('fw-panel-mask');
    const svg = window.FwPanel.panelDownloadSvg(PARSED, !m || m.checked);
    const host = String((PARSED.deviceInfo && PARSED.deviceInfo.hostname) || 'firewall');
    if (svg) Reporter.download(svg, host.replace(/[^\w.\-]/g, '_') + '_panel.svg', 'image/svg+xml');
  });
  document.addEventListener('change', e => {
    const sel = e.target && e.target.closest ? e.target.closest('select[data-fw-limit-pick]') : null;
    if (!sel || !PARSED) return;
    const v = sel.value;
    if (!v || !_fwLimitModels(sel.getAttribute('data-fw-limit-pick')).includes(v)) return;
    PARSED.deviceInfo = PARSED.deviceInfo || {};
    PARSED.deviceInfo.model = v; PARSED.deviceInfo.modelPicked = true;
    showSection('audit');
    // 選完捲到結果卡片（RV9）
    const card = document.getElementById('cisco-limit-card') || document.getElementById('vendor-limit-card');
    if (card) card.scrollIntoView({ block: 'nearest' });
  });
  function showSection(section,keepFilter){
    if(!PARSED)return;
    // 切換語言重繪同一頁時保留搜尋字與篩選（UX81）；切到其他頁仍清空
    const keep=keepFilter===true&&section===CURRENT_SECTION
      ?{q:window._searchQ||'',inp:$('search-inp').value,af:$('filter-action').value,tf:$('filter-type').value}:null;
    CURRENT_SECTION=section;
    document.querySelectorAll('.nav-item').forEach(el=>el.classList.toggle('active',el.getAttribute('onclick')===`showSection('${section}')`));
    ['view-upload','view-convert','view-export','view-perms','view-diff'].forEach(id=>{const el=$(id);if(el){el.style.display='none';el.classList.remove('show');}});
    $('view-data').style.display='flex';$('view-data').classList.add('show');
    $('search-inp').value='';window._searchQ='';
    $('filter-action').style.display='none';$('filter-type').style.display='none';
    // Fix: WiFi section 不套用 VDOM 篩選，隱藏 VDOM bar；其他 section 依需要顯示
    const bar = $('vdom-bar');
    // sdwan/log 兩個分頁的渲染邏輯其實有對子表格呼叫 filterByVdom()（members/healthChecks/
    // services、syslog/fortianalyzer/netflow/logForward），若把 VDOM 篩選列隱藏，使用者會在
    // 不知情的情況下看到被篩選過的資料、也無法切換回「全部」，先前把這兩頁跟真正不套用篩選的
    // dns/snmp/audit/query 混在同一份白名單裡是不一致的（2026-09 全功能審查發現）
    const noVdomBar = section === 'dns' || section === 'snmp' || section === 'audit' || section === 'query';
    if (bar) bar.style.display = noVdomBar ? 'none' : (PARSED?._isMultiVdom && (PARSED?._vdomNames||[]).length > 1 ? 'flex' : 'none');
    renderSection(section);
    if(keep&&(keep.q||keep.af||keep.tf)){
      $('search-inp').value=keep.inp;window._searchQ=keep.q;
      $('filter-action').value=keep.af;$('filter-type').value=keep.tf;
      applyFilters();
    }
  }
  window.showSection=showSection;
  window.renderSection=renderSection;   // R10 B1：BGP／Zone 檢視切換鈕的內嵌 onclick 直接呼叫
  // 行動網路診斷的對象連結（UX60）：捲到下方表格中名稱相同的列並短暫標亮；lte-modem 對應 LTE Modem 設定表
  function _wwanJump(name){
    const rows=name==='lte-modem'?[...document.querySelectorAll('#tbl-wrap table[data-wwan-lte] tbody tr')]
      :[...document.querySelectorAll('#tbl-wrap table:not([data-wwan-dx]) tbody tr')].filter(tr=>[...tr.cells].slice(0,2).some(td=>td.textContent.trim()===name));
    const tr=rows[0]; if(!tr)return;
    tr.style.display='';
    tr.scrollIntoView({block:'center',behavior:'smooth'});
    tr.classList.remove('wwan-flash'); void tr.offsetWidth; tr.classList.add('wwan-flash');
  }
  window._wwanJump=_wwanJump;
  $('tbl-wrap').addEventListener('click',e=>{const t=e.target.closest&&e.target.closest('[data-wwan-jump]');if(t)_wwanJump(t.dataset.wwanJump);});
  $('tbl-wrap').addEventListener('click',e=>{if(e.target.closest&&e.target.closest('[data-fw-repl]'))window._fwOpenReplace();});
  // 情資命中送到防火牆設定產生器（XN324）：沿用 _netAnalyzer_fwBlockDraft，新分頁被擋下時立刻清掉
  $('tbl-wrap').addEventListener('click',e=>{
    if(!(e.target.closest&&e.target.closest('[data-fwi-fwgen]')))return;
    const items=fwIntelFwgenItems(FW_INTEL_LAST,FW_INTEL_DRAFT_MAX);
    if(!items.length){alert(tr('fwi.to_fwgen_none'));return;}
    try{localStorage.setItem('_netAnalyzer_fwBlockDraft',JSON.stringify({ts:Date.now(),from:'fw',items,host:String(((PARSED||{}).deviceInfo||{}).hostname||''),target:CONV_SRC_VENDOR||''}));}catch(_){return;}
    const w=window.open('firewall-config-generator.html','_blank');
    if(!w){try{localStorage.removeItem('_netAnalyzer_fwBlockDraft');}catch(_){}}
  });   // 支援期限 → 汰換建議（XN276）
  // 修正指令草稿複製（XN242）：複製同一個 details 內 <pre> 的文字；不支援 Clipboard API 時以暫存 textarea 複製
  $('tbl-wrap').addEventListener('click',e=>{
    const b=e.target.closest&&e.target.closest('[data-wwan-copy]'); if(!b)return;
    const pre=b.parentNode.querySelector('pre'); if(!pre)return;
    const txt=pre.textContent, done=()=>{b.textContent=tr('wwan.fix_copied');setTimeout(()=>{b.textContent=tr('wwan.fix_copy');},1500);};
    const fallback=()=>{const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();try{document.execCommand('copy');}catch(_){}ta.remove();done();};
    if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(txt).then(done,fallback);else fallback();
  });
  // 修正草稿展開／收起與複製全部（UX61）
  const _wwanFixSet=(tg,open)=>{const row=tg.closest('tr').nextElementSibling;if(!row||!row.classList.contains('wwan-fix-row'))return;row.hidden=!open;tg.setAttribute('aria-expanded',String(open));tg.textContent=(open?'▾ ':'▸ ')+tr('wwan.fix_snippet');};
  $('tbl-wrap').addEventListener('click',e=>{
    const t=e.target.closest&&e.target.closest('[data-wwan-fix-toggle],[data-wwan-fix-all],[data-wwan-copy-all]'); if(!t)return;
    if(t.hasAttribute('data-wwan-fix-toggle')){_wwanFixSet(t,t.getAttribute('aria-expanded')!=='true');return;}
    const tgs=[...document.querySelectorAll('#tbl-wrap [data-wwan-fix-toggle]')];
    if(t.hasAttribute('data-wwan-fix-all')){const open=tgs.some(g=>g.getAttribute('aria-expanded')!=='true');tgs.forEach(g=>_wwanFixSet(g,open));t.textContent=tr(open?'wwan.fix_all_close':'wwan.fix_all_open');return;}
    const txt=wwanJoinDrafts([...document.querySelectorAll('#tbl-wrap .wwan-fix pre')].map(p=>p.textContent));
    const done=()=>{t.textContent=tr('wwan.fix_copied');setTimeout(()=>{t.textContent=tr('wwan.fix_copy_all');},1500);};
    const fallback=()=>{const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();try{document.execCommand('copy');}catch(_){}ta.remove();done();};
    if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(txt).then(done,fallback);else fallback();
  });
  $('tbl-wrap').addEventListener('keydown',e=>{if(e.key!=='Enter'&&e.key!==' ')return;const t=e.target.closest&&e.target.closest('[data-wwan-jump]');if(t){e.preventDefault();_wwanJump(t.dataset.wwanJump);}});
  window._triggerLangRefresh=function(){
    // 雲端解析器產生的說明依介面語言重組（UX72），要在重繪前
    if(PARSED && typeof CloudSGParser!=='undefined') CloudSGParser.localize(PARSED);
    // 只在分析結果頁重繪目前 section；轉換／匯出／權限／比對頁切換語言時不跳回結果頁（UX80）
    const vd=$('view-data');
    if(CURRENT_SECTION && PARSED && vd && vd.style.display!=='none') showSection(CURRENT_SECTION,true);
    renderReportBar();
    if(window._fwRenderFwwwBar)window._fwRenderFwwwBar();
    // perms view 也重繪（若已開啟）
    if(PARSED && document.getElementById('view-perms') && document.getElementById('view-perms').style.display!=='none') renderPermissions();
    // 新舊設定比對結果為靜態 innerHTML，非 data-i18n 屬性可自動翻譯，語言切換時需手動重繪
    if(DIFF_RESULT && document.getElementById('view-diff') && document.getElementById('view-diff').style.display!=='none') $('diff-result').innerHTML=buildDiffHtml(DIFF_RESULT);
    if(LAST_BATCH_DIFF && $('diff-batch-result')) $('diff-batch-result').innerHTML=buildBatchDiffResultHtml(LAST_BATCH_DIFF, LAST_BATCH_DIFF_ERRORS);
    // 羊駝 tooltip 跟語言走
    var ac=document.getElementById('alpaca-corner'); if(ac) ac.setAttribute('title', tr('egg.alpaca_title'));
  };

  // analyzeNAT()（重複 extIP／port 衝突）／analyzeOrphanNAT()（孤兒 NAT 物件）已於
  // 2026-09-01 搬到 firewall-analyzer-audit.js（比照該檔案「無 DOM 依賴函式歸到 audit.js」
  // 既有慣例，audit.js 載入順序在 app.js 之前，此處直接呼叫其全域宣告的版本）。

  // ── Section renderer ──────────────────────────────────────────
  const SEC_LABELS={summary:()=>tr('nav.summary'),interfaces:()=>tr('sec.interfaces'),policies:()=>tr('sec.policies'),routes:()=>tr('sec.routes'),vpn:()=>tr('sec.vpn'),nat:()=>tr('sec.nat'),addresses:()=>tr('sec.addresses'),services:()=>tr('sec.services'),schedules:()=>tr('sec.schedules'),users:()=>tr('sec.users'),audit:()=>tr('nav.audit'),query:()=>tr('nav.query'),fortiswitch:()=>tr('nav.fortiswitch')};

  function renderSection(sec){
    // 這幾頁是直接把標題／說明／多個區塊寫進 #tbl-wrap，本身沒有左右內距（原本貼齊左邊界）；
    // 其他頁面各自已有內距或是單一表格，維持原樣
    $('tbl-wrap').style.padding=['summary','snmp','log','audit','query','sdwan','ha','dhcp','dns','wwan','wlan'].includes(sec)?'12px 18px':'';
    // 摘要頁沒有表格，搜尋列與匯出 CSV 不適用（XN51）
    const _tbar=document.querySelector('#view-data .tbar'); if(_tbar) _tbar.style.display=sec==='summary'?'none':'';
    // 表格頁尾（筆數）在摘要頁也用不到，原本留下一條空白列（UX41）
    const _tfoot=document.querySelector('#view-data .tbl-foot'); if(_tfoot) _tfoot.style.display=sec==='summary'?'none':'';
    $('tbl-section-label').textContent=(typeof SEC_LABELS[sec]==='function'?SEC_LABELS[sec]():SEC_LABELS[sec])||sec;
    // 自訂多表格分頁（行動網路、無線等）不經 renderTable()，先清掉上一頁的表格狀態，搜尋改走 _filterHtmlRows()（UX60）
    _renderState=null;
    $('tbl-wrap').removeAttribute('data-hide-cols');
    const d=PARSED;
    let data,sumCards,thead,rowFn,_extraHtml='';
    switch(sec){
      case 'interfaces':
        data=d.interfaces;
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)'},{l:'WAN',v:data.filter(x=>x.role==='WAN').length,c:'var(--red)'},{l:'LAN',v:data.filter(x=>x.role==='LAN').length,c:'var(--green)'},{l:'DMZ',v:data.filter(x=>x.role==='DMZ').length,c:'var(--yellow)'},{l:tr('sl.vpn'),v:data.filter(x=>x.role==='VPN'||x.type==='tunnel').length,c:'var(--purple)'},{l:'VLAN',v:data.filter(x=>x.type==='vlan').length,c:'var(--orange)'}]);
        thead=`<tr><th>${tr('col.name')}</th><th>${tr('col.alias')}</th><th>${tr('col.ip')}</th><th>${tr('col.mask')}</th><th>${tr('col.secondaryIp')}</th><th>${tr('col.ipv6')}</th><th>${tr('col.type')}</th><th>VLAN</th><th>${tip('tip.vdom','VDOM/Zone')}</th><th>${tr('col.role')}</th><th>${tip('tip.mtu','MTU')}</th><th>${tr('col.speed')}</th><th>${tr('col.mode')}</th><th>${tip('tip.status',tr('col.status'))}</th><th>${tip('tip.allowaccess',tr('col.allowaccess'))}</th><th>${tr('col.desc')}</th></tr>`;
        rowFn=r=>`<tr><td class="mono" style="color:var(--accent)">${esc(r.name)}</td><td style="color:#94a3b8;font-size:11px">${esc(r.alias)}</td><td class="mono">${esc(r.ip)}</td><td class="mono" style="color:var(--text-dim)">${esc(r.mask)}</td><td class="mono" style="color:var(--text-dim)">${esc((r.secondaryIps&&r.secondaryIps.length)?r.secondaryIps.map(s=>s.ip+(s.mask&&s.mask!=='-'?'/'+s.mask:'')).join(', '):'-')}</td><td class="mono" style="color:var(--text-dim)">${esc(r.ip6||'-')}</td><td>${pType(r.type)}</td><td class="mono" style="color:var(--text-dim)">${esc(r.vlanId)}</td><td style="color:var(--text-dim)">${esc(r.vdom)}${r.zone?' / '+esc(r.zone):''}</td><td>${pRole(r.role)}</td><td class="mono" style="color:var(--text-dim)">${esc(r.mtu)}</td><td style="color:var(--text-dim)">${esc(r.speed)}</td><td style="color:var(--text-dim)">${esc(r.mode)}</td><td>${r.status==='down'||r.status==='Disable'?pill('DOWN','p-deny'):pill('UP','p-allow')}</td><td style="font-size:11px;color:var(--text-dim)">${esc(r.allowaccess)}</td><td style="color:var(--text-dim)">${esc(r.desc)}</td></tr>`;
        break;
      case 'policies':
        data=d.policies;$('filter-action').style.display='';
        const _shadowMap = buildShadowMap(data, d.addresses);
        // Reverse map: shadowedRuleId → earlyRuleId (first match wins)
        const _reverseShadow = {};
        Object.entries(_shadowMap).forEach(([earlyId, sids]) => sids.forEach(sid => { if(!_reverseShadow[sid]) _reverseShadow[sid]=earlyId; }));
        const _activeCount = data.filter(p => p.status !== 'disable').length;
        // 評估順序需依「完整規則清單」(data，本次 renderSection('policies') 呼叫時的全量資料)
        // 預先算好、依 id 查表，而非用單一遞增變數——rowFn 之後會被 applyFilters()/_sortBy()/
        // _applyColFilter() 在不重新進入這個 case 的情況下重複呼叫，若沿用同一個遞增變數，
        // 每次篩選/排序後的子集合都會接著先前的計數繼續累加，而非重新從 1 開始（2026-09 全功能審查發現）
        const _evalOrderMap = new Map();
        { let _eo = 0; data.forEach(p => { if (p.status !== 'disable') { _eo++; _evalOrderMap.set(p.id, _eo); } }); }
        const _schedMap = detectExpiredSchedules(d.schedules);
        // IPv4／IPv6 拆欄只在有差異時才顯示（UX73）：全部規則都沒有 IPv6 時隱藏 IPv6 欄，IPv4 欄與位址欄完全相同時隱藏 IPv4 欄；
        // 以 CSS 隱藏不改欄位順序，欄位篩選索引與 CSV 不受影響
        $('tbl-wrap').dataset.hideCols = fwPolicyHideCols(data);
        sumCards=sumC([{l:tip('tip.policy',tr('sl.total')),v:data.length,c:'var(--accent)',sf:{t:'clear'}},{l:tr('sl.allow'),v:data.filter(x=>x.action==='accept').length,c:'var(--green)',sf:{t:'action',v:'accept'}},{l:tr('sl.deny'),v:data.filter(x=>x.action!=='accept').length,c:'var(--red)',sf:{t:'action',v:'deny'}},{l:tip('tip.nat',tr('sl.nat_on')),v:data.filter(x=>x.nat==='enable').length,c:'var(--yellow)'},{l:tip('tip.status',tr('sl.disabled')),v:data.filter(x=>x.status==='disable').length,c:'var(--text-dim)'},{l:tr('sl.utm'),v:data.filter(x=>x.utm&&(x.utm.av!=='-'||x.utm.ips!=='-'||x.utm.webfilter!=='-')).length,c:'var(--purple)'}]);
        thead=`<tr><th>${tip('tip.eval_order',tr('col.eval_order'))}</th><th>ID</th><th>${tr('col.name')}</th><th>${tr('col.src_intf')}</th><th>${tr('col.dst_intf')}</th><th>${tip('tip.srcaddr',tr('col.src_addr'))}</th><th>${tr('policy.src_addr_v4')}</th><th>${tr('policy.src_addr_v6')}</th><th>${tip('tip.dstaddr',tr('col.dst_addr'))}</th><th>${tr('policy.dst_addr_v4')}</th><th>${tr('policy.dst_addr_v6')}</th><th>${tr('col.service')}</th><th>${tip('tip.schedule',tr('col.schedule'))}</th><th>${tip('tip.action',tr('col.action'))}</th><th>${tip('tip.nat','NAT')}</th><th>${tr('col.user')}</th><th>AV</th><th>Web</th><th>IPS</th><th>App-ID</th><th>${tip('tip.logtraffic',tr('col.log'))}</th><th>${tip('tip.status',tr('col.status'))}</th><th>${tip('tip.shadowed_count',tr('col.shadow_count'))}</th><th>${tr('col.desc')}</th></tr>`;
        rowFn = r => {
          // addr cell: all named addresses are clickable
          const addrCell = addrStr => {
            if (!addrStr || addrStr === '-') return '<td class="mono" style="color:var(--text-dim)">-</td>';
            const parts = addrStr.split(/,\s*/).map(raw => {
              const n = raw.trim();
              if (!n || n === 'all' || n === 'any') return `<span style="color:var(--text-dim)">${esc(n)}</span>`;
              const enc = btoa(unescape(encodeURIComponent(n)));
              return `<span class="clickable-cell" onclick="_showAddr('${enc}')" title="${tr('addr.click_hint')}">${esc(n)}</span>`;
            });
            return `<td class="mono">${parts.join(', ')}</td>`;
          };
          // 評估順序（僅啟用規則）：依 id 查預先算好的表，篩選/排序後重繪不會累加錯誤
          const evalOrderDisplay = r.status === 'disable' ? '-' : String(_evalOrderMap.get(r.id) ?? '-');
          // NAT cell
          const natTd = r.nat === 'enable'
            ? `<td><span class="nat-badge pill p-warn" onclick="showNatById(${JSON.stringify(r.id).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})" title="${tr('nat.view_tip')}">🔀 NAT</span></td>`
            : '<td>-</td>';
          // 遮蔽規則數
          const shadowedCount = _shadowMap[r.id] ? _shadowMap[r.id].length : 0;
          const shadowedDisplay = shadowedCount > 0
            ? `<td style="color:var(--red);font-weight:600"><span data-tip="${tr('shadow.tip_prefix')}${tkColon()}${_shadowMap[r.id].join(', ')}">${shadowedCount}${tr('unit.rules')}<sup style="font-size:8px;opacity:.45;margin-left:2px;cursor:help">ⓘ</sup></span></td>`
            : '<td style="color:var(--text-dim)">-</td>';
          return `<tr>
            <td class="mono" style="color:var(--text-dim);text-align:center">${evalOrderDisplay}</td>
            <td class="mono" style="color:var(--accent)">${esc(r.id)}</td>
            <td style="font-weight:500">${esc(r.name)}${_fwLogBadge(r)}${_reverseShadow[r.id]?`<span class="pill p-deny" style="font-size:9px;padding:1px 5px;margin-left:5px;cursor:help" title="${tr('policy.shadow_by').replace('{0}',_reverseShadow[r.id])}">&#x1F534; ${tr('policy.shadowed')}</span>`:''}</td>
            <td class="mono" style="color:var(--text-dim)">${esc(r.srcIntf)}</td>
            <td class="mono" style="color:var(--text-dim)">${esc(r.dstIntf)}</td>
            ${addrCell(r.srcAddr)}
            <td class="mono" style="color:#059669;font-size:11px">${esc(r.srcAddr4)}</td>
            <td class="mono" style="color:#0284c7;font-size:11px">${esc(r.srcAddr6)}</td>
            ${addrCell(r.dstAddr)}
            <td class="mono" style="color:#059669;font-size:11px">${esc(r.dstAddr4)}</td>
            <td class="mono" style="color:#0284c7;font-size:11px">${esc(r.dstAddr6)}</td>
            <td>${esc(r.service)}</td>
            <td>${(()=>{const sc=r.schedule;if(!sc||sc==='-'||sc==='always')return`<span style="color:var(--text-dim)">${esc(sc||'-')}</span>`;const st=_schedMap[sc];if(st==='expired')return`<span class="badge badge-deny">${esc(sc)} ${tr('sched.expired')}</span>`;if(st==='soon')return`<span class="badge badge-warn">${esc(sc)} ${tr('sched.soon')}</span>`;return`<span class="badge badge-info">${esc(sc)}</span>`;})()}</td>
            <td>${pAction(r.action)}</td>
            ${natTd}
            <td style="color:var(--text-dim);font-size:11px">${esc(r.users !== '-' ? r.users : r.groups !== '-' ? r.groups : '-')}</td>
            <td>${r.utm && r.utm.av  !== '-' ? pill('AV', 'p-purple') : '-'}</td>
            <td>${(()=>{ const n=r.utm&&r.utm.webfilter!=='-'?r.utm.webfilter:''; if(!n)return '-';
              return d.webfilterProfiles ? `<span class="clickable-cell pill p-purple" onclick="showWebfilterDetail(${JSON.stringify(n).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})" title="${tr('wf.click_tip')}">Web</span>` : pill('Web','p-purple'); })()}</td>
            <td>${(()=>{ const n=r.utm&&r.utm.ips!=='-'?r.utm.ips:''; if(!n)return '-';
              return d.ipsSensors ? `<span class="clickable-cell pill p-orange" onclick="showIpsDetail(${JSON.stringify(n).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})" title="${tr('ips.click_tip')}">IPS</span>` : pill('IPS','p-orange'); })()}</td>
            <td style="font-size:11px;max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:${r.app&&r.app!=='any'?'var(--purple)':'var(--text-dim)'}" title="${esc(r.app||'')}">${r.app&&r.app!=='any'?esc(r.app.length>35?r.app.slice(0,35)+'…':r.app):'-'}</td>
            <td style="color:var(--text-dim)">${esc(r.logtraffic)}</td>
            <td>${r.status === 'disable' ? pill(tr('wwan.pill_disable'),'p-deny') : pill(tr('wwan.pill_enable'),'p-allow')}</td>
            ${shadowedDisplay}
            <td style="color:var(--text-dim);font-size:11px">${esc(r.comments)}</td>
          </tr>`;
        };
                break;
      case 'routes':
        data=d.routes;
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)'},{l:tr('sl.static'),v:data.filter(x=>x.type==='static').length,c:'var(--green)'},{l:'STATIC6',v:data.filter(x=>x.type==='static6').length,c:'var(--info)'},{l:'Policy',v:data.filter(x=>x.type==='policy').length,c:'var(--yellow)'},{l:'OSPF',v:data.filter(x=>x.type==='ospf').length,c:'var(--purple)'},{l:'BGP',v:data.filter(x=>x.type==='bgp').length,c:'var(--orange)'},{l:'RIP',v:data.filter(x=>x.type==='rip').length,c:'var(--text-dim)'}]);
        thead=`<tr><th>${tr('col.type')}</th><th>ID</th><th>${tr('col.dst_net')}</th><th>${tr('col.gateway')}</th><th>${tr('col.if_name')}</th><th>${tr('col.admin_dist')}</th><th>${tr('col.priority')}</th><th>${tr('col.status')}</th><th>${tr('col.blackhole')}</th><th>${tr('col.proto_detail')}</th><th>${tr('col.desc')}</th></tr>`;
        rowFn=r=>`<tr><td>${pRouteType(r.type)}</td><td class="mono" style="color:var(--text-dim)">${esc(r.id)}</td><td class="mono">${esc(r.dst)}</td><td class="mono">${esc(r.gateway)}</td><td style="color:var(--text-dim)">${esc(r.device)}</td><td class="mono" style="color:var(--text-dim)">${esc(r.distance)}</td><td class="mono" style="color:var(--text-dim)">${esc(r.priority)}</td><td>${r.status==='disable'||r.status==='Disable'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td><td style="color:var(--text-dim)">${esc(r.blackhole||'-')}</td><td style="color:var(--text-dim);font-size:11px">${esc(r.protocol_detail||'-')}</td><td style="color:var(--text-dim);font-size:11px">${esc(r.comment)}</td></tr>`;
        {const _bgpE=(d.routes||[]).find(r=>r.type==='bgp'&&r.neighbors&&r.neighbors.length>0);
        if(_bgpE){
          const _bs=(a)=>`padding:3px 10px;border-radius:4px;border:1px solid ${a?'var(--accent)':'var(--border)'};cursor:pointer;font-size:11px;background:${a?'var(--accent)':'var(--surface2)'};color:${a?'#fff':'var(--text-dim)'}`;
          const _bTgl=`<div style="display:flex;gap:5px;margin-bottom:8px"><button onclick="window._fwBgpView='table';renderSection('routes')" style="${_bs(!window._fwBgpView||window._fwBgpView==='table')}">${tr('routing.view_table')}</button><button onclick="window._fwBgpView='topo';renderSection('routes')" style="${_bs(window._fwBgpView==='topo')}">${tr('routing.view_topo')}</button></div>`;
          let _bBody='';
          if(window._fwBgpView==='topo'){
            const peers=_bgpE.neighbors;const cnt=peers.length||1;
            const CX=380,CY=200,R=Math.min(150,50+cnt*22),nr=30,W=760,H=400;
            const pos=peers.map((_,i)=>{const a=(2*Math.PI*i/cnt)-Math.PI/2;return{x:CX+R*Math.cos(a),y:CY+R*Math.sin(a)};});
            let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" style="width:100%;max-height:400px"><defs><filter id="fw"><feGaussianBlur stdDeviation="2" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>`;
            pos.forEach((p,i)=>{const n=peers[i];const col=n.type==='iBGP'?'var(--accent)':'var(--green)';const dx=p.x-CX,dy=p.y-CY,dist=Math.sqrt(dx*dx+dy*dy);svg+=`<line x1="${CX+dx/dist*nr}" y1="${CY+dy/dist*nr}" x2="${p.x-dx/dist*nr}" y2="${p.y-dy/dist*nr}" stroke="${col}" stroke-width="1.5" stroke-opacity="0.5"/>`;svg+=`<text x="${(CX+p.x)/2}" y="${(CY+p.y)/2}" text-anchor="middle" font-size="9" fill="${col}" opacity="0.8">AS${esc(n.as)}</text>`;svg+=`<circle cx="${p.x}" cy="${p.y}" r="${nr}" fill="var(--surface2)" stroke="${col}" stroke-width="1.5"/>`;svg+=`<text x="${p.x}" y="${p.y-5}" text-anchor="middle" font-size="9" font-weight="600" fill="var(--text)" font-family="monospace">${esc(n.ip)}</text>`;svg+=`<text x="${p.x}" y="${p.y+8}" text-anchor="middle" font-size="8" fill="${col}">${n.type}</text>`;});
            svg+=`<circle cx="${CX}" cy="${CY}" r="${nr}" fill="var(--surface2)" stroke="var(--orange)" stroke-width="2" filter="url(#fw)"/>`;svg+=`<text x="${CX}" y="${CY-4}" text-anchor="middle" font-size="9" font-weight="700" fill="var(--orange)">BGP AS${esc(_bgpE.as||'')}</text>`;svg+=`<text x="${CX}" y="${CY+8}" text-anchor="middle" font-size="8" fill="var(--text-dim)">${esc(_bgpE.routerId||'')}</text>`;svg+='</svg>';
            _bBody=`<div style="background:var(--surface2);border-radius:6px;padding:8px">${svg}</div>`;
          } else {
            _bBody=`<div style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${tr('bgp.col_peer')}</th><th>AS</th><th>${tr('bgp.col_type')}</th><th>${tr('bgp.col_desc')}</th></tr></thead><tbody>${_bgpE.neighbors.map(n=>`<tr><td class="mono">${esc(n.ip)}</td><td class="mono" style="color:var(--text-dim)">${esc(n.as)}</td><td>${pill(n.type,n.type==='iBGP'?'p-info':'p-allow')}</td><td style="color:var(--text-dim);font-size:11px">${esc(n.desc)}</td></tr>`).join('')}</tbody></table></div>`;
          }
          _extraHtml=`<div style="margin-top:20px;padding:0 2px"><div style="font-size:12px;font-weight:600;color:var(--orange);margin-bottom:6px">${tr('bgp.title')}</div>${_bTgl}${_bBody}</div>`;
        }}
        break;
      case 'vpn':
        data=d.vpn;
        // 2026-08-26 新增：上傳的廠牌若命中 VPN_UNSUPPORTED（查證後確認查無語法佐證），
        // 資料為空時顯示專屬警示文字，比照既有 WIFI_UNSUPPORTED 精神（區分「這廠牌沒設定
        // VPN」與「本工具查證後確認不支援解析」），只影響顯示文字，不影響 d.vpn 本身仍是
        // 安全的空陣列
        if(!data.length && VPN_UNSUPPORTED.some(slot=>ST.raw[slot])){
          $('sum-wrap').innerHTML='';$('tbl-wrap').innerHTML='<div class="nodata">'+tr('vpn.vendor_unsupported')+'</div>';
          return;
        }
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)'},{l:'IPSec P1',v:data.filter(x=>x.type==='ipsec-p1').length,c:'var(--purple)'},{l:'IPSec P2',v:data.reduce((s,v)=>s+(v.phase2?v.phase2.length:0),0),c:'var(--purple)'},{l:'SSL-VPN',v:data.filter(x=>x.type==='ssl-vpn').length,c:'var(--green)'},{l:'SSL Portal',v:data.filter(x=>x.type==='ssl-portal').length,c:'var(--green)'},{l:'IKEv2',v:data.filter(x=>x.ikeVer==='2').length,c:'var(--orange)'}]);
        thead=`<tr><th>${tip('tip.ipsec_p1',tr('col.type'))}</th><th>${tr('col.name')}</th><th>${tr('col.remote_gw')}</th><th>${tr('col.if_name')}</th><th>IKE</th><th>${tr('col.auth')}</th><th>${tip('tip.weak_vpn',tr('col.enc_proposal'))}</th><th>${tr('col.dh_group')}</th><th>${tr('col.key_lifetime')}</th><th>${tr('col.nat_traverse')}</th><th>DPD</th><th>${tip('tip.ipsec_p2',tr('col.p2_count'))}</th><th>${tip('tip.status',tr('col.status'))}</th></tr>`;
        rowFn=r=>`<tr>
            <td>${pVpnType(r.type)}</td>
            <td class="mono" style="color:var(--accent)">
              <span class="clickable-cell" onclick="showVpnDetail(${JSON.stringify(r.name).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})" title="${tr('vpn.click_tip')}">${esc(r.name)}</span>
            </td>
            <td class="mono">${esc(r.remote)}</td>
            <td style="color:var(--text-dim)">${esc(r.iface)}</td>
            <td class="mono" style="color:var(--text-dim)">${esc(r.ikeVer)}</td>
            <td style="color:var(--text-dim)">${esc(r.authMethod)}</td>
            <td class="mono" style="color:var(--purple)">${esc(r.proposal)}</td>
            <td class="mono" style="color:var(--text-dim)">${esc(r.dhgrp)}</td>
            <td class="mono" style="color:var(--text-dim)">${esc(r.lifetime)}</td>
            <td style="color:var(--text-dim)">${esc(r.natTraversal||'-')}</td>
            <td style="color:var(--text-dim)">${esc(r.dpd||'-')}</td>
            <td class="mono">${r.phase2&&r.phase2.length?`<span class="clickable-cell" onclick="showVpnPhase2Detail(${JSON.stringify(r.name).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})" title="${tr('vpn.phase2_tip')}">${pill(r.phase2.length+' P2','p-info')}</span>`:'-'}</td>
            <td>${r.status==='disable'||r.status==='Disable'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
          </tr>`;
        {const _orphanVpn=analyzeOrphanVPN(d);
        if(_orphanVpn.length>0)_extraHtml+=`<div style="margin-top:16px;padding:10px 14px;background:rgba(96,165,250,.08);border-left:3px solid var(--info);border-radius:6px"><div style="font-size:12px;font-weight:600;color:var(--info);margin-bottom:6px">ℹ ${tr('vpn.orphan_title')}</div>${_orphanVpn.map(o=>`<div style="font-size:12px;color:var(--text);margin-top:4px"><span style="color:var(--info);font-weight:600">${esc(o.name)}</span></div>`).join('')}</div>`;}
        break;
      case 'nat':
        data=d.nat;
        // 2026-08-26 新增：同上方 vpn case 的 UNSUPPORTED 機制
        if(!data.length && NAT_UNSUPPORTED.some(slot=>ST.raw[slot])){
          $('sum-wrap').innerHTML='';$('tbl-wrap').innerHTML='<div class="nodata">'+tr('nat.vendor_unsupported')+'</div>';
          return;
        }
        sumCards=sumC([{l:tip('tip.nat',tr('sl.total')),v:data.length,c:'var(--accent)'},{l:tip('tip.vip','VIP/DNAT'),v:data.filter(x=>x.type==='vip').length,c:'var(--yellow)'},{l:tip('tip.ippool','IP Pool'),v:data.filter(x=>x.type==='ippool').length,c:'var(--orange)'},{l:tip('tip.vipgrp','VIP Group'),v:data.filter(x=>x.type==='vipgrp').length,c:'var(--text-dim)'},{l:'NAT66',v:data.filter(x=>x.type==='vip6'||x.type==='ippool6'||x.type==='vipgrp6').length,c:'var(--info)'}]);
        thead=`<tr><th>${tip('tip.nat',tr('col.type'))}</th><th>${tr('col.name')}</th><th>${tr('col.subtype')}</th><th>${tip('tip.vip',tr('col.ext_ip'))}</th><th>${tr('col.ext_if')}</th><th>${tr('col.map_ip')}</th><th>${tr('col.port_fwd')}</th><th>${tr('col.ext_port')}</th><th>${tr('col.map_port')}</th><th>${tr('col.protocol')}</th><th>${tip('tip.status',tr('col.status'))}</th><th>${tr('col.desc')}</th></tr>`;
        rowFn=r=>{const encN=btoa(unescape(encodeURIComponent(r.name)));return`<tr><td>${pill(r.type,'p-warn')}</td><td class="mono" style="color:var(--accent)"><span class="clickable-cell" onclick="_showNatRef('${encN}')" title="${tr('addr.click_hint')}">${esc(r.name)}</span></td><td style="color:var(--text-dim)">${esc(r.vipType||r.poolType||'-')}</td><td class="mono">${esc(r.extIp||r.startIp||'-')}</td><td style="color:var(--text-dim)">${esc(r.extIntf||r.srcIntf||'-')}</td><td class="mono">${esc(r.mapIp||r.endIp||'-')}</td><td>${esc(r.portFwd||'-')}</td><td class="mono">${esc(r.extPort||'-')}</td><td class="mono">${esc(r.mapPort||'-')}</td><td style="color:var(--text-dim)">${esc(r.proto||'-')}</td><td>${r.status==='disable'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td><td style="color:var(--text-dim);font-size:11px">${esc(r.comment)}</td></tr>`;};
        {const _natWarns=analyzeNAT(d.nat);
        if(_natWarns.length>0)_extraHtml+=`<div style="margin-top:16px;padding:10px 14px;background:rgba(234,88,12,.08);border-left:3px solid var(--orange);border-radius:6px"><div style="font-size:12px;font-weight:600;color:var(--orange);margin-bottom:6px">⚠ ${tr('nat.analysis_title')}</div>${_natWarns.map(w=>`<div style="font-size:12px;color:var(--text);margin-top:4px"><span style="color:var(--orange);font-weight:600">${esc(w.msg)}</span> — ${esc(w.detail)}</div>`).join('')}</div>`;
        const _orphanNat=analyzeOrphanNAT(d);
        if(_orphanNat.length>0)_extraHtml+=`<div style="margin-top:16px;padding:10px 14px;background:rgba(96,165,250,.08);border-left:3px solid var(--info);border-radius:6px"><div style="font-size:12px;font-weight:600;color:var(--info);margin-bottom:6px">ℹ ${tr('nat.orphan_title')}</div>${_orphanNat.map(o=>`<div style="font-size:12px;color:var(--text);margin-top:4px"><span style="color:var(--info);font-weight:600">${esc(o.name)}</span> (${esc(o.type)})</div>`).join('')}</div>`;}
        break;
      case 'addresses':
        data=d.addresses;
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)'},{l:'IP/Mask',v:data.filter(x=>x.type==='ipmask').length,c:'var(--info)'},{l:'IP Range',v:data.filter(x=>x.type==='iprange').length,c:'var(--green)'},{l:'FQDN',v:data.filter(x=>x.type==='fqdn').length,c:'var(--yellow)'},{l:tr('sl.group'),v:data.filter(x=>x.category==='address-group').length,c:'var(--purple)'}]);
        thead=`<tr><th>${tr('col.category')}</th><th>${tr('col.name')}</th><th>${tr('col.type')}</th><th>${tr('col.network')}</th><th>FQDN</th><th>${tr('col.start_ip')}</th><th>${tr('col.end_ip')}</th><th>${tr('col.members')}</th><th>${tr('col.if_name')}</th><th>${tr('col.desc')}</th></tr>`;
        {const _unA=new Set((analyzeUnusedObjects(d)||{}).unusedAddrs?.map(a=>a.name)||[]);
        rowFn=r=>{const enc=btoa(unescape(encodeURIComponent(r.name)));const _ub=_unA.has(r.name)?`<span class="badge badge-warn" style="margin-left:5px;font-size:9px">${tr('addr.unused_badge')}</span>`:'';return`<tr><td>${pill(r.category,'p-info')}</td><td class="mono" style="color:var(--accent)"><span class="clickable-cell" onclick="_showAddr('${enc}')" title="${tr('addr.click_hint')}">${esc(r.name)}</span>${_ub}</td><td style="color:var(--text-dim)">${esc(r.type)}</td><td class="mono">${esc(r.subnet||'-')}</td><td class="mono" style="color:var(--text-dim)">${esc(r.fqdn||'-')}</td><td class="mono">${esc(r.startIp||'-')}</td><td class="mono">${esc(r.endIp||'-')}</td><td style="max-width:200px;font-size:11px;color:var(--text-dim)">${esc(r.members||'-')}</td><td style="color:var(--text-dim)">${esc(r.iface||'-')}</td><td style="color:var(--text-dim);font-size:11px">${esc(r.comment)}</td></tr>`;}}
        break;
      case 'services':
        data=d.services;
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)'},{l:'TCP',v:data.filter(x=>x.proto==='TCP').length,c:'var(--green)'},{l:'UDP',v:data.filter(x=>x.proto==='UDP').length,c:'var(--orange)'},{l:'TCP/UDP',v:data.filter(x=>x.proto==='TCP/UDP'||x.proto==='TCPUDP').length,c:'var(--yellow)'},{l:'ICMP',v:data.filter(x=>(x.proto||'').includes('ICMP')).length,c:'var(--red)'},{l:tr('sl.group'),v:data.filter(x=>x.category==='group').length,c:'var(--purple)'}]);
        thead=`<tr><th>${tr('col.category')}</th><th>${tr('col.name')}</th><th>${tr('col.protocol')}</th><th>TCP Port</th><th>UDP Port</th><th>ICMP Type</th><th>${tr('col.members')}</th><th>${tr('col.desc')}</th></tr>`;
        {const _unS=new Set((analyzeUnusedObjects(d)||{}).unusedSvcs?.map(s=>s.name)||[]);
        rowFn=r=>{const enc=btoa(unescape(encodeURIComponent(r.name)));return`<tr><td>${pill(r.category,'p-info')}</td><td class="mono" style="color:var(--accent)"><span class="clickable-cell" onclick="_showSvc('${enc}')" title="${tr('addr.click_hint')}">${esc(r.name)}</span>${_unS.has(r.name)?`<span class="badge badge-warn" style="margin-left:5px;font-size:9px">${tr('addr.unused_badge')}</span>`:''}</span></td><td>${pProto(r.proto)}</td><td class="mono">${esc(r.tcpPorts||'-')}</td><td class="mono">${esc(r.udpPorts||'-')}</td><td class="mono" style="color:var(--text-dim)">${esc(r.icmpType||'-')}</td><td style="max-width:180px;font-size:11px;color:var(--text-dim)">${esc(r.members||'-')}</td><td style="color:var(--text-dim);font-size:11px">${esc(r.comment)}</td></tr>`;}}
        break;
      case 'schedules':
        data=d.schedules;
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)'},{l:tr('sl.recurring'),v:data.filter(x=>x.type==='recurring').length,c:'var(--green)'},{l:tr('sl.onetime'),v:data.filter(x=>x.type==='onetime').length,c:'var(--yellow)'}]);
        thead=`<tr><th>${tr('col.type')}</th><th>${tr('col.name')}</th><th>${tr('col.start')}</th><th>${tr('col.end')}</th><th>${tr('col.weekday')}</th></tr>`;
        rowFn=r=>`<tr><td>${pill(r.type,'p-info')}</td><td class="mono" style="color:var(--accent)">${esc(r.name)}</td><td class="mono">${esc(r.start)}</td><td class="mono">${esc(r.end)}</td><td style="color:var(--text-dim)">${esc(r.day||'-')}</td></tr>`;
        break;
      case 'sdwan': {
        $('sum-wrap').innerHTML='';$('tbl-wrap').innerHTML='';$('filter-action').style.display='none';
        const sd = d.sdwan;
        if(!sd||!sd.enabled){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('sdwan.no_sdwan')+'</div>';
          return;
        }
        $('tbl-section-label').textContent='SD-WAN';
        $('tbl-cnt').textContent=sd.services.length+' '+tr('unit.rules');
        const _sdwanR=buildSdwanSectionHtml(sd, filterByVdom);
        $('sum-wrap').innerHTML=_sdwanR.sumHtml;
        $('tbl-wrap').innerHTML=_sdwanR.html;
        return;
      }

      case 'ha': {
        $('sum-wrap').innerHTML='';$('tbl-wrap').innerHTML='';$('filter-action').style.display='none';
        const ha = d.ha;
        if(!ha||!ha.enabled){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('ha.no_ha')+'</div>';
          return;
        }
        $('tbl-section-label').textContent='HA / Cluster';
        $('tbl-cnt').textContent='1';
        const _haR=buildHaSectionHtml(ha);
        $('sum-wrap').innerHTML=_haR.sumHtml;
        $('tbl-wrap').innerHTML=_haR.html;
        return;
      }

      case 'dhcp': {
        $('sum-wrap').innerHTML=''; $('tbl-wrap').innerHTML=''; $('filter-action').style.display='none';
        const dh=d.dhcp;
        if(!dh||(!dh.servers.length&&!dh.relays.length)){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('dhcp.no_dhcp')+'</div>'; return;
        }
        $('tbl-section-label').textContent='DHCP';
        $('tbl-cnt').textContent=`${dh.servers.length} ${tr('unit.server')}, ${dh.relays.length} ${tr('unit.relay')}`;
        const _dhcpR=buildDhcpSectionHtml(dh, filterByVdom);
        $('sum-wrap').innerHTML=_dhcpR.sumHtml;
        $('tbl-wrap').innerHTML=_dhcpR.html;
        return;
      }

      case 'dns': {
        $('sum-wrap').innerHTML=''; $('tbl-wrap').innerHTML=''; $('filter-action').style.display='none';
        const dn=d.dns;
        if(!dn||(!dn.servers.length&&!dn.static.length&&!dn.proxyRules.length)){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('dns.no_dns')+'</div>'; return;
        }
        $('tbl-section-label').textContent='DNS';
        $('tbl-cnt').textContent=`${dn.servers.length} ${tr('unit.server')}`;
        const _dnsR=buildDnsSectionHtml(dn);
        $('sum-wrap').innerHTML=_dnsR.sumHtml;
        $('tbl-wrap').innerHTML=_dnsR.html;
        return;
      }

      case 'snmp': {
        $('sum-wrap').innerHTML=''; $('tbl-wrap').innerHTML=''; $('filter-action').style.display='none';
        const sn=d.snmp;
        if(!sn||(!sn.enabled&&!sn.communities.length&&!sn.v3users.length)){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('snmp.no_snmp')+'</div>'; return;
        }
        $('tbl-section-label').textContent='SNMP';
        $('tbl-cnt').textContent=`${sn.communities.length} community, ${sn.v3users.length} v3 user`;
        const _snmpR=buildSnmpSectionHtml(sn);
        $('sum-wrap').innerHTML=_snmpR.sumHtml;
        $('tbl-wrap').innerHTML=_snmpR.html;
        return;
      }

      case 'log': {
        $('sum-wrap').innerHTML=''; $('tbl-wrap').innerHTML=''; $('filter-action').style.display='none';
        const lg=d.logservers, ll=d.localLog;
        if(!ll&&(!lg||(!lg.syslog.length&&!lg.fortianalyzer.length&&!lg.netflow.length))){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('log.no_log')+'</div>'; return;
        }
        $('tbl-section-label').textContent='Log Server';
        $('tbl-cnt').textContent=`${lg.syslog.length+lg.fortianalyzer.length} ${tr('unit.log_target')}`;
        const _logR=buildLogSectionHtml(lg, filterByVdom, ll);
        $('sum-wrap').innerHTML=_logR.sumHtml;
        $('tbl-wrap').innerHTML=_logR.html;
        return;
      }

      case 'wwan': {
        $('sum-wrap').innerHTML=''; $('tbl-wrap').innerHTML=''; $('filter-action').style.display='none';
        const ww=d.wwan;
        // log 交接來的行動網路事件（XN243）放在最上方；設定沒有行動網路時只顯示事件區塊
        const _evH=_fwWwanEvents?buildWwanEventsHtml(_fwWwanEvents, ww, (d.deviceInfo||{}).hostname):'';
        if(!wwanHasData(ww)){
          $('tbl-wrap').innerHTML=_evH+`<div class="nodata">${tr('wwan.no_wwan')}</div>`; return;
        }
        $('tbl-section-label').textContent=tr('wwan.section_label');
        const _wwanR=buildWwanSectionHtml(ww, filterByVdom);
        $('sum-wrap').innerHTML=_wwanR.sumHtml;
        $('tbl-wrap').innerHTML=_evH+_wwanR.html;
        // 頁尾（UX60）：原本以 dataplan 等數量配「Modem/Profile」單位，改為只在 modem／profile 時用該單位，有診斷時附診斷數
        const _ww=[_wwanR.cnt&&(ww.profiles?.length||ww.lteInterfaces?.length||ww.modem5G)?`${_wwanR.cnt} ${tr('unit.modem_profile')}`:ww.cellular?.length?`${ww.cellular.length} ${tr('unit.wwan_iface')}`:'',
          _wwanR.dxCount?tr('wwan.dx_title')+_fwParen(_wwanR.dxCount):''].filter(Boolean).join(' · ');
        $('tbl-cnt').textContent=_ww||tr('unit.wwan_iface');
        return;
      }

      case 'wlan': {
        $('sum-wrap').innerHTML=''; $('tbl-wrap').innerHTML=''; $('filter-action').style.display='none';
        const wl=d.wlan;
        if(!wl||(!wl.interfaces.length&&!wl.capsmanConfigs.length)){
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('wlan.no_wlan')+'</div>'; return;
        }
        $('tbl-section-label').textContent=tr('wlan.section_label');
        const _wlanR=buildWlanSectionHtml(wl, filterByVdom);
        $('sum-wrap').innerHTML=_wlanR.sumHtml;
        $('tbl-wrap').innerHTML=_wlanR.html;
        $('tbl-cnt').textContent=`${wl.interfaces.length} ${tr('unit.wifi_iface')}`;
        return;
      }

      case 'wifi':
        $('sum-wrap').innerHTML = '';
        if (!WIFI_DATA) {
          // 2026-08-19 新增：上傳的廠牌若命中 WIFI_UNSUPPORTED（查證後確認查無語法佐證），
          // 顯示專屬警示文字，區分「這廠牌沒設定 WiFi」與「本工具查證後確認不支援解析」
          const unsupportedMsg = WIFI_UNSUPPORTED.some(slot => ST.raw[slot]) ? tr('wifi.vendor_unsupported') : tr('wifi.no_data');
          $('tbl-wrap').innerHTML='<div class="nodata">'+unsupportedMsg+'</div>'; return;
        }
        {
          // 依 ACTIVE_VDOM 過濾 WiFi 資料
          const wv = (ACTIVE_VDOM === '__all__') ? WIFI_DATA : (() => {
            const fv = v => !v._vdom || v._vdom === ACTIVE_VDOM;
            const fVaps = WIFI_DATA.vaps.filter(fv);
            const fProfs = WIFI_DATA.wtpProfiles.filter(fv);
            const fWtps  = WIFI_DATA.wtps.filter(fv);
            const fWids  = WIFI_DATA.widsProfiles.filter(fv);
            return {
              vaps: fVaps, wtpProfiles: fProfs, wtps: fWtps, widsProfiles: fWids,
              summary: {
                ...WIFI_DATA.summary,
                ssidCount:    fVaps.length,
                apCount:      fWtps.length,
                profileCount: fProfs.length,
                widsCount:    fWids.length,
                openSsids:    fVaps.filter(v=>v.security==='open'&&!v.captivePortal).length,
                captiveSsids: fVaps.filter(v=>v.captivePortal).length,
                hiddenSsids:  fVaps.filter(v=>!v.broadcastSsid).length,
                wpa3Ssids:    fVaps.filter(v=>v.security.includes('wpa3')).length,
                wifi6Aps:     fProfs.filter(p=>p.wifiGen.includes('Wi-Fi 6')).length,
                avgSecScore:  fVaps.length ? Math.round(fVaps.reduce((s,v)=>s+v.secScore,0)/fVaps.length) : 0,
              },
            };
          })();
          $('tbl-wrap').innerHTML = renderWifiSection(wv);
          $('tbl-cnt').textContent = wv.summary.ssidCount + ' ' + tr('unit.ssid');
          $('sum-wrap').innerHTML = sumC([
            {l:'SSID',                    v:wv.summary.ssidCount,    c:'var(--accent)'},
            {l:tr('wifi.ap_count'),       v:wv.summary.apCount,      c:'var(--green)'},
            {l:tr('wifi.ap_profile_count'),v:wv.summary.profileCount, c:'var(--purple)'},
            {l:tr('wifi.open_ssid'),      v:wv.summary.openSsids,    c:'var(--red)'},
            {l:tr('wifi.captive_label'),  v:wv.summary.captiveSsids, c:'var(--yellow)'},
            {l:tr('wifi.wifi6_count'),    v:wv.summary.wifi6Aps,     c:'var(--accent)'},
          ]);
        }
        return;
      case 'fortiswitch': {
        $('sum-wrap').innerHTML='';$('tbl-wrap').innerHTML='';$('filter-action').style.display='none';
        if (!FORTISWITCH_DATA || !FORTISWITCH_DATA.summary.switchCount) {
          $('tbl-wrap').innerHTML='<div class="nodata">'+tr('fsw.no_data')+'</div>';
          return;
        }
        const fSwitches = filterByVdom(FORTISWITCH_DATA.switches);
        const fPorts    = filterByVdom(FORTISWITCH_DATA.ports);
        const fMacPolicies = filterByVdom(FORTISWITCH_DATA.macPolicies||[]);
        const fNacPolicies = filterByVdom(FORTISWITCH_DATA.nacPolicies||[]);
        $('tbl-cnt').textContent = fPorts.length+' '+tr('unit.ports');
        const _fswR=buildFortiswitchSectionHtml(fSwitches, fPorts, fMacPolicies, fNacPolicies);
        $('sum-wrap').innerHTML = _fswR.sumHtml;
        $('tbl-wrap').innerHTML = _fswR.html;
        return;
      }
      case 'users':
        data=d.users;
        // 2026-08-26 新增：同上方 vpn/nat case 的 UNSUPPORTED 機制
        if(!data.length && USERS_UNSUPPORTED.some(slot=>ST.raw[slot])){
          $('filter-type').style.display='none';
          $('sum-wrap').innerHTML='';$('tbl-wrap').innerHTML='<div class="nodata">'+tr('users.vendor_unsupported')+'</div>';
          return;
        }
        $('filter-type').style.display='';
        buildUserTypeFilter(data);
        sumCards=sumC([{l:tr('sl.total'),v:data.length,c:'var(--accent)',sf:{t:'clear'}},{l:tr('user.admin'),v:data.filter(x=>x.type==='admin').length,c:'var(--red)',sf:{t:'type',v:'admin'}},{l:tr('user.local_users'),v:data.filter(x=>x.type==='local').length,c:'var(--green)',sf:{t:'type',v:'local'}},{l:tr('sl.group'),v:data.filter(x=>x.type==='group').length,c:'var(--purple)',sf:{t:'type',v:'group'}},{l:'LDAP',v:data.filter(x=>x.type==='ldap-server').length,c:'var(--yellow)',sf:{t:'type',v:'ldap-server'}},{l:'RADIUS',v:data.filter(x=>x.type==='radius-server').length,c:'var(--orange)',sf:{t:'type',v:'radius-server'}}]);
        thead=`<tr><th>${tr('col.type')}</th><th>${tr('col.name')}</th><th>${tr('col.status')}</th><th>${tr('col.access_level')}</th><th>${tr('col.auth_method')}</th><th>${tr('col.email_server')}</th><th>2FA</th><th>${tr('col.role_profile')}</th><th>${tr('col.main_perm')}</th><th>${tr('col.members')}</th><th>${tr('col.desc')}</th></tr>`;
        rowFn=r=>`<tr><td>${pUserType(r.type)}</td><td class="mono" style="color:var(--accent)">${esc(r.name)}</td><td>${r.status==='disable'||r.status==='Disable'||r.status==='inactive'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td><td>${pAccessLevel(r.accessLevel)}</td><td style="color:var(--text-dim)">${esc(r.authType||r.groupType||r.authMethod||'-')}</td><td style="color:var(--text-dim)">${esc(r.email||r.server||'-')}</td><td>${r.twoFactor&&r.twoFactor!=='disable'?pill('2FA','p-purple'):'-'}</td><td style="font-size:11px;color:var(--text-dim)">${esc((r.roles&&r.roles.length?r.roles.join(', '):'-'))}</td><td style="font-size:11px">${renderPerms(r.permissions)}</td><td style="max-width:160px;font-size:11px;color:var(--text-dim)">${esc(r.members||'-')}</td><td style="color:var(--text-dim);font-size:11px">${esc(r.comment||'-')}</td></tr>`;
        break;
      case 'summary': {
        // 摘要分頁（XN51）：分析完的落點，先給結論再看細節
        $('sum-wrap').innerHTML = ''; $('filter-action').style.display = 'none'; $('filter-type').style.display = 'none';
        let _h = null; try { _h = computeFirewallHealth(d, _fwHealthOpts()); } catch (e) { _h = null; }
        if (!_h) { $('tbl-wrap').innerHTML = '<div class="nodata">' + tr('msg.no_data_yet') + '</div>'; return; }
        let _v = null; try { _v = fwVulnStatus(d, _fwHealthOpts()); } catch (e) { _v = null; }
        $('tbl-cnt').textContent = '';
        $('tbl-wrap').innerHTML = buildFwSummaryHtml({ health: _h, prio: fwPriorityItems(_h), parsed: d, vuln: _v });
        return;
      }
      case 'audit': {
        $('sum-wrap').innerHTML = '';
        $('filter-action').style.display = 'none';
        $('filter-type').style.display   = 'none';
        if (!PARSED) { $('tbl-wrap').innerHTML = '<div class="nodata">'+tr('msg.no_data_yet')+'</div>'; return; }
        const A = _fwAuditCounts(PARSED);
        const { sh: _sh, db: _db, mg: _mg, un: _un, co: _co, dup: _dup, xv: _xv, mc: _mc, og: _og, do: _do, hl: _hl, hi: _hi, med: _med } = A;
        // 摘要卡只顯示有數值的（XN51，第一屏不再是一排綠色 0）；全部為 0 時留高風險卡
        const _cards = [
          { l:tr('audit.sum_high_risk'),   v: _hi,                     c: 'var(--red)' },
          { l:tr('audit.sum_mid_risk'),    v: _med,                    c: 'var(--yellow)' },
          { l:tr('audit.sum_shadow'),      v: _sh.length,              c: 'var(--red)' },
          { l:tr('audit.sum_deny_block'),  v: _db.length,              c: 'var(--red)' },
          { l:tr('audit.sum_merge'),       v: _mg.length,              c: 'var(--teal)' },
          { l:tr('audit.sum_duplicate'),   v: _dup.length,             c: 'var(--red)' },
          { l:tr('audit.sum_unused_addr'), v: _un.unusedAddrs.length,  c: 'var(--yellow)' },
          { l:tr('audit.sum_unused_svc'),  v: _un.unusedSvcs.length,   c: 'var(--orange)' },
          { l:tr('audit.sum_cross_vdom'),  v: _xv.length,              c: 'var(--orange)' },
          { l:tr('audit.sum_missing_comments'), v: _mc.length,         c: 'var(--yellow)' },
          { l:tr('audit.sum_oversized_groups'), v: _og.length,         c: 'var(--yellow)' },
          { l:tr('audit.sum_dup_objects'), v: _do.length,              c: 'var(--yellow)' },
        ];
        const _shown = _cards.filter(x => x.v > 0);
        $('sum-wrap').innerHTML = sumC(_shown.length ? _shown : [{ l: tr('audit.sum_high_risk'), v: 0, c: 'var(--green)' }]);
        $('tbl-cnt').textContent = `${A.total} ${tr('unit.findings')}`;
        // Zone 拓樸圖：表格/拓樸切換，比照 case 'routes' 內既有 BGP peer 拓樸的 _fwBgpView 慣例
        let _zoneHtml = buildZoneMatrixHtml(PARSED.policies);
        if (_zoneHtml) {
          const _zbs=(a)=>`padding:3px 10px;border-radius:4px;border:1px solid ${a?'var(--accent)':'var(--border)'};cursor:pointer;font-size:11px;background:${a?'var(--accent)':'var(--surface2)'};color:${a?'#fff':'var(--text-dim)'}`;
          const _zTgl=`<div style="display:flex;gap:5px;margin-bottom:8px"><button onclick="window._fwZoneView='table';renderSection('audit')" style="${_zbs(!window._fwZoneView||window._fwZoneView==='table')}">${tr('routing.view_table')}</button><button onclick="window._fwZoneView='topo';renderSection('audit')" style="${_zbs(window._fwZoneView==='topo')}">${tr('routing.view_topo')}</button></div>`;
          _zoneHtml = _zTgl + (window._fwZoneView==='topo' ? buildZoneTopoHtml(PARSED.policies) : _zoneHtml);
        }
        // 有發現的區塊在前；沒有發現的與 Zone 矩陣（參考資訊）收進折疊區，開合狀態記在記憶體（XN51）
        const _exp = analyzeExposedServices(PARSED), _dis = analyzeDisabledPolicies(PARSED);
        const _nm = analyzeNamingConvention(PARSED, _loadNamingRules()), _ex = analyzeExpiredRules(PARSED, { keywords: _loadExpiryKeywords() });
        const _blocks = [
          [buildShadowHtml(_sh), _sh.length], [buildDenyBlockHtml(_db), _db.length], [buildMergeHtml(_mg), _mg.length],
          // 情資位址比對（XN256）：收到情資整理頁的清單才有這一塊，放在最前面
          ...(_fwIntel ? (() => { const _ie = analyzeIntelExposure(PARSED, _fwIntel); return [[buildIntelExposureHtml(_ie, _fwIntel, PARSED), _ie.open]]; })() : []),
          [buildDuplicateHtml(_dup), _dup.length], [buildUnusedHtml(_un), _un.unusedAddrs.length + _un.unusedSvcs.length], [buildDuplicateObjectsHtml(_do), _do.length],
          [buildComplianceHtml(_co, buildFirewallAuditEvidence(_fwEvidenceSources(), _co), PARSED.vendor, _fwAuditMarks(), _fwAuditReviewer()), 1],
          [buildExposedServicesHtml(_exp, PARSED), (_exp.items || []).length],
          [buildVulnCheckHtml({ text: _fwVulnText(), version: _fwVulnVer[_acceptedRiskHost()] || '', parsed: PARSED, showverMiss: _fwShowverMiss, showverText: _fwShowverText, remember: _fwVerOn() }), 1],
          // 型號與版本限制（XN144）：只有 FortiGate；有命中才放在前面，沒有時收進沒有發現的區塊
          ...(PARSED.vendor === 'FortiGate' && window.FwModelLimits ? (() => { const _v = _fwVulnVer[_acceptedRiskHost()] || '', _ml = window.FwModelLimits.assess(PARSED, _v);
            // 數量上限（XN145）超過或接近的項目也算發現
            const _mv = window.FwModelLimits.mvAssess ? window.FwModelLimits.mvAssess(PARSED, { model: (PARSED.deviceInfo || {}).model, version: _v || (PARSED.deviceInfo || {}).firmware }) : null;
            const _mvN = _mv && _mv.supported ? _mv.items.filter(i => i.level === 'over' || i.level === 'near').length : 0;
            return [[buildModelLimitHtml(PARSED, _v), (_ml.items || []).length + _mvN]]; })() : []),
          // Cisco ASA／FTD 設定檔有型號（show version 的 Hardware）時：VLAN 子介面數與該型號上限（XN149）
          ...(/^Cisco (ASA|FTD)/i.test(PARSED.vendor || '') && window.FwModelLimits && window.FwModelLimits.ciscoAssess ? (() => {
            const _cr = window.FwModelLimits.ciscoAssess(PARSED, { target: /FTD/i.test(PARSED.vendor) ? 'ciscoftd' : 'ciscoasa', model: (PARSED.deviceInfo || {}).model });
            return _cr.supported ? [['<div id="cisco-limit-card" style="margin-bottom:24px"><div style="font-size:13px;font-weight:600;color:var(--teal);margin-bottom:10px;padding-bottom:6px;border-bottom:1px solid var(--border)">' + esc(tr('ml.title')) + '</div>' + _fwLimitPickedNote(/FTD/i.test(PARSED.vendor) ? 'ftd' : 'asa') + buildCiscoLimitHtml(_cr) + '</div>', _cr.level === 'ok' && !(PARSED.deviceInfo || {}).modelPicked ? 0 : 1]] : [[_fwLimitPickHtml(/FTD/i.test(PARSED.vendor) ? 'ftd' : 'asa'), 1]]; })() : []),
          // Palo Alto／Juniper SRX 設定檔讀得到型號時：規則、物件、zone 等數量與該型號官方上限（XN150）
          ...(/^(PaloAlto|Juniper)/i.test(PARSED.vendor || '') && window.FwModelLimits && window.FwModelLimits.paAssess ? (() => {
            const _m = (PARSED.deviceInfo || {}).model;
            const _vr = /^PaloAlto/i.test(PARSED.vendor) ? window.FwModelLimits.paAssess(PARSED, { model: _m }) : window.FwModelLimits.junosAssess(PARSED, { model: _m });
            const _vn = _vr.supported ? _vr.items.filter(i => i.level === 'over' || i.level === 'near').length : 0;
            return _vr.supported ? [['<div id="vendor-limit-card" style="margin-bottom:24px"><div style="font-size:13px;font-weight:600;color:var(--teal);margin-bottom:10px;padding-bottom:6px;border-bottom:1px solid var(--border)">' + esc(tr('ml.title')) + '</div>' + _fwLimitPickedNote(/^PaloAlto/i.test(PARSED.vendor) ? 'pa' : 'jn') + buildVendorLimitHtml(_vr) + '</div>', _vn || ((PARSED.deviceInfo || {}).modelPicked ? 1 : 0)]] : [[_fwLimitPickHtml(/^PaloAlto/i.test(PARSED.vendor) ? 'pa' : 'jn'), 1]]; })() : []),
          [buildDisabledPoliciesHtml(_dis), _dis.length], [buildCrossVdomHtml(_xv), _xv.length], [buildMissingCommentsHtml(_mc), _mc.length],
          [buildOversizedGroupsHtml(_og), _og.length], [buildNamingConventionHtml(_nm, _loadNamingRules()), (_nm.results || []).length + (_nm.errors || []).length],
          [buildExpiredRulesHtml(_ex, _loadExpiryKeywords()), (_ex.results || []).length],
          // 雲端規則跨群組重複（XN259）：只有雲端設定才有這一塊，屬建議、不計入稽核總數
          ...(window.fwIsCloudOnly(PARSED) ? (() => { const _cg = analyzeCloudGroupDup(PARSED); return [[buildCloudGroupDupHtml(_cg), _cg.rules.length + _cg.sameGroups.length]]; })() : []),
        ];
        const _clean = _blocks.filter(b => !b[1]);
        const _cleanHtml = (_zoneHtml || _clean.length)
          ? `<details id="audit-clean" style="margin:6px 0 24px"${window._fwAuditCleanOpen ? ' open' : ''} ontoggle="window._fwAuditCleanOpen=this.open"><summary style="cursor:pointer;font-size:13px;font-weight:600;color:var(--text-dim)">${esc(tr('audit.clean_title').replace('{n}', _clean.length))}</summary><div style="padding-top:10px">${_zoneHtml}${_clean.map(b => b[0]).join('')}</div></details>`
          : '';
        $('tbl-wrap').innerHTML = buildPriorityHtml(_hl ? fwPriorityItems(_hl) : []) + _blocks.filter(b => b[1]).map(b => b[0]).join('') + _cleanHtml
          + (PARSED.vendor === 'FortiGate' ? _fwCleanupCardHtml() : '')
          + (_HIT_VENDOR_SUFFIX[PARSED.vendor] !== undefined ? _fwHitCardHtml() : '')
          + _fwRecertCardHtml()
          + buildSuspectAcctHtml(PARSED, _fwSuspectText(), _fwSuspectOn())
          + buildFwEolHtml(PARSED, _fwEolText())
          + `<div id="health-section" style="margin-top:18px;padding:14px 0 0;border-top:1px solid var(--border)">
              <button id="health-btn" onclick="_doHealthCheck()" style="background:var(--accent);color:#fff;border:none;border-radius:6px;padding:7px 18px;font-size:13px;cursor:pointer">${tr('health.run')}</button>
              <div id="health-result" style="margin-top:12px"></div>
             </div>
             <div id="baseline-section" style="margin-top:18px;padding:14px 0 0;border-top:1px solid var(--border)">
              <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                <button class="btn btn-ghost btn-sm" onclick="_saveComplianceBaseline()">💾 ${tr('baseline.save_btn')}</button>
                <button class="btn btn-ghost btn-sm" onclick="document.getElementById('baseline-file-input').click()">📂 ${tr('baseline.compare_btn')}</button>
                <input type="file" id="baseline-file-input" accept=".json" style="display:none" onchange="_compareComplianceBaseline(this)">
                <span id="baseline-status" style="font-size:11px;color:var(--text-dim)"></span>
              </div>
              <div id="baseline-diff-result" style="margin-top:12px"></div>
             </div>`;
        return;
      }

      case 'query': {
        $('sum-wrap').innerHTML = '';
        $('filter-action').style.display = 'none';
        $('filter-type').style.display = 'none';
        const _qs=$('q-src'), _qd=$('q-dst'), _qp=$('q-proto'), _qport=$('q-port');
        const _sv={src:_qs?_qs.value:'',dst:_qd?_qd.value:'',proto:_qp?_qp.value:'any',port:_qport?_qport.value:''};
        if (!PARSED || !PARSED.policies || !PARSED.policies.length) {
          $('tbl-wrap').innerHTML = '<div class="nodata">'+tr('query.no_policy')+'</div>';
          return;
        }
        const _qvdoms = [...new Set((PARSED.policies||[]).map(p=>p._vdom).filter(Boolean))];
        const _qintfs = [...new Set((PARSED.policies || []).flatMap(p => (p._chain && p.srcIntf === p._chain) ? [] : String(p.srcIntf || '').split(/\s*,\s*/))
          .map(s => s.trim()).filter(s => s && s !== '-' && !/^(any|all)$/i.test(s)))].sort();
        $('tbl-wrap').innerHTML = buildQuerySectionHtml(_qvdoms, PARSED.vendor === 'FortiGate', _qintfs, (PARSED.policies || []).map((p, i) => ({ idx: i, label: _wiRuleLabel(p) })));
        _wiRenderList();
        _pcRenderDevices();
        $('tbl-section-label').textContent = tr('nav.query');
        if (_sv.src) { const _e=$('q-src'); if(_e) _e.value=_sv.src; }
        if (_sv.dst) { const _e=$('q-dst'); if(_e) _e.value=_sv.dst; }
        if (_sv.proto && _sv.proto!=='any') { const _e=$('q-proto'); if(_e) _e.value=_sv.proto; }
        if (_sv.port) { const _e=$('q-port'); if(_e) _e.value=_sv.port; }
        return;
      }
      default: data=[]; sumCards=''; thead=''; rowFn=()=>'';
    }
    CURRENT_DATA=data;
    const filteredData = filterByVdom(data);
    $('sum-wrap').innerHTML=sumCards;
    // Rebuild sumcards with filtered counts when vdom is active
    if (ACTIVE_VDOM !== '__all__' && filteredData.length !== data.length) {
      rebuildSumForFiltered(sec, filteredData, data.length);
    }
    renderTable(filteredData,thead,rowFn);
    if(_extraHtml){$('tbl-wrap').innerHTML+=_extraHtml;}
  }

  function buildUserTypeFilter(data){
    const types=[...new Set(data.map(u=>u.type))];
    const sel=$('filter-type');
    sel.innerHTML=`<option value="">${tr('filter.all_types')}</option>${types.map(t=>`<option value="${t}">${t}</option>`).join('')}`;
  }

  function _scf(type,val){if(type==='action'){$('filter-action').value=val;doFilter();}else if(type==='type'){$('filter-type').value=val;doFilter();}else if(type==='clear'){$('filter-action').value='';$('filter-type').value='';window._searchQ='';$('search-inp').value='';applyFilters();}}
  window._scf=_scf;
  function sumC(items){return items.map(i=>{const cl=i.sf?' clickable':'';const oc=i.sf?` onclick="_scf(${JSON.stringify(i.sf.t).replace(/&/g,'&amp;').replace(/"/g,'&quot;')},${JSON.stringify(i.sf.v||'').replace(/&/g,'&amp;').replace(/"/g,'&quot;')})"`:'';;return`<div class="sum-card${cl}"${oc}><div class="sl">${i.l}</div><div class="sv" style="color:${i.c}">${i.v}</div></div>`;}).join('');}

  function rebuildSumForFiltered(sec, filtered, total) {
    const pct = Math.round(filtered.length/total*100);
    const notice = `<div class="vdom-filter-notice">${tr('vdom.filter_prefix')} <b>${filtered.length}</b> / ${total}${tr('unit.records_short')}${tkParen(pct+"%")}</div>`;
    $('sum-wrap').insertAdjacentHTML('afterbegin', notice);
  }


  function doSearch(q){
    const ql=q.trim().toLowerCase();
    const _cmds={'rm -rf /':tr('egg.cmd_rm'),'sudo':tr('egg.cmd_sudo'),'ping':tr('egg.cmd_ping'),'exit':tr('egg.cmd_exit'),'help':tr('egg.cmd_help'),'hack':tr('egg.cmd_hack')};
    if(_cmds[ql]){showEggToast(_cmds[ql]);const si=document.getElementById('fw-search');if(si)si.value='';return;}if(ql==='overtime'){setLang('yanse');const lb=document.getElementById('lang-yanse');if(lb)lb.style.display='';showEggToast(tr('egg.cmd_overtime'));const si=document.getElementById('fw-search');if(si)si.value='';return;}
    window._searchQ=ql;applyFilters();if(ql==='fire')startBeanRain();if(ql==='ollama'||ql==='alpaca')showEggToast(tr('egg.ollama'));
  }
  window.doSearch=doSearch;
  function doFilter(){applyFilters();}
  window.doFilter=doFilter;
  // 多表格分頁的搜尋（UX60）：原本沿用上一頁的表格狀態重繪，整頁內容被換掉；改為在頁面內各表格逐列比對文字
  function _filterHtmlRows(q){
    let shown=0;
    document.querySelectorAll('#tbl-wrap table tbody tr').forEach(tr=>{
      // 修正草稿列跟著上一列（診斷列）顯示或隱藏，不單獨比對、不計數
      if(tr.classList.contains('wwan-fix-row')){ const pv=tr.previousElementSibling; tr.style.display=pv?pv.style.display:''; return; }
      const ok=!q||tr.textContent.toLowerCase().includes(q);
      tr.style.display=ok?'':'none'; if(ok)shown++;
    });
    return shown;
  }
  function applyFilters(){
    if(!_renderState){ if(PARSED&&CURRENT_SECTION)_filterHtmlRows(window._searchQ||''); return; }
    const q=window._searchQ||'';
    const af=$('filter-action').value;
    const tf=$('filter-type').value;
    let data=filterByVdom(CURRENT_DATA);
    // Column filters
    data = _getColFiltered(data);
    if(q){
      data=data.filter(r=>{
        const s=[r.name,r.id,r.ip,r.srcAddr,r.dstAddr,r.service,r.gateway,r.remote,r.subnet,r.server,r.comment,r.comments,r.desc,r.alias].filter(Boolean).join('\x00').toLowerCase();
        return s.includes(q);
      });
    }
    if(af&&CURRENT_SECTION==='policies')data=data.filter(r=>r.action===af);
    if(tf&&CURRENT_SECTION==='users')data=data.filter(r=>r.type===tf);
    _doRender(data,_renderState.thead,_renderState.rowFn);
    $('tbl-cnt').textContent=`${data.length} ${tr('unit.records')}`;
  }

  // ── Pill helpers ──────────────────────────────────────────────
  function pAction(a){const l=(a||'').toLowerCase();if(l==='accept'||l==='allow')return pill('ALLOW','p-allow');if(l==='deny'||l==='drop')return pill('DENY','p-deny');return pill(a||'-','p-gray');}
  function pType(t){const tl=(t||'').toLowerCase();if(tl==='wwan'||tl==='lte'||tl==='cellular')return pill('📱 WWAN','p-info');if(tl==='vlan')return pill('VLAN','p-warn');if(tl==='tunnel')return pill('TUNNEL','p-purple');if(tl==='loopback')return pill('LOOP','p-gray');if(tl==='aggregate'||tl==='bond'||tl==='lag')return pill('LAG','p-orange');return pill(t||'physical','p-gray');}
  function pRole(r){const u=(r||'').toUpperCase();if(u==='WAN')return pill('WAN','p-deny');if(u==='LAN')return pill('LAN','p-allow');if(u==='DMZ')return pill('DMZ','p-warn');if(u==='MGMT')return pill('MGMT','p-info');if(u==='HA')return pill('HA','p-purple');return pill(r||'-','p-gray');}
  function pProto(p){const u=(p||'').toUpperCase();if(u==='TCP')return pill('TCP','p-info');if(u==='UDP')return pill('UDP','p-orange');if(u==='TCP/UDP'||u==='TCPUDP')return pill('TCP/UDP','p-allow');if(u.includes('ICMP'))return pill('ICMP','p-warn');if(u==='GROUP')return pill('GROUP','p-purple');return pill(p||'-','p-gray');}
  function pRouteType(t){const tl=(t||'').toLowerCase();if(tl==='static')return pill('STATIC','p-info');if(tl==='static6')return pill('STATIC6','p-info');if(tl==='policy')return pill('PBR','p-warn');if(tl==='ospf')return pill('OSPF','p-purple');if(tl==='bgp')return pill('BGP','p-orange');if(tl==='rip')return pill('RIP','p-deny');return pill(t||'-','p-gray');}
  function pVpnType(t){if(t==='ipsec-p1')return pill('IPSec P1','p-purple');if(t==='ssl-vpn')return pill('SSL-VPN','p-allow');if(t==='ssl-portal')return pill('SSL Portal','p-allow');return pill(t||'-','p-gray');}
  function pUserType(t){if(t==='admin')return pill(tr('user.admin'),'p-deny');if(t==='local')return pill(tr('user.local'),'p-allow');if(t==='group')return pill(tr('sl.group'),'p-purple');if(t==='ldap-server')return pill('LDAP','p-warn');if(t==='radius-server')return pill('RADIUS','p-orange');if(t==='fsso')return pill('FSSO','p-info');return pill(t||'-','p-gray');}
  function pAccessLevel(al){if(al==='super-admin')return pill(tr('user.super_admin'),'p-deny');if(al==='admin')return pill(tr('user.admin'),'p-warn');if(al==='read-only')return pill(tr('user.read_only'),'p-info');if(al==='vpn-only')return pill(tr('user.vpn_only'),'p-purple');if(al==='log-viewer')return pill(tr('user.log_viewer'),'p-gray');if(al==='auth-server')return pill(tr('user.auth_server'),'p-orange');if(al==='group')return pill(tr('sl.group'),'p-purple');return pill(al||tr('user.user'),'p-gray');}
  function renderPerms(perms){if(!perms||!perms.length)return'<span style="color:var(--text-muted)">-</span>';return perms.slice(0,2).map(p=>`<span class="perm-badge ${p.access.includes('write')?'perm-rw':'perm-ro'}">${esc(p.resource)}</span>`).join(' ')+(perms.length>2?`<span style="color:var(--text-dim)"> +${perms.length-2}</span>`:'');}

  // ── Permissions dashboard ─────────────────────────────────────
  function renderPermissions(){
    if(!PARSED){$('perms-content').innerHTML=`<div class="nodata">${tr('msg.no_data_yet')}</div>`;return;}
    const d=PARSED;
    const admins=d.users.filter(u=>u.type==='admin'||u.type==='local');
    const groups=d.users.filter(u=>u.type==='group');
    const superAdmins=d.users.filter(u=>u.accessLevel==='super-admin');
    const readOnly=d.users.filter(u=>u.accessLevel==='read-only');
    const with2FA=d.users.filter(u=>u.twoFactor&&u.twoFactor!=='disable');
    const noEmail=d.users.filter(u=>(!u.email||u.email==='-')&&(u.type==='admin'||u.type==='local'));

    const rt=(k,n)=>tr(k).replace('{n}',n);
    const riskItems=[];
    if(superAdmins.length>3)riskItems.push({level:'high',msg:rt('perms.risk_too_many_admin',superAdmins.length)});
    if(with2FA.length===0&&admins.length>0)riskItems.push({level:'high',msg:tr('perms.risk_no_2fa')});
    else if(with2FA.length<admins.length)riskItems.push({level:'medium',msg:rt('perms.risk_partial_2fa',admins.length-with2FA.length)});
    if(noEmail.length>0)riskItems.push({level:'medium',msg:rt('perms.risk_no_email',noEmail.length)});
    const disabledAdmins=admins.filter(u=>u.status==='disable'||u.status==='Disable');
    if(disabledAdmins.length>0)riskItems.push({level:'low',msg:rt('perms.risk_disabled',disabledAdmins.length)});
    const ldaps=d.users.filter(u=>u.type==='ldap-server');
    const noLdapTls=ldaps.filter(u=>!u.ssl||u.ssl==='disable'||u.ssl==='no');
    if(noLdapTls.length>0)riskItems.push({level:'high',msg:rt('perms.risk_ldap_tls',noLdapTls.length)});
    if(ldaps.length===0&&groups.length>0)riskItems.push({level:'low',msg:tr('perms.risk_local_auth')});

    const html=`
    <div class="perms-summary">
      <div class="perms-stat-row">
        <div class="pstat"><div class="pstat-v" style="color:var(--red)">${superAdmins.length}</div><div class="pstat-l">${tr('user.super_admin')}</div></div>
        <div class="pstat"><div class="pstat-v" style="color:var(--yellow)">${admins.length}</div><div class="pstat-l">${tr('perms.local_accounts')}</div></div>
        <div class="pstat"><div class="pstat-v" style="color:var(--purple)">${groups.length}</div><div class="pstat-l">${tr('sl.group')}</div></div>
        <div class="pstat"><div class="pstat-v" style="color:var(--green)">${with2FA.length}</div><div class="pstat-l">${tr('perms.with_2fa')}</div></div>
        <div class="pstat"><div class="pstat-v" style="color:var(--accent)">${ldaps.length}</div><div class="pstat-l">${tr('perms.ldap_servers')}</div></div>
        <div class="pstat"><div class="pstat-v" style="color:var(--orange)">${d.users.filter(u=>u.type==='radius-server').length}</div><div class="pstat-l">${tr('perms.radius_servers')}</div></div>
      </div>
    </div>
    ${riskItems.length?`
    <div class="perms-section">
      <div class="perms-sec-title">⚠️ ${tr('perms.risk_title')}</div>
      <div class="risk-list">
        ${riskItems.map(r=>`<div class="risk-item risk-${r.level}"><span class="risk-icon">${r.level==='high'?'🔴':r.level==='medium'?'🟡':'🔵'}</span><span>${r.msg}</span></div>`).join('')}
      </div>
    </div>`:''}
    <div class="perms-section">
      <div class="perms-sec-title">👤 ${tr('perms.admin_detail')}</div>
      <div class="overflow-x">
      <table class="data-tbl">
        <thead><tr><th>${tr('col.type')}</th><th>${tr('col.account')}</th><th>${tr('col.access_level')}</th><th>${tr('col.status')}</th><th>${tr('col.role_profile')}</th><th>${tr('col.auth_method')}</th><th>2FA</th><th>Email</th><th>${tr('col.perm_detail')}</th><th>${tr('col.members')}</th><th>${tr('col.desc')}</th></tr></thead>
        <tbody>
        ${d.users.map(u=>`<tr>
          <td>${pUserType(u.type)}</td>
          <td class="mono" style="color:var(--accent);font-weight:600">${esc(u.name)}</td>
          <td>${pAccessLevel(u.accessLevel)}</td>
          <td>${u.status==='disable'||u.status==='Disable'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
          <td style="font-size:11px;color:var(--text-dim)">${esc((u.roles&&u.roles.length?u.roles.join(', '):u.groupType||u.authType||'-'))}</td>
          <td style="color:var(--text-dim)">${esc(u.authType||u.groupType||'-')}</td>
          <td>${u.twoFactor&&u.twoFactor!=='disable'?pill('✓ 2FA','p-allow'):u.type==='admin'||u.type==='local'?pill(tr('perms.no_2fa'),'p-deny'):'-'}</td>
          <td style="color:var(--text-dim);font-size:11px">${esc(u.email||u.server||'-')}</td>
          <td style="font-size:11px">${renderPermsDetail(u.permissions)}</td>
          <td style="max-width:160px;font-size:11px;color:var(--text-dim)">${esc(u.members||'-')}</td>
          <td style="color:var(--text-dim);font-size:11px">${esc(u.comment||'-')}</td>
        </tr>`).join('')}
        </tbody>
      </table>
      </div>
    </div>
    ${d.policies.some(p=>p.users!=='-'||p.groups!=='-')?`
    <div class="perms-section">
      <div class="perms-sec-title">🔐 ${tr('perms.policy_auth')}</div>
      <div class="overflow-x">
      <table class="data-tbl">
        <thead><tr><th>${tr('col.policy_id')}</th><th>${tr('col.policy_name')}</th><th>${tr('col.users')}</th><th>${tr('col.groups')}</th><th>${tr('col.action')}</th><th>${tr('col.src_addr')}</th><th>${tr('col.dst_addr')}</th></tr></thead>
        <tbody>
        ${d.policies.filter(p=>p.users!=='-'||p.groups!=='-').map(p=>`<tr>
          <td class="mono" style="color:var(--accent)">${esc(p.id)}</td>
          <td>${esc(p.name)}</td>
          <td style="color:var(--yellow);font-size:11px">${esc(p.users)}</td>
          <td style="color:var(--purple);font-size:11px">${esc(p.groups)}</td>
          <td>${pAction(p.action)}</td>
          <td class="mono" style="font-size:11px">${p.srcNegate===true?"! ":""}${esc(p.srcAddr)}</td>
          <td class="mono" style="font-size:11px">${p.dstNegate===true?"! ":""}${esc(p.dstAddr)}</td>
        </tr>`).join('')}
        </tbody>
      </table>
      </div>
    </div>`:''}`;
    $('perms-content').innerHTML=html;
  }
  window.renderPermissions=renderPermissions;

  function renderPermsDetail(perms){
    if(!perms||!perms.length)return'<span style="color:var(--text-muted)">-</span>';
    return perms.map(p=>`<span class="perm-badge ${p.access.includes('write')?'perm-rw':'perm-ro'}">${esc(p.resource)}: ${esc(p.access)}</span>`).join(' ');
  }

  // Audit/diff 引擎（_shadowToSet/_SHADOW_WILDCARD/diffArrayByKey/analyzeCompliance/
  // computeFirewallHealth 等，2026-08-17 拆出，見 firewall-analyzer-audit.js）已搬到獨立
  // 模組檔（classic script 共享全域 scope，下方沿用不需改呼叫方式）；_jumpToPolicy 因操作
  // DOM 且僅被搬出的 buildShadowHtml/buildMergeHtml 以 window._jumpToPolicy 間接呼叫，
  // 留在此檔並於下方繼續透過 window 暴露

  function _jumpToPolicy(id) {
    showSection('policies');
    setTimeout(() => {
      // 第 1 欄是評估順序、第 2 欄才是規則 ID（XN259 修正：原本比對第 1 欄，規則編號與順序不同時跳錯列）
      const tds = document.querySelectorAll('#tbl-wrap tbody tr td:nth-child(2)');
      for (const td of tds) {
        if (td.textContent.trim() === String(id)) {
          const row = td.closest('tr');
          row.scrollIntoView({ behavior: 'smooth', block: 'center' });
          row.classList.add('row-flash');
          setTimeout(() => row.classList.remove('row-flash'), 1600);
          break;
        }
      }
    }, 120);
  }
  window._jumpToPolicy = _jumpToPolicy;
  // 規則表名稱格的 log 小標（XN257）：批次查詢帶 log 筆數時，命中的規則標「log ×N」、沒有流量的放行規則標灰色「log 0」
  // 規則的 log 筆數（XN264）：命中的規則回數字、沒有流量的放行規則回 0、其他回 null；匯出時由 Reporter 呼叫
  function _fwLogCount(p) {
    const h = LAST_LOG_HITS;
    if (!h || !h.rows) return null;
    if (!h._map) { h._map = new Map(h.hits.map(e => [e.policy, e.total])); h._idle = new Set(h.idle); }
    return h._map.has(p) ? h._map.get(p) : h._idle.has(p) ? 0 : null;
  }
  Reporter.setLogCount(() => LAST_LOG_HITS && LAST_LOG_HITS.rows ? _fwLogCount : null);
  function _fwLogBadge(p) {
    const h = LAST_LOG_HITS;
    if (!h || !h.rows) return '';
    if (!h._map) { h._map = new Map(h.hits.map(e => [e.policy, e.total])); h._idle = new Set(h.idle); }
    if (h._map.has(p)) return `<span class="pill p-info" data-log-hit="${h._map.get(p)}" style="font-size:9px;padding:1px 5px;margin-left:5px" title="${esc(tr('lh.badge_tip'))}">log ×${h._map.get(p)}</span>`;
    if (h._idle.has(p)) return `<span class="pill" data-log-hit="0" style="font-size:9px;padding:1px 5px;margin-left:5px;opacity:.6" title="${esc(tr('lh.badge_idle'))}">log 0</span>`;
    return '';
  }
  // 新區塊（XN256／XN257／XN259）以 data-jump-policy 帶規則 ID，事件代理跳到規則表
  document.addEventListener('click', e => {
    const t = e.target.closest && e.target.closest('[data-jump-policy]');
    if (t) _jumpToPolicy(t.dataset.jumpPolicy);
  });

  // 接受風險標記（2026-09-24 新增）：localStorage 'fw_accepted_risks' = {[hostname]: [key,...]}，
  // key 為 computeFirewallHealth() issues[].key。依裝置 hostname 分開保存，換分析另一台裝置不會
  // 套用到別台的決定；純本機偏好，localStorage 不可用時退回空清單（等同全部未接受）
  const ACCEPTED_RISKS_LS = 'fw_accepted_risks';
  // 主機名稱當作 localStorage 物件的鍵：__proto__／constructor／prototype 會取到原型，加前綴避開（原型污染）
  function _acceptedRiskHost() { const h = (PARSED && PARSED.deviceInfo && PARSED.deviceInfo.hostname) || '-'; return /^(__proto__|constructor|prototype)$/.test(h) ? '#' + h : h; }
  function _loadAcceptedRisks() {
    try { const all = JSON.parse(localStorage.getItem(ACCEPTED_RISKS_LS) || '{}'); return Array.isArray(all[_acceptedRiskHost()]) ? all[_acceptedRiskHost()] : []; }
    catch (e) { return []; }
  }
  function _toggleAcceptedRisk(key, on) {
    try {
      const all = JSON.parse(localStorage.getItem(ACCEPTED_RISKS_LS) || '{}');
      const set = new Set(Array.isArray(all[_acceptedRiskHost()]) ? all[_acceptedRiskHost()] : []);
      if (on) set.add(key); else set.delete(key);
      if (set.size) all[_acceptedRiskHost()] = [...set]; else delete all[_acceptedRiskHost()];
      localStorage.setItem(ACCEPTED_RISKS_LS, JSON.stringify(all));
    } catch (e) { /* localStorage 不可用時靜默略過 */ }
    _doHealthCheck(true);
  }
  window._toggleAcceptedRisk = _toggleAcceptedRisk;

  // 命名規範規則（2026-09-24 新增）：localStorage 'fw_naming_rules' = {address, service, policy}，
  // 不分裝置（命名規範通常是整個團隊共用的標準）；套用後重繪稽核頁
  const NAMING_RULES_LS = 'fw_naming_rules';
  let _namingRulesMem = null; // localStorage 不可用時的本次工作階段備援
  function _loadNamingRules() {
    try { const r = JSON.parse(localStorage.getItem(NAMING_RULES_LS) || 'null'); if (r && typeof r === 'object') return r; }
    catch (e) { /* 落到記憶體備援 */ }
    return _namingRulesMem || {};
  }
  window._applyNamingRules = function() {
    const rules = {};
    ['address', 'service', 'policy'].forEach(k => { const el = document.getElementById('naming-' + k); rules[k] = el ? el.value.trim() : ''; });
    _namingRulesMem = rules;
    try { localStorage.setItem(NAMING_RULES_LS, JSON.stringify(rules)); } catch (e) { /* 不可用時由 _namingRulesMem 維持本次有效 */ }
    renderSection('audit');
  };

  // 韌體版本比對（XN19）：漏洞清單 CSV 存 localStorage 'fw_vuln_list'（不分裝置，已加入入口頁 WS_KEYS）；
  // 使用者填的版本只存記憶體（依主機名稱），設定檔版本不完整（FortiGate 只有 7.04＋build）時使用
  const FW_VULN_LS = 'fw_vuln_list';
  let _fwVulnMem = null;
  const _fwVulnVer = Object.create(null);
  function _fwVulnText() {
    try { const v = localStorage.getItem(FW_VULN_LS); if (v !== null) return v; } catch (e) { /* 落到記憶體備援 */ }
    return _fwVulnMem || '';
  }
  function _fwVulnSave(t) { _fwVulnMem = t; try { localStorage.setItem(FW_VULN_LS, t); } catch (e) { /* 不可用時由 _fwVulnMem 維持本次有效 */ } }
  // 稽核數字（XN51）：側邊欄徽章與稽核頁「N 項發現」共用；高／中風險為健康度未接受的類數，與結果列、主管摘要同源
  function _fwAuditCounts(d) {
    const pol = d.policies || [];
    const c = { sh: analyzeRuleShadowing(pol, d.addresses), db: analyzeDenyBlocking(pol, d.addresses), mg: analyzeMergeSuggestions(pol),
      un: analyzeUnusedObjects(d), co: analyzeCompliance(d), dup: analyzeExactDuplicates(pol), xv: analyzeCrossVdomInconsistency(d),
      mc: analyzeMissingComments(d), og: analyzeOversizedGroups(d), do: analyzeDuplicateObjects(d), hl: null };
    try { c.hl = computeFirewallHealth(d, _fwHealthOpts()); } catch (e) { c.hl = null; }
    const act = c.hl ? c.hl.issues.filter(i => !i.accepted) : [];
    c.hi = act.filter(i => i.sev === 'crit').length;
    c.med = act.filter(i => i.sev === 'warn').length;
    c.total = c.sh.length + c.db.length + c.mg.length + c.dup.length + c.un.unusedAddrs.length + c.un.unusedSvcs.length + c.hi + c.med + c.xv.length + c.mc.length + c.og.length + c.do.length;
    return c;
  }
  // 健康度與優先處理共用的選項（XN50）：接受風險、到期關鍵字、韌體漏洞清單與補填版本，結果列、稽核頁、報告一致
  function _fwHealthOpts() {
    return { acceptedRisks: _loadAcceptedRisks(), expiryKeywords: _loadExpiryKeywords(), vulnText: _fwVulnText(), vulnVersion: _fwVulnVer[_acceptedRiskHost()] || '' };
  }
  // 記住補填版本（UX38）：key 存在＝已啟用；分析時記憶體沒有補填值才依主機名稱帶入
  const FW_VER_LS = 'fw_vuln_ver';
  function _fwVerOn() { try { return localStorage.getItem(FW_VER_LS) !== null; } catch (e) { return false; } }
  function _fwVerSave(host, v) {
    if (!_fwVerOn() || !v) return;
    try { localStorage.setItem(FW_VER_LS, JSON.stringify(VulnCheck.verStorePut(VulnCheck.verStoreParse(localStorage.getItem(FW_VER_LS)), host, v))); } catch (e) { /* 儲存空間不可用時只存記憶體 */ }
  }
  function _fwVerRestore() {
    const h = _acceptedRiskHost();
    if (!_fwVerOn() || _fwVulnVer[h] || typeof VulnCheck === 'undefined') return;
    try { const e = VulnCheck.verStoreParse(localStorage.getItem(FW_VER_LS))[h];
      if (e && VulnCheck.verCompatible(((PARSED && PARSED.deviceInfo) || {}).firmware, e.v)) _fwVulnVer[h] = e.v; } catch (e) { /* 同上 */ }
  }
  window._fwVerRestore = _fwVerRestore;
  document.addEventListener('change', e => {
    const cb = e.target && e.target.matches && e.target.matches('#vuln-card input[data-vuln-remember]') ? e.target : null;
    if (!cb) return;
    try {
      if (cb.checked) { localStorage.setItem(FW_VER_LS, localStorage.getItem(FW_VER_LS) || '{}'); _fwVerSave(_acceptedRiskHost(), _fwVulnVer[_acceptedRiskHost()]); }
      else localStorage.removeItem(FW_VER_LS);
    } catch (err) { cb.checked = false; }
  });
  window._fwVulnApply = function() {
    const t = document.getElementById('vuln-text'), v = document.getElementById('vuln-version');
    if (t) _fwVulnSave(t.value);
    if (v) { _fwVulnVer[_acceptedRiskHost()] = v.value.trim(); _fwVerSave(_acceptedRiskHost(), v.value.trim()); }
    renderSection('audit'); renderNextBar();
    const c = document.getElementById('vuln-card'); if (c) c.scrollIntoView({ block: 'nearest' });
  };
  // 貼上 show version 輸出讀出完整版本（XN141）：寫入補填版本（只存記憶體），讀不出時提示、不改原值
  let _fwShowverMiss = false, _fwShowverText = '';
  // 可疑帳號清單（XN174）：只存記憶體，比對後重繪稽核頁
  // 設備支援期限清單（XN178）：localStorage `fw_eol_list`（入口頁 WS_KEYS），格式與交換器分析 sw_eol_list 相同
  const FW_EOL_LS = 'fw_eol_list';
  function _fwEolText() { try { return localStorage.getItem(FW_EOL_LS) || ''; } catch (e) { return ''; } }
  function _fwEolSave(t) { try { localStorage.setItem(FW_EOL_LS, t || ''); } catch (e) {} renderSection('audit'); const c = document.getElementById('fw-eol-card'); if (c) c.scrollIntoView({ block: 'nearest' }); }
  window._fwEolRun = function() { const t = document.getElementById('fw-eol-text'); _fwEolSave(t ? t.value : ''); };
  window._fwEolFile = async function(input) { const f = input.files && input.files[0]; input.value = ''; if (f) _fwEolSave((await readFile(f)).replace(/^\uFEFF/, '')); };
  window._fwEolSample = function() {
    Reporter.download(tr('eol.sample_comment') + '\nvendor,model,version,end_of_sale,end_of_support,note\nFortiGate,FGT-EXAMPLE-*,,2024-01-31,2029-01-31,example\nPaloAlto,EXAMPLE-*,10.1.*,,2026-06-30,example\n', 'firewall_lifecycle_sample.csv', 'text/csv');
  };
  // 記住清單（XN179，選用）：與 log 工具共用 localStorage `suspect_accts`（入口頁 WS_KEYS），勾選＝寫入、取消＝刪除
  const SACCT_LS = 'suspect_accts';
  function _fwSuspectOn() { try { return localStorage.getItem(SACCT_LS) !== null; } catch (e) { return false; } }
  function _fwSuspectText() {
    // 記住時以 localStorage 為準，log 工具改了清單這裡也會跟著更新（RV10-U3）
    if (_fwSuspectOn()) { try { window._fwSuspectText = localStorage.getItem(SACCT_LS) || ''; } catch (e) {} }
    if (window._fwSuspectText === undefined) { try { window._fwSuspectText = localStorage.getItem(SACCT_LS) || ''; } catch (e) { window._fwSuspectText = ''; } }
    return window._fwSuspectText;
  }
  window._fwSuspectRemember = function(cb) {
    const t = document.getElementById('fw-suspect-accts');
    try { if (cb.checked) localStorage.setItem(SACCT_LS, t ? t.value : ''); else localStorage.removeItem(SACCT_LS); } catch (e) {}
  };
  window._fwSuspectFile = async function(input) {
    const f = input.files && input.files[0]; input.value = '';
    if (!f) return;
    window._fwSuspectText = accountListFromFile(await readFile(f));
    if (_fwSuspectOn()) try { localStorage.setItem(SACCT_LS, window._fwSuspectText); } catch (e) {}
    renderSection('audit');
    const c = document.getElementById('suspect-acct-card'); if (c) c.scrollIntoView({ block: 'nearest' });
  };
  window._fwSuspectRun = function() {
    const t = document.getElementById('fw-suspect-accts');
    window._fwSuspectText = t ? t.value : '';
    if (_fwSuspectOn()) try { localStorage.setItem(SACCT_LS, window._fwSuspectText); } catch (e) {}
    renderSection('audit');
    const c = document.getElementById('suspect-acct-card'); if (c) c.scrollIntoView({ block: 'nearest' });
  };
  window._fwVulnFromShow = function() {
    const t = document.getElementById('vuln-showver');
    const p = PARSED || {}, fw = String((p.deviceInfo && p.deviceInfo.firmware) || '').replace(/^-$/, '');
    const cur = _fwVulnVer[_acceptedRiskHost()] || fw;
    const sch = VulnCheck.deviceScheme(p.vendor, cur) || VulnCheck.deviceScheme(p.vendor, '0');
    const v = t ? VulnCheck.versionFromText(t.value, sch) : '';
    _fwShowverMiss = !v; _fwShowverText = t ? t.value : '';
    if (v) { _fwVulnVer[_acceptedRiskHost()] = v; _fwVerSave(_acceptedRiskHost(), v); }
    renderSection('audit'); renderNextBar();
    _fwShowverMiss = false; _fwShowverText = '';
    const c = document.getElementById('vuln-card'); if (c) c.scrollIntoView({ block: 'nearest' });
  };
  window._fwVulnFile = async function(input) {
    const f = input.files && input.files[0]; input.value = '';
    if (!f) return;
    _fwVulnSave((await readFile(f)).replace(/^\uFEFF/, ''));
    renderSection('audit'); renderNextBar();
  };
  window._fwVulnSample = function() {
    Reporter.download(tr('vuln.sample_comment') + '\n' + VulnCheck.CSV_HEADER + '\nfortios,FortiOS SSL-VPN,7.2.0-7.2.6;7.4.0-7.4.2,7.2.7;7.4.3,CVE-0000-00000,critical,no,example only\n', 'firmware_vulnerability_sample.csv', 'text/csv');
  };

  // 到期關鍵字（第十二輪 MF）：localStorage 'fw_expiry_keywords'，比照命名規範不分裝置；空字串用預設
  const EXPIRY_KW_LS = 'fw_expiry_keywords';
  let _expiryKwMem = null;
  function _loadExpiryKeywords() {
    try { const v = localStorage.getItem(EXPIRY_KW_LS); if (v !== null) return v; } catch (e) { /* 落到記憶體備援 */ }
    return _expiryKwMem || '';
  }
  window._applyExpiryKeywords = function() {
    const el = document.getElementById('expiry-keywords');
    const v = el ? el.value.trim() : '';
    _expiryKwMem = v;
    try { localStorage.setItem(EXPIRY_KW_LS, v); } catch (e) { /* 不可用時由 _expiryKwMem 維持本次有效 */ }
    renderSection('audit');
    renderNextBar();
  };

  // 健康度歷史（2026-09-24 新增）：比照 switch_analyzer 既有 switch_analyzer_health_history_v1，
  // 依 hostname 分開存放、每台最多 20 筆（新到舊）。記錄的是畫面上顯示的分數（已排除接受風險）；
  // 只有使用者按「執行健康度檢查」才記錄一筆，勾選接受風險／清除歷史造成的重繪不記錄，避免同一次
  // 檢查產生多個點污染趨勢
  const FW_HEALTH_HISTORY_LS = 'firewall_analyzer_health_history_v1';
  function _loadFwHealthHistory() {
    try { const all = JSON.parse(localStorage.getItem(FW_HEALTH_HISTORY_LS) || '{}'); return Array.isArray(all[_acceptedRiskHost()]) ? all[_acceptedRiskHost()] : []; }
    catch (e) { return []; }
  }
  function _saveFwHealthHistory(score, grade) {
    try {
      const all = JSON.parse(localStorage.getItem(FW_HEALTH_HISTORY_LS) || '{}');
      const arr = Array.isArray(all[_acceptedRiskHost()]) ? all[_acceptedRiskHost()] : [];
      arr.unshift({ score, grade, ts: Date.now() });
      all[_acceptedRiskHost()] = arr.slice(0, 20);
      localStorage.setItem(FW_HEALTH_HISTORY_LS, JSON.stringify(all));
    } catch (e) { /* localStorage 不可用時靜默略過 */ }
  }
  function _clearFwHealthHistory() {
    try {
      const all = JSON.parse(localStorage.getItem(FW_HEALTH_HISTORY_LS) || '{}');
      delete all[_acceptedRiskHost()];
      localStorage.setItem(FW_HEALTH_HISTORY_LS, JSON.stringify(all));
    } catch (e) { /* 同上 */ }
    _doHealthCheck(true);
  }
  window._clearFwHealthHistory = _clearFwHealthHistory;
  window._loadAcceptedRisks = _loadAcceptedRisks;

  function _doHealthCheck(skipRecord) {
    if (!PARSED) return;
    // 接受風險、到期關鍵字變更後重算時，結果提示列的分數一併更新
    renderNextBar();
    const btn = document.getElementById('health-btn');
    if (btn) btn.textContent = tr('health.recheck');
    const accepted = _loadAcceptedRisks();
    const res = computeFirewallHealth(PARSED, Object.assign(_fwHealthOpts(), { acceptedRisks: accepted }));
    const rawScore = res.rawScore;
    // onclick="_doHealthCheck()" 傳入的是 undefined，事件物件不會傳進來，故以 !== true 判斷
    if (skipRecord !== true) _saveFwHealthHistory(res.score, res.grade);
    const history = _loadFwHealthHistory();
    const sevColors = {crit:'var(--red)', warn:'var(--yellow)', info:'var(--accent)'};
    const sevIcon = {crit:'🔴', warn:'🟡', info:'🔵'};
    let h = `<div style="display:flex;align-items:center;gap:14px;margin-bottom:12px">
      <div style="font-size:48px;font-weight:700;color:${res.gradeColor};line-height:1">${res.grade}</div>
      <div><div style="font-size:13px;color:var(--text-dim)">${tr('health.title')}</div>
      <div style="font-size:20px;font-weight:600;color:${res.gradeColor}">${res.score} / 100</div>
      ${rawScore !== res.score ? `<div style="font-size:11px;color:var(--text-dim)">${esc(tr('health.raw_score').replace('{score}', rawScore))}</div>` : ''}</div>
    </div>`;
    if (!res.issues.length) {
      h += `<div style="color:var(--green);font-size:13px">${tr('health.ok')}</div>`;
    } else {
      h += res.issues.map(i => `<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;padding:6px 10px;background:var(--surface2);border-radius:6px;border-left:3px solid ${sevColors[i.sev]||'var(--border)'}${i.accepted ? ';opacity:.55' : ''}">
        <span style="font-size:14px">${sevIcon[i.sev]||''}</span>
        <span style="font-size:13px;color:var(--text)${i.accepted ? ';text-decoration:line-through' : ''}">${esc(i.label)}</span>
        <span style="margin-left:auto;font-size:12px;color:var(--text-dim)">${i.count}${i.capped ? ` <span title="${esc(tr('health.capped_tip'))}">(${esc(tr('health.capped_mark'))})</span>` : ''}</span>
        <label style="font-size:11px;color:var(--text-dim);display:flex;align-items:center;gap:3px;cursor:pointer" title="${esc(tr('health.accept_risk_tip'))}"><input type="checkbox" ${i.accepted ? 'checked' : ''} onchange="_toggleAcceptedRisk(${JSON.stringify(i.key).replace(/&/g,'&amp;').replace(/"/g,'&quot;')}, this.checked)">${esc(tr('health.accept_risk'))}</label>
      </div>`).join('');
    }
    if (history.length > 1) {
      h += `<div style="margin-top:14px;padding-top:10px;border-top:1px solid var(--border)">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
          <span style="font-size:11px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${esc(tr('health.history_title'))}</span>
          <button class="btn btn-ghost btn-sm" onclick="_clearFwHealthHistory()">${esc(tr('health.history_clear_btn'))}</button>
        </div>
        ${buildHealthSparklineSVG(history)}
      </div>`;
    }
    const el = document.getElementById('health-result');
    if (el) el.innerHTML = h;
  }
  window._doHealthCheck = _doHealthCheck;

  // ── 合規基準快照 + drift 比對（2026-09-15 新增）────────────────────────
  // 快照僅存 analyzeCompliance() findings 陣列＋裝置識別中繼資料，非整份 parsed（與既有
  // 「上傳新舊設定檔比較」diffConfigs() 語意區隔——那個比的是設定檔本身）。本工具目前無匯入
  // JSON 分析結果的既有前例，此為新增但風險低（純本機 JSON.parse()，無外部請求）。
  window._saveComplianceBaseline = function() {
    if (!PARSED) return;
    const snapshot = {
      _baselineVersion: 1,
      savedAt: new Date().toISOString(),
      deviceInfo: { vendor: PARSED.vendor, hostname: (PARSED.deviceInfo||{}).hostname, firmware: (PARSED.deviceInfo||{}).firmware },
      findings: analyzeCompliance(PARSED),
    };
    Reporter.download(JSON.stringify(snapshot, null, 2), `fw_compliance_baseline_${(PARSED.deviceInfo||{}).hostname||'device'}_${dateStr()}.json`, 'application/json');
  };
  window._compareComplianceBaseline = function(input) {
    const file = input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      let baseline;
      try { baseline = JSON.parse(reader.result); }
      catch (e) { alert(tr('baseline.import_invalid')); return; }
      if (!baseline || !Array.isArray(baseline.findings)) { alert(tr('baseline.import_invalid')); return; }
      if (!PARSED) return;
      const newFindings = analyzeCompliance(PARSED);
      const diffResult = diffCompliance(baseline.findings, newFindings);
      COMPLIANCE_DIFF_RESULT = diffResult;
      const statusEl = $('baseline-status');
      if (statusEl) statusEl.textContent = tr('baseline.compared_at').replace('{time}', baseline.savedAt ? tkDateTime(baseline.savedAt, true) : '-');
      const resEl = $('baseline-diff-result');
      if (resEl) resEl.innerHTML = buildComplianceDiffHtml(diffResult);
    };
    reader.readAsText(file, 'UTF-8');
    input.value = '';
  };

  // ── Converter ─────────────────────────────────────────────────
  function buildConvVdomSelector(parsed) {
    const sel = $('conv-vdom-sel');
    if (!sel) return;
    const names = parsed?._vdomNames || [];
    const allBtn = $('conv-vdom-all');
    if (!parsed?._isMultiVdom || names.length <= 1) {
      sel.style.display = 'none';
      if (allBtn) allBtn.style.display = 'none';
      return;
    }
    sel.style.display = '';
    if (allBtn) allBtn.style.display = '';
    // 2026-09 資安審查修復：VDOM 名稱未跳脫即塞進 <option value="...">，見 buildVdomBar() 同批修復
    // 多 VDOM 必須逐一轉換（XN38）：各 VDOM 的網段與路由表可能重疊，合併成一台會衝突
    sel.innerHTML = `<option value="">${tr('conv.vdom_pick')}</option>`
      + names.map(n=>`<option value="${esc(n)}">${tr('conv.single_vdom_prefix')}${esc(n)}</option>`).join('');
  }

  function updateConvButtons(){
    const vendors=['fortigate','sophos','checkpoint','paloalto','juniper','pfsense','sonicwall','mikrotik','ciscoasa','ciscoftd'];
    const vendorNames={fortigate:'FortiGate',sophos:'Sophos XG',checkpoint:'Check Point',paloalto:'Palo Alto',juniper:'Juniper',pfsense:'pfSense',sonicwall:'SonicWall',mikrotik:'MikroTik',ciscoasa:'Cisco ASA',ciscoftd:'Cisco FTD'};
    const grid=$('conv-matrix');
    if(!grid)return;
    let html='';
    vendors.forEach(src=>{
      vendors.filter(dst=>dst!==src).forEach(dst=>{
        const _vmap={fortigate:'f',sophos:'s',checkpoint:'c',paloalto:'p',juniper:'j',pfsense:'x',sonicwall:'w',mikrotik:'m',ciscoasa:'a',ciscoftd:'t'}; const hasSrc=ST.raw[_vmap[src]||'f'];
        // ciscoasa/ciscoftd 兩者 slice(0,4) 皆為 "cisc"，若 PARSED.vendor 含 "Cisco" 字樣會
        // 讓兩個按鈕同時被誤判為 active（2026-09 全功能審查發現，僅影響外觀高亮，不影響實際轉換）
        const _vLower=(PARSED?.vendor||'').toLowerCase();
        const active=PARSED&&(CONV_SRC_VENDOR===src||(
          src==='ciscoasa'?_vLower.includes('asa'):
          src==='ciscoftd'?_vLower.includes('ftd'):
          _vLower.includes(src.slice(0,4))
        ));
        html+=`<button class="conv-btn ${active?'conv-btn-active':''}" onclick="doConvert('${src}','${dst}')" onmouseenter="previewConversionLoss('${src}','${dst}')" onfocus="previewConversionLoss('${src}','${dst}')" onmouseleave="clearConversionPreview()" onblur="clearConversionPreview()" ${(!PARSED||!hasSrc)?'disabled':''}>
          <span class="conv-vendor conv-${src}">${vendorNames[src]}</span>
          <span class="conv-arrow">→</span>
          <span class="conv-vendor conv-${dst}">${vendorNames[dst]}</span>
        </button>`;
      });
    });
    grid.innerHTML=html;
    // Auto-filter if source vendor is known
    if (CONV_SRC_VENDOR && CONV_SRC_VENDOR !== 'unknown') {
      const sel = $('conv-src-filter');
      if (sel && !sel.value) {
        sel.value = CONV_SRC_VENDOR;
        setTimeout(() => filterConvMatrix(CONV_SRC_VENDOR), 50);
      }
    }
    _wzRender();
  }
  window.updateConvButtons=updateConvButtons;

  // Converter 來源設定檔 raw 文字／parser 對照表（2026-09-14 抽成共用 helper）：doConvert()
  // 與轉換前預覽 previewConversionLoss() 都需要「依 srcVendor 解析出對應的 srcParsed」這段
  // 邏輯，原本只存在 doConvert() 內部，抽出後兩處共用同一份定義，避免走鐘
  function _convRawMap(){
    return {fortigate:ST.raw.f,sophos:ST.raw.s,checkpoint:ST.raw.c,paloalto:ST.raw.p,juniper:ST.raw.j,pfsense:ST.raw.x,sonicwall:ST.raw.w,mikrotik:ST.raw.m,ciscoasa:ST.raw.a,ciscoftd:ST.raw.t,zyxel:ST.raw.z,edgerouter:ST.raw.r,openwrt:ST.raw.u};
  }
  function _convParserMap(){
    return {fortigate:()=>FortigateParser.parse(ST.raw.f),sophos:()=>SophosParser.parse(ST.raw.s),checkpoint:()=>CheckpointParser.parse(ST.raw.c),paloalto:()=>PaloAltoParser.parse(ST.raw.p),juniper:()=>JuniperParser.parse(ST.raw.j),pfsense:()=>PfsenseParser.parse(ST.raw.x),sonicwall:()=>SonicWallParser.parse(ST.raw.w),mikrotik:()=>MikrotikParser.parse(ST.raw.m),ciscoasa:()=>CiscoASAParser.parse(ST.raw.a),ciscoftd:()=>CiscoFTDParser.parse(ST.raw.t),zyxel:()=>ZyxelParser.parse(ST.raw.z),edgerouter:()=>EdgeRouterParser.parse(ST.raw.r),openwrt:()=>OpenWrtParser.parse(ST.raw.u)};
  }
  function _resolveSrcParsed(srcVendor){
    const rawMap=_convRawMap(), parserMap=_convParserMap();
    return (rawMap[srcVendor]&&parserMap[srcVendor]) ? parserMap[srcVendor]() : PARSED;
  }
  // 轉換警語 HTML（資料遺失欄位 + 轉換注意事項，2026-09-14 抽成共用 helper）：doConvert() 實際
  // 轉換後與 previewConversionLoss()（滑鼠移入轉換按鈕時的預覽）共用同一份判斷邏輯
  function buildConversionWarningsHtml(srcParsed, targetVendor, opts){
    let html='';
    const lossFields=Converter.getConversionLoss(srcParsed,targetVendor);
    if(lossFields.length){
      html+=`<span style="color:var(--orange)">${tr('conv.data_loss_warning').replace('{list}',lossFields.join(', '))}</span>`;
    }
    const caveats=Converter.getConversionCaveats(srcParsed, targetVendor, opts, tr);
    if(caveats.length){
      html+=(html?'<br>':'')+`<span style="color:var(--text-dim);font-size:12px">⚠️ ${caveats.map(esc).join('<br>⚠️ ')}</span>`;
    }
    return html;
  }
  // 轉換前功能流失預覽（2026-09-14 新增）：滑鼠移入/focus 轉換按鈕時，不等實際點擊轉換，先用
  // 與 doConvert() 相同的來源解析邏輯呼叫共用 buildConversionWarningsHtml()，讓使用者下決定前
  // 就能看到會遺失哪些欄位／需要注意什麼；解析失敗（如尚未上傳對應廠牌設定檔）靜默略過，不
  // 影響既有畫面，等實際點擊 doConvert() 時仍會依既有流程顯示正式錯誤訊息
  function previewConversionLoss(srcVendor, targetVendor){
    if(!PARSED)return;
    const el=$('conv-preview-status');
    if(!el)return;
    try{
      const srcParsed=_resolveSrcParsed(srcVendor);
      const warnHtml=buildConversionWarningsHtml(srcParsed, targetVendor);
      el.innerHTML=warnHtml || `<span style="color:var(--green)">${tr('conv.preview_no_issues')}</span>`;
    }catch(e){ /* 預覽失敗不影響既有畫面，靜默略過 */ }
  }
  window.previewConversionLoss=previewConversionLoss;
  function clearConversionPreview(){
    const el=$('conv-preview-status');
    if(el)el.innerHTML='';
  }
  window.clearConversionPreview=clearConversionPreview;
  // 設定轉換模組延後載入（RV22，243KB，只有轉換頁與轉換後的下載用到）：開頁後空閒時與進入轉換頁時預載，
  // 轉換入口若尚未載入完成就等載入後再執行
  function _fwEnsureConverter(){
    return typeof Converter!=='undefined' ? Promise.resolve() : tkLoadScript('js/firewall/firewall-analyzer-converter.js');
  }
  window._fwEnsureConverter=_fwEnsureConverter;
  window.addEventListener('load',()=>setTimeout(()=>{ _fwEnsureConverter().catch(()=>{}); },1500));
  function doConvert(srcVendor, targetVendor){
    if(typeof Converter==='undefined'){ _fwEnsureConverter().then(()=>doConvert(srcVendor,targetVendor),()=>showErr('converter load failed')); return; }
    if(!PARSED){showErr(tr('err.upload_first'));return;}
    CONV_TARGET=targetVendor;
    if(_wz.target!==targetVendor){ _wz.target=targetVendor; _wz.model=''; }
    try{
      const rawMap=_convRawMap();
      let srcParsed=_resolveSrcParsed(srcVendor);
      // 多 VDOM 來源必須先選一個 VDOM（XN38），轉成任何廠牌（含 FortiGate）都一樣
      const convVdom = $('conv-vdom-sel')?.value || '';
      const multiVdom = !!(srcParsed._isMultiVdom && (srcParsed._vdomNames || []).length > 1);
      if (multiVdom && !convVdom) {
        CONV_RESULT = '';
        $('conv-dst').value = '';
        $('conv-status').innerHTML = `<span style="color:var(--orange)">${tr('conv.vdom_required')}</span>`;
        $('conv-vdom-sel')?.focus();
        _pmRender(null); _vfRender(null);
        return;
      }
      if (convVdom) srcParsed = Converter.vdomSlice(srcParsed, convVdom);
      // 目標型號埠對應（XN38）：來源或目標換了就重設；對應只存記憶體
      if (_pm.src !== srcVendor || _pm.target !== targetVendor || _pm.vdom !== convVdom) Object.assign(_pm, { src: srcVendor, target: targetVendor, vdom: convVdom, model: '', map: null, applied: null, appliedModel: '', csvMsg: '', verify: null, auditCmp: null });
      _pm.parsed = srcParsed;
      const convInput = _pm.applied ? FwPortMap.applyMap(srcParsed, _pm.applied, targetVendor) : srcParsed;
      _pm.convInput = convInput;  // 匯入包（Sophos XML API）依套用埠對應後的轉換來源產生（XN148）
      CONV_RESULT=Converter.convert(convInput,targetVendor);
      const vendorNames={fortigate:'FortiGate 7.4',sophos:'Sophos XGS XML',checkpoint:'Check Point Gaia',paloalto:'Palo Alto XML',juniper:'Juniper SRX Junos',pfsense:'pfSense config.xml',sonicwall:'SonicOS <6.2 XML',mikrotik:'RouterOS script',ciscoasa:'Cisco ASA CLI',ciscoftd:'Cisco FTD CLI'};
      $('conv-src-label').textContent=`${vendorNames[srcVendor]||srcVendor} ${tr('conv.src_suffix')}`;
      $('conv-dst-label').textContent=`${vendorNames[targetVendor]||targetVendor} ${tr('conv.dst_suffix')}`;
      $('conv-src').value=rawMap[srcVendor]||JSON.stringify(srcParsed,null,2);
      $('conv-dst').value=CONV_RESULT;
      let convStatusHtml=`<span style="color:var(--green)">${tr('conv.done')}</span> — ${CONV_RESULT.split('\n').length} ${tr('conv.lines_unit')}  |  ${(CONV_RESULT.length/1024).toFixed(1)} KB`
        +` <button type="button" class="btn btn-ghost btn-sm" data-conv-report style="margin-left:8px">📄 ${tr('crpt.download')}</button>`
        +(()=>{ /* 匯入包（XN146／XN147）：逐行執行的廠牌為順序包，整份載入的廠牌為說明包 */
          const k=window.ToolkitData&&Converter.importPackKind?Converter.importPackKind(targetVendor):null; if(!k) return '';
          const bk=k==='order'?'imp.btn':'imp.btn_guide';
          return ` <button type="button" class="btn btn-ghost btn-sm" data-conv-pack style="margin-left:8px" title="${esc(tr(bk+'_tip'))}">📦 ${tr(bk)}</button>`; })();
      const warnHtml=buildConversionWarningsHtml(srcParsed, targetVendor, _pm.applied ? { portModel: _pm.appliedModel } : null);
      if(warnHtml)convStatusHtml+='<br>'+warnHtml;
      if(convVdom)convStatusHtml+=`<br><span style="color:var(--text-dim);font-size:12px">⚠️ ${tr('conv.vdom_warn').replace('{vdom}',esc(convVdom))}</span>`;
      $('conv-status').innerHTML=convStatusHtml;
      _pmRender(targetVendor);
      _vfRender(convInput, targetVendor);
      clearConversionPreview();
      // Highlight active button
      document.querySelectorAll('.conv-btn').forEach(b=>b.classList.remove('conv-btn-running'));
      const btn=document.querySelector(`.conv-btn[onclick="doConvert('${srcVendor}','${targetVendor}')"]`);
      if(btn)btn.classList.add('conv-btn-running');
    }catch(err){
      $('conv-status').innerHTML=`<span style="color:var(--red)">${tr('conv.failed')} ${esc(err.message)}</span>`;
      console.error(err);
    }
  }
  window.doConvert=doConvert;

  // ── 目標型號埠對應（XN38）與轉換驗證（XN40）────────────────────────────────────
  // _pm：src／target／vdom（目前的轉換路徑）、parsed（VDOM 篩選後、套用對應前的來源）、model、map（畫面上的對應）、applied（已套用的對應）
  const _pm = { src: '', target: '', vdom: '', parsed: null, model: '', map: null, applied: null, appliedModel: '' };
  const _CONV_NAMES = {fortigate:'FortiGate',sophos:'Sophos',checkpoint:'Check Point',paloalto:'Palo Alto',juniper:'Juniper SRX',pfsense:'pfSense',sonicwall:'SonicWall',mikrotik:'MikroTik',ciscoasa:'Cisco ASA',ciscoftd:'Cisco FTD',zyxel:'Zyxel',edgerouter:'EdgeRouter',openwrt:'OpenWrt'};
  // ── 轉換精靈（XN47）：來源 → 目標廠牌與型號 → 埠對應 → 驗證 → 下載；矩陣保留在「進階」 ──────────
  // _wz：精靈選單目前的選擇（只存記憶體）；轉換後的狀態一律讀 _pm／CONV_RESULT
  const _wz = { target: '', model: '', auto: '' };
  function _wzSrc(){ return PARSED && CONV_SRC_VENDOR && _convRawMap()[CONV_SRC_VENDOR] ? CONV_SRC_VENDOR : ''; }
  function _wzState(){
    const src=_wzSrc(), sel=$('conv-vdom-sel');
    const vdomNeeded=!!(PARSED&&PARSED._isMultiVdom&&(PARSED._vdomNames||[]).length>1);
    const converted=!!(src&&CONV_RESULT&&_wz.target&&CONV_TARGET===_wz.target&&_pm.src===src&&_pm.target===_wz.target);
    return { src, srcOk:!!src, vdomNeeded, vdomPicked:!!(sel&&sel.value), converted,
      modelChosen:converted&&!!_pm.model, applied:converted&&!!_pm.applied, verify:converted?(_pm.verify||null):null };
  }
  function _wzRender(){
    const stepsEl=$('conv-wz-steps');
    if(!stepsEl||typeof convWizardSteps==='undefined')return;
    const st=_wzState(), steps=convWizardSteps(st);
    stepsEl.innerHTML=buildConvWizardStepsHtml(steps);
    // 來源
    let srcTxt='';
    if(!PARSED) srcTxt=tr('msg.no_data_yet');
    else if(!st.srcOk) srcTxt=tr('wz.src_unsupported').replace('{vendor}',esc(PARSED.vendor||CONV_SRC_VENDOR||''));
    else {
      const sm=FwPortMap.detectSourceModel(PARSED);
      srcTxt=tr('wz.src').replace('{vendor}',esc(_CONV_NAMES[st.src]||st.src))+(sm?' · '+esc((FwPortMap.getModel(sm.vendor,sm.id)||{}).label||sm.id):'');
    }
    $('conv-wz-src').innerHTML=srcTxt;
    // 目標廠牌：轉換器支援的 13 家，扣掉來源
    const tSel=$('conv-wz-target');
    if(_wz.target===st.src)_wz.target='';
    tSel.innerHTML=`<option value="">—</option>`+Object.keys(_CONV_NAMES).filter(v=>v!==st.src).map(v=>`<option value="${v}"${v===_wz.target?' selected':''}>${esc(_CONV_NAMES[v])}</option>`).join('');
    tSel.disabled=!st.srcOk;
    // 目標型號（選填）：轉換後與埠對應卡片的選擇同步
    const models=_wz.target?FwPortMap.modelsOf(_wz.target):[];
    const cur=st.converted?_pm.model:_wz.model;
    const mSel=$('conv-wz-model');
    mSel.innerHTML=`<option value="">${tr('wz.model_none')}</option>`+models.map(m=>`<option value="${esc(m.id)}"${m.id===cur?' selected':''}>${esc(tkFwModelLabel(m))}</option>`).join('');
    if(typeof tkSelectFilter==='function')tkSelectFilter(mSel);   // 型號多時可輸入篩選（UX79）
    mSel.style.display=$('conv-wz-model-lbl').style.display=models.length?'':'none';
    const fit=_wzFitText(st, models, cur);
    _repRender(st);
    $('conv-wz-go').disabled=!st.srcOk||!_wz.target;
    $('conv-wz-dl').style.display=st.converted?'inline-flex':'none';
    $('conv-wz-bundle').hidden=!(st.converted&&_pm.model&&window.ToolkitData); $('conv-wz-bundle').title=tr('wz.dl_bundle_d');
    // 下一步提示：第一個尚未完成的步驟
    const next=steps.find(x=>x.status!=='done'&&x.status!=='skip');
    const hintKey={blocked:'wz.hint_blocked'}[next&&next.status]||(next?{source:'wz.hint_vdom',target:'wz.hint_target',portmap:'wz.hint_portmap',verify:'wz.hint_verify',download:'wz.hint_download'}[next.key]:'');
    // 型號放得下的提示與下一步提示合併成一行（UX81）：已選目標廠牌時下一步只說「按開始轉換」
    const hk=hintKey==='wz.hint_target'&&_wz.target?'wz.hint_go':hintKey;
    const parts=[];
    if(fit)parts.push(`<span style="color:${fit.warn?'var(--orange)':'var(--text-dim)'}">${esc(fit.t)}</span>`);
    if(hk)parts.push(`<span style="color:${next.status==='warn'||next.status==='blocked'?'var(--orange)':'var(--text-dim)'}">${tr(hk)}</span>`);
    $('conv-wz-hint').innerHTML=parts.join('<span style="color:var(--text-dim)"> · </span>');
  }
  // 型號放得下目前設定（XN271）：選目標廠牌時自動選放得下的最小型號，選到放不下的型號時提示
  function _wzNeed(){ return PARSED&&typeof FwPortMap.portNeed==='function'?FwPortMap.portNeed(PARSED):null; }
  function _wzAutoModel(target){
    const need=_wzNeed(); if(!need||!need.ports)return '';
    const f=FwPortMap.fitModels(PARSED,target,need).find(x=>x.fit);
    return f?f.model.id:'';
  }
  function _wzFitText(st, models, cur){
    const need=st.srcOk&&models.length?_wzNeed():null;
    if(!need||!need.ports)return null;
    const fit=FwPortMap.fitModels(PARSED,_wz.target,need), mine=cur&&fit.find(x=>x.model.id===cur);
    const n=need.ports, fx=need.fast?tr('wz.fit_fast').replace('{n}',need.fast):'';
    let t, warn=false;
    if(!fit.some(x=>x.fit)){ t=tr('wz.fit_none').replace('{n}',n); warn=true; }
    else if(mine&&!mine.fit){ t=tr('wz.fit_small').replace('{d}',mine.data).replace('{n}',n); warn=true; }
    else if(mine&&_wz.auto===cur) t=tr('wz.fit_auto').replace('{n}',n);
    else t=tr('wz.fit_need').replace('{n}',n);
    return {t:t+fx, warn};
  }
  // 汰換建議略過使用者支援期限清單（fw_eol_list）上已終止、即將終止或已停售的型號（UX82）；
  // 清單的廠牌欄可寫 parser 廠牌字串（fortigate、cisco asa）或畫面上的名稱（Palo Alto）
  function _fwReplPlan(p){
    let skip=null;
    if(typeof invParseEolCsv==='function'){
      const ents=invParseEolCsv(_fwEolText()).entries;
      if(ents.length){ const now=new Date(); skip=(v,id)=>[FwPortMap.vendorName(v),_CONV_NAMES[v]].filter(Boolean).some(vn=>{const r=invEolCheck([{vendor:vn,model:id,version:''}],ents,now)[0];return r&&/^(expired|soon|eos)$/.test(r.status);}); }
    }
    return FwPortMap.replacementPlan(p,skip);
  }
  // 候選型號在支援期限清單上的日期（XN284）：回傳 {eos, eol}（YYYY-MM-DD），清單沒有項目時回傳 null、對不到時兩者為空字串
  function _fwReplEolOf(){
    if(typeof invParseEolCsv!=='function')return null;
    const ents=invParseEolCsv(_fwEolText()).entries; if(!ents.length)return null;
    const now=new Date(), d=x=>x?x.toISOString().slice(0,10):'';
    return (v,id)=>{
      for(const vn of [FwPortMap.vendorName(v),_CONV_NAMES[v]].filter(Boolean)){
        const r=invEolCheck([{vendor:vn,model:id,version:''}],ents,now)[0];
        if(r&&r.match)return { eos:d(r.match.endOfSale), eol:d(r.match.endOfSupport) };
      }
      return { eos:'', eol:'' };
    };
  }
  const _fwEolCell=x=>x&&(x.eos||x.eol)?[x.eos?tr('rep.eos_d').replace('{d}',x.eos):'',x.eol?tr('rep.eol_d').replace('{d}',x.eol):''].filter(Boolean).join(' · '):'—';
  // 略過說明（UX83）：列出各廠牌略過的型號數，如「FortiGate ×64、Palo Alto ×2」
  function _repSkippedText(plan){
    if(!plan||!plan.skipped)return '';
    const by=plan.skippedBy||{};
    const list=Object.keys(by).sort((a,b)=>by[b]-by[a]).map(v=>`${_CONV_NAMES[v]||v} ×${by[v]}`);
    return tr('rep.skipped').replace('{list}',tkJoin(list)).replace('{n}',plan.skipped);
  }
  // 汰換型號建議（XN270）：同廠牌放得下的較小型號＋其他廠牌各一個放得下的最小型號，可直接帶到精靈或防火牆設定產生器
  function _repRender(st){
    const box=$('conv-replace'), body=$('conv-replace-body'); if(!box||!body)return;
    const plan=st.srcOk&&typeof FwPortMap.replacementPlan==='function'?_fwReplPlan(PARSED):null;
    box.hidden=!plan||!plan.need.ports||(!plan.same.length&&!plan.other.length);
    if(box.hidden){ body.innerHTML=''; return; }
    const need=plan.need, fx=need.fast?tr('wz.fit_fast').replace('{n}',need.fast):'';
    const src=need.source?FwPortMap.getModel(need.source.vendor,need.source.id):null;
    const moreOpen=!!body.querySelector('details.conv-rep-more[open]'); // 重繪時保留展開狀態
    const eolOf=_fwReplEolOf();
    const row=x=>{
      const conv=x.vendor!==st.src&&_CONV_NAMES[x.vendor];
      return `<tr><td>${esc(_CONV_NAMES[x.vendor]||x.vendor)}</td><td>${esc(tkFwModelLabel(x.model))}</td>${eolOf?`<td data-rep-eol>${esc(_fwEolCell(eolOf(x.vendor,x.model.id)))}</td>`:''}<td class="conv-rep-act">`+
        (conv?`<button type="button" class="btn btn-ghost btn-sm" data-rep-conv="${esc(x.vendor)}" data-rep-model="${esc(x.model.id)}">${esc(tr('rep.convert'))}</button> `:'')+
        `<button type="button" class="btn btn-ghost btn-sm" data-rep-gen="${esc(x.vendor)}" data-rep-model="${esc(x.model.id)}">${esc(tr('rep.gen'))}</button> `+
        `<button type="button" class="btn btn-ghost btn-sm" data-rep-wo="${esc(x.vendor)}" data-rep-model="${esc(x.model.id)}">${esc(tr('rep.wo'))}</button></td></tr>`;
    };
    const tbl=(title,xs)=>xs.length?(title?`<div class="conv-rep-sub">${esc(title)}</div>`:'')+`<div class="table-wrap"><table class="conv-rep-tbl"><thead><tr><th>${esc(tr('rep.col_vendor'))}</th><th>${esc(tr('rep.col_model'))}</th>${eolOf?`<th>${esc(tr('rep.col_eol'))}</th>`:''}<th></th></tr></thead><tbody>${xs.map(row).join('')}</tbody></table></div>`:'';
    body.innerHTML=`<div class="conv-wz-hint" style="margin-top:4px">${esc(tr('rep.need').replace('{n}',need.ports)+fx)}${src?' · '+esc(tr('rep.current').replace('{m}',tkFwModelLabel(src))):''}</div>`+
      tbl(tr('rep.same'),plan.same)+tbl(tr('rep.other'),plan.other.slice(0,3))+
      (plan.other.length>3?`<details class="conv-rep-more"${moreOpen?' open':''}><summary>${esc(tr('rep.more').replace('{n}',plan.other.length-3))}</summary>${tbl('',plan.other.slice(3))}</details>`:'')+
      (plan.skipped?`<div class="conv-wz-hint" data-rep-skipped="${plan.skipped}">${esc(_repSkippedText(plan))}</div>`:'')+`<div class="conv-wz-hint">${esc(tr('rep.note'))}</div>`+
      `<div class="conv-rep-exp"><button type="button" class="btn btn-ghost btn-sm" data-rep-export="csv">${esc(tr('rep.export_csv'))}</button> <button type="button" class="btn btn-ghost btn-sm" data-rep-export="md">${esc(tr('rep.export_md'))}</button></div>`;
  }
  // 汰換建議匯出（XN275）：需求說明＋各候選型號（CSV 儲存格經 tkCsvCell、Markdown 經 _mdCell）
  function _repExport(kind){
    const plan=PARSED&&_fwReplPlan(PARSED); if(!plan)return;
    const need=plan.need, src=need.source?FwPortMap.getModel(need.source.vendor,need.source.id):null;
    const head=tr('rep.need').replace('{n}',need.ports)+(need.fast?tr('wz.fit_fast').replace('{n}',need.fast):'')+(src?' · '+tr('rep.current').replace('{m}',tkFwModelLabel(src)):'');
    const skipLine=_repSkippedText(plan);
    const eolOf=_fwReplEolOf();
    const cols=[tr('rep.col_group'),tr('rep.col_vendor'),tr('rep.col_model'),tr('rep.col_ports'),tr('rep.col_summary')].concat(eolOf?[tr('rep.col_eos_date'),tr('rep.col_eol_date')]:[]);
    const rows=FwPortMap.replacementRows(plan).map(r=>{ const e=eolOf?eolOf(r.vendor,r.model):null;
      return [tr(r.group==='same'?'rep.same':'rep.other'),_CONV_NAMES[r.vendor]||r.vendor,r.model,r.data,r.summary].concat(e?[e.eos,e.eol]:[]); });
    const host=String((PARSED.deviceInfo&&PARSED.deviceInfo.hostname)||'firewall').replace(/[^\w.-]+/g,'_');
    if(kind==='csv') dlTxt('\ufeff'+[[head]].concat(skipLine?[[skipLine]]:[],[cols],rows).map(r=>r.map(tkCsvCell).join(',')).join('\r\n'),`replacement_${host}.csv`);
    else dlTxt(`# ${tr('rep.title')}\n\n${head}\n\n${skipLine?skipLine+'\n\n':''}| ${cols.map(_mdCell).join(' | ')} |\n|${cols.map(()=>'---').join('|')}|\n`+rows.map(r=>`| ${r.map(_mdCell).join(' | ')} |`).join('\n')+`\n\n${tr('rep.note')}\n`,`replacement_${host}.md`);
  }
  window._repExport=_repExport;
  // 汰換工單（XN285）：目標型號的建議埠對應、未對應的埠、警示、需複查的參照數與轉換驗證摘要（Markdown）
  // 工單 Markdown（XN288 拆出，交接包共用）：map 為已套用的埠對應（選填），回傳 {md, name} 或 null
  function _repWorkOrderMd(target, modelId, map){
    if(!PARSED)return null;
    const wo=FwPortMap.replacementWorkOrder(PARSED,target,modelId,map); if(!wo)return null;
    const need=wo.need, src=need.source?FwPortMap.getModel(need.source.vendor,need.source.id):null;
    const host=String((PARSED.deviceInfo&&PARSED.deviceInfo.hostname)||'firewall');
    const vn=_CONV_NAMES[target]||target, eolOf=_fwReplEolOf(), e=eolOf?eolOf(target,modelId):null;
    const colon=tkCjkUi()?'：':': '; // UX84：欄名冒號依介面語言
    const md=[`# ${tr('rep.wo_title')}`,'',
      `- ${tr('rep.wo_device')}${colon}${host}`+(src?tkParen(src.id):''),
      `- ${tr('rep.wo_target')}${colon}${vn} ${tkFwModelLabel(wo.model)}`,
      `- ${tr('rep.need').replace('{n}',need.ports)}`+(need.fast?tr('wz.fit_fast').replace('{n}',need.fast):'')];
    if(e&&(e.eos||e.eol))md.push(`- ${tr('rep.col_eol')}${colon}${_fwEolCell(e)}`);
    const refTxt=r=>['policy','nat','route','vpn'].filter(k=>r[k]).map(k=>tr('pm.ref_'+k).replace('{n}',r[k])).join(tkSep());
    const cols=[tr('pm.col_src'),tr('pm.col_addr'),tr('pm.col_refs'),tr('pm.col_dst')];
    md.push('',`## ${tr('rep.wo_map')}`,'',`| ${cols.map(_mdCell).join(' | ')} |`,`|${cols.map(()=>'---').join('|')}|`);
    wo.rows.forEach(r=>md.push(`| ${[r.src,[r.ips.join(' '),r.alias,r.zones.join(' ')].filter(Boolean).join(' / '),refTxt(r.refs),r.dst||'—'].map(_mdCell).join(' | ')} |`));
    if(wo.unmapped.length)md.push('',`## ${tr('rep.wo_unmapped')}`,'',...wo.unmapped.map(p=>`- ${p}`));
    if(wo.warnings.length)md.push('',`## ${tr('rep.wo_warn')}`,'',...wo.warnings.map(w=>`- ${_pmWarnPlain(w)}`));
    md.push('',`## ${tr('rep.wo_verify')}`,'',tr('rep.wo_review').replace('{n}',wo.reviewRefs));
    const st=_wzState(), v=st.converted&&_pm.target===target&&_pm.model===modelId?_pm.verify:null;
    md.push(v&&v.counts?tr('rep.wo_verified').replace('{same}',v.same!=null?v.same:'').replace('{total}',v.total!=null?v.total:'').replace('{diff}',(v.diffs||[]).length):tr('rep.wo_noverify'));
    md.push('',tr('rep.note'),'');
    const safe=s=>String(s).replace(/[^\w.-]+/g,'_');
    return { md:md.join('\n'), name:`workorder_${safe(host)}_${safe(target)}_${safe(modelId)}.md` };
  }
  function _repWorkOrder(target, modelId){
    const w=_repWorkOrderMd(target,modelId); if(w)dlTxt(w.md,w.name);
  }
  window._repWorkOrder=_repWorkOrder;
  // 支援期限連到汰換建議（XN276）：同廠牌放得下的型號優先，不足 3 個補其他廠牌（標廠牌名稱）；回傳 {list, n}
  window._fwReplLabels=function(p){
    if(!p||typeof FwPortMap.replacementPlan!=='function')return null;
    const plan=_fwReplPlan(p); if(!plan.need.ports)return null;
    const rows=FwPortMap.replacementRows(plan).slice(0,3), eolOf=_fwReplEolOf();
    const list=rows.map(r=>r.group==='same'?r.model:`${_CONV_NAMES[r.vendor]||r.vendor} ${r.model}`);
    // info（XN290）：各型號的資料埠數與支援期限清單上的終止支援日期，給入口頁健檢報告
    const info=rows.map((r,i)=>({m:list[i],ports:r.data,eol:(eolOf&&eolOf(r.vendor,r.model).eol)||''}));
    return list.length?{list,n:plan.need.ports,info}:null;
  };
  window._fwOpenReplace=function(){
    window.showView('convert');
    const box=$('conv-replace'); if(!box||box.hidden)return;
    box.open=true; if(box.scrollIntoView)box.scrollIntoView({block:'start'});
  };
  window._wzRender=_wzRender;
  _wzRender();
  function _wzStart(){
    const src=_wzSrc(), target=_wz.target;
    if(!src||!target)return;
    doConvert(src,target);
    if(!CONV_RESULT||CONV_TARGET!==target)return;
    if(_wz.model&&FwPortMap.getModel(target,_wz.model)){
      if(_pm.model!==_wz.model){ _pm.model=_wz.model; _pm.map=null; _pm.csvMsg=''; }
      _pmRender(target);
      const card=$('conv-portmap-card'); if(card&&card.scrollIntoView)card.scrollIntoView({block:'start'});
    }
  }
  document.addEventListener('change',e=>{
    const k=e.target&&e.target.getAttribute&&e.target.getAttribute('data-wz');
    if(!k||!e.target.closest('#conv-wizard'))return;
    if(k==='target'){ _wz.target=e.target.value; _wz.model=_wz.auto=_wz.target?_wzAutoModel(_wz.target):''; }
    else if(k==='model'){
      _wz.model=e.target.value; _wz.auto='';
      // 已轉換：直接帶到埠對應卡片（等同在卡片選型號）
      if(_wzState().converted&&_pm.model!==_wz.model){ _pm.model=_wz.model; _pm.map=null; _pm.csvMsg=''; _pmRender(_pm.target); return; }
    }
    _wzRender();
  });
  document.addEventListener('click',e=>{
    const ex=e.target&&e.target.closest?e.target.closest('#conv-replace [data-rep-export]'):null;
    if(ex){ _repExport(ex.getAttribute('data-rep-export')); return; }
    const r=e.target&&e.target.closest?e.target.closest('#conv-replace button[data-rep-model]'):null;
    if(r){
      const v=r.getAttribute('data-rep-conv')||r.getAttribute('data-rep-gen')||r.getAttribute('data-rep-wo'), id=r.getAttribute('data-rep-model');
      if(r.hasAttribute('data-rep-wo')){ _repWorkOrder(v,id); return; }
      if(r.hasAttribute('data-rep-conv')){
        // 帶到精靈：選好目標廠牌與型號，捲回精靈由使用者按開始轉換
        _wz.target=v; _wz.model=id; _wz.auto='';
        if(_wzState().converted&&CONV_TARGET===v){ _pm.model=id; _pm.map=null; _pm.csvMsg=''; _pmRender(v); }
        _wzRender();
        const w=$('conv-wizard'); if(w&&w.scrollIntoView)w.scrollIntoView({block:'start'});
        const go=$('conv-wz-go'); if(go&&!go.disabled)go.focus();
      } else window._sendToFwGen(v,id);
      return;
    }
    const b=e.target&&e.target.closest?e.target.closest('#conv-wizard button[data-wz]'):null;
    if(!b)return;
    const k=b.getAttribute('data-wz');
    if(k==='go')_wzStart();
    else if(k==='dl-conf')downloadConv();
    else if(k==='dl-report')downloadConvReport();
    else if(k==='dl-bundle')downloadConvBundle();
  });
  function _pmRender(target){ _pmRender0(target); _wzRender(); }
  function _pmRender0(target){
    const el=$('conv-portmap-card');
    if(!el)return;
    if(!target||!_pm.parsed||typeof FwPortMap==='undefined'){ el.innerHTML=''; return; }
    const models=FwPortMap.modelsOf(target);
    const sm=FwPortMap.detectSourceModel(_pm.parsed);
    let sug=null, reserved={};
    if(_pm.model){
      const model=FwPortMap.getModel(target,_pm.model);
      if(model){
        if(!_pm.map) _pm.map=Object.assign(Object.create(null), FwPortMap.suggestMap(_pm.parsed,target,_pm.model).map);
        sug={ model, ports:FwPortMap.sourcePorts(_pm.parsed), usage:FwPortMap.portUsage(_pm.parsed), map:_pm.map, warnings:FwPortMap.portMapWarnings(_pm.parsed,target,model,_pm.map) };
        reserved=FwPortMap.reservedOf(model);
      }
    }
    el.innerHTML=buildConvPortMapHtml({ targetName:_CONV_NAMES[target]||target, models, modelId:_pm.model, srcModel: sm ? (FwPortMap.getModel(sm.vendor,sm.id)||{}).label || sm.id : '', sug, reserved,
      applied:!!_pm.applied, appliedCount:_pm.applied?Object.keys(_pm.applied).filter(k=>_pm.applied[k]).length:0, csvMsg:_pm.csvMsg||'' })
      // 目標為 FortiGate 且選了型號：以目標型號的數量上限檢查轉換來源（轉換輸出為 7.4、全部放進同一個 VDOM，XN145）
      +(target==='fortigate'&&_pm.model&&window.FwModelLimits&&window.FwModelLimits.mvAssess&&typeof buildMaxValuesHtml==='function'
        ?buildMaxValuesHtml(window.FwModelLimits.mvAssess(_pm.parsed,{ model:_pm.model, version:'7.4', singleVdom:true }),{ title:'mv.conv_title', id:'conv-mv' }):'')
      // 目標為 Cisco ASA／FTD 且選了型號：VLAN 子介面數與型號上限（XN149）
      +((target==='ciscoasa'||target==='ciscoftd')&&_pm.model&&window.FwModelLimits&&window.FwModelLimits.ciscoAssess&&typeof buildCiscoLimitHtml==='function'
        ?buildCiscoLimitHtml(window.FwModelLimits.ciscoAssess(_pm.convInput||_pm.parsed,{ target, model:_pm.model }),{ id:'conv-cisco-limit' }):'')
      // 目標為 Palo Alto／Juniper 且選了型號：轉換來源的規則、物件數與目標型號官方上限（轉換輸出只有一個 vsys，XN150）
      +((target==='paloalto'||target==='juniper')&&_pm.model&&window.FwModelLimits&&window.FwModelLimits.paAssess&&typeof buildVendorLimitHtml==='function'
        ?buildVendorLimitHtml(target==='paloalto'?window.FwModelLimits.paAssess(_pm.convInput||_pm.parsed,{ model:_pm.model, singleVdom:true }):window.FwModelLimits.junosAssess(_pm.convInput||_pm.parsed,{ model:_pm.model }),{ id:'conv-vendor-limit' }):'');
  }
  // 轉換結果沒有韌體版本，比對時不評估韌體（否則會被當成「韌體問題消失」，XN50）
  const _fwAuditOf=p=>{ const h=computeFirewallHealth(p,{skipVuln:true}); return { health:{score:h.score,grade:h.grade},
    findings:analyzeCompliance(p).map(f=>({id:f.id,label:f.check,risk:f.risk,value:f.value})) }; };
  function _vfRender(srcForVerify, target){ _vfRender0(srcForVerify, target); _wzRender(); }
  function _vfRender0(srcForVerify, target){
    const el=$('conv-verify-card');
    if(!el)return;
    if(!srcForVerify||!CONV_RESULT||typeof FwPortMap==='undefined'){ el.innerHTML=''; return; }
    const fn=FW_DIFF_PARSERS[target];
    let v, dst=null;
    if(!fn) v={ error:'noparser', vendor:_CONV_NAMES[target]||target };
    else {
      try { dst=fn(CONV_RESULT); v=FwPortMap.verifyConversion(srcForVerify, dst); }
      catch(e){ v={ error:'reparse', vendor:_CONV_NAMES[target]||target, message:e.message }; }
    }
    _pm.verify=v;
    // 轉換前後安全稽核比對（XN45）：來源與讀回結果各跑一次既有稽核
    _pm.auditCmp=null;
    if(dst){ try{ _pm.auditCmp=FwPortMap.compareAudit(_fwAuditOf(srcForVerify),_fwAuditOf(dst)); }catch(e){ console.error(e); } }
    el.innerHTML=buildConvVerifyHtml(v)+(_pm.auditCmp?buildAuditCompareHtml(_pm.auditCmp):'');
  }
  // 事件代理（data-pm）：選型號、改單一埠、套用／依建議重設／清除
  document.addEventListener('change',e=>{
    const t=e.target;
    if(!t||!t.closest||!t.closest('#conv-portmap-card'))return;
    const k=t.getAttribute('data-pm');
    if(k==='model'){ _pm.model=t.value; _pm.map=null; _pm.csvMsg=''; _pmRender(_pm.target); }
    else if(k==='csvfile'&&t.files&&t.files[0]){ const f=t.files[0]; t.value=''; f.text().then(_pmImportCsv); }
    else if(k==='port'&&_pm.map){ const src=t.getAttribute('data-src'); if(src&&src!=='__proto__') _pm.map[src]=t.value; _pmRender(_pm.target); }
  });
  document.addEventListener('click',e=>{
    const b=e.target&&e.target.closest?e.target.closest('#conv-portmap-card [data-pm]'):null;
    if(!b||b.tagName!=='BUTTON')return;
    const k=b.getAttribute('data-pm');
    if(k==='apply'&&_pm.map){ _pm.applied=Object.assign(Object.create(null), _pm.map); _pm.appliedModel=_pm.model; doConvert(_pm.src,_pm.target); }
    else if(k==='reset'){ _pm.map=null; _pmRender(_pm.target); }
    else if(k==='clear'){ _pm.applied=null; _pm.map=null; _pm.model=''; doConvert(_pm.src,_pm.target); }
    else if(k==='csvexport')_pmExportCsv();
    else if(k==='csvimport'){ const f=$('conv-portmap-card').querySelector('input[data-pm="csvfile"]'); if(f)f.click(); }
  });
  document.addEventListener('click',e=>{ if(e.target&&e.target.closest&&e.target.closest('[data-conv-report]'))downloadConvReport(); });
  document.addEventListener('click',e=>{ if(e.target&&e.target.closest&&e.target.closest('[data-conv-pack]'))downloadConvPack(); });

  // ── 埠對應表 CSV 與轉換報告（XN44）────────────────────────────────────────────
  // 警示純文字（CSV／報告用，報告另行跳脫）
  const _pmWarnPlain=w=>tr('pm.w_'+w.code).replace('{port}',w.port||'').replace('{dst}',w.dst||'').replace('{sw}',w.sw||'')
    .replace('{from}',w.from||'').replace('{to}',w.to||'').replace('{other}',w.other||'').replace('{kind}',w.kind||'');
  // 依對應表組成逐埠資料列：{source,usage,target,spec,sourceSpec,notes}，另回傳不屬於單一埠的提示
  function _pmRowsFor(map, modelId){
    const model=modelId?FwPortMap.getModel(_pm.target,modelId):null;
    if(!model||!map||!_pm.parsed)return null;
    const ports=FwPortMap.sourcePorts(_pm.parsed);
    const ws=FwPortMap.portMapWarnings(_pm.parsed,_pm.target,model,map);
    const sm=FwPortMap.detectSourceModel(_pm.parsed), smo=sm?FwPortMap.getModel(sm.vendor,sm.id):null;
    const names=new Set(ports.map(p=>p.name)), usage=FwPortMap.portUsage(_pm.parsed);
    const rows=ports.map(sp=>{
      const d=map[sp.name]||'', tp=model.ports.find(p=>p.name===d), sp2=smo&&smo.ports.find(p=>p.name===sp.name), u=usage[sp.name];
      return { source:sp.name, target:d, addr:pmAddrText(u), refs:pmRefsText(u),
        ip:u?u.ips.join(' '):'', alias:u?u.alias:'', zone:u?u.zones.join(' '):'',
        usage:[u&&!u.used?tr('pm.unused_tag'):'', sp.role?tr('pm.role_'+sp.role):'', sp.fortilink?tr('pm.fortilink_tag'):'', sp.group?tr('pm.group_tag').replace('{name}',sp.group):'', sp.ifaces.filter(n=>n!==sp.name).join(' ')].filter(Boolean).join('; '),
        spec:tp?tp.speed+' '+tp.media:'', sourceSpec:sp2?sp2.speed+' '+sp2.media:'',
        notes:ws.filter(w=>w.port===sp.name).map(_pmWarnPlain) };
    });
    return { model, rows, extraNotes:ws.filter(w=>!w.port||!names.has(w.port)).map(_pmWarnPlain) };
  }
  function _pmCsvText(){
    const r=_pmRowsFor(_pm.map,_pm.model); if(!r)return null;
    return FwPortMap.buildMapCsv({target_vendor:_pm.target,target_model:_pm.model,source_vendor:_pm.src},
      ['source_port','target_port','usage','ip','alias','zone','refs','source_speed','target_speed','notes'],
      r.rows.map(x=>({source_port:x.source,target_port:x.target,usage:x.usage,ip:x.ip,alias:x.alias,zone:x.zone,refs:x.refs,source_speed:x.sourceSpec,target_speed:x.spec,notes:x.notes.join(' / ')})));
  }
  function _pmExportCsv(){
    const csv=_pmCsvText(); if(csv==null)return;
    Reporter.download(csv,`fw_portmap_${_pm.target}_${_pm.model}_${dateStr()}.csv`,'text/csv');
  }
  function _pmImportCsv(text){
    const model=FwPortMap.getModel(_pm.target,_pm.model); if(!model||!_pm.parsed)return;
    const pr=FwPortMap.parseMapCsv(text);
    if(pr.errors.length){ _pm.csvMsg=tr(pr.errors[0].code==='empty'?'pm.csv_err_empty':'pm.csv_err_header'); _pmRender(_pm.target); return; }
    const res=FwPortMap.applyMapRows(pr.rows,FwPortMap.sourcePorts(_pm.parsed).map(p=>p.name),model.ports.map(p=>p.name));
    // 匯入的列覆蓋目前對應，檔案沒列到的埠維持原樣
    _pm.map=Object.assign(Object.create(null),_pm.map||{},res.map);
    const parts=[tr('pm.csv_done').replace('{n}',res.applied)];
    if(pr.meta.target_model&&pr.meta.target_model!==_pm.model)parts.push(tr('pm.csv_model_diff').replace('{model}',pr.meta.target_model));
    if(res.skipped.length)parts.push(tr('pm.csv_skipped').replace('{n}',res.skipped.length)+' '+res.skipped.slice(0,8).map(x=>`#${x.line} ${x.port}${tkParen(tr('pm.csv_skip_'+x.code))}`).join(tkSep()));
    _pm.csvMsg=parts.join(' ');
    _pmRender(_pm.target);
  }
  function _convReportHtml(){
    if(!CONV_RESULT||!_pm.parsed)return null;
    const r=_pm.applied?_pmRowsFor(_pm.applied,_pm.appliedModel):null;
    const sm=FwPortMap.detectSourceModel(_pm.parsed);
    const review=[];
    CONV_RESULT.split('\n').forEach((l,i)=>{ if(/REVIEW|UNRESOLVED/.test(l))review.push({line:i+1,text:l.trim()}); });
    return buildConvReportHtml({ srcVendor:_CONV_NAMES[_pm.src]||_pm.src, srcModel:sm?((FwPortMap.getModel(sm.vendor,sm.id)||{}).label||sm.id):'',
      dstVendor:_CONV_NAMES[_pm.target]||_pm.target, dstModel:r?r.model.label:'', vdom:_pm.vdom, time:tkDateTime(new Date(), true),
      rows:r?r.rows:[], extraNotes:r?r.extraNotes:[],
      loss:Converter.getConversionLoss(_pm.parsed,_pm.target), caveats:Converter.getConversionCaveats(_pm.parsed,_pm.target,_pm.applied?{portModel:_pm.appliedModel}:null,tr),
      review:review.slice(0,500), reviewTotal:review.length, verify:_pm.verify||null, auditCmp:_pm.auditCmp||null });
  }
  function downloadConvReport(){
    const html=_convReportHtml();
    if(html==null){showErr(tr('conv.no_result'));return;}
    Reporter.download(html,`fw_conversion_report_${_pm.target}_${dateStr()}.html`,'text/html');
  }
  window.downloadConvReport=downloadConvReport;

  // 轉換結果副檔名（downloadConv 與全部 VDOM 打包共用）
  const CONV_EXT={fortigate:'conf',sophos:'xml',checkpoint:'txt',paloalto:'xml',juniper:'conf',pfsense:'xml',sonicwall:'xml',mikrotik:'rsc',ciscoasa:'txt',ciscoftd:'txt'};
  function downloadConv(){
    if(!CONV_RESULT){showErr(tr('conv.no_result'));return;}
    const ext=CONV_EXT[CONV_TARGET]||'txt';
    Reporter.download(CONV_RESULT,`fw_converted_${CONV_TARGET}_${dateStr()}.${ext}`,'text/plain');
  }
  window.downloadConv=downloadConv;
  // 汰換交接包（XN288）：工單、轉換結果、轉換報告、埠對應表打包成一個 zip；工單與對應表都用精靈目前的對應（UX86）
  // 回退計畫（XN294）：備份與還原指令只列有把握的廠牌，其餘寫「用該廠牌管理介面」
  const ROLLBACK_CMD={
    fortigate:['execute backup config tftp <file> <server>','execute restore config tftp <file> <server>'],
    ciscoasa:['copy running-config tftp:','copy tftp: startup-config\nreload'],
    paloalto:['save config to <file>','load config from <file>\ncommit'],
    juniper:['save /var/tmp/<file>','load override /var/tmp/<file>\ncommit']
  };
  function _rollbackMd(target,modelId,origName){
    if(!PARSED)return null;
    const f=FwPortMap.rollbackFacts(PARSED), colon=tkCjkUi()?'：':': ', sv=_CONV_NAMES[_pm.src]||PARSED.vendor||_pm.src, tv=_CONV_NAMES[target]||target;
    const T=(k,o)=>{ let s=tr(k); Object.keys(o||{}).forEach(x=>{ s=s.split('{'+x+'}').join(String(o[x])); }); return s; };
    const cmd=ROLLBACK_CMD[_pm.src];
    const L=[`# ${tr('rb.title')}`,'',
      `- ${tr('rb.device')}${colon}${f.host}`+(f.model&&f.model!=='-'?tkParen(f.model):''),
      `- ${sv} → ${tv}`+(modelId?tkParen(modelId):''),'',
      `## ${tr('rb.pre')}`,'',
      `1. ${tr('rb.pre_backup')}`+(cmd?`\n\n   \`\`\`\n   ${cmd[0].split('\n').join('\n   ')}\n   \`\`\``:''),
      `2. ${T('rb.pre_counts',{i:f.interfaces,r:f.routes,p:f.policies,n:f.nat,v:f.vpn})}`,
      `3. ${T('rb.pre_orig',{file:origName})}`,'',
      `## ${tr('rb.post')}`,'',
      `1. ${tr('rb.post_counts')}`,
      `2. ${tr('rb.post_test')}`,'',
      `## ${tr('rb.back')}`,'',
      `1. ${tr('rb.back_cable')}`,
      `2. `+(cmd?tr('rb.back_restore')+`\n\n   \`\`\`\n   ${cmd[1].split('\n').join('\n   ')}\n   \`\`\``:T('rb.back_generic',{vendor:sv})),
      `3. ${tr('rb.back_arp')}`,''];
    return L.join('\n');
  }
  function buildConvBundle(){
    const st=_wzState();
    if(!st.converted||!_pm.model||!window.ToolkitData)return null;
    const wo=_repWorkOrderMd(_pm.target,_pm.model,_pm.map||null), html=_convReportHtml(), csv=_pmCsvText();
    const files=[];
    if(wo)files.push({name:'workorder.md',text:wo.md});
    files.push({name:`converted.${CONV_EXT[CONV_TARGET]||'txt'}`,text:CONV_RESULT});
    if(html!=null)files.push({name:'conversion_report.html',text:html});
    if(csv!=null)files.push({name:'portmap.csv',text:csv});
    // 原設定與回退計畫（XN294）：原設定是使用者自己的檔案，只放進本機下載的 zip
    const orig=_convRawMap()[_pm.src], on=`original.${CONV_EXT[_pm.src]||'txt'}`;
    if(typeof orig==='string'&&orig){ files.push({name:on,text:orig}); const rb=_rollbackMd(_pm.target,_pm.model,on); if(rb)files.push({name:'rollback.md',text:rb}); }
    return files;
  }
  function downloadConvBundle(){
    const files=buildConvBundle();
    if(!files){showErr(tr('conv.no_result'));return;}
    const blob=new Blob([window.ToolkitData.createZip(files)],{type:'application/zip'});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`fw_handover_${CONV_TARGET}_${String(_pm.model).replace(/[^\w.-]+/g,'_')}_${dateStr()}.zip`;
    document.body.appendChild(a); a.click(); setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); },1000);
  }
  window.buildConvBundle=buildConvBundle; window.downloadConvBundle=downloadConvBundle;

  // FortiGate 匯入順序包（XN146）：依參照順序拆成編號檔案＋00_README_order.txt，打包成 zip
  function buildConvPack(){
    if(!CONV_RESULT||!window.ToolkitData||!Converter.importPackKind(CONV_TARGET))return null;
    const src=(_CONV_NAMES[_pm.src]||_pm.src||'')+(_pm.vdom?` (VDOM ${_pm.vdom})`:'')+(_pm.applied&&_pm.appliedModel?` → ${_pm.appliedModel}`:'');
    return Converter.buildImportPack(CONV_TARGET,CONV_RESULT,tr,{ source:src, vendorName:_CONV_NAMES[CONV_TARGET]||CONV_TARGET, parsed:_pm.parsed, convParsed:_pm.convInput||_pm.parsed });
  }
  function downloadConvPack(){
    const files=buildConvPack();
    if(!files){showErr(tr('conv.no_result'));return;}
    const blob=new Blob([window.ToolkitData.createZip(files)],{type:'application/zip'});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`fw_${CONV_TARGET}_import_${dateStr()}.zip`;
    document.body.appendChild(a); a.click(); setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); },1000);
  }
  window.buildConvPack=buildConvPack; window.downloadConvPack=downloadConvPack;
  // 多 VDOM 一次轉完打包（XN161）：每個 VDOM 各轉一份（沿用逐一轉換的 VDOM 切分），附各自的轉換警語與總表；
  // 埠對應、型號與轉換驗證仍要逐一轉換時處理（各 VDOM 的介面不同）
  function downloadAllVdomPack(){
    if(typeof Converter==='undefined'){ _fwEnsureConverter().then(downloadAllVdomPack,()=>showErr('converter load failed')); return; }
    const src=CONV_SRC_VENDOR, target=_wz.target||CONV_TARGET;
    if(!PARSED||!src){showErr(tr('err.upload_first'));return;}
    if(!target){showErr(tr('vdall.need_target'));return;}
    const srcParsed=_resolveSrcParsed(src);
    // XN168：每個 VDOM 轉完以目標廠牌 parser 讀回、跑轉換驗證（同 _vfRender0），結果寫進 README
    const fn=FW_DIFF_PARSERS[target];
    const verify=(one,out)=>{
      if(!fn||typeof FwPortMap==='undefined') return tr('vdall.verify_na');
      const v=FwPortMap.verifyConversion(one, fn(out)), n=v.nat||{total:0,same:0};
      return tr('vdall.verify').replace('{same}',v.same).replace('{total}',v.total).replace('{diff}',(v.diffs||[]).length).replace('{nsame}',n.same).replace('{ntotal}',n.total);
    };
    const files=Converter.buildVdomPack(srcParsed,target,tr,{ ext:CONV_EXT[target]||'txt', vendorName:_CONV_NAMES[target]||target, srcName:_CONV_NAMES[src]||src, verify });
    if(!files){showErr(tr('conv.vdom_required'));return;}
    const blob=new Blob([window.ToolkitData.createZip(files)],{type:'application/zip'});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`fw_${target}_all_vdoms_${dateStr()}.zip`;
    document.body.appendChild(a); a.click(); setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); },1000);
  }
  window.downloadAllVdomPack=downloadAllVdomPack;

  // ── Export ────────────────────────────────────────────────────
  function exportSection(){
    if(!PARSED||!CURRENT_SECTION)return;
    const content=Reporter.exportCSV(CURRENT_DATA,CURRENT_SECTION);
    if(content)Reporter.download(content,`fw_${CURRENT_SECTION}_${dateStr()}.csv`,'text/csv');
    else showErr(tr('err.csv_unsupported'));
  }
  window.exportSection=exportSection;

  // 子表格 CSV 匯出資料來源查表：key 為 doExport('csv-<key>') 的 <key>，
  // 值為從 PARSED（或 FORTISWITCH_DATA）取出對應子表格陣列的函式
  const CSV_SUBSECTION_GETTERS = {
    'dhcp-servers': d => d.dhcp?.servers||[],
    'dhcp-relays': d => d.dhcp?.relays||[],
    'sdwan-members': d => d.sdwan?.members||[],
    'sdwan-health': d => d.sdwan?.healthChecks||[],
    'sdwan-services': d => d.sdwan?.services||[],
    'sdwan-zones': d => d.sdwan?.zones||[],
    'sdwan-neighbors': d => d.sdwan?.neighbors||[],
    'ha': d => d.ha?[d.ha]:[],
    'dns-servers': d => [...(d.dns?.servers||[]).map(ip=>({ip,kind:'primary'})),...(d.dns?.secondaries||[]).map(ip=>({ip,kind:'secondary'}))],
    'dns-proxy': d => d.dns?.proxyRules||[],
    'dns-static': d => d.dns?.static||[],
    'snmp-agent': d => d.snmp?.agent?[d.snmp.agent]:[],
    'snmp-communities': d => d.snmp?.communities||[],
    'snmp-v3users': d => d.snmp?.v3users||[],
    'snmp-traps': d => d.snmp?.trapServers||[],
    'log-syslog': d => d.logservers?.syslog||[],
    'log-fortianalyzer': d => d.logservers?.fortianalyzer||[],
    'log-netflow': d => d.logservers?.netflow||[],
    'log-forward': d => d.logservers?.logForward||[],
    'wwan-profiles': d => d.wwan?.profiles||[],
    'wwan-lte-iface': d => d.wwan?.lteInterfaces||[],
    'wwan-apn-profiles': d => d.wwan?.apnProfiles||[],
    'wwan-5g-modem': d => { const m=d.wwan?.modem5G; if(!m) return []; return [m.modem1?{...m.modem1,slot:'modem1'}:null, m.modem2?{...m.modem2,slot:'modem2'}:null].filter(Boolean); },
    'wwan-lte-modem': d => d.wwan?.lteModem?[d.wwan.lteModem]:[],
    'wwan-cellular': d => d.wwan?.cellular||[],
    'wwan-dataplans': d => d.wwan?.dataplans||[],
    'wwan-diag': d => wwanDiagnose(d.wwan),
    'wlan-interfaces': d => d.wlan?.interfaces||[],
    'wlan-capsman': d => d.wlan?.capsmanConfigs||[],
    'fortiswitch-switches': () => FORTISWITCH_DATA?.switches||[],
    'fortiswitch-ports': () => FORTISWITCH_DATA?.ports||[],
    'fortiswitch-mac-policies': () => FORTISWITCH_DATA?.macPolicies||[],
    'fortiswitch-nac-policies': () => FORTISWITCH_DATA?.nacPolicies||[],
    // Audit 分析結果：analyzeRuleShadowing()/analyzeUnusedObjects()/analyzeCompliance()
    // 皆為純函式，直接在匯出當下用目前的 d（=PARSED）即時計算，不依賴使用者是否切過
    // Audit 分頁的渲染快取——這樣「尚未分析」與「分析過但 0 筆」不會混淆成同一種空白結果
    'shadow': d => analyzeRuleShadowing(d.policies||[], d.addresses),
    'deny-blocking': d => analyzeDenyBlocking(d.policies||[], d.addresses),
    'merge-suggest': d => analyzeMergeSuggestions(d.policies||[]),
    'exact-duplicates': d => analyzeExactDuplicates(d.policies||[]),
    'unused-addr': d => analyzeUnusedObjects(d).unusedAddrs,
    'unused-svc': d => analyzeUnusedObjects(d).unusedSvcs,
    'compliance': d => analyzeCompliance(d),
    'cross-vdom': d => analyzeCrossVdomInconsistency(d),
    'disabled-policies': d => analyzeDisabledPolicies(d),
  };

  async function doExport(type){
    // 批次查詢跨版本比對（FE）同樣屬於獨立於 PARSED 的比對流程，比照下方 csv-diff- 在門檻前處理
    if(type==='csv-whatif'){
      const content=Reporter.exportBatchDiffCSV(LAST_WHATIF);
      if(content)Reporter.download(content,`fw_whatif_${dateStr()}.csv`,'text/csv');
      else showErr(tr('batch.empty'));
      return;
    }
    if(type==='csv-batch-diff'){
      const content=Reporter.exportBatchDiffCSV(LAST_BATCH_DIFF);
      if(content)Reporter.download(content,`fw_batch_diff_${dateStr()}.csv`,'text/csv');
      else showErr(tr('batch.empty'));
      return;
    }
    if(type.startsWith('csv-diff-')){
      // 新舊比對是獨立於 ST/PARSED 的比對流程，不受單一設定分析的 PARSED 門檻限制
      if(!DIFF_RESULT)return;
      const entity=type.slice('csv-diff-'.length);
      const content=Reporter.exportDiffCSV(DIFF_RESULT[entity]);
      if(content)Reporter.download(content,`fw_diff_${entity}_${dateStr()}.csv`,'text/csv');
      else showErr(tr('err.csv_unsupported'));
      return;
    }
    if(type==='csv-compliance-diff'){
      // 合規基準線 drift 匯出（2026-09-21 新增），同樣獨立於 PARSED 門檻，讀 COMPLIANCE_DIFF_RESULT
      // 而非 DIFF_RESULT[entity]（語意不同：比的是合規檢查結果非設定檔實體）
      if(!COMPLIANCE_DIFF_RESULT)return;
      const content=Reporter.exportComplianceDiffCSV(COMPLIANCE_DIFF_RESULT);
      if(content)Reporter.download(content,`fw_compliance_diff_${dateStr()}.csv`,'text/csv');
      else showErr(tr('err.csv_unsupported'));
      return;
    }
    if(!PARSED)return;
    const d=PARSED;
    const hn=d.deviceInfo.hostname;
    const ds=dateStr();
    // 純設定報表（XN245）：與完整報表同一個 exportHTML()，只是不含健檢內容
    const cfgOnly=(type==='html-config'||type==='print-config');
    if(cfgOnly) type=type==='html-config'?'html-report':'print-pdf';
    if(type==='html-report'){
      // 2026-08-24：exportHTML() 已改為 chunked async（大量規則時避免同步拼接凍結畫面），
      // 呼叫端改 await；用滑鼠游標變化給使用者簡單的視覺回饋（沙漏/wait），比修改匯出卡片
      // 內部 DOM 結構安全，不依賴卡片的巢狀標籤結構
      document.body.style.cursor='wait';
      try{
        const html=await Reporter.exportHTML(d, WIFI_DATA, Object.assign(_fwHealthOpts(), {configOnly:cfgOnly}));
        Reporter.download(html,`fw_${cfgOnly?'config':'report'}_${hn}_${ds}.html`,'text/html');
      } finally {
        document.body.style.cursor='';
      }
    }
    else if(type==='print-pdf'){
      // 重用既有 exportHTML() 產生的報表字串（含內嵌 @media print CSS），開新視窗列印，
      // 使用者可在瀏覽器列印對話框選「另存為 PDF」；零外部依賴、離線可用
      const printWin=window.open('','_blank');
      if(!printWin){alert(tr('err.popup_blocked'));return;}
      const html=await Reporter.exportHTML(d, WIFI_DATA, Object.assign(_fwHealthOpts(), {configOnly:cfgOnly}));
      printWin.document.open();printWin.document.write(html);printWin.document.close();
      printWin.onload=()=>{printWin.focus();printWin.print();};
    }
    else if(type==='json'){
      Reporter.download(Reporter.exportJSON(d),`fw_data_${hn}_${ds}.json`,'application/json');
    }
    else if(type==='csv-wifi-ssid'){
      if(!WIFI_DATA){alert(tr('err.no_wifi'));return;}
      const content=Reporter.exportCSV(WIFI_DATA.vaps,'wifi-ssid');
      if(content)Reporter.download(content,`fw_wifi_ssid_${hn}_${ds}.csv`,'text/csv');
    }
    else if(type==='csv-wifi-ap'){
      if(!WIFI_DATA){alert(tr('err.no_wifi'));return;}
      // Merge WTP instances with profile info for richer data
      const merged=WIFI_DATA.wtps.map(ap=>{
        const prof=WIFI_DATA.wtpProfiles.find(p=>p.name===ap.profile)||{};
        return {...ap,...prof,serial:ap.serial,name:ap.name,location:ap.location,profile:ap.profile,admin:ap.admin,status:ap.status};
      });
      const content=Reporter.exportCSV(merged,'wifi-ap');
      if(content)Reporter.download(content,`fw_wifi_ap_${hn}_${ds}.csv`,'text/csv');
    }
    else if(type==='csv-zone-matrix'){
      // Zone Matrix 欄位為執行期動態決定的 zone 清單，不走上面共用的
      // CSV_SUBSECTION_GETTERS+exportCSV(data,section) 固定欄位流程，直接用目前的
      // PARSED.policies（d.policies）即時計算，比照 shadow/compliance 等即時計算慣例
      const content=Reporter.exportZoneMatrixCSV(d.policies||[]);
      if(content)Reporter.download(content,`fw_zone_matrix_${hn}_${ds}.csv`,'text/csv');
      else showErr(tr('err.csv_unsupported'));
    }
    else if(type==='sarif-audit'){
      // SARIF 稽核結果匯出：重新呼叫 analyze* 系列即時計算（比照下方 csv-* 通用分支的
      // CSV_SUBSECTION_GETTERS 慣例，不依賴使用者是否已切換過稽核分頁的渲染快取）
      const sarif=buildSarifAuditReport(d, _fwEvidenceSources());
      Reporter.download(JSON.stringify(sarif,null,2),`fw_audit_${hn}_${ds}.sarif`,'application/json');
    }
    else if(type==='md-audit'){
      // 稽核結果 Markdown 匯出（2026-09-24 新增），內容由 -audit.js buildFirewallAuditMarkdown() 即時計算
      Reporter.download(buildFirewallAuditMarkdown(d, Object.assign(_fwHealthOpts(), { sources: _fwEvidenceSources() })),`fw_audit_${hn}_${ds}.md`,'text/markdown');
    }
    else if(type==='csv-tighten'){
      const content=Reporter.exportTightenCSV(LAST_TIGHTEN);
      if(content)Reporter.download(content,`fw_tighten_${hn}_${ds}.csv`,'text/csv');
      else showErr(tr('batch.empty'));
    }
    else if(type==='csv-batch-query'){
      const content=Reporter.exportBatchQueryCSV(LAST_BATCH_RESULTS);
      if(content)Reporter.download(content,`fw_batch_query_${hn}_${ds}.csv`,'text/csv');
      else showErr(tr('batch.empty'));
    }
    else if(type==='csv-query-trace'){
      // 只匯出畫面上目前這一次查詢結果（見 LAST_QUERY_TRACE 宣告處註解）
      const content=Reporter.exportQueryTraceCSV(LAST_QUERY_TRACE);
      if(content)Reporter.download(content,`fw_query_trace_${hn}_${ds}.csv`,'text/csv');
      else showErr(tr('err.csv_unsupported'));
    }
    else if(type.startsWith('csv-')){
      const sec=type.slice(4);
      const getter=CSV_SUBSECTION_GETTERS[sec];
      const data=getter?getter(d):(sec==='vpn-phase2'?d.vpn:d[sec]||[]);
      const content=Reporter.exportCSV(data,sec);
      if(content)Reporter.download(content,`fw_${sec}_${ds}.csv`,'text/csv');
    }
  }
  window.doExport=doExport;

  // ── Util ──────────────────────────────────────────────────────
  function dateStr(){return new Date().toISOString().slice(0,10);}
  function showErr(msg){$('err-bar').classList.add('show');$('err-msg').textContent=msg;}
  function hideErr(){$('err-bar').classList.remove('show');}



  // renderWifiSection() 已搬到 firewall-analyzer-sections.js（2026-09-14，本來就是零
  // PARSED/ST/document. 依賴的純函式，比照 -audit.js 既有拆檔慣例）

  // SSID detail popup
  window.showSsidDetail = function(encoded) {
    if (!WIFI_DATA) return;
    const name = decodeURIComponent(escape(atob(encoded)));
    const v = WIFI_DATA.vaps.find(v => v.name === name || v.ssid === name);
    if (!v) return;
    const rows = [
      ['SSID', v.ssid], [tr('wifi.vap_name'), v.name],
      [tr('wifi.sec_mode'), v.security === 'wpa2-only' ? 'WPA2-Personal' : v.security],
      [tr('wifi.sec_grade_detail'), v.secGrade + ' (' + v.secScore + '/100)'],
      [tr('wifi.passphrase'), v.passphrase],
      ['Captive Portal', v.captivePortal ? tr('wwan.pill_enable') + ' (' + (v.portalType !== '-' ? v.portalType : 'default') + ')' : tr('wwan.pill_disable')],
      [tr('wifi.broadcast_ssid'), v.broadcastSsid ? tr('wifi.yes') : tr('wifi.no_hidden')],
      ['PMF (802.11w)', v.pmf !== '-' ? v.pmf : tr('wwan.pin_notset')],
      ['Intra-VAP Privacy', v.intraVapPrivacy ? tr('wwan.pill_enable') : tr('wwan.pill_disable')],
      ['VLAN ID', v.vlanId !== '-' ? v.vlanId : tr('wifi.native_vlan')],
      [tr('wifi.local_bridging'), v.localBridging === 'enable' ? tr('wwan.pill_enable') : v.localBridging !== '-' ? v.localBridging : tr('wwan.pill_disable')],
      [tr('wifi.user_groups'), v.userGroups !== '-' ? v.userGroups : '-'],
      [tr('wifi.addr_groups'), v.addrGroup !== '-' ? v.addrGroup : '-'],
      [tr('col.schedule'), v.schedule !== '-' ? v.schedule : '-'],
      [tr('wifi.ap_deploy'), v.deployedOnAps + ' ' + tr('wifi.unit_ap') + ' (' + (v.usedInProfiles || []).join(', ') + ')'],
    ];
    showPopup(tr('wifi.ssid_detail_prefix') + v.ssid, rows);
  };


  // ══════════════════════════════════════════════════════
  //  FEATURE 1+2+3: Popup helpers
  // ══════════════════════════════════════════════════════
  function showPopup(title, rows) {
    $('pop-title-text').textContent = title;
    const clean = v => String(v == null ? '-' : v);
    $('pop-body').innerHTML = '<table>' +
      rows.filter(([k,v]) => !(k==='' && v==='')).map(([k,v]) =>
        k === '' ? '<tr><td colspan="2" style="height:8px"></td></tr>'
        : `<tr><td>${esc(k)}</td><td class="mono">${esc(clean(v))}</td></tr>`
      ).join('') + '</table>';
    const p = $('detail-popup');
    p.style.cssText = 'display:block;position:fixed;left:50%;top:90px;transform:translateX(-50%);z-index:200';
  }

  window.closePopup = () => { $('detail-popup').style.display = 'none'; };
  document.addEventListener('click', e => {
    const p = $('detail-popup');
    if (p && p.style.display !== 'none' &&
        !p.contains(e.target) &&
        !e.target.classList.contains('clickable-cell') &&
        !e.target.classList.contains('nat-badge'))
      p.style.display = 'none';
  });

  // Build reverse index: address/service name → policy refs
  // 2026-09-15 新增 NAT／VPN 反查索引（Phase「物件依賴關係互動檢視」延伸至 NAT/VPN，address/
  // service 已於既有版本完整實作）：NAT 物件（vip/ippool/vipgrp）被 policy 的 srcAddr/dstAddr/
  // poolname 引用（欄位掃描範圍與 analyzeOrphanNAT() 一致）；VPN 通道被 policy 的 srcIntf/dstIntf
  // 引用（掃描範圍與 analyzeOrphanVPN() 一致，惟後者額外檢查 SD-WAN member 但那不是「規則」，
  // 沒有可跳轉的 policy id，故不納入這份互動式反查索引，僅影響孤兒判定本身）
  window.buildRefIndex = function(d) {
    window._addrRefs = {};
    window._svcRefs  = {};
    window._natRefs  = {};
    window._vpnRefs  = {};
    if (!d || !d.policies) return;
    const addRef = (map, key, entry) => {
      if (!key || key === '-' || key === 'all' || key === 'any') return;
      if (!map[key]) map[key] = [];
      map[key].push(entry);
    };
    d.policies.forEach(p => {
      const entry = { id: p.id, name: p.name, action: p.action };
      (p.srcAddr || '').split(/[,\s]+/).forEach(n => addRef(window._addrRefs, n.trim(), {...entry, role:'src'}));
      (p.dstAddr || '').split(/[,\s]+/).forEach(n => addRef(window._addrRefs, n.trim(), {...entry, role:'dst'}));
      (p.service  || '').split(/[,\s]+/).forEach(n => addRef(window._svcRefs,  n.trim(), entry));
      (p.srcAddr || '').split(/[,\s]+/).forEach(n => addRef(window._natRefs, n.trim(), {...entry, role:'src'}));
      (p.dstAddr || '').split(/[,\s]+/).forEach(n => addRef(window._natRefs, n.trim(), {...entry, role:'dst'}));
      (p.poolname || '').split(/[,\s]+/).forEach(n => addRef(window._natRefs, n.trim(), {...entry, role:'pool'}));
      (p.srcIntf || '').split(/[,\s]+/).forEach(n => addRef(window._vpnRefs, n.trim(), {...entry, role:'src'}));
      (p.dstIntf || '').split(/[,\s]+/).forEach(n => addRef(window._vpnRefs, n.trim(), {...entry, role:'dst'}));
    });
  };

  // Shared: render ref list HTML for modal
  function _refListHTML(refs, title) {
    if (!refs || !refs.length) return `<div class="ref-section-title">${title}</div><div class="ref-empty">${tr('ref.no_ref')}</div>`;
    return `<div class="ref-section-title">${title} (${refs.length})</div>` +
      refs.map(r => {
        const rolePill = r.role === 'src'
          ? `<span style="font-size:10px;padding:1px 5px;border-radius:3px;background:rgba(56,189,248,.15);color:var(--info)">${tr('ref.role_src')}</span>`
          : r.role === 'dst'
          ? `<span style="font-size:10px;padding:1px 5px;border-radius:3px;background:rgba(251,146,60,.15);color:var(--orange)">${tr('ref.role_dst')}</span>`
          : '';
        const actPill = r.action === 'accept'
          ? `<span style="font-size:10px;padding:1px 5px;border-radius:3px;background:rgba(34,197,94,.15);color:var(--green)">✓</span>`
          : `<span style="font-size:10px;padding:1px 5px;border-radius:3px;background:rgba(239,68,68,.15);color:var(--red)">✕</span>`;
        return `<div class="ref-row" onclick="_jumpToPolicy(${JSON.stringify(r.id).replace(/&/g,'&amp;').replace(/"/g,'&quot;')});document.getElementById('_ref-modal-overlay')?.remove()">
          <span class="ref-id">#${esc(String(r.id))}</span>
          <span class="ref-name">${esc(r.name||'-')}</span>
          ${rolePill}${actPill}
        </div>`;
      }).join('');
  }

  function _showRefModal(title, sub, bodyHTML) {
    const existing = document.getElementById('_ref-modal-overlay');
    if (existing) existing.remove();
    const ov = document.createElement('div');
    ov.className = 'ref-modal-overlay';
    ov.id = '_ref-modal-overlay';
    ov.innerHTML = `<div class="ref-modal">
      <div class="ref-modal-close" onclick="this.closest('.ref-modal-overlay').remove()">✕</div>
      <div class="ref-modal-title">${title}</div>
      <div class="ref-modal-sub">${sub}</div>
      ${bodyHTML}
    </div>`;
    ov.addEventListener('click', e => { if (e.target === ov) ov.remove(); });
    document.body.appendChild(ov);
  }


  // ── Global cross-field search ────────────────────────────────────────────
  // 比對邏輯（regex／欄位範圍）已抽到 firewall-analyzer-audit.js 的 runGlobalSearch()（純函式，
  // 不碰 DOM，供 Node 測試涵蓋）；這裡只負責讀 DOM 上的 checkbox/select 選項、組出結果 HTML
  // 寫回頁面，維持既有結果呈現方式不變（2026-09-23 新增 regex／欄位範圍功能）
  window.doGlobalQuery = function(q) {
    const el = $('global-search-result');
    if (!el) return;
    q = (q||'').trim();
    if (!q) { el.innerHTML = ''; return; }
    if (!PARSED) { el.innerHTML = `<div class="nodata">${tr('search.no_data')}</div>`; return; }
    const regexEl = $('g-search-regex'), scopeEl = $('g-search-scope');
    const useRegex = !!(regexEl && regexEl.checked);
    const scope = scopeEl ? scopeEl.value : 'all';
    const { results, regexError } = runGlobalSearch(PARSED, q, { useRegex, scope });
    const labeled = results.map(r => ({ ...r, label: SEC_LABELS[r.sec] ? SEC_LABELS[r.sec]() : r.sec }));
    let html = regexError ? `<div class="badge badge-warn" style="margin-bottom:8px;display:inline-block">${tr('search.regex_invalid')}</div>` : '';
    html += renderGlobalResults(labeled, q, useRegex);
    el.innerHTML = html;
  };

  function renderGlobalResults(results, q, useRegex) {
    if (!results.length) return `<div class="nodata">${tr('search.no_results')}</div>`;
    // 2026-08-09 稽核修復：比照同專案其餘 esc() 定義補上雙引號跳脫，統一一致（此處目前用法
    // 皆在文字內容而非屬性語境，非立即可利用，但避免未來新增用法時被誤用於屬性內）
    const esc = s => String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
    // 先在「原始字串」上找比對位置，三段各自 esc() 之後才組合，不能對已跳脫過的字串再搜尋一次
    // ——原本的寫法會把 "&" 跳脫成 "&amp;" 後才 indexOf()，若欄位內容本身含 &/</>/" 就會在跳脫後
    // 的字串裡找到錯位或落在實體字元中間的比對，導致畫面顯示的 <mark> 位置跑掉甚至破版
    // （2026-09 全功能審查發現）
    // 2026-09-23 新增 regex 模式：用同一個 RegExp 找命中位置與長度（一般文字模式命中長度固定
    // 是 q.length，regex 命中長度可能不同，如 "10\.\d+"），regex 建置失敗時降級為一般文字比對，
    // 與 doGlobalQuery() 呼叫 runGlobalSearch() 失敗時的降級邏輯一致
    let re = null;
    if (useRegex) { try { re = new RegExp(q, 'i'); } catch (e) { re = null; } }
    const hl = s => {
      const str = String(s);
      if (re) {
        const m = re.exec(str);
        if (!m || m[0] === '') return esc(str);
        const qi = m.index, qlen = m[0].length;
        return esc(str.slice(0,qi))+'<mark style="background:rgba(0,212,255,.25);border-radius:2px;padding:0 2px">'+esc(str.slice(qi,qi+qlen))+'</mark>'+esc(str.slice(qi+qlen));
      }
      const qi = str.toLowerCase().indexOf(q.toLowerCase()); if(qi<0)return esc(str); return esc(str.slice(0,qi))+'<mark style="background:rgba(0,212,255,.25);border-radius:2px;padding:0 2px">'+esc(str.slice(qi,qi+q.length))+'</mark>'+esc(str.slice(qi+q.length));
    };
    return results.map(({sec, label, count, rows}) => {
      const keys = Object.keys(rows[0]||{}).filter(k=>!['phase2','comment','_shadow'].includes(k)).slice(0,6);
      const rowsHtml = rows.map(r => `<tr>${keys.map(k=>`<td>${hl(r[k])}</td>`).join('')}</tr>`).join('');
      return `<div style="margin-bottom:18px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
          <span style="font-weight:700;color:var(--accent);font-size:13px">${esc(label)}</span>
          <span style="display:flex;align-items:center;gap:8px">
            <span style="font-size:11px;color:var(--text-dim)">${count} ${tr('search.results')}</span>
            <button type="button" onclick="showSection('${sec}')" style="padding:2px 10px;border-radius:4px;border:1px solid var(--accent);background:none;color:var(--accent);cursor:pointer;font-size:11px">${tr('search.goto')}</button>
          </span>
        </div>
        <div style="overflow-x:auto"><table>
          <thead><tr>${keys.map(k=>`<th>${esc(k)}</th>`).join('')}</tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table></div>
      </div>`;
    }).join('');
  }

  // ── Packet Walk: 路由最長前綴匹配 ─────────────────────────────────────
  function _lookupRoute(dstIp, routes) {
    if (!dstIp || !routes) return null;
    let best = null, bestLen = -1;
    // 路由與目的位址須同一家族（2026-09-29 QF）：IPv6 目的原本會被當成 IPv4 比對而命中 0.0.0.0/0
    const v6 = dstIp.includes(':');
    // dst 寫法：「位址/前綴」或「位址 點分遮罩」（FortiGate 為後者，原本只處理前者，IPv4 查表一直命中不到）；
    // IPv6 靜態路由在 FortiGate 的類型為 static6
    // 多家解析器把 0.0.0.0/0 標為 type 'default'（Zyxel／VyOS／EdgeRouter／H3C 等），原本被排除，預設路由永遠查不到（2026-10-05）
    routes.filter(r => r.type === 'static' || r.type === 'static6' || r.type === 'connected' || r.type === 'default').forEach(r => {
      if (!r.dst || r.dst.includes(':') !== v6) return;
      const parts = r.dst.trim().split(/\s*\/\s*|\s+/);
      const net = parts[0];
      const prefixLen = parts[1] === undefined ? (v6 ? 128 : 32) : (v6 ? parseInt(parts[1], 10) : _cidrPrefixLen(parts[1]));
      if (prefixLen === null || isNaN(prefixLen)) return;
      try {
        const target = v6 ? _ipv6ToBig(dstIp) : null;
        const hit = v6 ? (target !== null && _ipv6InPrefix(target, `${net}/${prefixLen}`)) : _ipInSubnet(dstIp, net, prefixLen);
        if (hit && prefixLen > bestLen) {
          bestLen = prefixLen; best = r;
        }
      } catch(e) {}
    });
    return best;
  }
  function _ipInSubnet(ip, net, prefix) {
    const toInt = s => s.trim().split('.').reduce((a,b)=>(a<<8)+(+b),0)>>>0;
    const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
    return (toInt(ip) & mask) === (toInt(net) & mask);
  }

  function _buildPacketWalkHtml(src, dst, res, routeMatch) {
    const accepted = res.action === 'accept';
    const denied = res.action === 'deny' || (!res.matched && res.action !== 'accept');
    const pName = res.matched ? esc(res.matched.name) : '';
    const step = (icon, label, detail, color, dim) =>
      `<div class="pw-step" style="background:var(--surface2);border:1px solid ${dim?'var(--border)':'var(--accent)'};border-radius:8px;padding:8px 12px;min-width:90px;text-align:center;opacity:${dim?'0.4':'1'}">
        <div style="font-size:20px">${icon}</div>
        <div style="font-size:11px;font-weight:600;color:${color||'var(--text)'};margin-top:2px">${label}</div>
        ${detail?`<div style="font-size:10px;color:var(--text-dim);margin-top:1px">${detail}</div>`:''}
      </div>`;
    const conn = (ok) => `<div class="pw-conn" style="width:28px;height:3px;background:${ok?'var(--green)':'var(--border)'};align-self:center;flex-shrink:0"></div>`;
    // 沒有出口介面的路由 device 為 '-'，改顯示下一跳
    const rLabel = routeMatch ? ([routeMatch.device, routeMatch.gateway].find(x => x && x !== '-') || '-') : tr('pw.no_route');
    const rColor = routeMatch ? 'var(--teal)' : 'var(--text-dim)';
    return `<div style="margin-bottom:12px;padding:12px 14px;background:var(--surface);border:1px solid var(--border);border-radius:8px">
      <div style="font-size:11px;font-weight:600;color:var(--text-dim);margin-bottom:10px;text-transform:uppercase;letter-spacing:.5px">${tr('pw.title')}</div>
      <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap">
        ${step('📤', tr('pw.src'), esc(src), 'var(--text)', false)}
        ${conn(true)}
        ${step(accepted?'✅':'❌', tr('pw.policy_hit'), pName, accepted?'var(--green)':'var(--red)', false)}
        ${conn(accepted)}
        ${step('🗺️', tr('pw.route_match'), rLabel, rColor, !accepted)}
        ${conn(accepted && !!routeMatch)}
        ${step('🔌', tr('pw.egress'), routeMatch&&accepted?(routeMatch.device||'-'):'-', 'var(--accent)', !accepted||!routeMatch)}
        ${conn(accepted && !!routeMatch)}
        ${step('📥', tr('pw.dst'), esc(dst), 'var(--text)', !accepted||!routeMatch)}
      </div>
      ${denied&&!res.matched?`<div style="font-size:11px;color:var(--text-dim);margin-top:8px">${tr('pw.deny_note')}</div>`:''}
    </div>`;
  }

  // ── 批次 IP/Policy 查詢（2026-09-29 新增）：解析／查詢邏輯在 core.js，這裡只接 DOM ──
  // ── 規則變更模擬（2026-10-06，第十二輪 MD）：變更清單只存在記憶體，載入新設定時清空 ──
  let _whatIf = [], LAST_WHATIF = null;
  function _wiRuleLabel(p) {
    return `${p._vdom ? p._vdom + ' / ' : ''}#${p.id}${p.name && p.name !== '-' && String(p.name) !== String(p.id) ? ' ' + p.name : ''} (${p.action}${_isDisabledStatus(p) ? ', ' + tr('whatif.disabled') : ''})`;
  }
  // ── 多台防火牆路徑查詢（2026-10-22，第三十三輪 XN7）：設備另外上傳、各自解析（FW_DIFF_PARSERS），只存在記憶體，
  // 與主上傳區無關；路徑引擎 FwPath.trace()（pathchain.js），畫面組裝在 sections.js
  // 第二階段（2026-10-23）：每台可貼上路由表（routeText／routeInfo）、手動串接對應表（#pc-links）、起點記設備物件（startDev）
  const _pc = { devices: [], last: null, startDev: null };
  function _pcParse(d) {
    d.error = false; d.parsed = null;
    if (!FW_DIFF_PARSERS[d.vendorKey]) return;
    try { d.parsed = FW_DIFF_PARSERS[d.vendorKey](d.text); } catch (e) { d.error = true; }
    const hn = d.parsed && d.parsed.deviceInfo && d.parsed.deviceInfo.hostname;
    d.name = hn && hn !== '-' ? hn : d.fileName;
    // 路由表的 ASA 物件名稱依設定檔解析，換廠牌重新解析設定後一併重算
    d.routeInfo = d.routeText && d.routeText.trim() ? FwPath.parseRouteTable(d.routeText, d.parsed) : null;
  }
  // 查詢結果＋路徑前面板（XN206，FwPanel.pathPanelHtml；設備索引與 _pcDevs() 一致，設備變動時結果已清除）
  function _pcResultHtml(r) { return buildPathChainResultHtml(r) + (!r.error && window.FwPanel ? window.FwPanel.pathPanelHtml(_pcDevs(), r) : ''); }
  // 下載路徑前面板 SVG（預設遮蔽位址）
  document.addEventListener('click', e => {
    const b = e.target && e.target.closest ? e.target.closest('[data-pc-panel-dl]') : null;
    if (!b || !_pc.last || !window.FwPanel) return;
    const m = $('pc-panel-mask'), pp = window.FwPanel.pathPanel(_pcDevs(), _pc.last.r, { mask: !m || m.checked });
    if (!pp) return;
    const url = URL.createObjectURL(new Blob(['<?xml version="1.0" encoding="UTF-8"?>\n' + pp.svg], { type: 'image/svg+xml' }));
    const a = document.createElement('a');
    a.href = url; a.download = 'path_panel.svg'; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  function _pcResetResult() { _pc.last = null; if ($('pc-result')) $('pc-result').innerHTML = ''; }
  function _pcRenderDevices() {
    const box = $('pc-devices'); if (!box) return;
    box.innerHTML = buildPathChainDevicesHtml(_pc.devices, [{ key: '', label: tr('pc.pick_vendor') }].concat(FW_VENDOR_META));
    const st = $('pc-start');
    if (st) {
      st.innerHTML = `<option value="">${esc(tr('pc.start_auto'))}</option>` + _pc.devices.map((d, i) => `<option value="${i}">${esc(tr('pc.start_from').replace('{name}', d.name))}</option>`).join('');
      // 起點記的是設備本身：移除其他設備後索引改變也不會指到別台，起點設備被移除則回到自動
      const idx = _pc.devices.indexOf(_pc.startDev);
      if (idx < 0) _pc.startDev = null;
      st.value = idx >= 0 ? String(idx) : '';
    }
    _pcLinksChanged(true);
    if (_pc.last && $('pc-result')) $('pc-result').innerHTML = _pcResultHtml(_pc.last.r);
  }
  window._pcAddFiles = async function(input) {
    const files = [...(input.files || [])]; input.value = '';
    for (const f of files) {
      const text = (await readFile(f)).replace(/^﻿/, '').replace(/\r\n/g, '\n');
      const det = detectFwVendor(text);
      const d = { fileName: f.name, text, vendorKey: FW_DIFF_PARSERS[det] ? det : '', name: f.name };
      _pcParse(d);
      _pc.devices.push(d);
    }
    _pcResetResult();
    if ($('pc-msg')) $('pc-msg').textContent = tr('pc.loaded').replace('{n}', _pc.devices.length);
    _pcRenderDevices();
  };
  window._pcSetVendor = function(i, key) { const d = _pc.devices[i]; if (!d) return; d.vendorKey = key; _pcParse(d); _pcResetResult(); _pcRenderDevices(); };
  window._pcRemove = function(i) { _pc.devices.splice(i, 1); _pcResetResult(); _pcRenderDevices(); };
  window._pcClear = function() { _pc.devices = []; _pc.startDev = null; _pcResetResult(); if ($('pc-msg')) $('pc-msg').textContent = ''; _pcRenderDevices(); };
  window._pcSetStart = function(v) { _pc.startDev = v === '' ? null : (_pc.devices[+v] || null); };
  window._pcToggleRoutes = function(i) { const d = _pc.devices[i]; if (!d) return; d.showRoutes = !d.showRoutes; _pcRenderDevices(); };
  window._pcSetRoutes = function(i, text) {
    const d = _pc.devices[i]; if (!d) return;
    d.routeText = text;
    d.routeInfo = text.trim() ? FwPath.parseRouteTable(text, d.parsed) : null;
    _pcResetResult(); _pcRenderDevices();
  };
  // 手動串接對應表：設備名稱與 #序號依設備清單；回傳以「可查詢設備（已解析）」索引表示的 links
  function _pcLinks(devs) {
    const ta = $('pc-links');
    const res = FwPath.parseLinkMap(ta ? ta.value : '', _pc.devices.map(d => d.name));
    const links = [];
    res.links.forEach(l => {
      const from = devs.findIndex(x => x.dev === _pc.devices[l.from]), to = devs.findIndex(x => x.dev === _pc.devices[l.to]);
      if (from < 0 || to < 0) res.errors.push({ line: l.line, reason: 'unparsed' });
      else links.push(Object.assign({}, l, { from, to }));
    });
    return { links, errors: res.errors.sort((a, b) => a.line - b.line) };
  }
  function _pcDevs() { return _pc.devices.filter(d => d.parsed).map(d => ({ name: d.name, parsed: d.parsed, routes: d.routeInfo && d.routeInfo.routes.length ? d.routeInfo.routes : undefined, dev: d })); }
  window._pcLinksChanged = function(keepResult) {
    const msg = $('pc-links-msg'), ta = $('pc-links');
    if (!keepResult) _pcResetResult();
    if (!msg || !ta) return;
    if (!ta.value.trim()) { msg.innerHTML = ''; return; }
    const r = _pcLinks(_pcDevs());
    msg.innerHTML = `<span style="color:var(--text-dim)">${esc(tr('pc.links_ok').replace('{n}', r.links.length))}</span>` +
      r.errors.map(e => `<div style="color:var(--orange,#f59e0b)">${esc(tr('pc.links_err').replace('{line}', e.line).replace('{reason}', tr('pc.lerr_' + e.reason)))}</div>`).join('');
  };
  window._pcRun = function() {
    const out = $('pc-result'); if (!out) return;
    const devs = _pcDevs();
    if (!devs.length) { out.innerHTML = buildPathChainResultHtml({ error: 'no_devices' }); return; }
    // 起點設備未解析時不參與查詢
    const start = _pc.startDev ? devs.findIndex(d => d.dev === _pc.startDev) : null;
    if (_pc.startDev && start < 0) { out.innerHTML = buildPathChainResultHtml({ error: 'start_unparsed' }); return; }
    const q = { src: $('pc-src').value.trim(), dst: $('pc-dst').value.trim(), proto: $('pc-proto').value, port: $('pc-port').value.trim(), start };
    const r = FwPath.trace(devs, q, { links: _pcLinks(devs).links });
    _pc.last = r.error ? null : { q, r };
    out.innerHTML = _pcResultHtml(r);
    // 彩蛋：繞圈與走滿 16 跳
    if (!r.error && r.result.kind === 'loop') showEggToast(r.hops.length >= FwPath.MAX_HOPS ? tr('egg.pc_ttl') : tr('egg.pc_loop').replace('{n}', r.hops.length));
  };
  window._pcExport = function(fmt) {
    if (!_pc.last) return;
    const { q, r } = _pc.last;
    const rule = x => x ? `#${x.id}${x.name && String(x.name) !== String(x.id) ? ' ' + x.name : ''}` : tr('pc.implicit_deny');
    const stop = a => a === 'noRoute' || a === 'blackhole';
    const rows = r.hops.map((h, i) => [i + 1, h.device, h.ingress || '-', h.src || '-', h.dst, h.dnat ? h.dnat.toIp + (h.dnat.toPort ? ':' + h.dnat.toPort : '') : '', h.snatTo || '',
      stop(h.action) ? '-' : rule(h.rule), tr('pc.act_' + h.action), h.egress || '-',
      h.nextDevice || (h.route ? (h.route.connected ? tr('pc.connected') : (h.route.gateway || '-')) : '-'), pathChainHopNotes(h).join('; ')]);
    const head = ['#', tr('pc.col_device'), tr('pc.col_ingress'), tr('pc.col_src'), tr('pc.col_dst'), 'DNAT', 'SNAT', tr('pc.col_rule'), tr('pc.col_action'), tr('pc.col_egress'), tr('pc.col_next'), tr('pc.col_notes')];
    const base = 'path_' + q.src.replace(/[^\w.]/g, '_') + '_to_' + q.dst.replace(/[^\w.]/g, '_');
    if (fmt === 'csv') { Reporter.download(Reporter.toCSV(rows, head), base + '.csv', 'text/csv'); return; }
    const md = s => String(s).replace(/\|/g, '\\|');
    const L = [`# ${tr('pc.title')}`, '', `${q.src} → ${q.dst} ${q.proto}${q.port ? '/' + q.port : ''}`, '', `**${tr('pc.res_' + r.result.kind).replace('{device}', r.result.device || '').replace('{egress}', r.result.egress || '-')
      .replace('{owner}', r.result.owner || '').replace('{nextHop}', r.result.nextHop || tr('pc.no_nexthop')).replace('{dst}', r.result.dst || '').replace('{rule}', rule(r.result.rule))}**`, '',
      '| ' + head.join(' | ') + ' |', '|' + head.map(() => '---').join('|') + '|', ...rows.map(x => '| ' + x.map(md).join(' | ') + ' |'), '',
      `> ${tr('pc.warn_route')}`, `> ${tr('pc.warn_snat')}`, `> ${tr('pc.warn_link')}`, `> ${tr('pc.warn_scope')}`, ''];
    Reporter.download(L.join('\n'), base + '.md', 'text/markdown');
  };
  function _wiRenderList() {
    const el = $('wi-list'); if (!el) return;
    const pols = (PARSED && PARSED.policies) || [];
    el.innerHTML = _whatIf.map((c, n) => `<div style="font-size:12px;padding:3px 0">${n + 1}. ${esc(tr('whatif.op_' + c.op))}${tkColon()}${esc(pols[c.idx] ? _wiRuleLabel(pols[c.idx]) : '?')}`
      + (c.op === 'move' ? ` → ${esc(c.target === -1 ? tr('whatif.to_end') : tr('whatif.before').replace('{rule}', pols[c.target] ? _wiRuleLabel(pols[c.target]) : '?'))}` : '')
      + ` <button type="button" class="btn btn-ghost btn-sm" onclick="_wiRemove(${n})">✕</button></div>`).join('');
  }
  window._wiAdd = function() {
    const op = ($('wi-op') || {}).value, idx = parseInt(($('wi-rule') || {}).value, 10);
    if (!op || !Number.isFinite(idx)) return;
    const c = { op, idx };
    if (op === 'move') c.target = parseInt(($('wi-target') || {}).value, 10);
    _whatIf.push(c); _wiRenderList();
  };
  window._wiRemove = function(n) { _whatIf.splice(n, 1); _wiRenderList(); };
  window._wiClear = function() { _whatIf = []; LAST_WHATIF = null; _wiRenderList(); const r = $('wi-result'); if (r) r.innerHTML = ''; };
  window._wiRun = function() {
    const el = $('wi-result'); if (!el || !PARSED) return;
    if (!_whatIf.length) { el.innerHTML = `<div class="nodata">${tr('whatif.empty')}</div>`; return; }
    const { rows, errors } = parseBatchQueryCSV(($('batch-input') || {}).value || '');
    const sim = applyPolicyWhatIf(PARSED, _whatIf);
    LAST_WHATIF = rows.length ? compareBatchQuery(rows, PARSED, sim.parsed, _batchOpts()) : [];
    const shadow = compareShadowing(analyzeRuleShadowing(PARSED.policies || [], PARSED.addresses), analyzeRuleShadowing(sim.parsed.policies, PARSED.addresses));
    el.innerHTML = buildWhatIfResultHtml(LAST_WHATIF, errors, shadow, rows.length);
  };
  // 批次查詢「預期」不符列的可能原因（XN102）：事件代理展開／收合
  document.addEventListener('click', e => {
    const b = e.target.closest && e.target.closest('[data-mh-row]');
    if (!b) return;
    const row = document.querySelector('#batch-result tr[data-mh-for="' + String(b.dataset.mhRow).replace(/\D/g, '') + '"]');
    if (row) row.hidden = !row.hidden;
  });
  window._runBatchQuery = function() {
    const el = $('batch-result'); if (!el) return;
    const { rows, errors } = parseBatchQueryCSV(($('batch-input')||{}).value||'');
    const vdom = $('q-vdom') ? $('q-vdom').value : '__all__';
    LAST_BATCH_RESULTS = runBatchPolicyQuery(rows, vdom, PARSED, _batchOpts());
    LAST_TIGHTEN = analyzeObservedTraffic(LAST_BATCH_RESULTS, PARSED);
    el.innerHTML = buildBatchQueryResultHtml(LAST_BATCH_RESULTS, errors, { parsed: PARSED, vdom });
    const tg = $('tighten-result'); if (tg) tg.innerHTML = buildObservedTrafficHtml(LAST_TIGHTEN, PARSED.vendor === 'FortiGate');
    LAST_LOG_HITS = LAST_BATCH_RESULTS.some(r => r.count != null) ? fwPolicyLogHits(LAST_BATCH_RESULTS, PARSED.policies) : null;
    const lh = $('loghits-result'); if (lh) lh.innerHTML = buildLogHitsHtml(LAST_LOG_HITS, PARSED);
    _fwReplyBatchToLog(el);
  };
  // 把批次查詢的判斷結果回傳給開啟本頁的 log 分析（XN131）：只送連線與 accept／deny／mixed／unknown，
  // 不含規則名稱與設定內容；位址範圍列（展開多組）不送。file:// 的 origin 無法指定，用 '*'
  function _fwReplyBatchToLog(el) {
    if (!_fwBatchFromLog || !window.opener || !LAST_BATCH_RESULTS) return;
    const rows = LAST_BATCH_RESULTS.filter(r => r.combos === 1).slice(0, 200).map(r => ({ src: String(r.src), dst: String(r.dst), proto: r.proto, port: String(r.port || ''),
      action: (r.svcUnknown || r.hasFqdn) ? 'unknown' : r.action === 'accept' ? 'accept' : r.action === 'mixed' ? 'mixed' : /deny|drop|reject/.test(r.action || '') ? 'deny' : 'unknown', nat: !!r.nat }));
    if (!rows.length) return;
    const origin = (location.protocol === 'file:' || location.origin === 'null') ? '*' : location.origin;
    try { window.opener.postMessage({ type: '_naFwBatchResult', vendor: String((PARSED && PARSED.vendor) || ''), rows }, origin); } catch (e) { return; }
    el.insertAdjacentHTML('afterbegin', `<div data-fw-replied style="font-size:12px;color:var(--text-dim);margin-bottom:8px">↩ ${esc(tr('fwq.replied').replace('{n}', rows.length))}</div>`);
  }
  window._fwTightenScript = function() {
    if (!PARSED || !LAST_TIGHTEN.length) return;
    const r = buildFortiGateTightenScript(PARSED, LAST_TIGHTEN);
    if (!r.text) { alert(tr('tighten.script_none')); return; }
    const host = (PARSED.deviceInfo && PARSED.deviceInfo.hostname && PARSED.deviceInfo.hostname !== '-') ? PARSED.deviceInfo.hostname : 'firewall';
    Reporter.download(r.text, host.replace(/[^\w.\-]/g, '_') + '_tighten_draft.txt', 'text/plain');
  };
  window._loadBatchFile = function(input) {
    const f = input.files && input.files[0]; if (!f) return;
    const rd = new FileReader();
    rd.onload = () => { const t = $('batch-input'); if (t) t.value = String(rd.result||''); input.value = ''; };
    rd.readAsText(f);
  };
  window._downloadBatchSample = function() {
    Reporter.download('src,dst,proto,port,expect\r\n192.168.1.10,10.0.0.5,TCP,443,accept\r\n192.168.1.10,10.0.0.5,TCP,22,deny\r\n10.0.0.8,8.8.8.8,UDP,53,\r\n192.168.1.0/30,10.0.0.5,TCP,443,accept\r\n', 'fw_batch_query_sample.csv', 'text/csv');
  };

  // ── 無法解析設定檔回報（2026-09-29 新增）：提示列與轉送 config_anonymizer ──────
  // 沿用既有 `_netAnalyzer_pending` 交接 key，額外帶 report 中繼資料（見 config-anonymizer.html）
  // 只上傳無線控制器設定檔（沒有其他防火牆欄位）
  function _onlyWlcUpload(){
    return !!ST.raw.l&&!['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e'].some(v=>ST.raw[v]);
  }
  function renderReportBar(){
    const bar=$('report-bar'); if(!bar)return;
    // 無線控制器本來就沒有防火牆規則，不提示「解析結果過少」
    const trig=PARSED&&!_onlyWlcUpload()?fwReportTrigger(PARSED,REPORT_UNKNOWN_SLOTS):'';
    if(!trig){bar.style.display='none';bar.innerHTML='';return;}
    bar.innerHTML=`⚠ ${esc(tr('report.bar_'+trig))} <button class="btn btn-ghost btn-sm" style="margin-left:8px" onclick="_sendReportToAnonymizer()">📮 ${esc(tr('report.bar_btn'))}</button>`;
    bar.style.display='';
  }
  window._sendReportToAnonymizer = function(){
    var slots=['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e','b','o','l'];
    var texts=slots.map(function(v){return ST.raw[v]||'';}).filter(Boolean);
    if(!texts.length||!PARSED)return;
    var trig=fwReportTrigger(PARSED,REPORT_UNKNOWN_SLOTS)||'manual';
    var vendor=(trig==='unknown_vendor'?REPORT_UNKNOWN_SLOTS[0]:REPORT_FIRST_SLOT_VENDOR)||'unknown';
    var wrote=false;
    try{
      localStorage.setItem('_netAnalyzer_pending', JSON.stringify({
        name:'', text:texts.join('\n'), ts:Date.now(), vendor:null,
        report:{tool:'firewall_analyzer', trigger:trig, vendor:vendor, stats:fwReportStats(PARSED)}
      }));
      wrote=true;
    }catch(e){ alert(tr('err.sendFail')); }
    var w=window.open('config-anonymizer.html','_blank');
    if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.sendPopupBlocked')); }
  };

  // ── IP/Policy Query: run ────────────────────────────────────────────────
  // 查詢選項（2026-10-01，YC／YA）：只看新連線（預設勾選）、進入介面／區域；批次查詢共用「只看新連線」，
  // 介面則由 CSV 的 srcintf 欄逐列指定
  // 批次查詢與變更模擬共用：與單筆查詢同一個「考慮目的 NAT」勾選（第二十五輪 LB）
  function _batchOpts() {
    return Object.assign(_queryOpts(false), { nat: !$('q-nat') || $('q-nat').checked });
  }
  function _queryOpts(withIntf = true) {
    const nb = $('q-newonly'), it = $('q-srcintf');
    return { newOnly: nb ? nb.checked : true, srcIntf: withIntf && it ? it.value.trim() : '' };
  }
  window._runQuery = function() {
    const src  = ($('q-src')||{}).value||'';
    const dst  = ($('q-dst')||{}).value||'';
    const proto= ($('q-proto')||{}).value||'any';
    const port = ($('q-port')||{}).value||'';
    const vdom = $('q-vdom') ? $('q-vdom').value : '__all__';
    const el = $('query-result');
    if (!el) return;

    // 目的 NAT 換算（KJ）：以對外位址查詢時，找出命中的 VIP／DNAT／埠轉送；依廠牌決定規則比對轉換前或轉換後位址
    const natOn = !$('q-nat') || $('q-nat').checked;
    const dnat = natOn ? _findDestNat(dst.trim(), proto, port, PARSED, _queryOpts()) : null;
    const natStage = dnat ? _natStage(PARSED && PARSED.vendor) : '';
    const qDst = dnat && natStage === 'post' ? dnat.toIp : dst.trim();
    const qPort = dnat && natStage === 'post' ? dnat.toPort : port;
    // dnat：MikroTik connection-nat-state=dstnat／!dstnat 規則依此判斷（XN126）
    const res = _runPolicyQuery(src.trim(), qDst, proto, qPort, vdom, PARSED, Object.assign(_queryOpts(), { dnat: !!(dnat && natStage === 'post') }));
    const altRes = dnat && natStage === 'unknown' ? _runPolicyQuery(src.trim(), dnat.toIp, proto, dnat.toPort, vdom, PARSED, _queryOpts()) : null;
    if (!res) { el.innerHTML = '<div class="nodata">'+tr('query.no_policy')+'</div>'; LAST_QUERY_TRACE = null; return; }
    if (res.error === 'invalid_ip') {
      el.innerHTML = `<div style="color:var(--red);padding:10px 0">${tr('query.invalid_ip')}</div>`; LAST_QUERY_TRACE = null; return;
    }
    // CSV 匯出按鈕快取：只保留目前畫面上的單次查詢結果（非歷史批次），見上方
    // LAST_QUERY_TRACE 宣告處註解
    LAST_QUERY_TRACE = { src: src.trim(), dst: qDst, proto, port: qPort, trace: res.trace || [], matched: res.matched || null };
    // Packet Walk 路由查詢
    // 介面位址所在網段視為直連路由（2026-10-06）：原本只看設定檔的靜態路由，內部目的位址會被預設路由帶往 WAN
    const _pwConnected = [];
    ((PARSED && PARSED.interfaces) || []).forEach(i => [{ ip: i.ip, mask: i.mask }].concat(i.secondaryIps || []).forEach(a => {
      if (a && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a.ip || '') && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a.mask || '') && a.mask !== '255.255.255.255')
        _pwConnected.push({ type: 'connected', dst: `${a.ip} ${a.mask}`, gateway: '-', device: i.name });
    }));
    const _pwRoutes = ((PARSED && PARSED.routes) || []).concat(_pwConnected);
    // 轉送依轉換後的目的位址查路由
    const _pwDst = dnat ? dnat.toIp : dst.trim();
    const _pwRoute = (res.action === 'accept' && _pwDst) ? _lookupRoute(_pwDst, _pwRoutes) : null;
    const _pwHtml = _buildPacketWalkHtml(src.trim(), _pwDst, res, _pwRoute);
    let natHtml = '';
    if (dnat) {
      const from = dst.trim() + (port ? ':' + port : ''), to = dnat.toIp + (dnat.toPort ? ':' + dnat.toPort : '');
      const fill = k => tr(k).replace('{rule}', dnat.name).replace('{from}', from).split('{to}').join(to);
      let alt = '';
      if (altRes && !altRes.error) {
        const am = altRes.matched;
        alt = `<div style="margin-top:4px">${esc(fill('query.nat_alt'))} <b>${am ? esc(am.name) + ' (' + (altRes.action === 'accept' ? 'ACCEPT' : 'DENY') + ')' : esc(tr('query.result_implicit'))}</b></div>`;
      }
      natHtml = `<div id="query-nat-note" style="padding:8px 12px;border-radius:8px;border:1px dashed var(--accent);margin-bottom:10px;font-size:12px">🔀 ${esc(fill('query.nat_' + natStage))}${alt}</div>`;
    }

    // 結果橫幅
    let banner = '';
    const p = res.matched;
    const _qLbl = `<span style="font-family:monospace;font-size:11px;color:var(--text-dim);display:block;margin-bottom:4px">`
      + `${esc(src)} → ${esc(dst)}`
      + (proto && proto!=='any' ? ` ${esc(proto.toUpperCase())}` : '')
      + (port ? `:${esc(port)}` : '')
      + `</span>`;
    const fqdnNote = ((res.trace.find(t=>t.result==='match'&&t.hasFqdn))
      ? ` <span style="font-size:11px;color:var(--orange)">(${tr('query.fqdn_note')})</span>` : '') +
      // RouterOS（XN126）：使用的鏈、依位址推得的進出介面；鏈尾預設放行另註明
      // 路由器類（netfilter 式鏈，XN126／XN127）：使用的鏈、依位址推得的進出介面；鏈尾預設動作另註明
      (res.nfChain ? `<div style="margin-top:6px;font-size:12px;font-weight:400;color:var(--text-dim)">${esc(tr(res.nfPick === 'host' ? 'query.nf_chain_host' : 'query.nf_chain').replace('{chain}', res.nfChain).replace('{in}', res.nfIn || '-').replace('{out}', res.nfOut || '-'))}${res.nfDefault ? ' ' + esc(tr('query.nf_default').replace('{chain}', res.nfDefault).replace('{action}', res.nfDefaultAction === 'deny' ? 'DENY' : 'ACCEPT')) : ''}</div>` : '');
    const _mt = res.trace.find(t=>t.result==='match');
    const _rSrc = _mt&&_mt.resolvedSrc;
    const _rDst = _mt&&_mt.resolvedDst;
    const resolvedDetail = (_rSrc||_rDst) ? `
      <div style="margin-top:6px;font-size:12px;font-family:monospace;line-height:1.7">
        <span style="color:var(--text-dim)">Src :</span>
        ${_rSrc ? `<b>${esc(_rSrc.display)}</b><span style="color:var(--text-dim)"> ${esc(_rSrc.detail||'')}</span>` : '<span style="color:var(--text-dim)">-</span>'}
        &nbsp;&nbsp;
        <span style="color:var(--text-dim)">Dst :</span>
        ${_rDst ? `<b>${esc(_rDst.display)}</b><span style="color:var(--text-dim)"> ${esc(_rDst.detail||'')}</span>` : '<span style="color:var(--text-dim)">-</span>'}
      </div>` : '';
    if (res.action==='accept') {
      banner = `<div style="padding:12px 16px;border-radius:8px;background:color-mix(in srgb,var(--green) 15%,var(--bg2));border:1px solid var(--green);margin-bottom:12px;font-weight:600;font-size:13px">
        ${_qLbl}${tr('query.result_accept')} — ${tr('query.result_match')}: <b>${esc(p.name)}</b>
        <span style="font-family:monospace;color:var(--text-dim)">(ID: ${esc(p.id)})</span>
        | Action: <span style="color:var(--green)">ACCEPT</span>${fqdnNote}
        ${resolvedDetail}
      </div>`;
    } else if (res.action==='deny' && p) {
      banner = `<div style="padding:12px 16px;border-radius:8px;background:color-mix(in srgb,var(--red) 15%,var(--bg2));border:1px solid var(--red);margin-bottom:12px;font-weight:600;font-size:13px">
        ${_qLbl}${tr('query.result_deny')} — ${tr('query.result_match')}: <b>${esc(p.name)}</b>
        <span style="font-family:monospace;color:var(--text-dim)">(ID: ${esc(p.id)})</span>
        | Action: <span style="color:var(--red)">DENY</span>${fqdnNote}
        ${resolvedDetail}
      </div>`;
    } else if (res.action==='goto_next' && p) {
      banner = `<div style="padding:12px 16px;border-radius:8px;background:color-mix(in srgb,var(--yellow) 15%,var(--bg2));border:1px solid var(--yellow);margin-bottom:12px;font-weight:600;font-size:13px">
        ${_qLbl}${tr('query.result_goto_next')} — ${tr('query.result_match')}: <b>${esc(p.name)}</b>
        <span style="font-family:monospace;color:var(--text-dim)">(ID: ${esc(p.id)})</span> | Action: GOTO_NEXT${fqdnNote}
        ${resolvedDetail}
      </div>`;
    } else {
      banner = `<div style="padding:12px 16px;border-radius:8px;background:color-mix(in srgb,var(--text-dim) 15%,var(--bg2));border:1px solid var(--border);margin-bottom:12px;font-weight:600;font-size:13px">
        ${_qLbl}${tr('query.result_implicit')}
        ${res.paDefault ? `<div style="margin-top:6px;font-size:12px;font-weight:400;color:var(--text-dim)">${esc(tr('query.pan_default_note').replace('{intra}', res.paDefault.intrazone === 'accept' ? 'ACCEPT' : 'DENY').replace('{inter}', res.paDefault.interzone === 'accept' ? 'ACCEPT' : 'DENY'))}</div>` : ''}
      </div>`;
    }

    // ASA 兩段式判斷的路徑說明（第十八輪 TF）
    if (res.asa) {
      const ap = tr('query.asa_path').replace('{in}', res.asa.ingress).replace('{sin}', res.asa.secIn).replace('{out}', res.asa.egress).replace('{sout}', res.asa.secOut);
      banner += `<div style="margin:-6px 0 12px;font-size:12px;color:var(--text-dim)">${esc(ap)}${res.asa.stage === 'seclevel' && res.action !== 'accept' ? '<br>' + esc(tr('query.asa_seclevel_deny')) : ''}</div>`;
    }
    // Trace 表格
    const traceRows = res.trace.map((t,i) => {
      const isMatch = t.result==='match';
      const bg = isMatch ? 'color-mix(in srgb,var(--green) 12%,transparent)' : '';
      let statusCell = '';
      if (t.result==='disabled') statusCell = `<span style="color:var(--text-dim)">${tr('query.trace_disabled')}</span>`;
      else if (isMatch) statusCell = `<span style="color:var(--green);font-weight:600">${tr('query.trace_match')}</span>`;
      else if (t.reason==='src_addr'||t.reason==='dst_addr') statusCell = `<span style="color:var(--text-dim)">${tr('query.trace_skip_addr')}</span>`;
      else if (t.reason==='service') statusCell = `<span style="color:var(--text-dim)">${tr('query.trace_skip_svc')}</span>`;
      else if (t.reason==='state') statusCell = `<span style="color:var(--text-dim)">${tr('query.trace_skip_state')}</span>`;
      else if (t.reason==='intf') statusCell = `<span style="color:var(--text-dim)">${tr('query.trace_skip_intf')}</span>`;
      const act = t.policy.action==='accept'
        ? `<span class="badge badge-allow">ACCEPT</span>`
        : `<span class="badge badge-deny">DENY</span>`;
      const mainRow = `<tr style="background:${bg}">
        <td style="padding:3px 8px;color:var(--text-dim);font-family:monospace">${i+1}</td>
        <td style="padding:3px 8px;font-family:monospace">${esc(t.policy.id)}</td>
        <td style="padding:3px 8px">${esc(t.policy.name)}</td>
        <td style="padding:3px 8px;font-family:monospace;font-size:11px;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(t.policy.srcAddr)}">${esc(t.policy.srcAddr)}</td>
        <td style="padding:3px 8px;font-family:monospace;font-size:11px;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(t.policy.dstAddr)}">${esc(t.policy.dstAddr)}</td>
        <td style="padding:3px 8px">${act}</td>
        <td style="padding:3px 8px">${statusCell}</td>
      </tr>`;
      let resolvedRow = '';
      if (isMatch && t.resolvedSrc) {
        const si = t.resolvedSrc, di = t.resolvedDst;
        resolvedRow = `<tr style="background:${bg}">
          <td colspan="2" style="border-top:none"></td>
          <td colspan="5" style="padding:2px 8px 6px;font-size:11px;font-family:monospace;border-top:none">
            <span style="color:var(--text-dim)">Src →</span>
            <span style="color:var(--green);font-weight:600">${si?esc(si.display):'-'}</span>
            ${si&&si.detail?`<span style="color:var(--text-dim)"> (${esc(si.detail)})</span>`:''}
            &nbsp;&nbsp;
            <span style="color:var(--text-dim)">Dst →</span>
            <span style="color:var(--green);font-weight:600">${di?esc(di.display):'-'}</span>
            ${di&&di.detail?`<span style="color:var(--text-dim)"> (${esc(di.detail)})</span>`:''}
          </td>
        </tr>`;
      }
      return mainRow + resolvedRow;
    }).join('');

    // 規則與實測不符時的可能原因（XN102）：依設定推得，目的用轉換後的位址
    const _qo = _queryOpts();
    const mhHtml = window.buildMismatchHintsHtml ? buildMismatchHintsHtml(PARSED, { src: src.trim(), dst: _pwDst, proto, port: qPort, vdom, srcIntf: _qo.srcIntf, newOnly: _qo.newOnly }, res, { id: 'query-hints' }) : '';
    el.innerHTML = natHtml + _pwHtml + banner + mhHtml + `
      <details open>
        <summary style="cursor:pointer;font-weight:600;margin-bottom:8px;font-size:13px;user-select:none">
          ${tr('query.trace_title')} (${res.trace.length})
        </summary>
        <div style="overflow-x:auto;border-radius:6px;border:1px solid var(--border)">
          <table style="width:100%;border-collapse:collapse;font-size:12px">
            <thead><tr style="background:var(--bg3)">
              <th style="padding:5px 8px;text-align:left;color:var(--text-dim)">#</th>
              <th style="padding:5px 8px;text-align:left">ID</th>
              <th style="padding:5px 8px;text-align:left">${tr('col.name')}</th>
              <th style="padding:5px 8px;text-align:left">Src Addr</th>
              <th style="padding:5px 8px;text-align:left">Dst Addr</th>
              <th style="padding:5px 8px;text-align:left">${tr('col.action')}</th>
              <th style="padding:5px 8px;text-align:left">${tr('col.status')}</th>
            </tr></thead>
            <tbody>${traceRows}</tbody>
          </table>
        </div>
      </details>`;
  };
  window._runQuery = window._runQuery;

  // Feature 1: Address object popup
  window._showAddr = function(encoded) {
    let name;
    try { name = decodeURIComponent(escape(atob(encoded))); }
    catch(e) { name = encoded; }
    name = String(name).trim();
    if (!PARSED) return;
    const obj = PARSED.addresses.find(a => a.name === name || a.name.trim() === name);
    const detailRows = [];
    if (obj) {
      detailRows.push([tr('popup.col_name'), obj.name], [tr('popup.col_category'), obj.category], [tr('popup.col_type'), obj.type]);
      if (obj.subnet  && obj.subnet  !== '-') detailRows.push([tr('popup.col_subnet'), obj.subnet]);
      if (obj.fqdn    && obj.fqdn    !== '-') detailRows.push([tr('popup.col_fqdn'), obj.fqdn]);
      if (obj.startIp && obj.startIp !== '-') detailRows.push([tr('popup.col_start_ip'), obj.startIp]);
      if (obj.endIp   && obj.endIp   !== '-') detailRows.push([tr('popup.col_end_ip'), obj.endIp]);
      if (obj.members && obj.members !== '-') detailRows.push([tr('popup.col_members'), obj.members]);
      if (obj.comment && obj.comment !== '-') detailRows.push([tr('popup.col_comment'), obj.comment]);
      if (obj._vdom)                          detailRows.push([tr('popup.col_vdom'), obj._vdom]);
    } else {
      detailRows.push([tr('popup.addr_name'), name], [tr('popup.desc'), tr('popup.default_obj')]);
    }
    const detailHTML = `<table style="font-size:12px;width:100%;border-collapse:collapse;margin-bottom:10px">${
      detailRows.map(([k,v])=>`<tr><td style="color:var(--text-dim);padding:2px 8px 2px 0;white-space:nowrap">${esc(k)}</td><td class="mono">${esc(String(v))}</td></tr>`).join('')
    }</table>`;
    const refs = (window._addrRefs || {})[name] || [];
    const refsHTML = _refListHTML(refs, tr('ref.title_addr'));
    _showRefModal('📦 ' + esc(name), tr('popup.addr_obj'), detailHTML + refsHTML);
  };
  window.showAddrDetail = function(name) { _showAddr(btoa(unescape(encodeURIComponent(name)))); };

  // Feature 1b: Service object popup
  window._showSvc = function(encoded) {
    let name;
    try { name = decodeURIComponent(escape(atob(encoded))); }
    catch(e) { name = encoded; }
    name = String(name).trim();
    if (!PARSED) return;
    const obj = PARSED.services.find(s => s.name === name || s.name.trim() === name);
    const detailRows = [];
    if (obj) {
      detailRows.push([tr('popup.col_name'), obj.name], [tr('popup.col_category'), obj.category], [tr('popup.col_proto'), obj.proto||'-']);
      if (obj.tcpPorts && obj.tcpPorts !== '-') detailRows.push(['TCP Ports', obj.tcpPorts]);
      if (obj.udpPorts && obj.udpPorts !== '-') detailRows.push(['UDP Ports', obj.udpPorts]);
      if (obj.icmpType && obj.icmpType !== '-') detailRows.push(['ICMP Type', obj.icmpType]);
      if (obj.members  && obj.members  !== '-') detailRows.push([tr('popup.col_members'), obj.members]);
      if (obj.comment  && obj.comment  !== '-') detailRows.push([tr('popup.col_comment'), obj.comment]);
    } else {
      detailRows.push([tr('popup.svc_name'), name], [tr('popup.desc'), tr('popup.default_obj')]);
    }
    const detailHTML = `<table style="font-size:12px;width:100%;border-collapse:collapse;margin-bottom:10px">${
      detailRows.map(([k,v])=>`<tr><td style="color:var(--text-dim);padding:2px 8px 2px 0;white-space:nowrap">${esc(k)}</td><td class="mono">${esc(String(v))}</td></tr>`).join('')
    }</table>`;
    const refs = (window._svcRefs || {})[name] || [];
    const refsHTML = _refListHTML(refs, tr('ref.title_svc'));
    _showRefModal('⚙️ ' + esc(name), tr('popup.svc_obj'), detailHTML + refsHTML);
  };

  // NAT 物件反查彈窗（2026-09-15 新增）：比照 _showAddr()/_showSvc() 同款樣式，NAT 表格列
  // 目前顯示的欄位已比 address/service 精簡（見上方 case 'nat' rowFn），直接沿用該列已有的
  // type/subtype/extIp 等欄位組 detail 表格，不重新查表
  window._showNatRef = function(encoded) {
    let name;
    try { name = decodeURIComponent(escape(atob(encoded))); }
    catch(e) { name = encoded; }
    name = String(name).trim();
    if (!PARSED) return;
    const obj = (PARSED.nat || []).find(n => n.name === name || (n.name||'').trim() === name);
    const detailRows = [];
    if (obj) {
      detailRows.push([tr('col.type'), obj.type], [tr('col.name'), obj.name], [tr('col.subtype'), obj.vipType||obj.poolType||'-']);
      if (obj.extIp || obj.startIp) detailRows.push([tr('col.ext_ip'), obj.extIp||obj.startIp||'-']);
      if (obj.mapIp || obj.endIp) detailRows.push([tr('col.map_ip'), obj.mapIp||obj.endIp||'-']);
      if (obj.comment) detailRows.push([tr('col.desc'), obj.comment]);
    } else {
      detailRows.push([tr('col.name'), name], [tr('popup.desc'), tr('popup.default_obj')]);
    }
    const detailHTML = `<table style="font-size:12px;width:100%;border-collapse:collapse;margin-bottom:10px">${
      detailRows.map(([k,v])=>`<tr><td style="color:var(--text-dim);padding:2px 8px 2px 0;white-space:nowrap">${esc(k)}</td><td class="mono">${esc(String(v))}</td></tr>`).join('')
    }</table>`;
    const refs = (window._natRefs || {})[name] || [];
    const refsHTML = _refListHTML(refs, tr('ref.title_nat'));
    _showRefModal('🔀 ' + esc(name), tr('popup.nat_obj'), detailHTML + refsHTML);
  };

  // Print / PDF
  window.doPrint = function() {
    const hdr = document.getElementById('fw-print-header');
    if (hdr && PARSED) {
      const info = PARSED.deviceInfo || {};
      hdr.innerHTML = `<strong>${esc(info.vendor||'')} — ${esc(info.hostname||'')}</strong> &nbsp;|&nbsp; ${esc(info.firmware||'')} &nbsp;|&nbsp; ${tkDateTime(new Date(), true)}`;
    }
    window.print();
  };

  // Feature 3: NAT popup — by policy ID
  window.showNatById = function(policyId) {
    if (!PARSED) return;
    const rule = PARSED.policies.find(p => String(p.id) === String(policyId));
    if (!rule) { showPopup('🔀 NAT', [[tr('nat.no_rule'), policyId]]); return; }

    const poolname = (rule.poolname && rule.poolname !== '-' && rule.poolname !== 'disable')
      ? rule.poolname : null;

    const rows = [
      [tr('nat.rule_id'),    rule.id],
      [tr('nat.rule_name'),   rule.name],
      [tr('nat.src_iface'),   rule.srcIntf],
      [tr('nat.src_addr'),   rule.srcAddr],
      [tr('nat.pool_name'),  poolname || tr('nat.iface_snat')],
      ['', ''],
    ];

    const natObjs = PARSED.nat.filter(n => poolname ? n.name === poolname : false);
    if (natObjs.length === 0) {
      rows.push([tr('nat.nat_obj'), tr('nat.iface_snat_desc')]);
    } else {
      natObjs.forEach(obj => {
        rows.push([tr('nat.nat_obj'),  obj.name]);
        rows.push([tr('popup.col_type'),      obj.type]);
        if (obj.poolType && obj.poolType !== '-') rows.push([tr('nat.pool_type'), obj.poolType]);
        if (obj.vipType  && obj.vipType  !== '-') rows.push([tr('nat.vip_type'),  obj.vipType]);
        if (obj.startIp  && obj.startIp  !== '-') rows.push([tr('nat.ip_start'),   obj.startIp]);
        if (obj.endIp    && obj.endIp    !== '-') rows.push([tr('nat.ip_end'),   obj.endIp]);
        if (obj.extIp    && obj.extIp    !== '-') rows.push([tr('nat.ext_ip'),   obj.extIp]);
        if (obj.mapIp    && obj.mapIp    !== '-') rows.push([tr('nat.map_ip'),   obj.mapIp]);
        if (obj.extPort  && obj.extPort  !== '-') rows.push([tr('nat.ext_port'), obj.extPort]);
        if (obj.mapPort  && obj.mapPort  !== '-') rows.push([tr('nat.map_port'), obj.mapPort]);
        if (obj.comment  && obj.comment  !== '-') rows.push([tr('popup.col_comment'),      obj.comment]);
      });
    }
    showPopup(tr('nat.title_prefix') + rule.id, rows);
  };

  // Feature 2: VPN Phase1 popup
  window.showVpnDetail = function(vpnName) {
    if (!PARSED) return;
    const v = PARSED.vpn.find(v => v.name === vpnName);
    if (!v) return;
    showPopup(tr('vpn.phase1_title') + vpnName, [
      [tr('col.name'),      v.name],
      [tr('popup.col_type'),      v.type],
      [tr('vpn.remote_gw'),  v.remote  || '-'],
      [tr('col.if_name'), v.iface || '-'],
      ['IKE Version',  v.ikeVer  || '-'],
      [tr('vpn.auth_method'),  v.authMethod || '-'],
      [tr('vpn.proposal'),  v.proposal || '-'],
      [tr('vpn.dhgrp'),   v.dhgrp   || '-'],
      [tr('vpn.lifetime'), (v.lifetime || '-') + ' ' + tr('vpn.sec')],
      [tr('vpn.nat_traversal'),  v.natTraversal || '-'],
      [tr('vpn.dpd'),       v.dpd || '-'],
      [tr('vpn.local_id'),   v.localId || '-'],
      [tr('vpn.peer_id'),   v.peerId  || '-'],
      [tr('vpn.split_tunnel'), v.splitTunnel || '-'],
      [tr('vpn.split_tunnel_addr'), v.splitTunnelRoutingAddr || '-'],
      [tr('vpn.phase2_count'), v.phase2 ? v.phase2.length : 0],
    ]);
    // 引用清單（2026-09-15 新增）：v.iface 語意隨廠牌不同，只有 Palo Alto/Juniper 的 v.iface
    // 才是真正的虛擬通道介面、才適合拿來查引用；FortiGate 的 v.iface 是實體 WAN 埠（同一顆
    // WAN 埠常被大量無關規則引用），查那個欄位只會顯示一堆誤導性的假引用，比照 analyzeOrphanVPN()
    // 開頭註解同一份判斷（ORPHAN_VPN_IFACE_IS_TUNNEL_VENDOR_RE 定義在 firewall-analyzer-audit.js，
    // 該檔在載入順序上位於本檔之前，全域可見）。依 policy id+role 去重避免 name/iface 兩個
    // 欄位剛好對到同一條規則時重複顯示。
    const ifaceIsTunnel = ORPHAN_VPN_IFACE_IS_TUNNEL_VENDOR_RE.test((PARSED && PARSED.vendor) || '');
    const rawRefs = [...((window._vpnRefs||{})[v.name]||[]), ...((ifaceIsTunnel && v.iface && v.iface!=='-') ? ((window._vpnRefs||{})[v.iface]||[]) : [])];
    const seen = new Set();
    const refs = rawRefs.filter(r => { const k = r.id+':'+r.role; if (seen.has(k)) return false; seen.add(k); return true; });
    const refsHTML = _refListHTML(refs, tr('ref.title_vpn'));
    const body = $('pop-body');
    if (body) body.innerHTML += refsHTML;
  };

  // NAC 動態 VLAN 指派 detail popup：FORTISWITCH_DATA 不在 PARSED 內（獨立 module 變數），
  // 故不比照 showVpnDetail 查 PARSED，改直接查 FORTISWITCH_DATA.ports 找出該 switchId+port
  // 對應的比對細節（MAC／matched-nac-policy／mac-policy／生效 VLAN）
  window.showFswNacDetail = function(switchId, portName) {
    if (!FORTISWITCH_DATA) return;
    const p = FORTISWITCH_DATA.ports.find(p => p.switchId === switchId && p.name === portName);
    if (!p || !p.nacVlan || p.nacVlan === '-') return;
    showPopup(tr('fsw.nac_detail_title') + portName, [
      [tr('col.fsw_switch_id'), p.switchId],
      [tr('col.name'), p.name],
      [tr('col.fsw_nac_vlan'), p.nacVlan],
      [tr('col.np_switch_mac_policy'), p.nacMacPolicy || '-'],
      [tr('nac.matched_policy'), p.nacMatchedPolicy || '-'],
      [tr('col.mac'), p.nacMac || '-'],
    ]);
  };

  // Web Filter / IPS profile 內容摘要 popup（僅 FortiGate；PARSED.webfilterProfiles/ipsSensors
  // 只在 FortigateParser 有回傳，其餘廠牌因未實作 parseWebfilterProfiles/parseIpsSensors 該欄位
  // 為 undefined，policies 表格 rowFn 那端已判斷 d.webfilterProfiles 存在才輸出可點擊 pill）
  window.showWebfilterDetail = function(name) {
    if (!PARSED || !PARSED.webfilterProfiles) return;
    const w = PARSED.webfilterProfiles.find(w => w.name === name);
    if (!w) return;
    showPopup('🌐 ' + name, [
      [tr('popup.col_name'), w.name],
      [tr('wf.comment'), w.comment],
      [tr('wf.options'), w.options],
      [tr('wf.block_count'), String(w.blockCount)],
      [tr('wf.monitor_count'), String(w.monitorCount)],
      [tr('wf.allow_count'), String(w.allowCount)],
    ]);
  };

  window.showIpsDetail = function(name) {
    if (!PARSED || !PARSED.ipsSensors) return;
    const s = PARSED.ipsSensors.find(s => s.name === name);
    if (!s) return;
    const sevStr = Object.entries(s.severityCounts || {}).map(([k,v]) => `${k}:${v}`).join(', ') || '-';
    const actStr = Object.entries(s.actionCounts || {}).map(([k,v]) => `${k}:${v}`).join(', ') || '-';
    showPopup('🛡️ ' + name, [
      [tr('popup.col_name'), s.name],
      [tr('ips.comment'), s.comment],
      [tr('ips.entry_count'), String(s.entryCount)],
      [tr('ips.severity_summary'), sevStr],
      [tr('ips.action_summary'), actStr],
    ]);
  };

  // Feature 2: VPN Phase2 popup
  window.showVpnPhase2Detail = function(vpnName) {
    if (!PARSED) return;
    const v = PARSED.vpn.find(v => v.name === vpnName);
    if (!v || !v.phase2 || !v.phase2.length) return;
    $('pop-title-text').textContent = tr('vpn.phase2_title') + vpnName;
    let html = '';
    v.phase2.forEach((p2, i) => {
      html += `<div style="margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid var(--border)">
        <div style="font-size:11px;font-weight:700;color:var(--accent);margin-bottom:6px">Phase2 #${i+1}: ${esc(p2.name||'-')}</div>
        <table>`;
      [[tr('vpn.proposal'),p2.proposal],[tr('vpn.pfs'),p2.pfs],[tr('vpn.dhgrp'),p2.dhgrp],
       [tr('vpn.lifetime'),(p2.lifetime||'-')+' '+tr('vpn.sec')],[tr('vpn.local_sub'),p2.localSub],[tr('vpn.remote_sub'),p2.remoteSub]]
        .filter(([,val]) => val && val !== '-')
        .forEach(([k,val]) => { html += `<tr><td style="color:var(--text-dim);font-size:11px;width:38%;padding:3px 8px">${esc(k)}</td><td style="font-family:monospace;padding:3px 8px">${esc(val)}</td></tr>`; });
      html += '</table></div>';
    });
    $('pop-body').innerHTML = html;
    $('detail-popup').style.cssText = 'display:block;position:fixed;left:50%;top:90px;transform:translateX(-50%);z-index:200';
  };

    // ══════════════════════════════════════════════════════
  //  FEATURE 4: Column sorting + column filter
  // ══════════════════════════════════════════════════════
  let _sortCol = -1, _sortDir = 1;
  let _colFilters = {};

  function renderTable(data, thead, rowFn) {
    _renderState = { thead, rowFn, _data: data };
    _sortCol = -1; _sortDir = 1; _colFilters = {};
    _doRender(data, thead, rowFn);
  }

  function _doRender(data, thead, rowFn) {
    // Build thead with sort indicators + filter inputs per column
    let thIdx = 0;
    const sortHead = thead.replace(/<th([^>]*)>(.*?)<\/th>/g, (m, attrs, content) => {
      const i = thIdx++;
      const sortMark = i === _sortCol ? ((_sortDir === 1) ? ' ▲' : ' ▼') : '';
      const filterVal = (_colFilters[i] || '').replace(/"/g, '&quot;');
      return `<th${attrs} data-col="${i}" style="padding:0;cursor:pointer">
        <div class="th-sort" onclick="_sortBy(${i})">${content}${sortMark}</div>
        <input class="col-filter-input" placeholder="${tr('col.filter_ph')}"
          oninput="_applyColFilter(${i}, this.value)"
          onclick="event.stopPropagation()"
          value="${filterVal}">
      </th>`;
    });

    // 大量資料時只渲染前 N 筆，避免一次性建構巨大 DOM 卡頓；比照 exportHTMLReport()
    // 既有「顯示前 200 筆」慣例（rpt.show_200），互動表格本身有搜尋/篩選可縮小範圍，
    // 門檻放寬到 500
    const TABLE_ROW_CAP = 500;
    const truncated = data.length > TABLE_ROW_CAP;
    const visibleData = truncated ? data.slice(0, TABLE_ROW_CAP) : data;
    const rows = visibleData.map(r => {
      let row = rowFn(r);
      if (r._vdom) row = row.replace('<tr>', `<tr data-vdom="${esc(r._vdom)}">`);
      return row;
    }).join('');

    $('tbl-wrap').innerHTML = `<table class="data-tbl">
      <thead>${sortHead}</thead>
      <tbody>${rows || `<tr><td colspan="20"><div class="nodata">⚠ ${tr('msg.no_data')}</div></td></tr>`}</tbody>
    </table>`;
    $('tbl-cnt').textContent = truncated
      ? tr('unit.table_truncated').replace('{shown}', TABLE_ROW_CAP).replace('{total}', data.length)
      : `${data.length} ${tr('unit.records')}`;
  }

    // 靜態 HTML 表格輕量排序（用於 SD-WAN 等多表格 section）
    window._sortStaticTbl = function(th, colIdx) {
      const table = th.closest('table');
      const tbody = table.querySelector('tbody');
      if (!tbody) return;
      const dir = th.dataset.sd === '1' ? -1 : 1;
      th.dataset.sd = String(dir === 1 ? 1 : -1);
      table.querySelectorAll('th').forEach(t => { t.textContent = t.textContent.replace(/ [▲▼]$/,''); t.dataset.sd=''; });
      th.textContent = th.textContent.replace(/ [▲▼]$/,'') + (dir === 1 ? ' ▲' : ' ▼');
      const rows = Array.from(tbody.rows);
      rows.sort((a, b) => {
        const va = (a.cells[colIdx]?.textContent||'').trim();
        const vb = (b.cells[colIdx]?.textContent||'').trim();
        const na = parseFloat(va), nb = parseFloat(vb);
        if (!isNaN(na) && !isNaN(nb)) return dir * (na - nb);
        return dir * va.localeCompare(vb, 'zh-TW', {numeric:true});
      });
      rows.forEach(r => tbody.appendChild(r));
    };

    window._sortBy = function(colIdx) {
    if (!_renderState) return;
    if (_sortCol === colIdx) _sortDir = -_sortDir;
    else { _sortCol = colIdx; _sortDir = 1; }
    let data = _renderState._data || [];
    // Apply column filters first
    data = _getColFiltered(data);
    // Apply global search
    const q = window._searchQ || '';
    if (q) data = data.filter(r => {
      const s = [r.name,r.id,r.ip,r.srcAddr,r.dstAddr,r.service,r.gateway,r.remote,r.subnet,r.server,r.comment,r.comments,r.desc,r.alias].filter(Boolean).join('\u0000').toLowerCase();
      return s.includes(q);
    });
    // Sort by cell text
    data = [...data].sort((a, b) => {
      const ra = _renderState.rowFn(a);
      const rb = _renderState.rowFn(b);
      const getCellText = (row, idx) => {
        const cells = row.match(/<td[^>]*>([\s\S]*?)<\/td>/g) || [];
        const cell = cells[idx] || '';
        return cell.replace(/<[^>]+>/g,'').trim();
      };
      const va = getCellText(ra, colIdx);
      const vb = getCellText(rb, colIdx);
      const na = parseFloat(va), nb = parseFloat(vb);
      if (!isNaN(na) && !isNaN(nb)) return _sortDir * (na - nb);
      return _sortDir * va.localeCompare(vb, 'zh-TW');
    });
    _doRender(data, _renderState.thead, _renderState.rowFn);
  };

  window._applyColFilter = function(colIdx, val) {
    _colFilters[colIdx] = val.trim().toLowerCase();
    if (!_renderState) return;
    let data = _getColFiltered(_renderState._data || []);
    const q = window._searchQ || '';
    if (q) data = data.filter(r => {
      const s = [r.name,r.id,r.ip,r.srcAddr,r.dstAddr,r.service,r.gateway,r.remote,r.subnet,r.server,r.comment,r.comments,r.desc,r.alias].filter(Boolean).join('\u0000').toLowerCase();
      return s.includes(q);
    });
    _doRender(data, _renderState.thead, _renderState.rowFn);
    $('tbl-cnt').textContent = `${data.length} ${tr('unit.records')}`;
  };

  function _getColFiltered(data) {
    const activeFilters = Object.entries(_colFilters).filter(([,v]) => v);
    if (!activeFilters.length) return data;
    return data.filter(r => {
      const row = _renderState.rowFn(r);
      const cells = (row.match(/<td[^>]*>([\s\S]*?)<\/td>/g) || [])
        .map(c => c.replace(/<[^>]+>/g,'').trim().toLowerCase());
      return activeFilters.every(([idx, val]) => (cells[parseInt(idx)] || '').includes(val));
    });
  }

  // ══════════════════════════════════════════════════════
  //  FEATURE 5: Converter source filter
  // ══════════════════════════════════════════════════════
  window.filterConvMatrix = function(srcVendor) {
    const btns = document.querySelectorAll('.conv-btn');
    btns.forEach(btn => {
      const onclick = btn.getAttribute('onclick') || '';
      if (!srcVendor) {
        btn.classList.remove('conv-hidden');
      } else {
        // Show only buttons where src matches
        const matches = onclick.includes(`'${srcVendor}'`) && onclick.includes('doConvert');
        // Check if this button's first vendor argument is srcVendor
        const m = onclick.match(/doConvert\('([^']+)','([^']+)'\)/);
        if (m && m[1] === srcVendor) btn.classList.remove('conv-hidden');
        else btn.classList.add('conv-hidden');
      }
    });
  };
  window.filterConvMatrix = window.filterConvMatrix;

  // ══════════════════════════════════════════════════════
  //  FEATURE 6: Easter Egg — Bean Rain 🫘
  // ══════════════════════════════════════════════════════
  (function setupEasterEgg() {
    let clickCount = 0, clickTimer = null;
    const logo = document.querySelector('.sidebar-logo .icon');
    if (!logo) return;
    logo.addEventListener('click', () => {
      clickCount++;
      clearTimeout(clickTimer);
      clickTimer = setTimeout(() => { clickCount = 0; }, 2000);
      if (clickCount >= 5) {
        clickCount = 0;
        startBeanRain();
      }
    });
  })();

  function startBeanRain() {
    const overlay = document.createElement('div');
    overlay.className = 'bean-rain-overlay';
    document.body.appendChild(overlay);
    const beans = ['🫘','🫘','🫘','🟢','🔵','🔴','🫛','🟡','🟠'];
    const colors = ['var(--green)','var(--accent)','var(--red)','var(--yellow)','var(--purple)','var(--orange)'];
    let count = 0;
    const interval = setInterval(() => {
      if (count++ > 80) { clearInterval(interval); setTimeout(() => overlay.remove(), 3000); return; }
      const bean = document.createElement('div');
      bean.className = 'bean';
      bean.textContent = beans[Math.floor(Math.random() * beans.length)];
      bean.style.left = Math.random() * 100 + 'vw';
      bean.style.fontSize = (16 + Math.random() * 20) + 'px';
      const dur = 2 + Math.random() * 3;
      bean.style.animation = `beanFall ${dur}s linear forwards`;
      bean.style.animationDelay = Math.random() * 1.5 + 's';
      overlay.appendChild(bean);
    }, 60);
    setTimeout(() => { clearInterval(interval); setTimeout(() => overlay.remove(), 3000); }, 5000);
  }
  window.startBeanRain = startBeanRain;

  // ── Toast helper（供所有彩蛋使用）────────────────────────
  // showEggToast() 在共用 toolkit-common.js（RV20）
  window.showEggToast = showEggToast;

  // checkAnalyzeEggs()（分析完成後觸發條件型彩蛋）已搬到 firewall-analyzer-eggs.js
  // （2026-09，純函式只吃 parsed+tr()/showEggToast()，不碰 DOM/PARSED 閉包狀態，
  // 零 closure 風險；呼叫端下方第 382 行左右仍是裸 `checkAnalyzeEggs(PARSED)`，
  // 執行期靠全域作用域鏈找到 eggs.js 定義的版本，不需要改呼叫寫法）

  // Konami Code → Matrix Rain 彩蛋只保留 firewall-analyzer-eggs.js 那份（RV10-C1，原本兩份各自註冊 keydown）

// ── 彩蛋：Rage quit（連按 Esc 三次）────────────────────────
// 連按三次 Esc：有結果時先確認再清除（UX47，共用 tkEscEgg）
  tkEscEgg({ msg: function(){ return tr('egg.rage_quit'); }, hasData: function(){ return $('tb-actions').style.display!=='none'; }, clear: resetAll, toast: function(m){ showEggToast(m); }, labels: function(){ return { q: tr('egg.clear_q'), yes: tr('egg.clear_yes'), no: tr('egg.clear_no') }; } });
// 共用快捷鍵（XN217）：Ctrl+Enter 分析（還沒選檔時按鈕停用就不動）、/ 搜尋、Alt+1～9 側欄、? 說明
  tkShortcuts({ run: function(){ var b=$('btn-go'); if(b&&!b.disabled) analyze(); }, search: ['#search-inp'], nav: '.nav-item', escClear: true });


  // ── 廠牌擬人化：tb-meta 連點 3 下 → 廠牌個性 ──────────────
  // ── 廠牌擬人化（3下）+ 羊駝核可（7下）共用同一計數器 ──────────────
  (function setupMetaSecret(){
    let n=0,t=null;
    const el=$('tb-meta');
    if(!el)return;
    el.addEventListener('click',()=>{
      n++;clearTimeout(t);
      t=setTimeout(()=>{n=0;},2500);
      if(n===3){
        // 廠牌個性：n 不重置，繼續往 7 累積。2026-08-27 新增：OPNsense 共用 pfsense 上傳欄位
        // （CONV_SRC_VENDOR 只認上傳欄位不認實際廠牌），單靠 CONV_SRC_VENDOR 分不出兩者，
        // 改用已解析出的 PARSED.vendor（OPNsense 設定檔會正確標示為 'OPNsense'）細分
        let vendor=CONV_SRC_VENDOR||'';
        if(vendor==='pfsense'&&PARSED&&PARSED.vendor==='OPNsense')vendor='opnsense';
        if(vendor==='cloudsg')vendor=({'Azure NSG':'azurensg','Cisco Meraki MX':'meraki','GCP VPC Firewall':'gcpfw','AWS Network ACL':'awsnacl','Azure Firewall Policy':'azfwpolicy','GCP Network Firewall Policy':'gcpfwpolicy','Kubernetes NetworkPolicy':'k8snetpol','OCI Security List':'oci','OCI NSG':'oci'})[PARSED&&PARSED.vendor]||'awssg';
        const msg=vendor?tr('egg.vendor_'+vendor):'';
        if(msg)showEggToast(msg,4500);
      }
      if(n>=7){
        n=0;
        el.classList.add('rainbow-flash');
        const orig=el.textContent;
        el.textContent=tr('egg.approved');
        setTimeout(()=>{el.classList.remove('rainbow-flash');el.textContent=orig;},2000);
      }
    });
  })();

  function resetAll(){
    LAST_QUERY_TRACE = null;
    _fwHit.text = ''; _fwHit.res = null; _fwHit.hc = null;
    REPORT_UNKNOWN_SLOTS = [];
    if($('report-bar')){$('report-bar').style.display='none';$('report-bar').innerHTML='';}
    if($('next-bar')){$('next-bar').style.display='none';$('next-bar').innerHTML='';}
    WIFI_DATA = null;
    FORTISWITCH_DATA = null;
    const navWifi = $('nav-wifi');
    if (navWifi) navWifi.style.display = 'none';
    const navWwan = $('nav-wwan');
    if (navWwan) navWwan.style.display = 'none';
    const navWlan = $('nav-wlan');
    if (navWlan) navWlan.style.display = 'none';
    const navAudit = $('nav-audit');
    if (navAudit) { navAudit.style.display = 'none'; const nc=$('nc-audit'); if(nc){nc.textContent='0';nc.style.color='';} }
    const navQuery = $('nav-query'); if(navQuery) navQuery.style.display='none';
    ['ec-wifi-ssid','ec-wifi-ap',
     'ec-dhcp-servers','ec-dhcp-relays',
     'ec-sdwan-members','ec-sdwan-health','ec-sdwan-services','ec-sdwan-zones','ec-sdwan-neighbors',
     'ec-ha',
     'ec-dns-servers','ec-dns-proxy','ec-dns-static',
     'ec-snmp-agent','ec-snmp-communities','ec-snmp-v3users','ec-snmp-traps',
     'ec-log-syslog','ec-log-fortianalyzer','ec-log-netflow','ec-log-forward',
     'ec-wwan-profiles','ec-wwan-lte-iface','ec-wwan-apn-profiles','ec-wwan-5g-modem','ec-wwan-lte-modem','ec-wwan-cellular','ec-wwan-dataplans','ec-wwan-diag',
     'ec-wlan-interfaces','ec-wlan-capsman',
     'ec-fortiswitch-switches','ec-fortiswitch-ports','ec-fortiswitch-mac-policies','ec-fortiswitch-nac-policies',
    ].forEach(id => { const el=$(id); if(el) el.style.display='none'; });
    PARSED=null;CURRENT_SECTION=null;CURRENT_DATA=[];_renderState=null;
    // 2026-07-30 修復既有缺口：原本清單只有 f/s/c/p/j/x 六家，SonicWall/MikroTik/Cisco ASA/
    // Cisco FTD（w/m/a/t）自新增以來從未被 resetAll() 清除過，「清除」按鈕對這 4 個上傳槽
    // 完全無效果（檔案/chip 殘留），一併補上並加入新增的 Zyxel（z）／EdgeRouter（r）／OpenWrt（u）
    ['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e','b','o','l'].forEach(v=>{ST[v]=null;ST.raw[v]='';const inp=$(inpMap[v]);if(inp)inp.value='';$(chipMap[v]).style.display='none';});
    $('nav-data-group').style.display='none';$('nav-tools-group').style.display='none';
    $('tb-actions').style.display='none';$('tb-title').textContent=tr('title');$('tb-title').setAttribute('data-i18n','title');$('tb-meta').textContent='';delete $('tb-meta').dataset.ts;
    ACTIVE_VDOM='__all__'; const bar=$('vdom-bar'); if(bar)bar.style.display='none';
    updBtn();showView('upload');
    if(window._fwRenderFwwwBar)window._fwRenderFwwwBar();
  }
  window.resetAll=resetAll;

  // Init
  $('view-upload').style.display='flex';
  // Alpaca corner — inject programmatically so it's always on top
  (function(){
    var el=document.getElementById('alpaca-corner');
    if(!el){
      el=document.createElement('div');
      el.id='alpaca-corner';
      document.body.appendChild(el);
    }
    el.setAttribute('style','position:fixed;bottom:16px;right:16px;z-index:2147483647;opacity:.85;transition:opacity .2s;cursor:pointer;pointer-events:auto;display:block;');
    el.setAttribute('title', tr('egg.alpaca_title'));
    el.onmouseenter=function(){this.style.opacity='1'};
    el.onmouseleave=function(){this.style.opacity='.85'};
    el.onclick=function(){startBeanRain();};
    el.innerHTML='<svg width="48" height="56" viewBox="0 0 48 56" xmlns="http://www.w3.org/2000/svg"><ellipse cx="24" cy="38" rx="14" ry="12" fill="#c8b89a"/><rect x="18" y="20" width="8" height="16" rx="4" fill="#c8b89a"/><ellipse cx="22" cy="16" rx="9" ry="8" fill="#d4c4a0"/><ellipse cx="15" cy="10" rx="3" ry="5" fill="#c8b89a"/><ellipse cx="29" cy="10" rx="3" ry="5" fill="#c8b89a"/><ellipse cx="15" cy="10" rx="1.5" ry="3" fill="#e8b4b8"/><ellipse cx="29" cy="10" rx="1.5" ry="3" fill="#e8b4b8"/><circle cx="18" cy="15" r="2" fill="#4a3728"/><circle cx="26" cy="15" r="2" fill="#4a3728"/><circle cx="18.7" cy="14.3" r=".6" fill="#fff"/><circle cx="26.7" cy="14.3" r=".6" fill="#fff"/><ellipse cx="22" cy="20" rx="3" ry="2" fill="#b09070"/><circle cx="20.5" cy="20" r=".8" fill="#7a5a40"/><circle cx="23.5" cy="20" r=".8" fill="#7a5a40"/><ellipse cx="22" cy="9" rx="7" ry="4" fill="#e8dcc8"/><ellipse cx="18" cy="8" rx="4" ry="3" fill="#e8dcc8"/><ellipse cx="26" cy="8" rx="4" ry="3" fill="#e8dcc8"/><rect x="13" y="47" width="5" height="8" rx="2.5" fill="#b09070"/><rect x="20" y="47" width="5" height="8" rx="2.5" fill="#b09070"/><rect x="28" y="47" width="5" height="8" rx="2.5" fill="#b09070"/><ellipse cx="37" cy="36" rx="4" ry="3" fill="#d4c4a0"/></svg>';
  })();
  // 稽核函式供外部呼叫（診斷 / 整合測試）
  window._auditFns = { analyzeRuleShadowing, analyzeDenyBlocking, analyzeUnusedObjects, analyzeCompliance };
  // 測試注入：直接設定 PARSED 並觸發 onParsed（供自動化測試）
  window._injectParsed = function(d) { PARSED = d; onParsed(); };
  // 入口頁拖入自動載入
  // 內建範例（PD，2026-09-29 新增）：第一次使用可一鍵試用；只用 RFC 5737 文件用 IP，並刻意含幾項稽核會標出的問題
  const FW_SAMPLE_CONFIG = "#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0\nconfig system global\n    set hostname \"SAMPLE-FW01\"\nend\nconfig system interface\n    edit \"wan1\"\n        set vdom \"root\"\n        set ip 203.0.113.2 255.255.255.248\n        set allowaccess ping https ssh\n    next\n    edit \"internal\"\n        set vdom \"root\"\n        set ip 192.0.2.1 255.255.255.0\n        set allowaccess ping https\n    next\nend\nconfig firewall address\n    edit \"LAN_NET\"\n        set subnet 192.0.2.0 255.255.255.0\n    next\n    edit \"WEB_SRV\"\n        set subnet 198.51.100.10 255.255.255.255\n    next\n    edit \"UNUSED_HOST\"\n        set subnet 198.51.100.99 255.255.255.255\n    next\nend\nconfig firewall policy\n    edit 1\n        set name \"LAN-to-Internet\"\n        set srcintf \"internal\"\n        set dstintf \"wan1\"\n        set srcaddr \"LAN_NET\"\n        set dstaddr \"all\"\n        set action accept\n        set schedule \"always\"\n        set service \"ALL\"\n        set nat enable\n    next\n    edit 2\n        set name \"Temp-Any-Any\"\n        set srcintf \"wan1\"\n        set dstintf \"internal\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set action accept\n        set schedule \"always\"\n        set service \"ALL\"\n    next\n    edit 3\n        set name \"Web-Inbound\"\n        set srcintf \"wan1\"\n        set dstintf \"internal\"\n        set srcaddr \"all\"\n        set dstaddr \"WEB_SRV\"\n        set action accept\n        set schedule \"always\"\n        set service \"HTTPS\"\n    next\nend\nconfig router static\n    edit 1\n        set gateway 203.0.113.1\n        set device \"wan1\"\n    next\nend\n";
  // 先清空全部欄位，避免已選的檔案與範例一起合併分析（或已選的 FortiGate 檔覆蓋範例內容）
  window._loadSampleConfig = function(){
    Object.keys(inpMap).forEach(v=>{ ST[v]=null; ST.raw[v]=''; $(inpMap[v]).value=''; $(chipMap[v]).style.display='none'; });
    ST.raw.f = FW_SAMPLE_CONFIG; updBtn(); analyze();
  };
  // 交接內容沒有指定廠牌欄位時（去識別化工具轉送的 vendor 為 null）依內容判斷，判斷不出才放 FortiGate
  // （2026-10-02 修正：原本一律放進 FortiGate 欄位，其他廠牌的設定被 FortiGate 解析器讀成空結果）
  window._loadFromPending = function(text, vendor) { ST.raw[vendor || fwSlotForText(text) || 'f'] = text; analyze(); };
  // log → 防火牆反查（2026-09-30 新增，第八輪 XB）：log_analyzer 以一次性 key `_netAnalyzer_fwQuery`
  // 帶來查詢條件（eggs.js 開頁時取出並清除後呼叫 _fwSetPendingQuery），先暫存在記憶體並顯示提示列；
  // 使用者載入設定檔、onParsed() 完成後切到「規則查詢」頁填入條件並自動執行。不寫回 localStorage
  let _fwPendingQuery = null;
  let _fwBatchFromLog = false;  // 這批查詢來自 log 分析的交接：算完把判斷結果回傳（XN131）
  function renderFwqBar() {
    const b = $('fwq-bar'); if (!b) return;
    if (!_fwPendingQuery) { b.style.display = 'none'; b.innerHTML = ''; return; }
    const q = _fwPendingQuery;
    const cond = `${q.src} → ${q.dst}${q.port ? ':' + q.port : ''}${q.proto && q.proto !== 'any' ? ' ' + q.proto : ''}`;
    b.style.display = 'block';
    b.innerHTML = esc(q.batch ? tr('fwq.pending_batch').replace('{n}', q.rows).replace('{page}', tr('nav.query'))
      : tr('fwq.pending').replace('{cond}', cond).replace('{page}', tr('nav.query')) + (q.rule ? ' ' + tr('fwq.rule_hint').replace('{rule}', fwqRuleLabel(q.rule)) : '')) +
      ` <button class="btn btn-ghost btn-sm" onclick="_fwClearPendingQuery()">${esc(tr('fwq.cancel'))}</button>`;
  }
  window._fwSetPendingQuery = function(q) {
    // 批次（第十二輪 ME）：log 分析送來 batch＝批次查詢 CSV（src,dst,proto,port,expect,count），
    // 載入設定後填入批次查詢並執行，expect 為 log 的實際結果
    if (q && typeof q.batch === 'string' && q.batch) {
      _fwPendingQuery = { batch: q.batch, rows: Math.max(0, q.batch.split('\n').length - 1) };
      renderFwqBar();
      if (PARSED && PARSED.policies) _applyPendingFwQuery();
      return;
    }
    if (!q || !q.src || !q.dst) return;
    _fwPendingQuery = { src: String(q.src), dst: String(q.dst), port: String(q.port || ''), proto: ['TCP','UDP','ICMP'].includes(q.proto) ? q.proto : 'any',
      rule: /^[\w.-]+\/(?:\d+|default)$/.test(q.rule || '') ? q.rule : '' };
    renderFwqBar();
    if (PARSED && PARSED.policies) _applyPendingFwQuery();
  };
  // log → 防火牆 WWAN 頁（XN243）：eggs.js 取出 `_netAnalyzer_fwWwanEvents` 後呼叫，驗證後只存記憶體；設定載入後切到 WWAN 頁
  let _fwWwanEvents = null;
  window._fwSetWwanEvents = function(obj) {
    const v = wwanEventsSanitize(obj); if (!v) return;
    _fwWwanEvents = v;
    renderFwwwBar();
    if (PARSED) { const n = $('nav-wwan'); if (n) n.style.display = ''; showSection('wwan'); }
  };
  // 收到 log 事件但還沒載入設定時的提示列（UX61）：載入設定後事件改顯示在行動網路頁，提示列收起
  function renderFwwwBar() {
    const b = $('fwww-bar'); if (!b) return;
    if (!_fwWwanEvents || PARSED) { b.style.display = 'none'; b.innerHTML = ''; return; }
    b.style.display = 'block';
    b.innerHTML = esc(tr('wwan.ev_pending').replace('{host}', _fwWwanEvents.host).replace('{n}', _fwWwanEvents.items.length).replace('{page}', tr('nav.wwan')))
      + ` <button type="button" class="btn btn-ghost btn-sm" data-fwww-cancel>${esc(tr('fwq.cancel'))}</button>`;
  }
  window._fwRenderFwwwBar = renderFwwwBar;
  // 情資整理頁 → 防火牆（XN256）：eggs.js 取出 `_netAnalyzer_intelFw` 後呼叫，驗證後只存記憶體；
  // 還沒載入設定時顯示提示列，載入後在稽核頁加「情資位址比對」區塊並切到稽核頁
  window._fwSetIntelList = function(obj) {
    const v = fwIntelSanitize(obj); if (!v) return;
    _fwIntel = v;
    renderFwIntelBar();
    if (PARSED) { recordFirewallSummary(PARSED); showSection('audit'); }   // XN263：設定先載入時補寫健檢摘要
  };
  function renderFwIntelBar() {
    const b = $('fwintel-bar'); if (!b) return;
    if (!_fwIntel || PARSED) { b.style.display = 'none'; b.innerHTML = ''; return; }
    b.style.display = 'block';
    b.innerHTML = esc(tr('fwi.pending').replace('{n}', _fwIntel.n).replace('{page}', tr('nav.audit')))
      + ` <button type="button" class="btn btn-ghost btn-sm" data-fwintel-cancel>${esc(tr('fwq.cancel'))}</button>`;
  }
  window._fwRenderIntelBar = renderFwIntelBar;
  $('fwintel-bar').addEventListener('click', e => {
    if (!(e.target.closest && e.target.closest('[data-fwintel-cancel]'))) return;
    _fwIntel = null; renderFwIntelBar();
  });
  $('fwww-bar').addEventListener('click', e => {
    if (!(e.target.closest && e.target.closest('[data-fwww-cancel]'))) return;
    _fwWwanEvents = null; renderFwwwBar();
  });
  $('tbl-wrap').addEventListener('click', e => {
    if (!(e.target.closest && e.target.closest('[data-wwan-ev-clear]'))) return;
    _fwWwanEvents = null;
    if (!PARSED) return;
    const has = wwanHasData(PARSED.wwan), n = $('nav-wwan');
    if (n && !has) n.style.display = 'none';
    showSection(has ? 'wwan' : 'summary');
  });
  window._fwClearPendingQuery = function() { _fwPendingQuery = null; renderFwqBar(); };
  function _applyPendingFwQuery() {
    if (!_fwPendingQuery) return;
    const q = _fwPendingQuery; _fwPendingQuery = null; renderFwqBar();
    showSection('query');
    const set = (id, v) => { const e = $(id); if (e) e.value = v; };
    if (q.batch) {
      set('batch-input', q.batch);
      _fwBatchFromLog = true;
      window._runBatchQuery();
      const r = $('batch-result'); if (r && r.scrollIntoView) r.scrollIntoView({ block: 'start' });
      return;
    }
    set('q-src', q.src); set('q-dst', q.dst); set('q-proto', q.proto); set('q-port', q.port);
    window._runQuery();
    if (q.rule) {
      const el = $('query-result');
      if (el) el.insertAdjacentHTML('afterbegin', buildFwqRuleNote(q.rule, (PARSED && PARSED.policies) || [], LAST_QUERY_TRACE && LAST_QUERY_TRACE.matched));
    }
  }
  // EdgeRouter／VyOS log 前綴的規則集／編號（第十六輪 PC）：在設定中找出對應規則，並與查詢命中的第一條規則比較
  function fwqRuleLabel(rule) {
    const [set, num] = rule.split('/');
    return num === 'default' ? tr('fwq.rule_default').replace('{set}', set) : `${set} ${num}`;
  }
  function buildFwqRuleNote(rule, policies, matched) {
    const [set, num] = rule.split('/');
    const label = fwqRuleLabel(rule);
    const hit = num === 'default' ? null : policies.find(p => p.chain === set && String(p.ruleNum) === num);
    let msg;
    if (num === 'default') msg = tr('fwq.rule_hint').replace('{rule}', label);
    else if (!hit) msg = tr('fwq.rule_missing').replace('{rule}', label);
    else if (matched && matched === hit) msg = tr('fwq.rule_same').replace('{rule}', label).replace('{name}', hit.name);
    else msg = tr('fwq.rule_diff').replace('{rule}', label).replace('{name}', hit.name).replace('{hit}', matched ? matched.name : tr('query.result_implicit'));
    return `<div id="fwq-rule-note" style="padding:8px 12px;border-radius:8px;border:1px dashed var(--accent);margin-bottom:10px;font-size:12px">🧾 ${esc(msg)}</div>`;
  }
  // Phase 4 第 18 項：把目前已上傳的原始設定文字（可能有多台裝置分別掛在不同 slot）串接後
  // 送去 config_anonymizer 去識別化，補齊本工具原本只能被動接收 config_anonymizer 轉送
  // （`_netAnalyzer_anonResult`）、無法主動送出的單向缺口；沿用既有 `_netAnalyzer_pending`
  // key（config_anonymizer 本來就已消費此 key），不需要新增接收端程式碼。ST 只在此 IIFE
  // 內部可見，故此函式必須定義在這裡透過 window 暴露，比照上一行 `_loadFromPending` 的既有寫法
  // 分析結果提示列（第二十九輪 NU7／NU9）：有規則時列出健康度與三個主要下一步；規則、介面、位址物件都沒有時
  //（多半是貼錯工具）提示交給入口頁判斷（一次性交接 key `_netAnalyzer_route`）
  const _fwRawTexts = () => ['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e','b','o','l'].map(v => ST.raw[v] || '').filter(Boolean);
  function renderNextBar() {
    const b = $('next-bar'); if (!b) return;
    if (!PARSED) { b.style.display = 'none'; b.innerHTML = ''; if (window.AlpacaBuddy) window.AlpacaBuddy.setDuty(null); return; }
    b.style.display = 'flex';
    if (!(PARSED.policies || []).length && !(PARSED.interfaces || []).length && !(PARSED.addresses || []).length && !_onlyWlcUpload()) {
      // 解析不出內容時說出原因並連到取得檔案說明（XN53，file-howto.js）
      const _fh = window.FileHowto, _k = _fh ? _fh.classify({ text: _fwRawTexts().join('\n') }) : 'text';
      b.innerHTML = `<span>⚠ ${esc(tr('next.empty'))}${_fh ? ' ' + esc(_fh.explain(_k, _lang)) : ''}</span><button class="btn btn-ghost btn-sm" onclick="window._fwRouteToHub()">${esc(tr('next.route'))}</button>`
        + (_fh ? `<button class="btn btn-ghost btn-sm" data-empty-howto onclick="showView('upload');FileHowto.open()">${esc(_fh.title(_lang))}</button>` : '');
      return;
    }
    if (typeof tourDone === 'function') tourDone();
    let h = null;
    try { h = computeFirewallHealth(PARSED, _fwHealthOpts()); } catch (e) { h = null; }
    const critList = h ? h.issues.filter(i => i.sev === 'crit' && !i.accepted) : [];
    const crit = critList.length;
    const prio = h ? fwPriorityItems(h) : [];
    // 補填韌體版本、標記接受風險後，側邊欄稽核徽章與摘要頁一併更新（XN51）
    try { const nc = $('nc-audit'), t = _fwAuditCounts(PARSED).total; if (nc) { nc.textContent = t; nc.style.color = t > 0 ? 'var(--red)' : 'var(--green)'; } } catch (e) { /* 徽章更新失敗不影響結果列 */ }
    if (CURRENT_SECTION === 'summary') renderSection('summary');
    const kev = critList.find(i => i.key === 'firmware_kev');
    // 羊駝值勤模式（XN49）：有嚴重項目時戴安全帽，泡泡只說先看哪一項（與稽核頁優先處理同一排序，XN50）
    if (window.AlpacaBuddy) window.AlpacaBuddy.setDuty(crit ? { n: crit, top: (prio[0] || critList[0]).label, go: () => window._fwGoAudit(prio[0] ? prio[0].target : '') } : null);
    const head = h ? `<span style="font-weight:600">${esc(tr('next.health').replace('{grade}', h.grade).replace('{score}', h.score))}${crit ? ` · <span style="color:var(--red)">${esc(tr('next.crit').replace('{n}', crit))}</span>` : ''}</span>` +
      (kev ? `<button class="btn btn-ghost btn-sm" data-next-kev style="color:var(--red);border-color:var(--red)" onclick="window._fwGoAudit('vuln-card')">⚠ ${esc(tr('next.kev').replace('{n}', kev.count))}</button>` : '') : '';
    b.innerHTML = head + `<button class="btn btn-ghost btn-sm" onclick="showSection('audit')">${esc(tr('next.audit'))}</button><button class="btn btn-ghost btn-sm" onclick="doExport('html-report')">${esc(tr('next.report'))}</button><button class="btn btn-ghost btn-sm" onclick="window._sendToAnonymizer()">${esc(tr('next.share'))}</button>`;
  }
  window._fwRenderNextBar = renderNextBar;
  // 切到稽核頁並捲到指定區塊（結果列韌體提示、優先處理「前往」、羊駝值勤共用；id 只接受常數清單）
  window._fwGoAudit = function (id) {
    showSection('audit');
    if (!/^(vuln-card|expose-card|compliance-card|health-section|prio-card)$/.test(id || '')) return;
    setTimeout(() => { const el = document.getElementById(id); if (el) el.scrollIntoView({ block: 'start' }); }, 50);
  };
  document.addEventListener('click', e => {
    const b = e.target && e.target.closest ? e.target.closest('[data-prio-go]') : null;
    if (b) window._fwGoAudit(b.getAttribute('data-prio-go'));
  });
  window._fwRouteToHub = function () {
    const texts = _fwRawTexts();
    if (!texts.length) return;
    let wrote = false;
    try { localStorage.setItem('_netAnalyzer_route', JSON.stringify({ name: '', text: texts.join('\n'), from: 'firewall', ts: Date.now() })); wrote = true; } catch (e) { alert(tr('err.sendFail')); }
    const w = window.open('network-analyzer.html', '_blank');
    if (wrote && !w) { localStorage.removeItem('_netAnalyzer_route'); alert(tr('err.sendPopupBlocked')); }
  };
  // 在防火牆設定產生器開啟（XN265）：只送表單用得到的欄位（不送原文），產生器以 FwGenModel.parsedToForm() 轉成表單
  window._sendToFwGen = function(target, modelId){
    if(!PARSED)return;
    let P=PARSED;
    // 指定型號（XN270 汰換建議）：介面先依埠對應建議改成該型號的埠名，產生器不必再手動對應
    if(target&&modelId&&typeof FwPortMap!=='undefined'){ const sg=FwPortMap.suggestMap(PARSED,target,modelId); if(sg)P=FwPortMap.applyMap(PARSED,sg.map,target)||PARSED; }
    const pick=(a,ks)=>(Array.isArray(a)?a:[]).map(x=>{const o={};ks.forEach(k=>{const v=x&&x[k];if(Array.isArray(v))o[k]=v.slice(0,500).map(String).join(', ');else if(v!=null&&typeof v!=='object')o[k]=String(v);});return o;});
    const payload={ts:Date.now(),pickModel:!!(target&&modelId),target:target||CONV_SRC_VENDOR,model:modelId||String((P.deviceInfo||{}).model||''),parsed:{
      deviceInfo:{hostname:String((P.deviceInfo||{}).hostname||''),model:String((P.deviceInfo||{}).model||'')},
      interfaces:pick(P.interfaces,['name','ip','mask','type','vlanId','interface','role','alias','nameif','members','mode']),
      addresses:pick(P.addresses,['name','category','type','subnet','startIp','endIp','fqdn','members']),
      services:pick(P.services,['name','category','proto','tcpPorts','udpPorts']),
      policies:pick(P.policies,['name','srcIntf','dstIntf','srcAddr','dstAddr','service','action','nat','logtraffic','status']),
      routes:pick(P.routes,['type','dst','gateway','device','distance']),
      nat:pick(P.nat,['type','name','extIp','extIntf','mapIp','extPort','mapPort','proto','portFwd']),
      users:pick(P.users,['type','name','accessLevel']),switchGroups:pick(P.switchGroups,['name','members']),vpn:(P.vpn||[]).map(()=>({}))}};
    let wrote=false;
    try{localStorage.setItem('_netAnalyzer_fwParsedModel',JSON.stringify(payload));wrote=true;}catch(e){alert(tr('err.sendFail'));return;}
    const w=window.open('firewall-config-generator.html','_blank');
    if(wrote&&!w){localStorage.removeItem('_netAnalyzer_fwParsedModel');alert(tr('err.sendPopupBlocked'));}
  };
  window._sendToAnonymizer = function(){
    var slots=['f','s','c','p','j','x','w','m','a','t','z','r','u','g','v','n','k','h','e','b','o','l'];
    var texts=slots.map(function(v){return ST.raw[v]||'';}).filter(Boolean);
    if(!texts.length)return;
    var wrote=false;
    try{
      localStorage.setItem('_netAnalyzer_pending', JSON.stringify({
        name:'', text:texts.join('\n'), ts:Date.now(), vendor:null
      }));
      wrote=true;
    }catch(e){ alert(tr('err.sendFail')); }
    var w=window.open('config-anonymizer.html','_blank');
    if(wrote&&!w){ localStorage.removeItem('_netAnalyzer_pending'); alert(tr('err.sendPopupBlocked')); }
  };
  return{analyze,showView,showSection,exportSection,doExport,doConvert,downloadConv,resetAll};
})();

// 頁面初始化與彩蛋（pending-load 自動載入／tooltip／羊駝-lang-egg 彩蛋／主題切換）
// 已搬到 firewall-analyzer-eggs.js（2026-08-17，本來就在此 IIFE 外，純搬移）

// 頂端選單（UX19）：展開時依按鈕位置定位面板（fixed，避免手機寬度橫向捲動的工具列裁切），
// 同時只開一個；點選項目、點選單外或按 Esc 即收起
tkTbMenu();   // 共用 toolkit-common.js
// 列印頁首的來源名稱（XN320，toolkit-common tkPrintHead）
if(typeof tkPrintHead==='function')tkPrintHead(function(){var a=document.getElementById('tb-actions'),t=document.getElementById('tb-title');return a&&a.style.display!=='none'&&t?t.textContent:'';});

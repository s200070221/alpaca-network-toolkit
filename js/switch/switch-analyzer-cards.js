// switch-analyzer-cards.js — 多設備資產清冊、支援期限、漏洞、一致性、黃金設定、終端定位、設定比較、跨工具導覽（RV18-3 由 app.js 依原順序切出）
function swReadText(f){
  return new Promise(res=>{const r=new FileReader();r.onload=e=>res(String(e.target.result||''));r.onerror=()=>res('');r.readAsText(f,'UTF-8');});
}

// ── 多設備資產清冊（2026-09-29 新增，第六輪 WF） ─────────────────────────────
// 擷取邏輯在 switch-analyzer-inventory.js（純函式），這裡只負責 UI；每份設定獨立 parseAny()，
// 不影響目前主畫面已載入的設定（parsed）
let invRows=[], invTexts=[], invFails=[], invParsed=[], invNbOnly=[], invReplaced=[];   // invReplaced：這次以同檔名取代的檔案   // invNbOnly：只有鄰居輸出、沒有設定內容而未加入的檔名
function renderInventoryCard(){
  const btn='background:var(--accent);color:#fff;border:none;border-radius:6px;padding:6px 16px;font-size:12px;cursor:pointer';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
  let h=`<div style="padding:16px 18px;overflow-y:auto;flex:1">
    <h2 style="margin:0 0 8px">${esc(tr('inv.title'))}</h2>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:4px">${esc(tr('inv.hint'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:10px">🔗 ${esc(tr('inv.lldp_place'))}</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
      <label style="${btn}">${esc(tr('inv.add_btn'))}<input type="file" id="inv-files" multiple accept=".txt,.cfg,.conf,.log,.rsc,.json" onchange="invAddFiles(this)"></label>
      <button style="${btn2}" onclick="invLoadCablingDemo('multi')" title="${esc(tr('inv.demo_cabling_multi_tip'))}">${esc(tr('inv.demo_cabling_multi'))}</button>
      <button style="${btn2}" onclick="invLoadCablingDemo()" title="${esc(tr('inv.demo_cabling_tip'))}">${esc(tr('inv.demo_cabling'))}</button>
      ${invRows.length?`<button style="${btn2}" onclick="invExportCSV()">${esc(tr('inv.csv_btn'))}</button><button style="${btn2}" onclick="invRows=[];invTexts=[];invFails=[];invParsed=[];invNbOnly=[];invReplaced=[];goldResult=null;if(window.SwCabling)SwCabling.reset();navGo('inventory')">${esc(tr('inv.clear_btn'))}</button>`:''}
    </div>`;
  if(invFails.length)h+=`<div style="font-size:12px;color:var(--red);margin-bottom:8px">${esc(tr('inv.parse_fail').replace('{file}',invFails.join(tkSep())))}</div>`;
  if(invReplaced.length)h+=`<div data-inv-replaced="${invReplaced.length}" style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('inv.replaced').replace('{file}',invReplaced.join(tkSep())))}</div>`;
  if(invNbOnly.length)h+=`<div data-inv-nbonly="${invNbOnly.length}" style="font-size:12px;color:var(--yellow);margin-bottom:8px">${esc(tr('inv.nb_only').replace('{file}',invNbOnly.join(tkSep())))}</div>`;
  if(!invRows.length)return h+(window.SwCabling?window.SwCabling.portEventsNote():'')+`<div class="nodata">${esc(tr('inv.empty'))}</div></div>`;
  const dup=invDuplicateHosts(invRows);
  if(dup.length)h+=`<div style="font-size:12px;color:var(--yellow);margin-bottom:8px">${esc(tr('inv.dup_warn').replace('{list}',dup.join(tkSep())))}</div>`;
  const none=`<span style="color:var(--text-muted)">${esc(tr('inv.none_set'))}</span>`;
  const list=a=>a.length?esc(a.join(', ')):none;
  h+=`<div class="tbl-wrap" style="overflow-x:auto"><table class="data-tbl"><thead><tr>
    <th>${esc(tr('inv.col_host'))}</th><th>${esc(tr('inv.col_vendor'))}</th><th>${esc(tr('inv.col_model'))}</th><th>${esc(tr('inv.col_version'))}</th>
    <th><span data-tip="${esc(tr('inv.mgmt_tip'))}">${esc(tr('inv.col_mgmt'))}</span></th><th>NTP</th><th>Syslog</th><th>SNMP</th>
    <th>${esc(tr('inv.col_users'))}</th><th>Telnet</th><th>VLAN</th><th>${esc(tr('inv.col_ifaces'))}</th><th>${esc(tr('inv.col_health'))}</th><th>${esc(tr('inv.col_file'))}</th><th></th></tr></thead><tbody>`+
    invRows.map((r,i)=>{
      const gc=r.grade==='A'||r.grade==='B'?'up':r.grade==='C'?'warn':'down';
      const snmp=(r.snmpCommunities||r.snmpV3Users)?`<span style="white-space:nowrap">${esc(`v1/v2c ${r.snmpCommunities}｜v3 ${r.snmpV3Users}`)}</span>`:none;
      return `<tr><td><b>${esc(r.hostname||'-')}</b></td><td>${esc(r.vendor)}</td><td>${esc(r.model||'-')}</td><td>${esc(r.version||'-')}</td>
        <td class="mono">${esc(r.mgmtIp||'-')}</td><td>${list(r.ntp)}</td><td>${list(r.syslog)}</td><td>${snmp}</td>
        <td>${r.users}</td><td>${r.telnet?pill('down','ON'):'-'}</td><td>${r.vlans}</td><td>${r.interfaces}</td>
        <td>${r.score==null?'-':pill(gc,r.score+' '+r.grade)}</td><td style="font-size:11px">${esc(r.file)}</td>
        <td><button style="${btn2};padding:2px 10px" onclick="invOpen(${i})">${esc(tr('inv.open_btn'))}</button></td></tr>`;
    }).join('')+'</tbody></table></div>';
  return h+(window.SwCabling?window.SwCabling.cablingHtml(_invEntries()):'')+renderConsistencyCard()+renderVlanMatrixCard()+renderAccountsCard()+renderGoldenCard()+renderEolCard()+renderVulnCard()+'</div>';
}
// 韌體支援期限（XN6）：invParseEolCsv()／invEolCheck() 在 switch-analyzer-inventory.js；清單存 localStorage（sw_eol_list，已在入口頁 WS_KEYS）
let eolText=null;
function eolLoadText(){
  if(eolText!==null)return eolText;
  try{eolText=localStorage.getItem('sw_eol_list')||'';}catch(e){eolText='';}
  return eolText;
}
function eolSave(t){eolText=t;try{localStorage.setItem('sw_eol_list',t||'');}catch(e){}}
const EOL_PILL={expired:'down',soon:'warn',eos:'warn',ok:'up',nomatch:'',nomodel:''};
const _eolDate=d=>d?d.toISOString().slice(0,10):'';
function renderEolCard(){
  const btn='background:var(--accent);color:#fff;border:none;border-radius:6px;padding:6px 16px;font-size:12px;cursor:pointer';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
  const text=eolLoadText();
  let h=`<div id="eol-card" style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="font-size:14px;font-weight:600;margin-bottom:6px">${esc(tr('eol.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px;white-space:pre-line">${esc(tr('eol.hint'))}</div>
    <textarea id="eol-text" spellcheck="false" placeholder="vendor,model,version,end_of_sale,end_of_support,note" style="width:100%;height:100px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px">${esc(text)}</textarea>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0">
      <button style="${btn}" onclick="eolSave(document.getElementById('eol-text').value);navGo('inventory')">${esc(tr('eol.run_btn'))}</button>
      <label style="${btn2}">${esc(tr('eol.upload_btn'))}<input type="file" accept=".csv,.txt" style="display:none" onchange="eolReadFile(this)"></label>
      <button style="${btn2}" onclick="eolDownloadSample()">${esc(tr('eol.sample_btn'))}</button>
    </div>`;
  if(!text.trim())return h+'</div>';
  const p=invParseEolCsv(text);
  if(p.errors.length)h+=`<div style="font-size:12px;color:var(--red);margin-bottom:6px">${p.errors.map(e=>esc(tr('eol.err_'+e.reason).replace('{n}',e.line))).join('<br>')}</div>`;
  if(!p.entries.length)return h+`<div class="nodata">${esc(tr('eol.no_entries'))}</div></div>`;
  const rows=invEolCheck(invRows,p.entries,new Date());
  const cnt=s=>rows.filter(r=>r.status===s).length;
  h+=`<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:12px;margin-bottom:8px">${esc(tr('eol.summary').replace('{n}',p.entries.length).replace('{expired}',cnt('expired')).replace('{soon}',cnt('soon')).replace('{eos}',cnt('eos')).replace('{nomatch}',cnt('nomatch')+cnt('nomodel')))}
    <button style="${btn2};padding:4px 12px" onclick="eolExportCSV()">${esc(tr('eol.csv_btn'))}</button></div>`;
  const st=r=>{const k=EOL_PILL[r.status];const t=tr('eol.st_'+r.status).replace('{d}',INV_EOL_SOON_DAYS);return k?pill(k,t):`<span style="color:var(--text-muted)">${esc(t)}</span>`;};
  h+=`<div class="tbl-wrap" style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc(tr('inv.col_host'))}</th><th>${esc(tr('inv.col_vendor'))}</th><th>${esc(tr('inv.col_model'))}</th><th>${esc(tr('inv.col_version'))}</th><th>${esc(tr('eol.col_status'))}</th><th>${esc(tr('eol.col_sale'))}</th><th>${esc(tr('eol.col_support'))}</th><th>${esc(tr('eol.col_days'))}</th><th>${esc(tr('eol.col_match'))}</th><th>${esc(tr('eol.col_note'))}</th></tr></thead><tbody>`+
    rows.map(r=>{const m=r.match;return `<tr><td><b>${esc(r.hostname||r.file)}</b></td><td>${esc(r.vendor)}</td><td>${esc(r.model||'-')}</td><td>${esc(r.version||'-')}</td><td>${st(r)}</td>
      <td>${esc(m?_eolDate(m.endOfSale):'')}</td><td>${esc(m?_eolDate(m.endOfSupport):'')}</td><td class="mono">${r.daysLeft==null?'':esc(r.daysLeft)}</td>
      <td style="font-size:11px">${m?esc(tr('eol.match_line').replace('{n}',m.line)+tkColon()+[m.vendor,m.model,m.version].filter(Boolean).join(' ')):''}</td><td style="font-size:11px">${esc(m?m.note:'')}</td></tr>`;}).join('')+'</tbody></table></div>';
  return h+'</div>';
}
function eolReadFile(inp){
  const f=inp.files&&inp.files[0];
  if(!f)return;
  swReadText(f).then(t=>{eolSave(t.replace(/^﻿/,''));navGo('inventory');});
}
function eolDownloadSample(){
  const csv=tr('eol.sample_comment')+'\nvendor,model,version,end_of_sale,end_of_support,note\ncisco,EXAMPLE-SW-*,,2024-01-31,2029-01-31,example\ncomware,EXAMPLE-SW-48P,7.1.*,,2026-06-30,example\n';
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));a.download='firmware_lifecycle_sample.csv';a.click();
}
function eolExportCSV(){
  const p=invParseEolCsv(eolLoadText());
  const rows=invEolCheck(invRows,p.entries,new Date()).map(r=>{const m=r.match;return [r.hostname,r.vendor,r.model,r.version,tr('eol.st_'+r.status).replace('{d}',INV_EOL_SOON_DAYS),
    m?_eolDate(m.endOfSale):'',m?_eolDate(m.endOfSupport):'',r.daysLeft==null?'':r.daysLeft,m?m.line:'',m?m.note:'',r.file];});
  dlCSV(rows,[tr('inv.col_host'),tr('inv.col_vendor'),tr('inv.col_model'),tr('inv.col_version'),tr('eol.col_status'),tr('eol.col_sale'),tr('eol.col_support'),tr('eol.col_days'),tr('eol.col_match'),tr('eol.col_note'),tr('inv.col_file')],'firmware_lifecycle.csv');
}
// 韌體版本比對已知漏洞（XN19）：比對在共用模組 vuln-check.js（VulnCheck）；清單存 localStorage（sw_vuln_list，已在入口頁 WS_KEYS），
// 使用者補填的版本只存記憶體（依清冊列的檔名）
let vulnText=null;
const vulnVerOverride=Object.create(null);
function vulnLoadText(){
  if(vulnText!==null)return vulnText;
  try{vulnText=localStorage.getItem('sw_vuln_list')||'';}catch(e){vulnText='';}
  return vulnText;
}
function vulnSave(t){vulnText=t;try{localStorage.setItem('sw_vuln_list',t||'');}catch(e){}}
// 每台附上 swFeatureStates()，與稽核頁、健康度一樣套用「受影響功能是否啟用」（XN69）
function vulnDevices(){return invRows.map((r,i)=>({name:r.hostname||r.file,vendor:r.vendor,version:vulnVerOverride[r.file]||r.version||'',file:r.file,features:invParsed[i]?swFeatureStates(invParsed[i]):null}));}
const VULN_PILL={affected:'down',ok:'up',unknown:'warn',inactive:'warn',noVersion:'warn',noRules:'',unsupported:''};
// 韌體漏洞比對卡片：資產清冊（多台）與安全稽核頁（目前分析的這台）共用標頭與結果表格
// 標頭：標題、說明、內建清單情資截止日、清單編輯區；cardId／textId 讓兩頁的元素 id 不衝突，applyFn 為「比對」按鈕呼叫的函式名稱
function vulnCardHead(cardId,textId,applyFn){
  const btn='background:var(--accent);color:#fff;border:none;border-radius:6px;padding:6px 16px;font-size:12px;cursor:pointer';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
  return `<div id="${cardId}" style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="font-size:14px;font-weight:600;margin-bottom:6px">${esc(tr('vuln.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('vuln.hint'))}</div>
    ${VulnCheck.BUILTIN_ASOF?`<div style="font-size:11px;padding:6px 10px;margin-bottom:8px;background:var(--surface);border-left:3px solid var(--orange,#f59e0b);border-radius:4px">${esc(tr('vuln.builtin_asof').replace('{date}',VulnCheck.BUILTIN_ASOF).replace('{n}',(VulnCheck.BUILTIN||[]).length))}</div>`:''}
    ${(()=>{const a=VulnCheck.asofAgeDays?VulnCheck.asofAgeDays(VulnCheck.BUILTIN_ASOF):null;return a!==null&&a>VulnCheck.STALE_DAYS?`<div data-vuln-stale style="font-size:12px;padding:6px 10px;margin-bottom:8px;border-left:3px solid var(--red,#ef4444);color:var(--red,#ef4444);font-weight:600">${esc(tr('vuln.stale').replace('{n}',a))}</div>`:'';})()}
    <textarea id="${textId}" spellcheck="false" placeholder="${esc(VulnCheck.CSV_HEADER)}" style="width:100%;height:100px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px">${esc(vulnLoadText())}</textarea>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0">
      <button style="${btn}" onclick="${applyFn}()">${esc(tr('vuln.apply'))}</button>
      <label style="${btn2}">${esc(tr('vuln.upload'))}<input type="file" accept=".csv,.txt" style="display:none" onchange="vulnReadFile(this)"></label>
      <button style="${btn2}" onclick="vulnDownloadSample()">${esc(tr('vuln.sample'))}</button>
    </div>`;
}
// 結果表格：devs 為 [{name,vendor,version,file}]，版本欄是可補填的輸入框（data-vuln-file 對應補填版本的鍵）
function vulnResultTable(devs){
  const p=VulnCheck.parseCsv(vulnLoadText());
  let h=p.errors.length?`<div style="font-size:12px;color:var(--red);margin-bottom:6px">${p.errors.map(e=>esc(tr('vuln.err_'+e.reason).replace('{n}',e.line))).join('<br>')}</div>`:'';
  // devs[i].features（稽核頁傳入目前這台的 swFeatureStates）：設定未啟用受影響功能者移到 inactive（XN66）
  const res=VulnCheck.check(devs,VulnCheck.withBuiltin(p.entries)).map((r,i)=>devs[i].features&&VulnCheck.applyFeatures?VulnCheck.applyFeatures(r,devs[i].features):r);
  const featOf=e=>String(e.requires||'').split('+').filter(Boolean).map(k=>tr('vuln.feat_'+k)).join(' + ');
  const st=r=>{const k=VULN_PILL[r.status];const t=tr('vuln.st_'+r.status);return k?pill(k,t):`<span style="color:var(--text-muted)">${esc(t)}</span>`;};
  h+=`<div class="tbl-wrap" style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc(tr('vuln.col_device'))}</th><th>${esc(tr('inv.col_vendor'))}</th><th>${esc(tr('vuln.version'))}</th><th>${esc(tr('vuln.col_result'))}</th><th>${esc(tr('vuln.col_cve'))}</th><th>${esc(tr('vuln.col_fixed'))}</th></tr></thead><tbody>`+
    res.map((r,i)=>{const sch=VulnCheck.deviceScheme(r.vendor,r.version)||VulnCheck.deviceScheme(r.vendor,'0');
      const ver=`<input class="mono" data-vuln-file="${esc(devs[i].file)}" value="${esc(r.version)}" placeholder="${esc(sch?tr('vuln.version_ph_'+sch):'')}" style="width:130px;font-size:11px;padding:2px 4px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:4px">`;
      const cves=r.hits.map(e=>`<span class="mono">${esc(e.cve)}</span>${e.kev?' <b style="color:var(--red)">KEV</b>':''}${e.builtin?' <span style="color:var(--text-dim)">'+esc(tr(e.advisory?'vuln.src_advisory':'vuln.src_builtin'))+'</span>':''}`).concat((r.inactive||[]).map(e=>`<span class="mono" style="color:var(--text-dim)">${esc(e.cve)}</span> <span style="color:var(--text-dim)">${esc(tr('vuln.res_inactive'))} — ${esc(tr('vuln.inactive_note').replace('{feat}',featOf(e)))}</span>`),r.unknown.map(e=>`<span class="mono" style="color:var(--text-dim)">${esc(e.cve)}?</span>`)).join('<br>');
      return `<tr><td><b>${esc(r.name)}</b></td><td>${esc(r.vendor)}</td><td>${ver}</td><td>${st(r)}</td><td style="font-size:11px">${cves||'-'}</td><td class="mono" style="font-size:11px">${esc([...new Set(r.hits.map(e=>e.fixed).filter(Boolean))].join('; ')||'-')}</td></tr>`;}).join('')+'</tbody></table></div>';
  return h+`<div style="font-size:11px;color:var(--text-dim);margin-top:6px">${esc(tr('vuln.disclaimer'))}</div>`;
}
function renderVulnCard(){
  const h=vulnCardHead('vuln-card','vuln-text','vulnApply');
  if(!invRows.length)return h+`<div class="nodata">${esc(tr('vuln.no_entries'))}</div></div>`;
  return h+vulnResultTable(vulnDevices())+'</div>';
}
// 安全稽核頁：比對目前分析的這台；補填的版本以 parsed 物件為鍵只存記憶體（重新分析或換檔即重置）
const vulnAuditVer=new WeakMap();
// 健康度的韌體比對選項（XN58）：使用者清單＋稽核頁補填的版本；structcheck（去識別化結構檢查、產生器讀回）改傳 skipVuln
function _swHealthOpts(p){return {vulnText:vulnLoadText(),vulnVersion:(p&&vulnAuditVer.get(p))||''};}
// 型號規模上限卡片（UX37）：swModelLimitCheck() 判斷得出系列時才顯示，列出每項數量、上限與狀態
function renderSwLimitCard(){
  const r=parsed?swModelLimitCheck(parsed):null;
  if(!r)return '';
  const lv={over:['swl.over','var(--red,#ef4444)'],near:['swl.near','var(--orange,#f59e0b)'],ok:['swl.ok','var(--text-dim)']};
  // 欄位間距（RV9：手機寬度下「上限」與「狀態」原本黏在一起）
  const P='padding:3px 8px';
  const rows=r.items.map(it=>`<tr><td style="${P} 3px 0">${esc(tr('swl.'+it.key))}</td><td style="text-align:right;${P}">${it.count}</td><td style="text-align:right;${P}">${it.limit}</td><td style="color:${lv[it.level][1]};${P};white-space:nowrap">${esc(tr(lv[it.level][0]))}</td></tr>`).join('');
  const host=(String(r.src).match(/^https?:\/\/([^/]+)/)||[])[1]||'';
  return `<div id="sw-limit-card" style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="font-size:14px;font-weight:600;margin-bottom:6px">${esc(tr('swl.title').replace('{name}',r.name))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('swl.hint').replace('{platform}',r.platform).replace('{src}',host))}</div>
    ${rows?`<table style="width:100%;font-size:12px;border-collapse:collapse"><thead><tr><th style="text-align:left;${P} 3px 0">${esc(tr('swl.col_item'))}</th><th style="text-align:right;${P};white-space:nowrap">${esc(tr('swl.col_count'))}</th><th style="text-align:right;${P};white-space:nowrap">${esc(tr('swl.col_limit'))}</th><th style="text-align:left;${P};white-space:nowrap">${esc(tr('swl.col_level'))}</th></tr></thead><tbody>${rows}</tbody></table>`:`<div style="font-size:12px">${esc(tr('swl.none'))}</div>`}
  </div>`;
}
// 記住補填版本（UX38）：localStorage sw_vuln_ver 存在＝已啟用，依主機名稱；只在記憶體沒有補填值時帶入
const SW_VER_LS='sw_vuln_ver';
function swVerOn(){try{return localStorage.getItem(SW_VER_LS)!==null;}catch(e){return false;}}
function swVerSave(v){
  if(!swVerOn()||!v||!parsed)return;
  try{localStorage.setItem(SW_VER_LS,JSON.stringify(VulnCheck.verStorePut(VulnCheck.verStoreParse(localStorage.getItem(SW_VER_LS)),(parsed.sys||{}).hostname,v)));}catch(e){/* 儲存空間不可用時只存記憶體 */}
}
function swVerRestore(){
  if(!parsed||vulnAuditVer.get(parsed)||!swVerOn())return;
  try{const e=VulnCheck.verStoreParse(localStorage.getItem(SW_VER_LS))[(parsed.sys||{}).hostname];if(e&&VulnCheck.verCompatible((parsed.sys||{}).version,e.v))vulnAuditVer.set(parsed,e.v);}catch(e){/* 同上 */}
}
document.addEventListener('change',e=>{
  const cb=e.target&&e.target.matches&&e.target.matches('#vuln-audit-card input[data-vuln-remember]')?e.target:null;
  if(!cb)return;
  try{
    if(cb.checked){localStorage.setItem(SW_VER_LS,localStorage.getItem(SW_VER_LS)||'{}');swVerSave(parsed?vulnAuditVer.get(parsed):'');}
    else localStorage.removeItem(SW_VER_LS);
  }catch(err){cb.checked=false;}
});
function renderAuditVulnCard(){
  if(!parsed)return '';
  swVerRestore();
  const s=parsed.sys||{}, v=String(s.version||'').trim();
  const dev={name:s.hostname||'-',vendor:parsed.vendor||'',version:vulnAuditVer.get(parsed)||(v==='-'||v==='all'?'':v),file:'audit',features:swFeatureStates(parsed)};
  const remember=`<label style="display:flex;align-items:center;gap:6px;font-size:11px;color:var(--text-dim);margin:6px 0"><input type="checkbox" data-vuln-remember${swVerOn()?' checked':''}>${esc(tr('vuln.remember'))}</label>`;
  return vulnCardHead('vuln-audit-card','vuln-audit-text','vulnAuditApply')+remember+vulnResultTable([dev])+swShowverBox(dev.version)+'</div>';
}
// 貼上 show version 輸出讀出完整版本（XN141，VulnCheck.versionFromText）：寫入補填版本（以 parsed 為鍵只存記憶體），讀不出時提示、保留貼上的內容
let swShowverMiss=false, swShowverText='';
function swShowverScheme(ver){
  const v=parsed&&parsed.vendor||'';
  // Cisco 交換器依版本寫法分 IOS／IOS-XE，版本不明時以 ios 讀（versionFromText 會兩種都試）
  return VulnCheck.deviceScheme(v,ver)||VulnCheck.deviceScheme(v,'0')||(v==='cisco'?'ios':'');
}
function swShowverBox(ver){
  if(typeof VulnCheck==='undefined'||!VulnCheck.versionFromText)return '';
  const sch=swShowverScheme(ver);
  if(!(VulnCheck.SHOW_VER_SCHEMES||[]).includes(sch))return '';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer;margin-top:4px';
  return `<details id="vuln-showver-box" style="margin-top:8px;font-size:12px"${swShowverMiss?' open':''}><summary style="cursor:pointer;color:var(--text-dim)">${esc(tr('vuln.showver_title'))}</summary>
    <div style="margin:6px 0;color:var(--text-dim)">${esc(tr('vuln.showver_hint').replace('{cmd}',(VulnCheck.SHOW_VER_CMDS||{})[sch]||'show version'))}</div>
    <textarea id="vuln-showver" spellcheck="false" style="width:100%;height:70px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:4px">${esc(swShowverMiss?swShowverText:'')}</textarea>
    <button style="${btn2}" onclick="vulnAuditFromShow()">${esc(tr('vuln.showver_btn'))}</button>
    ${swShowverMiss?`<div style="color:var(--orange,#f59e0b);margin-top:4px">${esc(tr('vuln.showver_miss'))}</div>`:''}</details>`;
}
function vulnAuditFromShow(){
  if(!parsed)return;
  const t=document.getElementById('vuln-showver'), s=parsed.sys||{};
  const cur=vulnAuditVer.get(parsed)||String(s.version||'').trim();
  const v=t?VulnCheck.versionFromText(t.value,swShowverScheme(cur)):'';
  swShowverMiss=!v; swShowverText=t?t.value:'';
  if(v){vulnAuditVer.set(parsed,v);swVerSave(v);}
  navGo('audit');
  renderNextBar();
  if(v)recordSwitchSummary(parsed);
  swShowverMiss=false; swShowverText='';
  const c=document.getElementById('vuln-audit-card'); if(c)c.scrollIntoView({block:'nearest'});
}
function vulnAuditApply(){
  const t=document.getElementById('vuln-audit-text');
  if(t)vulnSave(t.value);
  const el=document.querySelector('#vuln-audit-card input[data-vuln-file]');
  if(el&&parsed){if(el.value.trim()){vulnAuditVer.set(parsed,el.value.trim());swVerSave(el.value.trim());}else vulnAuditVer.delete(parsed);}
  navGo('audit');
  // 補填版本或更新清單後，結果列與入口頁摘要跟著重算（XN58）
  renderNextBar();
  if(parsed)recordSwitchSummary(parsed);
}
function _swGoVuln(){
  navGo('audit');
  const c=document.getElementById('vuln-audit-card');
  if(c)c.scrollIntoView({block:'start'});
}
function vulnApply(){
  const t=document.getElementById('vuln-text');
  if(t)vulnSave(t.value);
  document.querySelectorAll('#vuln-card input[data-vuln-file]').forEach(el=>{vulnVerOverride[el.dataset.vulnFile]=el.value.trim();});
  navGo('inventory');
}
function vulnReadFile(inp){
  const f=inp.files&&inp.files[0];
  if(!f)return;
  swReadText(f).then(t=>{vulnSave(t.replace(/^﻿/,''));navGo(currentView==='audit'?'audit':'inventory');renderNextBar();});
}
function vulnDownloadSample(){
  const csv=tr('vuln.sample_comment')+'\n'+VulnCheck.CSV_HEADER+'\niosxe,IOS XE Web UI,17.9.1-17.9.4,17.9.4a,CVE-0000-00000,critical,no,example only\n';
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));a.download='firmware_vulnerability_sample.csv';a.click();
}
// 跨設備一致性（WH）：invConsistency() 在 switch-analyzer-inventory.js
function renderConsistencyCard(){
  let h=`<div style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="font-size:14px;font-weight:600;margin-bottom:6px">${esc(tr('wh.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('wh.hint'))}</div>`;
  if(invRows.length<2)return h+`<div class="nodata">${esc(tr('wh.need_two'))}</div></div>`;
  const r=invConsistency(invRows.map((row,i)=>({hostname:row.hostname||row.file,parsed:invParsed[i]})));
  if(!r.vlanNames.length&&!r.dupIps.length&&!r.overlaps.length&&!r.versions.length)return h+`<div style="font-size:12px;color:var(--green)">${esc(tr('wh.none'))}</div></div>`;
  const sub=t=>`<div style="font-size:13px;font-weight:600;margin:10px 0 4px">${esc(t)}</div>`;
  if(r.vlanNames.length){
    h+=sub(tr('wh.vlan_title')+' ('+r.vlanNames.length+')')+`<table class="data-tbl"><thead><tr><th>VLAN</th><th>${esc(tr('wh.col_names'))}</th></tr></thead><tbody>`+
      r.vlanNames.map(v=>`<tr><td>${esc(v.id)}</td><td>${v.names.map(n=>`<b>${esc(n.name)}</b>${tkColon()}${esc(n.hosts.join(tkSep()))}`).join('<br>')}</td></tr>`).join('')+'</tbody></table>';
  }
  if(r.dupIps.length){
    h+=sub(tr('wh.dup_title')+' ('+r.dupIps.length+')')+`<table class="data-tbl"><thead><tr><th>IP</th><th>${esc(tr('wh.col_where'))}</th></tr></thead><tbody>`+
      r.dupIps.map(d=>`<tr><td class="mono">${esc(d.ip)}</td><td>${esc(d.where.map(w=>w.host+' '+w.iface).join(tkSep()))}</td></tr>`).join('')+'</tbody></table>';
  }
  if(r.versions.length){
    h+=sub(tr('wh.ver_title')+' ('+r.versions.length+')')+`<div style="font-size:12px;color:var(--text-dim);margin-bottom:4px">${esc(tr('wh.ver_hint'))}</div><table class="data-tbl"><thead><tr><th>${esc(tr('wh.col_model'))}</th><th>${esc(tr('wh.col_versions'))}</th></tr></thead><tbody>`+
      r.versions.map(g=>`<tr><td>${esc(g.model)} <span style="color:var(--text-muted)">${esc(g.vendor)}</span></td><td>${g.versions.map(v=>`<span class="mono">${esc(v.version)}</span>${v.majority?' <span style="color:var(--text-muted)">'+esc(tr('wh.ver_majority'))+'</span>':''}${tkColon()}${esc(v.hosts.join(tkSep()))}`).join('<br>')}</td></tr>`).join('')+'</tbody></table>';
  }
  if(r.overlaps.length){
    h+=sub(tr('wh.overlap_title')+' ('+r.overlaps.length+')')+`<table class="data-tbl"><thead><tr><th>${esc(tr('wh.col_big'))}</th><th>${esc(tr('wh.col_small'))}</th></tr></thead><tbody>`+
      r.overlaps.map(o=>`<tr><td>${esc(o.a.host+' '+o.a.iface)} <span class="mono">${esc(o.a.cidr)}</span></td><td>${esc(o.b.host+' '+o.b.iface)} <span class="mono">${esc(o.b.cidr)}</span></td></tr>`).join('')+'</tbody></table>';
  }
  return h+'</div>';
}
// 多設備 VLAN 對照表（第二十六輪 SC）：invVlanMatrix() 在 switch-analyzer-inventory.js
// 接線上中斷（XN222）：有接線資料時才有值
function _vmSplits(){try{return window.SwCabling&&SwCabling.vlanSplits?SwCabling.vlanSplits():null;}catch(e){return null;}}
function _invEntries(){return invRows.map((row,i)=>({hostname:row.hostname||row.file,parsed:invParsed[i]}));}
function renderVlanMatrixCard(){
  let h=`<div id="vm-card" style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="font-size:14px;font-weight:600;margin-bottom:6px">${esc(tr('vm.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('vm.hint'))}</div>`;
  if(invRows.length<2)return h+`<div class="nodata">${esc(tr('wh.need_two'))}</div></div>`;
  const m=invVlanMatrix(_invEntries(),_vmSplits());
  if(!m.rows.length)return h+`<div class="nodata">${esc(tr('vm.empty'))}</div></div>`;
  const onlyFlag=_vmOnlyFlagged;
  const rows=onlyFlag?m.rows.filter(r=>r.single||r.nameMismatch||r.undeclared.length||r.split.length):m.rows;
  const nFlag=m.rows.filter(r=>r.single||r.nameMismatch||r.undeclared.length||r.split.length).length;
  h+=`<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px;font-size:12px">
    <label><input type="checkbox" ${onlyFlag?'checked':''} onchange="_vmOnlyFlagged=this.checked;navGo('inventory')"> ${esc(tr('vm.only_flagged').replace('{n}',nFlag))}</label>
    <button style="background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:4px 12px;font-size:12px;cursor:pointer" onclick="invVlanMatrixCSV()">${esc(tr('vm.csv_btn'))}</button></div>`;
  const cell=c=>{
    if(!c.declared&&!c.access&&!c.trunk)return '<td style="color:var(--text-muted)">-</td>';
    const bits=[c.declared?`<b>${esc(c.name||'✓')}</b>`:`<span style="color:var(--red)">${esc(tr('vm.not_declared'))}</span>`];
    if(c.svi)bits.push('SVI');
    if(c.access)bits.push('A '+c.access);
    if(c.trunk)bits.push('T '+c.trunk);
    return `<td style="font-size:12px">${bits.join(' · ')}</td>`;
  };
  const flags=r=>[r.single?pill('warn',tr('vm.flag_single')):'',r.nameMismatch?pill('warn',tr('vm.flag_name')):'',r.undeclared.length?pill('down',tr('vm.flag_undeclared')):'',r.split.length?`<span title="${esc(tr('vm.split_tip'))}">${pill('down',tr('vm.flag_split').replace('{list}',r.split.map(b=>b.node+' '+b.port).join(tr('ptopo.list_sep'))))}</span>`:''].join(' ');
  h+=`<div class="tbl-wrap" style="overflow-x:auto;max-height:420px"><table class="data-tbl"><thead><tr><th>VLAN</th>${m.hosts.map(x=>`<th>${esc(x)}</th>`).join('')}<th>${esc(tr('vm.col_flags'))}</th></tr></thead><tbody>`
    +rows.map(r=>`<tr><td class="mono">${r.id}</td>${r.cells.map(cell).join('')}<td>${flags(r)}</td></tr>`).join('')+'</tbody></table></div>';
  return h+`<div style="font-size:11px;color:var(--text-dim);margin-top:6px">${esc(tr('vm.legend'))}</div></div>`;
}
let _vmOnlyFlagged=false;
function invVlanMatrixCSV(){
  if(invRows.length<2)return;
  const r=invVlanMatrixRows(invVlanMatrix(_invEntries(),_vmSplits()));
  dlCSV(r.rows,r.headers,'vlan_matrix.csv');
}
// 帳號與密碼保存方式盤點（AD）：invAccounts() 在 switch-analyzer-inventory.js
function renderAccountsCard(){
  const r=invAccounts(invRows.map((row,i)=>({hostname:row.hostname||row.file,parsed:invParsed[i]})));
  let h=`<div style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px"><span style="font-size:14px;font-weight:600">${esc(tr('acct.title'))}</span>
    ${r.rows.length?`<button class="btn btn-ghost btn-sm" onclick="exportAccountsCSV()">${esc(tr('acct.csv_btn'))}</button>`:''}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('acct.hint'))}</div>`;
  if(!r.rows.length)return h+`<div class="nodata">${esc(tr('acct.none'))}</div></div>`;
  const s=r.summary;
  h+=`<div style="font-size:12px;margin-bottom:8px">${esc(tr('acct.summary').replace('{total}',s.total).replace('{weak}',s.weak).replace('{nopwd}',s.nopwd).replace('{medium}',s.medium).replace('{defaults}',s.defaults).replace('{shared}',s.shared))}</div>`;
  const pc={high:'down',medium:'warn',low:'up'};
  h+=`<div class="tbl-wrap" style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc(tr('acct.col_account'))}</th><th>${esc(tr('inv.col_host'))}</th><th>${esc(tr('acct.col_role'))}</th><th>${esc(tr('acct.col_storage'))}</th><th>${esc(tr('acct.col_flags'))}</th></tr></thead><tbody>`+
    r.rows.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td>${esc(x.host)}</td><td>${esc(x.role||'-')}</td><td>${pill(pc[x.risk],tr('acct.st_'+x.storage))}</td><td style="font-size:11px">${[x.isDefault?esc(tr('acct.flag_default')):'',x.deviceCount>1?esc(tr('acct.flag_multi').replace('{n}',x.deviceCount)):''].filter(Boolean).join('<br>')||'-'}</td></tr>`).join('')+'</tbody></table></div>';
  return h+'</div>';
}
function exportAccountsCSV(){
  const r=invAccounts(invRows.map((row,i)=>({hostname:row.hostname||row.file,parsed:invParsed[i]})));
  dlCSV(r.rows.map(x=>[x.name,x.host,x.role,tr('acct.st_'+x.storage),x.isDefault?tr('acct.flag_default'):'',x.deviceCount>1?tr('acct.flag_multi').replace('{n}',x.deviceCount):'']),
    [tr('acct.col_account'),tr('inv.col_host'),tr('acct.col_role'),tr('acct.col_storage'),tr('acct.flag_default'),tr('acct.col_flags')],'switch_accounts.csv');
}
// 黃金範本規則（WG）：規則文字存在 localStorage（個人便利用途，讀寫皆 try/catch，失敗不影響功能）
// 範例規則走 i18n（gold.sample_rules），規則名稱隨語言切換
let goldText=null, goldResult=null;
function goldLoadText(){
  if(goldText!==null)return goldText;
  try{goldText=localStorage.getItem('sw_golden_rules')||'';}catch(e){goldText='';}
  return goldText;
}
function renderGoldenCard(){
  const btn='background:var(--accent);color:#fff;border:none;border-radius:6px;padding:6px 16px;font-size:12px;cursor:pointer';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
  let h=`<div style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px">
    <div style="font-size:14px;font-weight:600;margin-bottom:6px">${esc(tr('gold.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px;white-space:pre-line">${esc(tr('gold.hint'))}</div>
    <textarea id="gold-rules" spellcheck="false" style="width:100%;height:110px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px" oninput="goldText=this.value">${esc(goldLoadText())}</textarea>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0">
      <button style="${btn}" onclick="goldRun()">${esc(tr('gold.run_btn'))}</button>
      <button style="${btn2}" onclick="goldText=tr('gold.sample_rules');goldRun()">${esc(tr('gold.sample_btn'))}</button>
      ${goldResult&&goldResult.rules.length?`<button style="${btn2}" onclick="goldExportCSV()">${esc(tr('gold.csv_btn'))}</button>`:''}
    </div>`;
  const g=goldResult;
  if(g){
    if(g.errors.length)h+=`<div style="font-size:12px;color:var(--red);margin-bottom:6px">${g.errors.map(e=>esc(tr('gold.rule_err').replace('{n}',e.line).replace('{text}',e.text))).join('<br>')}</div>`;
    if(!g.rules.length)h+=`<div class="nodata">${esc(tr('gold.no_rules'))}</div>`;
    else{
      h+=`<div class="tbl-wrap" style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc(tr('inv.col_host'))}</th>${g.rules.map(r=>`<th title="${esc(r.pattern)}" style="max-width:160px;white-space:normal">${esc(r.label)}</th>`).join('')}<th>${esc(tr('gold.col_pass'))}</th></tr></thead><tbody>`+
        g.rows.map(row=>{
          const pass=row.results.filter(x=>x.ok).length;
          return `<tr><td><b>${esc(row.hostname||row.file)}</b></td>${row.results.map(x=>`<td title="${esc(x.hit)}">${x.ok?pill('up','✓'):pill('down','✗')}</td>`).join('')}<td>${pass}/${row.results.length}</td></tr>`;
        }).join('')+'</tbody></table></div>';
    }
  }
  return h+'</div>';
}
function goldRun(){
  const ta=document.getElementById('gold-rules');
  if(ta&&goldText===null)goldText=ta.value;
  try{localStorage.setItem('sw_golden_rules',goldText||'');}catch(e){}
  const pr=invParseRules(goldText||'');
  goldResult={rules:pr.rules,errors:pr.errors,rows:invRows.map((r,i)=>({hostname:r.hostname,file:r.file,results:invCheckRules(invTexts[i],pr.rules)}))};
  navGo('inventory');
}
function goldExportCSV(){
  const g=goldResult;if(!g)return;
  const rows=g.rows.map(row=>[row.hostname,row.file,...row.results.map(x=>x.ok?'PASS':'FAIL'),row.results.filter(x=>x.ok).length+'/'+row.results.length]);
  dlCSV(rows,[tr('inv.col_host'),tr('inv.col_file'),...g.rules.map(r=>r.label),tr('gold.col_pass')],'golden_compliance.csv');
}
function invAddFiles(inp){
  const files=[...(inp.files||[])];
  if(!files.length)return;
  Promise.all(files.map(swReadText)).then(texts=>invAddTexts(files.map(f=>f.name),texts));
}
// 檔名＋文字加入資產清冊（上傳檔案與接線範例共用）
function invAddTexts(names,texts){
  invReplaced=[];
  texts.forEach((t,k)=>{
    const cfg=String(t).replace(/^﻿/,'').replace(/\r\n/g,'\n');
    try{
      const p=parseAny(cfg);
      // 只有鄰居輸出的檔案不當成設備（會變成一台 unknown），改提醒放在該設備設定檔的最後面
      if(window.SwCabling&&window.SwCabling.neighborOnly(cfg,p)){if(!invNbOnly.includes(names[k]))invNbOnly.push(names[k]);return;}
      // 設定檔後面附上 LLDP／CDP 鄰居輸出時一併讀出（接線拓樸 XN192 使用）
      if(window.SwCabling&&!(p.lldp&&p.lldp.length))p.lldp=window.SwCabling.lldpFromText(cfg,p.vendor);
      const row=invBuildRow(names[k],cfg,p,x=>computeSwitchHealth(x,{vulnText:vulnLoadText(),vulnVersion:vulnVerOverride[names[k]]||''}));
      invNbOnly=invNbOnly.filter(n=>n!==names[k]);invFails=invFails.filter(n=>n!==names[k]);
      // 同檔名重新上傳（例如補上鄰居輸出後再加一次）：取代原本那一列，不另外多一台
      const old=invRows.findIndex(r=>r.file===names[k]);
      if(old>=0){
        if(window.SwCabling)window.SwCabling.replaceDevice(invParsed[old],p);
        invRows[old]=row;invTexts[old]=cfg;invParsed[old]=p;
        if(!invReplaced.includes(names[k]))invReplaced.push(names[k]);
      }else{invRows.push(row);invTexts.push(cfg);invParsed.push(p);}
    }catch(e){if(!invFails.includes(names[k]))invFails.push(names[k]);}
  });
  if(goldResult){goldRun();return;}
  navGo('inventory');
}
// 接線拓樸範例（XN192）：三台合成交換器（附 LLDP 輸出）＋一台防火牆前面板＋自訂串線；已載入過同名範例檔時不重複加入
// kind＝'multi'：多廠牌接線範例（UX61）；其餘為單一廠牌範例
function invLoadCablingDemo(kind){
  if(!window.SwCabling)return;
  const D=kind==='multi'?window.SwCabling.DEMO_MULTI:window.SwCabling.DEMO,cfgs=D.configs.filter(c=>!invRows.some(r=>r.file===c.file));
  window.SwCabling.loadDemoExtras(kind);
  if(cfgs.length)invAddTexts(cfgs.map(c=>c.file),cfgs.map(c=>c.text));else navGo('inventory');
  setTimeout(()=>{const c=document.getElementById('ptopo-card');if(c&&c.scrollIntoView)c.scrollIntoView({block:'start'});},0);
}
function invOpen(i){
  const ta=document.getElementById('paste-area');
  if(!ta||invTexts[i]==null)return;
  ta.value=invTexts[i];
  doAnalyze();
}
function invExportCSV(){
  const rows=invRows.map(r=>[r.hostname,r.vendor,r.model,r.version,r.mgmtIp,r.ntp.join(' '),r.syslog.join(' '),r.snmpCommunities,r.snmpV3Users,r.users,r.telnet?'Y':'N',r.vlans,r.interfaces,r.score==null?'':r.score,r.grade,r.file]);
  dlCSV(rows,[tr('inv.col_host'),tr('inv.col_vendor'),tr('inv.col_model'),tr('inv.col_version'),tr('inv.col_mgmt'),'NTP','Syslog','SNMP v1/v2c','SNMP v3',tr('inv.col_users'),'Telnet','VLAN',tr('inv.col_ifaces'),tr('inv.col_health'),'Grade',tr('inv.col_file')],'switch_inventory.csv');
}

// ── 終端定位與空 port 盤點（2026-09-29 新增，第六輪 WA/WB） ─────────────────
// 解析與查詢邏輯在 switch-analyzer-endpoint.js（純函式），這裡只負責 UI；
// 已載入設定檔且 hostname 與貼上輸出的裝置名稱相同時，用設定檔補介面描述與 trunk 判斷
const EP_SAMPLE_TEXT = "CORE-SW#show ip arp\nProtocol  Address          Age (min)  Hardware Addr   Type   Interface\nInternet  192.0.2.1               -   a1b2.c3d4.0f01  ARPA   Vlan10\nInternet  192.0.2.21              3   a1b2.c3d4.0001  ARPA   Vlan10\nInternet  192.0.2.22              7   a1b2.c3d4.0002  ARPA   Vlan10\nInternet  198.51.100.5            1   0050.7966.0005  ARPA   Vlan20\nInternet  198.51.100.9            0   Incomplete      ARPA\nCORE-SW#show mac address-table\n          Mac Address Table\n-------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n All    0100.0ccc.cccc    STATIC      CPU\n  10    a1b2.c3d4.0001    DYNAMIC     Gi1/0/24\n  10    a1b2.c3d4.0002    DYNAMIC     Gi1/0/24\n  20    0050.7966.0005    DYNAMIC     Gi1/0/23\nTotal Mac Addresses for this criterion: 4\nCORE-SW#show interfaces status\n\nPort      Name               Status       Vlan       Duplex  Speed Type\nGi1/0/23  TO-H3C-ACC         connected    trunk      a-full a-1000 10/100/1000BaseTX\nGi1/0/24  TO-ACC-SW1         connected    trunk      a-full a-1000 10/100/1000BaseTX\nVl10                         connected    routed       auto   auto\nACC-SW1#show mac address-table\n          Mac Address Table\n-------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n  10    a1b2.c3d4.0001    DYNAMIC     Gi1/0/1\n  10    a1b2.c3d4.0002    DYNAMIC     Gi1/0/2\n  10    a1b2.c3d4.0f01    DYNAMIC     Gi1/0/48\n  10    a1b2.c3d4.0101    DYNAMIC     Gi1/0/48\n  10    a1b2.c3d4.0102    DYNAMIC     Gi1/0/48\n  20    0050.7966.0005    DYNAMIC     Gi1/0/48\n  20    0050.7966.0106    DYNAMIC     Gi1/0/48\nTotal Mac Addresses for this criterion: 7\nACC-SW1#show interfaces status\n\nPort      Name               Status       Vlan       Duplex  Speed Type\nGi1/0/1   PC-01              connected    10         a-full a-1000 10/100/1000BaseTX\nGi1/0/2   Backup up link     connected    10         a-full a-1000 10/100/1000BaseTX\nGi1/0/3                      notconnect   1            auto   auto 10/100/1000BaseTX\nGi1/0/4   Printer-3F         notconnect   10           auto   auto 10/100/1000BaseTX\nGi1/0/5                      disabled     1            auto   auto 10/100/1000BaseTX\nGi1/0/6   Cam-01             err-disabled 30           auto   auto 10/100/1000BaseTX\nGi1/0/48  UPLINK-CORE        connected    trunk      a-full a-1000 10/100/1000BaseTX\nPo1                          notconnect   unassigned   auto   auto\n<H3C-ACC>display mac-address\nMAC Address      VLAN ID  State            Port/NickName            Aging\n0050-7966-0005   20       Learned          GE1/0/5                  Y\na1b2-c3d4-0f01   20       Learned          XGE1/0/49                Y\n<H3C-ACC>display interface brief\nBrief information on interfaces in route mode:\nLink: ADM - administratively down; Stby - standby\nProtocol: (s) - spoofing\nInterface            Link Protocol Primary IP        Description\nVlan20               UP   UP       198.51.100.2      users\nBrief information on interfaces in bridge mode:\nLink: ADM - administratively down; Stby - standby\nSpeed: (a) - auto\nDuplex: (a)/A - auto; H - half; F - full\nType: A - access; T - trunk; H - hybrid\nInterface            Link Speed   Duplex Type PVID Description\nGE1/0/5              UP   1G(a)   F(a)   A    20   Desk-5F-12\nGE1/0/6              DOWN auto    A      A    1\nGE1/0/7              ADM  auto    A      A    20   Guest-Room\nXGE1/0/49            UP   10G(a)  F(a)   T    1    To-Core\nACC-SW1#show interfaces\nGigabitEthernet1/0/1 is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is a1b2.c3d4.1101 (bia a1b2.c3d4.1101)\n  Description: PC-01\n  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX\n  Last clearing of \"show interface\" counters 2w3d\n  Input queue: 0/2000/0/0 (size/max/drops/flushes); Total output drops: 0\n     852341 packets input, 61234567 bytes, 0 no buffer\n     0 runts, 0 giants, 0 throttles\n     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored\n     912345 packets output, 98765432 bytes, 0 underruns\n     0 output errors, 0 collisions, 1 interface resets\n     0 babbles, 0 late collision, 0 deferred\nGigabitEthernet1/0/2 is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is a1b2.c3d4.1102 (bia a1b2.c3d4.1102)\n  Description: Backup up link\n  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX\n  Last clearing of \"show interface\" counters 2w3d\n  Input queue: 0/2000/0/0 (size/max/drops/flushes); Total output drops: 0\n     1203344 packets input, 98877123 bytes, 0 no buffer\n     0 runts, 0 giants, 0 throttles\n     1487 input errors, 1462 CRC, 25 frame, 0 overrun, 0 ignored\n     1100223 packets output, 87654321 bytes, 0 underruns\n     0 output errors, 0 collisions, 3 interface resets\n     0 babbles, 0 late collision, 0 deferred\nGigabitEthernet1/0/7 is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is a1b2.c3d4.1107 (bia a1b2.c3d4.1107)\n  Description: Old-Hub-2F\n  Half-duplex, 100Mb/s, media type is 10/100/1000BaseTX\n  Last clearing of \"show interface\" counters 2w3d\n  Input queue: 0/2000/0/0 (size/max/drops/flushes); Total output drops: 37\n     40211 packets input, 3812201 bytes, 0 no buffer\n     12 runts, 0 giants, 0 throttles\n     12 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored\n     38102 packets output, 4012233 bytes, 0 underruns\n     58 output errors, 412 collisions, 2 interface resets\n     0 babbles, 58 late collision, 0 deferred\n";
function epCfgByDevice(){
  const h=parsed?.sys?.hostname;
  return h?{[h.toLowerCase()]:parsed.interfaces||[]}:null;
}
// 設定逐行解說（NA）：規則與比對在 switch-analyzer-explain.js（純函式），這裡只負責 UI；
// 不需要先解析設定檔，可直接貼上（含 FortiGate）；已載入設定時預先帶入 rawCfgText
let exText=null,exOnly=false,exResult=null;
function renderExplainCard(){
  if(exText===null)exText=rawCfgText||'';
  const btn='background:var(--accent);color:#fff;border:none;border-radius:6px;padding:6px 16px;font-size:12px;cursor:pointer';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
  let h=`<div style="padding:16px 18px;overflow-y:auto;flex:1">
    <h2 style="margin:0 0 8px">${esc(tr('ex.title'))}</h2>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:10px">${esc(tr('ex.hint'))}</div>
    <textarea id="ex-text" spellcheck="false" placeholder="${esc(tr('ex.ph'))}" style="width:100%;height:160px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px">${esc(exText)}</textarea>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0 14px">
      <button style="${btn}" onclick="exRun()">${esc(tr('ex.run_btn'))}</button>
      ${rawCfgText?`<button style="${btn2}" onclick="exUseLoaded()">${esc(tr('ex.use_loaded'))}</button>`:''}
      <label style="font-size:12px;display:flex;gap:4px;align-items:center"><input type="checkbox" id="ex-only" ${exOnly?'checked':''} onchange="exOnly=this.checked;navGo('explain')">${esc(tr('ex.only'))}</label>
    </div>`;
  if(exResult){
    const hit=exResult.rows.filter(r=>r.id).length,total=exResult.rows.filter(r=>r.text.trim()).length;
    const vname={cisco:'Cisco IOS/IOS-XE',comware:'Comware (H3C)',fortigate:'FortiGate/FortiSwitch'}[exResult.vendor]||exResult.vendor;
    h+=`<div style="font-size:12px;margin-bottom:8px">${esc(tr('ex.vendor').replace('{vendor}',vname))}｜${esc(tr('ex.summary').replace('{total}',total).replace('{hit}',hit))}</div>`;
    if(exResult.vendor==='cisco'&&exResult.devVendor&&!['cisco','unknown'].includes(exResult.devVendor))
      h+=`<div style="font-size:12px;margin-bottom:8px;padding:6px 10px;border-left:3px solid var(--yellow);background:var(--surface2)">${esc(tr('ex.approx').replace('{vendor}',exResult.devVendor))}</div>`;
    const rows=exResult.rows.filter(r=>r.text.trim()&&(!exOnly||r.id));
    h+=`<table class="data-tbl" id="ex-table"><thead><tr><th style="width:50px">${esc(tr('ex.col_line'))}</th><th>${esc(tr('ex.col_code'))}</th><th>${esc(tr('ex.col_explain'))}</th></tr></thead><tbody>`;
    h+=rows.map(r=>`<tr><td style="color:var(--text-muted)">${r.line}</td><td style="font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;white-space:pre-wrap">${esc(r.text)}</td><td style="font-size:12px">${r.id?esc(tr('ex.'+r.id)):''}</td></tr>`).join('');
    h+='</tbody></table>';
  }
  return h+'</div>';
}
function exRun(){
  const el=document.getElementById('ex-text');exText=el?el.value:'';
  if(!exText.trim()){exResult=null;alert(tr('ex.empty'));return;}
  // 規則只涵蓋 Cisco／Comware／FortiGate（含同源的 FortiSwitch）；其他廠牌落到 Cisco 規則近似比對，畫面加提醒（2026-09-30）
  let dv='';try{dv=detectVendor(exText)||'';}catch(e){dv='';}
  exResult={vendor:exDetectSyntax(exText),devVendor:dv,rows:explainConfigLines(exText)};
  navGo('explain');
}
// exRun() 以輸入框內容為準，所以先把已載入的設定寫進輸入框
function exUseLoaded(){const el=document.getElementById('ex-text');if(el)el.value=rawCfgText||'';exRun();}
function renderEndpointCard(){
  const box='background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-bottom:14px';
  const btn='background:var(--accent);color:#fff;border:none;border-radius:6px;padding:6px 16px;font-size:12px;cursor:pointer';
  const btn2='background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
  let h=`<div style="padding:16px 18px;overflow-y:auto;flex:1">
    <h2 style="margin:0 0 8px">${esc(tr('ep.title'))}</h2>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:10px">${esc(tr('ep.hint'))}</div>
    <textarea id="ep-text" spellcheck="false" style="width:100%;height:160px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px" oninput="epText=this.value">${esc(epText)}</textarea>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0 14px">
      <button style="${btn}" onclick="epParse(true)">${esc(tr('ep.parse_btn'))}</button>
      <button style="${btn2}" onclick="epLoadSample()">${esc(tr('btn.loadSample'))}</button>
      <label style="${btn2}">${esc(tr('ep.file_lbl'))}<input type="file" id="ep-files" multiple accept=".txt,.log,.cfg" onchange="epReadFiles(this)"></label>
    </div>`;
  if(epModel){
    const devs=epModel.devices;
    if(!devs.length){h+=`<div class="nodata">${esc(tr('ep.none'))}</div></div>`;return h;}
    const sum=a=>devs.reduce((n,d)=>n+d[a].length,0);
    h+=`<div style="font-size:12px;margin-bottom:10px">${esc(tr('ep.summary').replace('{dev}',devs.length).replace('{mac}',sum('macs')).replace('{arp}',sum('arps')).replace('{port}',sum('ports')))}</div>`;
    h+=`<div style="${box}">
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <input id="ep-query" value="${esc(epQuery)}" placeholder="${esc(tr('ep.search_ph'))}" style="flex:1;min-width:220px;padding:6px 8px;font-size:12px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px" onkeydown="if(event.key==='Enter')epSearch()">
        <button style="${btn}" onclick="epSearch()">${esc(tr('ep.search_btn'))}</button>
      </div>
      <div id="ep-result">${renderEndpointResult()}</div>
    </div>`;
    h+=renderFreePorts();
    h+=renderPhyIssues();
    h+=renderOpticsIssues();
    h+=renderRandomMacPorts();
  }
  return h+'</div>';
}
// 實體層問題（XN4）：解析與判斷在 switch-analyzer-endpoint.js 的 epPhyIssues()
const EP_PHY_SEV={high:['down','audit.risk_high'],medium:['warn','audit.risk_mid'],low:['up','audit.risk_low']};
function _epPhyCounts(r){
  return [['CRC',r.crc],['input errors',r.inErr],['output errors',r.outErr],['late collision',r.lateColl],['collisions',r.coll],['drops',r.drops]]
    .filter(([,v])=>v).map(([k,v])=>k+' '+v).join(' · ');
}
function _epPhyRate(r){return r.rate==null?'':(r.rate*100).toFixed(r.rate>=0.001?2:4)+'%';}
function renderPhyIssues(){
  const total=epModel.devices.reduce((n,d)=>n+(d.counters||[]).length,0);
  let h=`<div style="font-size:14px;font-weight:600;margin:18px 0 6px">${esc(tr('ep.phy_title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('ep.phy_hint'))}</div>`;
  if(!total)return h+`<div class="nodata">${esc(tr('ep.phy_no_data'))}</div>`;
  const rows=epPhyIssues(epModel);
  if(!rows.length)return h+`<div style="font-size:12px">${esc(tr('ep.phy_ok').replace('{n}',total))}</div>`;
  h+=`<div style="display:flex;gap:8px;align-items:center;margin:4px 0 8px;font-size:12px">${esc(tr('ep.phy_stats').replace('{n}',total).replace('{m}',rows.length))}
    <button style="background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:4px 12px;font-size:12px;cursor:pointer" onclick="epExportPhyCSV()">${esc(tr('ep.csv_btn'))}</button></div>`;
  h+=`<table class="data-tbl"><thead><tr><th>${esc(tr('ep.col_device'))}</th><th>${esc(tr('ep.col_port'))}</th><th>${esc(tr('ep.col_desc'))}</th><th>${esc(tr('ep.col_severity'))}</th><th>${esc(tr('ep.col_findings'))}</th><th>${esc(tr('ep.col_counts'))}</th><th>${esc(tr('ep.col_rate'))}</th><th>${esc(tr('ep.col_status'))}</th><th>${esc(tr('ep.col_lastclear'))}</th></tr></thead><tbody>`+
    rows.map(r=>{const s=EP_PHY_SEV[r.severity];return `<tr><td>${esc(r.device)}</td><td class="mono"><b>${esc(r.port)}</b></td><td>${esc(r.desc)}</td><td>${pill(s[0],tr(s[1]))}</td><td style="font-size:12px">${r.findings.map(f=>esc(tr('ep.phy_'+f))).join('<br>')}</td><td class="mono" style="font-size:11px">${esc(_epPhyCounts(r))}</td><td class="mono">${esc(_epPhyRate(r))}</td><td>${esc([r.status,r.duplex,r.speed].filter(Boolean).join(' '))}</td><td>${esc(r.lastClear)}</td></tr>`;}).join('')+'</tbody></table>';
  return h;
}
function epExportPhyCSV(){
  if(!epModel)return;
  const rows=epPhyIssues(epModel).map(r=>[r.device,r.port,r.desc,tr(EP_PHY_SEV[r.severity][1]),r.findings.map(f=>tr('ep.phy_'+f)).join('; '),
    r.crc??'',r.inErr??'',r.outErr??'',r.coll??'',r.lateColl??'',r.drops,_epPhyRate(r),r.status,r.duplex,r.speed,r.lastClear]);
  dlCSV(rows,[tr('ep.col_device'),tr('ep.col_port'),tr('ep.col_desc'),tr('ep.col_severity'),tr('ep.col_findings'),'CRC','input errors','output errors','collisions','late collision','drops',
    tr('ep.col_rate'),tr('ep.col_status'),'duplex','speed',tr('ep.col_lastclear')],'interface_errors.csv');
}
// 光模組 DOM（XN5）：解析與判斷在 switch-analyzer-endpoint.js 的 epParseOptics()／epOpticsIssues()，只用裝置自帶的門檻與旗標
const EP_OPT_SEV={high:['down','ep.opt_alarm'],medium:['warn','ep.opt_warn']};
function _epOptFinding(f){
  const th=f.dir==='high'?(f.level==='alarm'?f.ha:f.hw):(f.level==='alarm'?f.la:f.lw);
  const lim=typeof th==='number'&&!isNaN(th)?` (${f.dir==='high'?'>':'<'} ${th} ${f.unit})`:(f.flag?` [${f.flag}]`:'');
  return tr('ep.opt_m_'+f.metric)+' '+(f.v===null?'N/A':f.v+' '+f.unit)+lim+' · '+tr('ep.opt_'+f.level)+(f.dir==='high'?' ↑':' ↓');
}
function renderOpticsIssues(){
  const total=epModel.devices.reduce((n,d)=>n+(d.optics||[]).length,0);
  let h=`<div style="font-size:14px;font-weight:600;margin:18px 0 6px">${esc(tr('ep.opt_title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('ep.opt_hint'))}</div>`;
  if(!total)return h+`<div class="nodata">${esc(tr('ep.opt_no_data'))}</div>`;
  const rows=epOpticsIssues(epModel);
  if(!rows.length)return h+`<div style="font-size:12px">${esc(tr('ep.opt_ok').replace('{n}',total))}</div>`;
  h+=`<div style="display:flex;gap:8px;align-items:center;margin:4px 0 8px;font-size:12px">${esc(tr('ep.opt_stats').replace('{n}',total).replace('{m}',rows.length))}
    <button style="background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:4px 12px;font-size:12px;cursor:pointer" onclick="epExportOpticsCSV()">${esc(tr('ep.csv_btn'))}</button></div>`;
  h+=`<table class="data-tbl"><thead><tr><th>${esc(tr('ep.col_device'))}</th><th>${esc(tr('ep.col_port'))}</th><th>${esc(tr('ep.col_severity'))}</th><th>${esc(tr('ep.col_findings'))}</th></tr></thead><tbody>`+
    rows.map(r=>{const s=EP_OPT_SEV[r.severity];return `<tr><td>${esc(r.device)}</td><td class="mono"><b>${esc(r.port)}</b></td><td>${pill(s[0],tr(s[1]))}</td><td style="font-size:12px">${r.findings.map(f=>esc(_epOptFinding(f))).join('<br>')}</td></tr>`;}).join('')+'</tbody></table>';
  return h;
}
function epExportOpticsCSV(){
  if(!epModel)return;
  const rows=[];
  epOpticsIssues(epModel).forEach(r=>r.findings.forEach(f=>rows.push([r.device,r.port,tr(EP_OPT_SEV[r.severity][1]),tr('ep.opt_m_'+f.metric),f.v===null?'':f.v,f.unit,
    tr('ep.opt_'+f.level),f.dir,f.flag||'',f.ha??'',f.hw??'',f.lw??'',f.la??''])));
  dlCSV(rows,[tr('ep.col_device'),tr('ep.col_port'),tr('ep.col_severity'),tr('ep.opt_col_metric'),tr('ep.opt_col_value'),tr('ep.opt_col_unit'),tr('ep.opt_col_level'),'direction','flag',
    'high alarm','high warning','low warning','low alarm'],'transceiver_dom.csv');
}
// 每埠隨機 MAC 較多的埠（XN75）：資訊性，說明這些埠的終端常換 MAC，埠安全上限與 DHCP 租約要預留
function renderRandomMacPorts(){
  if(!epModel||!epModel.devices.some(d=>d.macs.length))return '';
  const rows=epRandomMacPorts(epModel);
  let h=`<div id="ep-random-card" style="font-size:14px;font-weight:600;margin:18px 0 6px">${esc(tr('ep.random_title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('ep.random_hint'))}</div>`;
  if(!rows.length)return h+`<div style="font-size:12px">${esc(tr('ep.random_none'))}</div>`;
  return h+`<table class="data-tbl"><thead><tr><th>${esc(tr('ep.col_device'))}</th><th>${esc(tr('ep.col_port'))}</th><th>${esc(tr('ep.random_col_n'))}</th></tr></thead><tbody>`+
    rows.map(r=>`<tr><td>${esc(r.device)}</td><td class="mono"><b>${esc(r.port)}</b></td><td>${r.random} / ${r.total}</td></tr>`).join('')+'</tbody></table>';
}
function renderEndpointResult(){
  const r=epResult;
  if(!r||!r.query)return '';
  if(!r.kind||(!r.locations.length&&!r.arpSeen.length))return `<div class="nodata" style="margin-top:8px">${esc(tr('ep.no_match'))}</div>`;
  let h='';
  if(r.arpSeen.length){
    h+=`<div style="font-size:12px;font-weight:600;margin:10px 0 4px">${esc(tr('ep.arp_seen'))}</div><table class="data-tbl"><thead><tr><th>${esc(tr('ep.col_device'))}</th><th>${esc(tr('ep.col_ip'))}</th><th>${esc(tr('ep.col_mac'))}</th><th>${esc(tr('ep.col_vlan'))}</th><th>${esc(tr('ep.col_port'))}</th></tr></thead><tbody>`+
      r.arpSeen.map(a=>`<tr><td>${esc(a.device)}</td><td>${esc(a.ip)}</td><td style="font-family:monospace">${esc(epFmtMac(a.mac))}</td><td>${esc(a.vlan)}</td><td>${esc(a.iface)}</td></tr>`).join('')+'</tbody></table>';
  }
  if(!r.locations.length){
    h+=`<div style="font-size:12px;color:var(--yellow);margin-top:8px">${esc(tr('ep.no_mac_table'))}</div>`;
    return h;
  }
  if(r.locations.every(l=>l.uplink))h+=`<div style="font-size:12px;color:var(--yellow);margin-top:8px">${esc(tr('ep.all_uplink_note'))}</div>`;
  // 查詢的 MAC 是本機管理（隨機）MAC 時提示改用帳號或 IP 追查（XN75）
  if(r.randomMac)h+=`<div data-ep-random-note style="font-size:12px;color:var(--yellow);margin-top:8px">${esc(tr('ep.random_note'))}</div>`;
  h+=`<table class="data-tbl" style="margin-top:8px"><thead><tr><th>${esc(tr('ep.col_device'))}</th><th>${esc(tr('ep.col_port'))}</th><th>${esc(tr('ep.col_vlan'))}</th><th>${esc(tr('ep.col_mac'))}</th><th>${esc(tr('ep.col_status'))}</th><th>${esc(tr('ep.col_desc'))}</th><th>${esc(tr('ep.col_macs'))}</th><th></th></tr></thead><tbody>`+
    r.locations.map(l=>`<tr${l.uplink?' style="opacity:.6"':''}><td>${esc(l.device)}</td><td><b>${esc(l.port)}</b></td><td>${esc(l.vlan)}</td><td style="font-family:monospace">${esc(epFmtMac(l.mac))}</td><td>${esc(l.status||'-')}</td><td>${esc(l.desc||'')}</td><td>${l.macCount}</td><td>${l.uplink?pill('warn',tr('ep.uplink')):pill('up',tr('ep.edge'))}</td></tr>`).join('')+'</tbody></table>';
  return h;
}
function renderFreePorts(){
  const fp=epFreePorts(epModel,epCfgByDevice());
  let h=`<div style="font-size:14px;font-weight:600;margin:4px 0 6px">${esc(tr('ep.free_title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('ep.free_hint'))}</div>`;
  if(!fp.stats.length)return h+`<div class="nodata">${esc(tr('ep.no_status'))}</div>`;
  h+=fp.stats.map(s=>`<div style="font-size:12px;margin-bottom:4px"><b>${esc(s.device)}</b>${tkColon()}${esc(tr('ep.dev_stats').replace('{total}',s.total).replace('{conn}',s.connected).replace('{free}',s.free).replace('{stale}',s.stale).replace('{err}',s.errdisabled))}</div>`).join('');
  const cats=['all','free','stale','errdisabled'];
  const lbl=c=>tr(c==='all'?'ep.cat_all':c==='free'?'ep.cat_free':c==='stale'?'ep.cat_stale':'ep.cat_errdis');
  h+=`<div style="display:flex;gap:8px;align-items:center;margin:8px 0">
    <select id="ep-cat" onchange="epCat=this.value;navGo('endpoint')" style="font-size:12px;padding:4px">${cats.map(c=>`<option value="${c}"${epCat===c?' selected':''}>${esc(lbl(c))}</option>`).join('')}</select>
    <button style="background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:4px 12px;font-size:12px;cursor:pointer" onclick="epExportCSV()">${esc(tr('ep.csv_btn'))}</button>
  </div>`;
  const rows=fp.rows.filter(r=>epCat==='all'||r.category===epCat);
  const pc={free:'up',stale:'warn',errdisabled:'down'};
  h+=`<table class="data-tbl"><thead><tr><th>${esc(tr('ep.col_device'))}</th><th>${esc(tr('ep.col_port'))}</th><th>${esc(tr('ep.col_status'))}</th><th>${esc(tr('ep.col_vlan'))}</th><th>${esc(tr('ep.col_speed'))}</th><th>${esc(tr('ep.col_desc'))}</th><th>${esc(tr('ep.col_category'))}</th></tr></thead><tbody>`+
    rows.map(r=>`<tr><td>${esc(r.device)}</td><td>${esc(r.port)}</td><td>${esc(r.status)}</td><td>${esc(r.vlan)}</td><td>${esc(r.speed)}</td><td>${esc(r.desc)}</td><td>${pill(pc[r.category],lbl(r.category))}</td></tr>`).join('')+'</tbody></table>';
  return h;
}
// fromInput：按「解析」按鈕時才從文字框取值；載入範例／讀檔是直接改 epText，不可再被舊的文字框內容蓋掉
function epParse(fromInput){
  const ta=document.getElementById('ep-text');
  if(fromInput&&ta)epText=ta.value;
  epModel=parseEndpointText(epText);
  epResult=epQuery?epLookup(epModel,epQuery,epCfgByDevice()):null;
  renderSwqBar(); // log 帶來的 MAC 飄移查詢：載入終端定位資料後更新 MAC 所在位置
  navGo('endpoint');
}
function epLoadSample(){epText=EP_SAMPLE_TEXT;epQuery='192.0.2.21';epParse();}
function epReadFiles(inp){
  const files=[...(inp.files||[])];
  if(!files.length)return;
  Promise.all(files.map(swReadText)).then(texts=>{
    epText=(epText?epText.replace(/\s*$/,'\n'):'')+texts.join('\n');
    epParse();
  });
}
function epSearch(){
  epQuery=(document.getElementById('ep-query')?.value||'').trim();
  if(!epModel)return;
  epResult=epLookup(epModel,epQuery,epCfgByDevice());
  const el=document.getElementById('ep-result');
  if(el)el.innerHTML=renderEndpointResult();
}
function epExportCSV(){
  if(!epModel)return;
  const fp=epFreePorts(epModel,epCfgByDevice());
  const lbl={free:tr('ep.cat_free'),stale:tr('ep.cat_stale'),errdisabled:tr('ep.cat_errdis')};
  const rows=fp.rows.filter(r=>epCat==='all'||r.category===epCat).map(r=>[r.device,r.port,r.status,r.vlan,r.speed,r.type,r.desc,lbl[r.category]]);
  dlCSV(rows,[tr('ep.col_device'),tr('ep.col_port'),tr('ep.col_status'),tr('ep.col_vlan'),tr('ep.col_speed'),tr('ep.col_type'),tr('ep.col_desc'),tr('ep.col_category')],'free_ports.csv');
}

// ── 設定比較（diff，2026-08-24 移植自 switch_config_generator） ──────────────
// switch_config_generator 早就有此功能（switch-generator-app.js 的 toggleDiffCard/
// performDiff/computeDiff/computeDiffSimple/displayDiff），switch_analyzer 端從未有過，
// 造成跨工具不對稱；本次逐字移植演算法本體，僅將 UI 掛載方式改為 renderView() 動態注入
// tab-content（比照本檔案既有 renderXxx() 慣例），escapeHtml 改用本檔案既有的 esc()
// diffMode（2026-08-26 新增）：文字/結構化為新增/取代並存，非取代——文字 diff 回答「哪些
// 位元組變了」，結構化 diff 回答「設定語意上變了什麼」，兩者用途不同。UI toggle 比照既有
// renderPorts()/portView 慣例，不發明新的 UI 模式
function renderDiffCard(){
  const btnStyle=active=>`padding:5px 14px;border:none;border-radius:6px;cursor:pointer;font-size:12px;background:${active?'var(--accent)':'var(--surface2)'};color:${active?'#fff':'var(--text-dim)'}`;
  return `<div style="padding:16px 18px">
    <h2 style="margin:0 0 16px">${tr('diff.title')}</h2>
    <div style="display:flex;gap:6px;margin-bottom:12px">
      <button onclick="diffMode='text';navGo('diff')" style="${btnStyle(diffMode==='text')}">${esc(tr('diff.mode_text'))}</button>
      <button onclick="diffMode='structured';navGo('diff')" style="${btnStyle(diffMode==='structured')}">${esc(tr('diff.mode_structured'))}</button>
    </div>
    <div style="display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap">
      <div style="flex:1;min-width:200px">
        <label style="font-weight:600;font-size:12px;display:block;margin-bottom:6px">${esc(tr('diff.oldLabel'))}</label>
        <input type="file" id="diff-old-file" accept=".txt,.cfg,.conf,.log" style="width:100%;display:block">
      </div>
      <div style="flex:1;min-width:200px">
        <label style="font-weight:600;font-size:12px;display:block;margin-bottom:6px">${esc(tr('diff.newLabel'))}</label>
        <input type="file" id="diff-new-file" accept=".txt,.cfg,.conf,.log" style="width:100%;display:block">
      </div>
      <button style="align-self:flex-end;background:var(--accent);color:#fff;border:none;border-radius:6px;padding:7px 18px;font-size:12px;cursor:pointer" onclick="performDiff()">${esc(tr('diff.runBtn'))}</button>
    </div>
    <div id="diff-impact"></div>
    <div id="diff-result" style="display:none;background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;max-height:520px;overflow-y:auto;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;line-height:1.5"></div>
  </div>`;
}
function performDiff(){
  const oldFile=document.getElementById('diff-old-file').files[0];
  const newFile=document.getElementById('diff-new-file').files[0];
  if(!oldFile||!newFile){alert(tr('diff.uploadBothAlert'));return;}
  Promise.all([oldFile.text(),newFile.text()]).then(([oldText,newText])=>{
    const oldParsed=parseAny(oldText), newParsed=parseAny(newText); // parseAny() 自動偵測廠牌，無需下拉選單
    // 這次變更的安全影響（XN59）：文字與結構化兩種模式都顯示
    const imp=document.getElementById('diff-impact');
    if(imp){try{imp.innerHTML=renderChangeImpact(oldParsed,newParsed);}catch(e){imp.innerHTML='';console.error(e);}}
    if(diffMode==='structured'){
      displayStructuredDiff(computeStructuredDiff(oldParsed,newParsed));
    }else{
      const oldLines=oldText.split('\n');
      const newLines=newText.split('\n');
      ToolkitData.renderDiff(document.getElementById('diff-result'),ToolkitData.computeDiff(oldLines,newLines),tr);  // 共用 toolkit-data.js
    }
  });
}

// 結構化 diff 渲染：不可逐字複製 firewall-analyzer-audit.js 的 buildDiffHtml/_buildDiffSection——
// 本檔案的 pill(c,t) 參數順序是 class 在前（firewall 是 pill(t,c) 文字在前），且用 p-up/
// p-down/p-warn（非 firewall 的 p-allow/p-deny）三色對應新增/刪除/變更，需依既有 helper 重寫
function _diffLabel(item){
  if(!item)return '-';
  if(typeof item==='string')return item;
  return item.name||item.id||item.pid||item.asn||item.port||item.area||
    (item.interface&&item.vrid!==undefined?`${item.interface} vrid ${item.vrid}`:null)||
    (item.dst?`${item.dst} → ${item.gw}`:null)||JSON.stringify(item);
}
function _buildNestedDiffTable(label,result){
  if(!result)return '';
  const total=result.added.length+result.removed.length+result.changed.length;
  if(!total)return '';
  let rows='';
  result.added.forEach(item=>rows+=`<tr><td>${pill('up',tr('diff.status_added'))}</td><td class="mono">${esc(_diffLabel(item))}</td></tr>`);
  result.removed.forEach(item=>rows+=`<tr><td>${pill('down',tr('diff.status_removed'))}</td><td class="mono">${esc(_diffLabel(item))}</td></tr>`);
  result.changed.forEach(c=>rows+=`<tr><td>${pill('warn',tr('diff.status_changed'))}</td><td class="mono">${esc(_diffLabel(c.new||c.old))} <span style="color:var(--text-dim)">(${esc((c.diffFields||[]).join(', ')||'-')})</span></td></tr>`);
  return `<div style="margin:4px 0 4px 12px;font-size:11px"><div style="color:var(--text-dim);margin-bottom:2px">${esc(label)}</div><table class="data-tbl" style="width:100%">${rows}</table></div>`;
}
function _buildStructuredDiffSection(titleKey,result,nestedFn){
  const total=result.added.length+result.removed.length+result.changed.length;
  let h=`<div style="margin-bottom:20px"><div style="font-weight:600;color:var(--accent);margin-bottom:8px">${esc(tr(titleKey))}</div>`;
  if(!total)return h+`<div style="color:var(--green);font-size:12px">${esc(tr('diff.none_found'))}</div></div>`;
  h+='<table class="data-tbl" style="width:100%"><tbody>';
  result.added.forEach(item=>h+=`<tr><td style="width:70px">${pill('up',tr('diff.status_added'))}</td><td class="mono">${esc(_diffLabel(item))}</td><td>-</td></tr>`);
  result.removed.forEach(item=>h+=`<tr><td style="width:70px">${pill('down',tr('diff.status_removed'))}</td><td class="mono">${esc(_diffLabel(item))}</td><td>-</td></tr>`);
  result.changed.forEach(c=>{
    h+=`<tr><td style="width:70px">${pill('warn',tr('diff.status_changed'))}</td><td class="mono">${esc(_diffLabel(c.new||c.old))}</td><td style="color:var(--text-dim);font-size:11px">${esc((c.diffFields||[]).join(', ')||'-')}</td></tr>`;
    const nested=nestedFn?nestedFn(c):'';
    if(nested)h+=`<tr><td></td><td colspan="2">${nested}</td></tr>`;
  });
  h+='</tbody></table></div>';
  return h;
}
function displayStructuredDiff(result){
  const resultDiv=document.getElementById('diff-result');
  if(!resultDiv)return;
  resultDiv.style.display='block';
  let html='';
  html+=_buildStructuredDiffSection('diff.section_vlans',result.vlans);
  html+=_buildStructuredDiffSection('diff.section_interfaces',result.interfaces);
  html+=_buildStructuredDiffSection('diff.section_acls',result.acls,c=>
    _buildNestedDiffTable(tr('diff.section_acls')+' rules',c.ruleDiff)+_buildNestedDiffTable('appliedOn',c.appliedOnDiff));
  html+=_buildStructuredDiffSection('diff.section_ospf',result.ospf,c=>{
    let n=_buildNestedDiffTable('areas',c.areaDiff);
    (c.areaDiff&&c.areaDiff.changed||[]).forEach(ac=>{n+=_buildNestedDiffTable('networks ('+ac.key+')',ac.networkDiff);});
    return n+_buildNestedDiffTable('redistribute',c.redistributeDiff);
  });
  html+=_buildStructuredDiffSection('diff.section_bgp',result.bgp,c=>
    _buildNestedDiffTable('peers',c.peerDiff)+_buildNestedDiffTable('networks',c.networkDiff)+_buildNestedDiffTable('networks6',c.network6Diff));
  html+=_buildStructuredDiffSection('diff.section_routes',result.routes);
  html+=_buildStructuredDiffSection('diff.section_rip',result.rip,c=>_buildNestedDiffTable('networks',c.networkDiff));
  html+=_buildStructuredDiffSection('diff.section_vrrp',result.vrrp);
  const stpTotal=result.stp.fieldDiff.length||result.stp.instances.added.length||result.stp.instances.removed.length||result.stp.instances.changed.length||result.stp.ports.added.length||result.stp.ports.removed.length||result.stp.ports.changed.length;
  let stpHtml=`<div style="margin-bottom:20px"><div style="font-weight:600;color:var(--accent);margin-bottom:8px">${esc(tr('diff.section_stp'))}</div>`;
  if(!stpTotal)stpHtml+=`<div style="color:var(--green);font-size:12px">${esc(tr('diff.none_found'))}</div>`;
  else{
    if(result.stp.fieldDiff.length)stpHtml+=`<div style="font-size:12px;margin-bottom:6px">${pill('warn',tr('diff.status_changed'))} ${esc(result.stp.fieldDiff.join(', '))}</div>`;
    stpHtml+=_buildNestedDiffTable('instances',result.stp.instances);
    stpHtml+=_buildNestedDiffTable('ports',result.stp.ports);
  }
  html+=stpHtml+'</div>';
  resultDiv.innerHTML=html;
}


// 黑/白模式切換
function setTheme(t){document.body.dataset.theme=t;const b=document.getElementById('theme-btn');if(b)b.textContent=t==='light'?'🌙':'☀️';localStorage.setItem('cw_theme',t);}
(function(){const s=localStorage.getItem('cw_theme');const p=s||(window.matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');if(p==='light')setTheme('light');})();

// 名詞小辭典（第七輪 NC）：表頭加名詞提示，實作在共用 toolkit-common.js
tkGlossary();   // 共用 toolkit-common.js

// 入口頁「看範例」（第二十九輪 NU4）：網址帶 ?demo=1 時開頁即載入範例並分析
// DOMContentLoaded 而非 load：load 會等外部字型樣式表，連不到 Google Fonts 時範例要等到逾時才出現
document.addEventListener('DOMContentLoaded', function () { if (/[?&]demo=1(?:&|$)/.test(location.search)) setTimeout(function () { loadSampleConfig(); }, 0); });
// ?demo=cabling：開頁即到資產清冊載入接線拓樸範例（XN192）
document.addEventListener('DOMContentLoaded', function () {
  if (/[?&]demo=cabling(?:&|$)/.test(location.search)) setTimeout(function () { invLoadCablingDemo(); }, 0);
  if (/[?&]demo=cabling-multi(?:&|$)/.test(location.search)) setTimeout(function () { invLoadCablingDemo('multi'); }, 0);
});
// ?view=inventory：開頁即到資產清冊（入口頁「多台接線拓樸」卡片，UX39）
document.addEventListener('DOMContentLoaded', function () { if (/[?&]view=inventory(?:&|$)/.test(location.search) && !/[?&]demo=/.test(location.search)) setTimeout(function () { navGo('inventory'); }, 0); });

// 頂端選單（UX19）：展開時依按鈕位置定位面板（fixed，避免手機寬度橫向捲動的工具列裁切），
// 同時只開一個；點選項目、點選單外或按 Esc 即收起
tkTbMenu();   // 共用 toolkit-common.js

// Ctrl／⌘＋Enter 在貼上框直接開始（UX24）；按鈕加提示與 aria-keyshortcuts
(function () {
  var ta = document.getElementById('paste-area'), btn = document.getElementById('analyze-btn');
  if (!ta) return;
  ta.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); doAnalyze(); }
  });
  if (btn) { btn.setAttribute('aria-keyshortcuts', 'Control+Enter Meta+Enter'); btn.title = (btn.title ? btn.title + ' ' : '') + '(Ctrl/⌘+Enter)'; }
})();
// 共用快捷鍵（XN217）
tkShortcuts({ run: function () { doAnalyze(); }, search: ['#global-search-inp'], nav: '.nav-item', escClear: true });
